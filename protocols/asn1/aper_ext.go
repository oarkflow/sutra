package asn1

import (
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// APER extensibility (X.691): extension bit, normally-small whole
// numbers/lengths, open types, extensible ENUMERATED/CHOICE, and
// SEQUENCE extension additions; plus APER REAL.
//
// Wire shapes (aligned variant):
//   - Extension bit: one bit, 1 = extension additions / an extension
//     value follows. In a SEQUENCE it is the very first bit, before
//     the OPTIONAL/DEFAULT presence bitmap and the root fields; the
//     additions themselves come after all root fields.
//   - Normally small non-negative whole number (§10.6): value ≤ 63
//     is a 0 bit + 6 bits; larger is a 1 bit + a semi-constrained
//     whole number (0..MAX, aligned length+octets in APER).
//   - Normally small length (§10.9): length 1..64 is a 0 bit + 6
//     bits holding length-1; larger is a 1 bit + the general length
//     determinant.
//   - Open type (§10.10 in substance): general length determinant
//     (octet count, aligned) followed by the value's encoding
//     padded with zero bits to a whole number of octets. The caller
//     supplies whole octets (a sub-encoding's Bytes()).
//   - Extensible ENUMERATED / CHOICE index: extension bit; 0 →
//     root index as a constrained whole number 0..rootCount-1;
//     1 → extension index (0-based among additions) as a normally
//     small whole number. For CHOICE, an extension alternative's
//     value then follows as an open type; a root alternative is
//     encoded inline by the caller.
//   - SEQUENCE extension additions: after the root fields, an
//     extension-addition presence bitmap (normally small length =
//     number of bitmap bits, then the bits, trailing absent
//     additions trimmed by the writer), then each present addition
//     as an open type, in order. A reader that knows fewer
//     additions than the bitmap announces can skip the unknown
//     open types by length — that is the point of open types.
//
// REAL in PER is the BER content octets (real.go) carried as an
// unconstrained octet string: general length determinant + aligned
// content. Constrained REAL (value-range constraints) is not
// implemented.

// WriteNormallySmallInt writes a normally small non-negative whole
// number.
func (w *APERWriter) WriteNormallySmallInt(v int64) error {
	if v < 0 {
		return fmt.Errorf("%w: APER normally small value %d", kernel.ErrMalformed, v)
	}
	if v <= 63 {
		if err := w.WriteBool(false); err != nil {
			return err
		}
		return w.WriteBits(uint64(v), 6)
	}
	if err := w.WriteBool(true); err != nil {
		return err
	}
	return w.WriteSemiConstrainedInt(v, 0)
}

// ReadNormallySmallInt reads a normally small whole number.
func (r *APERReader) ReadNormallySmallInt() (int64, error) {
	big, err := r.ReadBool()
	if err != nil {
		return 0, err
	}
	if !big {
		v, err := r.ReadBits(6)
		return int64(v), err
	}
	return r.ReadSemiConstrainedInt(0)
}

// WriteNormallySmallLength writes a normally small length (≥ 1).
func (w *APERWriter) WriteNormallySmallLength(n int) error {
	if n < 1 {
		return fmt.Errorf("%w: APER normally small length %d", kernel.ErrMalformed, n)
	}
	if n <= 64 {
		if err := w.WriteBool(false); err != nil {
			return err
		}
		return w.WriteBits(uint64(n-1), 6)
	}
	if err := w.WriteBool(true); err != nil {
		return err
	}
	return w.WriteLengthDeterminant(n)
}

// ReadNormallySmallLength reads a normally small length.
func (r *APERReader) ReadNormallySmallLength() (int, error) {
	big, err := r.ReadBool()
	if err != nil {
		return 0, err
	}
	if !big {
		v, err := r.ReadBits(6)
		return int(v) + 1, err
	}
	n, fragmented, err := r.ReadLengthDeterminant()
	if err != nil {
		return 0, err
	}
	if fragmented {
		return 0, fmt.Errorf("%w: APER fragmented normally small length", kernel.ErrMalformed)
	}
	if n < 1 {
		return 0, fmt.Errorf("%w: APER normally small length %d", kernel.ErrMalformed, n)
	}
	return n, nil
}

// WriteOpenType writes encoded (whole octets, e.g. a sub-writer's
// Bytes) as an open type: length determinant + contents.
func (w *APERWriter) WriteOpenType(encoded []byte) error {
	return w.WriteOctetString(encoded, 0, -1)
}

// ReadOpenType reads an open type and returns its content octets
// for decoding with a fresh APERReader.
func (r *APERReader) ReadOpenType() ([]byte, error) {
	return r.ReadOctetString(0, -1)
}

// SkipOpenType discards one open type (unknown extension addition).
func (r *APERReader) SkipOpenType() error {
	_, err := r.ReadOpenType()
	return err
}

// WriteExtensibleEnumerated writes an ENUMERATED index that may be
// in the extension additions (index ≥ rootCount).
func (w *APERWriter) WriteExtensibleEnumerated(index, rootCount int) error {
	if rootCount <= 0 || index < 0 {
		return fmt.Errorf("%w: APER extensible enumerated index %d root %d",
			kernel.ErrMalformed, index, rootCount)
	}
	if index < rootCount {
		if err := w.WriteBool(false); err != nil {
			return err
		}
		return w.WriteEnumerated(index, rootCount)
	}
	if err := w.WriteBool(true); err != nil {
		return err
	}
	return w.WriteNormallySmallInt(int64(index - rootCount))
}

// ReadExtensibleEnumerated reads an extensible ENUMERATED index;
// the result may be ≥ rootCount (an extension value this schema
// version may not know — the caller decides).
func (r *APERReader) ReadExtensibleEnumerated(rootCount int) (int, error) {
	if rootCount <= 0 {
		return 0, fmt.Errorf("%w: APER extensible enumerated root %d", kernel.ErrMalformed, rootCount)
	}
	ext, err := r.ReadBool()
	if err != nil {
		return 0, err
	}
	if !ext {
		return r.ReadEnumerated(rootCount)
	}
	v, err := r.ReadNormallySmallInt()
	if err != nil {
		return 0, err
	}
	if v > int64(1)<<31 {
		return 0, fmt.Errorf("%w: APER extension index %d", kernel.ErrTooLarge, v)
	}
	return rootCount + int(v), nil
}

// WriteExtensibleChoiceIndex writes the CHOICE preamble (extension
// bit + index). It reports whether the alternative is an extension
// addition, in which case the caller must follow with WriteOpenType;
// a root alternative is written inline by the caller.
func (w *APERWriter) WriteExtensibleChoiceIndex(index, rootCount int) (extension bool, err error) {
	if rootCount <= 0 || index < 0 {
		return false, fmt.Errorf("%w: APER extensible choice index %d root %d",
			kernel.ErrMalformed, index, rootCount)
	}
	if index < rootCount {
		if err := w.WriteBool(false); err != nil {
			return false, err
		}
		// Root CHOICE index is a constrained whole number.
		return false, w.WriteConstrainedInt(int64(index), 0, int64(rootCount-1))
	}
	if err := w.WriteBool(true); err != nil {
		return false, err
	}
	return true, w.WriteNormallySmallInt(int64(index - rootCount))
}

// ReadExtensibleChoiceIndex reads a CHOICE preamble. When extension
// is true the alternative value follows as an open type
// (ReadOpenType); otherwise it is inline.
func (r *APERReader) ReadExtensibleChoiceIndex(rootCount int) (index int, extension bool, err error) {
	if rootCount <= 0 {
		return 0, false, fmt.Errorf("%w: APER extensible choice root %d", kernel.ErrMalformed, rootCount)
	}
	ext, err := r.ReadBool()
	if err != nil {
		return 0, false, err
	}
	if !ext {
		v, err := r.ReadConstrainedInt(0, int64(rootCount-1))
		return int(v), false, err
	}
	v, err := r.ReadNormallySmallInt()
	if err != nil {
		return 0, false, err
	}
	if v > int64(1)<<31 {
		return 0, false, fmt.Errorf("%w: APER extension index %d", kernel.ErrTooLarge, v)
	}
	return rootCount + int(v), true, nil
}

// WriteSequenceExtensionBit writes the SEQUENCE extension bit. Call
// it first, before root presence bits/fields; anyPresent says
// whether any extension addition is present (and therefore whether
// WriteSequenceExtensionAdditions must be called after the root
// fields).
func (w *APERWriter) WriteSequenceExtensionBit(anyPresent bool) error {
	return w.WriteBool(anyPresent)
}

// ReadSequenceExtensionBit reads the SEQUENCE extension bit.
func (r *APERReader) ReadSequenceExtensionBit() (bool, error) {
	return r.ReadBool()
}

// WriteSequenceExtensionAdditions writes the presence bitmap and
// the present additions as open types. Call after the root fields,
// only when the extension bit was 1. encoded[i] is the open-type
// content for addition i and is required exactly when present[i].
// Trailing absent additions are trimmed from the bitmap.
func (w *APERWriter) WriteSequenceExtensionAdditions(present []bool, encoded [][]byte) error {
	if len(present) != len(encoded) {
		return fmt.Errorf("%w: APER extension additions %d present flags, %d encodings",
			kernel.ErrMalformed, len(present), len(encoded))
	}
	last := -1
	for i, p := range present {
		if p {
			if encoded[i] == nil {
				return fmt.Errorf("%w: APER extension addition %d present without encoding",
					kernel.ErrMalformed, i)
			}
			last = i
		}
	}
	if last < 0 {
		return fmt.Errorf("%w: APER extension additions written with none present (extension bit must be 0)",
			kernel.ErrMalformed)
	}
	if err := w.WriteNormallySmallLength(last + 1); err != nil {
		return err
	}
	for i := 0; i <= last; i++ {
		if err := w.WriteBool(present[i]); err != nil {
			return err
		}
	}
	for i := 0; i <= last; i++ {
		if present[i] {
			if err := w.WriteOpenType(encoded[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadSequenceExtensionAdditions reads the presence bitmap and
// open types after the root fields (only when the extension bit
// was 1). The result has one entry per bitmap bit: the open-type
// content for present additions, nil for absent ones. Entries
// beyond the caller's known additions are unknown extension
// additions, already skipped by length.
func (r *APERReader) ReadSequenceExtensionAdditions() ([][]byte, error) {
	n, err := r.ReadNormallySmallLength()
	if err != nil {
		return nil, err
	}
	if n > 4096 {
		return nil, fmt.Errorf("%w: APER extension bitmap %d bits", kernel.ErrTooLarge, n)
	}
	present := make([]bool, n)
	any := false
	for i := range present {
		b, err := r.ReadBool()
		if err != nil {
			return nil, err
		}
		present[i] = b
		any = any || b
	}
	if !any {
		return nil, fmt.Errorf("%w: APER extension bitmap with no additions present", kernel.ErrMalformed)
	}
	out := make([][]byte, n)
	for i, p := range present {
		if p {
			b, err := r.ReadOpenType()
			if err != nil {
				return nil, err
			}
			out[i] = b
		}
	}
	return out, nil
}

// WriteReal writes a REAL (canonical base-2 content, see real.go)
// as length determinant + aligned content octets.
func (w *APERWriter) WriteReal(f float64) error {
	return w.WriteOctetString(EncodeRealContent(f), 0, -1)
}

// ReadReal reads a REAL written by WriteReal.
func (r *APERReader) ReadReal() (float64, error) {
	b, err := r.ReadOctetString(0, -1)
	if err != nil {
		return 0, err
	}
	return DecodeRealContent(b)
}
