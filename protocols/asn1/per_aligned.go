package asn1

import (
	"fmt"
	"math/big"

	"github.com/oarkflow/sutra/kernel"
)

// Aligned PER (APER, X.691 aligned variant) subset, complementing the
// unaligned subset in per.go. Alignment rules implemented:
//
//   - BOOLEAN / ENUMERATED root / constrained whole numbers with
//     range ≤ 256: minimum bits, NOT octet-aligned (X.691 §11.5.3).
//   - Constrained whole numbers with 256 < range ≤ 65536: octet-
//     aligned, exactly two octets (§11.5.4).
//   - Constrained whole numbers with range > 65536: octet-aligned,
//     a one-octet count of the octets that follow, then the offset
//     as a non-negative binary integer in that many octets (§11.5.5,
//     count here is the minimum for the range).
//   - General length determinant (§11.9): octet-aligned; one octet
//     below 128, two octets up to 16383, and fragmentation
//     (0xC0|fragments-of-16K) above that for OCTET STRING contents.
//   - OCTET STRING / UTF8String: fixed size ≤ 2 octets is written
//     unaligned; larger fixed sizes and variable-size contents
//     (upper bound > 2, or unconstrained) are octet-aligned after
//     the length determinant. Constrained lengths with upper bound
//     ≤ 65535 are a constrained whole number; larger bounds use the
//     general length determinant.
//   - BIT STRING: fixed size ≤ 16 bits unaligned, larger aligned
//     (zero-padded to an octet); variable size analogous with a
//     length determinant in bits.
//   - IA5String: 7 bits per character (alphabet of 128), length as
//     for OCTET STRING; contents aligned only when the size upper
//     bound exceeds 2 characters... see WriteIA5String.
//   - Semi-constrained / unconstrained INTEGER: aligned length
//     determinant (octet count) followed by the offset / two's-
//     complement value in that many octets.
//
// Extensibility (extension bit, open types, SEQUENCE additions,
// extensible ENUMERATED/CHOICE) and REAL are in aper_ext.go.
// Honest subset: no full CHOICE/SEQUENCE framing helpers (compose
// from the primitives; a SEQUENCE preamble of OPTIONAL/DEFAULT
// presence bits is just WriteBool calls), no
// known-multiplier character strings other than IA5String, no
// OBJECT IDENTIFIER / time types. Padding bits written by Align are
// zero; the reader verifies they are zero, as X.691 requires.

// APERWriter accumulates aligned PER bits, MSB first.
type APERWriter struct {
	w PERWriter
}

// NewAPERWriter returns an empty writer.
func NewAPERWriter() *APERWriter { return &APERWriter{} }

// BitLen is the number of bits written so far.
func (w *APERWriter) BitLen() int { return w.w.BitLen() }

// Bytes returns the encoded bytes, final byte zero-padded.
func (w *APERWriter) Bytes() []byte { return w.w.Bytes() }

// Align pads with zero bits to the next octet boundary.
func (w *APERWriter) Align() error {
	if rem := w.w.BitLen() % 8; rem != 0 {
		return w.w.WriteBits(0, 8-rem)
	}
	return nil
}

// WriteBits writes the low n bits of v (n ≤ 32), MSB first, unaligned.
func (w *APERWriter) WriteBits(v uint64, n int) error { return w.w.WriteBits(v, n) }

// WriteBool writes a BOOLEAN (one bit, unaligned).
func (w *APERWriter) WriteBool(v bool) error { return w.w.WriteBool(v) }

// WriteConstrainedInt writes v ∈ [min, max] per the alignment rules
// in the file header. Ranges above 2^32 are rejected by this subset
// (the offset must fit the 32-bit WriteBits primitive after the
// octet-count prefix).
func (w *APERWriter) WriteConstrainedInt(v, min, max int64) error {
	if max < min {
		return fmt.Errorf("%w: APER constraint min %d > max %d", kernel.ErrMalformed, min, max)
	}
	if v < min || v > max {
		return fmt.Errorf("%w: APER value %d outside %d..%d", kernel.ErrMalformed, v, min, max)
	}
	rangeSize := max - min + 1
	if rangeSize < 0 { // overflow: range spans more than int64
		return fmt.Errorf("%w: APER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
	}
	offset := uint64(v - min)
	switch {
	case rangeSize == 1:
		return nil
	case rangeSize <= 256:
		return w.w.WriteBits(offset, constrainedBits(rangeSize))
	case rangeSize <= 65536:
		if err := w.Align(); err != nil {
			return err
		}
		return w.w.WriteBits(offset, 16)
	default:
		if rangeSize > 1<<32 {
			return fmt.Errorf("%w: APER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
		}
		nOctets := octetsFor(uint64(rangeSize - 1))
		if err := w.Align(); err != nil {
			return err
		}
		if err := w.w.WriteBits(uint64(nOctets), 8); err != nil {
			return err
		}
		for i := nOctets - 1; i >= 0; i-- {
			if err := w.w.WriteBits(offset>>uint(8*i), 8); err != nil {
				return err
			}
		}
		return nil
	}
}

// octetsFor is the minimum octets holding v as unsigned (≥ 1).
func octetsFor(v uint64) int {
	n := 1
	for v >>= 8; v != 0; v >>= 8 {
		n++
	}
	return n
}

// WriteEnumerated writes the index (0-based) of an ENUMERATED with
// count root values (no extension marker).
func (w *APERWriter) WriteEnumerated(index, count int) error {
	if count <= 0 {
		return fmt.Errorf("%w: APER enumerated count %d", kernel.ErrMalformed, count)
	}
	return w.WriteConstrainedInt(int64(index), 0, int64(count-1))
}

// WriteLengthDeterminant writes the general length determinant for n
// (aligned; fragmentation form for n > 16383 announces whole 16K
// fragments and the caller writes that many octets before the next
// determinant — WriteOctetString does this for you).
func (w *APERWriter) WriteLengthDeterminant(n int) error {
	if n < 0 {
		return fmt.Errorf("%w: APER length %d", kernel.ErrMalformed, n)
	}
	if err := w.Align(); err != nil {
		return err
	}
	switch {
	case n < 128:
		return w.w.WriteBits(uint64(n), 8)
	case n <= 16383:
		return w.w.WriteBits(uint64(0x8000|n), 16)
	default:
		frags := n / 16384
		if frags > 63 {
			frags = 63
		}
		return w.w.WriteBits(uint64(0xc0|frags), 8)
	}
}

// writeConstrainedLength writes a SIZE length: constrained whole
// number when maxSize ≤ 65535, general determinant otherwise.
func (w *APERWriter) writeConstrainedLength(n, minSize, maxSize int) error {
	if maxSize <= 65535 {
		return w.WriteConstrainedInt(int64(n), int64(minSize), int64(maxSize))
	}
	return w.WriteLengthDeterminant(n)
}

// WriteOctetString writes an OCTET STRING. Size constraint
// convention matches PERWriter.WriteOctetString: fixed
// (minSize == maxSize), constrained (0 ≤ minSize < maxSize), or
// unconstrained (maxSize < 0, fragmentation supported).
func (w *APERWriter) WriteOctetString(b []byte, minSize, maxSize int) error {
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if len(b) < minSize || len(b) > maxSize {
			return fmt.Errorf("%w: APER octet string %d bytes outside SIZE(%d..%d)", kernel.ErrMalformed, len(b), minSize, maxSize)
		}
		if minSize == maxSize {
			if maxSize > 2 {
				if err := w.Align(); err != nil {
					return err
				}
			}
			return w.writeRawBytes(b)
		}
		if err := w.writeConstrainedLength(len(b), minSize, maxSize); err != nil {
			return err
		}
		if maxSize > 2 {
			if err := w.Align(); err != nil {
				return err
			}
		}
		return w.writeRawBytes(b)
	}
	// Unconstrained: general length determinant, fragmenting.
	rest := b
	for {
		if len(rest) <= 16383 {
			if err := w.WriteLengthDeterminant(len(rest)); err != nil {
				return err
			}
			return w.writeRawBytes(rest)
		}
		frags := len(rest) / 16384
		if frags > 63 {
			frags = 63
		}
		if err := w.WriteLengthDeterminant(frags * 16384); err != nil {
			return err
		}
		if err := w.writeRawBytes(rest[:frags*16384]); err != nil {
			return err
		}
		rest = rest[frags*16384:]
	}
}

func (w *APERWriter) writeRawBytes(b []byte) error {
	for _, c := range b {
		if err := w.w.WriteBits(uint64(c), 8); err != nil {
			return err
		}
	}
	return nil
}

// WriteUTF8String writes a UTF8String, which PER encodes like an
// OCTET STRING over the UTF-8 octets (size counts octets).
func (w *APERWriter) WriteUTF8String(s string, minSize, maxSize int) error {
	return w.WriteOctetString([]byte(s), minSize, maxSize)
}

// WriteBitString writes a BIT STRING of nbits bits taken MSB-first
// from b. Size constraint is in bits, same convention as
// WriteOctetString (maxSize < 0 unconstrained, fragmentation of the
// length determinant in units of 16K bits is not supported —
// unconstrained sizes above 16383 bits are rejected).
func (w *APERWriter) WriteBitString(b []byte, nbits, minSize, maxSize int) error {
	if nbits < 0 || nbits > 8*len(b) {
		return fmt.Errorf("%w: APER bit string %d bits from %d bytes", kernel.ErrMalformed, nbits, len(b))
	}
	writeBits := func() error {
		for i := 0; i < nbits; i++ {
			bit := uint64(b[i/8]>>uint(7-i%8)) & 1
			if err := w.w.WriteBits(bit, 1); err != nil {
				return err
			}
		}
		return nil
	}
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if nbits < minSize || nbits > maxSize {
			return fmt.Errorf("%w: APER bit string %d bits outside SIZE(%d..%d)", kernel.ErrMalformed, nbits, minSize, maxSize)
		}
		if minSize == maxSize {
			if maxSize > 16 {
				if err := w.Align(); err != nil {
					return err
				}
			}
			return writeBits()
		}
		if err := w.writeConstrainedLength(nbits, minSize, maxSize); err != nil {
			return err
		}
		if maxSize > 16 {
			if err := w.Align(); err != nil {
				return err
			}
		}
		return writeBits()
	}
	if nbits > 16383 {
		return fmt.Errorf("%w: APER unconstrained bit string %d bits needs fragmentation (unsupported)", kernel.ErrTooLarge, nbits)
	}
	if err := w.WriteLengthDeterminant(nbits); err != nil {
		return err
	}
	return writeBits()
}

// WriteIA5String writes an IA5String: 7 bits per character. Size
// constraint counts characters, same convention as WriteOctetString
// (unconstrained fragmentation unsupported). Contents are aligned
// when the size upper bound exceeds 2 characters (or unconstrained),
// mirroring the known-multiplier rule in this subset; with an upper
// bound ≤ 2 the characters follow the length bits unaligned.
func (w *APERWriter) WriteIA5String(s string, minSize, maxSize int) error {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return fmt.Errorf("%w: APER IA5 character %#02x", kernel.ErrMalformed, s[i])
		}
	}
	writeChars := func() error {
		for i := 0; i < len(s); i++ {
			if err := w.w.WriteBits(uint64(s[i]), 7); err != nil {
				return err
			}
		}
		return nil
	}
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if len(s) < minSize || len(s) > maxSize {
			return fmt.Errorf("%w: APER IA5 string %d chars outside SIZE(%d..%d)", kernel.ErrMalformed, len(s), minSize, maxSize)
		}
		if minSize == maxSize {
			if maxSize > 2 {
				if err := w.Align(); err != nil {
					return err
				}
			}
			return writeChars()
		}
		if err := w.writeConstrainedLength(len(s), minSize, maxSize); err != nil {
			return err
		}
		if maxSize > 2 {
			if err := w.Align(); err != nil {
				return err
			}
		}
		return writeChars()
	}
	if len(s) > 16383 {
		return fmt.Errorf("%w: APER unconstrained IA5 string %d chars needs fragmentation (unsupported)", kernel.ErrTooLarge, len(s))
	}
	if err := w.WriteLengthDeterminant(len(s)); err != nil {
		return err
	}
	return writeChars()
}

// WriteSemiConstrainedInt writes INTEGER (min..MAX): aligned octet
// count, then v-min as a non-negative binary integer.
func (w *APERWriter) WriteSemiConstrainedInt(v, min int64) error {
	if v < min {
		return fmt.Errorf("%w: APER value %d below %d", kernel.ErrMalformed, v, min)
	}
	offset := uint64(v - min)
	nOctets := octetsFor(offset)
	if err := w.Align(); err != nil {
		return err
	}
	if err := w.w.WriteBits(uint64(nOctets), 8); err != nil {
		return err
	}
	for i := nOctets - 1; i >= 0; i-- {
		if err := w.w.WriteBits(offset>>uint(8*i), 8); err != nil {
			return err
		}
	}
	return nil
}

// WriteUnconstrainedInt writes an unconstrained INTEGER: aligned
// octet count, then the minimal two's-complement octets.
func (w *APERWriter) WriteUnconstrainedInt(v *big.Int) error {
	if v == nil {
		return fmt.Errorf("%w: APER nil integer", kernel.ErrMalformed)
	}
	content := integerBytes(v)
	if len(content) > 255 {
		return fmt.Errorf("%w: APER integer needs %d octets", kernel.ErrTooLarge, len(content))
	}
	if err := w.Align(); err != nil {
		return err
	}
	if err := w.w.WriteBits(uint64(len(content)), 8); err != nil {
		return err
	}
	return w.writeRawBytes(content)
}

// APERReader reads aligned PER bits, MSB first.
type APERReader struct {
	r PERReader
}

// NewAPERReader returns a reader over b.
func NewAPERReader(b []byte) *APERReader { return &APERReader{r: PERReader{b: b}} }

// RemainingBits is the number of unread bits.
func (r *APERReader) RemainingBits() int { return r.r.RemainingBits() }

// Align skips padding bits to the next octet boundary, verifying
// they are zero.
func (r *APERReader) Align() error {
	if rem := r.r.pos % 8; rem != 0 {
		pad, err := r.r.ReadBits(8 - rem)
		if err != nil {
			return err
		}
		if pad != 0 {
			return fmt.Errorf("%w: APER non-zero alignment padding", kernel.ErrMalformed)
		}
	}
	return nil
}

// ReadBits reads n bits (n ≤ 32) unaligned.
func (r *APERReader) ReadBits(n int) (uint64, error) { return r.r.ReadBits(n) }

// ReadBool reads a BOOLEAN.
func (r *APERReader) ReadBool() (bool, error) { return r.r.ReadBool() }

// ReadConstrainedInt reads a constrained whole number in [min, max].
func (r *APERReader) ReadConstrainedInt(min, max int64) (int64, error) {
	if max < min {
		return 0, fmt.Errorf("%w: APER constraint min %d > max %d", kernel.ErrMalformed, min, max)
	}
	rangeSize := max - min + 1
	if rangeSize < 0 {
		return 0, fmt.Errorf("%w: APER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
	}
	var offset uint64
	switch {
	case rangeSize == 1:
		return min, nil
	case rangeSize <= 256:
		v, err := r.r.ReadBits(constrainedBits(rangeSize))
		if err != nil {
			return 0, err
		}
		offset = v
	case rangeSize <= 65536:
		if err := r.Align(); err != nil {
			return 0, err
		}
		v, err := r.r.ReadBits(16)
		if err != nil {
			return 0, err
		}
		offset = v
	default:
		if rangeSize > 1<<32 {
			return 0, fmt.Errorf("%w: APER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
		}
		if err := r.Align(); err != nil {
			return 0, err
		}
		nOctets, err := r.r.ReadBits(8)
		if err != nil {
			return 0, err
		}
		if nOctets == 0 || nOctets > 4 {
			return 0, fmt.Errorf("%w: APER constrained int octet count %d", kernel.ErrMalformed, nOctets)
		}
		for i := uint64(0); i < nOctets; i++ {
			c, err := r.r.ReadBits(8)
			if err != nil {
				return 0, err
			}
			offset = offset<<8 | c
		}
	}
	if offset >= uint64(rangeSize) {
		return 0, fmt.Errorf("%w: APER offset %d outside %d..%d", kernel.ErrMalformed, offset, min, max)
	}
	return min + int64(offset), nil
}

// ReadEnumerated reads an ENUMERATED index among count root values.
func (r *APERReader) ReadEnumerated(count int) (int, error) {
	if count <= 0 {
		return 0, fmt.Errorf("%w: APER enumerated count %d", kernel.ErrMalformed, count)
	}
	v, err := r.ReadConstrainedInt(0, int64(count-1))
	return int(v), err
}

// ReadLengthDeterminant reads a general length determinant. A
// fragmentation determinant returns frags*16384 with fragmented
// true: that many content octets follow, then another determinant.
func (r *APERReader) ReadLengthDeterminant() (n int, fragmented bool, err error) {
	if err := r.Align(); err != nil {
		return 0, false, err
	}
	first, err := r.r.ReadBits(8)
	if err != nil {
		return 0, false, err
	}
	switch {
	case first&0x80 == 0:
		return int(first), false, nil
	case first&0xc0 == 0x80:
		second, err := r.r.ReadBits(8)
		if err != nil {
			return 0, false, err
		}
		return int(first&0x3f)<<8 | int(second), false, nil
	default:
		frags := int(first & 0x3f)
		if frags == 0 {
			return 0, false, fmt.Errorf("%w: APER fragmentation count 0", kernel.ErrMalformed)
		}
		return frags * 16384, true, nil
	}
}

func (r *APERReader) readConstrainedLength(minSize, maxSize int) (int, error) {
	if maxSize <= 65535 {
		v, err := r.ReadConstrainedInt(int64(minSize), int64(maxSize))
		return int(v), err
	}
	n, fragmented, err := r.ReadLengthDeterminant()
	if err != nil {
		return 0, err
	}
	if fragmented {
		return 0, fmt.Errorf("%w: APER fragmented constrained length unsupported", kernel.ErrMalformed)
	}
	if n < minSize || n > maxSize {
		return 0, fmt.Errorf("%w: APER length %d outside SIZE(%d..%d)", kernel.ErrMalformed, n, minSize, maxSize)
	}
	return n, nil
}

func (r *APERReader) readRawBytes(n int) ([]byte, error) {
	if n < 0 || n > r.r.RemainingBits()/8+1 {
		return nil, fmt.Errorf("%w: APER %d content octets exceed input", kernel.ErrMalformed, n)
	}
	out := make([]byte, n)
	for i := range out {
		c, err := r.r.ReadBits(8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(c)
	}
	return out, nil
}

// ReadOctetString reads an OCTET STRING with the same size
// constraint convention as WriteOctetString.
func (r *APERReader) ReadOctetString(minSize, maxSize int) ([]byte, error) {
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return nil, fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if minSize == maxSize {
			if maxSize > 2 {
				if err := r.Align(); err != nil {
					return nil, err
				}
			}
			return r.readRawBytes(maxSize)
		}
		n, err := r.readConstrainedLength(minSize, maxSize)
		if err != nil {
			return nil, err
		}
		if maxSize > 2 {
			if err := r.Align(); err != nil {
				return nil, err
			}
		}
		return r.readRawBytes(n)
	}
	var out []byte
	for {
		n, fragmented, err := r.ReadLengthDeterminant()
		if err != nil {
			return nil, err
		}
		chunk, err := r.readRawBytes(n)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		if !fragmented {
			if out == nil {
				out = []byte{}
			}
			return out, nil
		}
		if len(out) > DefaultMaxLength {
			return nil, fmt.Errorf("%w: APER octet string exceeds %d bytes", kernel.ErrTooLarge, DefaultMaxLength)
		}
	}
}

// ReadUTF8String reads a UTF8String (size counts octets).
func (r *APERReader) ReadUTF8String(minSize, maxSize int) (string, error) {
	b, err := r.ReadOctetString(minSize, maxSize)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ReadBitString reads a BIT STRING, returning the bits MSB-first in
// a byte slice (final byte zero-padded) and the bit count.
func (r *APERReader) ReadBitString(minSize, maxSize int) ([]byte, int, error) {
	var nbits int
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return nil, 0, fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if minSize == maxSize {
			nbits = maxSize
			if maxSize > 16 {
				if err := r.Align(); err != nil {
					return nil, 0, err
				}
			}
		} else {
			n, err := r.readConstrainedLength(minSize, maxSize)
			if err != nil {
				return nil, 0, err
			}
			nbits = n
			if maxSize > 16 {
				if err := r.Align(); err != nil {
					return nil, 0, err
				}
			}
		}
	} else {
		n, fragmented, err := r.ReadLengthDeterminant()
		if err != nil {
			return nil, 0, err
		}
		if fragmented {
			return nil, 0, fmt.Errorf("%w: APER fragmented bit string unsupported", kernel.ErrMalformed)
		}
		nbits = n
	}
	if nbits > r.r.RemainingBits() {
		return nil, 0, fmt.Errorf("%w: APER bit string %d bits exceeds input", kernel.ErrMalformed, nbits)
	}
	out := make([]byte, (nbits+7)/8)
	for i := 0; i < nbits; i++ {
		bit, err := r.r.ReadBits(1)
		if err != nil {
			return nil, 0, err
		}
		if bit != 0 {
			out[i/8] |= 1 << uint(7-i%8)
		}
	}
	return out, nbits, nil
}

// ReadIA5String reads an IA5String written by WriteIA5String.
func (r *APERReader) ReadIA5String(minSize, maxSize int) (string, error) {
	var n int
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return "", fmt.Errorf("%w: APER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if minSize == maxSize {
			n = maxSize
			if maxSize > 2 {
				if err := r.Align(); err != nil {
					return "", err
				}
			}
		} else {
			v, err := r.readConstrainedLength(minSize, maxSize)
			if err != nil {
				return "", err
			}
			n = v
			if maxSize > 2 {
				if err := r.Align(); err != nil {
					return "", err
				}
			}
		}
	} else {
		v, fragmented, err := r.ReadLengthDeterminant()
		if err != nil {
			return "", err
		}
		if fragmented {
			return "", fmt.Errorf("%w: APER fragmented IA5 string unsupported", kernel.ErrMalformed)
		}
		n = v
	}
	if n > r.r.RemainingBits()/7+1 {
		return "", fmt.Errorf("%w: APER IA5 string %d chars exceeds input", kernel.ErrMalformed, n)
	}
	out := make([]byte, n)
	for i := range out {
		c, err := r.r.ReadBits(7)
		if err != nil {
			return "", err
		}
		out[i] = byte(c)
	}
	return string(out), nil
}

// ReadSemiConstrainedInt reads INTEGER (min..MAX).
func (r *APERReader) ReadSemiConstrainedInt(min int64) (int64, error) {
	if err := r.Align(); err != nil {
		return 0, err
	}
	nOctets, err := r.r.ReadBits(8)
	if err != nil {
		return 0, err
	}
	if nOctets == 0 || nOctets > 8 {
		return 0, fmt.Errorf("%w: APER semi-constrained int octet count %d", kernel.ErrMalformed, nOctets)
	}
	var offset uint64
	for i := uint64(0); i < nOctets; i++ {
		c, err := r.r.ReadBits(8)
		if err != nil {
			return 0, err
		}
		offset = offset<<8 | c
	}
	limit := uint64(1<<63 - 1)
	if min >= 0 {
		limit -= uint64(min)
	} else {
		limit += uint64(-(min + 1)) + 1
	}
	if offset > limit {
		return 0, fmt.Errorf("%w: APER semi-constrained int overflow", kernel.ErrTooLarge)
	}
	return min + int64(offset), nil
}

// ReadUnconstrainedInt reads an unconstrained INTEGER.
func (r *APERReader) ReadUnconstrainedInt() (*big.Int, error) {
	if err := r.Align(); err != nil {
		return nil, err
	}
	nOctets, err := r.r.ReadBits(8)
	if err != nil {
		return nil, err
	}
	if nOctets == 0 {
		return nil, fmt.Errorf("%w: APER unconstrained int octet count 0", kernel.ErrMalformed)
	}
	content, err := r.readRawBytes(int(nOctets))
	if err != nil {
		return nil, err
	}
	v := new(big.Int).SetBytes(content)
	if content[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(content))))
	}
	return v, nil
}
