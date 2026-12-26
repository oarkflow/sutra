package asn1

import (
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// PER unaligned (UPER, X.691) subset: BOOLEAN, constrained whole
// numbers, ENUMERATED, and OCTET STRING (fixed / size-constrained /
// unconstrained up to the 16K fragmentation threshold).
//
// Honest subset: no octet alignment anywhere (aligned PER is in
// per_aligned.go), no semi-constrained/unconstrained INTEGER, no
// length fragmentation
// above 16383 octets, no SEQUENCE/CHOICE/SEQUENCE OF framing, no
// extensibility markers or REAL in the unaligned subset (aligned
// PER has both: per_aligned.go/aper_ext.go), no character string
// types. The
// caller supplies the schema constraints (min/max, enumeration size,
// string size) exactly as a PER schema would.
//
// Constrained whole number encoding follows X.691 §11.5: range 1 →
// zero bits; range ≤ 256 → minimum bits; 256 < range ≤ 65536 →
// 16 bits. Ranges above 65536 are rejected by this subset.

// PERWriter accumulates unaligned PER bits, MSB first.
type PERWriter struct {
	buf  []byte
	nbit int // bits written into the last byte (0..7); 0 = byte-aligned
}

// NewPERWriter returns an empty writer.
func NewPERWriter() *PERWriter { return &PERWriter{} }

// BitLen is the number of bits written so far.
func (w *PERWriter) BitLen() int {
	if len(w.buf) == 0 {
		return 0
	}
	if w.nbit == 0 {
		return 8 * len(w.buf)
	}
	return 8*(len(w.buf)-1) + w.nbit
}

// Bytes returns the encoded bytes, final byte zero-padded.
func (w *PERWriter) Bytes() []byte {
	return append([]byte(nil), w.buf...)
}

// WriteBits writes the low n bits of v (n ≤ 32), MSB first.
func (w *PERWriter) WriteBits(v uint64, n int) error {
	if n < 0 || n > 32 {
		return fmt.Errorf("%w: WriteBits n=%d", kernel.ErrMalformed, n)
	}
	for i := n - 1; i >= 0; i-- {
		bit := byte(v>>uint(i)) & 1
		if w.nbit == 0 {
			w.buf = append(w.buf, 0)
		}
		if bit != 0 {
			w.buf[len(w.buf)-1] |= 1 << uint(7-w.nbit)
		}
		w.nbit = (w.nbit + 1) % 8
	}
	return nil
}

// WriteBool writes a BOOLEAN (one bit).
func (w *PERWriter) WriteBool(v bool) error {
	if v {
		return w.WriteBits(1, 1)
	}
	return w.WriteBits(0, 1)
}

// constrainedBits is the bit width for a range, or -1 if unsupported.
func constrainedBits(rangeSize int64) int {
	switch {
	case rangeSize <= 0:
		return -1
	case rangeSize == 1:
		return 0
	case rangeSize <= 256:
		bits := 0
		for (int64(1) << uint(bits)) < rangeSize {
			bits++
		}
		return bits
	case rangeSize <= 65536:
		return 16
	default:
		return -1
	}
}

// WriteConstrainedInt writes v ∈ [min, max] as a constrained whole
// number.
func (w *PERWriter) WriteConstrainedInt(v, min, max int64) error {
	if max < min {
		return fmt.Errorf("%w: PER constraint min %d > max %d", kernel.ErrMalformed, min, max)
	}
	if v < min || v > max {
		return fmt.Errorf("%w: PER value %d outside %d..%d", kernel.ErrMalformed, v, min, max)
	}
	bits := constrainedBits(max - min + 1)
	if bits < 0 {
		return fmt.Errorf("%w: PER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
	}
	return w.WriteBits(uint64(v-min), bits)
}

// WriteEnumerated writes the index (0-based) of an ENUMERATED with
// count values (root enumeration, no extension marker).
func (w *PERWriter) WriteEnumerated(index, count int) error {
	if count <= 0 {
		return fmt.Errorf("%w: PER enumerated count %d", kernel.ErrMalformed, count)
	}
	return w.WriteConstrainedInt(int64(index), 0, int64(count-1))
}

// WriteOctetString writes an OCTET STRING. Size constraint:
// minSize == maxSize → fixed, no length determinant;
// 0 ≤ minSize < maxSize → length as constrained whole number;
// maxSize < 0 → unconstrained general length determinant
// (length ≤ 16383 in this subset).
func (w *PERWriter) WriteOctetString(b []byte, minSize, maxSize int) error {
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return fmt.Errorf("%w: PER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if len(b) < minSize || len(b) > maxSize {
			return fmt.Errorf("%w: PER octet string %d bytes outside SIZE(%d..%d)", kernel.ErrMalformed, len(b), minSize, maxSize)
		}
		if minSize != maxSize {
			if err := w.WriteConstrainedInt(int64(len(b)), int64(minSize), int64(maxSize)); err != nil {
				return err
			}
		}
	} else {
		if err := w.writeLengthDeterminant(len(b)); err != nil {
			return err
		}
	}
	for _, c := range b {
		if err := w.WriteBits(uint64(c), 8); err != nil {
			return err
		}
	}
	return nil
}

// writeLengthDeterminant is the X.691 general length determinant
// (unaligned: the determinant octets are written as plain bits).
func (w *PERWriter) writeLengthDeterminant(n int) error {
	switch {
	case n < 128:
		return w.WriteBits(uint64(n), 8)
	case n <= 16383:
		return w.WriteBits(uint64(0x8000|n), 16)
	default:
		return fmt.Errorf("%w: PER length %d needs fragmentation (unsupported)", kernel.ErrTooLarge, n)
	}
}

// PERReader reads unaligned PER bits, MSB first.
type PERReader struct {
	b   []byte
	pos int // bit position
}

// NewPERReader returns a reader over b.
func NewPERReader(b []byte) *PERReader { return &PERReader{b: b} }

// RemainingBits is the number of unread bits (including final-byte
// padding, which the caller may verify is zero via ReadBits).
func (r *PERReader) RemainingBits() int { return 8*len(r.b) - r.pos }

// ReadBits reads n bits (n ≤ 32) as an unsigned value.
func (r *PERReader) ReadBits(n int) (uint64, error) {
	if n < 0 || n > 32 {
		return 0, fmt.Errorf("%w: ReadBits n=%d", kernel.ErrMalformed, n)
	}
	if r.pos+n > 8*len(r.b) {
		return 0, fmt.Errorf("%w: truncated PER (%d bits wanted, %d left)", kernel.ErrMalformed, n, r.RemainingBits())
	}
	var v uint64
	for i := 0; i < n; i++ {
		bit := (r.b[r.pos/8] >> uint(7-r.pos%8)) & 1
		v = v<<1 | uint64(bit)
		r.pos++
	}
	return v, nil
}

// ReadBool reads a BOOLEAN.
func (r *PERReader) ReadBool() (bool, error) {
	v, err := r.ReadBits(1)
	return v != 0, err
}

// ReadConstrainedInt reads a constrained whole number in [min, max].
// An encoded offset outside the range is an error.
func (r *PERReader) ReadConstrainedInt(min, max int64) (int64, error) {
	if max < min {
		return 0, fmt.Errorf("%w: PER constraint min %d > max %d", kernel.ErrMalformed, min, max)
	}
	bits := constrainedBits(max - min + 1)
	if bits < 0 {
		return 0, fmt.Errorf("%w: PER range %d..%d too large for subset", kernel.ErrTooLarge, min, max)
	}
	off, err := r.ReadBits(bits)
	if err != nil {
		return 0, err
	}
	if int64(off) > max-min {
		return 0, fmt.Errorf("%w: PER offset %d outside %d..%d", kernel.ErrMalformed, off, min, max)
	}
	return min + int64(off), nil
}

// ReadEnumerated reads an ENUMERATED index among count values.
func (r *PERReader) ReadEnumerated(count int) (int, error) {
	if count <= 0 {
		return 0, fmt.Errorf("%w: PER enumerated count %d", kernel.ErrMalformed, count)
	}
	v, err := r.ReadConstrainedInt(0, int64(count-1))
	return int(v), err
}

// ReadOctetString reads an OCTET STRING with the same size
// constraint convention as WriteOctetString.
func (r *PERReader) ReadOctetString(minSize, maxSize int) ([]byte, error) {
	var n int
	if maxSize >= 0 {
		if minSize < 0 || maxSize < minSize {
			return nil, fmt.Errorf("%w: PER size constraint %d..%d", kernel.ErrMalformed, minSize, maxSize)
		}
		if minSize == maxSize {
			n = minSize
		} else {
			v, err := r.ReadConstrainedInt(int64(minSize), int64(maxSize))
			if err != nil {
				return nil, err
			}
			n = int(v)
		}
	} else {
		v, err := r.readLengthDeterminant()
		if err != nil {
			return nil, err
		}
		n = v
	}
	out := make([]byte, n)
	for i := range out {
		c, err := r.ReadBits(8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(c)
	}
	return out, nil
}

func (r *PERReader) readLengthDeterminant() (int, error) {
	first, err := r.ReadBits(8)
	if err != nil {
		return 0, err
	}
	switch {
	case first&0x80 == 0:
		return int(first), nil
	case first&0xc0 == 0x80:
		second, err := r.ReadBits(8)
		if err != nil {
			return 0, err
		}
		return int(first&0x3f)<<8 | int(second), nil
	default:
		return 0, fmt.Errorf("%w: PER fragmented length unsupported", kernel.ErrMalformed)
	}
}
