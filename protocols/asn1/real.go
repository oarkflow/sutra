package asn1

import (
	"fmt"
	"math"
	"math/big"

	"github.com/oarkflow/sutra/kernel"
)

// REAL (X.690 §8.5) base-2 subset, plus the APER extensibility
// machinery (X.691) in aper_ext.go and canonical XER in cxer.go.
//
// REAL content encoding implemented here:
//   - +0: empty content; -0: 0x43; +INF: 0x40; -INF: 0x41;
//     NaN (NOT-A-NUMBER): 0x42.
//   - Finite non-zero: binary encoding, first octet
//     1 S BB FFFFFF where S is the sign, BB the base (00 = base 2;
//     base 8/16 are decoded but never emitted), FFFFFF the scaling
//     factor (emitted 0). Then the exponent as a signed two's-
//     complement integer whose length (1, 2, 3, or long-form) is in
//     the low two bits of the first octet (00/01/10, or 11 followed
//     by a length octet), then the mantissa as an unsigned integer.
//     Value = sign × mantissa × 2^(exponent+scaling) for base 2.
//   - Canonical (DER) form emitted: base 2, scaling 0, mantissa odd
//     (no trailing zero bits), minimal exponent and mantissa octets.
//
// Honest subset: decimal (NR1/NR2/NR3, first octet 0x01/0x02/0x03)
// REAL content is rejected on decode, not interpreted. float64
// encode/decode is exact for values a float64 can hold; decoding a
// REAL whose magnitude overflows float64 yields ±Inf, and one too
// small yields ±0 — use DecodeRealValue for the exact
// mantissa/exponent form.

// TagReal is the universal REAL tag.
const TagReal = 9

// RealValue is the exact form of a finite REAL:
// Sign × Mantissa × 2^Exponent, Mantissa ≥ 0. Special values use
// the Kind field instead.
type RealValue struct {
	Kind     RealKind
	Negative bool
	Mantissa *big.Int // finite non-zero only
	Exponent int      // base-2 exponent (scaling folded in)
}

// RealKind distinguishes finite REALs from the special values.
type RealKind int

const (
	RealFinite RealKind = iota
	RealPlusInfinity
	RealMinusInfinity
	RealNaN
	RealMinusZero // finite zero with sign; Kind stays RealFinite for +0
)

// EncodeRealContent returns the canonical (DER) REAL content octets
// for f.
func EncodeRealContent(f float64) []byte {
	switch {
	case math.IsNaN(f):
		return []byte{0x42}
	case math.IsInf(f, 1):
		return []byte{0x40}
	case math.IsInf(f, -1):
		return []byte{0x41}
	case f == 0:
		if math.Signbit(f) {
			return []byte{0x43}
		}
		return []byte{}
	}
	frac, exp := math.Frexp(math.Abs(f)) // f = frac × 2^exp, frac ∈ [0.5,1)
	// Mantissa integer: frac × 2^53 is an integer for float64.
	mant := new(big.Int).SetUint64(uint64(frac * (1 << 53)))
	return encodeRealValue(&RealValue{
		Kind: RealFinite, Negative: f < 0,
		Mantissa: mant, Exponent: exp - 53,
	})
}

func encodeRealValue(v *RealValue) []byte {
	switch v.Kind {
	case RealPlusInfinity:
		return []byte{0x40}
	case RealMinusInfinity:
		return []byte{0x41}
	case RealNaN:
		return []byte{0x42}
	case RealMinusZero:
		return []byte{0x43}
	}
	if v.Mantissa == nil || v.Mantissa.Sign() == 0 {
		if v.Negative {
			return []byte{0x43}
		}
		return []byte{}
	}
	mant := new(big.Int).Set(v.Mantissa)
	exp := v.Exponent
	// Canonical: strip trailing zero bits from the mantissa.
	for mant.Bit(0) == 0 {
		mant.Rsh(mant, 1)
		exp++
	}
	expBytes := signedBytes(int64(exp))
	first := byte(0x80) // binary, base 2, scaling 0
	if v.Negative {
		first |= 0x40
	}
	var out []byte
	switch len(expBytes) {
	case 1:
		out = []byte{first}
	case 2:
		out = []byte{first | 0x01}
	case 3:
		out = []byte{first | 0x02}
	default:
		out = []byte{first | 0x03, byte(len(expBytes))}
	}
	out = append(out, expBytes...)
	return append(out, mant.Bytes()...)
}

// signedBytes is the minimal two's-complement encoding of v.
func signedBytes(v int64) []byte {
	return integerBytes(big.NewInt(v))
}

// EncodeRealValue returns canonical REAL content octets for v.
func EncodeRealValue(v *RealValue) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil REAL value", kernel.ErrMalformed)
	}
	if v.Kind == RealFinite && v.Mantissa != nil && v.Mantissa.Sign() < 0 {
		return nil, fmt.Errorf("%w: REAL mantissa negative (use Negative)", kernel.ErrMalformed)
	}
	return encodeRealValue(v), nil
}

// EncodeRealTLV returns a complete REAL TLV for f.
func EncodeRealTLV(f float64) ([]byte, error) {
	return EncodeTLV(&TLV{Tag: TagReal, Value: EncodeRealContent(f)})
}

// DecodeRealValue parses REAL content octets exactly (base 2/8/16
// binary forms and the special values; decimal forms rejected).
func DecodeRealValue(content []byte) (*RealValue, error) {
	if len(content) == 0 {
		return &RealValue{Kind: RealFinite, Mantissa: big.NewInt(0)}, nil
	}
	first := content[0]
	switch first {
	case 0x40:
		if len(content) != 1 {
			return nil, fmt.Errorf("%w: REAL PLUS-INFINITY with extra octets", kernel.ErrMalformed)
		}
		return &RealValue{Kind: RealPlusInfinity}, nil
	case 0x41:
		if len(content) != 1 {
			return nil, fmt.Errorf("%w: REAL MINUS-INFINITY with extra octets", kernel.ErrMalformed)
		}
		return &RealValue{Kind: RealMinusInfinity}, nil
	case 0x42:
		if len(content) != 1 {
			return nil, fmt.Errorf("%w: REAL NOT-A-NUMBER with extra octets", kernel.ErrMalformed)
		}
		return &RealValue{Kind: RealNaN}, nil
	case 0x43:
		if len(content) != 1 {
			return nil, fmt.Errorf("%w: REAL minus zero with extra octets", kernel.ErrMalformed)
		}
		return &RealValue{Kind: RealMinusZero, Negative: true, Mantissa: big.NewInt(0)}, nil
	}
	if first&0x80 == 0 {
		return nil, fmt.Errorf("%w: REAL decimal encoding (first octet %#02x) unsupported in this subset",
			kernel.ErrMalformed, first)
	}
	negative := first&0x40 != 0
	baseBits := 1 // base 2
	switch (first >> 4) & 0x3 {
	case 0:
		baseBits = 1
	case 1:
		baseBits = 3 // base 8
	case 2:
		baseBits = 4 // base 16
	default:
		return nil, fmt.Errorf("%w: REAL reserved base bits", kernel.ErrMalformed)
	}
	scaling := int((first >> 2) & 0x3)
	off := 1
	var expLen int
	switch first & 0x3 {
	case 0:
		expLen = 1
	case 1:
		expLen = 2
	case 2:
		expLen = 3
	case 3:
		if len(content) < 2 {
			return nil, fmt.Errorf("%w: REAL truncated exponent length", kernel.ErrMalformed)
		}
		expLen = int(content[1])
		off = 2
		if expLen == 0 {
			return nil, fmt.Errorf("%w: REAL exponent length 0", kernel.ErrMalformed)
		}
	}
	if len(content) < off+expLen+1 {
		return nil, fmt.Errorf("%w: REAL content truncated (no mantissa)", kernel.ErrMalformed)
	}
	exp := int64(0)
	for _, c := range content[off : off+expLen] {
		exp = exp<<8 | int64(c)
	}
	if content[off]&0x80 != 0 {
		exp -= 1 << uint(8*expLen)
	}
	mant := new(big.Int).SetBytes(content[off+expLen:])
	if mant.Sign() == 0 {
		return nil, fmt.Errorf("%w: REAL binary encoding with zero mantissa", kernel.ErrMalformed)
	}
	// value = mant × base^exp × 2^scaling
	return &RealValue{
		Kind: RealFinite, Negative: negative, Mantissa: mant,
		Exponent: int(exp)*baseBits + scaling,
	}, nil
}

// DecodeRealContent parses REAL content octets to float64 (see the
// file header for overflow/underflow behaviour).
func DecodeRealContent(content []byte) (float64, error) {
	v, err := DecodeRealValue(content)
	if err != nil {
		return 0, err
	}
	return v.Float64(), nil
}

// Float64 converts v to float64.
func (v *RealValue) Float64() float64 {
	switch v.Kind {
	case RealPlusInfinity:
		return math.Inf(1)
	case RealMinusInfinity:
		return math.Inf(-1)
	case RealNaN:
		return math.NaN()
	case RealMinusZero:
		return math.Copysign(0, -1)
	}
	if v.Mantissa == nil || v.Mantissa.Sign() == 0 {
		if v.Negative {
			return math.Copysign(0, -1)
		}
		return 0
	}
	// big.Float with enough precision for float64 rounding.
	bf := new(big.Float).SetPrec(64).SetInt(v.Mantissa)
	bf.SetMantExp(bf, v.Exponent)
	f, _ := bf.Float64()
	if v.Negative {
		f = -f
	}
	return f
}

// canonicalRealContent re-encodes REAL content canonically (DER).
func canonicalRealContent(content []byte) ([]byte, error) {
	v, err := DecodeRealValue(content)
	if err != nil {
		return nil, err
	}
	return encodeRealValue(v), nil
}
