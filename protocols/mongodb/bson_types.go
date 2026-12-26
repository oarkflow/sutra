package mongodb

import (
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// Regex is a BSON regular expression (type 0x0B). Options are stored
// alphabetically sorted on encode, per the BSON specification.
type Regex struct {
	Pattern string
	Options string
}

func sortedRegexOptions(opts string) string {
	seen := map[byte]bool{}
	var out []byte
	for i := 0; i < len(opts); i++ {
		if !seen[opts[i]] {
			seen[opts[i]] = true
			out = append(out, opts[i])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return string(out)
}

// Decimal128 is a BSON decimal128 (type 0x13): IEEE 754-2008
// decimal128 in BID encoding, stored as the raw high/low 64-bit
// halves exactly as they appear on the wire (low half first).
//
// Layout (high half): sign bit, then either
//   - exponent (14 bits, bias 6176) + coefficient top bits (3 bits), or
//   - "11" + exponent (14 bits) + coefficient top bit (coefficient
//     top bits are 8|bit; non-canonical for values < 10^34 but decoded
//     for compatibility),
//
// then the low 46 bits of the 110-bit trailing significand; the low
// half holds the remaining 64 bits. The coefficient is the 113-bit
// integer (topBits << 110) | trailing, at most 34 decimal digits.
type Decimal128 struct {
	Hi uint64
	Lo uint64
}

const (
	decimal128Bias    = 6176
	decimal128MaxExp  = 6111
	decimal128MinExp  = -6176
	decimal128NaNHi   = 0x7c00000000000000
	decimal128InfHi   = 0x7800000000000000
	decimal128SignBit = 0x8000000000000000
)

var decimal128MaxCoeff, _ = new(big.Int).SetString("9999999999999999999999999999999999", 10) // 10^34-1

// ParseDecimal128 parses a decimal string ("123.45", "-1.2E+10",
// "NaN", "Infinity", "-Infinity") into a Decimal128, preserving the
// given scale (trailing zeros) when representable. It errors when the
// value needs more than 34 significant digits or an out-of-range
// exponent, rather than silently rounding.
func ParseDecimal128(s string) (Decimal128, error) {
	orig := s
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "nan", "+nan", "-nan":
		return Decimal128{Hi: decimal128NaNHi}, nil
	case "inf", "infinity", "+inf", "+infinity":
		return Decimal128{Hi: decimal128InfHi}, nil
	case "-inf", "-infinity":
		return Decimal128{Hi: decimal128InfHi | decimal128SignBit}, nil
	}
	neg := false
	if strings.HasPrefix(s, "+") {
		s = s[1:]
	} else if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	expPart := 0
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		e, err := strconv.Atoi(s[idx+1:])
		if err != nil {
			return Decimal128{}, fmt.Errorf("invalid decimal128 %q", orig)
		}
		expPart = e
		s = s[:idx]
	}
	intPart, fracPart := s, ""
	if idx := strings.Index(s, "."); idx >= 0 {
		intPart, fracPart = s[:idx], s[idx+1:]
	}
	digits := intPart + fracPart
	if digits == "" {
		return Decimal128{}, fmt.Errorf("invalid decimal128 %q", orig)
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return Decimal128{}, fmt.Errorf("invalid decimal128 %q", orig)
		}
	}
	exp := expPart - len(fracPart)
	// Strip leading zeros (does not change value or scale semantics
	// for the coefficient; exponent already accounts for fraction).
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		// Zero: keep the scale, clamped into the exponent range.
		if exp > decimal128MaxExp {
			exp = decimal128MaxExp
		}
		if exp < decimal128MinExp {
			exp = decimal128MinExp
		}
		return makeDecimal128(neg, big.NewInt(0), exp), nil
	}
	if len(digits) > 34 {
		return Decimal128{}, fmt.Errorf("decimal128 %q exceeds 34 significant digits", orig)
	}
	coeff, _ := new(big.Int).SetString(digits, 10)
	// Bring the exponent into range by scaling the coefficient.
	for exp > decimal128MaxExp {
		if len(digits) >= 34 {
			return Decimal128{}, fmt.Errorf("decimal128 %q exponent out of range", orig)
		}
		coeff.Mul(coeff, big.NewInt(10))
		digits += "0"
		exp--
	}
	for exp < decimal128MinExp {
		// Only possible losslessly when the coefficient ends in 0.
		q, r := new(big.Int).QuoRem(coeff, big.NewInt(10), new(big.Int))
		if r.Sign() != 0 {
			return Decimal128{}, fmt.Errorf("decimal128 %q exponent out of range", orig)
		}
		coeff = q
		exp++
	}
	if coeff.Cmp(decimal128MaxCoeff) > 0 {
		return Decimal128{}, fmt.Errorf("decimal128 %q exceeds 34 significant digits", orig)
	}
	return makeDecimal128(neg, coeff, exp), nil
}

func makeDecimal128(neg bool, coeff *big.Int, exp int) Decimal128 {
	top := new(big.Int).Rsh(coeff, 110).Uint64() // 0..7 for coeff < 10^34
	trailing := new(big.Int).And(coeff,
		new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 110), big.NewInt(1)))
	hi := uint64(exp+decimal128Bias)<<49 | top<<46 |
		new(big.Int).Rsh(trailing, 64).Uint64()
	if neg {
		hi |= decimal128SignBit
	}
	return Decimal128{Hi: hi, Lo: trailing.Uint64()}
}

// decodeDecimal128Parts splits the BID encoding into sign, coefficient,
// and exponent. kind is "finite", "inf", or "nan". A coefficient above
// 10^34-1 (non-canonical encoding) decodes as zero, per IEEE 754.
func (d Decimal128) decodeParts() (neg bool, coeff *big.Int, exp int, kind string) {
	neg = d.Hi&decimal128SignBit != 0
	hi := d.Hi &^ decimal128SignBit
	if hi&0x7c00000000000000 == 0x7c00000000000000 {
		return neg, nil, 0, "nan"
	}
	if hi&0x7800000000000000 == 0x7800000000000000 {
		return neg, nil, 0, "inf"
	}
	var biasedExp uint64
	var top uint64
	if hi&0x6000000000000000 == 0x6000000000000000 {
		biasedExp = (hi >> 47) & 0x3fff
		top = 8 | ((hi >> 46) & 1)
	} else {
		biasedExp = (hi >> 49) & 0x3fff
		top = (hi >> 46) & 0x7
	}
	exp = int(biasedExp) - decimal128Bias
	trailing := new(big.Int).Lsh(big.NewInt(int64(hi&0x3fffffffffff)), 64)
	trailing.Or(trailing, new(big.Int).SetUint64(d.Lo))
	coeff = new(big.Int).Lsh(new(big.Int).SetUint64(top), 110)
	coeff.Or(coeff, trailing)
	if coeff.Cmp(decimal128MaxCoeff) > 0 {
		coeff = big.NewInt(0)
	}
	return neg, coeff, exp, "finite"
}

// IsNaN reports whether d is NaN.
func (d Decimal128) IsNaN() bool {
	_, _, _, kind := d.decodeParts()
	return kind == "nan"
}

// IsInf reports whether d is infinite.
func (d Decimal128) IsInf() bool {
	_, _, _, kind := d.decodeParts()
	return kind == "inf"
}

// String returns the canonical decimal128 string form (the same
// notation rules as MongoDB's NumberDecimal toString: plain notation
// unless the exponent is positive or the adjusted exponent is < -6,
// in which case scientific notation with an explicit exponent sign).
func (d Decimal128) String() string {
	neg, coeff, exp, kind := d.decodeParts()
	switch kind {
	case "nan":
		return "NaN"
	case "inf":
		if neg {
			return "-Infinity"
		}
		return "Infinity"
	}
	digits := coeff.String()
	sign := ""
	if neg {
		sign = "-"
	}
	adjusted := exp + len(digits) - 1
	if exp <= 0 && adjusted >= -6 {
		// Plain notation.
		if exp == 0 {
			return sign + digits
		}
		point := len(digits) + exp
		if point > 0 {
			return sign + digits[:point] + "." + digits[point:]
		}
		return sign + "0." + strings.Repeat("0", -point) + digits
	}
	// Scientific notation.
	mantissa := digits[:1]
	if len(digits) > 1 {
		mantissa += "." + digits[1:]
	}
	expSign := "+"
	if adjusted < 0 {
		expSign = "-"
		adjusted = -adjusted
	}
	return fmt.Sprintf("%s%sE%s%d", sign, mantissa, expSign, adjusted)
}

// Float64 converts to float64 (lossy for large coefficients).
func (d Decimal128) Float64() float64 {
	neg, coeff, exp, kind := d.decodeParts()
	switch kind {
	case "nan":
		return math.NaN()
	case "inf":
		if neg {
			return math.Inf(-1)
		}
		return math.Inf(1)
	}
	f, _ := new(big.Float).SetInt(coeff).Float64()
	f *= math.Pow10(exp)
	if neg {
		f = -f
	}
	return f
}

// compareDecimal128 returns -1/0/1 by numeric value (NaN sorts below
// everything, matching BSON ordering where NaN < numbers... in fact
// BSON compares NaN as less than all other numbers).
func compareDecimal128(a, b Decimal128) int {
	an, ac, ae, ak := a.decodeParts()
	bn, bc, be, bk := b.decodeParts()
	rank := func(kind string, neg bool) int {
		switch kind {
		case "nan":
			return 0
		case "inf":
			if neg {
				return 1
			}
			return 4
		default:
			if neg {
				return 2
			}
			return 3
		}
	}
	// Zero is neither negative nor positive for ordering.
	if ak == "finite" && ac.Sign() == 0 {
		an = false
	}
	if bk == "finite" && bc.Sign() == 0 {
		bn = false
	}
	ra, rb := rank(ak, an), rank(bk, bn)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if ak != "finite" {
		return 0
	}
	// Compare coeff * 10^exp by scaling to a common exponent.
	cmp := 0
	switch {
	case ae == be:
		cmp = ac.Cmp(bc)
	case ae > be:
		scaled := new(big.Int).Mul(ac, pow10(ae-be))
		cmp = scaled.Cmp(bc)
	default:
		scaled := new(big.Int).Mul(bc, pow10(be-ae))
		cmp = ac.Cmp(scaled)
	}
	if an {
		return -cmp
	}
	return cmp
}

func pow10(n int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
}
