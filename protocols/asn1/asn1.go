// Package asn1 implements ASN.1 BER TLV encoding/decoding: tag
// (including multi-byte high-tag-number form), short/long/indefinite
// length, constructed values, and INTEGER / OCTET STRING / OID /
// BOOLEAN / NULL / string helpers.
//
// Honest subset: BER here (decoding accepts non-minimal lengths and
// integers DER would reject; encoding emits definite, minimal
// lengths), DER canonicalization in der.go, unaligned-PER in per.go,
// aligned-PER in per_aligned.go, and basic XER in xer.go. No
// schema/compiler. REAL (real.go), APER extensibility
// (aper_ext.go) and canonical XER (cxer.go) are included.
package asn1

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: B; oracle: ITU-T X.690 BER, openssl asn1parse
protocol asn1 {
  version "BER X.690"
  bearer bytes
  security none
  framing tlv
  map tlv -> codec.decode
  map integer -> codec.decode
  map oid -> codec.decode
}
`

// Tag classes.
const (
	ClassUniversal   byte = 0
	ClassApplication byte = 1
	ClassContext     byte = 2
	ClassPrivate     byte = 3
)

// Universal tags used by the helpers.
const (
	TagBoolean         = 1
	TagInteger         = 2
	TagBitString       = 3
	TagOctetString     = 4
	TagNull            = 5
	TagOID             = 6
	TagUTF8String      = 12
	TagSequence        = 16
	TagSet             = 17
	TagPrintableString = 19
	TagIA5String       = 22
)

// Default limits.
const (
	DefaultMaxDepth  = 32
	DefaultMaxLength = 16 << 20
)

// Options configures decode limits. Zero values use defaults.
type Options struct {
	MaxDepth  int
	MaxLength int
}

func (o Options) maxDepth() int {
	if o.MaxDepth > 0 {
		return o.MaxDepth
	}
	return DefaultMaxDepth
}

func (o Options) maxLength() int {
	if o.MaxLength > 0 {
		return o.MaxLength
	}
	return DefaultMaxLength
}

// TLV is one BER value. On encode, if Children is non-nil the content
// is the concatenation of the encoded children and Constructed is
// forced; otherwise Value is the raw content octets. On decode,
// Children is populated for constructed values (best-effort: if the
// content does not parse as TLVs, Children stays nil and Value holds
// the raw content).
type TLV struct {
	Class       byte // 0 universal, 1 application, 2 context, 3 private
	Constructed bool
	Tag         int
	Value       []byte
	Children    []*TLV
}

// EncodeTLV serializes one TLV with definite minimal length.
func EncodeTLV(t *TLV) ([]byte, error) {
	if t == nil {
		return nil, fmt.Errorf("%w: nil TLV", kernel.ErrMalformed)
	}
	if t.Class > 3 || t.Tag < 0 {
		return nil, fmt.Errorf("%w: class %d tag %d", kernel.ErrMalformed, t.Class, t.Tag)
	}
	content := t.Value
	constructed := t.Constructed
	if t.Children != nil {
		constructed = true
		content = nil
		for _, c := range t.Children {
			b, err := EncodeTLV(c)
			if err != nil {
				return nil, err
			}
			content = append(content, b...)
		}
	}
	var out []byte
	first := t.Class << 6
	if constructed {
		first |= 0x20
	}
	if t.Tag < 31 {
		out = append(out, first|byte(t.Tag))
	} else {
		out = append(out, first|0x1f)
		// Base-128, most significant group first, high bit set except last.
		var groups []byte
		for n := t.Tag; n > 0; n >>= 7 {
			groups = append([]byte{byte(n & 0x7f)}, groups...)
		}
		for i := range groups {
			if i < len(groups)-1 {
				groups[i] |= 0x80
			}
		}
		out = append(out, groups...)
	}
	out = appendLength(out, len(content))
	out = append(out, content...)
	return out, nil
}

func appendLength(out []byte, n int) []byte {
	if n < 128 {
		return append(out, byte(n))
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n)
		n >>= 8
	}
	out = append(out, 0x80|byte(len(tmp)-i))
	return append(out, tmp[i:]...)
}

// DecodeTLV parses the first TLV in b, returning it and the rest.
func DecodeTLV(b []byte) (*TLV, []byte, error) {
	return DecodeTLVWithOptions(b, Options{})
}

// DecodeTLVWithOptions is DecodeTLV with custom limits.
func DecodeTLVWithOptions(b []byte, opts Options) (*TLV, []byte, error) {
	return decodeTLV(b, opts, 0)
}

func decodeTLV(b []byte, opts Options, depth int) (*TLV, []byte, error) {
	if depth > opts.maxDepth() {
		return nil, nil, fmt.Errorf("%w: nesting deeper than %d", kernel.ErrTooLarge, opts.maxDepth())
	}
	if len(b) < 2 {
		return nil, nil, fmt.Errorf("%w: TLV shorter than tag+length", kernel.ErrMalformed)
	}
	t := &TLV{Class: b[0] >> 6, Constructed: b[0]&0x20 != 0}
	off := 1
	if tag := int(b[0] & 0x1f); tag < 31 {
		t.Tag = tag
	} else {
		// High-tag-number form: base-128 until high bit clear.
		tag := 0
		for {
			if off >= len(b) {
				return nil, nil, fmt.Errorf("%w: truncated high tag number", kernel.ErrMalformed)
			}
			c := b[off]
			off++
			if tag > (1 << 28) {
				return nil, nil, fmt.Errorf("%w: tag number overflow", kernel.ErrMalformed)
			}
			tag = tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		t.Tag = tag
	}
	if off >= len(b) {
		return nil, nil, fmt.Errorf("%w: missing length", kernel.ErrMalformed)
	}
	lengthByte := b[off]
	off++
	var content []byte
	var rest []byte
	switch {
	case lengthByte < 0x80:
		length := int(lengthByte)
		if len(b)-off < length {
			return nil, nil, fmt.Errorf("%w: content truncated: %d of %d", kernel.ErrMalformed, len(b)-off, length)
		}
		content, rest = b[off:off+length], b[off+length:]
	case lengthByte == 0x80:
		// Indefinite length: constructed only, ends at EOC (00 00).
		if !t.Constructed {
			return nil, nil, fmt.Errorf("%w: indefinite length on primitive", kernel.ErrMalformed)
		}
		children, r, err := decodeChildrenUntilEOC(b[off:], opts, depth)
		if err != nil {
			return nil, nil, err
		}
		t.Children = children
		rest = r
		// Reconstruct raw content for Value.
		for _, c := range children {
			enc, err := EncodeTLV(c)
			if err != nil {
				return nil, nil, err
			}
			t.Value = append(t.Value, enc...)
		}
		return t, rest, nil
	default:
		n := int(lengthByte & 0x7f)
		if n > 4 {
			return nil, nil, fmt.Errorf("%w: length uses %d octets", kernel.ErrMalformed, n)
		}
		if len(b)-off < n {
			return nil, nil, fmt.Errorf("%w: truncated long length", kernel.ErrMalformed)
		}
		length := 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(b[off+i])
		}
		off += n
		if length > opts.maxLength() {
			return nil, nil, fmt.Errorf("%w: content length %d", kernel.ErrTooLarge, length)
		}
		if len(b)-off < length {
			return nil, nil, fmt.Errorf("%w: content truncated: %d of %d", kernel.ErrMalformed, len(b)-off, length)
		}
		content, rest = b[off:off+length], b[off+length:]
	}
	t.Value = append([]byte(nil), content...)
	if t.Constructed {
		if children, err := decodeAll(content, opts, depth+1); err == nil {
			t.Children = children
		}
	}
	return t, rest, nil
}

func decodeChildrenUntilEOC(b []byte, opts Options, depth int) ([]*TLV, []byte, error) {
	var children []*TLV
	for {
		if len(b) < 2 {
			return nil, nil, fmt.Errorf("%w: indefinite length without EOC", kernel.ErrMalformed)
		}
		if b[0] == 0 && b[1] == 0 {
			return children, b[2:], nil
		}
		child, rest, err := decodeTLV(b, opts, depth+1)
		if err != nil {
			return nil, nil, err
		}
		children = append(children, child)
		b = rest
	}
}

func decodeAll(b []byte, opts Options, depth int) ([]*TLV, error) {
	var out []*TLV
	for len(b) > 0 {
		t, rest, err := decodeTLV(b, opts, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		b = rest
	}
	return out, nil
}

// DecodeAll parses b as a sequence of TLVs consuming all input.
func DecodeAll(b []byte) ([]*TLV, error) {
	return decodeAll(b, Options{}, 0)
}

// Encode is an alias for EncodeTLV.
func Encode(t *TLV) ([]byte, error) { return EncodeTLV(t) }

// Decode parses exactly one TLV consuming all of b.
func Decode(b []byte) (*TLV, error) {
	t, rest, err := DecodeTLV(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes", kernel.ErrMalformed, len(rest))
	}
	return t, nil
}

// --- Typed helpers (each returns a complete encoded TLV) ---

// EncodeInteger encodes an int64 as a universal INTEGER.
func EncodeInteger(v int64) []byte {
	b, _ := EncodeTLV(&TLV{Tag: TagInteger, Value: integerBytes(big.NewInt(v))})
	return b
}

// EncodeBigInteger encodes an arbitrary-precision INTEGER.
func EncodeBigInteger(v *big.Int) []byte {
	b, _ := EncodeTLV(&TLV{Tag: TagInteger, Value: integerBytes(v)})
	return b
}

func integerBytes(v *big.Int) []byte {
	if v.Sign() == 0 {
		return []byte{0}
	}
	if v.Sign() > 0 {
		b := v.Bytes()
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return b
	}
	// Two's complement: smallest n bytes with -2^(8n-1) <= v < 0.
	for n := 1; ; n++ {
		low := new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), uint(8*n-1)))
		if v.Cmp(low) < 0 {
			continue
		}
		u := new(big.Int).Add(v, new(big.Int).Lsh(big.NewInt(1), uint(8*n)))
		ub := u.Bytes()
		b := make([]byte, n)
		copy(b[n-len(ub):], ub)
		return b
	}
}

// DecodeInteger reads an INTEGER TLV (or raw content if t is nil-tagged
// content) as int64; use DecodeBigInteger for large values.
func DecodeInteger(t *TLV) (int64, error) {
	bi, err := DecodeBigInteger(t)
	if err != nil {
		return 0, err
	}
	if !bi.IsInt64() {
		return 0, fmt.Errorf("%w: integer out of int64 range", kernel.ErrTooLarge)
	}
	return bi.Int64(), nil
}

// DecodeBigInteger reads an INTEGER TLV as *big.Int.
func DecodeBigInteger(t *TLV) (*big.Int, error) {
	if t == nil || t.Class != ClassUniversal || t.Tag != TagInteger || t.Constructed {
		return nil, fmt.Errorf("%w: not an INTEGER", kernel.ErrMalformed)
	}
	if len(t.Value) == 0 {
		return nil, fmt.Errorf("%w: empty INTEGER content", kernel.ErrMalformed)
	}
	v := new(big.Int).SetBytes(t.Value)
	if t.Value[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(t.Value))))
	}
	return v, nil
}

// EncodeOctetString encodes a universal OCTET STRING.
func EncodeOctetString(v []byte) []byte {
	b, _ := EncodeTLV(&TLV{Tag: TagOctetString, Value: v})
	return b
}

// EncodeBoolean encodes a universal BOOLEAN (DER-style 0xFF for true).
func EncodeBoolean(v bool) []byte {
	c := byte(0)
	if v {
		c = 0xff
	}
	b, _ := EncodeTLV(&TLV{Tag: TagBoolean, Value: []byte{c}})
	return b
}

// EncodeNull encodes a universal NULL.
func EncodeNull() []byte {
	b, _ := EncodeTLV(&TLV{Tag: TagNull})
	return b
}

// EncodeUTF8String encodes a universal UTF8String.
func EncodeUTF8String(s string) []byte {
	b, _ := EncodeTLV(&TLV{Tag: TagUTF8String, Value: []byte(s)})
	return b
}

// EncodeSequence encodes children as a universal SEQUENCE.
func EncodeSequence(children ...*TLV) ([]byte, error) {
	return EncodeTLV(&TLV{Tag: TagSequence, Constructed: true, Children: children})
}

// EncodeOID encodes a dotted OID like "1.2.840.113549.1.1.1".
func EncodeOID(dotted string) ([]byte, error) {
	parts := strings.Split(dotted, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("%w: OID %q needs at least two arcs", kernel.ErrMalformed, dotted)
	}
	arcs := make([]int64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseInt(p, 10, 63)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: OID arc %q", kernel.ErrMalformed, p)
		}
		arcs[i] = n
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, fmt.Errorf("%w: OID first arcs %d.%d", kernel.ErrMalformed, arcs[0], arcs[1])
	}
	content := encodeBase128(arcs[0]*40 + arcs[1])
	for _, arc := range arcs[2:] {
		content = append(content, encodeBase128(arc)...)
	}
	return EncodeTLV(&TLV{Tag: TagOID, Value: content})
}

func encodeBase128(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var groups []byte
	for v > 0 {
		groups = append([]byte{byte(v & 0x7f)}, groups...)
		v >>= 7
	}
	for i := range groups {
		if i < len(groups)-1 {
			groups[i] |= 0x80
		}
	}
	return groups
}

// DecodeOID reads an OID TLV back to dotted form.
func DecodeOID(t *TLV) (string, error) {
	if t == nil || t.Class != ClassUniversal || t.Tag != TagOID || t.Constructed {
		return "", fmt.Errorf("%w: not an OID", kernel.ErrMalformed)
	}
	if len(t.Value) == 0 {
		return "", fmt.Errorf("%w: empty OID content", kernel.ErrMalformed)
	}
	var arcs []int64
	i := 0
	for i < len(t.Value) {
		var v int64
		start := i
		for {
			if i >= len(t.Value) {
				return "", fmt.Errorf("%w: truncated OID arc", kernel.ErrMalformed)
			}
			c := t.Value[i]
			i++
			if v > (1 << 56) {
				return "", fmt.Errorf("%w: OID arc overflow", kernel.ErrMalformed)
			}
			v = v<<7 | int64(c&0x7f)
			if c&0x80 == 0 {
				break
			}
			_ = start
		}
		arcs = append(arcs, v)
	}
	first := arcs[0]
	var a, b int64
	switch {
	case first < 40:
		a, b = 0, first
	case first < 80:
		a, b = 1, first-40
	default:
		a, b = 2, first-80
	}
	parts := []string{strconv.FormatInt(a, 10), strconv.FormatInt(b, 10)}
	for _, arc := range arcs[1:] {
		parts = append(parts, strconv.FormatInt(arc, 10))
	}
	return strings.Join(parts, "."), nil
}
