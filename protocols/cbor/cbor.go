// Package cbor is a CBOR (RFC 8949) subset codec: unsigned/negative
// integers, byte/text strings, arrays, maps (text keys decode to
// map[string]any, other hashable keys to map[any]any), tags,
// indefinite-length strings/arrays/maps on decode, bool, null,
// half/single/double floats, and a core-deterministic encoding mode
// (EncodeDeterministic: sorted map keys, shortest ints/floats,
// definite lengths). Honest limits: no bignums (tags 2/3 are carried
// as Tag values, not interpreted), no unassigned simple values,
// indefinite lengths are decode-only, and unhashable map keys
// (arrays/maps/byte strings) are rejected on decode. A COSE_Sign1 /
// COSE subset (Sign1 EdDSA/ES256, Encrypt0 AES-GCM, COSE_Key
// OKP/EC2) is in cose.go/cose_ext.go.
package cbor

import (
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this codec.
const Definition = `// tier: A; oracle: RFC 8949 Appendix A examples
protocol cbor {
  version "8949"
  bearer none
  security none
  framing self_describing
  map value -> codec.value
}
`

const maxDepth = 64

var _ = kernel.ErrMalformed // kernel anchor: malformed input maps to this code

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: cbor: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// Tag is a CBOR tagged item (major type 6). Tag content is carried
// generically; well-known tags (dates, bignums, …) are not
// interpreted.
type Tag struct {
	Number uint64
	Value  any
}

// Half is a float64 that Encode always emits as float16
// (round-to-nearest-even; overflow becomes ±Inf).
type Half float64

// Encode encodes v. Supported: nil, bool, all int/uint widths, float32/64,
// Half, string, []byte, []any, map[string]any, map[any]any, Tag.
func Encode(v any) ([]byte, error) {
	var buf []byte
	if err := encode(&buf, v, 0, false); err != nil {
		return nil, err
	}
	return buf, nil
}

// EncodeDeterministic encodes v in RFC 8949 §4.2.1 core deterministic
// form: definite lengths, shortest integer/float encodings (NaN as
// 0xf97e00), and map keys sorted bytewise by their encoded form.
func EncodeDeterministic(v any) ([]byte, error) {
	var buf []byte
	if err := encode(&buf, v, 0, true); err != nil {
		return nil, err
	}
	return buf, nil
}

// ValidateDeterministic reports whether b is exactly the core
// deterministic encoding of its value (rejects indefinite lengths,
// non-shortest ints/floats, unsorted or duplicate map keys, …).
func ValidateDeterministic(b []byte) error {
	v, err := Decode(b)
	if err != nil {
		return err
	}
	enc, err := EncodeDeterministic(v)
	if err != nil {
		return err
	}
	if len(enc) != len(b) {
		return malformed("not deterministic: re-encodes to %x", enc)
	}
	for i := range enc {
		if enc[i] != b[i] {
			return malformed("not deterministic: re-encodes to %x", enc)
		}
	}
	return nil
}

func head(buf *[]byte, major byte, arg uint64) {
	mt := major << 5
	switch {
	case arg < 24:
		*buf = append(*buf, mt|byte(arg))
	case arg <= 0xff:
		*buf = append(*buf, mt|24, byte(arg))
	case arg <= 0xffff:
		*buf = append(*buf, mt|25, byte(arg>>8), byte(arg))
	case arg <= 0xffffffff:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(arg))
		*buf = append(*buf, mt|26)
		*buf = append(*buf, b[:]...)
	default:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], arg)
		*buf = append(*buf, mt|27)
		*buf = append(*buf, b[:]...)
	}
}

func encode(buf *[]byte, v any, depth int, deterministic bool) error {
	if depth > maxDepth {
		return malformed("nesting too deep")
	}
	switch x := v.(type) {
	case nil:
		*buf = append(*buf, 0xf6)
	case bool:
		if x {
			*buf = append(*buf, 0xf5)
		} else {
			*buf = append(*buf, 0xf4)
		}
	case int:
		return encodeInt(buf, int64(x))
	case int8:
		return encodeInt(buf, int64(x))
	case int16:
		return encodeInt(buf, int64(x))
	case int32:
		return encodeInt(buf, int64(x))
	case int64:
		return encodeInt(buf, x)
	case uint:
		head(buf, 0, uint64(x))
	case uint8:
		head(buf, 0, uint64(x))
	case uint16:
		head(buf, 0, uint64(x))
	case uint32:
		head(buf, 0, uint64(x))
	case uint64:
		head(buf, 0, x)
	case Half:
		bits := Float16Bits(float64(x))
		*buf = append(*buf, 0xf9, byte(bits>>8), byte(bits))
	case float32:
		return encode(buf, float64(x), depth, deterministic)
	case float64:
		if deterministic {
			encodeFloatDeterministic(buf, x)
			return nil
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], math.Float64bits(x))
		*buf = append(*buf, 0xfb)
		*buf = append(*buf, b[:]...)
	case string:
		head(buf, 3, uint64(len(x)))
		*buf = append(*buf, x...)
	case []byte:
		if x == nil {
			*buf = append(*buf, 0xf6)
			return nil
		}
		head(buf, 2, uint64(len(x)))
		*buf = append(*buf, x...)
	case []any:
		head(buf, 4, uint64(len(x)))
		for _, e := range x {
			if err := encode(buf, e, depth+1, deterministic); err != nil {
				return err
			}
		}
	case Tag:
		head(buf, 6, x.Number)
		return encode(buf, x.Value, depth+1, deterministic)
	case map[string]any:
		entries := make([]mapEntry, 0, len(x))
		for k, val := range x {
			entries = append(entries, mapEntry{key: k, val: val})
		}
		return encodeMap(buf, entries, depth, deterministic, !deterministic)
	case map[any]any:
		entries := make([]mapEntry, 0, len(x))
		for k, val := range x {
			entries = append(entries, mapEntry{key: k, val: val})
		}
		return encodeMap(buf, entries, depth, deterministic, false)
	default:
		return malformed("unsupported type %T", v)
	}
	return nil
}

func encodeInt(buf *[]byte, x int64) error {
	if x >= 0 {
		head(buf, 0, uint64(x))
	} else {
		head(buf, 1, uint64(-1-x))
	}
	return nil
}

type mapEntry struct {
	key, val any
	keyBytes []byte
}

// encodeMap writes a map. Keys are pre-encoded so they can be sorted
// by encoded form (core deterministic ordering) and duplicate
// encodings detected. lexOrder keeps the historical plain Encode
// behaviour for map[string]any (lexicographic string sort).
func encodeMap(buf *[]byte, entries []mapEntry, depth int, deterministic, lexOrder bool) error {
	for i := range entries {
		var kb []byte
		if err := encode(&kb, entries[i].key, depth+1, deterministic); err != nil {
			return err
		}
		entries[i].keyBytes = kb
	}
	if lexOrder {
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].key.(string) < entries[j].key.(string)
		})
	} else {
		sort.Slice(entries, func(i, j int) bool {
			return string(entries[i].keyBytes) < string(entries[j].keyBytes)
		})
	}
	for i := 1; i < len(entries); i++ {
		if string(entries[i].keyBytes) == string(entries[i-1].keyBytes) {
			return malformed("duplicate map key encoding %x", entries[i].keyBytes)
		}
	}
	head(buf, 5, uint64(len(entries)))
	for _, e := range entries {
		*buf = append(*buf, e.keyBytes...)
		if err := encode(buf, e.val, depth+1, deterministic); err != nil {
			return err
		}
	}
	return nil
}

// encodeFloatDeterministic emits the shortest of half/single/double
// that round-trips exactly; NaN is canonical 0xf97e00.
func encodeFloatDeterministic(buf *[]byte, x float64) {
	if math.IsNaN(x) {
		*buf = append(*buf, 0xf9, 0x7e, 0x00)
		return
	}
	if bits := Float16Bits(x); Float16Value(bits) == x {
		*buf = append(*buf, 0xf9, byte(bits>>8), byte(bits))
		return
	}
	if f32 := float32(x); float64(f32) == x {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], math.Float32bits(f32))
		*buf = append(*buf, 0xfa)
		*buf = append(*buf, b[:]...)
		return
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], math.Float64bits(x))
	*buf = append(*buf, 0xfb)
	*buf = append(*buf, b[:]...)
}

type decoder struct {
	b   []byte
	pos int
}

// Decode decodes one CBOR item and rejects trailing bytes. Integers decode
// to uint64 (major 0) or int64 (major 1); floats to float64.
func Decode(b []byte) (any, error) {
	if len(b) == 0 {
		return nil, malformed("empty input")
	}
	d := &decoder{b: b}
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(b) {
		return nil, malformed("trailing %d bytes", len(b)-d.pos)
	}
	return v, nil
}

func (d *decoder) arg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		if d.pos+1 > len(d.b) {
			return 0, malformed("truncated argument")
		}
		v := uint64(d.b[d.pos])
		d.pos++
		return v, nil
	case ai == 25:
		if d.pos+2 > len(d.b) {
			return 0, malformed("truncated argument")
		}
		v := uint64(binary.BigEndian.Uint16(d.b[d.pos:]))
		d.pos += 2
		return v, nil
	case ai == 26:
		if d.pos+4 > len(d.b) {
			return 0, malformed("truncated argument")
		}
		v := uint64(binary.BigEndian.Uint32(d.b[d.pos:]))
		d.pos += 4
		return v, nil
	case ai == 27:
		if d.pos+8 > len(d.b) {
			return 0, malformed("truncated argument")
		}
		v := binary.BigEndian.Uint64(d.b[d.pos:])
		d.pos += 8
		return v, nil
	default:
		return 0, malformed("reserved additional info %d", ai)
	}
}

func (d *decoder) bytes(n uint64) ([]byte, error) {
	if n > uint64(len(d.b)-d.pos) {
		return nil, malformed("length %d exceeds input", n)
	}
	out := make([]byte, n)
	copy(out, d.b[d.pos:d.pos+int(n)])
	d.pos += int(n)
	return out, nil
}

func (d *decoder) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, malformed("nesting too deep")
	}
	if d.pos >= len(d.b) {
		return nil, malformed("unexpected end")
	}
	ib := d.b[d.pos]
	d.pos++
	major, ai := ib>>5, ib&0x1f
	switch major {
	case 0:
		n, err := d.arg(ai)
		return n, err
	case 1:
		n, err := d.arg(ai)
		if err != nil {
			return nil, err
		}
		if n > math.MaxInt64 {
			return nil, malformed("negative integer out of int64 range")
		}
		return int64(-1) - int64(n), nil
	case 2, 3:
		if ai == 31 {
			return d.indefiniteString(major, depth)
		}
		n, err := d.arg(ai)
		if err != nil {
			return nil, err
		}
		raw, err := d.bytes(n)
		if err != nil {
			return nil, err
		}
		if major == 2 {
			return raw, nil
		}
		if !utf8.Valid(raw) {
			return nil, malformed("invalid UTF-8 text string")
		}
		return string(raw), nil
	case 4:
		arr := []any{}
		if ai == 31 {
			for !d.atBreak() {
				e, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, e)
			}
			d.pos++ // consume break
			return arr, nil
		}
		n, err := d.arg(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(d.b)) {
			return nil, malformed("array length %d exceeds input", n)
		}
		for i := uint64(0); i < n; i++ {
			e, err := d.value(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, e)
		}
		return arr, nil
	case 5:
		type pair struct{ k, v any }
		var pairs []pair
		readPair := func() error {
			k, err := d.value(depth + 1)
			if err != nil {
				return err
			}
			if !hashableKey(k) {
				return malformed("unhashable map key (%T)", k)
			}
			v, err := d.value(depth + 1)
			if err != nil {
				return err
			}
			pairs = append(pairs, pair{k, v})
			return nil
		}
		if ai == 31 {
			for !d.atBreak() {
				if err := readPair(); err != nil {
					return nil, err
				}
			}
			d.pos++ // consume break
		} else {
			n, err := d.arg(ai)
			if err != nil {
				return nil, err
			}
			if n > uint64(len(d.b)) {
				return nil, malformed("map length %d exceeds input", n)
			}
			for i := uint64(0); i < n; i++ {
				if err := readPair(); err != nil {
					return nil, err
				}
			}
		}
		allText := true
		for _, pr := range pairs {
			if _, ok := pr.k.(string); !ok {
				allText = false
				break
			}
		}
		if allText {
			m := make(map[string]any, len(pairs))
			for _, pr := range pairs {
				m[pr.k.(string)] = pr.v
			}
			return m, nil
		}
		m := make(map[any]any, len(pairs))
		for _, pr := range pairs {
			m[pr.k] = pr.v
		}
		return m, nil
	case 6:
		if ai == 31 {
			return nil, malformed("indefinite-length tag")
		}
		n, err := d.arg(ai)
		if err != nil {
			return nil, err
		}
		v, err := d.value(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tag{Number: n, Value: v}, nil
	case 7:
		switch ai {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		case 25:
			if d.pos+2 > len(d.b) {
				return nil, malformed("truncated float16")
			}
			bits := binary.BigEndian.Uint16(d.b[d.pos:])
			d.pos += 2
			return float16(bits), nil
		case 26:
			if d.pos+4 > len(d.b) {
				return nil, malformed("truncated float32")
			}
			bits := binary.BigEndian.Uint32(d.b[d.pos:])
			d.pos += 4
			return float64(math.Float32frombits(bits)), nil
		case 27:
			if d.pos+8 > len(d.b) {
				return nil, malformed("truncated float64")
			}
			bits := binary.BigEndian.Uint64(d.b[d.pos:])
			d.pos += 8
			return math.Float64frombits(bits), nil
		case 31:
			return nil, malformed("unexpected break")
		default:
			return nil, malformed("unsupported simple value %d", ai)
		}
	default:
		return nil, malformed("unsupported major type %d", major)
	}
}

// atBreak reports whether the next byte is the break stop code.
// Truncated indefinite items surface as errors from value()/here:
// atBreak is false at end of input, so the caller's value() errors.
func (d *decoder) atBreak() bool {
	return d.pos < len(d.b) && d.b[d.pos] == 0xff
}

// indefiniteString reads chunks until break. Each chunk must be a
// definite-length string of the same major type.
func (d *decoder) indefiniteString(major byte, depth int) (any, error) {
	var raw []byte
	for !d.atBreak() {
		if d.pos >= len(d.b) {
			return nil, malformed("truncated indefinite-length string")
		}
		ib := d.b[d.pos]
		if ib>>5 != major || ib&0x1f == 31 {
			return nil, malformed("indefinite string chunk is not a definite string of major %d", major)
		}
		d.pos++
		n, err := d.arg(ib & 0x1f)
		if err != nil {
			return nil, err
		}
		chunk, err := d.bytes(n)
		if err != nil {
			return nil, err
		}
		raw = append(raw, chunk...)
	}
	d.pos++ // consume break
	if major == 2 {
		if raw == nil {
			raw = []byte{}
		}
		return raw, nil
	}
	if !utf8.Valid(raw) {
		return nil, malformed("invalid UTF-8 text string")
	}
	return string(raw), nil
}

func hashableKey(k any) bool {
	switch x := k.(type) {
	case nil, bool, uint64, int64, string, float64:
		return true
	case Tag:
		return hashableKey(x.Value)
	default:
		return false
	}
}

func float16(bits uint16) float64 {
	sign := 1.0
	if bits>>15 != 0 {
		sign = -1
	}
	exp := int(bits>>10) & 0x1f
	frac := float64(bits & 0x3ff)
	switch {
	case exp == 0:
		return sign * math.Ldexp(frac/1024, -14)
	case exp == 31:
		if frac == 0 {
			return sign * math.Inf(1)
		}
		return math.NaN()
	default:
		return sign * math.Ldexp(1+frac/1024, exp-15)
	}
}

// Float16Value converts IEEE 754 half-precision bits to float64.
func Float16Value(bits uint16) float64 { return float16(bits) }

// Float16Bits converts f to IEEE 754 half-precision bits with
// round-to-nearest-even. Overflow becomes ±Inf, tiny values become
// subnormal or zero, NaN becomes the canonical quiet NaN 0x7e00.
func Float16Bits(f float64) uint16 {
	bits := math.Float64bits(f)
	sign := uint16(bits>>63) << 15
	exp := int(bits>>52)&0x7ff - 1023
	frac := bits & (1<<52 - 1)
	switch {
	case exp == 1024: // Inf / NaN
		if frac != 0 {
			return sign | 0x7e00
		}
		return sign | 0x7c00
	case exp > 15:
		return sign | 0x7c00 // overflow to Inf
	case exp >= -14:
		// Normal half: round fraction from 52 to 10 bits.
		m := frac >> 42
		rem := frac & (1<<42 - 1)
		half := uint64(1) << 41
		if rem > half || (rem == half && m&1 == 1) {
			m++
			if m == 1<<10 { // carried into exponent
				m = 0
				exp++
				if exp > 15 {
					return sign | 0x7c00
				}
			}
		}
		return sign | uint16(exp+15)<<10 | uint16(m)
	default:
		// Subnormal half or zero: value = (1.frac) * 2^exp, in
		// units of 2^-24.
		if exp < -25 {
			return sign
		}
		m := (uint64(1)<<52 | frac) >> uint(-exp-14+42)
		shift := uint(-exp - 14 + 42)
		rem := (uint64(1)<<52 | frac) & ((uint64(1) << shift) - 1)
		half := uint64(1) << (shift - 1)
		if rem > half || (rem == half && m&1 == 1) {
			m++ // may carry to smallest normal (0x0400), which is correct
		}
		return sign | uint16(m)
	}
}
