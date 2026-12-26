package cbor

import (
	"bytes"
	"math"
	"reflect"
	"testing"
)

func TestTags(t *testing.T) {
	// RFC 8949 App. A: tag 0 date/time string, tag 1 epoch.
	v, err := Decode([]byte{0xc0, 0x74, '2', '0', '1', '3', '-', '0', '3', '-', '2', '1', 'T', '2', '0', ':', '0', '4', ':', '0', '0', 'Z'})
	if err != nil {
		t.Fatal(err)
	}
	if tag, ok := v.(Tag); !ok || tag.Number != 0 || tag.Value != "2013-03-21T20:04:00Z" {
		t.Errorf("tag0 %#v", v)
	}
	v, err = Decode([]byte{0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0})
	if err != nil || v.(Tag).Number != 1 || v.(Tag).Value != uint64(1363896240) {
		t.Errorf("tag1 %#v %v", v, err)
	}
	// Encode round-trip, incl. large tag number and nested tag.
	for _, in := range []any{
		Tag{Number: 32, Value: "https://example.com"},
		Tag{Number: 55799, Value: nil},
		Tag{Number: 2, Value: []byte{1, 0, 0}}, // bignum carried, not interpreted
		[]any{Tag{Number: 1, Value: uint64(5)}},
	} {
		enc, err := Encode(in)
		if err != nil {
			t.Fatalf("encode %#v: %v", in, err)
		}
		dec, err := Decode(enc)
		if err != nil || !reflect.DeepEqual(dec, in) {
			t.Errorf("round trip %#v -> %#v (%v)", in, dec, err)
		}
	}
	enc, _ := Encode(Tag{Number: 55799, Value: nil})
	if !bytes.Equal(enc, []byte{0xd9, 0xd9, 0xf7, 0xf6}) {
		t.Errorf("self-describe tag wire %x", enc)
	}
}

func TestIndefiniteLengths(t *testing.T) {
	cases := []struct {
		wire []byte
		want any
	}{
		{[]byte{0x5f, 0x42, 0x01, 0x02, 0x43, 0x03, 0x04, 0x05, 0xff}, []byte{1, 2, 3, 4, 5}},
		{[]byte{0x7f, 0x65, 's', 't', 'r', 'e', 'a', 0x64, 'm', 'i', 'n', 'g', 0xff}, "streaming"},
		{[]byte{0x9f, 0xff}, []any{}},
		{[]byte{0x9f, 0x01, 0x82, 0x02, 0x03, 0x9f, 0x04, 0x05, 0xff, 0xff},
			[]any{uint64(1), []any{uint64(2), uint64(3)}, []any{uint64(4), uint64(5)}}},
		{[]byte{0xbf, 0x61, 'a', 0x01, 0x61, 'b', 0x9f, 0x02, 0x03, 0xff, 0xff},
			map[string]any{"a": uint64(1), "b": []any{uint64(2), uint64(3)}}},
		{[]byte{0x5f, 0xff}, []byte{}},
		{[]byte{0x7f, 0xff}, ""},
	}
	for _, c := range cases {
		got, err := Decode(c.wire)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("Decode(%x) = %#v, %v; want %#v", c.wire, got, err, c.want)
		}
		// Re-encode is definite-length.
		enc, err := Encode(got)
		if err != nil || bytes.Contains(enc, []byte{0xff}) && len(enc) > 1 && enc[0]&0x1f == 31 {
			t.Errorf("re-encode %x %v", enc, err)
		}
	}
	for _, bad := range [][]byte{
		{0xff},                   // bare break
		{0x9f, 0x01},             // indefinite array, no break
		{0xbf, 0x61, 'a', 0xff},  // break where value expected
		{0x5f, 0x61, 'a', 0xff},  // text chunk in byte string
		{0x7f, 0x41, 0x00, 0xff}, // byte chunk in text string
		{0x5f, 0x5f, 0xff, 0xff}, // nested indefinite chunk
		{0xdf, 0x00},             // indefinite tag
		{0x1f, 0x00},             // indefinite unsigned
		{0xa1, 0x81, 0x01, 0x02}, // array map key (unhashable)
		{0xa1, 0x41, 0x01, 0x02}, // byte-string map key (unhashable)
	} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%x) succeeded", bad)
		}
	}
}

func TestHalfFloat(t *testing.T) {
	vectors := []struct {
		bits uint16
		want float64
	}{
		{0x0000, 0}, {0x3c00, 1}, {0x3e00, 1.5}, {0x7bff, 65504},
		{0x0001, 5.960464477539063e-08}, {0x0400, 6.103515625e-05},
		{0xc400, -4}, {0x3555, 0.333251953125},
	}
	for _, v := range vectors {
		if got := Float16Value(v.bits); got != v.want {
			t.Errorf("Float16Value(%#04x) = %v want %v", v.bits, got, v.want)
		}
		if got := Float16Bits(v.want); got != v.bits {
			t.Errorf("Float16Bits(%v) = %#04x want %#04x", v.want, got, v.bits)
		}
		dec, err := Decode([]byte{0xf9, byte(v.bits >> 8), byte(v.bits)})
		if err != nil || dec != v.want {
			t.Errorf("decode half %#04x = %v %v", v.bits, dec, err)
		}
	}
	if !math.IsInf(Float16Value(0x7c00), 1) || !math.IsNaN(Float16Value(0x7e00)) {
		t.Error("inf/nan half decode")
	}
	if Float16Bits(math.Inf(-1)) != 0xfc00 || Float16Bits(math.NaN()) != 0x7e00 {
		t.Error("inf/nan half encode")
	}
	if Float16Bits(1e30) != 0x7c00 || Float16Bits(-1e30) != 0xfc00 {
		t.Error("overflow should become Inf")
	}
	if Float16Bits(1e-30) != 0x0000 {
		t.Error("underflow should become zero")
	}
	// Half type forces f9 encoding even through plain Encode.
	enc, err := Encode(Half(1.5))
	if err != nil || !bytes.Equal(enc, []byte{0xf9, 0x3e, 0x00}) {
		t.Errorf("Half encode %x %v", enc, err)
	}
	// Round-to-nearest-even at a tie: 1+2^-11 is halfway between
	// 1.0 (even mantissa) and 1+2^-10; stays 1.0.
	if Float16Bits(1+1.0/2048) != 0x3c00 {
		t.Errorf("tie-to-even %#04x", Float16Bits(1+1.0/2048))
	}
}

func TestDeterministicEncoding(t *testing.T) {
	// Map key order by encoded form: 0a(10) < 20(-1) < 6162("b") <
	// 626161("aa") < f4(false). Plain string sort would put "aa"
	// before "b".
	m := map[any]any{"aa": uint64(0), "b": uint64(0), uint64(10): uint64(0),
		int64(-1): uint64(0), false: uint64(0)}
	enc, err := EncodeDeterministic(m)
	want := []byte{0xa5, 0x0a, 0x00, 0x20, 0x00, 0x61, 'b', 0x00, 0x62, 'a', 'a', 0x00, 0xf4, 0x00}
	if err != nil || !bytes.Equal(enc, want) {
		t.Fatalf("deterministic map %x want %x (%v)", enc, want, err)
	}
	if err := ValidateDeterministic(enc); err != nil {
		t.Errorf("validate own output: %v", err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dm, ok := dec.(map[any]any); !ok || len(dm) != 5 || dm["aa"] != uint64(0) {
		t.Errorf("decoded general map %#v", dec)
	}
	// Shortest floats.
	floats := []struct {
		in   float64
		want []byte
	}{
		{1.0, []byte{0xf9, 0x3c, 0x00}},
		{100000.0, []byte{0xfa, 0x47, 0xc3, 0x50, 0x00}},
		{1.1, []byte{0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}},
		{math.Inf(1), []byte{0xf9, 0x7c, 0x00}},
		{math.NaN(), []byte{0xf9, 0x7e, 0x00}},
		{math.Copysign(0, -1), []byte{0xf9, 0x80, 0x00}},
	}
	for _, f := range floats {
		enc, err := EncodeDeterministic(f.in)
		if err != nil || !bytes.Equal(enc, f.want) {
			t.Errorf("deterministic float %v = %x want %x", f.in, enc, f.want)
		}
	}
	// Shortest ints are already plain-Encode behaviour; deterministic
	// map[string]any sorts "b" before "aa".
	enc, _ = EncodeDeterministic(map[string]any{"aa": uint64(1), "b": uint64(2)})
	if !bytes.Equal(enc, []byte{0xa2, 0x61, 'b', 0x02, 0x62, 'a', 'a', 0x01}) {
		t.Errorf("deterministic string map %x", enc)
	}
	// Non-deterministic encodings are rejected by the validator.
	for _, bad := range [][]byte{
		{0x18, 0x00},                             // non-shortest int
		{0x9f, 0x01, 0xff},                       // indefinite array
		{0xa2, 0x61, 'b', 0x01, 0x61, 'a', 0x02}, // unsorted keys
		{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02}, // duplicate key
		{0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0},     // 1.0 as double
	} {
		if err := ValidateDeterministic(bad); err == nil {
			t.Errorf("ValidateDeterministic(%x) succeeded", bad)
		}
	}
	// Duplicate encoded keys from distinct Go keys (int 1 vs uint64 1).
	if _, err := EncodeDeterministic(map[any]any{1: "a", uint64(1): "b"}); err == nil {
		t.Error("duplicate encoded key accepted")
	}
	// Deterministic output is a fixed point through decode.
	v := map[string]any{"z": []any{Tag{Number: 1, Value: uint64(9)}, 2.5}, "a": int64(-3)}
	enc, err = EncodeDeterministic(v)
	if err != nil {
		t.Fatal(err)
	}
	dec, err = Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	enc2, _ := EncodeDeterministic(dec)
	if !bytes.Equal(enc, enc2) {
		t.Errorf("deterministic fixed point %x vs %x", enc, enc2)
	}
}
