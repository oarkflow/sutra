package cbor

import (
	"bytes"
	"reflect"
	"testing"
)

func TestKnownVectors(t *testing.T) {
	// RFC 8949 Appendix A examples.
	cases := []struct {
		hex  []byte
		want any
	}{
		{[]byte{0x00}, uint64(0)},
		{[]byte{0x17}, uint64(23)},
		{[]byte{0x18, 0x18}, uint64(24)},
		{[]byte{0x19, 0x03, 0xe8}, uint64(1000)},
		{[]byte{0x20}, int64(-1)},
		{[]byte{0x29}, int64(-10)},
		{[]byte{0x38, 0x63}, int64(-100)},
		{[]byte{0x40}, []byte{}},
		{[]byte{0x44, 1, 2, 3, 4}, []byte{1, 2, 3, 4}},
		{[]byte{0x60}, ""},
		{[]byte{0x64, 'I', 'E', 'T', 'F'}, "IETF"},
		{[]byte{0x80}, []any{}},
		{[]byte{0x83, 1, 2, 3}, []any{uint64(1), uint64(2), uint64(3)}},
		{[]byte{0xa1, 0x61, 'a', 0x01}, map[string]any{"a": uint64(1)}},
		{[]byte{0xf4}, false},
		{[]byte{0xf5}, true},
		{[]byte{0xf6}, nil},
		{[]byte{0xf9, 0x3c, 0x00}, 1.0},
		{[]byte{0xfa, 0x47, 0xc3, 0x50, 0x00}, 100000.0},
		{[]byte{0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a}, 1.1},
	}
	for _, c := range cases {
		got, err := Decode(c.hex)
		if err != nil {
			t.Fatalf("Decode(%x): %v", c.hex, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Decode(%x) = %#v, want %#v", c.hex, got, c.want)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	vals := []any{
		nil, true, false, uint64(0), int64(-1000000), uint64(1) << 60,
		3.25, "héllo", []byte{0, 1, 255},
		[]any{uint64(1), "two", []any{true, nil}},
		map[string]any{"a": uint64(1), "b": []any{int64(-2)}, "c": map[string]any{"d": "e"}},
	}
	for _, v := range vals {
		enc, err := Encode(v)
		if err != nil {
			t.Fatalf("Encode(%#v): %v", v, err)
		}
		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(%x): %v", enc, err)
		}
		if !reflect.DeepEqual(dec, v) {
			t.Errorf("round-trip %#v -> %#v", v, dec)
		}
		enc2, _ := Encode(dec)
		if !bytes.Equal(enc, enc2) {
			t.Errorf("re-encode differs: %x vs %x", enc, enc2)
		}
	}
	// int input decodes as uint64/int64.
	enc, _ := Encode(42)
	if dec, _ := Decode(enc); dec != uint64(42) {
		t.Errorf("Encode(42) decoded %#v", dec)
	}
	if _, err := Encode(struct{}{}); err == nil {
		t.Error("unsupported type should error")
	}
}

func TestMalformed(t *testing.T) {
	bad := [][]byte{
		{}, {0x18}, {0x19, 0x01}, {0x1c}, {0x5f}, // reserved / truncated indefinite
		{0x62, 'a'},  // truncated text
		{0x82, 0x01}, // truncated array
		{0x01, 0x02}, // trailing
		{0xf8, 0x20}, // simple value unsupported (ai=24)
		{0xfb, 0x00}, // truncated float
		{0x61, 0xff}, // invalid utf8
		{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // huge array
	}
	for _, b := range bad {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) should error", b)
		}
	}
}
