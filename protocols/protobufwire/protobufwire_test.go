package protobufwire

import (
	"bytes"
	"testing"
)

func TestKnownWireBytes(t *testing.T) {
	// protobuf docs example: field 1 varint 150 -> 08 96 01
	b, err := Encode([]Field{VarintField(1, 150)})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, []byte{0x08, 0x96, 0x01}) {
		t.Errorf("wire %x", b)
	}
	// field 2 string "testing" -> 12 07 74 65 73 74 69 6e 67
	b, err = Encode([]Field{StringField(2, "testing")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, []byte{0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g'}) {
		t.Errorf("wire %x", b)
	}
	fields, err := Decode([]byte{0x08, 0x96, 0x01, 0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g'})
	if err != nil || len(fields) != 2 {
		t.Fatalf("decode %v %v", fields, err)
	}
	if fields[0].Varint != 150 || fields[1].AsString() != "testing" {
		t.Errorf("fields %+v", fields)
	}
}

func TestRoundTripAllWireTypes(t *testing.T) {
	in := []Field{
		VarintField(1, 1<<63),
		Int64Field(2, -1), // 10-byte varint
		Sint64Field(3, -12345),
		BoolField(4, true),
		Fixed64Field(5, 0xdeadbeefcafebabe),
		DoubleField(6, 3.14159),
		StringField(7, "héllo"),
		BytesField(8, []byte{0, 1, 2, 255}),
		Fixed32Field(9, 0x12345678),
		FloatField(10, 1.5),
		VarintField(1, 7), // repeated field 1
	}
	b, err := Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("%d fields, want %d", len(out), len(in))
	}
	for i := range in {
		a, c := in[i], out[i]
		if a.Number != c.Number || a.WireType != c.WireType || a.Varint != c.Varint ||
			a.Fixed64 != c.Fixed64 || a.Fixed32 != c.Fixed32 || !bytes.Equal(a.Bytes, c.Bytes) {
			t.Errorf("field %d: %+v -> %+v", i, a, c)
		}
	}
	if ZigzagDecode(out[2].Varint) != -12345 {
		t.Errorf("sint64 decoded %d", ZigzagDecode(out[2].Varint))
	}
	if out[5].AsFloat64() != 3.14159 || out[9].AsFloat32() != 1.5 {
		t.Errorf("floats %v %v", out[5].AsFloat64(), out[9].AsFloat32())
	}
	m, err := DecodeMap(b)
	if err != nil || len(m[1]) != 2 || m[1][1].Varint != 7 {
		t.Errorf("map field1 %v %v", m[1], err)
	}
	// Re-encode is byte-identical.
	b2, err := Encode(out)
	if err != nil || !bytes.Equal(b, b2) {
		t.Errorf("re-encode differs %v", err)
	}
}

func TestVarintAndZigzag(t *testing.T) {
	for _, v := range []uint64{0, 1, 127, 128, 300, 1 << 32, ^uint64(0)} {
		b := AppendVarint(nil, v)
		got, n, err := DecodeVarint(b)
		if err != nil || got != v || n != len(b) {
			t.Errorf("varint %d -> %x -> %d,%d,%v", v, b, got, n, err)
		}
	}
	for _, v := range []int64{0, -1, 1, -2, 2, 1 << 62, -(1 << 62)} {
		if ZigzagDecode(ZigzagEncode(v)) != v {
			t.Errorf("zigzag %d", v)
		}
	}
	if ZigzagEncode(-1) != 1 || ZigzagEncode(1) != 2 {
		t.Error("zigzag known values wrong")
	}
}

func TestMalformed(t *testing.T) {
	for _, b := range [][]byte{
		{0x08},                 // missing varint value
		{0x08, 0x96},           // truncated varint
		{0x00, 0x01},           // field number 0
		{0x0b, 0x01},           // wire type 3 (group)
		{0x0f, 0x01},           // wire type 7
		{0x12, 0x05, 'a', 'b'}, // length exceeds remaining
		{0x09, 0x01, 0x02},     // truncated fixed64
		{0x0d, 0x01},           // truncated fixed32
		{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // varint overflow
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) succeeded, want error", b)
		}
	}
	for _, f := range []Field{
		{Number: 0, WireType: WireVarint},
		{Number: 19000, WireType: WireVarint}, // reserved
		{Number: MaxFieldNumber + 1, WireType: WireVarint},
		{Number: 1, WireType: 3},
	} {
		if _, err := EncodeField(f); err == nil {
			t.Errorf("EncodeField(%+v) succeeded, want error", f)
		}
	}
	if fields, err := Decode(nil); err != nil || len(fields) != 0 {
		t.Errorf("empty message %v %v", fields, err)
	}
}
