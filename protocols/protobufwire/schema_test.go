package protobufwire

import (
	"bytes"
	"reflect"
	"testing"
)

// Person { string name=1; int32 id=2; string email=3;
//
//	repeated string tags=4; Address address=5;
//	repeated int32 scores=6 [packed]; double ratio=7;
//	bool active=8; sint64 delta=9; }
func personDescriptor() *MessageDescriptor {
	address := &MessageDescriptor{Name: "Address", Fields: []FieldDescriptor{
		{Name: "city", Number: 1, Type: TypeString},
		{Name: "zip", Number: 2, Type: TypeUint32},
	}}
	return &MessageDescriptor{Name: "Person", Fields: []FieldDescriptor{
		{Name: "name", Number: 1, Type: TypeString},
		{Name: "id", Number: 2, Type: TypeInt32},
		{Name: "email", Number: 3, Type: TypeString},
		{Name: "tags", Number: 4, Type: TypeString, Repeated: true},
		{Name: "address", Number: 5, Type: TypeMessage, Message: address},
		{Name: "scores", Number: 6, Type: TypeInt32, Repeated: true, Packed: true},
		{Name: "ratio", Number: 7, Type: TypeDouble},
		{Name: "active", Number: 8, Type: TypeBool},
		{Name: "delta", Number: 9, Type: TypeSint64},
	}}
}

func TestSchemaRoundTrip(t *testing.T) {
	d := personDescriptor()
	addr := NewMessage(d.Fields[4].Message)
	_ = addr.Set("city", "Kathmandu")
	_ = addr.Set("zip", uint64(44600))
	m := NewMessage(d)
	_ = m.Set("name", "Sujit")
	_ = m.Set("id", int64(150))
	_ = m.Set("tags", []string{"a", "b"}) // typed slice accepted
	_ = m.Set("address", addr)
	_ = m.Set("scores", []int64{1, 2, 300})
	_ = m.Set("ratio", 1.5)
	_ = m.Set("active", true)
	_ = m.Set("delta", int64(-42))

	raw, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	// Field 1 string "Sujit", field 2 varint 150 prefix.
	if !bytes.HasPrefix(raw, []byte{0x0a, 0x05, 'S', 'u', 'j', 'i', 't', 0x10, 0x96, 0x01}) {
		t.Errorf("wire prefix %x", raw)
	}
	// Packed scores: tag 0x32, len 4, 01 02 AC 02.
	if !bytes.Contains(raw, []byte{0x32, 0x04, 0x01, 0x02, 0xac, 0x02}) {
		t.Errorf("packed scores missing in %x", raw)
	}
	back, err := DecodeMessage(d, raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Values["name"] != "Sujit" || back.Values["id"] != int64(150) ||
		back.Values["ratio"] != 1.5 || back.Values["active"] != true ||
		back.Values["delta"] != int64(-42) {
		t.Errorf("values %+v", back.Values)
	}
	if !reflect.DeepEqual(back.Values["tags"], []any{"a", "b"}) {
		t.Errorf("tags %v", back.Values["tags"])
	}
	if !reflect.DeepEqual(back.Values["scores"], []any{int64(1), int64(2), int64(300)}) {
		t.Errorf("scores %v", back.Values["scores"])
	}
	sub := back.Values["address"].(*Message)
	if sub.Values["city"] != "Kathmandu" || sub.Values["zip"] != uint64(44600) {
		t.Errorf("address %+v", sub.Values)
	}
	raw2, err := EncodeMessage(back)
	if err != nil || !bytes.Equal(raw, raw2) {
		t.Errorf("re-encode %x vs %x (%v)", raw2, raw, err)
	}
}

func TestSchemaUnknownPreservation(t *testing.T) {
	d := personDescriptor()
	// name="x", unknown field 99 varint 7, unknown field 100 bytes,
	// id=5 — unknowns interleaved with knowns.
	wire, err := Encode([]Field{
		StringField(1, "x"),
		VarintField(99, 7),
		BytesField(100, []byte{9, 9}),
		VarintField(2, 5),
		Fixed32Field(101, 0xdeadbeef),
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeMessage(d, wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Unknown) != 3 || m.Unknown[0].Number != 99 || m.Unknown[1].Number != 100 {
		t.Fatalf("unknown %+v", m.Unknown)
	}
	// Re-encode: knowns first (number order), unknowns verbatim after;
	// decoding again yields identical values + unknowns (fixed point).
	raw, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := DecodeMessage(d, raw)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := EncodeMessage(m2)
	if !bytes.Equal(raw, raw2) {
		t.Errorf("not a fixed point: %x vs %x", raw, raw2)
	}
	if m2.Values["name"] != "x" || m2.Values["id"] != int64(5) || len(m2.Unknown) != 3 {
		t.Errorf("m2 %+v unknown %v", m2.Values, m2.Unknown)
	}
	// Unknown inside nested message preserved too.
	inner, _ := Encode([]Field{StringField(1, "Pokhara"), VarintField(50, 1)})
	outer, _ := Encode([]Field{BytesField(5, inner)})
	m3, err := DecodeMessage(d, outer)
	if err != nil {
		t.Fatal(err)
	}
	sub := m3.Values["address"].(*Message)
	if len(sub.Unknown) != 1 || sub.Unknown[0].Number != 50 {
		t.Errorf("nested unknown %+v", sub.Unknown)
	}
}

func TestSchemaSemantics(t *testing.T) {
	d := personDescriptor()
	// Proto3 zero omission; empty nested message still emitted.
	m := NewMessage(d)
	_ = m.Set("id", int64(0))
	_ = m.Set("name", "")
	_ = m.Set("active", false)
	raw, err := EncodeMessage(m)
	if err != nil || len(raw) != 0 {
		t.Errorf("zero message %x %v", raw, err)
	}
	_ = m.Set("address", NewMessage(d.Fields[4].Message))
	raw, _ = EncodeMessage(m)
	if !bytes.Equal(raw, []byte{0x2a, 0x00}) {
		t.Errorf("empty nested %x", raw)
	}
	// Unpacked repeated numeric accepted even when Packed is set,
	// and packed accepted when it is not.
	unpacked, _ := Encode([]Field{VarintField(6, 1), VarintField(6, 2)})
	m2, err := DecodeMessage(d, unpacked)
	if err != nil || !reflect.DeepEqual(m2.Values["scores"], []any{int64(1), int64(2)}) {
		t.Errorf("unpacked scores %v %v", m2.Values["scores"], err)
	}
	d2 := &MessageDescriptor{Name: "M", Fields: []FieldDescriptor{
		{Name: "xs", Number: 1, Type: TypeUint32, Repeated: true},
	}}
	packedWire, _ := Encode([]Field{BytesField(1, []byte{0x01, 0xac, 0x02})})
	m3, err := DecodeMessage(d2, packedWire)
	if err != nil || !reflect.DeepEqual(m3.Values["xs"], []any{uint64(1), uint64(300)}) {
		t.Errorf("packed-into-unpacked %v %v", m3.Values["xs"], err)
	}
	// Singular twice: last wins. Negative int32: 10-byte varint,
	// decodes back to the negative value.
	neg := NewMessage(d)
	_ = neg.Set("id", int64(-1))
	raw, _ = EncodeMessage(neg)
	if len(raw) != 11 { // tag + 10-byte varint
		t.Errorf("negative int32 wire %x", raw)
	}
	back, err := DecodeMessage(d, append(raw, 0x10, 0x05))
	if err != nil || back.Values["id"] != int64(5) {
		t.Errorf("last wins %v %v", back.Values["id"], err)
	}
	// All scalar types round-trip.
	all := &MessageDescriptor{Name: "All", Fields: []FieldDescriptor{
		{Name: "i64", Number: 1, Type: TypeInt64},
		{Name: "u64", Number: 2, Type: TypeUint64},
		{Name: "s32", Number: 3, Type: TypeSint32},
		{Name: "f32", Number: 4, Type: TypeFixed32},
		{Name: "sf32", Number: 5, Type: TypeSfixed32},
		{Name: "f64", Number: 6, Type: TypeFixed64},
		{Name: "sf64", Number: 7, Type: TypeSfixed64},
		{Name: "fl", Number: 8, Type: TypeFloat},
		{Name: "by", Number: 9, Type: TypeBytes},
		{Name: "en", Number: 10, Type: TypeEnum},
		{Name: "msgs", Number: 11, Type: TypeMessage, Repeated: true, Message: d2},
	}}
	sub1 := NewMessage(d2)
	_ = sub1.Set("xs", []any{uint64(9)})
	am := NewMessage(all)
	vals := map[string]any{
		"i64": int64(-9), "u64": uint64(1) << 60, "s32": int64(-123),
		"f32": uint64(77), "sf32": int64(-77), "f64": uint64(88),
		"sf64": int64(-88), "fl": float32(2.5), "by": []byte{0, 1},
		"en": int64(3), "msgs": []*Message{sub1, NewMessage(d2)},
	}
	for k, v := range vals {
		if err := am.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	raw, err = EncodeMessage(am)
	if err != nil {
		t.Fatal(err)
	}
	aback, err := DecodeMessage(all, raw)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range vals {
		got := aback.Values[k]
		if k == "msgs" {
			msgs := got.([]any)
			if len(msgs) != 2 || msgs[0].(*Message).Values["xs"] == nil {
				t.Errorf("msgs %v", msgs)
			}
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v (%T) want %v", k, got, got, want)
		}
	}
}

func TestSchemaErrors(t *testing.T) {
	d := personDescriptor()
	// Wrong wire type for known field.
	wire, _ := Encode([]Field{VarintField(1, 5)}) // name is string
	if _, err := DecodeMessage(d, wire); err == nil {
		t.Error("wrong wire type accepted")
	}
	// Invalid UTF-8 string.
	wire, _ = Encode([]Field{BytesField(1, []byte{0xff})})
	if _, err := DecodeMessage(d, wire); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
	// Value out of range / wrong Go type / unknown name.
	m := NewMessage(d)
	_ = m.Set("id", int64(1)<<40)
	if _, err := EncodeMessage(m); err == nil {
		t.Error("int32 overflow encoded")
	}
	m = NewMessage(d)
	_ = m.Set("name", 42)
	if _, err := EncodeMessage(m); err == nil {
		t.Error("int as string encoded")
	}
	if err := m.Set("nope", 1); err == nil {
		t.Error("unknown field set")
	}
	// Descriptor validation.
	for _, bad := range []*MessageDescriptor{
		{Name: "X", Fields: []FieldDescriptor{{Name: "a", Number: 1, Type: TypeInt32}, {Name: "a", Number: 2, Type: TypeInt32}}},
		{Name: "X", Fields: []FieldDescriptor{{Name: "a", Number: 1, Type: TypeInt32}, {Name: "b", Number: 1, Type: TypeInt32}}},
		{Name: "X", Fields: []FieldDescriptor{{Name: "a", Number: 19000, Type: TypeInt32}}},
		{Name: "X", Fields: []FieldDescriptor{{Name: "a", Number: 1, Type: TypeString, Repeated: true, Packed: true}}},
		{Name: "X", Fields: []FieldDescriptor{{Name: "a", Number: 1, Type: TypeMessage}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("descriptor %+v validated", bad.Fields)
		}
	}
}
