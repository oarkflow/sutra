package protobufwire

import (
	"bytes"
	"strings"
	"testing"
)

func mapOneofDescriptor() *MessageDescriptor {
	inner := &MessageDescriptor{Name: "test.Inner", Fields: []FieldDescriptor{
		{Name: "x", Number: 1, Type: TypeInt32},
	}}
	return &MessageDescriptor{Name: "test.M", Fields: []FieldDescriptor{
		{Name: "counts", Number: 1, Map: true, MapKeyType: TypeString, MapValueType: TypeInt64},
		{Name: "by_id", Number: 2, Map: true, MapKeyType: TypeInt32, MapValueType: TypeMessage, MapValueMessage: inner},
		{Name: "flags", Number: 3, Map: true, MapKeyType: TypeBool, MapValueType: TypeString},
		{Name: "name", Number: 4, Type: TypeString, Oneof: "kind"},
		{Name: "num", Number: 5, Type: TypeInt32, Oneof: "kind"},
		{Name: "payload", Number: 6, Type: TypeMessage, Message: AnyDescriptor()},
		{Name: "nick", Number: 7, Type: TypeMessage, Message: WrapperDescriptor(StringValueName)},
		{Name: "score", Number: 8, Type: TypeMessage, Message: WrapperDescriptor(Int64ValueName)},
	}}
}

func TestMapWireAndJSON(t *testing.T) {
	d := mapOneofDescriptor()
	m := NewMessage(d)
	m.Values["counts"] = map[string]int64{"b": 2, "a": 1} // typed map accepted
	inner := NewMessage(d.Fields[1].MapValueMessage)
	inner.Values["x"] = int64(9)
	m.Values["by_id"] = map[any]any{int64(7): inner, int64(0): NewMessage(d.Fields[1].MapValueMessage)}
	m.Values["flags"] = map[any]any{true: "yes", false: "no"}
	wire, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic: re-encode equals.
	m2, err := DecodeMessage(d, wire)
	if err != nil {
		t.Fatal(err)
	}
	wire2, err := EncodeMessage(m2)
	if err != nil || !bytes.Equal(wire, wire2) {
		t.Fatalf("map wire not deterministic: %x vs %x %v", wire, wire2, err)
	}
	counts := m2.Values["counts"].(map[any]any)
	if counts["a"] != int64(1) || counts["b"] != int64(2) {
		t.Fatalf("counts %v", counts)
	}
	byID := m2.Values["by_id"].(map[any]any)
	if byID[int64(7)].(*Message).Values["x"] != int64(9) {
		t.Fatalf("by_id %v", byID)
	}
	if _, ok := byID[int64(0)]; !ok {
		t.Fatalf("zero key entry lost: %v", byID)
	}
	js, err := MarshalJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"counts":{"a":"1","b":"2"},"byId":{"0":{},"7":{"x":9}},"flags":{"false":"no","true":"yes"}}`
	if string(js) != want {
		t.Fatalf("json =\n%s\nwant\n%s", js, want)
	}
	back, err := UnmarshalJSON(d, js)
	if err != nil {
		t.Fatal(err)
	}
	if back.Values["counts"].(map[any]any)["b"] != int64(2) ||
		back.Values["flags"].(map[any]any)[true] != "yes" {
		t.Fatalf("json round trip %v", back.Values)
	}
	// Bad map key in JSON, duplicate normalized key, invalid descriptor.
	if _, err := UnmarshalJSON(d, []byte(`{"byId":{"x":{}}}`)); err == nil {
		t.Error("non-integer map key accepted")
	}
	if _, err := UnmarshalJSON(d, []byte(`{"byId":{"1":{},"01":{}}}`)); err == nil {
		t.Error("duplicate normalized map key accepted")
	}
	bad := &MessageDescriptor{Name: "bad", Fields: []FieldDescriptor{
		{Name: "m", Number: 1, Map: true, MapKeyType: TypeFloat, MapValueType: TypeInt32},
	}}
	if err := bad.Validate(); err == nil {
		t.Error("float map key descriptor accepted")
	}
}

func TestOneofPresenceAndConflicts(t *testing.T) {
	d := mapOneofDescriptor()
	m := NewMessage(d)
	_ = m.Set("num", int64(0)) // zero oneof member: explicit presence
	if m.WhichOneof("kind") != "num" {
		t.Fatalf("WhichOneof %q", m.WhichOneof("kind"))
	}
	wire, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, []byte{0x28, 0x00}) { // field 5 varint 0
		t.Fatalf("oneof zero wire %x", wire)
	}
	js, err := MarshalJSON(m)
	if err != nil || string(js) != `{"num":0}` {
		t.Fatalf("oneof zero json %s %v", js, err)
	}
	// Set clears the sibling.
	_ = m.Set("name", "x")
	if _, ok := m.Values["num"]; ok {
		t.Fatal("Set did not clear oneof sibling")
	}
	// Direct Values conflict errors on encode (wire and JSON).
	m.Values["num"] = int64(1)
	if _, err := EncodeMessage(m); err == nil {
		t.Error("oneof conflict encoded on wire")
	}
	if _, err := MarshalJSON(m); err == nil {
		t.Error("oneof conflict encoded in JSON")
	}
	if _, err := UnmarshalJSON(d, []byte(`{"name":"x","num":1}`)); err == nil {
		t.Error("oneof conflict accepted in JSON decode")
	}
	// Wire decode: last member wins.
	both := []byte{0x22, 0x01, 'x', 0x28, 0x05} // name="x", num=5
	dec, err := DecodeMessage(d, both)
	if err != nil || dec.WhichOneof("kind") != "num" {
		t.Fatalf("wire oneof last-wins %+v %v", dec.Values, err)
	}
	// EmitUnpopulated does not emit unset oneof members.
	js, err = MarshalJSONWithOptions(NewMessage(d), JSONOptions{EmitUnpopulated: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), `"name"`) || strings.Contains(string(js), `"num"`) {
		t.Fatalf("emit-unpopulated leaked oneof: %s", js)
	}
	if !strings.Contains(string(js), `"counts":{}`) {
		t.Fatalf("emit-unpopulated missing empty map: %s", js)
	}
}

func TestAnyAndWrappersJSON(t *testing.T) {
	d := mapOneofDescriptor()
	inner := &MessageDescriptor{Name: "test.Inner", Fields: []FieldDescriptor{
		{Name: "x", Number: 1, Type: TypeInt32},
		{Name: "label", Number: 2, Type: TypeString},
	}}
	reg := NewAnyRegistry(inner)
	in := NewMessage(inner)
	in.Values["x"], in.Values["label"] = int64(3), "hi"
	packed, err := PackAny(in)
	if err != nil {
		t.Fatal(err)
	}
	if AnyTypeURL(packed) != "type.googleapis.com/test.Inner" {
		t.Fatalf("type url %q", AnyTypeURL(packed))
	}
	out, err := UnpackAny(packed, reg)
	if err != nil || out.Values["label"] != "hi" {
		t.Fatalf("unpack %+v %v", out, err)
	}
	if _, err := UnpackAny(packed, nil); err == nil {
		t.Error("unpack without registry accepted unknown type")
	}

	m := NewMessage(d)
	m.Values["payload"] = packed
	nick, _ := WrapValue(StringValueName, "")
	m.Values["nick"] = nick // present wrapper, zero value
	score, _ := WrapValue(Int64ValueName, int64(42))
	m.Values["score"] = score
	js, err := MarshalJSONWithOptions(m, JSONOptions{AnyRegistry: reg})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"payload":{"@type":"type.googleapis.com/test.Inner","x":3,"label":"hi"},"nick":"","score":"42"}`
	if string(js) != want {
		t.Fatalf("json =\n%s\nwant\n%s", js, want)
	}
	back, err := UnmarshalJSONWithOptions(d, js, JSONOptions{AnyRegistry: reg})
	if err != nil {
		t.Fatal(err)
	}
	unpacked, err := UnpackAny(back.Values["payload"].(*Message), reg)
	if err != nil || unpacked.Values["x"] != int64(3) {
		t.Fatalf("any json round trip %+v %v", unpacked, err)
	}
	if back.Values["nick"].(*Message).Values["value"] != "" {
		t.Fatalf("wrapper round trip %v", back.Values["nick"])
	}
	// Unknown Any type errors; null wrapper field unsets.
	if _, err := UnmarshalJSONWithOptions(d,
		[]byte(`{"payload":{"@type":"type.googleapis.com/nope.Nope"}}`),
		JSONOptions{AnyRegistry: reg}); err == nil {
		t.Error("unknown Any type accepted")
	}
	back, err = UnmarshalJSON(d, []byte(`{"nick":null,"score":"7"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := back.Values["nick"]; ok {
		t.Fatal("null wrapper should be unset")
	}
	if back.Values["score"].(*Message).Values["value"] != int64(7) {
		t.Fatalf("score %v", back.Values["score"])
	}
	// Any of a special-JSON type (Timestamp) uses the value form,
	// resolvable without a registry.
	ts := NewMessage(TimestampDescriptor())
	ts.Values["seconds"] = int64(1700000000)
	packedTS, err := PackAny(ts)
	if err != nil {
		t.Fatal(err)
	}
	js, err = MarshalJSON(packedTS)
	if err != nil {
		t.Fatal(err)
	}
	// packedTS is an Any message itself: marshal via a holder field
	// would nest; top-level Any descriptor also expands.
	if !strings.Contains(string(js), `"@type":"type.googleapis.com/google.protobuf.Timestamp"`) ||
		!strings.Contains(string(js), `"value":"2023-11-14T22:13:20Z"`) {
		t.Fatalf("Any<Timestamp> json %s", js)
	}
	backAny, err := UnmarshalJSON(AnyDescriptor(), js)
	if err != nil {
		t.Fatal(err)
	}
	unpackedTS, err := UnpackAny(backAny, nil)
	if err != nil || unpackedTS.Values["seconds"] != int64(1700000000) {
		t.Fatalf("Any<Timestamp> round trip %+v %v", unpackedTS, err)
	}
	// Wrapper of bytes: base64 scalar; wrapper wire presence.
	bw, _ := WrapValue(BytesValueName, []byte{1, 2})
	js, err = MarshalJSON(bw)
	if err != nil || string(js) != `"AQI="` {
		t.Fatalf("BytesValue json %s %v", js, err)
	}
	emptyNick, _ := WrapValue(StringValueName, "")
	holder := NewMessage(d)
	holder.Values["nick"] = emptyNick
	wire, err := EncodeMessage(holder)
	if err != nil || !bytes.Equal(wire, []byte{0x3a, 0x00}) { // field 7, len 0
		t.Fatalf("empty wrapper wire %x %v", wire, err)
	}
}
