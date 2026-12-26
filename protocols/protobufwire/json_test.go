package protobufwire

import (
	"math"
	"strings"
	"testing"
)

// Order { int64 order_id=1; uint64 total_paisa=2; Status status=3;
//
//	bytes receipt=4; repeated int64 line_ids=5;
//	google.protobuf.Timestamp created_at=6;
//	google.protobuf.Duration ttl=7; google.protobuf.Struct meta=8;
//	double ratio=9; float score=10; }
func orderDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: "Order", Fields: []FieldDescriptor{
		{Name: "order_id", Number: 1, Type: TypeInt64},
		{Name: "total_paisa", Number: 2, Type: TypeUint64},
		{Name: "status", Number: 3, Type: TypeEnum,
			EnumValues: map[int64]string{0: "STATUS_UNSPECIFIED", 1: "PAID", 2: "SHIPPED"}},
		{Name: "receipt", Number: 4, Type: TypeBytes},
		{Name: "line_ids", Number: 5, Type: TypeInt64, Repeated: true},
		{Name: "created_at", Number: 6, Type: TypeMessage, Message: TimestampDescriptor()},
		{Name: "ttl", Number: 7, Type: TypeMessage, Message: DurationDescriptor()},
		{Name: "meta", Number: 8, Type: TypeMessage, Message: StructDescriptor()},
		{Name: "ratio", Number: 9, Type: TypeDouble},
		{Name: "score", Number: 10, Type: TypeFloat},
	}}
}

func TestJSONMapping(t *testing.T) {
	d := orderDescriptor()
	m := NewMessage(d)
	m.Values["order_id"] = int64(-42)
	m.Values["total_paisa"] = uint64(18446744073709551615)
	m.Values["status"] = int64(1)
	m.Values["receipt"] = []byte{0xfb, 0xff} // "+/8=" std, "-_8" url raw
	m.Values["line_ids"] = []any{int64(1), int64(-2)}
	ts := NewMessage(TimestampDescriptor())
	ts.Values["seconds"] = int64(1700000000)
	ts.Values["nanos"] = int64(123000000)
	m.Values["created_at"] = ts
	dur := NewMessage(DurationDescriptor())
	dur.Values["seconds"] = int64(-1)
	dur.Values["nanos"] = int64(-500000000)
	m.Values["ttl"] = dur
	meta := NewMessage(StructDescriptor())
	meta.Values["fields"] = map[string]any{
		"note": "hi", "count": float64(3), "flags": []any{true, nil},
		"nested": map[string]any{"x": 1.5},
	}
	m.Values["meta"] = meta
	m.Values["ratio"] = math.Inf(1)
	m.Values["score"] = float32(0.1)

	enc, err := MarshalJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"orderId":"-42","totalPaisa":"18446744073709551615","status":"PAID",` +
		`"receipt":"+/8=","lineIds":["1","-2"],` +
		`"createdAt":"2023-11-14T22:13:20.123Z","ttl":"-1.500s",` +
		`"meta":{"count":3,"flags":[true,null],"nested":{"x":1.5},"note":"hi"},` +
		`"ratio":"Infinity","score":0.1}`
	if string(enc) != want {
		t.Fatalf("json =\n%s\nwant\n%s", enc, want)
	}

	back, err := UnmarshalJSON(d, enc)
	if err != nil {
		t.Fatal(err)
	}
	if back.Values["order_id"] != int64(-42) ||
		back.Values["total_paisa"] != uint64(18446744073709551615) ||
		back.Values["status"] != int64(1) ||
		string(back.Values["receipt"].([]byte)) != "\xfb\xff" ||
		back.Values["ratio"] != math.Inf(1) ||
		back.Values["score"] != float32(0.1) {
		t.Fatalf("decoded %+v", back.Values)
	}
	if got := back.Values["line_ids"].([]any); got[0] != int64(1) || got[1] != int64(-2) {
		t.Fatalf("line_ids %v", got)
	}
	bts := back.Values["created_at"].(*Message)
	if bts.Values["seconds"] != int64(1700000000) || bts.Values["nanos"] != int64(123000000) {
		t.Fatalf("timestamp %+v", bts.Values)
	}
	bmeta := back.Values["meta"].(*Message).Values["fields"].(map[string]any)
	if bmeta["note"] != "hi" || bmeta["count"] != float64(3) {
		t.Fatalf("meta %+v", bmeta)
	}
	// Re-marshal is stable.
	enc2, err := MarshalJSON(back)
	if err != nil || string(enc2) != want {
		t.Fatalf("re-marshal %s %v", enc2, err)
	}
}

func TestJSONDecodeForms(t *testing.T) {
	d := orderDescriptor()
	// Proto names, numeric strings/numbers both ways, enum number,
	// URL-safe unpadded base64, timestamp with offset, null unset.
	doc := `{"order_id": 7, "totalPaisa": 9, "status": 2,
		"receipt": "-_8", "createdAt": "2023-11-15T03:58:20.123456789+05:45",
		"ttl": "0.000000001s", "ratio": "NaN", "score": null}`
	m, err := UnmarshalJSON(d, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if m.Values["order_id"] != int64(7) || m.Values["total_paisa"] != uint64(9) ||
		m.Values["status"] != int64(2) || !math.IsNaN(m.Values["ratio"].(float64)) {
		t.Fatalf("%+v", m.Values)
	}
	if _, present := m.Values["score"]; present {
		t.Fatal("null score should be unset")
	}
	ts := m.Values["created_at"].(*Message)
	if ts.Values["seconds"] != int64(1700000000) || ts.Values["nanos"] != int64(123456789) {
		t.Fatalf("offset timestamp %+v", ts.Values)
	}
	dur := m.Values["ttl"].(*Message)
	if dur.Values["seconds"] != int64(0) || dur.Values["nanos"] != int64(1) {
		t.Fatalf("duration %+v", dur.Values)
	}

	for _, bad := range []string{
		`{"unknownField": 1}`,
		`{"orderId": "1", "order_id": "2"}`, // same field, both names
		`{"orderId": "1", "orderId": "2"}`,  // duplicate key
		`{"status": "NOPE"}`,
		`{"orderId": "9223372036854775808"}`,
		`{"totalPaisa": "-1"}`,
		`{"lineIds": "1"}`,    // repeated needs array
		`{"lineIds": [null]}`, // null element
		`{"receipt": "!!!"}`,
		`{"createdAt": "2023-13-01T00:00:00Z"}`,
		`{"createdAt": "0000-01-01T00:00:00Z"}`,
		`{"ttl": "1.5"}`,
		`{"ttl": "315576000001s"}`,
		`{"meta": [1]}`,
		`[1,2]`,
		`{"orderId": "1"} trailing`,
	} {
		if _, err := UnmarshalJSON(d, []byte(bad)); err == nil {
			t.Errorf("UnmarshalJSON(%s) accepted", bad)
		}
	}

	// DiscardUnknown.
	m, err = UnmarshalJSONWithOptions(d, []byte(`{"nope":1,"orderId":"5"}`),
		JSONOptions{DiscardUnknown: true})
	if err != nil || m.Values["order_id"] != int64(5) {
		t.Fatalf("discard unknown %+v %v", m, err)
	}
}

func TestJSONOptionsAndZero(t *testing.T) {
	d := orderDescriptor()
	enc, err := MarshalJSON(NewMessage(d))
	if err != nil || string(enc) != "{}" {
		t.Fatalf("empty %s %v", enc, err)
	}
	enc, err = MarshalJSONWithOptions(NewMessage(d), JSONOptions{EmitUnpopulated: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"orderId":"0","totalPaisa":"0","status":"STATUS_UNSPECIFIED",` +
		`"receipt":"","lineIds":[],"createdAt":null,"ttl":null,"meta":null,` +
		`"ratio":0,"score":0}`
	if string(enc) != want {
		t.Fatalf("emit unpopulated =\n%s\nwant\n%s", enc, want)
	}
	// Proto names + enum numbers.
	m := NewMessage(d)
	m.Values["order_id"] = int64(1)
	m.Values["status"] = int64(1)
	enc, err = MarshalJSONWithOptions(m,
		JSONOptions{UseProtoFieldNames: true, UseEnumNumbers: true})
	if err != nil || string(enc) != `{"order_id":"1","status":1}` {
		t.Fatalf("proto names %s %v", enc, err)
	}
	// Unknown enum number encodes as number.
	m.Values["status"] = int64(99)
	enc, _ = MarshalJSON(m)
	if !strings.Contains(string(enc), `"status":99`) {
		t.Fatalf("unknown enum %s", enc)
	}
	// Wire-unknown fields are dropped in JSON (documented).
	m.Unknown = []Field{VarintField(100, 7)}
	enc, _ = MarshalJSON(m)
	if strings.Contains(string(enc), "100") {
		t.Fatalf("unknown leaked into JSON: %s", enc)
	}
}

func TestJSONWellKnownEdges(t *testing.T) {
	// Timestamp fractional digit rules: 0/3/6/9.
	for nanos, want := range map[int64]string{
		0:         "1970-01-01T00:00:00Z",
		1000000:   "1970-01-01T00:00:00.001Z",
		1000:      "1970-01-01T00:00:00.000001Z",
		1:         "1970-01-01T00:00:00.000000001Z",
		123456789: "1970-01-01T00:00:00.123456789Z",
	} {
		ts := NewMessage(TimestampDescriptor())
		ts.Values["nanos"] = nanos
		enc, err := MarshalJSON(ts)
		if err != nil || string(enc) != `"`+want+`"` {
			t.Errorf("nanos %d -> %s %v, want %q", nanos, enc, err, want)
		}
	}
	// Duration sign/format.
	for _, tc := range []struct {
		sec, nanos int64
		want       string
	}{
		{0, 0, "0s"}, {1, 0, "1s"}, {0, -1, "-0.000000001s"},
		{315576000000, 0, "315576000000s"},
	} {
		dur := NewMessage(DurationDescriptor())
		dur.Values["seconds"], dur.Values["nanos"] = tc.sec, tc.nanos
		enc, err := MarshalJSON(dur)
		if err != nil || string(enc) != `"`+tc.want+`"` {
			t.Errorf("duration %d/%d -> %s %v want %q", tc.sec, tc.nanos, enc, err, tc.want)
		}
	}
	// Invalid WKT values refuse to encode.
	bad := NewMessage(DurationDescriptor())
	bad.Values["seconds"], bad.Values["nanos"] = int64(1), int64(-1)
	if _, err := MarshalJSON(bad); err == nil {
		t.Error("duration sign mismatch encoded")
	}
	badTS := NewMessage(TimestampDescriptor())
	badTS.Values["seconds"] = int64(253402300800)
	if _, err := MarshalJSON(badTS); err == nil {
		t.Error("timestamp beyond 9999 encoded")
	}

	// Value / ListValue bare forms, incl. Value field null presence.
	vd := &MessageDescriptor{Name: "Holder", Fields: []FieldDescriptor{
		{Name: "v", Number: 1, Type: TypeMessage, Message: ValueDescriptor()},
		{Name: "items", Number: 2, Type: TypeMessage, Message: ListValueDescriptor()},
	}}
	m, err := UnmarshalJSON(vd, []byte(`{"v": null, "items": [1, "a", {"k": true}, [null]]}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.Values["v"].(*Message).Values["null_value"] != int64(0) {
		t.Fatalf("value null %+v", m.Values["v"])
	}
	enc, err := MarshalJSON(m)
	if err != nil || string(enc) != `{"v":null,"items":[1,"a",{"k":true},[null]]}` {
		t.Fatalf("value/list %s %v", enc, err)
	}
	// Struct wire encoding refuses rather than losing data.
	st := NewMessage(StructDescriptor())
	st.Values["fields"] = map[string]any{"a": float64(1)}
	if _, err := EncodeMessage(st); err == nil {
		t.Error("Struct wire encode silently accepted")
	}
	if _, err := DecodeMessage(StructDescriptor(), []byte{0x0a, 0x00}); err == nil {
		t.Error("Struct wire decode silently accepted")
	}
	// Timestamp wire round trip still works via seconds/nanos.
	ts := NewMessage(TimestampDescriptor())
	ts.Values["seconds"], ts.Values["nanos"] = int64(1700000000), int64(5)
	raw, err := EncodeMessage(ts)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeMessage(TimestampDescriptor(), raw)
	if err != nil || back.Values["seconds"] != int64(1700000000) {
		t.Fatalf("timestamp wire %+v %v", back, err)
	}
}
