package iso8583

import (
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	m := Message{MTI: "0200", Fields: map[int]string{
		2:  "4111111111111111", // LLVAR PAN
		3:  "000000",           // processing code
		4:  "000000010000",     // amount
		7:  "1225225300",       // transmission date/time
		11: "000123",           // STAN
		12: "225300",
		13: "1225",
		37: "REF123456789",
		41: "TERM0001",
		42: "MERCHANT0000001",
		49: "840",
	}}
	raw, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.HasPrefix(s, "0200") || !strings.Contains(s, "164111111111111111") {
		t.Fatalf("wire = %s", s)
	}
	back, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.MTI != "0200" || len(back.Fields) != len(m.Fields) {
		t.Fatalf("decoded = %+v", back)
	}
	for n, v := range m.Fields {
		if back.Fields[n] != v {
			t.Fatalf("field %d = %q, want %q", n, back.Fields[n], v)
		}
	}

	// Response with field 39.
	resp, err := Encode(Message{MTI: "0210", Fields: map[int]string{11: "000123", 39: "00"}})
	if err != nil {
		t.Fatal(err)
	}
	back, err = Decode(resp)
	if err != nil || back.Fields[39] != "00" {
		t.Fatalf("response = %+v, %v", back, err)
	}
}

func TestBitmapValue(t *testing.T) {
	// Fields 3,4,11 -> bits 3,4,11 -> 0x3020000000000000.
	raw, err := Encode(Message{MTI: "0200", Fields: map[int]string{
		3: "000000", 4: "000000000100", 11: "000001",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw[4:20]); got != "3020000000000000" {
		t.Fatalf("bitmap = %s", got)
	}
}

func TestMalformed(t *testing.T) {
	if _, err := Encode(Message{MTI: "200", Fields: map[int]string{}}); err == nil {
		t.Fatal("short MTI encoded")
	}
	if _, err := Encode(Message{MTI: "0200", Fields: map[int]string{99: "x"}}); err == nil {
		t.Fatal("unsupported field encoded")
	}
	if _, err := Encode(Message{MTI: "0200", Fields: map[int]string{4: "123"}}); err == nil {
		t.Fatal("wrong fixed length encoded")
	}
	if _, err := Encode(Message{MTI: "0200", Fields: map[int]string{4: "00000001000A"}}); err == nil {
		t.Fatal("non-digit numeric field encoded")
	}
	good, _ := Encode(Message{MTI: "0200", Fields: map[int]string{11: "000123"}})
	for _, bad := range [][]byte{
		{}, []byte("0200"), good[:len(good)-1],
		append(append([]byte(nil), good...), 'X'), // trailing
		[]byte("0200" + "8000000000000000"),       // secondary bitmap
		[]byte("ABCD" + "0020000000000000" + "000123"),
	} {
		if _, err := Decode(bad); err == nil {
			t.Fatalf("malformed %q accepted", bad)
		}
	}
}
