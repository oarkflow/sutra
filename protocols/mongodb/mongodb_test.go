package mongodb

import (
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestBSONRoundTrip(t *testing.T) {
	doc := Doc{
		{"name", "sutra"},
		{"count", int32(42)},
		{"big", int64(1 << 40)},
		{"pi", 3.14},
		{"ok", true},
		{"nested", Doc{{"x", int32(1)}}},
		{"arr", []any{int32(1), "two", false}},
		{"nothing", nil},
		{"bin", []byte{1, 2, 3}},
	}
	enc, err := EncodeDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeDocument(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Get("name") != "sutra" || dec.Get("count") != int32(42) ||
		dec.Get("big") != int64(1<<40) || dec.Get("pi") != 3.14 ||
		dec.Get("ok") != true || dec.Get("nothing") != nil {
		t.Fatalf("round trip mismatch: %#v", dec)
	}
	arr, ok := dec.Get("arr").([]any)
	if !ok || len(arr) != 3 || arr[1] != "two" {
		t.Fatalf("array %#v", dec.Get("arr"))
	}
	// Re-encode decoded and compare bytes (order preserved).
	enc2, err := EncodeDocument(dec)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(enc, enc2) {
		t.Fatal("re-encode differs")
	}
	// Malformed must error.
	if _, err := DecodeDocument([]byte{5, 0, 0, 0, 1}); err == nil {
		t.Fatal("expected error on bad terminator")
	}
	if _, err := DecodeDocument([]byte{1, 2}); err == nil {
		t.Fatal("expected error on short doc")
	}
}

func TestOPMsgPingHello(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))

	send := func(cmd Doc) Doc {
		t.Helper()
		enc, err := EncodeDocument(cmd)
		if err != nil {
			t.Fatal(err)
		}
		payload := append([]byte{0, 0, 0, 0, 0}, enc...)
		msg := make([]byte, 16+len(payload))
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
		binary.LittleEndian.PutUint32(msg[4:8], 7)
		binary.LittleEndian.PutUint32(msg[12:16], 2013)
		copy(msg[16:], payload)
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(c, hdr); err != nil {
			t.Fatal(err)
		}
		length := int(binary.LittleEndian.Uint32(hdr[0:4]))
		if int32(binary.LittleEndian.Uint32(hdr[8:12])) != 7 {
			t.Fatal("responseTo mismatch")
		}
		body := make([]byte, length-16)
		if _, err := io.ReadFull(c, body); err != nil {
			t.Fatal(err)
		}
		// flagBits + section kind
		doc, err := DecodeDocument(body[5:])
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}

	if doc := send(Doc{{"ping", int32(1)}, {"$db", "admin"}}); doc.Get("ok") != float64(1) {
		t.Fatalf("ping %#v", doc)
	}
	doc := send(Doc{{"hello", int32(1)}, {"$db", "admin"}})
	if doc.Get("ok") != float64(1) || doc.Get("isWritablePrimary") != true {
		t.Fatalf("hello %#v", doc)
	}
	doc = send(Doc{{"frobnicate", int32(1)}, {"$db", "admin"}})
	if doc.Get("ok") != float64(0) {
		t.Fatalf("unknown command should ok:0, %#v", doc)
	}
}
