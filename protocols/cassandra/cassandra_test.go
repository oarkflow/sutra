package cassandra

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestFrameCodec(t *testing.T) {
	f := Frame{Version: 4, Stream: 7, Opcode: OpQuery, Body: []byte("hello")}
	enc := EncodeFrame(f)
	if len(enc) != 14 || enc[0] != 0x04 || enc[4] != OpQuery {
		t.Fatalf("encode %v", enc)
	}
	dec, err := DecodeFrame(bytes.NewReader(enc))
	if err != nil {
		t.Fatal(err)
	}
	if dec.Version != 4 || dec.Stream != 7 || dec.Opcode != OpQuery || string(dec.Body) != "hello" || dec.Response {
		t.Fatalf("decode %+v", dec)
	}
	// Response direction bit.
	enc = EncodeFrame(Frame{Version: 5, Response: true, Opcode: OpReady})
	if enc[0] != 0x85 {
		t.Fatalf("response version byte %x", enc[0])
	}
	dec, _ = DecodeFrame(bytes.NewReader(enc))
	if !dec.Response || dec.Version != 5 {
		t.Fatalf("response decode %+v", dec)
	}
	// String map round trip.
	m := map[string]string{"CQL_VERSION": "3.4.5"}
	dec2, err := DecodeStringMap(EncodeStringMap(m))
	if err != nil || dec2["CQL_VERSION"] != "3.4.5" {
		t.Fatalf("string map %v %v", dec2, err)
	}
}

func TestServerOptionsStartupQuery(t *testing.T) {
	var gotQuery string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotQuery = in.Target
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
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

	rpc := func(f Frame) Frame {
		t.Helper()
		if _, err := c.Write(EncodeFrame(f)); err != nil {
			t.Fatal(err)
		}
		rep, err := DecodeFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Response {
			t.Fatal("reply missing response bit")
		}
		return rep
	}
	rep := rpc(Frame{Version: 4, Stream: 1, Opcode: OpOptions})
	if rep.Opcode != OpSupported || rep.Stream != 1 {
		t.Fatalf("options reply %+v", rep)
	}
	rep = rpc(Frame{Version: 4, Stream: 2, Opcode: OpStartup,
		Body: EncodeStringMap(map[string]string{"CQL_VERSION": "3.4.5"})})
	if rep.Opcode != OpReady {
		t.Fatalf("startup reply opcode %x", rep.Opcode)
	}
	// QUERY: long string + consistency (u16) + flags (u8)
	qbody := writeLongString(nil, "SELECT * FROM t")
	qbody = append(qbody, 0, 1, 0) // consistency ONE, no flags
	rep = rpc(Frame{Version: 4, Stream: 3, Opcode: OpQuery, Body: qbody})
	if rep.Opcode != OpResult {
		t.Fatalf("query reply opcode %x body %v", rep.Opcode, rep.Body)
	}
	if gotQuery != "SELECT * FROM t" {
		t.Fatalf("handler query %q", gotQuery)
	}
}
