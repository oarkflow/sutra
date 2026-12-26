package ninep

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type client struct {
	t   *testing.T
	c   net.Conn
	tag uint16
}

func (cl *client) rpc(typ uint8, payload []byte) (uint8, []byte) {
	cl.t.Helper()
	cl.tag++
	msg := make([]byte, 7+len(payload))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	msg[4] = typ
	binary.LittleEndian.PutUint16(msg[5:7], cl.tag)
	copy(msg[7:], payload)
	if _, err := cl.c.Write(msg); err != nil {
		cl.t.Fatal(err)
	}
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(cl.c, hdr); err != nil {
		cl.t.Fatal(err)
	}
	size := binary.LittleEndian.Uint32(hdr[0:4])
	body := make([]byte, size-7)
	if _, err := io.ReadFull(cl.c, body); err != nil {
		cl.t.Fatal(err)
	}
	return hdr[4], body
}

func TestNineP(t *testing.T) {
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
	cl := &client{t: t, c: c}

	var w writer
	w.u32(8192)
	w.str("9P2000")
	typ, body := cl.rpc(tVersion, w.buf)
	if typ != rVersion {
		t.Fatalf("version typ %d", typ)
	}
	r := &reader{buf: body}
	if r.u32() != 8192 || r.str() != "9P2000" {
		t.Fatal("version body")
	}

	w = writer{}
	w.u32(1)       // fid
	w.u32(noFid)   // afid
	w.str("")      // aname
	w.str("sujit") // uname
	typ, _ = cl.rpc(tAttach, w.buf)
	if typ != rAttach {
		t.Fatalf("attach %d", typ)
	}

	// Create file via walk-to-root fid clone + Tcreate.
	w = writer{}
	w.u32(1)
	w.u32(2)
	w.u16(0)
	typ, _ = cl.rpc(tWalk, w.buf)
	if typ != rWalk {
		t.Fatalf("walk clone %d", typ)
	}
	w = writer{}
	w.u32(2)
	w.str("hello.txt")
	w.u32(0644)
	w.u8(1) // OWRITE
	typ, _ = cl.rpc(tCreate, w.buf)
	if typ != rCreate {
		t.Fatalf("create %d", typ)
	}
	w = writer{}
	w.u32(2)
	w.u64(0)
	data := []byte("hello 9p")
	w.u32(uint32(len(data)))
	w.buf = append(w.buf, data...)
	typ, body = cl.rpc(tWrite, w.buf)
	if typ != rWrite {
		t.Fatalf("write %d", typ)
	}
	w = writer{}
	w.u32(2)
	typ, _ = cl.rpc(tClunk, w.buf)
	if typ != rClunk {
		t.Fatalf("clunk %d", typ)
	}

	// Walk to file, open, read.
	w = writer{}
	w.u32(1)
	w.u32(3)
	w.u16(1)
	w.str("hello.txt")
	typ, body = cl.rpc(tWalk, w.buf)
	if typ != rWalk {
		t.Fatalf("walk file %d body %v", typ, body)
	}
	w = writer{}
	w.u32(3)
	w.u8(0)
	typ, _ = cl.rpc(tOpen, w.buf)
	if typ != rOpen {
		t.Fatalf("open %d", typ)
	}
	w = writer{}
	w.u32(3)
	w.u64(0)
	w.u32(100)
	typ, body = cl.rpc(tRead, w.buf)
	if typ != rRead {
		t.Fatalf("read %d", typ)
	}
	r = &reader{buf: body}
	n := r.u32()
	if string(r.bytes(int(n))) != "hello 9p" {
		t.Fatal("read data")
	}
	// Walk to missing -> Rerror.
	w = writer{}
	w.u32(1)
	w.u32(4)
	w.u16(1)
	w.str("nope")
	typ, _ = cl.rpc(tWalk, w.buf)
	if typ != rError {
		t.Fatalf("walk missing typ %d want Rerror", typ)
	}
}
