package sftp

import (
	"net"
	"testing"
	"time"
)

func TestPacketCodec(t *testing.T) {
	b := EncodePacket(PktOpen, []byte{0, 0, 0, 1, 0, 0, 0, 1, '/'})
	pkt, err := DecodePacket(b)
	if err != nil || pkt.Type != PktOpen || len(pkt.Payload) != 9 {
		t.Fatalf("packet %+v err=%v", pkt, err)
	}
	if _, err := DecodePacket(b[:4]); err == nil {
		t.Fatal("short packet accepted")
	}
	if _, err := DecodePacket(append(b, 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}

type client struct {
	t *testing.T
	c net.Conn
}

func (cl *client) send(typ uint8, payload []byte) Packet {
	cl.t.Helper()
	if err := WritePacket(cl.c, typ, payload); err != nil {
		cl.t.Fatal(err)
	}
	pkt, err := ReadPacket(cl.c)
	if err != nil {
		cl.t.Fatal(err)
	}
	return pkt
}

func statusCode(t *testing.T, pkt Packet) uint32 {
	t.Helper()
	if pkt.Type != PktStatus {
		t.Fatalf("expected STATUS, got type %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	_ = r.u32() // req id
	code := r.u32()
	if r.err != nil {
		t.Fatal(r.err)
	}
	return code
}

func TestServeFileFlow(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Files: map[string][]byte{"/hello.txt": []byte("hello sftp")}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &client{t: t, c: conn}

	// INIT -> VERSION 3
	w := &writer{}
	w.u32(3)
	pkt := cl.send(PktInit, w.b)
	if pkt.Type != PktVersion {
		t.Fatalf("expected VERSION, got %d", pkt.Type)
	}
	if v := (&reader{b: pkt.Payload}).u32(); v != 3 {
		t.Fatalf("version = %d", v)
	}

	open := func(reqID uint32, name string, pflags uint32) Packet {
		w := &writer{}
		w.u32(reqID).str(name).u32(pflags).u32(0) // empty attrs
		return cl.send(PktOpen, w.b)
	}
	// Open existing, read it.
	pkt = open(1, "/hello.txt", FlagRead)
	if pkt.Type != PktHandle {
		t.Fatalf("expected HANDLE, got %d (%v)", pkt.Type, pkt.Payload)
	}
	r := &reader{b: pkt.Payload}
	_ = r.u32()
	handle := r.str()
	if r.err != nil || handle == "" {
		t.Fatalf("handle %q err=%v", handle, r.err)
	}
	w = &writer{}
	w.u32(2).str(handle).u64(0).u32(64)
	pkt = cl.send(PktRead, w.b)
	if pkt.Type != PktData {
		t.Fatalf("expected DATA, got %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	_ = r.u32()
	if data := string(r.bytes()); data != "hello sftp" {
		t.Fatalf("data = %q", data)
	}
	// Read at EOF -> STATUS EOF.
	w = &writer{}
	w.u32(3).str(handle).u64(10).u32(64)
	if code := statusCode(t, cl.send(PktRead, w.b)); code != StatusEOF {
		t.Fatalf("eof status = %d", code)
	}
	// Close, then bad-handle read fails.
	w = &writer{}
	w.u32(4).str(handle)
	if code := statusCode(t, cl.send(PktClose, w.b)); code != StatusOK {
		t.Fatalf("close status = %d", code)
	}
	w = &writer{}
	w.u32(5).str(handle).u64(0).u32(1)
	if code := statusCode(t, cl.send(PktRead, w.b)); code != StatusFailure {
		t.Fatalf("bad handle status = %d", code)
	}

	// Create + write + stat + remove a new file.
	pkt = open(6, "/new.bin", FlagWrite|FlagCreat|FlagTrunc)
	if pkt.Type != PktHandle {
		t.Fatalf("create: expected HANDLE got %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	_ = r.u32()
	handle = r.str()
	w = &writer{}
	w.u32(7).str(handle).u64(0).bytes([]byte("abcde"))
	if code := statusCode(t, cl.send(PktWrite, w.b)); code != StatusOK {
		t.Fatalf("write status = %d", code)
	}
	w = &writer{}
	w.u32(8).str("/new.bin")
	pkt = cl.send(PktStat, w.b)
	if pkt.Type != PktAttrs {
		t.Fatalf("expected ATTRS got %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	_ = r.u32()
	flags := r.u32()
	if flags&0x1 == 0 || r.u64() != 5 {
		t.Fatalf("attrs flags=%x size mismatch", flags)
	}
	w = &writer{}
	w.u32(9).str("/new.bin")
	if code := statusCode(t, cl.send(PktRemove, w.b)); code != StatusOK {
		t.Fatalf("remove status = %d", code)
	}
	// Missing file open (no CREAT) and stat.
	if code := statusCode(t, open(10, "/missing", FlagRead)); code != StatusNoSuchFile {
		t.Fatalf("missing open status = %d", code)
	}
	// OPENDIR is implemented now; an unknown packet type is unsupported.
	w = &writer{}
	w.u32(11).str("/")
	if pkt := cl.send(PktOpendir, w.b); pkt.Type != PktHandle {
		t.Fatalf("opendir expected HANDLE got %d", pkt.Type)
	}
	w = &writer{}
	w.u32(12)
	if code := statusCode(t, cl.send(99, w.b)); code != StatusOpUnsupported {
		t.Fatalf("unknown op status = %d", code)
	}
}
