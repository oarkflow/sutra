package sftp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestServeOpenSSHExtensions(t *testing.T) {
	big := bytes.Repeat([]byte("x"), MaxReadLength+1000)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Files: map[string][]byte{"/hello.txt": []byte("hello"), "/big.bin": big},
		Dirs:  []string{"/docs"},
	})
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

	// INIT -> VERSION advertises the new extensions.
	w := &writer{}
	w.u32(3)
	pkt := cl.send(PktInit, w.b)
	if pkt.Type != PktVersion {
		t.Fatalf("expected VERSION got %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	r.u32()
	exts := map[string]string{}
	for r.off < len(r.b) {
		name := r.str()
		exts[name] = r.str()
	}
	for _, name := range []string{ExtLimits, ExtFsync, ExtHardlink, ExtExpandPath} {
		if exts[name] != "1" {
			t.Fatalf("extension %s = %q (all %v)", name, exts[name], exts)
		}
	}

	req := uint32(0)
	next := func() uint32 { req++; return req }
	extended := func(name string, fill func(w *writer)) Packet {
		w := &writer{}
		w.u32(next()).str(name)
		if fill != nil {
			fill(w)
		}
		return cl.send(PktExtended, w.b)
	}

	// limits@openssh.com reply.
	pkt = extended(ExtLimits, nil)
	if pkt.Type != PktExtendedReply {
		t.Fatalf("limits reply type %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	r.u32()
	maxPacket, maxRead, maxWrite, maxHandles := r.u64(), r.u64(), r.u64(), r.u64()
	if r.err != nil || maxPacket != MaxPacket || maxRead != MaxReadLength ||
		maxWrite != MaxWriteLength || maxHandles != 0 {
		t.Fatalf("limits packet=%d read=%d write=%d handles=%d err=%v",
			maxPacket, maxRead, maxWrite, maxHandles, r.err)
	}

	// READ honours the advertised max-read cap (short read).
	w = &writer{}
	w.u32(next()).str("/big.bin").u32(FlagRead)
	w.b = append(w.b, (&writer{}).u32(0).b...)
	bigHandle := handleOf(t, cl.send(PktOpen, w.b))
	w = &writer{}
	w.u32(next()).str(bigHandle).u64(0).u32(1 << 30)
	pkt = cl.send(PktRead, w.b)
	if pkt.Type != PktData {
		t.Fatalf("read reply type %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	r.u32()
	if data := r.bytes(); len(data) != MaxReadLength {
		t.Fatalf("read returned %d bytes, want cap %d", len(data), MaxReadLength)
	}

	// fsync@openssh.com: valid file handle ok, bad handle and
	// directory handle fail.
	pkt = extended(ExtFsync, func(w *writer) { w.str(bigHandle) })
	if code := statusCode(t, pkt); code != StatusOK {
		t.Fatalf("fsync status %d", code)
	}
	pkt = extended(ExtFsync, func(w *writer) { w.str("nope") })
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("fsync bad handle status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/docs")
	dirHandle := handleOf(t, cl.send(PktOpendir, w.b))
	pkt = extended(ExtFsync, func(w *writer) { w.str(dirHandle) })
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("fsync dir status %d", code)
	}

	// hardlink@openssh.com: shared node semantics.
	pkt = extended(ExtHardlink, func(w *writer) {
		w.str("/hello.txt").str("/docs/hello-link.txt")
	})
	if code := statusCode(t, pkt); code != StatusOK {
		t.Fatalf("hardlink status %d", code)
	}
	// Write via the link, read via the original.
	w = &writer{}
	w.u32(next()).str("/docs/hello-link.txt").u32(FlagWrite | FlagTrunc)
	w.b = append(w.b, (&writer{}).u32(0).b...)
	linkHandle := handleOf(t, cl.send(PktOpen, w.b))
	w = &writer{}
	w.u32(next()).str(linkHandle).u64(0).bytes([]byte("shared!"))
	if code := statusCode(t, cl.send(PktWrite, w.b)); code != StatusOK {
		t.Fatalf("write via link status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/hello.txt")
	if a := attrsOf(t, cl.send(PktStat, w.b)); a.size != uint64(len("shared!")) {
		t.Fatalf("original size %d after write via hardlink", a.size)
	}
	// Removing one name leaves the other.
	w = &writer{}
	w.u32(next()).str("/hello.txt")
	if code := statusCode(t, cl.send(PktRemove, w.b)); code != StatusOK {
		t.Fatalf("remove original status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/docs/hello-link.txt")
	if a := attrsOf(t, cl.send(PktStat, w.b)); a.size != uint64(len("shared!")) {
		t.Fatalf("link size %d after removing original", a.size)
	}
	// Errors: existing destination, directory source, missing source.
	pkt = extended(ExtHardlink, func(w *writer) {
		w.str("/docs/hello-link.txt").str("/big.bin")
	})
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("hardlink onto existing status %d", code)
	}
	pkt = extended(ExtHardlink, func(w *writer) { w.str("/docs").str("/docs2") })
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("hardlink directory status %d", code)
	}
	pkt = extended(ExtHardlink, func(w *writer) { w.str("/missing").str("/x") })
	if code := statusCode(t, pkt); code != StatusNoSuchFile {
		t.Fatalf("hardlink missing status %d", code)
	}

	// expand-path@openssh.com.
	for in, want := range map[string]string{
		"~":                "/",
		"~/docs":           "/docs",
		"~sujit/notes":     "/sujit/notes",
		"relative/path":    "/relative/path",
		"/docs/../big.bin": "/big.bin",
		"./a/./b":          "/a/b",
		"/does/not/exist":  "/does/not/exist", // no existence check
	} {
		pkt = extended(ExtExpandPath, func(w *writer) { w.str(in) })
		entries := nameEntries(t, pkt)
		if len(entries) != 1 || entries[0].name != want {
			t.Fatalf("expand-path %q -> %+v, want %q", in, entries, want)
		}
	}
}
