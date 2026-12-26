package ninep

import (
	"net"
	"testing"
	"time"
)

func dialNineP(t *testing.T, version string) *client {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cl := &client{t: t, c: c}
	var w writer
	w.u32(8192)
	w.str(version)
	typ, body := cl.rpc(tVersion, w.buf)
	if typ != rVersion {
		t.Fatalf("version typ %d", typ)
	}
	r := &reader{buf: body}
	r.u32()
	if got := r.str(); got != version {
		t.Fatalf("version echo %q want %q", got, version)
	}
	return cl
}

// wstatPayload builds Twstat with no-change sentinels except name/length.
func wstatPayload(fid uint32, name string, length uint64, dotu bool) []byte {
	var st writer
	st.u16(0) // type
	st.u32(0) // dev
	st.buf = append(st.buf, make([]byte, 13)...)
	st.u32(^uint32(0)) // mode: no change
	st.u32(^uint32(0)) // atime
	st.u32(^uint32(0)) // mtime
	st.u64(length)
	st.str(name)
	st.str("") // uid
	st.str("") // gid
	st.str("") // muid
	if dotu {
		st.str("")   // extension
		st.u32(1000) // n_uid
		st.u32(1000) // n_gid
		st.u32(1000) // n_muid
	}
	var w writer
	w.u32(fid)
	w.u16(uint16(len(st.buf)))
	w.buf = append(w.buf, st.buf...)
	return w.buf
}

func TestNinePWstatRenameTruncate(t *testing.T) {
	cl := dialNineP(t, "9P2000")
	var w writer
	w.u32(1)
	w.u32(noFid)
	w.str("")
	w.str("sujit")
	if typ, _ := cl.rpc(tAttach, w.buf); typ != rAttach {
		t.Fatalf("attach %d", typ)
	}
	// Clone root fid, create file, write 10 bytes.
	w = writer{}
	w.u32(1)
	w.u32(2)
	w.u16(0)
	cl.rpc(tWalk, w.buf)
	w = writer{}
	w.u32(2)
	w.str("old.txt")
	w.u32(0644)
	w.u8(1)
	if typ, _ := cl.rpc(tCreate, w.buf); typ != rCreate {
		t.Fatalf("create %d", typ)
	}
	w = writer{}
	w.u32(2)
	w.u64(0)
	data := []byte("0123456789")
	w.u32(uint32(len(data)))
	w.buf = append(w.buf, data...)
	cl.rpc(tWrite, w.buf)

	// Truncate to 4 via Twstat (name "" = no change).
	if typ, body := cl.rpc(tWstat, wstatPayload(2, "", 4, false)); typ != rWstat {
		t.Fatalf("wstat truncate typ %d body %v", typ, body)
	}
	// Rename old.txt -> new.txt (length ^0 = no change).
	if typ, body := cl.rpc(tWstat, wstatPayload(2, "new.txt", ^uint64(0), false)); typ != rWstat {
		t.Fatalf("wstat rename typ %d body %v", typ, body)
	}
	w = writer{}
	w.u32(2)
	cl.rpc(tClunk, w.buf)

	// Old name gone, new name reads truncated content.
	w = writer{}
	w.u32(1)
	w.u32(3)
	w.u16(1)
	w.str("old.txt")
	if typ, _ := cl.rpc(tWalk, w.buf); typ != rError {
		t.Fatalf("walk old name typ %d want Rerror", typ)
	}
	w = writer{}
	w.u32(1)
	w.u32(3)
	w.u16(1)
	w.str("new.txt")
	if typ, _ := cl.rpc(tWalk, w.buf); typ != rWalk {
		t.Fatalf("walk new name %d", typ)
	}
	w = writer{}
	w.u32(3)
	w.u8(0)
	cl.rpc(tOpen, w.buf)
	w = writer{}
	w.u32(3)
	w.u64(0)
	w.u32(100)
	typ, body := cl.rpc(tRead, w.buf)
	if typ != rRead {
		t.Fatalf("read %d", typ)
	}
	r := &reader{buf: body}
	n := r.u32()
	if string(r.bytes(int(n))) != "0123" {
		t.Fatalf("truncated content %q", body)
	}
	// Extend to 6 (zero-filled) and check Tstat size.
	if typ, _ := cl.rpc(tWstat, wstatPayload(3, "", 6, false)); typ != rWstat {
		t.Fatalf("wstat extend %d", typ)
	}
	w = writer{}
	w.u32(3)
	typ, body = cl.rpc(tStat, w.buf)
	if typ != rStat {
		t.Fatalf("stat %d", typ)
	}
	r = &reader{buf: body}
	r.u16() // outer size
	r.u16() // type
	r.u32() // dev
	r.bytes(13)
	r.u32() // mode
	r.u32() // atime
	r.u32() // mtime
	if size := r.u64(); size != 6 {
		t.Fatalf("stat size %d want 6", size)
	}
	if name := r.str(); name != "new.txt" {
		t.Fatalf("stat name %q", name)
	}
}

func TestNinePAuthAndDotU(t *testing.T) {
	cl := dialNineP(t, "9P2000.u")
	// Tauth with .u n_uname extension field.
	var w writer
	w.u32(10) // afid
	w.str("") // aname
	w.str("sujit")
	w.u32(1000) // n_uname
	typ, body := cl.rpc(tAuth, w.buf)
	if typ != rAuth {
		t.Fatalf("auth typ %d body %v", typ, body)
	}
	if len(body) != 13 || body[0] != qidAuth {
		t.Fatalf("Rauth qid %v want QTAUTH", body)
	}
	// Attach with the afid + n_uname.
	w = writer{}
	w.u32(1)
	w.u32(10)
	w.str("")
	w.str("sujit")
	w.u32(1000)
	if typ, body := cl.rpc(tAttach, w.buf); typ != rAttach {
		t.Fatalf("attach with afid typ %d body %v", typ, body)
	}
	// Attach with bogus afid -> Rerror carrying errno (.u).
	w = writer{}
	w.u32(2)
	w.u32(99)
	w.str("")
	w.str("sujit")
	w.u32(1000)
	typ, body = cl.rpc(tAttach, w.buf)
	if typ != rError {
		t.Fatalf("attach bogus afid typ %d", typ)
	}
	r := &reader{buf: body}
	_ = r.str()
	if r.err || r.off+4 > len(body) {
		t.Fatalf("Rerror missing errno: %v", body)
	}
	// Create a file, then Tstat must carry .u extension fields.
	w = writer{}
	w.u32(1)
	w.u32(3)
	w.u16(0)
	cl.rpc(tWalk, w.buf)
	w = writer{}
	w.u32(3)
	w.str("u.txt")
	w.u32(0644)
	w.u8(1)
	w.str("") // .u extension in Tcreate, tolerated
	if typ, _ := cl.rpc(tCreate, w.buf); typ != rCreate {
		t.Fatalf("create %d", typ)
	}
	w = writer{}
	w.u32(3)
	typ, body = cl.rpc(tStat, w.buf)
	if typ != rStat {
		t.Fatalf("stat %d", typ)
	}
	r = &reader{buf: body}
	outer := int(r.u16())
	if outer != len(body)-2 {
		t.Fatalf("stat outer size %d body %d", outer, len(body))
	}
	r.u16()
	r.u32()
	r.bytes(13)
	r.u32()
	r.u32()
	r.u32()
	r.u64()
	if name := r.str(); name != "u.txt" {
		t.Fatalf("stat name %q", name)
	}
	r.str() // uid
	r.str() // gid
	r.str() // muid
	r.str() // extension
	r.u32() // n_uid
	r.u32() // n_gid
	r.u32() // n_muid
	if r.err || r.off != len(body) {
		t.Fatalf("stat .u parse off=%d len=%d err=%v", r.off, len(body), r.err)
	}
	// Twstat with .u fields: rename.
	if typ, body := cl.rpc(tWstat, wstatPayload(3, "u2.txt", ^uint64(0), true)); typ != rWstat {
		t.Fatalf("wstat .u typ %d body %v", typ, body)
	}
}
