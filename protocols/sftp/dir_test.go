package sftp

import (
	"net"
	"strings"
	"testing"
	"time"
)

func dialSFTP(t *testing.T, opts Options) *client {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &client{t: t, c: conn}
	w := &writer{}
	w.u32(3)
	pkt := cl.send(PktInit, w.b)
	if pkt.Type != PktVersion {
		t.Fatalf("expected VERSION got %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	if v := r.u32(); v != 3 {
		t.Fatalf("version %d", v)
	}
	exts := map[string]string{}
	for r.off < len(r.b) {
		name := r.str()
		exts[name] = r.str()
	}
	if r.err != nil || exts["posix-rename@openssh.com"] != "1" ||
		exts["statvfs@openssh.com"] != "2" {
		t.Fatalf("extensions %v err=%v", exts, r.err)
	}
	return cl
}

func handleOf(t *testing.T, pkt Packet) string {
	t.Helper()
	if pkt.Type != PktHandle {
		t.Fatalf("expected HANDLE got type %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	r.u32()
	h := r.str()
	if r.err != nil || h == "" {
		t.Fatalf("handle %q err=%v", h, r.err)
	}
	return h
}

type nameEntry struct {
	name, longname string
	perm           uint32
	size           uint64
}

func nameEntries(t *testing.T, pkt Packet) []nameEntry {
	t.Helper()
	if pkt.Type != PktName {
		t.Fatalf("expected NAME got type %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	r.u32()
	count := r.u32()
	var out []nameEntry
	for i := uint32(0); i < count; i++ {
		e := nameEntry{name: r.str(), longname: r.str()}
		a := r.parseAttrs()
		e.perm, e.size = a.perm, a.size
		out = append(out, e)
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	return out
}

func attrsOf(t *testing.T, pkt Packet) attrs {
	t.Helper()
	if pkt.Type != PktAttrs {
		t.Fatalf("expected ATTRS got type %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	r.u32()
	a := r.parseAttrs()
	if r.err != nil {
		t.Fatal(r.err)
	}
	return a
}

func TestServeDirsSymlinksRename(t *testing.T) {
	cl := dialSFTP(t, Options{
		Files: map[string][]byte{"/hello.txt": []byte("hello"), "/docs/readme": []byte("r")},
	})
	req := uint32(0)
	next := func() uint32 { req++; return req }
	sendStr := func(typ uint8, s string) Packet {
		w := &writer{}
		w.u32(next()).str(s)
		return cl.send(typ, w.b)
	}

	// OPENDIR/READDIR root, then EOF.
	dirHandle := handleOf(t, sendStr(PktOpendir, "/"))
	w := &writer{}
	w.u32(next()).str(dirHandle)
	entries := nameEntries(t, cl.send(PktReaddir, w.b))
	names := []string{}
	for _, e := range entries {
		names = append(names, e.name)
	}
	// Sorted children with . and .. first.
	want := []string{".", "..", "docs", "hello.txt"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("readdir names %v want %v", names, want)
	}
	for _, e := range entries {
		if e.name == "docs" && e.perm&0o170000 != 0o040000 {
			t.Fatalf("docs perm %o not directory", e.perm)
		}
		if e.name == "hello.txt" && (e.size != 5 || !strings.Contains(e.longname, "hello.txt")) {
			t.Fatalf("hello entry %+v", e)
		}
	}
	w = &writer{}
	w.u32(next()).str(dirHandle)
	if code := statusCode(t, cl.send(PktReaddir, w.b)); code != StatusEOF {
		t.Fatalf("readdir eof status %d", code)
	}
	// OPENDIR on a file / missing path.
	if code := statusCode(t, sendStr(PktOpendir, "/hello.txt")); code != StatusFailure {
		t.Fatalf("opendir file status %d", code)
	}
	if code := statusCode(t, sendStr(PktOpendir, "/missing")); code != StatusNoSuchFile {
		t.Fatalf("opendir missing status %d", code)
	}

	// MKDIR real: create, duplicate fails, appears in listing, RMDIR.
	w = &writer{}
	w.u32(next()).str("/sub").u32(0)
	if code := statusCode(t, cl.send(PktMkdir, w.b)); code != StatusOK {
		t.Fatalf("mkdir status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/sub").u32(0)
	if code := statusCode(t, cl.send(PktMkdir, w.b)); code != StatusFailure {
		t.Fatalf("mkdir dup status %d", code)
	}
	if a := attrsOf(t, sendStr(PktStat, "/sub")); a.perm&0o170000 != 0o040000 {
		t.Fatalf("sub perm %o", a.perm)
	}
	// RMDIR non-empty fails (docs has readme), empty succeeds.
	if code := statusCode(t, sendStr(PktRmdir, "/docs")); code != StatusFailure {
		t.Fatalf("rmdir nonempty status %d", code)
	}
	if code := statusCode(t, sendStr(PktRmdir, "/sub")); code != StatusOK {
		t.Fatalf("rmdir status %d", code)
	}
	if code := statusCode(t, sendStr(PktStat, "/sub")); code != StatusNoSuchFile {
		t.Fatalf("stat removed dir status %d", code)
	}

	// SYMLINK + READLINK + STAT follows, LSTAT doesn't.
	w = &writer{}
	w.u32(next()).str("/link.txt").str("hello.txt")
	if code := statusCode(t, cl.send(PktSymlink, w.b)); code != StatusOK {
		t.Fatalf("symlink status %d", code)
	}
	entries = nameEntries(t, sendStr(PktReadlink, "/link.txt"))
	if len(entries) != 1 || entries[0].name != "hello.txt" {
		t.Fatalf("readlink entries %+v", entries)
	}
	if a := attrsOf(t, sendStr(PktStat, "/link.txt")); a.size != 5 || a.perm&0o170000 != 0o100000 {
		t.Fatalf("stat through symlink %+v", a)
	}
	if a := attrsOf(t, sendStr(PktLstat, "/link.txt")); a.perm&0o170000 != 0o120000 {
		t.Fatalf("lstat perm %o not symlink", a.perm)
	}
	if code := statusCode(t, sendStr(PktReadlink, "/hello.txt")); code != StatusFailure {
		t.Fatalf("readlink non-link status %d", code)
	}
	// OPEN through symlink reads the target.
	w = &writer{}
	w.u32(next()).str("/link.txt").u32(FlagRead).u32(0)
	fh := handleOf(t, cl.send(PktOpen, w.b))
	// FSTAT on the handle.
	w = &writer{}
	w.u32(next()).str(fh)
	if a := attrsOf(t, cl.send(PktFstat, w.b)); a.size != 5 {
		t.Fatalf("fstat size %d", a.size)
	}
	// FSETSTAT truncate via handle, then SETSTAT chmod by path.
	w = &writer{}
	w.u32(next()).str(fh).u32(0x1).u64(2)
	if code := statusCode(t, cl.send(PktFsetstat, w.b)); code != StatusOK {
		t.Fatalf("fsetstat status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/hello.txt").u32(0x4).u32(0o100600)
	if code := statusCode(t, cl.send(PktSetstat, w.b)); code != StatusOK {
		t.Fatalf("setstat status %d", code)
	}
	if a := attrsOf(t, sendStr(PktStat, "/hello.txt")); a.size != 2 || a.perm&0o777 != 0o600 {
		t.Fatalf("after setstat size=%d perm=%o", a.size, a.perm)
	}
	w = &writer{}
	w.u32(next()).str(fh)
	cl.send(PktClose, w.b)

	// RENAME: v3 fails when destination exists; posix-rename overwrites.
	rename := func(typ uint8, oldPath, newPath string) Packet {
		w := &writer{}
		if typ == PktExtended {
			w.u32(next()).str("posix-rename@openssh.com").str(oldPath).str(newPath)
		} else {
			w.u32(next()).str(oldPath).str(newPath)
		}
		return cl.send(typ, w.b)
	}
	if code := statusCode(t, rename(PktRename, "/hello.txt", "/docs/readme")); code != StatusFailure {
		t.Fatalf("rename onto existing status %d", code)
	}
	if code := statusCode(t, rename(PktExtended, "/hello.txt", "/docs/readme")); code != StatusOK {
		t.Fatalf("posix-rename status %d", code)
	}
	if a := attrsOf(t, sendStr(PktStat, "/docs/readme")); a.size != 2 {
		t.Fatalf("posix-renamed size %d", a.size)
	}
	if code := statusCode(t, sendStr(PktStat, "/hello.txt")); code != StatusNoSuchFile {
		t.Fatalf("stat renamed-away status %d", code)
	}
	// Plain rename of a directory moves children too.
	if code := statusCode(t, rename(PktRename, "/docs", "/papers")); code != StatusOK {
		t.Fatalf("rename dir status %d", code)
	}
	if a := attrsOf(t, sendStr(PktStat, "/papers/readme")); a.size != 2 {
		t.Fatalf("moved child size %d", a.size)
	}
	if code := statusCode(t, rename(PktRename, "/papers", "/papers/inner")); code != StatusFailure {
		t.Fatalf("rename into itself status %d", code)
	}

	// statvfs extension + unknown extension.
	w = &writer{}
	w.u32(next()).str("statvfs@openssh.com").str("/")
	pkt := cl.send(PktExtended, w.b)
	if pkt.Type != PktExtendedReply {
		t.Fatalf("statvfs reply type %d", pkt.Type)
	}
	r := &reader{b: pkt.Payload}
	r.u32()
	bsize, frsize, blocks := r.u64(), r.u64(), r.u64()
	if r.err != nil || bsize != 4096 || frsize != 4096 || blocks != 1<<20 {
		t.Fatalf("statvfs bsize=%d frsize=%d blocks=%d err=%v", bsize, frsize, blocks, r.err)
	}
	// Remaining 8 u64 fields present.
	for i := 0; i < 8; i++ {
		r.u64()
	}
	if r.err != nil || r.off != len(r.b) {
		t.Fatalf("statvfs trailing err=%v off=%d len=%d", r.err, r.off, len(r.b))
	}
	w = &writer{}
	w.u32(next()).str("bogus@openssh.com").str("/")
	if code := statusCode(t, cl.send(PktExtended, w.b)); code != StatusOpUnsupported {
		t.Fatalf("unknown extension status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("statvfs@openssh.com").str("/missing")
	if code := statusCode(t, cl.send(PktExtended, w.b)); code != StatusNoSuchFile {
		t.Fatalf("statvfs missing status %d", code)
	}
}
