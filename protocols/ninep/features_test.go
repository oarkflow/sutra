package ninep

import "testing"

// Raw-wire 9P2000.L session: version negotiation, Tlcreate/Tlopen,
// Tgetattr/Tsetattr, Tsymlink/Treadlink, Tmknod, Tmkdir, Treaddir,
// Trenameat/Tunlinkat, Tfsync, Tstatfs, Tlock/Tgetlock, Rlerror errno,
// and Tflush.
func TestNinePDotL(t *testing.T) {
	cl := dialNineP(t, "9P2000.L") // asserts version echo

	rpc := func(typ uint8, build func(w *writer)) (uint8, []byte) {
		var w writer
		build(&w)
		return cl.rpc(typ, w.buf)
	}
	must := func(name string, got, want uint8) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: reply type %d, want %d", name, got, want)
		}
	}

	// Attach root fid 1.
	typ, _ := rpc(tAttach, func(w *writer) {
		w.u32(1)
		w.u32(noFid)
		w.str("")
		w.str("sujit")
	})
	must("attach", typ, rAttach)

	// Tmkdir dir fid1 "sub" mode 0755 gid 0 -> Rmkdir qid dir.
	typ, body := rpc(tMkdir, func(w *writer) {
		w.u32(1)
		w.str("sub")
		w.u32(0755)
		w.u32(0)
	})
	must("mkdir", typ, rMkdir)
	if len(body) != 13 || body[0] != qidDir {
		t.Fatalf("mkdir qid %v", body)
	}

	// Clone root to fid 2, Tlcreate file.txt, write via Twrite.
	rpc(tWalk, func(w *writer) { w.u32(1); w.u32(2); w.u16(0) })
	typ, body = rpc(tLcreate, func(w *writer) {
		w.u32(2)
		w.str("file.txt")
		w.u32(0x241) // O_CREAT|O_TRUNC|O_WRONLY-ish flags
		w.u32(0640)
		w.u32(0)
	})
	must("lcreate", typ, rLcreate)
	if len(body) != 17 {
		t.Fatalf("lcreate body %d bytes", len(body))
	}
	typ, _ = rpc(tWrite, func(w *writer) {
		w.u32(2)
		w.u64(0)
		data := []byte("dotl data")
		w.u32(uint32(len(data)))
		w.buf = append(w.buf, data...)
	})
	must("write", typ, rWrite)

	// Tgetattr fid2: valid mask, qid, mode 0100640, size 9.
	typ, body = rpc(tGetattr, func(w *writer) { w.u32(2); w.u64(0x7ff) })
	must("getattr", typ, rGetattr)
	r := &reader{buf: body}
	if valid := r.u64(); valid != 0x7ff {
		t.Fatalf("getattr valid %#x", valid)
	}
	r.bytes(13) // qid
	if mode := r.u32(); mode != 0100640 {
		t.Fatalf("getattr mode %#o want 0100640", mode)
	}
	r.u32() // uid
	r.u32() // gid
	r.u64() // nlink
	r.u64() // rdev
	if size := r.u64(); size != 9 {
		t.Fatalf("getattr size %d", size)
	}
	if r.err {
		t.Fatal("getattr parse")
	}

	// Tsetattr: chmod 0600 + truncate to 4.
	typ, _ = rpc(tSetattr, func(w *writer) {
		w.u32(2)
		w.u32(1 | 8) // valid: mode|size
		w.u32(0600)
		w.u32(0)
		w.u32(0)
		w.u64(4)
		w.u64(0)
		w.u64(0)
		w.u64(0)
		w.u64(0)
	})
	must("setattr", typ, rSetattr)
	typ, body = rpc(tGetattr, func(w *writer) { w.u32(2); w.u64(0x7ff) })
	r = &reader{buf: body}
	r.u64()
	r.bytes(13)
	if mode := r.u32(); mode != 0100600 {
		t.Fatalf("after setattr mode %#o", mode)
	}
	r.u32()
	r.u32()
	r.u64()
	r.u64()
	if size := r.u64(); size != 4 {
		t.Fatalf("after setattr size %d", size)
	}

	// Tsymlink fid1 "link" -> "file.txt"; walk to it, Treadlink.
	typ, body = rpc(tSymlink, func(w *writer) {
		w.u32(1)
		w.str("link")
		w.str("file.txt")
		w.u32(0)
	})
	must("symlink", typ, rSymlink)
	if body[0] != qidSymlink {
		t.Fatalf("symlink qid type %#x", body[0])
	}
	typ, _ = rpc(tWalk, func(w *writer) { w.u32(1); w.u32(3); w.u16(1); w.str("link") })
	must("walk link", typ, rWalk)
	typ, body = rpc(tReadlink, func(w *writer) { w.u32(3) })
	must("readlink", typ, rReadlink)
	if got := (&reader{buf: body}).str(); got != "file.txt" {
		t.Fatalf("readlink %q", got)
	}

	// Tmknod fid1 "null" mode S_IFCHR|0666 major 1 minor 3.
	typ, _ = rpc(tMknod, func(w *writer) {
		w.u32(1)
		w.str("null")
		w.u32(0020000 | 0666)
		w.u32(1)
		w.u32(3)
		w.u32(0)
	})
	must("mknod", typ, rMknod)

	// Treaddir root fid1 offset 0: entries file.txt, link, null, sub.
	typ, body = rpc(tReaddir, func(w *writer) { w.u32(1); w.u64(0); w.u32(8192) })
	must("readdir", typ, rReaddir)
	r = &reader{buf: body}
	n := int(r.u32())
	if n != len(body)-4 {
		t.Fatalf("readdir count %d body %d", n, len(body))
	}
	names := map[string]uint8{}
	for r.off < len(body) {
		r.bytes(13) // qid
		r.u64()     // cookie
		dt := r.u8()
		names[r.str()] = dt
	}
	if r.err || names["file.txt"] != 8 || names["sub"] != 4 ||
		names["link"] != 10 || names["null"] != 8 {
		t.Fatalf("readdir entries %v err=%v", names, r.err)
	}
	// Paged readdir: offset cookie 2 returns the rest.
	typ, body = rpc(tReaddir, func(w *writer) { w.u32(1); w.u64(2); w.u32(8192) })
	must("readdir page", typ, rReaddir)
	r = &reader{buf: body}
	r.u32()
	count := 0
	for r.off < len(body) {
		r.bytes(13)
		r.u64()
		r.u8()
		r.str()
		count++
	}
	if count != 2 {
		t.Fatalf("readdir page count %d", count)
	}

	// Tlopen the file via walk fid 4 (flags O_RDONLY).
	rpc(tWalk, func(w *writer) { w.u32(1); w.u32(4); w.u16(1); w.str("file.txt") })
	typ, body = rpc(tLopen, func(w *writer) { w.u32(4); w.u32(0) })
	must("lopen", typ, rLopen)
	if len(body) != 17 {
		t.Fatalf("lopen body %d", len(body))
	}
	typ, body = rpc(tRead, func(w *writer) { w.u32(4); w.u64(0); w.u32(100) })
	must("read", typ, rRead)
	r = &reader{buf: body}
	if got := string(r.bytes(int(r.u32()))); got != "dotl" {
		t.Fatalf("read after truncate %q", got)
	}

	// Tfsync, Tstatfs, Tlock, Tgetlock.
	typ, _ = rpc(tFsync, func(w *writer) { w.u32(4); w.u32(0) })
	must("fsync", typ, rFsync)
	typ, body = rpc(tStatfs, func(w *writer) { w.u32(1) })
	must("statfs", typ, rStatfs)
	if len(body) != 4+4+8*6+4 {
		t.Fatalf("statfs body %d", len(body))
	}
	typ, body = rpc(tLock, func(w *writer) {
		w.u32(4)
		w.u8(1) // F_WRLCK
		w.u32(0)
		w.u64(0)
		w.u64(0)
		w.u32(1234)
		w.str("client")
	})
	must("lock", typ, rLock)
	if len(body) != 1 || body[0] != 0 {
		t.Fatalf("lock status %v", body)
	}
	typ, body = rpc(tGetlock, func(w *writer) {
		w.u32(4)
		w.u8(1)
		w.u64(0)
		w.u64(0)
		w.u32(1234)
		w.str("client")
	})
	must("getlock", typ, rGetlock)
	if body[0] != 2 { // F_UNLCK
		t.Fatalf("getlock type %d", body[0])
	}

	// Trenameat: file.txt -> sub/moved.txt (walk fid 5 to sub).
	rpc(tWalk, func(w *writer) { w.u32(1); w.u32(5); w.u16(1); w.str("sub") })
	typ, _ = rpc(tRenameat, func(w *writer) {
		w.u32(1)
		w.str("file.txt")
		w.u32(5)
		w.str("moved.txt")
	})
	must("renameat", typ, rRenameat)
	typ, _ = rpc(tWalk, func(w *writer) { w.u32(5); w.u32(6); w.u16(1); w.str("moved.txt") })
	must("walk moved", typ, rWalk)

	// Tunlinkat: removing dir without AT_REMOVEDIR -> Rlerror EISDIR;
	// missing name -> ENOENT; file removal works.
	typ, body = rpc(tUnlinkat, func(w *writer) { w.u32(1); w.str("sub"); w.u32(0) })
	must("unlinkat dir no flag", typ, rLerror)
	if errno := (&reader{buf: body}).u32(); errno != errnoEISDIR {
		t.Fatalf("unlinkat dir errno %d", errno)
	}
	typ, body = rpc(tUnlinkat, func(w *writer) { w.u32(1); w.str("nope"); w.u32(0) })
	must("unlinkat missing", typ, rLerror)
	if errno := (&reader{buf: body}).u32(); errno != errnoENOENT {
		t.Fatalf("unlinkat missing errno %d", errno)
	}
	typ, _ = rpc(tUnlinkat, func(w *writer) { w.u32(5); w.str("moved.txt"); w.u32(0) })
	must("unlinkat file", typ, rUnlinkat)
	typ, _ = rpc(tUnlinkat, func(w *writer) { w.u32(1); w.str("sub"); w.u32(0x200) })
	must("unlinkat rmdir", typ, rUnlinkat)

	// Trename fid3 (link) -> link2, then readlink still works via fid.
	typ, _ = rpc(tRename, func(w *writer) { w.u32(3); w.str("link2") })
	must("rename", typ, rRename)
	typ, body = rpc(tReadlink, func(w *writer) { w.u32(3) })
	must("readlink renamed", typ, rReadlink)

	// Tflush oldtag -> Rflush.
	typ, _ = rpc(tFlush, func(w *writer) { w.u16(999) })
	must("flush", typ, rFlush)
}

func TestNinePFlushPlain(t *testing.T) {
	cl := dialNineP(t, "9P2000")
	var w writer
	w.u16(42)
	typ, _ := cl.rpc(tFlush, w.buf)
	if typ != rFlush {
		t.Fatalf("flush reply %d want Rflush %d", typ, rFlush)
	}
	// .L message without .L negotiation -> Rerror (not Rlerror).
	w = writer{}
	w.u32(1)
	w.u64(0)
	typ, _ = cl.rpc(tGetattr, w.buf)
	if typ != rError {
		t.Fatalf("getattr in 9P2000 session: %d want Rerror", typ)
	}
}
