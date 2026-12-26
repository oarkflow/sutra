package ninep

import (
	"net"
	"testing"
	"time"
)

// dialL connects a second 9P2000.L client to an existing server.
func dialL(t *testing.T, addr string) *client {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	cl := &client{t: t, c: c}
	var w writer
	w.u32(8192)
	w.str("9P2000.L")
	if typ, _ := cl.rpc(tVersion, w.buf); typ != rVersion {
		t.Fatalf("version typ %d", typ)
	}
	return cl
}

func rpcL(t *testing.T, cl *client, typ uint8, build func(w *writer)) (uint8, []byte) {
	t.Helper()
	var w writer
	build(&w)
	return cl.rpc(typ, w.buf)
}

func attachL(t *testing.T, cl *client) {
	t.Helper()
	typ, _ := rpcL(t, cl, tAttach, func(w *writer) {
		w.u32(1)
		w.u32(noFid)
		w.str("")
		w.str("sujit")
	})
	if typ != rAttach {
		t.Fatalf("attach typ %d", typ)
	}
}

func lockL(t *testing.T, cl *client, fid uint32, ltype uint8, flags uint32,
	start, length uint64, proc uint32, clientID string) uint8 {
	t.Helper()
	typ, body := rpcL(t, cl, tLock, func(w *writer) {
		w.u32(fid)
		w.u8(ltype)
		w.u32(flags)
		w.u64(start)
		w.u64(length)
		w.u32(proc)
		w.str(clientID)
	})
	if typ != rLock || len(body) != 1 {
		t.Fatalf("lock typ %d body %v", typ, body)
	}
	return body[0]
}

func TestNinePLockConflictsAndHardlink(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	a := dialL(t, ln.Addr().String())
	b := dialL(t, ln.Addr().String())
	attachL(t, a)
	attachL(t, b)

	// A creates file.txt with content.
	rpcL(t, a, tWalk, func(w *writer) { w.u32(1); w.u32(2); w.u16(0) })
	if typ, _ := rpcL(t, a, tLcreate, func(w *writer) {
		w.u32(2)
		w.str("file.txt")
		w.u32(0x241)
		w.u32(0644)
		w.u32(0)
	}); typ != rLcreate {
		t.Fatalf("lcreate typ %d", typ)
	}
	rpcL(t, a, tWrite, func(w *writer) {
		w.u32(2)
		w.u64(0)
		w.u32(5)
		w.buf = append(w.buf, []byte("hello")...)
	})
	// B walks to the same file.
	rpcL(t, b, tWalk, func(w *writer) { w.u32(1); w.u32(2); w.u16(1); w.str("file.txt") })

	// A takes a write lock [0,10); B's overlapping write/read locks
	// are blocked, a disjoint write lock is granted.
	if st := lockL(t, a, 2, lockWrite, 0, 0, 10, 100, "a"); st != lockSuccess {
		t.Fatalf("A wrlock status %d", st)
	}
	if st := lockL(t, b, 2, lockWrite, 0, 5, 10, 200, "b"); st != lockBlocked {
		t.Fatalf("B overlapping wrlock status %d, want blocked", st)
	}
	if st := lockL(t, b, 2, lockRead, 0, 0, 5, 200, "b"); st != lockBlocked {
		t.Fatalf("B overlapping rdlock status %d, want blocked", st)
	}
	if st := lockL(t, b, 2, lockWrite, 0, 100, 10, 200, "b"); st != lockSuccess {
		t.Fatalf("B disjoint wrlock status %d", st)
	}
	// Same owner re-lock (conversion) succeeds.
	if st := lockL(t, a, 2, lockRead, 0, 0, 10, 100, "a"); st != lockSuccess {
		t.Fatalf("A convert to rdlock status %d", st)
	}
	// Now B can share a read lock but not write.
	if st := lockL(t, b, 2, lockRead, 0, 0, 10, 200, "b"); st != lockSuccess {
		t.Fatalf("B shared rdlock status %d", st)
	}
	if st := lockL(t, b, 2, lockWrite, 0, 0, 10, 201, "b"); st != lockBlocked {
		t.Fatalf("B wrlock vs rdlocks status %d, want blocked", st)
	}
	// Tgetlock from a third owner reports A's read lock.
	typ, body := rpcL(t, b, tGetlock, func(w *writer) {
		w.u32(2)
		w.u8(lockWrite)
		w.u64(0)
		w.u64(10)
		w.u32(999)
		w.str("c")
	})
	if typ != rGetlock {
		t.Fatalf("getlock typ %d", typ)
	}
	r := &reader{buf: body}
	if gt := r.u8(); gt != lockRead {
		t.Fatalf("getlock type %d, want F_RDLCK", gt)
	}
	r.u64()
	r.u64()
	if proc := r.u32(); proc != 100 && proc != 200 {
		t.Fatalf("getlock proc %d", proc)
	}
	// Unlock both; getlock then reports F_UNLCK.
	lockL(t, a, 2, lockUnlck, 0, 0, 0, 100, "a")
	lockL(t, b, 2, lockUnlck, 0, 0, 0, 200, "b")
	typ, body = rpcL(t, b, tGetlock, func(w *writer) {
		w.u32(2)
		w.u8(lockWrite)
		w.u64(0)
		w.u64(10)
		w.u32(999)
		w.str("c")
	})
	if typ != rGetlock || body[0] != lockUnlck {
		t.Fatalf("getlock after unlock typ %d type %d", typ, body[0])
	}

	// Blocking lock: B waits while A holds, granted after A unlocks.
	if st := lockL(t, a, 2, lockWrite, 0, 0, 0, 100, "a"); st != lockSuccess {
		t.Fatalf("A wrlock2 status %d", st)
	}
	done := make(chan uint8, 1)
	go func() {
		done <- lockL(t, b, 2, lockWrite, lockFlagsBlock, 0, 0, 200, "b")
	}()
	select {
	case st := <-done:
		t.Fatalf("blocking lock returned early with %d", st)
	case <-time.After(200 * time.Millisecond):
	}
	lockL(t, a, 2, lockUnlck, 0, 0, 0, 100, "a")
	select {
	case st := <-done:
		if st != lockSuccess {
			t.Fatalf("blocking lock status %d", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocking lock never granted")
	}
	lockL(t, b, 2, lockUnlck, 0, 0, 0, 200, "b")

	// Hardlink: Tlink root-fid file-fid "alias.txt"; writes through
	// the alias are visible through the original and vice versa.
	if typ, _ := rpcL(t, a, tLink, func(w *writer) {
		w.u32(1) // dfid (root)
		w.u32(2) // fid (file.txt)
		w.str("alias.txt")
	}); typ != rLink {
		t.Fatalf("link typ %d", typ)
	}
	rpcL(t, a, tWalk, func(w *writer) { w.u32(1); w.u32(3); w.u16(1); w.str("alias.txt") })
	rpcL(t, a, tLopen, func(w *writer) { w.u32(3); w.u32(0) })
	rpcL(t, a, tWrite, func(w *writer) {
		w.u32(3)
		w.u64(5)
		w.u32(6)
		w.buf = append(w.buf, []byte(" world")...)
	})
	typ, body = rpcL(t, b, tRead, func(w *writer) { w.u32(2); w.u64(0); w.u32(100) })
	if typ != rRead {
		t.Fatalf("read typ %d", typ)
	}
	r = &reader{buf: body}
	if got := string(r.bytes(int(r.u32()))); got != "hello world" {
		t.Fatalf("read via original after alias write: %q", got)
	}
	// getattr nlink = 2.
	typ, body = rpcL(t, a, tGetattr, func(w *writer) { w.u32(2); w.u64(0x7ff) })
	if typ != rGetattr {
		t.Fatalf("getattr typ %d", typ)
	}
	r = &reader{buf: body}
	r.u64()     // valid
	r.bytes(13) // qid
	r.u32()     // mode
	r.u32()     // uid
	r.u32()     // gid
	if nlink := r.u64(); nlink != 2 {
		t.Fatalf("nlink %d, want 2", nlink)
	}
	// Removing one name leaves the other readable.
	rpcL(t, a, tUnlinkat, func(w *writer) { w.u32(1); w.str("alias.txt"); w.u32(0) })
	typ, body = rpcL(t, b, tRead, func(w *writer) { w.u32(2); w.u64(0); w.u32(100) })
	r = &reader{buf: body}
	if got := string(r.bytes(int(r.u32()))); got != "hello world" {
		t.Fatalf("read after unlink alias: %q", got)
	}
}
