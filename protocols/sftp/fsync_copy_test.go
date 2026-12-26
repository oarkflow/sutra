package sftp

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingSyncer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (r *recordingSyncer) Sync(path string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, path+"="+string(data))
	return r.err
}

func TestFsyncHookAndCopyData(t *testing.T) {
	var mu sync.Mutex
	var synced []string
	syncer := &recordingSyncer{}
	failSync := false
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Files:      map[string][]byte{"/a.txt": []byte("hello world"), "/b.txt": []byte(".....")},
		QuotaBytes: 4096 * 100,
		OnSync: func(path string, data []byte) error {
			mu.Lock()
			defer mu.Unlock()
			synced = append(synced, path+"="+string(data))
			if failSync {
				return errors.New("disk on fire")
			}
			return nil
		},
		Syncer: syncer,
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
	w := &writer{}
	w.u32(3)
	pkt := cl.send(PktInit, w.b)
	r := &reader{b: pkt.Payload}
	r.u32()
	exts := map[string]string{}
	for r.off < len(r.b) {
		name := r.str()
		exts[name] = r.str()
	}
	for _, name := range []string{ExtCopyData, ExtFstatvfs} {
		if exts[name] == "" {
			t.Fatalf("extension %s not advertised (%v)", name, exts)
		}
	}
	req := uint32(0)
	next := func() uint32 { req++; return req }
	open := func(name string, flags uint32) string {
		w := &writer{}
		w.u32(next()).str(name).u32(flags)
		w.b = append(w.b, (&writer{}).u32(0).b...)
		return handleOf(t, cl.send(PktOpen, w.b))
	}
	extended := func(name string, fill func(w *writer)) Packet {
		w := &writer{}
		w.u32(next()).str(name)
		if fill != nil {
			fill(w)
		}
		return cl.send(PktExtended, w.b)
	}
	aHandle := open("/a.txt", FlagRead|FlagWrite)
	bHandle := open("/b.txt", FlagRead|FlagWrite)

	// fsync flushes the snapshot through both hooks.
	pkt = extended(ExtFsync, func(w *writer) { w.str(aHandle) })
	if code := statusCode(t, pkt); code != StatusOK {
		t.Fatalf("fsync status %d", code)
	}
	mu.Lock()
	gotSynced := append([]string(nil), synced...)
	mu.Unlock()
	if len(gotSynced) != 1 || gotSynced[0] != "/a.txt=hello world" {
		t.Fatalf("OnSync calls %v", gotSynced)
	}
	syncer.mu.Lock()
	if len(syncer.calls) != 1 || syncer.calls[0] != "/a.txt=hello world" {
		t.Fatalf("Syncer calls %v", syncer.calls)
	}
	syncer.mu.Unlock()

	// Hook error propagates to the STATUS reply (code + message).
	mu.Lock()
	failSync = true
	mu.Unlock()
	pkt = extended(ExtFsync, func(w *writer) { w.str(aHandle) })
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("fsync failing hook status %d", code)
	}
	r = &reader{b: pkt.Payload}
	r.u32()
	r.u32()
	if msg := r.str(); !strings.Contains(msg, "disk on fire") {
		t.Fatalf("fsync status message %q", msg)
	}
	mu.Lock()
	failSync = false
	mu.Unlock()

	// copy-data: copy "world" (offset 6, len 5) into /b.txt at 0,
	// then the rest-to-EOF form (length 0).
	pkt = extended(ExtCopyData, func(w *writer) {
		w.str(aHandle).u64(6).u64(5).str(bHandle).u64(0)
	})
	if code := statusCode(t, pkt); code != StatusOK {
		t.Fatalf("copy-data status %d", code)
	}
	w = &writer{}
	w.u32(next()).str(bHandle).u64(0).u32(100)
	pkt = cl.send(PktRead, w.b)
	r = &reader{b: pkt.Payload}
	r.u32()
	if data := string(r.bytes()); data != "world" {
		t.Fatalf("/b.txt after copy-data %q", data)
	}
	pkt = extended(ExtCopyData, func(w *writer) {
		w.str(aHandle).u64(0).u64(0).str(bHandle).u64(5) // all of a, appended
	})
	if code := statusCode(t, pkt); code != StatusOK {
		t.Fatalf("copy-data to-EOF status %d", code)
	}
	w = &writer{}
	w.u32(next()).str("/b.txt")
	if a := attrsOf(t, cl.send(PktStat, w.b)); a.size != 16 {
		t.Fatalf("/b.txt size %d, want 16", a.size)
	}
	// Bad handles / offset beyond EOF fail.
	pkt = extended(ExtCopyData, func(w *writer) {
		w.str("nope").u64(0).u64(1).str(bHandle).u64(0)
	})
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("copy-data bad handle status %d", code)
	}
	pkt = extended(ExtCopyData, func(w *writer) {
		w.str(aHandle).u64(9999).u64(1).str(bHandle).u64(0)
	})
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("copy-data beyond EOF status %d", code)
	}

	// fstatvfs honours the quota: 100 blocks total.
	pkt = extended(ExtFstatvfs, func(w *writer) { w.str(aHandle) })
	if pkt.Type != PktExtendedReply {
		t.Fatalf("fstatvfs reply type %d", pkt.Type)
	}
	r = &reader{b: pkt.Payload}
	r.u32()
	bsize, _, blocks, bfree := r.u64(), r.u64(), r.u64(), r.u64()
	if bsize != 4096 || blocks != 100 || bfree >= blocks {
		t.Fatalf("fstatvfs bsize %d blocks %d bfree %d", bsize, blocks, bfree)
	}
	pkt = extended(ExtFstatvfs, func(w *writer) { w.str("nope") })
	if code := statusCode(t, pkt); code != StatusFailure {
		t.Fatalf("fstatvfs bad handle status %d", code)
	}
}
