package pop3

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// v0.4.0 raw-wire tests: mailbox locking and deletion propagation.

func pop3Msgs() []Message {
	return []Message{
		{Subject: "One", Body: "From: a@x\r\nSubject: One\r\n\r\nfirst\r\n"},
		{Subject: "Two", Body: "From: a@x\r\nSubject: Two\r\n\r\nsecond\r\n"},
		{Subject: "Three", Body: "From: a@x\r\nSubject: Three\r\n\r\nthird\r\n"},
	}
}

func TestPOP3ExclusiveLockRejectsSecond(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), ExclusiveLock: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	w1 := login(t, addr)
	// Second session: credentials verify, then the lock refuses it.
	w2 := dialWire(t, addr)
	w2.read()
	if capa := w2.multiline("CAPA"); !strings.Contains(capa, "RESP-CODES") {
		t.Fatalf("CAPA missing RESP-CODES:\n%s", capa)
	}
	w2.cmd("USER sujit", "+OK")
	if l := w2.cmd("PASS secret", "-ERR"); !strings.Contains(l, "[IN-USE]") {
		t.Fatalf("second PASS -> %q, want [IN-USE]", l)
	}
	w2.cmd("STAT", "-ERR") // still unauthenticated
	// After the first session quits, the same connection can retry.
	w1.cmd("QUIT", "+OK")
	w2.cmd("PASS secret", "+OK")
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 3 ") {
		t.Fatalf("STAT after lock freed %q", l)
	}
	w2.cmd("QUIT", "+OK")
}

func TestPOP3LockReleasedOnDisconnect(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), ExclusiveLock: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	w1 := login(t, addr)
	w1.cmd("DELE 1", "+OK")
	w1.c.Close() // disconnect without QUIT: rollback + unlock

	w2 := dialWire(t, addr)
	w2.read()
	w2.cmd("USER sujit", "+OK")
	// The server notices the disconnect asynchronously; retry PASS
	// (the user name is retained) until the lock frees.
	deadline := time.Now().Add(5 * time.Second)
	for {
		io.WriteString(w2.c, "PASS secret\r\n")
		l := w2.read()
		if strings.HasPrefix(l, "+OK") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock not released after disconnect, last reply %q", l)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The uncommitted DELE rolled back.
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 3 ") {
		t.Fatalf("STAT after rollback %q", l)
	}
	w2.cmd("QUIT", "+OK")
}

func TestPOP3ReadOnlyWhenLocked(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), ReadOnlyWhenLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	w1 := login(t, addr)
	w2 := login(t, addr) // admitted read-only
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 3 ") {
		t.Fatalf("read-only STAT %q", l)
	}
	if retr := w2.multiline("RETR 1"); !strings.Contains(retr, "first") {
		t.Fatalf("read-only RETR:\n%s", retr)
	}
	if l := w2.cmd("DELE 1", "-ERR"); !strings.Contains(l, "read-only") {
		t.Fatalf("read-only DELE -> %q", l)
	}
	// Lock freeing does not upgrade the read-only session.
	w1.cmd("QUIT", "+OK")
	w2.cmd("DELE 1", "-ERR")
	w2.cmd("QUIT", "+OK")
	// A fresh session is writable again.
	w3 := login(t, addr)
	w3.cmd("DELE 1", "+OK")
	w3.cmd("QUIT", "+OK")
	w4 := login(t, addr)
	if l := w4.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("STAT after writable delete %q", l)
	}
	w4.cmd("QUIT", "+OK")
}

type deleteCapture struct {
	mu    sync.Mutex
	calls []struct {
		user    string
		deleted []DeletedMessage
	}
}

func (c *deleteCapture) hook(user string, deleted []DeletedMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, struct {
		user    string
		deleted []DeletedMessage
	}{user, append([]DeletedMessage(nil), deleted...)})
}

func (c *deleteCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

func TestPOP3OnDeletePropagationAndRollback(t *testing.T) {
	cap := &deleteCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), OnDelete: cap.hook})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// RSET rolls marks back: only the final DELE set propagates.
	w := login(t, addr)
	w.cmd("DELE 2", "+OK")
	w.cmd("RSET", "+OK")
	w.cmd("DELE 3", "+OK")
	w.cmd("DELE 1", "+OK")
	w.cmd("QUIT", "+OK")
	if cap.count() != 1 {
		t.Fatalf("OnDelete calls %d, want 1", cap.count())
	}
	call := cap.calls[0]
	if call.user != "sujit" || len(call.deleted) != 2 {
		t.Fatalf("OnDelete call %+v", call)
	}
	// Session order, stable UIDs, subject/body carried through.
	if call.deleted[0].UID != "sutra-1" || call.deleted[0].Index != 1 ||
		call.deleted[0].Subject != "One" || !strings.Contains(call.deleted[0].Body, "first") {
		t.Fatalf("deleted[0] %+v", call.deleted[0])
	}
	if call.deleted[1].UID != "sutra-3" || call.deleted[1].Index != 3 {
		t.Fatalf("deleted[1] %+v", call.deleted[1])
	}
	// Disconnect without QUIT propagates nothing.
	w2 := login(t, addr)
	w2.cmd("DELE 1", "+OK")
	w2.c.Close()
	w3 := login(t, addr)
	if l := w3.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 1 ") {
		t.Fatalf("STAT after rollback %q", l)
	}
	if cap.count() != 1 {
		t.Fatalf("OnDelete calls after disconnect %d, want 1", cap.count())
	}
	w3.cmd("QUIT", "+OK") // no deletions: still no call
	if cap.count() != 1 {
		t.Fatalf("OnDelete calls after empty QUIT %d, want 1", cap.count())
	}
}

func TestPOP3HandlerDeletePropagation(t *testing.T) {
	var mu sync.Mutex
	var deletes [][]string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "document.list":
			return &kernel.Reply{Args: []string{"H1", "H2"}}, nil
		case "document.get":
			return &kernel.Reply{Body: []byte("Subject: " + []string{"H1", "H2"}[in.Args[0][0]-'0'] + "\r\n\r\nbody\r\n")}, nil
		case "document.delete":
			mu.Lock()
			deletes = append(deletes, append([]string(nil), in.Args...))
			mu.Unlock()
		}
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := login(t, ln.Addr().String())
	w.cmd("DELE 2", "+OK")
	w.cmd("QUIT", "+OK")
	mu.Lock()
	defer mu.Unlock()
	if len(deletes) != 1 || deletes[0][0] != "sutra-2" || deletes[0][1] != "H2" {
		t.Fatalf("document.delete calls %v", deletes)
	}
}

func TestPOP3DuplicateCommitDoesNotRenotify(t *testing.T) {
	cap := &deleteCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), OnDelete: cap.hook})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	// No locking: both sessions snapshot and mark the same message.
	w1 := login(t, addr)
	w2 := login(t, addr)
	w1.cmd("DELE 1", "+OK")
	w2.cmd("DELE 1", "+OK")
	w1.cmd("QUIT", "+OK")
	w2.cmd("QUIT", "+OK") // already gone: no second notification
	if cap.count() != 1 {
		t.Fatalf("OnDelete calls %d, want 1", cap.count())
	}
}

func TestPOP3ExclusiveLockRejectsAPOP(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Messages: pop3Msgs(), Password: "secret", ExclusiveLock: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	w1 := login(t, addr)
	w2 := dialWire(t, addr)
	greeting := w2.read()
	stamp := greeting[strings.Index(greeting, "<") : strings.Index(greeting, ">")+1]
	sum := md5.Sum([]byte(stamp + "secret"))
	if l := w2.cmd("APOP sujit "+hex.EncodeToString(sum[:]), "-ERR"); !strings.Contains(l, "[IN-USE]") {
		t.Fatalf("APOP while locked -> %q", l)
	}
	w1.cmd("QUIT", "+OK")
	w2.cmd("APOP sujit "+hex.EncodeToString(sum[:]), "+OK")
	w2.cmd("QUIT", "+OK")
}
