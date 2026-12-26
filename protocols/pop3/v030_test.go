package pop3

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func login(t *testing.T, addr string) *wire {
	t.Helper()
	w := dialWire(t, addr)
	w.read() // greeting
	w.cmd("USER sujit", "+OK")
	w.cmd("PASS secret", "+OK")
	return w
}

func TestPOP3SharedStoreDeletePersistsUIDLStable(t *testing.T) {
	msgs := []Message{
		{Subject: "One", Body: "From: a@x\r\nSubject: One\r\n\r\nfirst\r\n"},
		{Subject: "Two", Body: "From: a@x\r\nSubject: Two\r\n\r\nsecond\r\n"},
		{Subject: "Three", Body: "From: a@x\r\nSubject: Three\r\n\r\nthird\r\n"},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	w := login(t, addr)
	uidl := w.multiline("UIDL")
	for _, want := range []string{"1 sutra-1", "2 sutra-2", "3 sutra-3"} {
		if !strings.Contains(uidl, want) {
			t.Fatalf("UIDL missing %q:\n%s", want, uidl)
		}
	}
	// RSET restores within the session.
	w.cmd("DELE 1", "+OK")
	if l := w.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("STAT after DELE %q", l)
	}
	w.cmd("RSET", "+OK")
	if l := w.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 3 ") {
		t.Fatalf("STAT after RSET %q", l)
	}
	// Delete 1 for real and QUIT: committed to the shared store.
	w.cmd("DELE 1", "+OK")
	w.cmd("QUIT", "+OK")

	w2 := login(t, addr)
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("STAT next session %q (delete did not persist)", l)
	}
	// Numbers shift, UIDs do not: message 1 is now the old #2.
	uidl2 := w2.multiline("UIDL")
	if !strings.Contains(uidl2, "1 sutra-2") || !strings.Contains(uidl2, "2 sutra-3") ||
		strings.Contains(uidl2, "sutra-1") {
		t.Fatalf("UIDL next session:\n%s", uidl2)
	}
	if l := w2.cmd("UIDL 1", "+OK"); !strings.Contains(l, "sutra-2") {
		t.Fatalf("UIDL 1 next session %q", l)
	}
	retr := w2.multiline("RETR 1")
	if !strings.Contains(retr, "Subject: Two") {
		t.Fatalf("RETR 1 next session:\n%s", retr)
	}
	// TOP still works on the renumbered mailbox.
	top := w2.multiline("TOP 2 0")
	if !strings.Contains(top, "Subject: Three") || strings.Contains(top, "third") {
		t.Fatalf("TOP 2 0:\n%s", top)
	}
	// Disconnect without QUIT commits nothing.
	w2.cmd("DELE 1", "+OK")
	w2.c.Close()

	w3 := login(t, addr)
	if l := w3.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("STAT after uncommitted DELE %q", l)
	}
	w3.cmd("QUIT", "+OK")
}

func TestPOP3StoreOptionAndAdd(t *testing.T) {
	store := NewStore([]Message{{Subject: "Seeded", Body: "Subject: Seeded\r\n\r\nx\r\n"}})
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	w := login(t, addr)
	if l := w.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 1 ") {
		t.Fatalf("STAT seeded %q", l)
	}
	w.cmd("QUIT", "+OK")
	uid := store.Add(Message{Subject: "Later", Body: "Subject: Later\r\n\r\ny\r\n"})
	if uid != "sutra-2" || store.Len() != 2 {
		t.Fatalf("Add uid=%q len=%d", uid, store.Len())
	}
	w2 := login(t, addr)
	if l := w2.cmd("UIDL 2", "+OK"); !strings.Contains(l, "sutra-2") {
		t.Fatalf("UIDL added %q", l)
	}
	w2.cmd("DELE 2", "+OK")
	w2.cmd("QUIT", "+OK")
	if store.Len() != 1 {
		t.Fatalf("store len after committed DELE %d", store.Len())
	}
	// A second server sharing the same Store sees the same mailbox.
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	w3 := login(t, ln2.Addr().String())
	if l := w3.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 1 ") {
		t.Fatalf("STAT shared store second server %q", l)
	}
	w3.cmd("QUIT", "+OK")
}

func TestPOP3HandlerMailboxSeededOnceAndShared(t *testing.T) {
	var listCalls atomic.Int32
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "document.list":
			listCalls.Add(1)
			return &kernel.Reply{Args: []string{"H1", "H2"}}, nil
		case "document.get":
			return &kernel.Reply{Body: []byte("Subject: " + []string{"H1", "H2"}[in.Args[0][0]-'0'] + "\r\n\r\nbody\r\n")}, nil
		}
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	w := login(t, addr)
	w.cmd("DELE 1", "+OK")
	w.cmd("QUIT", "+OK")
	w2 := login(t, addr)
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 1 ") {
		t.Fatalf("STAT handler mailbox next session %q", l)
	}
	if l := w2.cmd("UIDL 1", "+OK"); !strings.Contains(l, "sutra-2") {
		t.Fatalf("UIDL handler mailbox %q", l)
	}
	w2.cmd("QUIT", "+OK")
	if n := listCalls.Load(); n != 1 {
		t.Fatalf("document.list called %d times, want 1 (seeded once)", n)
	}
}

func TestPOP3DefaultMailboxSharedAcrossSessions(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	w := login(t, addr)
	w.cmd("DELE 1", "+OK")
	w.cmd("DELE 2", "+OK")
	w.cmd("QUIT", "+OK")
	w2 := login(t, addr)
	if l := w2.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 0 ") {
		t.Fatalf("STAT default mailbox after deleting all %q", l)
	}
	w2.cmd("QUIT", "+OK")
}
