package stomp

import (
	"bufio"
	"bytes"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHeaderEscapingWire(t *testing.T) {
	var buf bytes.Buffer
	f := Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/topic/x", "note": "a:b\nc\rd\\e",
	}, Body: []byte("hi")}
	if err := writeFrame(&buf, f); err != nil {
		t.Fatal(err)
	}
	wire := buf.String()
	if !strings.Contains(wire, `note:a\cb\nc\rd\\e`) {
		t.Fatalf("escaped wire %q", wire)
	}
	got, err := readFrame(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		t.Fatal(err)
	}
	if got.Headers["note"] != "a:b\nc\rd\\e" {
		t.Fatalf("round trip %q", got.Headers["note"])
	}
	// CONNECT headers are exempt from escaping.
	buf.Reset()
	writeFrame(&buf, Frame{Command: "CONNECT", Headers: map[string]string{"login": "a:b"}})
	if !strings.Contains(buf.String(), "login:a:b\n") {
		t.Fatalf("CONNECT wire %q", buf.String())
	}
	// Unknown escape is malformed.
	if _, err := readFrame(bufio.NewReader(strings.NewReader(
		"SEND\ndestination:/q\nnote:bad\\x\n\n\x00"))); err == nil {
		t.Fatal("unknown escape accepted")
	}
}

func TestCheckAuth(t *testing.T) {
	addr := serveOpts(t, Options{CheckAuth: func(login, pass string) bool {
		return login == "alice" && pass == "secret"
	}})
	if _, err := DialWithOptions(addr, DialOptions{Login: "alice", Passcode: "wrong"}); err == nil {
		t.Fatal("wrong passcode accepted")
	}
	cl, err := DialWithOptions(addr, DialOptions{Login: "alice", Passcode: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
}

func TestQueueExactlyOneTopicBroadcast(t *testing.T) {
	addr := serveOpts(t, Options{})
	q1 := subscribeRaw(t, addr, "/queue/jobs", "auto")
	q2 := subscribeRaw(t, addr, "/queue/jobs", "auto")
	defer q1.nc.Close()
	defer q2.nc.Close()
	publish(t, addr, "/queue/jobs", "one")
	publish(t, addr, "/queue/jobs", "two")
	// Round-robin: first to q1, second to q2.
	if f := q1.read(); string(f.Body) != "one" {
		t.Fatalf("q1 %q", f.Body)
	}
	if f := q2.read(); string(f.Body) != "two" {
		t.Fatalf("q2 %q", f.Body)
	}
	q1.expectNoFrame(150 * time.Millisecond)
	q2.expectNoFrame(150 * time.Millisecond)

	t1 := subscribeRaw(t, addr, "/topic/news", "auto")
	t2 := subscribeRaw(t, addr, "/topic/news", "auto")
	defer t1.nc.Close()
	defer t2.nc.Close()
	publish(t, addr, "/topic/news", "flash")
	if f := t1.read(); string(f.Body) != "flash" {
		t.Fatalf("t1 %q", f.Body)
	}
	if f := t2.read(); string(f.Body) != "flash" {
		t.Fatalf("t2 %q", f.Body)
	}
}

func TestQueueHeldForNextSubscriberAndFileStoreRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue.jsonl")
	store, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	// Publish with no subscriber: held in store.
	publish(t, addr, "/queue/held", "waiting")
	ln.Close()

	// "Restart" with a fresh FileStore over the same file.
	store2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store2})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	sub := subscribeRaw(t, ln2.Addr().String(), "/queue/held", "client-individual")
	defer sub.nc.Close()
	f := sub.read()
	if string(f.Body) != "waiting" {
		t.Fatalf("held message %q", f.Body)
	}
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": f.Headers["ack"], "receipt": "a"}})
	sub.expectReceipt("a")
	// Acked: store is empty now.
	stored, err := store2.List("/queue/held")
	if err != nil || len(stored) != 0 {
		t.Fatalf("store after ack %v %v", stored, err)
	}
	_ = net.IPv4len
}
