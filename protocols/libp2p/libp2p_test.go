package libp2p

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func pipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestMessageFraming(t *testing.T) {
	b, err := EncodeMessage(Header)
	if err != nil {
		t.Fatal(err)
	}
	// "/multistream/1.0.0\n" is 19 bytes -> varint prefix 0x13.
	if b[0] != 19 || string(b[1:]) != Header+"\n" {
		t.Fatalf("framing %q", b)
	}
	got, err := ReadMessage(bytes.NewReader(b))
	if err != nil || got != Header {
		t.Fatalf("ReadMessage = %q, %v", got, err)
	}
	if _, err := EncodeMessage("bad\nline"); err == nil {
		t.Error("newline line encoded")
	}
	for _, bad := range [][]byte{
		{0},                      // zero length
		{3, 'a', 'b'},            // truncated
		{3, 'a', 'b', 'c'},       // no newline
		{0xff, 0xff, 0xff, 0x7f}, // huge length
	} {
		if _, err := ReadMessage(bytes.NewReader(bad)); err == nil {
			t.Errorf("ReadMessage(%x) succeeded, want error", bad)
		}
	}
}

func TestSelectNegotiateSuccess(t *testing.T) {
	client, server := pipe(t)
	done := make(chan string, 1)
	go func() {
		proto, err := Negotiate(server, "/ipfs/id/1.0.0", "/ipfs/ping/1.0.0")
		if err != nil {
			t.Errorf("Negotiate: %v", err)
		}
		done <- proto
	}()
	if err := Select(client, "/ipfs/ping/1.0.0"); err != nil {
		t.Fatalf("Select: %v", err)
	}
	if proto := <-done; proto != "/ipfs/ping/1.0.0" {
		t.Fatalf("negotiated %q", proto)
	}
}

func TestSelectRejectedThenRetry(t *testing.T) {
	client, server := pipe(t)
	go func() {
		proto, err := Negotiate(server, "/only/this/1.0.0")
		if err != nil {
			t.Errorf("Negotiate: %v", err)
		}
		if proto != "/only/this/1.0.0" {
			t.Errorf("negotiated %q", proto)
		}
	}()
	// Manual dialer: first proposal gets "na", second succeeds on the
	// same connection (multistream-select allows retry).
	if err := WriteMessage(client, Header); err != nil {
		t.Fatal(err)
	}
	if h, err := ReadMessage(client); err != nil || h != Header {
		t.Fatalf("header %q %v", h, err)
	}
	WriteMessage(client, "/nope/1.0.0")
	if resp, err := ReadMessage(client); err != nil || resp != NA {
		t.Fatalf("resp %q %v, want na", resp, err)
	}
	WriteMessage(client, "/only/this/1.0.0")
	if resp, err := ReadMessage(client); err != nil || resp != "/only/this/1.0.0" {
		t.Fatalf("resp %q %v", resp, err)
	}
}

func TestSelectUnsupported(t *testing.T) {
	client, server := pipe(t)
	go Negotiate(server, "/other/1.0.0")
	if err := Select(client, "/mine/1.0.0"); err == nil {
		t.Fatal("Select succeeded against unsupported protocol")
	}
}

func TestNegotiateBadHeaderAndInvalidID(t *testing.T) {
	client, server := pipe(t)
	go func() {
		WriteMessage(client, "/multistream/9.9.9")
	}()
	if _, err := Negotiate(server, "/x/1.0.0"); err == nil {
		t.Fatal("Negotiate accepted bad header")
	}
	if err := Select(client, "no-leading-slash"); err == nil {
		t.Fatal("Select accepted invalid protocol id")
	}
}
