package sse

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestEncodeRetryIDComment(t *testing.T) {
	if got := EncodeEventWithRetry("tick", "42", 3*time.Second); got != "event: tick\nretry: 3000\ndata: 42\n\n" {
		t.Fatalf("retry encode %q", got)
	}
	if got := EncodeEventWithRetry("tick", "42", 0); strings.Contains(got, "retry") {
		t.Fatalf("zero retry must omit field %q", got)
	}
	if got := (Event{ID: "7", Event: "tick", Data: "x"}).Encode(); got != "id: 7\nevent: tick\ndata: x\n\n" {
		t.Fatalf("id encode %q", got)
	}
	// Field-only blocks: retry/id without data still encode.
	if got := (Event{Retry: 1500 * time.Millisecond}).Encode(); got != "retry: 1500\n\n" {
		t.Fatalf("retry-only %q", got)
	}
	if got := EncodeComment("heartbeat"); got != ": heartbeat\n\n" {
		t.Fatalf("comment %q", got)
	}
	// CR/LF in single-line fields cannot inject extra fields.
	if got := (Event{ID: "1\ndata: evil", Data: "x"}).Encode(); strings.Contains(got, "data: evil") {
		t.Fatalf("injection not sanitized %q", got)
	}
	if parseRetry("2500") != 2500*time.Millisecond || parseRetry("3s") != 3*time.Second ||
		parseRetry("-5") != 0 || parseRetry("junk") != 0 {
		t.Fatal("parseRetry")
	}
}

func sseRequest(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, req)
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLastEventIDAndRetryOptions(t *testing.T) {
	var seen string
	ln, err := ServeWithOptions("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			seen = in.Metadata["last-event-id"]
			// Replay convention: handler resumes after `seen` and
			// advances the client's ID via Reply.Metadata["id"].
			return &kernel.Reply{Status: 200, Body: []byte("next"),
				Metadata: map[string]string{"id": "43", "retry": "2000"}}, nil
		}), Options{Retry: 5 * time.Second, Heartbeat: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := sseRequest(t, ln.Addr().String(),
		"GET /events?once=1 HTTP/1.1\r\nHost: x\r\nLast-Event-ID: 42\r\n\r\n")
	if seen != "42" {
		t.Fatalf("handler saw last-event-id %q", seen)
	}
	// Options.Retry emitted at stream start; per-event retry overrides.
	if !strings.Contains(s, "retry: 5000\n\n") || !strings.Contains(s, "id: 43\nretry: 2000\ndata: next\n\n") {
		t.Fatalf("stream %q", s)
	}
	// ?once must not be polluted by heartbeats.
	if strings.Contains(s, "heartbeat") {
		t.Fatalf("heartbeat leaked into once stream %q", s)
	}
}

func TestHeartbeatComments(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			return &kernel.Reply{Status: 200}, nil // no data: idle stream
		}), Options{Interval: 10 * time.Millisecond, Heartbeat: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /events HTTP/1.1\r\nHost: x\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var sb strings.Builder
	buf := make([]byte, 256)
	for strings.Count(sb.String(), ": heartbeat") < 2 {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("reading heartbeats: %v (got %q)", err, sb.String())
		}
		sb.Write(buf[:n])
	}
	if strings.Contains(sb.String(), "data:") {
		t.Fatalf("idle stream emitted data %q", sb.String())
	}
}
