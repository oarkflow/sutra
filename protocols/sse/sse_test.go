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

func TestEncodeEvent(t *testing.T) {
	if got := EncodeEvent("tick", "a\nb"); got != "event: tick\ndata: a\ndata: b\n\n" {
		t.Fatalf("%q", got)
	}
}

func TestServeOnce(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Status: 200, Metadata: map[string]string{"event": "tick"}, Body: []byte("42")}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "text/event-stream") || !strings.Contains(s, "event: tick\ndata: 42\n\n") {
		t.Fatalf("%q", s)
	}
}
