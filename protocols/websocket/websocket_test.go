package websocket

import (
	"context"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestEchoAndLarge(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation == "stream.close" {
			return nil, nil // close notification (v0.3.0)
		}
		if in.Kind != kernel.KindStream || in.Operation != "stream.message" {
			t.Errorf("bad interaction %+v", in)
		}
		return kernel.TextReply("echo:" + string(in.Body)), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String(), "/chat")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err := cl.Send("hello"); err != nil {
		t.Fatal(err)
	}
	got, err := cl.Recv()
	if err != nil || got != "echo:hello" {
		t.Fatalf("%q %v", got, err)
	}
	big := strings.Repeat("x", 70000)
	cl.Send(big)
	got, err = cl.Recv()
	if err != nil || got != "echo:"+big {
		t.Fatalf("big len %d %v", len(got), err)
	}
}

func TestAcceptKeyVector(t *testing.T) {
	// RFC 6455 example.
	if got := acceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal(got)
	}
}
