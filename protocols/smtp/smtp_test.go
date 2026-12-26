package smtp

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestSMTP(t *testing.T) {
	var gotArgs []string
	var gotBody string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotArgs = in.Args
		gotBody = string(in.Body)
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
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
	r := bufio.NewReader(c)
	read := func() string {
		t.Helper()
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimRight(l, "\r\n")
	}
	if !strings.HasPrefix(read(), "220") {
		t.Fatal("greeting")
	}
	io.WriteString(c, "EHLO client.local\r\n")
	// Multiline 250- ... 250
	for {
		l := read()
		if strings.HasPrefix(l, "250 ") {
			break
		}
		if !strings.HasPrefix(l, "250-") {
			t.Fatalf("ehlo %q", l)
		}
	}
	cmd := func(s, want string) {
		t.Helper()
		io.WriteString(c, s+"\r\n")
		if l := read(); !strings.HasPrefix(l, want) {
			t.Fatalf("%s -> %q want %s", s, l, want)
		}
	}
	cmd("MAIL FROM: <a@example.com>", "250")
	cmd("RCPT TO: <b@example.com>", "250")
	cmd("DATA", "354")
	io.WriteString(c, "Subject: hi\r\n\r\nbody line\r\n..dotstuffed\r\n.\r\n")
	if l := read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("data accept %q", l)
	}
	cmd("QUIT", "221")
	if len(gotArgs) != 2 || gotArgs[0] != "a@example.com" || gotArgs[1] != "b@example.com" {
		t.Fatalf("args %v", gotArgs)
	}
	if !strings.Contains(gotBody, "Subject: hi") || !strings.Contains(gotBody, ".dotstuffed") {
		t.Fatalf("body %q", gotBody)
	}
}
