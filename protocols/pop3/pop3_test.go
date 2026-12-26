package pop3

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPOP3(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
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
	if !strings.HasPrefix(read(), "+OK") {
		t.Fatal("greeting")
	}
	cmd := func(s, want string) string {
		t.Helper()
		io.WriteString(c, s+"\r\n")
		l := read()
		if !strings.HasPrefix(l, want) {
			t.Fatalf("%s -> %q want %s", s, l, want)
		}
		return l
	}
	cmd("USER sujit", "+OK")
	cmd("PASS secret", "+OK")
	if l := cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("stat %q", l)
	}
	io.WriteString(c, "LIST\r\n")
	var listing strings.Builder
	for {
		l := read()
		listing.WriteString(l + "\n")
		if l == "." {
			break
		}
	}
	if !strings.Contains(listing.String(), "1 ") || !strings.Contains(listing.String(), "2 ") {
		t.Fatalf("list %q", listing.String())
	}
	io.WriteString(c, "RETR 1\r\n")
	var msg strings.Builder
	for {
		l := read()
		if l == "." {
			break
		}
		msg.WriteString(l + "\n")
	}
	if !strings.Contains(msg.String(), "Subject: Welcome to Sutra") {
		t.Fatalf("retr %q", msg.String())
	}
	cmd("DELE 1", "+OK")
	if l := cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 1 ") {
		t.Fatalf("stat after dele %q", l)
	}
	cmd("QUIT", "+OK")
}
