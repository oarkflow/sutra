package imap

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestIMAP(t *testing.T) {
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
	// Read until line has given prefix; return all lines.
	until := func(prefix string) string {
		t.Helper()
		var sb strings.Builder
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			sb.WriteString(l)
			if strings.HasPrefix(l, prefix) {
				return sb.String()
			}
		}
	}
	if g := until("* OK"); !strings.Contains(g, "IMAP") {
		t.Fatalf("greeting %q", g)
	}
	io.WriteString(c, "a1 LOGIN sujit secret\r\n")
	if s := until("a1 "); !strings.Contains(s, "a1 OK") {
		t.Fatalf("login %q", s)
	}
	io.WriteString(c, "a2 SELECT INBOX\r\n")
	s := until("a2 ")
	if !strings.Contains(s, "* 2 EXISTS") || !strings.Contains(s, "a2 OK") {
		t.Fatalf("select %q", s)
	}
	io.WriteString(c, "a3 FETCH 1 (FLAGS ENVELOPE BODY[])\r\n")
	s = until("a3 ")
	if !strings.Contains(s, "* 1 FETCH") || !strings.Contains(s, "Welcome to Sutra") || !strings.Contains(s, "a3 OK") {
		t.Fatalf("fetch %q", s)
	}
	io.WriteString(c, "a4 LOGOUT\r\n")
	s = until("a4 ")
	if !strings.Contains(s, "* BYE") || !strings.Contains(s, "a4 OK") {
		t.Fatalf("logout %q", s)
	}
}
