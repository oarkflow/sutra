package memcached

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRawWire(t *testing.T) {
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
	rpc := func(req string, lines int) string {
		t.Helper()
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		var sb strings.Builder
		for i := 0; i < lines; i++ {
			l, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			sb.WriteString(l)
		}
		return sb.String()
	}
	if got := rpc("set k 0 0 5\r\nhello\r\n", 1); got != "STORED\r\n" {
		t.Fatalf("set %q", got)
	}
	if got := rpc("get k missing\r\n", 3); got != "VALUE k 0 5\r\nhello\r\nEND\r\n" {
		t.Fatalf("get %q", got)
	}
	if got := rpc("set n 0 0 2\r\n41\r\n", 1); got != "STORED\r\n" {
		t.Fatal(got)
	}
	if got := rpc("incr n 1\r\n", 1); got != "42\r\n" {
		t.Fatalf("incr %q", got)
	}
	if got := rpc("delete k\r\n", 1); got != "DELETED\r\n" {
		t.Fatalf("delete %q", got)
	}
	if got := rpc("get k\r\n", 1); got != "END\r\n" {
		t.Fatalf("get deleted %q", got)
	}
	if got := rpc("bogus\r\n", 1); got != "ERROR\r\n" {
		t.Fatalf("bogus %q", got)
	}
}
