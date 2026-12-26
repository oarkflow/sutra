package resp

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func start(t *testing.T) string {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestRawWire(t *testing.T) {
	addr := start(t)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	send := func(s string) string {
		t.Helper()
		if _, err := io.WriteString(c, s); err != nil {
			t.Fatal(err)
		}
		// Read one reply loosely: read until we have a full known reply via readReply on raw? Use line reads per case below.
		return ""
	}
	_ = send
	_ = r
	// Inline PING
	io.WriteString(c, "PING\r\n")
	line, _ := r.ReadString('\n')
	if line != "+PONG\r\n" {
		t.Fatalf("ping: %q", line)
	}
	// Array SET/GET
	io.WriteString(c, "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n")
	line, _ = r.ReadString('\n')
	if line != "+OK\r\n" {
		t.Fatalf("set: %q", line)
	}
	io.WriteString(c, "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n")
	buf := make([]byte, 7)
	io.ReadFull(r, buf)
	if string(buf) != "$1\r\nv\r\n" {
		t.Fatalf("get: %q", buf)
	}
	io.WriteString(c, "GET missing\r\n")
	line, _ = r.ReadString('\n')
	if line != "$-1\r\n" {
		t.Fatalf("nil bulk: %q", line)
	}
	io.WriteString(c, "INCR n\r\nINCR n\r\nEXISTS k n zz\r\nDEL k\r\n")
	var got strings.Builder
	for i := 0; i < 4; i++ {
		l, _ := r.ReadString('\n')
		got.WriteString(l)
	}
	if got.String() != ":1\r\n:2\r\n:2\r\n:1\r\n" {
		t.Fatalf("incr/exists/del: %q", got.String())
	}
	io.WriteString(c, "BOGUS x\r\n")
	line, _ = r.ReadString('\n')
	if !strings.HasPrefix(line, "-ERR unknown command") {
		t.Fatalf("unknown: %q", line)
	}
}

func TestDoHelperAndMalformed(t *testing.T) {
	addr := start(t)
	v, err := Do(addr, "SET", "a", "1")
	if err != nil || v != "OK" {
		t.Fatalf("do set: %v %v", v, err)
	}
	v, err = Do(addr, "GET", "a")
	if err != nil || v != "1" {
		t.Fatalf("do get: %v %v", v, err)
	}
	// Malformed bulk must error, not hang.
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, "*1\r\n$abc\r\n")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "-ERR") {
		t.Fatalf("malformed: %q %v", line, err)
	}
}
