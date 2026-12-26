package http1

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

func handler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Target == "/missing" {
			return nil, kernel.ErrNotFound
		}
		return kernel.TextReply(in.Metadata["method"] + " " + in.Target + " " + string(in.Body)), nil
	})
}

func TestGetPostAnd404(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, _, body, err := Do(ln.Addr().String(), "GET", "/hi?x=1", nil)
	if err != nil || st != 200 || string(body) != "GET /hi " {
		t.Fatalf("%d %q %v", st, body, err)
	}
	st, _, body, err = Do(ln.Addr().String(), "POST", "/echo", []byte("abc"))
	if err != nil || st != 200 || string(body) != "POST /echo abc" {
		t.Fatalf("%d %q %v", st, body, err)
	}
	st, _, _, _ = Do(ln.Addr().String(), "GET", "/missing", nil)
	if st != 404 {
		t.Fatalf("status %d", st)
	}
}

func TestChunkedAndKeepAliveRaw(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", handler())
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
	io.WriteString(c, "POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
	r := bufio.NewReader(c)
	resp1, err := readResp(r)
	if err != nil || !strings.Contains(resp1, "POST /c abcde") {
		t.Fatalf("%q %v", resp1, err)
	}
	io.WriteString(c, "GET /second HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp2, err := readResp(r)
	if err != nil || !strings.Contains(resp2, "GET /second") {
		t.Fatalf("%q %v", resp2, err)
	}
}

func readResp(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return sb.String(), err
		}
		sb.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	// crude: content-length known from headers
	head := sb.String()
	n := 0
	for _, l := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "content-length:") {
			var v int
			for _, ch := range strings.TrimSpace(l[15:]) {
				v = v*10 + int(ch-'0')
			}
			n = v
		}
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return head + string(body), err
}

func TestMalformed(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GARBAGE\r\n\r\n")
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "400") {
		t.Fatalf("%q", b)
	}
}
