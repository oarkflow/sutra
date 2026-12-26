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

// echoMeta returns selected metadata so tests can assert pass-through.
func echoMeta() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		var sb strings.Builder
		sb.WriteString(in.Metadata["method"] + " " + in.Target)
		for _, k := range []string{"query", "host", "range", "if-range", "trailer:x-checksum", "trailer:x-note"} {
			if v, ok := in.Metadata[k]; ok {
				sb.WriteString(" " + k + "=" + v)
			}
		}
		sb.WriteString(" body=" + string(in.Body))
		return kernel.TextReply(sb.String()), nil
	})
}

func dial(t *testing.T, ln net.Listener) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c, bufio.NewReader(c)
}

func serve(t *testing.T, o Options) net.Listener {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", echoMeta(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// readHead reads a status line + headers, returning them raw, plus the
// parsed Content-Length.
func readHead(t *testing.T, r *bufio.Reader) (string, int) {
	t.Helper()
	var sb strings.Builder
	cl := -1
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read head: %v (got %q)", err, sb.String())
		}
		sb.WriteString(line)
		if line == "\r\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			cl = 0
			for _, ch := range strings.TrimSpace(line[len("content-length:"):]) {
				cl = cl*10 + int(ch-'0')
			}
		}
	}
	return sb.String(), cl
}

func readBody(t *testing.T, r *bufio.Reader, n int) string {
	t.Helper()
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestExpect100Continue(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	// Send headers only; the server must invite the body before we send it.
	io.WriteString(c, "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
	head, _ := readHead(t, r)
	if !strings.HasPrefix(head, "HTTP/1.1 100 Continue") {
		t.Fatalf("want 100 Continue first, got %q", head)
	}
	io.WriteString(c, "hello")
	head, cl := readHead(t, r)
	if !strings.Contains(head, "200") {
		t.Fatalf("final head %q", head)
	}
	if body := readBody(t, r, cl); !strings.Contains(body, "body=hello") {
		t.Fatalf("body %q", body)
	}
}

func TestExpectUnknown417(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: magic\r\n\r\n")
	head, _ := readHead(t, r)
	if !strings.Contains(head, "417") {
		t.Fatalf("head %q", head)
	}
}

func TestChunkedTrailersInMetadata(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\nConnection: close\r\n\r\n"+
		"3\r\nabc\r\n0\r\nX-Checksum: deadbeef\r\nX-Note: done\r\n\r\n")
	head, cl := readHead(t, r)
	body := readBody(t, r, cl)
	if !strings.Contains(head, "200") || !strings.Contains(body, "trailer:x-checksum=deadbeef") ||
		!strings.Contains(body, "trailer:x-note=done") || !strings.Contains(body, "body=abc") {
		t.Fatalf("%q %q", head, body)
	}
}

func TestTrailerFramingFieldRejected(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"+
		"3\r\nabc\r\n0\r\nContent-Length: 99\r\n\r\n")
	head, _ := readHead(t, r)
	if !strings.Contains(head, "400") {
		t.Fatalf("head %q", head)
	}
}

func TestAbsoluteFormTarget(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET http://example.com:8080/a/b?x=1 HTTP/1.1\r\nConnection: close\r\n\r\n")
	head, cl := readHead(t, r)
	body := readBody(t, r, cl)
	if !strings.Contains(head, "200") || !strings.Contains(body, "GET /a/b") ||
		!strings.Contains(body, "query=x=1") || !strings.Contains(body, "host=example.com:8080") {
		t.Fatalf("%q %q", head, body)
	}
	// Absolute-form with no path means "/".
	c2, r2 := dial(t, ln)
	io.WriteString(c2, "GET http://example.com HTTP/1.1\r\nConnection: close\r\n\r\n")
	_, cl2 := readHead(t, r2)
	if body := readBody(t, r2, cl2); !strings.Contains(body, "GET / ") && !strings.HasSuffix(body, "GET / body=") {
		t.Fatalf("body %q", body)
	}
}

func TestHeadNoBodyButContentLength(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	// Keep-alive HEAD followed by GET on the same connection proves no
	// body bytes were emitted for HEAD (otherwise GET parsing desyncs).
	io.WriteString(c, "HEAD /thing HTTP/1.1\r\nHost: x\r\n\r\n")
	head, cl := readHead(t, r)
	if cl <= 0 {
		t.Fatalf("HEAD must carry the GET Content-Length, head %q", head)
	}
	io.WriteString(c, "GET /thing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	head2, cl2 := readHead(t, r)
	body := readBody(t, r, cl2)
	// Echo body embeds the method, so GET is one byte shorter than HEAD.
	if !strings.Contains(head2, "200") || len(body) != cl2 || cl2 != cl-1 || !strings.HasPrefix(body, "GET /thing") {
		t.Fatalf("GET after HEAD desynced: %q body %q (HEAD cl=%d)", head2, body, cl)
	}
	// Client helper must not wait for a HEAD body either.
	st, hdrs, b, err := Do(ln.Addr().String(), "HEAD", "/thing", nil)
	if err != nil || st != 200 || len(b) != 0 || hdrs["content-length"] == "0" {
		t.Fatalf("Do HEAD: %d %v %q %v", st, hdrs, b, err)
	}
}

func TestRangePassThrough(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET /file HTTP/1.1\r\nHost: x\r\nRange: bytes=0-99\r\nIf-Range: \"v1\"\r\nConnection: close\r\n\r\n")
	_, cl := readHead(t, r)
	body := readBody(t, r, cl)
	if !strings.Contains(body, "range=bytes=0-99") || !strings.Contains(body, "if-range=\"v1\"") {
		t.Fatalf("body %q", body)
	}
}

func TestHTTP10CloseByDefault(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET /a HTTP/1.0\r\n\r\n")
	head, cl := readHead(t, r)
	if !strings.HasPrefix(head, "HTTP/1.0 200") || !strings.Contains(strings.ToLower(head), "connection: close") {
		t.Fatalf("head %q", head)
	}
	readBody(t, r, cl)
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("HTTP/1.0 connection should be closed, err=%v", err)
	}
}

func TestHTTP10KeepAlive(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
	head, cl := readHead(t, r)
	if !strings.Contains(strings.ToLower(head), "connection: keep-alive") {
		t.Fatalf("head %q", head)
	}
	readBody(t, r, cl)
	io.WriteString(c, "GET /b HTTP/1.0\r\n\r\n")
	head, cl = readHead(t, r)
	body := readBody(t, r, cl)
	if !strings.Contains(body, "GET /b") {
		t.Fatalf("second response %q %q", head, body)
	}
}

func TestHTTP11CloseTokenList(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET /a HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Close\r\n\r\n")
	head, cl := readHead(t, r)
	if !strings.Contains(strings.ToLower(head), "connection: close") {
		t.Fatalf("head %q", head)
	}
	readBody(t, r, cl)
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("connection should be closed, err=%v", err)
	}
}

func TestSmugglingDuplicateContentLengthDiffering(t *testing.T) {
	ln := serve(t, Options{})
	for _, req := range []string{
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 6\r\n\r\nhello!",
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length : 5\r\n\r\nhello",           // space before colon
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n folded\r\n\r\nhello", // obs-fold
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: +5\r\n\r\nhello",
		"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5;foo\r\n\r\nhello",
	} {
		c, r := dial(t, ln)
		io.WriteString(c, req)
		head, _ := readHead(t, r)
		if !strings.Contains(head, "400") {
			t.Fatalf("req %q -> head %q, want 400", req, head)
		}
		c.Close()
	}
}

func TestDuplicateContentLengthIdenticalOK(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	head, cl := readHead(t, r)
	body := readBody(t, r, cl)
	if !strings.Contains(head, "200") || !strings.Contains(body, "body=hello") {
		t.Fatalf("%q %q", head, body)
	}
}

func TestOversizedHeaders431(t *testing.T) {
	ln := serve(t, Options{MaxHeaderBytes: 256})
	c, r := dial(t, ln)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Big: "+strings.Repeat("a", 512)+"\r\n\r\n")
	head, _ := readHead(t, r)
	if !strings.Contains(head, "431") {
		t.Fatalf("head %q", head)
	}
	// Many small headers over the count limit also 431.
	ln2 := serve(t, Options{MaxHeaderCount: 3})
	c2, r2 := dial(t, ln2)
	io.WriteString(c2, "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n")
	head, _ = readHead(t, r2)
	if !strings.Contains(head, "431") {
		t.Fatalf("count head %q", head)
	}
}

func TestOversizedRequestLine414(t *testing.T) {
	ln := serve(t, Options{MaxRequestLineBytes: 64})
	c, r := dial(t, ln)
	io.WriteString(c, "GET /"+strings.Repeat("a", 128)+" HTTP/1.1\r\nHost: x\r\n\r\n")
	head, _ := readHead(t, r)
	if !strings.Contains(head, "414") {
		t.Fatalf("head %q", head)
	}
	// URI-only limit.
	ln2 := serve(t, Options{MaxURIBytes: 16})
	c2, r2 := dial(t, ln2)
	io.WriteString(c2, "GET /"+strings.Repeat("a", 32)+" HTTP/1.1\r\nHost: x\r\n\r\n")
	head, _ = readHead(t, r2)
	if !strings.Contains(head, "414") {
		t.Fatalf("uri head %q", head)
	}
}

func TestUnsupportedVersion505AndTE501(t *testing.T) {
	ln := serve(t, Options{})
	c, r := dial(t, ln)
	io.WriteString(c, "GET / HTTP/2.0\r\nHost: x\r\n\r\n")
	if head, _ := readHead(t, r); !strings.Contains(head, "505") {
		t.Fatalf("head %q", head)
	}
	c2, r2 := dial(t, ln)
	io.WriteString(c2, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n")
	if head, _ := readHead(t, r2); !strings.Contains(head, "501") {
		t.Fatalf("head %q", head)
	}
}
