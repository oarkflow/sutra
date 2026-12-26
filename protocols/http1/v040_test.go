package http1

import (
	"context"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestApplyRangesMulti(t *testing.T) {
	body := []byte("0123456789")
	out, ct, cr, status, applied := ApplyRanges(body, "bytes=0-1,4-5,-2", "text/plain")
	if !applied || status != 206 || cr != "" ||
		!strings.HasPrefix(ct, "multipart/byteranges; boundary=") {
		t.Fatalf("multi %q %q %d %v", ct, cr, status, applied)
	}
	s := string(out)
	for _, want := range []string{
		"Content-Type: text/plain\r\nContent-Range: bytes 0-1/10\r\n\r\n01\r\n",
		"Content-Range: bytes 4-5/10\r\n\r\n45\r\n",
		"Content-Range: bytes 8-9/10\r\n\r\n89\r\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("multipart missing %q in %q", want, s)
		}
	}
	boundary := strings.TrimPrefix(ct, "multipart/byteranges; boundary=")
	if !strings.HasPrefix(s, "--"+boundary+"\r\n") ||
		!strings.HasSuffix(s, "--"+boundary+"--\r\n") {
		t.Fatalf("multipart framing %q", s)
	}
	// Unsatisfiable members are dropped, satisfiable ones kept.
	out, _, _, status, applied = ApplyRanges(body, "bytes=99-,2-3", "")
	if !applied || status != 206 || !strings.Contains(string(out), "23") ||
		strings.Contains(string(out), "bytes 99") {
		t.Fatalf("mixed satisfiable %q %d %v", out, status, applied)
	}
	// None satisfiable: 416.
	_, _, cr, status, applied = ApplyRanges(body, "bytes=99-,100-200", "")
	if !applied || status != 416 || cr != "bytes */10" {
		t.Fatalf("none satisfiable %q %d %v", cr, status, applied)
	}
	// Malformed member / unit / empty member: Range ignored.
	for _, spec := range []string{"bytes=0-1,5-2", "items=0-1,2-3", "bytes=0-1,,2-3", "bytes="} {
		if _, _, _, _, applied := ApplyRanges(body, spec, ""); applied {
			t.Fatalf("spec %q should not apply", spec)
		}
	}
	// Single range delegates with content type untouched.
	out, ct, cr, status, applied = ApplyRanges(body, "bytes=2-5", "application/json")
	if !applied || status != 206 || string(out) != "2345" ||
		ct != "application/json" || cr != "bytes 2-5/10" {
		t.Fatalf("single %q %q %q %d %v", out, ct, cr, status, applied)
	}
}

func TestMultiRangeAndTrailersServer(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Status: 200, Body: []byte("0123456789"),
			Metadata: map[string]string{
				"content-type":        "text/plain",
				"trailer:x-checksum":  "deadbeef",
				"trailer:x-note":      "done",
				"trailer:content-len": "bogus-name-is-fine",
				// Forbidden trailer names must be dropped, not emitted.
				"trailer:content-length": "999",
				"trailer:host":           "evil",
			}}, nil
	})
	ln, err := ServeWithOptions("127.0.0.1:0", h, Options{ApplyRange: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Multi-range over the wire: multipart body, no top-level
	// Content-Range, trailers force chunked framing.
	s := rawRequest(t, addr, "GET /f HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1,4-5\r\nConnection: close\r\n\r\n")
	for _, want := range []string{
		"206", "Content-Type: multipart/byteranges; boundary=",
		"Accept-Ranges: bytes", "Transfer-Encoding: chunked",
		"Trailer: Content-Len, X-Checksum, X-Note",
		"Content-Range: bytes 0-1/10", "Content-Range: bytes 4-5/10",
		"\r\n01\r\n", "\r\n45\r\n",
		"0\r\nContent-Len: bogus-name-is-fine\r\nX-Checksum: deadbeef\r\nX-Note: done\r\n\r\n",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("multi-range response missing %q:\n%q", want, s)
		}
	}
	if strings.Contains(s, "evil") || strings.Contains(s, "Content-Length: 999") {
		t.Fatalf("forbidden trailer leaked: %q", s)
	}
	// The head (before the blank line) must not carry Content-Range.
	head := s[:strings.Index(s, "\r\n\r\n")]
	if strings.Contains(head, "Content-Range") {
		t.Fatalf("multipart head has Content-Range: %q", head)
	}

	// Trailers without a Range: chunked forced, Do surfaces them.
	st, headers, body, err := Do(addr, "GET", "/f", nil)
	if err != nil || st != 200 || string(body) != "0123456789" {
		t.Fatalf("Do trailers %d %q %v", st, body, err)
	}
	if headers["trailer"] != "Content-Len, X-Checksum, X-Note" ||
		headers["trailer:x-checksum"] != "deadbeef" ||
		headers["trailer:x-note"] != "done" {
		t.Fatalf("Do trailer headers %v", headers)
	}

	// HEAD multi-range: same multipart length declared via chunked
	// framing with no body chunk, trailers still sent.
	s = rawRequest(t, addr, "HEAD /f HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1,4-5\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "206") || strings.Contains(s, "\r\n01\r\n") ||
		!strings.HasSuffix(s, "0\r\nContent-Len: bogus-name-is-fine\r\nX-Checksum: deadbeef\r\nX-Note: done\r\n\r\n") {
		t.Fatalf("HEAD multi-range %q", s)
	}

	// HTTP/1.0: no chunked, no trailers, Content-Length framing.
	s = rawRequest(t, addr, "GET /f HTTP/1.0\r\n\r\n")
	if !strings.Contains(s, "Content-Length: 10") || strings.Contains(s, "Trailer:") ||
		strings.Contains(s, "deadbeef") || !strings.HasSuffix(s, "0123456789") {
		t.Fatalf("http1.0 trailers %q", s)
	}
}
