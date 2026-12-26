package http1

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func testTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{RootCAs: pool, ServerName: "localhost"}
}

func rawRequest(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, req)
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestHostRequired(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	if s := rawRequest(t, addr, "GET /a HTTP/1.1\r\nConnection: close\r\n\r\n"); !strings.Contains(s, "400") {
		t.Fatalf("missing host: %q", s)
	}
	if s := rawRequest(t, addr, "GET /a HTTP/1.1\r\nHost: x\r\nHost: y\r\nConnection: close\r\n\r\n"); !strings.Contains(s, "400") {
		t.Fatalf("duplicate host: %q", s)
	}
	if s := rawRequest(t, addr, "GET /a HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n"); !strings.Contains(s, "400") {
		t.Fatalf("empty host: %q", s)
	}
	// HTTP/1.0 needs no Host; absolute-form authority satisfies 1.1.
	if s := rawRequest(t, addr, "GET /a HTTP/1.0\r\n\r\n"); !strings.Contains(s, "200") {
		t.Fatalf("http1.0 no host: %q", s)
	}
	if s := rawRequest(t, addr, "GET http://example.com/a HTTP/1.1\r\nConnection: close\r\n\r\n"); !strings.Contains(s, "200") {
		t.Fatalf("absolute-form host: %q", s)
	}
}

func TestApplyRangeHelperAndServer(t *testing.T) {
	body := []byte("0123456789")
	cases := []struct {
		spec    string
		want    string
		cr      string
		status  int
		applied bool
	}{
		{"bytes=2-5", "2345", "bytes 2-5/10", 206, true},
		{"bytes=8-", "89", "bytes 8-9/10", 206, true},
		{"bytes=-3", "789", "bytes 7-9/10", 206, true},
		{"bytes=0-99", "0123456789", "bytes 0-9/10", 206, true},
		{"bytes=10-", "", "bytes */10", 416, true},
		{"bytes=-0", "", "bytes */10", 416, true},
		{"bytes=0-1,3-4", "", "", 0, false}, // multi-range not applied
		{"items=0-1", "", "", 0, false},
		{"bytes=5-2", "", "", 0, false},
		{"garbage", "", "", 0, false},
	}
	for _, tc := range cases {
		sliced, cr, status, applied := ApplyRange(body, tc.spec)
		if string(sliced) != tc.want || cr != tc.cr || status != tc.status || applied != tc.applied {
			t.Fatalf("ApplyRange(%q) = %q %q %d %v", tc.spec, sliced, cr, status, applied)
		}
	}

	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		md := map[string]string{"etag": `"v1"`}
		if in.Target == "/meta" {
			md["range"] = in.Metadata["range"] // handler asks server to apply
		}
		return &kernel.Reply{Status: 200, Metadata: md, Body: body}, nil
	})
	ln, err := ServeWithOptions("127.0.0.1:0", h, Options{ApplyRange: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	s := rawRequest(t, addr, "GET /f HTTP/1.1\r\nHost: x\r\nRange: bytes=2-5\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "206") || !strings.Contains(s, "Content-Range: bytes 2-5/10") ||
		!strings.HasSuffix(s, "\r\n\r\n2345") {
		t.Fatalf("range response %q", s)
	}
	s = rawRequest(t, addr, "GET /f HTTP/1.1\r\nHost: x\r\nRange: bytes=99-\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "416") || !strings.Contains(s, "Content-Range: bytes */10") {
		t.Fatalf("416 response %q", s)
	}
	// If-Range mismatch: full body.
	s = rawRequest(t, addr, "GET /f HTTP/1.1\r\nHost: x\r\nRange: bytes=2-5\r\nIf-Range: \"v2\"\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "200") || !strings.HasSuffix(s, "0123456789") {
		t.Fatalf("if-range mismatch %q", s)
	}

	// Without Options.ApplyRange, Metadata["range"] still triggers it.
	ln2, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	s = rawRequest(t, ln2.Addr().String(), "GET /meta HTTP/1.1\r\nHost: x\r\nRange: bytes=-2\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "206") || !strings.HasSuffix(s, "\r\n\r\n89") {
		t.Fatalf("metadata range %q", s)
	}
	s = rawRequest(t, ln2.Addr().String(), "GET /f HTTP/1.1\r\nHost: x\r\nRange: bytes=-2\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "200") || !strings.HasSuffix(s, "0123456789") {
		t.Fatalf("range should pass through unapplied: %q", s)
	}
}

func TestChunkedResponseMetadata(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			return &kernel.Reply{Status: 200,
				Metadata: map[string]string{"chunked": "1"}, Body: []byte("hello")}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := rawRequest(t, ln.Addr().String(), "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if !strings.Contains(s, "Transfer-Encoding: chunked") || strings.Contains(s, "Content-Length") ||
		!strings.HasSuffix(s, "5\r\nhello\r\n0\r\n\r\n") {
		t.Fatalf("chunked response %q", s)
	}
	// The Do client decodes it.
	st, _, body, err := Do(ln.Addr().String(), "GET", "/", nil)
	if err != nil || st != 200 || string(body) != "hello" {
		t.Fatalf("Do chunked %d %q %v", st, body, err)
	}
}

func TestStreamingHandler(t *testing.T) {
	var trailers map[string]string
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		StreamHandler: func(ctx context.Context, req *StreamRequest, w StreamResponseWriter) error {
			// Echo streaming: read a piece, write it back upper-cased
			// via two Writes and a Flush, then the rest.
			buf := make([]byte, 3)
			n, err := io.ReadFull(req.Body, buf)
			if err != nil && n == 0 {
				return err
			}
			w.WriteHeader(201, map[string]string{"x-mode": "stream"})
			w.Write([]byte(strings.ToUpper(string(buf[:n]))))
			w.Flush()
			rest, err := io.ReadAll(req.Body)
			if err != nil {
				return err
			}
			trailers = req.Trailers()
			w.Write([]byte(strings.ToUpper(string(rest))))
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Chunked request with trailer, keep-alive: second request on the
	// same connection must parse after the streamed response.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"+
		"3\r\nabc\r\n2\r\nde\r\n0\r\nX-Sum: 42\r\n\r\n")
	r := bufio.NewReader(c)
	status, headers, err := readResponseHead(r)
	if err != nil || status != 201 || headers["x-mode"] != "stream" ||
		!strings.Contains(headers["transfer-encoding"], "chunked") {
		t.Fatalf("stream head %d %v %v", status, headers, err)
	}
	body, _, err := readChunked(r, 1<<20, defaults(Options{}))
	if err != nil || string(body) != "ABCDE" {
		t.Fatalf("stream body %q %v", body, err)
	}
	if trailers["x-sum"] != "42" {
		t.Fatalf("trailers %v", trailers)
	}
	io.WriteString(c, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nxy")
	status, _, err = readResponseHead(r)
	if err != nil || status != 201 {
		t.Fatalf("second stream head %d %v", status, err)
	}
	body, _, err = readChunked(r, 1<<20, defaults(Options{}))
	if err != nil || string(body) != "XY" {
		t.Fatalf("second stream body %q %v", body, err)
	}
}

func TestStreamingBodyCapAndError(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		MaxBodyBytes: 4,
		StreamHandler: func(ctx context.Context, req *StreamRequest, w StreamResponseWriter) error {
			_, err := io.ReadAll(req.Body)
			return err // ErrTooLarge -> 413 before any write
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := rawRequest(t, ln.Addr().String(),
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"+
			"8\r\n12345678\r\n0\r\n\r\n")
	if !strings.Contains(s, "413") {
		t.Fatalf("stream cap response %q", s)
	}
}

func TestReadTimeout(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", handler(), Options{ReadTimeout: 150 * time.Millisecond})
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
	io.WriteString(c, "GET /slow HTTP/1.1\r\nHost: x\r\n") // never finish headers
	start := time.Now()
	_, err = io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("read timeout did not close connection, took %v", elapsed)
	}
}

func TestServeTLS(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeTLS("127.0.0.1:0", handler(), serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, _, body, err := DoTLS(ln.Addr().String(), "GET", "/secure", nil, clientCfg)
	if err != nil || st != 200 || string(body) != "GET /secure " {
		t.Fatalf("tls %d %q %v", st, body, err)
	}
}
