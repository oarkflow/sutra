package ftp

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFTPImplicitTLS(t *testing.T) {
	cert := selfSignedCert(t)
	ln, err := ServeImplicitTLS("127.0.0.1:0", nil,
		&tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// TLS from the first byte: dial TLS directly, greeting inside TLS.
	tc, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	fc := &ftpClient{t: t, c: tc, r: bufio.NewReader(tc)}
	if g := fc.reply(); !strings.HasPrefix(g, "220") {
		t.Fatalf("implicit greeting %q", g)
	}
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "503") {
		t.Fatalf("AUTH TLS on implicit should be 503, got %s", r)
	}
	if r := fc.cmd("FEAT"); !strings.Contains(r, "MODE Z") || !strings.Contains(r, "CCC") {
		t.Fatalf("feat %s", r)
	}
	fc.login()
	// Data channel defaults to PROT P: passive data conn is TLS too.
	dc := fc.pasv()
	tdc := tls.Client(dc, &tls.Config{InsecureSkipVerify: true})
	io.WriteString(fc.c, "STOR implicit.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("implicit stor %s", r)
	}
	if err := tdc.Handshake(); err != nil {
		t.Fatalf("implicit data handshake: %v", err)
	}
	io.WriteString(tdc, "implicit data")
	tdc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("implicit stor done %s", r)
	}
	// PROT C clears data channel; plain retr then works.
	if r := fc.cmd("PROT C"); !strings.HasPrefix(r, "200") {
		t.Fatalf("prot c %s", r)
	}
	if got := fc.retr("implicit.txt"); got != "implicit data" {
		t.Fatalf("implicit retr %q", got)
	}
	// ImplicitTLS without a config is an error, not a silent plaintext server.
	if _, err := ServeWithOptions("127.0.0.1:0", nil, Options{ImplicitTLS: true}); err == nil {
		t.Fatal("ImplicitTLS without TLSConfig should error")
	}
	if _, err := ServeImplicitTLS("127.0.0.1:0", nil, nil); err == nil {
		t.Fatal("ServeImplicitTLS nil config should error")
	}
}

func TestFTPCCC(t *testing.T) {
	cert := selfSignedCert(t)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fc := dialFTP(t, ln.Addr().String())
	defer fc.c.Close()

	if r := fc.cmd("CCC"); !strings.HasPrefix(r, "503") {
		t.Fatalf("CCC before AUTH TLS should be 503, got %s", r)
	}
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "234") {
		t.Fatalf("auth tls %s", r)
	}
	raw := fc.c
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fc.c = tc
	fc.r = bufio.NewReader(tc)
	fc.login()
	fc.stor("ccc.txt", "before ccc") // PROT C default: clear data

	// CCC: 200 reply arrives over TLS, then control is plaintext.
	if r := fc.cmd("CCC"); !strings.HasPrefix(r, "200") {
		t.Fatalf("ccc %s", r)
	}
	fc.c = raw
	fc.r = bufio.NewReader(raw)
	if r := fc.cmd("NOOP"); !strings.HasPrefix(r, "200") {
		t.Fatalf("plaintext NOOP after CCC %s", r)
	}
	if got := fc.retr("ccc.txt"); got != "before ccc" {
		t.Fatalf("retr after CCC %q", got)
	}
	// AUTH TLS can be negotiated again after CCC.
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "234") {
		t.Fatalf("re-auth tls %s", r)
	}
	tc2 := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	tc2.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc2.Handshake(); err != nil {
		t.Fatalf("re-handshake: %v", err)
	}
	fc.c = tc2
	fc.r = bufio.NewReader(tc2)
	fc.login()
	if r := fc.cmd("QUIT"); !strings.HasPrefix(r, "221") {
		t.Fatalf("quit %s", r)
	}
}

func TestFTPModeZ(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fc := dialFTP(t, ln.Addr().String())
	defer fc.c.Close()
	fc.login()
	if r := fc.cmd("FEAT"); !strings.Contains(r, "MODE Z") {
		t.Fatalf("FEAT must advertise MODE Z: %s", r)
	}
	if r := fc.cmd("MODE X"); !strings.HasPrefix(r, "504") {
		t.Fatalf("MODE X %s", r)
	}
	if r := fc.cmd("MODE Z"); !strings.HasPrefix(r, "200") {
		t.Fatalf("MODE Z %s", r)
	}

	payload := strings.Repeat("compressible payload! ", 200)
	// STOR compressed.
	dc := fc.pasv()
	io.WriteString(fc.c, "STOR z.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("stor z %s", r)
	}
	zw := zlib.NewWriter(dc)
	io.WriteString(zw, payload)
	zw.Close()
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("stor z done %s", r)
	}

	// RETR compressed: raw data must be a zlib stream decoding to payload,
	// and smaller than the payload.
	dc = fc.pasv()
	io.WriteString(fc.c, "RETR z.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("retr z %s", r)
	}
	rawZ, _ := io.ReadAll(dc)
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("retr z done %s", r)
	}
	if len(rawZ) >= len(payload) {
		t.Fatalf("MODE Z data not compressed: %d >= %d", len(rawZ), len(payload))
	}
	zr, err := zlib.NewReader(bytes.NewReader(rawZ))
	if err != nil {
		t.Fatalf("retr z not zlib: %v", err)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != payload {
		t.Fatalf("retr z payload mismatch %d bytes", len(plain))
	}

	// LIST compressed too.
	dc = fc.pasv()
	io.WriteString(fc.c, "LIST\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("list z %s", r)
	}
	rawZ, _ = io.ReadAll(dc)
	dc.Close()
	fc.reply()
	zr, err = zlib.NewReader(bytes.NewReader(rawZ))
	if err != nil {
		t.Fatalf("list z not zlib: %v", err)
	}
	plain, _ = io.ReadAll(zr)
	if !strings.Contains(string(plain), "z.txt") {
		t.Fatalf("list z %q", plain)
	}

	// MODE S returns to plain stream.
	if r := fc.cmd("MODE S"); !strings.HasPrefix(r, "200") {
		t.Fatalf("MODE S %s", r)
	}
	if got := fc.retr("z.txt"); got != payload {
		t.Fatalf("plain retr after MODE S mismatch")
	}
	var _ net.Conn = fc.c
}
