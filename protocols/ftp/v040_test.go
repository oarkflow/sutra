package ftp

import (
	"bufio"
	"compress/zlib"
	"crypto/tls"
	"io"
	"strings"
	"testing"
	"time"
)

func TestFTPModeZLevelAndMLSTFacts(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fc := dialFTP(t, ln.Addr().String())
	defer fc.c.Close()
	fc.login()

	if r := fc.cmd("FEAT"); !strings.Contains(r, "MLST Type*;Size*;Modify*;Create*;Perm*;Unique*;Media-Type*;") {
		t.Fatalf("FEAT MLST facts: %s", r)
	}
	// OPTS MODE Z LEVEL negotiation.
	if r := fc.cmd("OPTS MODE Z LEVEL 9"); !strings.HasPrefix(r, "200") {
		t.Fatalf("opts mode z level 9: %s", r)
	}
	if r := fc.cmd("OPTS MODE Z LEVEL 10"); !strings.HasPrefix(r, "501") {
		t.Fatalf("opts mode z level 10: %s", r)
	}
	if r := fc.cmd("OPTS MODE Z ENGINE ZLIB LEVEL 1"); !strings.HasPrefix(r, "200") {
		t.Fatalf("opts mode z engine: %s", r)
	}
	if r := fc.cmd("OPTS MODE Z ENGINE LZMA LEVEL 1"); !strings.HasPrefix(r, "504") {
		t.Fatalf("opts mode z bad engine: %s", r)
	}
	if r := fc.cmd("OPTS MODE Z"); !strings.HasPrefix(r, "200") || !strings.Contains(r, "LEVEL 1") {
		t.Fatalf("opts mode z query: %s", r)
	}
	// Level is honored: level 0 stores a zlib stream with no
	// compression (payload visible verbatim inside the stream).
	payload := strings.Repeat("level zero payload ", 50)
	fc.stor("plain.txt", payload) // plain STOR before MODE Z
	fc.cmd("OPTS MODE Z LEVEL 0")
	fc.cmd("MODE Z")
	dc := fc.pasv()
	io.WriteString(fc.c, "RETR plain.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("retr level0: %s", r)
	}
	raw, _ := io.ReadAll(dc)
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("retr level0 done: %s", r)
	}
	if !strings.Contains(string(raw), "level zero payload") {
		t.Fatalf("level 0 stream should contain stored blocks, %d bytes", len(raw))
	}
	zr, err := zlib.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != payload {
		t.Fatalf("level0 round trip %d bytes", len(plain))
	}
	// Level 9 compresses the same payload far smaller.
	fc.cmd("OPTS MODE Z LEVEL 9")
	dc = fc.pasv()
	io.WriteString(fc.c, "RETR plain.txt\r\n")
	fc.reply()
	raw9, _ := io.ReadAll(dc)
	dc.Close()
	fc.reply()
	if len(raw9) >= len(raw)/2 {
		t.Fatalf("level 9 (%d) should be much smaller than level 0 (%d)", len(raw9), len(raw))
	}
	fc.cmd("MODE S")

	// MLST full fact set.
	r := fc.cmd("MLST plain.txt")
	for _, fact := range []string{"Type=file;", "Size=", "Modify=", "Create=",
		"Perm=adfrw;", "Unique=", "Media-Type=text/plain;"} {
		if !strings.Contains(r, fact) {
			t.Fatalf("MLST missing %s: %s", fact, r)
		}
	}
	// Unique is stable across calls.
	r2 := fc.cmd("MLST plain.txt")
	uniqueOf := func(s string) string {
		i := strings.Index(s, "Unique=")
		j := strings.Index(s[i:], ";")
		return s[i : i+j]
	}
	if uniqueOf(r) != uniqueOf(r2) {
		t.Fatalf("Unique unstable: %s vs %s", r, r2)
	}
	// OPTS MLST fact selection.
	if r := fc.cmd("OPTS MLST Type;Size;"); !strings.HasPrefix(r, "200") ||
		!strings.Contains(r, "MLST OPTS Type;Size;") {
		t.Fatalf("opts mlst: %s", r)
	}
	r = fc.cmd("MLST plain.txt")
	if !strings.Contains(r, "Type=file;Size=") || strings.Contains(r, "Modify=") ||
		strings.Contains(r, "Unique=") {
		t.Fatalf("MLST selected facts: %s", r)
	}
	if r := fc.cmd("OPTS MLST Type;Bogus;"); !strings.HasPrefix(r, "501") {
		t.Fatalf("opts mlst bogus: %s", r)
	}
	// Selection kept after refused OPTS; empty selection resets.
	r = fc.cmd("MLST plain.txt")
	if strings.Contains(r, "Modify=") {
		t.Fatalf("MLST selection lost after bad OPTS: %s", r)
	}
	fc.cmd("OPTS MLST")
	r = fc.cmd("MLST plain.txt")
	if !strings.Contains(r, "Modify=") {
		t.Fatalf("MLST reset: %s", r)
	}
	// MLSD carries the facts too, dirs get dir Perm and no Size.
	fc.cmd("MKD subdir")
	dc = fc.pasv()
	io.WriteString(fc.c, "MLSD /\r\n")
	fc.reply()
	listing, _ := io.ReadAll(dc)
	dc.Close()
	fc.reply()
	if !strings.Contains(string(listing), "Type=dir;") ||
		!strings.Contains(string(listing), "Perm=cdeflmp;") ||
		!strings.Contains(string(listing), "Media-Type=text/plain;") {
		t.Fatalf("MLSD facts: %s", listing)
	}
}

// MODE Z composes with FTPS: PBSZ 0 + PROT P, then compressed data
// inside the TLS data channel (compress-then-encrypt).
func TestFTPModeZOverPROTP(t *testing.T) {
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
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "234") {
		t.Fatalf("auth tls %s", r)
	}
	tc := tls.Client(fc.c, &tls.Config{InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fc.c = tc
	fc.r = bufio.NewReader(tc)
	fc.login()
	if r := fc.cmd("PBSZ 0"); !strings.HasPrefix(r, "200") {
		t.Fatalf("pbsz %s", r)
	}
	if r := fc.cmd("PROT P"); !strings.HasPrefix(r, "200") {
		t.Fatalf("prot p %s", r)
	}
	if r := fc.cmd("OPTS MODE Z LEVEL 9"); !strings.HasPrefix(r, "200") {
		t.Fatalf("opts mode z over tls %s", r)
	}
	fc.cmd("MODE Z")
	payload := strings.Repeat("secret compressible ", 100)
	dc := fc.pasv()
	tdc := tls.Client(dc, &tls.Config{InsecureSkipVerify: true})
	io.WriteString(fc.c, "STOR zsecret.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("stor %s", r)
	}
	if err := tdc.Handshake(); err != nil {
		t.Fatal(err)
	}
	zw := zlib.NewWriter(tdc)
	io.WriteString(zw, payload)
	zw.Close()
	tdc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("stor done %s", r)
	}
	dc = fc.pasv()
	tdc = tls.Client(dc, &tls.Config{InsecureSkipVerify: true})
	io.WriteString(fc.c, "RETR zsecret.txt\r\n")
	fc.reply()
	if err := tdc.Handshake(); err != nil {
		t.Fatal(err)
	}
	zr, err := zlib.NewReader(tdc)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	tdc.Close()
	fc.reply()
	if string(b) != payload {
		t.Fatalf("mode z over prot p round trip %d bytes", len(b))
	}
}
