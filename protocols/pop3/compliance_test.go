package pop3

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T) *tls.Config {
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
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

type wire struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialWire(t *testing.T, addr string) *wire {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	w := &wire{t: t, c: c, r: bufio.NewReader(c)}
	t.Cleanup(func() { c.Close() })
	return w
}

func (w *wire) read() string {
	w.t.Helper()
	l, err := w.r.ReadString('\n')
	if err != nil {
		w.t.Fatal(err)
	}
	return strings.TrimRight(l, "\r\n")
}

func (w *wire) cmd(s, want string) string {
	w.t.Helper()
	if _, err := io.WriteString(w.c, s+"\r\n"); err != nil {
		w.t.Fatal(err)
	}
	l := w.read()
	if !strings.HasPrefix(l, want) {
		w.t.Fatalf("%s -> %q want prefix %s", s, l, want)
	}
	return l
}

// multiline reads until the "." terminator; first line already checked
// by caller via cmd where applicable. Here it sends and reads all.
func (w *wire) multiline(s string) string {
	w.t.Helper()
	first := w.cmd(s, "+OK")
	var sb strings.Builder
	sb.WriteString(first + "\n")
	for {
		l := w.read()
		if l == "." {
			return sb.String()
		}
		sb.WriteString(l + "\n")
	}
}

func TestPOP3APOPTopCapa(t *testing.T) {
	msgs := []Message{
		{Subject: "One", Body: "From: a@localhost\r\nSubject: One\r\n\r\nline1\r\nline2\r\nline3\r\n"},
		{Subject: "Two", Body: "From: a@localhost\r\nSubject: Two\r\n\r\nsecond\r\n"},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs, Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	greeting := w.read()
	start := strings.Index(greeting, "<")
	end := strings.Index(greeting, ">")
	if start < 0 || end < 0 || !strings.Contains(greeting[start:end+1], "@") {
		t.Fatalf("greeting lacks APOP timestamp: %q", greeting)
	}
	stamp := greeting[start : end+1]
	capa := w.multiline("CAPA")
	for _, want := range []string{"TOP", "UIDL", "APOP", "USER", "EXPIRE NEVER", "IMPLEMENTATION"} {
		if !strings.Contains(capa, want) {
			t.Fatalf("CAPA missing %s:\n%s", want, capa)
		}
	}
	if strings.Contains(capa, "STLS") {
		t.Fatalf("STLS advertised without TLSConfig:\n%s", capa)
	}
	w.cmd("STLS", "-ERR")
	w.cmd("APOP sujit deadbeef", "-ERR")
	sum := md5.Sum([]byte(stamp + "secret"))
	w.cmd("APOP sujit "+hex.EncodeToString(sum[:]), "+OK")
	// TOP 1 1: headers + one body line, not line2.
	top := w.multiline("TOP 1 1")
	if !strings.Contains(top, "Subject: One") || !strings.Contains(top, "line1") || strings.Contains(top, "line2") {
		t.Fatalf("TOP 1 1:\n%s", top)
	}
	top0 := w.multiline("TOP 1 0")
	if strings.Contains(top0, "line1") {
		t.Fatalf("TOP 1 0 contains body:\n%s", top0)
	}
	w.cmd("TOP 99 1", "-ERR")
	if l := w.cmd("UIDL 1", "+OK"); !strings.Contains(l, "sutra-1") {
		t.Fatalf("UIDL 1 -> %q", l)
	}
	w.cmd("QUIT", "+OK")
}

func TestPOP3STLS(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Password: "secret", TLSConfig: testCert(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	if capa := w.multiline("CAPA"); !strings.Contains(capa, "STLS") {
		t.Fatalf("CAPA missing STLS:\n%s", capa)
	}
	w.cmd("USER sujit", "+OK")
	w.cmd("STLS", "+OK")
	tc := tls.Client(w.c, &tls.Config{InsecureSkipVerify: true}) // test cert
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	w.c, w.r = tc, bufio.NewReader(tc)
	// Auth state reset; STLS no longer advertised or accepted.
	w.cmd("STAT", "-ERR")
	if capa := w.multiline("CAPA"); strings.Contains(capa, "STLS") {
		t.Fatalf("STLS still advertised after TLS:\n%s", capa)
	}
	w.cmd("STLS", "-ERR")
	w.cmd("USER sujit", "+OK")
	w.cmd("PASS wrong", "-ERR")
	w.cmd("PASS secret", "+OK")
	if l := w.cmd("STAT", "+OK"); !strings.HasPrefix(l, "+OK 2 ") {
		t.Fatalf("STAT over TLS -> %q", l)
	}
	w.cmd("QUIT", "+OK")
}
