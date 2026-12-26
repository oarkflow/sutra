package smtp

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	stdsmtp "net/smtp"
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

func (w *wire) send(s string) {
	w.t.Helper()
	if _, err := io.WriteString(w.c, s); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wire) cmd(s, want string) string {
	w.t.Helper()
	w.send(s + "\r\n")
	l := w.read()
	if !strings.HasPrefix(l, want) {
		w.t.Fatalf("%s -> %q want prefix %s", s, l, want)
	}
	return l
}

// ehlo reads the multiline reply and returns it joined.
func (w *wire) ehlo() string {
	w.t.Helper()
	w.send("EHLO client.local\r\n")
	var sb strings.Builder
	for {
		l := w.read()
		sb.WriteString(l + "\n")
		if strings.HasPrefix(l, "250 ") {
			return sb.String()
		}
		if !strings.HasPrefix(l, "250-") {
			w.t.Fatalf("ehlo reply %q", l)
		}
	}
}

func TestSMTPAuthSizePipelining(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		MaxMessage:  64,
		RequireAuth: true,
		CheckAuth:   func(u, p string) bool { return u == "sujit" && p == "secret" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	if l := w.read(); !strings.HasPrefix(l, "220") {
		t.Fatalf("greeting %q", l)
	}
	caps := w.ehlo()
	for _, want := range []string{"SIZE 64", "8BITMIME", "PIPELINING", "AUTH PLAIN LOGIN"} {
		if !strings.Contains(caps, want) {
			t.Fatalf("EHLO missing %s:\n%s", want, caps)
		}
	}
	if strings.Contains(caps, "STARTTLS") {
		t.Fatalf("STARTTLS advertised without TLSConfig:\n%s", caps)
	}
	w.cmd("MAIL FROM: <a@example.com>", "530") // require-auth
	// AUTH PLAIN wrong then right (challenge form).
	w.cmd("AUTH PLAIN", "334")
	w.cmd(base64.StdEncoding.EncodeToString([]byte("\x00sujit\x00wrong")), "535")
	w.cmd("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00sujit\x00secret")), "235")
	w.cmd("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00sujit\x00secret")), "503")
	// SIZE enforcement on MAIL FROM, BODY=8BITMIME accepted.
	w.cmd("MAIL FROM: <a@example.com> SIZE=1000", "552")
	w.cmd("MAIL FROM: <a@example.com> SIZE=10 BODY=8BITMIME", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	// DATA over limit -> 552.
	w.cmd("DATA", "354")
	w.send("Subject: this message is definitely longer than sixty-four bytes total\r\n\r\nbody\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "552") {
		t.Fatalf("oversize DATA -> %q", l)
	}
	// Pipelined in a single write: MAIL+RCPT+DATA+message+RSET+NOOP.
	w.send("MAIL FROM: <a@example.com> BODY=8BITMIME\r\nRCPT TO: <b@example.com>\r\nDATA\r\nSubject: hi\r\n\r\nx\r\n.\r\nRSET\r\nNOOP\r\n")
	for _, want := range []string{"250", "250", "354", "250", "250", "250"} {
		if l := w.read(); !strings.HasPrefix(l, want) {
			t.Fatalf("pipelined reply %q want %s", l, want)
		}
	}
	w.cmd("QUIT", "221")
}

func TestSMTPAuthLogin(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		CheckAuth: func(u, p string) bool { return u == "u" && p == "p" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	if l := w.cmd("AUTH LOGIN", "334"); !strings.Contains(l, "VXNlcm5hbWU6") {
		t.Fatalf("username challenge %q", l)
	}
	if l := w.cmd(base64.StdEncoding.EncodeToString([]byte("u")), "334"); !strings.Contains(l, "UGFzc3dvcmQ6") {
		t.Fatalf("password challenge %q", l)
	}
	w.cmd(base64.StdEncoding.EncodeToString([]byte("bad")), "535")
	w.cmd("AUTH LOGIN "+base64.StdEncoding.EncodeToString([]byte("u")), "334")
	w.cmd(base64.StdEncoding.EncodeToString([]byte("p")), "235")
	w.cmd("QUIT", "221")
}

func TestSMTPStartTLS(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{TLSConfig: testCert(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	if caps := w.ehlo(); !strings.Contains(caps, "STARTTLS") {
		t.Fatalf("EHLO missing STARTTLS:\n%s", caps)
	}
	w.cmd("STARTTLS", "220")
	tc := tls.Client(w.c, &tls.Config{InsecureSkipVerify: true}) // test cert
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	w.c, w.r = tc, bufio.NewReader(tc)
	// State was discarded: MAIL before re-EHLO is refused.
	w.cmd("MAIL FROM: <a@example.com>", "503")
	caps := w.ehlo()
	if strings.Contains(caps, "STARTTLS") {
		t.Fatalf("STARTTLS still advertised after TLS:\n%s", caps)
	}
	w.cmd("STARTTLS", "454")
	w.cmd("MAIL FROM: <a@example.com>", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	w.cmd("DATA", "354")
	w.send("Subject: tls\r\n\r\nsecret\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("DATA over TLS -> %q", l)
	}
	w.cmd("QUIT", "221")
}

// TestSMTPStdlibClient drives the server with Go's net/smtp client.
func TestSMTPStdlibClient(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig:   testCert(t),
		RequireAuth: true,
		CheckAuth:   func(u, p string) bool { return u == "sujit" && p == "secret" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, _, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := stdsmtp.Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Hello("client.local"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		t.Fatal("stdlib client does not see STARTTLS")
	}
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: host}); err != nil { // test cert
		t.Fatal(err)
	}
	if err := c.Auth(stdsmtp.PlainAuth("", "sujit", "secret", host)); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("a@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("b@example.com"); err != nil {
		t.Fatal(err)
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(wc, "Subject: stdlib\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Quit(); err != nil {
		t.Fatal(err)
	}
}
