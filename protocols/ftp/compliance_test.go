package ftp

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type ftpClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialFTP(t *testing.T, addr string) *ftpClient {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	fc := &ftpClient{t: t, c: c, r: bufio.NewReader(c)}
	if !strings.HasPrefix(fc.reply(), "220") {
		t.Fatal("greeting")
	}
	return fc
}

// reply reads one (possibly multiline) FTP reply, returns all lines joined.
func (fc *ftpClient) reply() string {
	fc.t.Helper()
	var lines []string
	for {
		line, err := fc.r.ReadString('\n')
		if err != nil {
			fc.t.Fatal(err)
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) >= 4 && line[3] == ' ' {
			return strings.Join(lines, "\n")
		}
		if len(line) == 3 {
			return strings.Join(lines, "\n")
		}
	}
}

func (fc *ftpClient) cmd(s string) string {
	fc.t.Helper()
	io.WriteString(fc.c, s+"\r\n")
	return fc.reply()
}

func (fc *ftpClient) login() {
	fc.t.Helper()
	fc.cmd("USER anonymous")
	if r := fc.cmd("PASS x@y"); !strings.HasPrefix(r, "230") {
		fc.t.Fatalf("login %s", r)
	}
}

func (fc *ftpClient) pasv() net.Conn {
	fc.t.Helper()
	resp := fc.cmd("PASV")
	start, end := strings.Index(resp, "("), strings.Index(resp, ")")
	parts := strings.Split(resp[start+1:end], ",")
	p1, _ := strconv.Atoi(parts[4])
	p2, _ := strconv.Atoi(parts[5])
	dc, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p1*256+p2))
	if err != nil {
		fc.t.Fatal(err)
	}
	dc.SetDeadline(time.Now().Add(10 * time.Second))
	return dc
}

func (fc *ftpClient) stor(name, data string) {
	fc.t.Helper()
	dc := fc.pasv()
	io.WriteString(fc.c, "STOR "+name+"\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		fc.t.Fatalf("stor %s", r)
	}
	io.WriteString(dc, data)
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		fc.t.Fatalf("stor done %s", r)
	}
}

func (fc *ftpClient) retr(name string) string {
	fc.t.Helper()
	dc := fc.pasv()
	io.WriteString(fc.c, "RETR "+name+"\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		fc.t.Fatalf("retr %s", r)
	}
	b, _ := io.ReadAll(dc)
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		fc.t.Fatalf("retr done %s", r)
	}
	return string(b)
}

func TestFTPActivePortEprtRestMlst(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fc := dialFTP(t, ln.Addr().String())
	defer fc.c.Close()
	fc.login()

	if r := fc.cmd("OPTS UTF8 ON"); !strings.HasPrefix(r, "200") {
		t.Fatalf("opts utf8 %s", r)
	}
	if r := fc.cmd("FEAT"); !strings.Contains(r, "MLST") || !strings.Contains(r, "REST STREAM") {
		t.Fatalf("feat %s", r)
	}
	fc.stor("data.txt", "0123456789")

	// MLST facts.
	r := fc.cmd("MLST data.txt")
	if !strings.HasPrefix(r, "250") || !strings.Contains(r, "Type=file;") ||
		!strings.Contains(r, "Size=10;") || !strings.Contains(r, "Modify=") {
		t.Fatalf("mlst %s", r)
	}
	if r := fc.cmd("MLST /"); !strings.Contains(r, "Type=dir;") {
		t.Fatalf("mlst dir %s", r)
	}
	if r := fc.cmd("MLST nope"); !strings.HasPrefix(r, "550") {
		t.Fatalf("mlst missing %s", r)
	}

	// Active mode PORT: client listens, server dials.
	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dataLn.Close()
	port := dataLn.Addr().(*net.TCPAddr).Port
	if r := fc.cmd(fmt.Sprintf("PORT 127,0,0,1,%d,%d", port/256, port%256)); !strings.HasPrefix(r, "200") {
		t.Fatalf("port %s", r)
	}
	io.WriteString(fc.c, "RETR data.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("active retr %s", r)
	}
	dataLn.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	dc, err := dataLn.Accept()
	if err != nil {
		t.Fatalf("active accept: %v", err)
	}
	dc.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(dc)
	dc.Close()
	if string(b) != "0123456789" {
		t.Fatalf("active retr data %q", b)
	}
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("active retr done %s", r)
	}

	// EPRT + active STOR.
	if r := fc.cmd(fmt.Sprintf("EPRT |1|127.0.0.1|%d|", port)); !strings.HasPrefix(r, "200") {
		t.Fatalf("eprt %s", r)
	}
	io.WriteString(fc.c, "STOR active.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("eprt stor %s", r)
	}
	dc, err = dataLn.Accept()
	if err != nil {
		t.Fatalf("eprt accept: %v", err)
	}
	io.WriteString(dc, "via eprt")
	dc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("eprt stor done %s", r)
	}
	if got := fc.retr("active.txt"); got != "via eprt" {
		t.Fatalf("eprt content %q", got)
	}
	if r := fc.cmd("PORT 1,2,3"); !strings.HasPrefix(r, "501") {
		t.Fatalf("bad port %s", r)
	}

	// REST resume download.
	if r := fc.cmd("REST 4"); !strings.HasPrefix(r, "350") {
		t.Fatalf("rest %s", r)
	}
	if got := fc.retr("data.txt"); got != "456789" {
		t.Fatalf("rest retr %q", got)
	}
	// REST resume upload: replace tail from offset 4.
	if r := fc.cmd("REST 4"); !strings.HasPrefix(r, "350") {
		t.Fatalf("rest2 %s", r)
	}
	fc.stor("data.txt", "XYZ")
	if got := fc.retr("data.txt"); got != "0123XYZ" {
		t.Fatalf("rest stor result %q", got)
	}
	// REST beyond EOF on RETR -> 554, offset cleared.
	fc.cmd("REST 999")
	dc2 := fc.pasv()
	io.WriteString(fc.c, "RETR data.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "554") {
		t.Fatalf("rest beyond eof %s", r)
	}
	dc2.Close()
	if got := fc.retr("data.txt"); got != "0123XYZ" {
		t.Fatalf("after failed rest %q", got)
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestFTPAuthTLS(t *testing.T) {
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

	if r := fc.cmd("FEAT"); !strings.Contains(r, "AUTH TLS") {
		t.Fatalf("feat tls %s", r)
	}
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "234") {
		t.Fatalf("auth tls %s", r)
	}
	// Wrap control connection.
	tc := tls.Client(fc.c, &tls.Config{InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("control handshake: %v", err)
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
	// STOR over TLS-wrapped passive data connection.
	dc := fc.pasv()
	tdc := tls.Client(dc, &tls.Config{InsecureSkipVerify: true})
	io.WriteString(fc.c, "STOR secret.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("ftps stor %s", r)
	}
	if err := tdc.Handshake(); err != nil {
		t.Fatalf("data handshake: %v", err)
	}
	io.WriteString(tdc, "classified")
	tdc.Close()
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("ftps stor done %s", r)
	}
	// RETR over TLS data.
	dc = fc.pasv()
	tdc = tls.Client(dc, &tls.Config{InsecureSkipVerify: true})
	io.WriteString(fc.c, "RETR secret.txt\r\n")
	if r := fc.reply(); !strings.HasPrefix(r, "150") {
		t.Fatalf("ftps retr %s", r)
	}
	if err := tdc.Handshake(); err != nil {
		t.Fatalf("data handshake 2: %v", err)
	}
	b, _ := io.ReadAll(tdc)
	tdc.Close()
	if string(b) != "classified" {
		t.Fatalf("ftps retr data %q", b)
	}
	if r := fc.reply(); !strings.HasPrefix(r, "226") {
		t.Fatalf("ftps retr done %s", r)
	}
	// PROT C drops back to clear data.
	if r := fc.cmd("PROT C"); !strings.HasPrefix(r, "200") {
		t.Fatalf("prot c %s", r)
	}
	if got := fc.retr("secret.txt"); got != "classified" {
		t.Fatalf("prot c retr %q", got)
	}
}

func TestFTPAuthTLSUnavailable(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fc := dialFTP(t, ln.Addr().String())
	defer fc.c.Close()
	if r := fc.cmd("AUTH TLS"); !strings.HasPrefix(r, "502") {
		t.Fatalf("auth tls without config %s", r)
	}
}
