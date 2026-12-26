package native

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// selfSigned returns a server tls.Config and a client config trusting it.
func selfSigned(t *testing.T) (*tls.Config, *tls.Config) {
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
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
}

func TestServeTLSEcho(t *testing.T) {
	serverCfg, clientCfg := selfSigned(t)
	ln, err := ServeTLSConfig("127.0.0.1:0", serverCfg, func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(c, c)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	if state := c.ConnectionState(); state.Version < tls.VersionTLS12 {
		t.Fatalf("tls version = %x", state.Version)
	}
}

func TestServeHTTP2(t *testing.T) {
	serverCfg, clientCfg := selfSigned(t)
	ln, err := ServeHTTP2Config("127.0.0.1:0", serverCfg,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "proto="+r.Proto)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	clientCfg.NextProtos = []string{"h2"}
	tr := &http.Transport{TLSClientConfig: clientCfg, ForceAttemptHTTP2: true}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 {
		t.Fatalf("proto = %s, want HTTP/2 (body %q)", resp.Proto, body)
	}
	if !strings.Contains(string(body), "HTTP/2") {
		t.Fatalf("handler saw %q", body)
	}
}

func TestNativeCoreStubs(t *testing.T) {
	stubs := map[string]func() error{
		"quic":      func() error { _, err := ServeQUIC("127.0.0.1:0", nil); return err },
		"http3":     func() error { _, err := ServeHTTP3("127.0.0.1:0", nil); return err },
		"ssh":       func() error { _, err := ServeSSH("127.0.0.1:0", nil); return err },
		"wireguard": func() error { _, err := ServeWireGuard("127.0.0.1:0", nil); return err },
		"webrtc":    func() error { _, err := ServeWebRTC("127.0.0.1:0", nil); return err },
		"dtls":      func() error { _, err := ServeDTLS("127.0.0.1:0", nil); return err },
	}
	for name, fn := range stubs {
		if err := fn(); !errors.Is(err, kernel.ErrNativeCore) {
			t.Fatalf("%s stub err = %v, want ErrNativeCore", name, err)
		}
	}
	defs := map[string]string{
		"Definition": Definition, "QUIC": QUICDefinition, "HTTP3": HTTP3Definition,
		"SSH": SSHDefinition, "WireGuard": WireGuardDefinition,
		"WebRTC": WebRTCDefinition, "DTLS": DTLSDefinition,
	}
	for name, def := range defs {
		if !strings.Contains(def, "protocol ") || !strings.Contains(def, "map ") {
			t.Fatalf("%s definition looks incomplete", name)
		}
	}
	// Bad cert paths error instead of serving.
	if _, err := ServeTLS("127.0.0.1:0", "/nonexistent/cert.pem", "/nonexistent/key.pem",
		func(net.Conn) {}); err == nil {
		t.Fatal("ServeTLS with missing cert accepted")
	}
	if _, err := ServeTLSConfig("127.0.0.1:0", nil, func(net.Conn) {}); err == nil {
		t.Fatal("ServeTLSConfig with nil config accepted")
	}
}
