package modbus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// selfSigned returns a server tls.Config and a client root pool
// trusting it, for 127.0.0.1/localhost.
func selfSigned(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "modbus-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
		IsCA:         true,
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
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("pool append failed")
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}}, pool
}

func TestModbusTLS(t *testing.T) {
	serverCfg, pool := selfSigned(t)
	bank := NewBank()
	bank.SetHolding(0, 0x1234)
	bank.SetHolding(1, 0x5678)
	ln, err := ServeBankTLS("127.0.0.1:0", nil, bank, serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	client, err := DialTLS(addr, 1, &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	vals, err := client.ReadHoldingRegs(0, 2)
	if err != nil || len(vals) != 2 || vals[0] != 0x1234 || vals[1] != 0x5678 {
		t.Fatalf("TLS read = %v %v", vals, err)
	}
	// ALPN negotiated to mbaps.
	if tc, ok := client.conn.(*tls.Conn); ok {
		if proto := tc.ConnectionState().NegotiatedProtocol; proto != ALPNProtocol {
			t.Fatalf("ALPN = %q", proto)
		}
		if v := tc.ConnectionState().Version; v < tls.VersionTLS12 {
			t.Fatalf("TLS version = %x", v)
		}
	}
	// Untrusted CA fails the handshake at dial time.
	if _, err := DialTLS(addr, 1, &tls.Config{ServerName: "localhost"}); err == nil {
		t.Fatal("DialTLS with system roots accepted self-signed cert")
	}
	// Plaintext client cannot speak to the TLS port: the server
	// drops it during the handshake, so the read fails.
	plain, err := DialClient(addr, 1)
	if err == nil {
		defer plain.Close()
		if _, err := plain.ReadHoldingRegs(0, 1); err == nil {
			t.Fatal("plaintext Modbus succeeded against TLS port")
		}
	}
	if SecurePort != 802 {
		t.Fatal("secure port constant wrong")
	}
	if _, err := ServeTLS("127.0.0.1:0", nil, nil); err == nil {
		t.Fatal("ServeTLS without certificate accepted")
	}
	if _, err := ServeTLS("127.0.0.1:0", nil, &tls.Config{}); err == nil {
		t.Fatal("ServeTLS with empty config accepted")
	}
}
