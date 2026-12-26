// QUIC handshake + HTTP/3 GET. The transport is the package's
// in-memory Pipe(), so the example runs anywhere (no UDP sockets);
// Server.Serve also accepts a real UDP net.PacketConn, and
// Server.ServeAddr listens on UDP directly. The certificate is a
// throwaway self-signed one generated at startup.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"time"

	"github.com/oarkflow/sutra/protocols/quic"
)

func selfSignedCert() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	clientConn, serverConn := quic.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	srv := &quic.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSignedCert()}},
		Handler: func(method, path string) (int, []byte) {
			if path == "/missing" {
				return 404, []byte("nope")
			}
			return 200, []byte(method + " " + path + " hello-http3")
		},
	}
	go func() { _ = srv.Serve(serverConn) }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Dial performs the QUIC + TLS 1.3 handshake.
	cl, err := quic.DialContext(ctx, clientConn, serverConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true, // self-signed example certificate
		ServerName:         "localhost",
	})
	if err != nil {
		log.Fatalf("dial/handshake: %v", err)
	}
	defer cl.Close()
	fmt.Println("QUIC handshake complete (in-memory pipe transport)")

	status, body, err := cl.Get("/")
	if err != nil {
		log.Fatalf("GET /: %v", err)
	}
	fmt.Printf("GET / -> %d %q\n", status, body)
	if status != 200 || string(body) != "GET / hello-http3" {
		log.Fatalf("unexpected GET / = %d %q", status, body)
	}

	// A second request on a new stream, and a 404.
	status, body, err = cl.Get("/some/path?q=1")
	if err != nil {
		log.Fatalf("GET path: %v", err)
	}
	fmt.Printf("GET /some/path?q=1 -> %d %q\n", status, body)
	if status != 200 || string(body) != "GET /some/path?q=1 hello-http3" {
		log.Fatalf("unexpected GET path = %d %q", status, body)
	}
	status, body, err = cl.Get("/missing")
	if err != nil {
		log.Fatalf("GET /missing: %v", err)
	}
	fmt.Printf("GET /missing -> %d %q\n", status, body)
	if status != 404 || string(body) != "nope" {
		log.Fatalf("unexpected GET /missing = %d %q", status, body)
	}
	fmt.Println("OK quic_http3")
}
