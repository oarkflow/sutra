package grpc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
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

func echoHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if string(in.Body) == "missing" {
			return nil, kernel.ErrNotFound
		}
		if in.Metadata["x-tenant"] == "acme" {
			return &kernel.Reply{Status: 200, Body: append([]byte("acme:"), in.Body...)}, nil
		}
		return &kernel.Reply{Status: 200, Body: append([]byte("echo:"), in.Body...)}, nil
	})
}

func TestServeH2CUnaryAndStatus(t *testing.T) {
	reg := NewRegistry()
	if err := reg.RegisterService("echo.Echo", "Say"); err != nil {
		t.Fatal(err)
	}
	ln, err := ServeH2WithOptions("127.0.0.1:0", echoHandler(), H2Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	ctx := context.Background()

	out, err := CallH2(ctx, addr, "echo.Echo", "Say", []byte("hello"), nil)
	if err != nil || string(out) != "echo:hello" {
		t.Fatalf("h2c call %q %v", out, err)
	}
	// Metadata reaches the handler.
	out, err = CallH2WithOptions(ctx, addr, "echo.Echo", "Say", []byte("hi"),
		CallOptions{Metadata: map[string]string{"x-tenant": "acme"}, Timeout: 5 * time.Second})
	if err != nil || string(out) != "acme:hi" {
		t.Fatalf("metadata call %q %v", out, err)
	}
	// Handler error -> mapped status trailer.
	_, err = CallH2(ctx, addr, "echo.Echo", "Say", []byte("missing"), nil)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != NotFound {
		t.Fatalf("status error %v", err)
	}
	// Unknown service / method -> UNIMPLEMENTED.
	_, err = CallH2(ctx, addr, "nope.Nope", "Say", []byte("x"), nil)
	if !errors.As(err, &se) || se.Code != Unimplemented {
		t.Fatalf("unknown service %v", err)
	}
	_, err = CallH2(ctx, addr, "echo.Echo", "Shout", []byte("x"), nil)
	if !errors.As(err, &se) || se.Code != Unimplemented {
		t.Fatalf("unknown method %v", err)
	}
}

func TestServeH2TLS(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeH2("127.0.0.1:0", echoHandler(), serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	out, err := CallH2(context.Background(), ln.Addr().String(), "echo.Echo", "Say",
		[]byte("secure"), clientCfg)
	if err != nil || string(out) != "echo:secure" {
		t.Fatalf("tls h2 call %q %v", out, err)
	}
}

func TestReflectionListServices(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterService("echo.Echo", "Say")
	reg.RegisterService("math.Calc", "Add", "Sub")
	ln, err := ServeH2WithOptions("127.0.0.1:0", echoHandler(), H2Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	ctx := context.Background()

	out, err := CallH2(ctx, addr, "grpc.reflection.v1.ServerReflection",
		"ServerReflectionInfo", EncodeReflectionListRequest(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names, err := DecodeReflectionListServices(out)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"echo.Echo", "math.Calc", "grpc.reflection.v1.ServerReflection"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("reflection names %v missing %s", names, want)
		}
	}
	// Non-list reflection query (file_by_filename, field 6) gets an
	// UNIMPLEMENTED error_response, not a transport failure.
	req := protoStringField(6, "echo.proto")
	out, err = CallH2(ctx, addr, "grpc.reflection.v1.ServerReflection",
		"ServerReflectionInfo", req, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeReflectionListServices(out)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != Unimplemented {
		t.Fatalf("reflection error_response %v", err)
	}
	// Codec round-trip without the wire.
	names, err = DecodeReflectionListServices(EncodeListServicesResponse([]string{"a.B", "c.D"}))
	if err != nil || len(names) != 2 || names[0] != "a.B" || names[1] != "c.D" {
		t.Fatalf("codec round trip %v %v", names, err)
	}
}
