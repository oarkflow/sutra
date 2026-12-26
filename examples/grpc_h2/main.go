// gRPC over HTTP/2 (h2c): ServeH2 + CallH2 round-trip, plus a raw
// h2c request carrying a gzip-compressed message frame. CallH2 has no
// compression option, so the gzip leg is sent by hand with
// EncodeGzipFrame; the server decompresses it transparently.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/grpc"
)

func main() {
	reg := grpc.NewRegistry()
	if err := reg.RegisterService("echo.Echo", "Say"); err != nil {
		log.Fatal(err)
	}
	handler := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if string(in.Body) == "missing" {
			return nil, kernel.ErrNotFound
		}
		return &kernel.Reply{Status: 200, Body: append([]byte("echo:"), in.Body...)}, nil
	})
	ln, err := grpc.ServeH2WithOptions("127.0.0.1:0", handler, grpc.H2Options{Registry: reg})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Unary call through the package client (h2c, nil TLS config).
	out, err := grpc.CallH2(ctx, addr, "echo.Echo", "Say", []byte("namaste"), nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("CallH2 echo.Echo/Say -> %s\n", out)
	if string(out) != "echo:namaste" {
		log.Fatalf("unexpected reply %q", out)
	}

	// Gzip: a compressible payload, framed with EncodeGzipFrame and
	// sent as a raw HTTP/2 (prior-knowledge h2c) POST. The handler
	// sees the decompressed bytes; the reply frame is decoded with
	// DecodeGzipFrame (it also accepts uncompressed frames).
	payload := []byte(strings.Repeat("gzip-me-please ", 64))
	frame, err := grpc.EncodeGzipFrame(payload)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("gzip frame: %d payload bytes -> %d framed bytes\n", len(payload), len(frame))
	protos := &http.Protocols{}
	protos.SetHTTP2(true)
	protos.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protos, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+addr+"/echo.Echo/Say", bytes.NewReader(frame))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Grpc-Encoding", "gzip")
	req.Header.Set("Grpc-Accept-Encoding", "gzip")
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	if status := resp.Trailer.Get("Grpc-Status"); status != "0" {
		log.Fatalf("gzip call grpc-status trailer = %q, want 0", status)
	}
	reply, err := grpc.DecodeGzipFrame(bytes.NewReader(body))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("gzip call reply: %d bytes, prefix %q\n", len(reply), reply[:15])
	if string(reply) != "echo:"+string(payload) {
		log.Fatalf("gzip reply mismatch: %d bytes", len(reply))
	}

	// Handler errors map to a gRPC status trailer (NOT_FOUND = 5).
	_, err = grpc.CallH2(ctx, addr, "echo.Echo", "Say", []byte("missing"), nil)
	var se *grpc.StatusError
	if err == nil {
		log.Fatal("expected status error for missing")
	}
	fmt.Printf("CallH2 missing -> %v\n", err)
	if !errors.As(err, &se) || se.Code != grpc.NotFound {
		log.Fatalf("want NOT_FOUND StatusError, got %v", err)
	}
	fmt.Println("OK grpc_h2")
}
