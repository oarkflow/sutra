package sse

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// testTLSConfig returns a self-signed server config and a client config
// trusting it (test-only; production code never skips verification).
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
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append cert")
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{RootCAs: pool, ServerName: "localhost"}
}

func TestReplayFromLastEventID(t *testing.T) {
	var n atomic.Int64
	ln, err := ServeWithOptions("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			// Producer: each poll is a new event, no ID supplied.
			return &kernel.Reply{Status: 200,
				Body: []byte(fmt.Sprintf("event-%d", n.Add(1)))}, nil
		}), Options{Interval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// First client (?once) gets event-1 with a server-assigned ID.
	s := sseRequest(t, addr, "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	if !strings.Contains(s, "id: 1\ndata: event-1\n\n") {
		t.Fatalf("first stream %q", s)
	}
	// Two more events are produced for other clients.
	sseRequest(t, addr, "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	sseRequest(t, addr, "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")

	// Reconnect with Last-Event-ID: 1: events 2 and 3 replay before the
	// handler produces event-4.
	s = sseRequest(t, addr,
		"GET /events?once=1 HTTP/1.1\r\nHost: x\r\nLast-Event-ID: 1\r\n\r\n")
	i2 := strings.Index(s, "id: 2\ndata: event-2")
	i3 := strings.Index(s, "id: 3\ndata: event-3")
	i4 := strings.Index(s, "id: 4\ndata: event-4")
	if i2 < 0 || i3 < 0 || i4 < 0 || !(i2 < i3 && i3 < i4) {
		t.Fatalf("replay stream %q", s)
	}
	// Up-to-date client replays nothing.
	s = sseRequest(t, addr,
		"GET /events?once=1 HTTP/1.1\r\nHost: x\r\nLast-Event-ID: 4\r\n\r\n")
	if strings.Count(s, "data:") != 1 || !strings.Contains(s, "data: event-5") {
		t.Fatalf("up-to-date stream %q", s)
	}
}

func TestReplayRingBoundedAndDisable(t *testing.T) {
	store := newEventStore(3)
	for i := 1; i <= 5; i++ {
		ev := store.record("/p", Event{Data: fmt.Sprint(i)})
		if ev.ID != fmt.Sprint(i) {
			t.Fatalf("assigned id %q want %d", ev.ID, i)
		}
	}
	got := store.replay("/p", "1") // 2 evicted; only 3,4,5 remain
	if len(got) != 3 || got[0].ID != "3" || got[2].ID != "5" {
		t.Fatalf("bounded replay %+v", got)
	}
	// Handler-supplied numeric IDs advance the counter.
	store.record("/p", Event{ID: "100", Data: "x"})
	if ev := store.record("/p", Event{Data: "y"}); ev.ID != "101" {
		t.Fatalf("id after handler id = %q", ev.ID)
	}
	// Non-numeric IDs replay after the match.
	s2 := newEventStore(10)
	s2.record("/p", Event{ID: "a", Data: "1"})
	s2.record("/p", Event{ID: "b", Data: "2"})
	s2.record("/p", Event{ID: "c", Data: "3"})
	if got := s2.replay("/p", "a"); len(got) != 2 || got[0].ID != "b" {
		t.Fatalf("string-id replay %+v", got)
	}

	// DisableReplay: no server-assigned IDs.
	ln, err := ServeWithOptions("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			return &kernel.Reply{Status: 200, Body: []byte("x")}, nil
		}), Options{DisableReplay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := sseRequest(t, ln.Addr().String(), "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	if strings.Contains(s, "id:") {
		t.Fatalf("disabled replay assigned id: %q", s)
	}
}

func TestServeTLS(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeTLS("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			return &kernel.Reply{Status: 200, Body: []byte("secure")}, nil
		}), serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET /events?once=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	b, err := io.ReadAll(c)
	if err != nil || !strings.Contains(string(b), "data: secure") {
		t.Fatalf("%q %v", b, err)
	}
}
