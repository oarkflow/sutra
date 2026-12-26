package websocket

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"sync"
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

func TestUnmaskedClientFrameRejected(t *testing.T) {
	ln := serveWS(t, Options{})
	c, r, _ := rawHandshake(t, ln.Addr().String(), "")
	// Unmasked text frame "hi" (mask bit clear): RFC 6455 §5.1 fail.
	c.Write([]byte{0x81, 0x02, 'h', 'i'})
	expectClose(t, r, CloseProtocolError)
}

func TestContextTakeover(t *testing.T) {
	ln := serveWS(t, Options{ContextTakeover: true})
	cl, err := DialWithOptions(ln.Addr().String(), "/ws",
		DialOptions{Compression: true, ContextTakeover: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if !cl.Compression || !cl.ContextTakeover {
		t.Fatalf("negotiated compression=%v takeover=%v", cl.Compression, cl.ContextTakeover)
	}
	// A payload with enough entropy that only dictionary references
	// (context takeover) make the repeat cheap. Round-trip must be
	// exact in both directions across several messages.
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		sb.WriteString("the quick brown fox jumps over the lazy dog 0123456789; ")
	}
	msg := sb.String()
	for i := 0; i < 3; i++ {
		if err := cl.Send(msg); err != nil {
			t.Fatal(err)
		}
		got, err := cl.Recv()
		if err != nil || got != "echo:"+msg {
			t.Fatalf("round trip %d: err=%v len=%d", i, err, len(got))
		}
	}
	// Wire-level proof: compressing the same plaintext with the
	// previous plaintext as dictionary is far smaller than fresh.
	plain := []byte(msg)
	fresh, err := deflateMessage(plain)
	if err != nil {
		t.Fatal(err)
	}
	withDict, err := deflateMessageDict(plain, plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(withDict) >= len(fresh) {
		t.Fatalf("dictionary compression not smaller: fresh %d dict %d", len(fresh), len(withDict))
	}
	back, err := inflateMessageDict(withDict, maxPayload, plain)
	if err != nil || string(back) != msg {
		t.Fatalf("dict inflate %v", err)
	}
	// Without the dictionary it must not silently produce the message.
	if back2, err := inflateMessage(withDict, maxPayload); err == nil && string(back2) == msg {
		t.Fatal("dictionary-referencing payload inflated without dictionary")
	}
}

func TestContextTakeoverRefusedByClientOffer(t *testing.T) {
	// Server allows takeover but client offers no-context-takeover:
	// response must declare both no-takeover params.
	ln := serveWS(t, Options{ContextTakeover: true})
	_, _, head := rawHandshake(t, ln.Addr().String(),
		"Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n")
	if !strings.Contains(head, "server_no_context_takeover") ||
		!strings.Contains(head, "client_no_context_takeover") {
		t.Fatalf("head %q", head)
	}
	// And with a bare offer, takeover is negotiated (params omitted).
	_, _, head = rawHandshake(t, ln.Addr().String(),
		"Sec-WebSocket-Extensions: permessage-deflate\r\n")
	if strings.Contains(head, "no_context_takeover") {
		t.Fatalf("takeover head %q", head)
	}
}

func TestKeepalivePingPongTimeout(t *testing.T) {
	ln := serveWS(t, Options{PingInterval: 50 * time.Millisecond, PongTimeout: 120 * time.Millisecond})
	// Raw client that never pongs: server must close the connection.
	c, r, _ := rawHandshake(t, ln.Addr().String(), "")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	sawPing := false
	for {
		_, _, op, _ := readRawFrame(t, r) // fatals on error; use manual below
		_ = op
		break
	}
	_ = sawPing
	// Read until the server closes (EOF/error) — pings arrive meanwhile.
	buf := make([]byte, 64)
	for {
		if _, err := r.Read(buf); err != nil {
			break
		}
		sawPing = true
	}
	if !sawPing {
		t.Fatal("no keepalive ping received before close")
	}

	// A client that pongs (our Client.Recv answers pings) stays up.
	cl, err := Dial(ln.Addr().String(), "/ws")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	done := make(chan error, 1)
	go func() {
		_, err := cl.Recv() // blocks answering pings until echo arrives
		done <- err
	}()
	time.Sleep(400 * time.Millisecond) // several ping intervals
	if err := cl.Send("still here"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ponging client dropped: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no echo for ponging client")
	}
}

func TestCloseNotification(t *testing.T) {
	var mu sync.Mutex
	var closes []map[string]string
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			if in.Operation == "stream.close" {
				mu.Lock()
				closes = append(closes, in.Metadata)
				mu.Unlock()
				return nil, nil
			}
			return &kernel.Reply{Status: 200, Body: in.Body}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String(), "/ws")
	if err != nil {
		t.Fatal(err)
	}
	cl.Send("hi")
	if _, err := cl.Recv(); err != nil {
		t.Fatal(err)
	}
	cl.CloseWithCode(1001, "going away")
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(closes)
		mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("close notifications %v", closes)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if closes[0]["close_code"] != "1001" || closes[0]["close_reason"] != "going away" {
		t.Fatalf("close metadata %v", closes[0])
	}
}

func TestServeTLSWSS(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeTLS("127.0.0.1:0", echoHandler(), serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := DialWithOptions(ln.Addr().String(), "/ws", DialOptions{TLSConfig: clientCfg})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.Send("secure")
	got, err := cl.Recv()
	if err != nil || got != "echo:secure" {
		t.Fatalf("%q %v", got, err)
	}
}
