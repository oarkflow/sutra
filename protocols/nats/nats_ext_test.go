package nats

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{RootCAs: pool, ServerName: "localhost"}
}

func noopHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return nil, nil
	})
}

func recv(t *testing.T, ch <-chan Message) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for message")
		return Message{}
	}
}

func TestTLSAndUserPassAuth(t *testing.T) {
	srvCfg, cliCfg := testTLS(t)
	ln, err := ServeWithOptions("127.0.0.1:0", noopHandler(), Options{
		TLSConfig: srvCfg, Username: "alice", Password: "secret",
		Users: map[string]string{"bob": "hunter2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	if _, err := DialWithOptions(addr, DialOptions{TLSConfig: cliCfg, Username: "alice", Password: "wrong"}); err == nil {
		t.Fatal("wrong password accepted")
	}
	cl, err := DialWithOptions(addr, DialOptions{TLSConfig: cliCfg, Username: "bob", Password: "hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ch, err := cl.Subscribe("hello")
	if err != nil {
		t.Fatal(err)
	}
	cl.Publish("hello", []byte("tls"))
	if m := recv(t, ch); string(m.Payload) != "tls" {
		t.Fatalf("payload %q", m.Payload)
	}
	// ServeTLS form.
	ln2, err := ServeTLS("127.0.0.1:0", noopHandler(), srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	cl2, err := DialTLS(ln2.Addr().String(), cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	cl2.Close()
}

func TestUnsubMaxMessages(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", noopHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ch, sid, err := cl.SubscribeSID("limited")
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Unsubscribe(sid, 2); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"1", "2", "3"} {
		cl.Publish("limited", []byte(p))
	}
	if m := recv(t, ch); string(m.Payload) != "1" {
		t.Fatalf("first %q", m.Payload)
	}
	if m := recv(t, ch); string(m.Payload) != "2" {
		t.Fatalf("second %q", m.Payload)
	}
	select {
	case m := <-ch:
		t.Fatalf("third message delivered despite UNSUB max: %q", m.Payload)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestJetStreamSubset(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", noopHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	inbox, err := cl.Subscribe("_INBOX.js")
	if err != nil {
		t.Fatal(err)
	}
	// Create stream.
	cl.PublishRequest("$JS.API.STREAM.CREATE.ORDERS", "_INBOX.js",
		[]byte(`{"name":"ORDERS","subjects":["orders.>"]}`))
	m := recv(t, inbox)
	var info struct {
		Config struct {
			Name string `json:"name"`
		} `json:"config"`
	}
	if err := json.Unmarshal(m.Payload, &info); err != nil || info.Config.Name != "ORDERS" {
		t.Fatalf("stream create reply %s %v", m.Payload, err)
	}
	// Publish two messages, expect PubAcks with seq 1, 2.
	for i, p := range []string{"o1", "o2"} {
		cl.PublishRequest("orders.new", "_INBOX.js", []byte(p))
		m = recv(t, inbox)
		var ack struct {
			Stream string `json:"stream"`
			Seq    uint64 `json:"seq"`
		}
		if err := json.Unmarshal(m.Payload, &ack); err != nil ||
			ack.Stream != "ORDERS" || ack.Seq != uint64(i+1) {
			t.Fatalf("puback %s %v", m.Payload, err)
		}
	}
	// Stream info.
	cl.PublishRequest("$JS.API.STREAM.INFO.ORDERS", "_INBOX.js", nil)
	m = recv(t, inbox)
	if !strings.Contains(string(m.Payload), `"messages":2`) {
		t.Fatalf("stream info %s", m.Payload)
	}
	// Create pull consumer and fetch batch of 2.
	cl.PublishRequest("$JS.API.CONSUMER.CREATE.ORDERS.worker", "_INBOX.js",
		[]byte(`{"stream_name":"ORDERS","config":{"name":"worker","ack_policy":"explicit"}}`))
	m = recv(t, inbox)
	if !strings.Contains(string(m.Payload), `"name":"worker"`) {
		t.Fatalf("consumer create %s", m.Payload)
	}
	cl.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ORDERS.worker", "_INBOX.js",
		[]byte(`{"batch":2,"no_wait":true}`))
	m1 := recv(t, inbox)
	m2 := recv(t, inbox)
	if string(m1.Payload) != "o1" || string(m2.Payload) != "o2" ||
		m1.Subject != "orders.new" || !strings.HasPrefix(m1.Reply, "$JS.ACK.ORDERS.worker.") {
		t.Fatalf("pull deliveries %q/%q reply %q", m1.Payload, m2.Payload, m1.Reply)
	}
	// NAK first, ACK second; next fetch redelivers o1 only.
	cl.Publish(m1.Reply, []byte("+NAK"))
	cl.Publish(m2.Reply, nil)
	// Give the server a moment to process acks (same conn ordering
	// actually guarantees it before the next request).
	cl.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ORDERS.worker", "_INBOX.js",
		[]byte(`{"batch":5,"no_wait":true}`))
	m = recv(t, inbox)
	if string(m.Payload) != "o1" {
		t.Fatalf("redelivery %q", m.Payload)
	}
	cl.Publish(m.Reply, nil)
	// Empty fetch with no_wait -> 404 status header.
	cl.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ORDERS.worker", "_INBOX.js",
		[]byte(`{"batch":1,"no_wait":true}`))
	m = recv(t, inbox)
	if m.Headers.Get("Status") != "404" {
		t.Fatalf("empty fetch headers %v payload %q", m.Headers, m.Payload)
	}
}

func TestRoutePropagation(t *testing.T) {
	// Reserve route ports.
	reserve := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		return addr
	}
	routeA, routeB := reserve(), reserve()
	lnA, err := ServeWithOptions("127.0.0.1:0", noopHandler(), Options{
		ServerName: "A", RouteListen: routeA,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := ServeWithOptions("127.0.0.1:0", noopHandler(), Options{
		ServerName: "B", RouteListen: routeB, Routes: []string{routeA},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	sub, err := Dial(lnB.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.Subscribe("clustered")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(lnA.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	// Subscription propagation is async; retry publish until routed.
	deadline := time.Now().Add(3 * time.Second)
	for {
		pub.Publish("clustered", []byte("via-route"))
		select {
		case m := <-ch:
			if string(m.Payload) != "via-route" {
				t.Fatalf("payload %q", m.Payload)
			}
			return
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				t.Fatal("message not routed between servers")
			}
		}
	}
}
