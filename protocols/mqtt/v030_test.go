package mqtt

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestSCRAMAuth(t *testing.T) {
	addr := serveOpts(t, Options{
		SCRAMCredentials: map[string]string{"alice": "wonderland"},
	}, nil)

	// Correct password: full AUTH exchange, then usable connection.
	c, err := DialWithOptions(addr, DialOptions{
		ClientID: "scram1", Version: 5, Username: "alice",
		Password: "wonderland", AuthMethod: "SCRAM-SHA-256",
	})
	if err != nil {
		t.Fatalf("scram dial: %v", err)
	}
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
	c.Close()

	// Wrong password and unknown user both refuse with 0x86.
	for _, tc := range []struct{ user, pass string }{
		{"alice", "wrong"}, {"mallory", "wonderland"},
	} {
		_, err := DialWithOptions(addr, DialOptions{
			ClientID: "scram-bad", Version: 5, Username: tc.user,
			Password: tc.pass, AuthMethod: "SCRAM-SHA-256",
		})
		if err == nil || !strings.Contains(err.Error(), "0x86") {
			t.Fatalf("%s: err %v, want CONNACK 0x86", tc.user, err)
		}
	}
	// Other auth methods still refused 0x8C.
	_, err = DialWithOptions(addr, DialOptions{
		ClientID: "scram2", Version: 5, AuthMethod: "SCRAM-SHA-1",
	})
	if err == nil || !strings.Contains(err.Error(), "0x8c") {
		t.Fatalf("sha1 err %v", err)
	}
	// Plain username/password still works alongside SCRAM config.
	c2, err := DialWithOptions(addr, DialOptions{
		ClientID: "plain", Version: 5, Username: "alice", Password: "wonderland",
	})
	if err != nil {
		t.Fatal(err)
	}
	c2.Close()
}

func TestSharedSubscriptionsExactlyOne(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	var chans []<-chan Message
	for _, id := range []string{"worker1", "worker2"} {
		c, err := DialWithOptions(addr, DialOptions{ClientID: id, Version: 5})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ch, err := c.SubscribeQoS("$share/jobs/tasks/#", 1)
		if err != nil {
			t.Fatal(err)
		}
		chans = append(chans, ch)
	}
	// A normal subscriber still gets every message.
	normal, err := Dial(addr, "observer")
	if err != nil {
		t.Fatal(err)
	}
	defer normal.Close()
	normalCh, err := normal.SubscribeQoS("tasks/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(addr, "pub")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	for i := 0; i < 4; i++ {
		if err := pub.Publish("tasks/a", []byte{byte('0' + i)}, 1, false); err != nil {
			t.Fatal(err)
		}
	}
	// Exactly 4 deliveries across the group, round-robin: 2 each.
	time.Sleep(300 * time.Millisecond)
	counts := make([]int, 2)
	for i, ch := range chans {
		for {
			select {
			case <-ch:
				counts[i]++
			default:
				goto next
			}
		}
	next:
	}
	if counts[0] != 2 || counts[1] != 2 {
		t.Fatalf("shared delivery counts %v, want [2 2]", counts)
	}
	for i := 0; i < 4; i++ {
		recvWithin(t, normalCh, 3*time.Second)
	}
}

func TestSubscriptionIdentifiers(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := DialWithOptions(addr, DialOptions{ClientID: "subid", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeWithOptions("sensors/#", SubscribeOptions{QoS: 1, SubscriptionID: 42})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.SubscribeWithOptions("alerts/#", SubscribeOptions{QoS: 1, SubscriptionID: 7}); err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(addr, "pub2")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	pub.Publish("sensors/temp", []byte("21"), 1, false)
	m := recvWithin(t, ch, 3*time.Second)
	if len(m.SubscriptionIDs) != 1 || m.SubscriptionIDs[0] != 42 {
		t.Fatalf("subscription ids %v", m.SubscriptionIDs)
	}
	pub.Publish("alerts/fire", []byte("!"), 1, false)
	m = recvWithin(t, ch, 3*time.Second)
	if len(m.SubscriptionIDs) != 1 || m.SubscriptionIDs[0] != 7 {
		t.Fatalf("subscription ids %v", m.SubscriptionIDs)
	}
}

func TestFileStorePersistenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mqtt.json")
	opts := Options{Store: NewFileStore(path)}

	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	// Persistent session with a subscription, then disconnect.
	away, err := DialWithOptions(addr, DialOptions{
		ClientID: "away", Version: 5, PersistentSession: true, SessionExpiry: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := away.SubscribeWithOptions("jobs/#",
		SubscribeOptions{QoS: 1, SubscriptionID: 9}); err != nil {
		t.Fatal(err)
	}
	away.Close()
	time.Sleep(100 * time.Millisecond)
	pub, err := Dial(addr, "pub3")
	if err != nil {
		t.Fatal(err)
	}
	// Retained message + a QoS 1 message queued for the offline session.
	if err := pub.Publish("config/mode", []byte("auto"), 1, true); err != nil {
		t.Fatal(err)
	}
	if err := pub.Publish("jobs/1", []byte("queued"), 1, false); err != nil {
		t.Fatal(err)
	}
	pub.Close()
	time.Sleep(100 * time.Millisecond)
	ln.Close() // "restart"

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("store file: %v", err)
	}
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	addr2 := ln2.Addr().String()

	// Retained survived.
	sub, err := Dial(addr2, "checker")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("config/mode", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "auto" || !m.Retain {
		t.Fatalf("retained after restart %+v", m)
	}
	// Session + subscription + queued message survived.
	away2, err := DialWithOptions(addr2, DialOptions{
		ClientID: "away", Version: 5, PersistentSession: true, SessionExpiry: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer away2.Close()
	if !away2.SessionPresent {
		t.Fatal("session not present after restart")
	}
	m := recvWithin(t, away2.Messages(), 3*time.Second)
	if string(m.Payload) != "queued" || len(m.SubscriptionIDs) != 1 || m.SubscriptionIDs[0] != 9 {
		t.Fatalf("queued after restart %+v", m)
	}
}

func TestMemoryStoreCarryAndCorruptFile(t *testing.T) {
	store := NewMemoryStore()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(ln.Addr().String(), "p")
	if err != nil {
		t.Fatal(err)
	}
	pub.Publish("r/t", []byte("v"), 1, true)
	pub.Close()
	time.Sleep(50 * time.Millisecond)
	ln.Close()

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	sub, err := Dial(ln2.Addr().String(), "s")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, _ := sub.SubscribeQoS("r/t", 1)
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "v" {
		t.Fatalf("memory store retained %+v", m)
	}

	// Corrupt store file fails startup loudly instead of losing state.
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{nope"), 0o644)
	if _, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Store: NewFileStore(bad)}); err == nil {
		t.Fatal("corrupt store should fail Serve")
	}
}

func TestServeTLSMQTT(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeTLS("127.0.0.1:0", nil, serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := DialWithOptions(ln.Addr().String(), DialOptions{
		ClientID: "tls1", Version: 5, TLSConfig: clientCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ch, err := c.SubscribeQoS("secure/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Publish("secure/a", []byte("s"), 1, false); err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "s" {
		t.Fatalf("tls delivery %+v", m)
	}
}
