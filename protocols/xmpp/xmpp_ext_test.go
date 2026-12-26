package xmpp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func login(t *testing.T, addr, user, resource string) *Client {
	t.Helper()
	cl, err := Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.Auth(user, "pw"); err != nil {
		t.Fatal(err)
	}
	full, err := cl.Bind(resource)
	if err != nil {
		t.Fatal(err)
	}
	if want := user + "@sutra/" + resource; full != want {
		t.Fatalf("bound %q want %q", full, want)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

func recvUntil(t *testing.T, cl *Client, substr string) string {
	t.Helper()
	for i := 0; i < 10; i++ {
		got, err := cl.Recv()
		if err != nil {
			t.Fatalf("recv waiting for %q: %v", substr, err)
		}
		if strings.Contains(got, substr) {
			return got
		}
	}
	t.Fatalf("never received %q", substr)
	return ""
}

func TestStartTLSRequired(t *testing.T) {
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

	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}},
		RequireTLS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Stanza before STARTTLS: stream error.
	cl, err := Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	cl.Send("<message to='bob@sutra'><body>x</body></message>")
	got, _ := cl.Recv()
	if !strings.Contains(got, "policy-violation") {
		t.Fatalf("pre-TLS stanza response %q", got)
	}
	cl.Close()

	// Proper STARTTLS -> auth -> bind.
	cl, err = Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.StartTLS(&tls.Config{RootCAs: pool, ServerName: "localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Auth("alice", "pw"); err != nil {
		t.Fatal(err)
	}
	if full, err := cl.Bind("phone"); err != nil || full != "alice@sutra/phone" {
		t.Fatalf("bind %q %v", full, err)
	}
}

func TestPresenceSubscriptionAndRouting(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	alice := login(t, addr, "alice", "phone")
	bob := login(t, addr, "bob", "desk")

	alice.Send("<presence to='bob@sutra' type='subscribe'/>")
	if got := recvUntil(t, bob, "subscribe"); !strings.Contains(got, "from='alice@sutra'") {
		t.Fatalf("subscribe forward %q", got)
	}
	bob.Send("<presence to='alice@sutra' type='subscribed'/>")
	recvUntil(t, alice, "subscribed")
	// Bob comes online: alice (subscriber) gets presence broadcast.
	bob.Send("<presence><show>chat</show></presence>")
	got := recvUntil(t, alice, "<show>chat</show>")
	if !strings.Contains(got, "from='bob@sutra/desk'") {
		t.Fatalf("presence broadcast %q", got)
	}
	// Inter-client message routing to bare and full JID.
	alice.Send("<message to='bob@sutra' type='chat' id='m1'><body>hi bob</body></message>")
	got = recvUntil(t, bob, "hi bob")
	if !strings.Contains(got, "from='alice@sutra/phone'") || !strings.Contains(got, "to='bob@sutra/desk'") {
		t.Fatalf("routed message %q", got)
	}
	bob.Send("<message to='alice@sutra/phone' type='chat'><body>hi alice</body></message>")
	recvUntil(t, alice, "hi alice")
	// Unsubscribe stops presence broadcast.
	alice.Send("<presence to='bob@sutra' type='unsubscribe'/>")
	recvUntil(t, bob, "unsubscribe")
	bob.Send("<presence><status>away-ish</status></presence>")
	alice.nc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if got, err := alice.Recv(); err == nil && strings.Contains(got, "away-ish") {
		t.Fatalf("presence after unsubscribe %q", got)
	}
	alice.nc.SetDeadline(time.Now().Add(5 * time.Second))
}

func TestRosterPushAndCarbons(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	phone := login(t, addr, "alice", "phone")
	laptop := login(t, addr, "alice", "laptop")
	bob := login(t, addr, "bob", "desk")

	// Roster set on phone pushes to laptop.
	phone.Send("<iq type='set' id='r1'><query xmlns='jabber:iq:roster'><item jid='bob@sutra' name='Bob'/></query></iq>")
	recvUntil(t, phone, "type='result'")
	got := recvUntil(t, laptop, "jabber:iq:roster")
	if !strings.Contains(got, "type='set'") || !strings.Contains(got, "bob@sutra") {
		t.Fatalf("roster push %q", got)
	}
	// Enable carbons on laptop.
	laptop.Send("<iq type='set' id='c1'><enable xmlns='urn:xmpp:carbons:2'/></iq>")
	recvUntil(t, laptop, "type='result'")
	// Sent carbon: phone -> bob, laptop gets <sent> copy.
	phone.Send("<message to='bob@sutra' type='chat'><body>carbon sent</body></message>")
	recvUntil(t, bob, "carbon sent")
	got = recvUntil(t, laptop, "carbon sent")
	if !strings.Contains(got, "<sent xmlns='urn:xmpp:carbons:2'>") {
		t.Fatalf("sent carbon %q", got)
	}
	// Received carbon: bob -> alice/phone (full JID), laptop copy.
	bob.Send("<message to='alice@sutra/phone' type='chat'><body>carbon recv</body></message>")
	recvUntil(t, phone, "carbon recv")
	got = recvUntil(t, laptop, "carbon recv")
	if !strings.Contains(got, "<received xmlns='urn:xmpp:carbons:2'>") {
		t.Fatalf("received carbon %q", got)
	}
}

func TestMUCSubset(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	alice := login(t, addr, "alice", "phone")
	bob := login(t, addr, "bob", "desk")

	alice.Send("<presence to='room@conference.sutra/alice'><x xmlns='http://jabber.org/protocol/muc'/></presence>")
	got := recvUntil(t, alice, "muc#user")
	if !strings.Contains(got, "code='110'") {
		t.Fatalf("self presence %q", got)
	}
	bob.Send("<presence to='room@conference.sutra/bob'><x xmlns='http://jabber.org/protocol/muc'/></presence>")
	recvUntil(t, bob, "room@conference.sutra/alice") // occupant list
	recvUntil(t, bob, "code='110'")
	recvUntil(t, alice, "room@conference.sutra/bob") // join announcement

	alice.Send("<message to='room@conference.sutra' type='groupchat'><body>hello room</body></message>")
	got = recvUntil(t, bob, "hello room")
	if !strings.Contains(got, "from='room@conference.sutra/alice'") ||
		!strings.Contains(got, "type='groupchat'") {
		t.Fatalf("groupchat %q", got)
	}
	recvUntil(t, alice, "hello room") // sender also receives

	bob.Send("<presence to='room@conference.sutra/bob' type='unavailable'/>")
	recvUntil(t, bob, "unavailable")
	got = recvUntil(t, alice, "unavailable")
	if !strings.Contains(got, "room@conference.sutra/bob") {
		t.Fatalf("leave presence %q", got)
	}
}
