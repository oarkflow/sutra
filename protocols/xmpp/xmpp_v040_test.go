package xmpp

import (
	"strings"
	"testing"
	"time"
)

func TestSCRAMSHA256Auth(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Passwords: map[string]string{"alice": "wonderland", "bob@sutra": "builder"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Wrong password and unknown user both fail SCRAM.
	for _, tc := range [][2]string{{"alice", "wrong"}, {"mallory", "wonderland"}} {
		cl, err := Dial(addr, "sutra")
		if err != nil {
			t.Fatal(err)
		}
		cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := cl.AuthSCRAM(tc[0], tc[1]); err == nil {
			t.Fatalf("SCRAM accepted %s/%s", tc[0], tc[1])
		}
		cl.Close()
	}
	// PLAIN is also checked against Passwords.
	cl, _ := Dial(addr, "sutra")
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.Auth("alice", "wrong"); err == nil {
		t.Fatal("PLAIN accepted wrong password with Passwords set")
	}
	cl.Close()

	// Correct SCRAM (bare-JID key for bob, localpart for alice).
	cl, err = Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.AuthSCRAM("alice", "wonderland"); err != nil {
		t.Fatalf("SCRAM alice: %v", err)
	}
	if full, err := cl.Bind("phone"); err != nil || full != "alice@sutra/phone" {
		t.Fatalf("bind after SCRAM %q %v", full, err)
	}
	bob, _ := Dial(addr, "sutra")
	defer bob.Close()
	bob.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := bob.AuthSCRAM("bob@sutra", "builder"); err != nil {
		t.Fatalf("SCRAM bob: %v", err)
	}
	if full, err := bob.Bind("desk"); err != nil || full != "bob@sutra/desk" {
		t.Fatalf("bind bob %q %v", full, err)
	}
}

func TestStreamManagementResumeAndResend(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	alice := login(t, addr, "alice", "phone")
	bob := login(t, addr, "bob", "desk")

	smID, err := alice.EnableStreamManagement(true)
	if err != nil || smID == "" {
		t.Fatalf("enable SM: %q %v", smID, err)
	}
	// h counter: one stanza from alice, then <r/> -> <a h='1'/>.
	alice.Send("<message to='bob@sutra' type='chat'><body>hi bob</body></message>")
	recvUntil(t, bob, "hi bob")
	if err := alice.RequestAck(); err != nil {
		t.Fatal(err)
	}
	if got := recvUntil(t, alice, "<a "); !strings.Contains(got, "h='1'") {
		t.Fatalf("ack reply %q want h='1'", got)
	}
	// Two stanzas to alice (hOut 1 and 2); she acks only the first.
	bob.Send("<message to='alice@sutra' type='chat'><body>m1</body></message>")
	bob.Send("<message to='alice@sutra' type='chat'><body>m2</body></message>")
	recvUntil(t, alice, "m1")
	recvUntil(t, alice, "m2")
	alice.SendAck(1)
	time.Sleep(100 * time.Millisecond)
	// Abrupt disconnect; session detaches for resume.
	alice.nc.Close()
	time.Sleep(200 * time.Millisecond)
	// While detached/offline, bob's message goes to offline storage.
	bob.Send("<message to='alice@sutra' type='chat'><body>m3-offline</body></message>")
	time.Sleep(100 * time.Millisecond)

	// Reconnect, auth, resume with h=1: m2 resent, then m3 offline.
	alice2, err := Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer alice2.Close()
	alice2.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := alice2.Auth("alice", "pw"); err != nil {
		t.Fatal(err)
	}
	serverH, err := alice2.ResumeStreamManagement(smID, 1)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if serverH != 1 {
		t.Fatalf("resumed h=%d want 1", serverH)
	}
	if got := recvUntil(t, alice2, "m2"); strings.Contains(got, "m1") {
		t.Fatalf("resent already-acked stanza: %q", got)
	}
	got := recvUntil(t, alice2, "m3-offline")
	if !strings.Contains(got, "urn:xmpp:delay") {
		t.Fatalf("offline message lacks delay stamp: %q", got)
	}
	// Ack everything (hOut now 3), drop, resume: nothing resent.
	alice2.SendAck(3)
	time.Sleep(100 * time.Millisecond)
	alice2.nc.Close()
	time.Sleep(200 * time.Millisecond)
	alice3, err := Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	defer alice3.Close()
	alice3.nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := alice3.Auth("alice", "pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice3.ResumeStreamManagement(smID, 3); err != nil {
		t.Fatalf("second resume: %v", err)
	}
	alice3.nc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if got, err := alice3.Recv(); err == nil {
		t.Fatalf("unexpected resend after full ack: %q", got)
	}
	alice3.nc.SetDeadline(time.Now().Add(5 * time.Second))
	// Bogus previd is refused.
	alice4, _ := Dial(addr, "sutra")
	defer alice4.Close()
	alice4.nc.SetDeadline(time.Now().Add(5 * time.Second))
	alice4.Auth("alice", "pw")
	if _, err := alice4.ResumeStreamManagement("deadbeef", 0); err == nil {
		t.Fatal("resume with bogus previd accepted")
	}
}

func TestOfflineStorageAndCarbonsFull(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	phone := login(t, addr, "alice", "phone")
	laptop := login(t, addr, "alice", "laptop")
	bob := login(t, addr, "bob", "desk")

	laptop.Send("<iq type='set' id='c1'><enable xmlns='urn:xmpp:carbons:2'/></iq>")
	recvUntil(t, laptop, "type='result'")

	// Carol is offline: bob's message is stored (no echo back),
	// alice's send still produces a sent carbon on her laptop.
	bob.Send("<message to='carol@sutra' type='chat' id='o1'><body>offline one</body></message>")
	// Same-connection ordering: disco reply proves o1 was stored
	// before alice's message is sent.
	bob.Send("<iq type='get' id='sync' to='sutra'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
	recvUntil(t, bob, "disco#info")
	phone.Send("<message to='carol@sutra' type='chat' id='o2'><body>offline two</body></message>")
	got := recvUntil(t, laptop, "offline two")
	if !strings.Contains(got, "<sent xmlns='urn:xmpp:carbons:2'>") {
		t.Fatalf("sent carbon for offline-stored message: %q", got)
	}
	// Carol logs in: both stored messages delivered in order with
	// delay stamps.
	carol := login(t, addr, "carol", "phone")
	got = recvUntil(t, carol, "offline one")
	if !strings.Contains(got, "urn:xmpp:delay") || !strings.Contains(got, "from='bob@sutra/desk'") {
		t.Fatalf("offline delivery 1: %q", got)
	}
	got = recvUntil(t, carol, "offline two")
	if !strings.Contains(got, "from='alice@sutra/phone'") {
		t.Fatalf("offline delivery 2: %q", got)
	}

	// Private marker suppresses carbons; the next normal message's
	// received carbon is the first thing laptop sees.
	bob.Send("<message to='alice@sutra/phone' type='chat'><body>secret</body>" +
		"<private xmlns='urn:xmpp:carbons:2'/></message>")
	recvUntil(t, phone, "secret")
	bob.Send("<message to='alice@sutra/phone' type='chat'><body>public</body></message>")
	recvUntil(t, phone, "public")
	got = recvUntil(t, laptop, "public")
	if strings.Contains(got, "secret") ||
		!strings.Contains(got, "<received xmlns='urn:xmpp:carbons:2'>") {
		t.Fatalf("private carbon leaked or received carbon missing: %q", got)
	}
	// Disable carbons: no further copies.
	laptop.Send("<iq type='set' id='c2'><disable xmlns='urn:xmpp:carbons:2'/></iq>")
	recvUntil(t, laptop, "type='result'")
	phone.Send("<message to='bob@sutra' type='chat'><body>after-disable</body></message>")
	recvUntil(t, bob, "after-disable")
	laptop.nc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if got, err := laptop.Recv(); err == nil && strings.Contains(got, "after-disable") {
		t.Fatalf("carbon delivered after disable: %q", got)
	}
	laptop.nc.SetDeadline(time.Now().Add(5 * time.Second))

	// Disco advertises carbons + stream management.
	phone.Send("<iq type='get' id='d1' to='sutra'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
	got = recvUntil(t, phone, "disco#info")
	for _, want := range []string{"urn:xmpp:carbons:2", "urn:xmpp:sm:3", "urn:xmpp:delay"} {
		if !strings.Contains(got, want) {
			t.Fatalf("disco missing %s: %q", want, got)
		}
	}
}
