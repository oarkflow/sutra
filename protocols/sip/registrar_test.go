package sip

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func registerReq(aor, contact string, cseq int, expiresHeader string) *Message {
	m := &Message{Method: "REGISTER", URI: "sip:example.test",
		Version: "SIP/2.0", Headers: map[string][]string{}}
	m.SetHeader("Via", "SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-reg")
	m.SetHeader("From", "<"+aor+">;tag=ftag")
	m.SetHeader("To", "<"+aor+">")
	m.SetHeader("Call-ID", "reg-call-1")
	m.SetHeader("CSeq", strconv.Itoa(cseq)+" REGISTER")
	if contact != "" {
		m.SetHeader("Contact", contact)
	}
	if expiresHeader != "" {
		m.SetHeader("Expires", expiresHeader)
	}
	return m
}

func TestRegistrarBindingsQAndExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	reg := &Registrar{Clock: func() time.Time { return now }}
	aor := "sip:alice@example.test"
	resp := reg.HandleRegister(registerReq(aor,
		"<sip:alice@192.0.2.1>;q=0.5, <sip:alice@192.0.2.2>;q=1.0;expires=600",
		1, "3600"))
	if resp.StatusCode != 200 {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	bindings := reg.Lookup(aor)
	if len(bindings) != 2 || bindings[0].Contact != "sip:alice@192.0.2.2" ||
		bindings[0].Q != 1.0 {
		t.Fatalf("bindings %+v", bindings)
	}
	if uri, ok := reg.Resolve(aor); !ok || uri != "sip:alice@192.0.2.2" {
		t.Fatalf("resolve %q %v", uri, ok)
	}
	// 200 OK lists both contacts with q and remaining expires.
	contacts := resp.Headers["Contact"]
	if len(contacts) != 2 || !strings.Contains(contacts[0], "q=1") ||
		!strings.Contains(contacts[0], "expires=600") {
		t.Fatalf("response contacts %v", contacts)
	}
	// The 600s binding expires first.
	now = now.Add(601 * time.Second)
	if bindings := reg.Lookup(aor); len(bindings) != 1 ||
		bindings[0].Contact != "sip:alice@192.0.2.1" {
		t.Fatalf("after expiry %+v", bindings)
	}
	// Remove one binding with expires=0.
	resp = reg.HandleRegister(registerReq(aor,
		"<sip:alice@192.0.2.1>;expires=0", 2, ""))
	if resp.StatusCode != 200 || len(reg.Lookup(aor)) != 0 {
		t.Fatalf("remove one: status %d bindings %v", resp.StatusCode, reg.Lookup(aor))
	}
	// Re-register, then Contact: * removes all.
	reg.HandleRegister(registerReq(aor, "<sip:alice@192.0.2.9>", 3, "3600"))
	resp = reg.HandleRegister(registerReq(aor, "*", 4, "0"))
	if resp.StatusCode != 200 || len(reg.Lookup(aor)) != 0 {
		t.Fatal("star removal failed")
	}
	// Out-of-order CSeq on the same Call-ID is rejected.
	resp = reg.HandleRegister(registerReq(aor, "<sip:alice@192.0.2.9>", 3, "3600"))
	if resp.StatusCode != 400 {
		t.Fatalf("stale cseq status %d", resp.StatusCode)
	}
}

func TestRegistrarIntervalTooBriefAndCap(t *testing.T) {
	reg := &Registrar{MinExpires: 300, MaxExpires: 3600}
	aor := "sip:bob@example.test"
	resp := reg.HandleRegister(registerReq(aor, "<sip:bob@192.0.2.1>", 1, "60"))
	if resp.StatusCode != 423 || resp.Header("Min-Expires") != "300" {
		t.Fatalf("too brief: %d min-expires %q", resp.StatusCode,
			resp.Header("Min-Expires"))
	}
	if len(reg.Lookup(aor)) != 0 {
		t.Fatal("too-brief request created a binding")
	}
	// Over-max expiry is capped, not rejected.
	now := time.Now()
	reg.Clock = func() time.Time { return now }
	resp = reg.HandleRegister(registerReq(aor, "<sip:bob@192.0.2.1>", 2, "999999"))
	if resp.StatusCode != 200 {
		t.Fatalf("cap status %d", resp.StatusCode)
	}
	b := reg.Lookup(aor)[0]
	if got := int(b.ExpiresAt.Sub(now).Seconds()); got != 3600 {
		t.Fatalf("capped expiry %d want 3600", got)
	}
}

func TestRegistrarDigestChallengeFlow(t *testing.T) {
	reg := &Registrar{
		Realm:     "example.test",
		Users:     map[string]string{"alice": "wonderland"},
		NonceFunc: func() string { return "nonce-123" },
	}
	aor := "sip:alice@example.test"
	req := registerReq(aor, "<sip:alice@192.0.2.1>", 1, "3600")
	resp := reg.HandleRegister(req)
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated status %d", resp.StatusCode)
	}
	challenge, err := ParseDigestChallenge(resp.Header("WWW-Authenticate"))
	if err != nil || challenge.Realm != "example.test" ||
		challenge.Nonce != "nonce-123" {
		t.Fatalf("challenge %+v err=%v", challenge, err)
	}
	if len(reg.Lookup(aor)) != 0 {
		t.Fatal("binding created without auth")
	}
	// Wrong password: challenged again.
	auth, err := ComputeDigestAuthorization(challenge, "alice", "wrong",
		"REGISTER", "sip:example.test", "00000001", "cnonce1")
	if err != nil {
		t.Fatal(err)
	}
	req2 := registerReq(aor, "<sip:alice@192.0.2.1>", 2, "3600")
	req2.SetHeader("Authorization", auth.String())
	if resp := reg.HandleRegister(req2); resp.StatusCode != 401 {
		t.Fatalf("wrong password status %d", resp.StatusCode)
	}
	// Correct password with the issued nonce: 200 + binding.
	auth, err = ComputeDigestAuthorization(challenge, "alice", "wonderland",
		"REGISTER", "sip:example.test", "00000002", "cnonce1")
	if err != nil {
		t.Fatal(err)
	}
	req3 := registerReq(aor, "<sip:alice@192.0.2.1>", 3, "3600")
	req3.SetHeader("Authorization", auth.String())
	if resp := reg.HandleRegister(req3); resp.StatusCode != 200 {
		t.Fatalf("authenticated status %d", resp.StatusCode)
	}
	if len(reg.Lookup(aor)) != 1 {
		t.Fatal("authenticated binding missing")
	}
	// A nonce we never issued: stale re-challenge.
	forged := &DigestChallenge{Realm: "example.test", Nonce: "forged",
		Algorithm: "MD5", QOP: []string{"auth"}}
	auth, _ = ComputeDigestAuthorization(forged, "alice", "wonderland",
		"REGISTER", "sip:example.test", "00000001", "cnonce1")
	req4 := registerReq(aor, "<sip:alice@192.0.2.2>", 4, "3600")
	req4.SetHeader("Authorization", auth.String())
	resp = reg.HandleRegister(req4)
	if resp.StatusCode != 401 {
		t.Fatalf("forged nonce status %d", resp.StatusCode)
	}
	challenge, _ = ParseDigestChallenge(resp.Header("WWW-Authenticate"))
	if !challenge.Stale {
		t.Fatal("forged nonce should yield stale=true challenge")
	}
}

func TestPresenceSubscribeNotifyPIDF(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := &PresenceServer{Clock: func() time.Time { return now }}
	presentity := "sip:alice@example.test"
	watcher := "sip:bob@example.test"
	srv.SetPresence(&Presence{Entity: presentity, Tuples: []PresenceTuple{
		{ID: "phone", Status: "open", Contact: "sip:alice@192.0.2.1",
			Priority: 0.8, Note: "at desk"},
	}})

	req := BuildSubscribe(presentity, watcher, "sip:bob@192.0.2.2",
		"sub-1", "btag", 600)
	resp, notify := srv.HandleSubscribe(req)
	if resp.StatusCode != 200 || notify == nil {
		t.Fatalf("subscribe resp %d notify %v", resp.StatusCode, notify)
	}
	if resp.Header("Expires") != "600" {
		t.Fatalf("expires header %q", resp.Header("Expires"))
	}
	// Initial NOTIFY carries PIDF with the open tuple.
	doc, state, err := ParsePresenceNotify(notify)
	if err != nil || doc.Entity != presentity || len(doc.Tuples) != 1 ||
		doc.Tuples[0].Status != "open" ||
		doc.Tuples[0].Contact != "sip:alice@192.0.2.1" ||
		doc.Tuples[0].Priority != 0.8 {
		t.Fatalf("notify doc %+v err=%v", doc, err)
	}
	if !strings.HasPrefix(state, "active;expires=") {
		t.Fatalf("subscription state %q", state)
	}
	if notify.Header("Event") != "presence" ||
		notify.Header("Content-Type") != "application/pidf+xml" {
		t.Fatal("notify headers wrong")
	}
	// NOTIFY survives wire encode/parse.
	wire := notify.Encode()
	parsed, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err = ParsePresenceNotify(parsed)
	if err != nil || doc.Tuples[0].Note != "at desk" {
		t.Fatalf("wire notify %+v err=%v", doc, err)
	}

	// Presence change fans out to the subscriber.
	notifies := srv.SetPresence(&Presence{Entity: presentity,
		Tuples: []PresenceTuple{{ID: "phone", Status: "closed"}}})
	if len(notifies) != 1 {
		t.Fatalf("fanout %d notifies", len(notifies))
	}
	doc, _, _ = ParsePresenceNotify(notifies[0])
	if doc.Tuples[0].Status != "closed" {
		t.Fatal("fanout status not closed")
	}
	// Unsubscribe: final terminated NOTIFY, subscription gone.
	unsub := BuildSubscribe(presentity, watcher, "sip:bob@192.0.2.2",
		"sub-1", "btag", 0)
	resp, notify = srv.HandleSubscribe(unsub)
	if resp.StatusCode != 200 || notify == nil ||
		!strings.HasPrefix(notify.Header("Subscription-State"), "terminated") {
		t.Fatalf("unsubscribe resp %d notify %v", resp.StatusCode, notify)
	}
	if subs := srv.Subscriptions(presentity); len(subs) != 0 {
		t.Fatalf("subscriptions after unsubscribe %v", subs)
	}
	if notifies := srv.SetPresence(&Presence{Entity: presentity}); len(notifies) != 0 {
		t.Fatal("notify sent after unsubscribe")
	}
	// Bad event package.
	bad := BuildSubscribe(presentity, watcher, "", "sub-2", "btag2", 60)
	bad.SetHeader("Event", "dialog")
	resp, notify = srv.HandleSubscribe(bad)
	if resp.StatusCode != 489 || notify != nil ||
		resp.Header("Allow-Events") != "presence" {
		t.Fatalf("bad event resp %d", resp.StatusCode)
	}
	// Unknown presentity: initial NOTIFY is a closed document.
	req = BuildSubscribe("sip:nobody@example.test", watcher,
		"sip:bob@192.0.2.2", "sub-3", "btag3", 60)
	_, notify = srv.HandleSubscribe(req)
	doc, _, err = ParsePresenceNotify(notify)
	if err != nil || doc.Tuples[0].Status != "closed" {
		t.Fatalf("unknown presentity doc %+v err=%v", doc, err)
	}
	// PIDF escaping round trip.
	tricky := &Presence{Entity: "sip:a&b@example.test",
		Tuples: []PresenceTuple{{ID: "t", Status: "open", Note: "a < b & c"}}}
	doc, err = ParsePIDF(tricky.BuildPIDF())
	if err != nil || doc.Entity != tricky.Entity ||
		doc.Tuples[0].Note != "a < b & c" {
		t.Fatalf("pidf escape %+v err=%v", doc, err)
	}
}
