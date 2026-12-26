package sip

import (
	"strings"
	"testing"
)

func parseInvite(t *testing.T) *Message {
	t.Helper()
	sdp := "v=0\r\no=alice 1 1 IN IP4 x\r\n"
	raw := strings.Replace(invite, "Content-Length: 22", "Content-Length: "+itoa(len(sdp)), 1)
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDialogLifecycleClient(t *testing.T) {
	inv := parseInvite(t)
	d, err := NewClientDialog(inv)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != DialogInitial || d.LocalTag != "1928301774" || d.CallID != "a84b4c76e66710@example.com" {
		t.Fatalf("dialog %+v", d)
	}
	// 100 Trying: no transition. 180 with To tag: early.
	if err := d.HandleResponse(BuildResponse(inv, 100, nil, "")); err != nil || d.State != DialogInitial {
		t.Errorf("100: %v %s", err, d.State)
	}
	ringing := BuildResponse(inv, 180, nil, "")
	if err := d.HandleResponse(ringing); err != nil || d.State != DialogEarly {
		t.Fatalf("180: %v %s", err, d.State)
	}
	if d.RemoteTag != "sutra-1" {
		t.Errorf("remote tag %q", d.RemoteTag)
	}
	// ACK/BYE not yet valid in early for ACK; CANCEL is.
	if _, err := d.BuildACK(); err == nil {
		t.Error("ACK built in early dialog")
	}
	// 200: confirmed; ACK same CSeq, BYE next CSeq terminates.
	ok := BuildResponse(inv, 200, nil, "")
	ok.SetHeader("Contact", "<sip:bob@192.0.2.2>")
	if err := d.HandleResponse(ok); err != nil || d.State != DialogConfirmed {
		t.Fatalf("200: %v %s", err, d.State)
	}
	if d.RemoteTarget != "sip:bob@192.0.2.2" {
		t.Errorf("remote target %q", d.RemoteTarget)
	}
	ack, err := d.BuildACK()
	if err != nil || ack.Method != "ACK" || ack.Header("CSeq") != "314159 ACK" ||
		ack.URI != "sip:bob@192.0.2.2" || !strings.Contains(ack.Header("To"), "tag=sutra-1") {
		t.Fatalf("ack %+v %v", ack, err)
	}
	if _, err := d.BuildCANCEL(); err == nil {
		t.Error("CANCEL built in confirmed dialog")
	}
	bye, err := d.BuildBYE()
	if err != nil || bye.Header("CSeq") != "314160 BYE" || d.State != DialogTerminated {
		t.Fatalf("bye %+v state %s %v", bye, d.State, err)
	}
	if _, err := d.BuildBYE(); err == nil {
		t.Error("second BYE built")
	}
}

func TestDialogCancelAndFailure(t *testing.T) {
	inv := parseInvite(t)
	d, _ := NewClientDialog(inv)
	cancel, err := d.BuildCANCEL()
	if err != nil {
		t.Fatal(err)
	}
	// CANCEL: same CSeq number and same Via branch as INVITE.
	if cancel.Header("CSeq") != "314159 CANCEL" ||
		!strings.Contains(cancel.Header("Via"), "branch=z9hG4bK776") ||
		cancel.URI != "sip:bob@example.com" {
		t.Errorf("cancel headers %v uri %s", cancel.Headers, cancel.URI)
	}
	if d.State != DialogTerminated {
		t.Errorf("state %s", d.State)
	}

	// Non-2xx final terminates; ACK for it is still accepted server-side.
	d2, _ := NewClientDialog(inv)
	if err := d2.HandleResponse(BuildResponse(inv, 486, nil, "")); err != nil || d2.State != DialogTerminated {
		t.Errorf("486: %v %s", err, d2.State)
	}
	// Mismatched Call-ID rejected.
	other := BuildResponse(inv, 200, nil, "")
	other.SetHeader("Call-ID", "different@example.com")
	d3, _ := NewClientDialog(inv)
	if err := d3.HandleResponse(other); err == nil {
		t.Error("mismatched Call-ID accepted")
	}
}

func TestDialogServerSide(t *testing.T) {
	inv := parseInvite(t)
	d, err := NewServerDialog(inv, "bobtag")
	if err != nil {
		t.Fatal(err)
	}
	if d.RemoteTag != "1928301774" || d.RemoteTarget != "sip:alice@192.0.2.1" {
		t.Errorf("server dialog %+v", d)
	}
	mkReq := func(method string, cseq int) *Message {
		m := &Message{Method: method, URI: "sip:alice@192.0.2.1", Version: "SIP/2.0", Headers: map[string][]string{}}
		m.SetHeader("Via", "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK"+method)
		m.SetHeader("From", "Alice <sip:alice@example.com>;tag=1928301774")
		m.SetHeader("To", "Bob <sip:bob@example.com>;tag=bobtag")
		m.SetHeader("Call-ID", d.CallID)
		m.SetHeader("CSeq", itoa(cseq)+" "+method)
		return m
	}
	// BYE before confirmation is invalid; CANCEL terminates.
	if err := d.HandleRequest(mkReq("BYE", 314160)); err == nil {
		t.Error("BYE in initial dialog accepted")
	}
	if err := d.HandleRequest(mkReq("CANCEL", 314159)); err != nil || d.State != DialogTerminated {
		t.Errorf("cancel: %v %s", err, d.State)
	}
	if err := d.HandleRequest(mkReq("ACK", 314159)); err != nil {
		t.Errorf("ACK after final: %v", err)
	}

	// Confirmed dialog: ACK ok, re-INVITE ok, BYE terminates.
	d2, _ := NewServerDialog(inv, "bobtag")
	d2.State = DialogConfirmed
	if err := d2.HandleRequest(mkReq("ACK", 314159)); err != nil || d2.State != DialogConfirmed {
		t.Errorf("ack: %v %s", err, d2.State)
	}
	if err := d2.HandleRequest(mkReq("INVITE", 314161)); err != nil || d2.State != DialogConfirmed {
		t.Errorf("re-invite: %v %s", err, d2.State)
	}
	if err := d2.HandleRequest(mkReq("BYE", 314162)); err != nil || d2.State != DialogTerminated {
		t.Errorf("bye: %v %s", err, d2.State)
	}
	if d2.RemoteCSeq != 314162 {
		t.Errorf("remote cseq %d", d2.RemoteCSeq)
	}
}

func TestTransactionMatching(t *testing.T) {
	inv := parseInvite(t)
	key, err := TransactionKeyOf(inv)
	if err != nil || key.Branch != "z9hG4bK776" || key.Method != "INVITE" {
		t.Fatalf("key %+v %v", key, err)
	}
	resp := BuildResponse(inv, 200, nil, "")
	if !MatchesTransaction(inv, resp) {
		t.Error("200 does not match INVITE transaction")
	}
	// ACK (same branch) belongs to INVITE transaction; CANCEL is its
	// own transaction despite sharing the branch.
	ack := &Message{Method: "ACK", URI: inv.URI, Headers: map[string][]string{}}
	ack.SetHeader("Via", inv.Header("Via"))
	ack.SetHeader("CSeq", "314159 ACK")
	ack.SetHeader("Call-ID", inv.Header("Call-ID"))
	if k, _ := TransactionKeyOf(ack); k.Method != "INVITE" {
		t.Errorf("ack key %v", k)
	}
	cancel := &Message{Method: "CANCEL", URI: inv.URI, Headers: map[string][]string{}}
	cancel.SetHeader("Via", inv.Header("Via"))
	cancel.SetHeader("CSeq", "314159 CANCEL")
	if k, _ := TransactionKeyOf(cancel); k.Method != "CANCEL" || k == key {
		t.Errorf("cancel key %v", k)
	}
	// Different branch does not match; branch without magic cookie errors.
	other := BuildResponse(inv, 200, nil, "")
	other.SetHeader("Via", "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKother")
	if MatchesTransaction(inv, other) {
		t.Error("different branch matched")
	}
	legacy := BuildResponse(inv, 200, nil, "")
	legacy.SetHeader("Via", "SIP/2.0/UDP 192.0.2.1:5060;branch=abc123")
	if _, err := TransactionKeyOf(legacy); err == nil {
		t.Error("branch without magic cookie accepted")
	}
	// Table: retransmission detection + response matching.
	table := NewTransactionTable()
	if _, dup, err := table.Register(inv); err != nil || dup {
		t.Fatalf("register dup=%v err=%v", dup, err)
	}
	if _, dup, _ := table.Register(inv); !dup {
		t.Error("retransmission not detected")
	}
	if req, ok := table.Match(resp); !ok || req != inv {
		t.Error("response did not match registered INVITE")
	}
	if _, ok := table.Match(other); ok {
		t.Error("foreign response matched")
	}
	table.Remove(key)
	if table.Len() != 0 {
		t.Error("remove failed")
	}
	// Via parsing with params.
	via, err := ParseVia("SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776;rport;received=192.0.2.9")
	if err != nil || via.SentBy != "192.0.2.1:5060" || via.Branch != "z9hG4bK776" ||
		via.Params["received"] != "192.0.2.9" {
		t.Errorf("via %+v %v", via, err)
	}
}

func TestDigestAuthRFC2617Vector(t *testing.T) {
	// RFC 2617 §3.5 example.
	ch, err := ParseDigestChallenge(`Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ComputeDigestAuthorization(ch, "Mufasa", "Circle Of Life", "GET", "/dir/index.html", "00000001", "0a4f113b")
	if err != nil {
		t.Fatal(err)
	}
	if a.Response != "6629fae49393a05397450978507c4ef1" {
		t.Errorf("response %s", a.Response)
	}
	if !VerifyDigest(a, "Circle Of Life", "GET", ch.Nonce) {
		t.Error("verify failed")
	}
	if VerifyDigest(a, "wrong", "GET", ch.Nonce) || VerifyDigest(a, "Circle Of Life", "POST", ch.Nonce) ||
		VerifyDigest(a, "Circle Of Life", "GET", "other-nonce") {
		t.Error("verify accepted wrong password/method/nonce")
	}
	// Header round-trip.
	parsed, err := ParseDigestAuthorization(a.String())
	if err != nil || parsed.Response != a.Response || parsed.Username != "Mufasa" ||
		parsed.QOP != "auth" || parsed.NC != "00000001" || parsed.Opaque != ch.Opaque {
		t.Errorf("parsed %+v %v", parsed, err)
	}
	if !VerifyDigestHA1(parsed, DigestHA1("Mufasa", ch.Realm, "Circle Of Life"), "GET", "") {
		t.Error("HA1 verify failed")
	}
	// Challenge render/parse round-trip.
	ch2, err := ParseDigestChallenge(NewDigestChallenge("example.com", "abc123").String())
	if err != nil || ch2.Realm != "example.com" || ch2.Nonce != "abc123" || len(ch2.QOP) != 1 {
		t.Errorf("challenge round trip %+v %v", ch2, err)
	}
}

func TestDigestAuthNoQOPAndErrors(t *testing.T) {
	ch, err := ParseDigestChallenge(`Digest realm="example.com", nonce="f84f", algorithm=MD5`)
	if err != nil {
		t.Fatal(err)
	}
	a, err := ComputeDigestAuthorization(ch, "alice", "secret", "INVITE", "sip:bob@example.com", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.QOP != "" || !VerifyDigest(a, "secret", "INVITE", "f84f") {
		t.Errorf("no-qop auth %+v", a)
	}
	// Quoted commas inside values parse correctly.
	chq, err := ParseDigestChallenge(`Digest realm="a,b", nonce="n1", qop="auth"`)
	if err != nil || chq.Realm != "a,b" {
		t.Errorf("quoted comma %+v %v", chq, err)
	}
	for _, bad := range []string{
		`Basic realm="x"`,
		`Digest realm="x"`, // no nonce
		`Digest realm="x", nonce="n", algorithm=SHA-256`,
		`Digest realm="x, nonce="n"`,
	} {
		if _, err := ParseDigestChallenge(bad); err == nil {
			t.Errorf("challenge %q accepted", bad)
		}
	}
	// auth-int only challenge cannot be answered in this subset.
	chi, _ := ParseDigestChallenge(`Digest realm="x", nonce="n", qop="auth-int"`)
	if _, err := ComputeDigestAuthorization(chi, "u", "p", "INVITE", "sip:x", "00000001", "c"); err == nil {
		t.Error("auth-int answered")
	}
	// qop=auth without nc/cnonce.
	cha := NewDigestChallenge("x", "n")
	if _, err := ComputeDigestAuthorization(cha, "u", "p", "INVITE", "sip:x", "", ""); err == nil {
		t.Error("qop auth without nc/cnonce answered")
	}
	if _, err := ParseDigestAuthorization(`Digest username="u", nonce="n"`); err == nil {
		t.Error("incomplete authorization accepted")
	}
}
