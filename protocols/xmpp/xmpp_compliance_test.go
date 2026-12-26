package xmpp

import (
	"bufio"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"
)

func serveXMPP(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func dialXMPP(t *testing.T, addr string) *Client {
	t.Helper()
	cl, err := Dial(addr, "sutra")
	if err != nil {
		t.Fatal(err)
	}
	cl.nc.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { cl.Close() })
	return cl
}

func checkAliceBob(user, pass string) bool {
	return (user == "alice@sutra" && pass == "wonderland") ||
		(user == "bob@sutra" && pass == "builder")
}

func rosterGet(t *testing.T, cl *Client) string {
	t.Helper()
	if err := cl.Send("<iq type='get' id='r1'><query xmlns='jabber:iq:roster'/></iq>"); err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp, "type='result'") || !strings.Contains(resp, "jabber:iq:roster") {
		t.Fatalf("roster get result: %s", resp)
	}
	return resp
}

func TestSASLPlainBindAndRoster(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	cl := dialXMPP(t, addr)
	if err := cl.Auth("alice@sutra", "wonderland"); err != nil {
		t.Fatal(err)
	}
	full, err := cl.Bind("phone")
	if err != nil {
		t.Fatal(err)
	}
	if full != "alice@sutra/phone" {
		t.Fatalf("full JID = %q, want alice@sutra/phone", full)
	}

	if got := rosterGet(t, cl); strings.Contains(got, "<item") {
		t.Fatalf("new roster not empty: %s", got)
	}
	// Add bob with a name and group.
	cl.Send("<iq type='set' id='r2'><query xmlns='jabber:iq:roster'>" +
		"<item jid='bob@sutra' name='Bob'><group>Friends</group></item></query></iq>")
	resp, err := cl.Recv()
	if err != nil || !strings.Contains(resp, "type='result'") || !strings.Contains(resp, "id='r2'") {
		t.Fatalf("roster set: %s %v", resp, err)
	}
	got := rosterGet(t, cl)
	for _, want := range []string{"jid='bob@sutra'", "name='Bob'", "subscription='none'", "<group>Friends</group>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("roster get missing %q: %s", want, got)
		}
	}
	// Update in place: rename, still one item.
	cl.Send("<iq type='set' id='r3'><query xmlns='jabber:iq:roster'>" +
		"<item jid='bob@sutra' name='Robert'/></query></iq>")
	if resp, err = cl.Recv(); err != nil || !strings.Contains(resp, "type='result'") {
		t.Fatalf("roster update: %s %v", resp, err)
	}
	got = rosterGet(t, cl)
	if !strings.Contains(got, "name='Robert'") || strings.Count(got, "<item") != 1 {
		t.Fatalf("roster after update: %s", got)
	}
	// Roster is per-user and shared across that user's connections.
	cl2 := dialXMPP(t, addr)
	if err := cl2.Auth("alice@sutra", "wonderland"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl2.Bind("laptop"); err != nil {
		t.Fatal(err)
	}
	if got := rosterGet(t, cl2); !strings.Contains(got, "jid='bob@sutra'") {
		t.Fatalf("second resource does not see roster: %s", got)
	}
	// Remove via subscription='remove'.
	cl.Send("<iq type='set' id='r4'><query xmlns='jabber:iq:roster'>" +
		"<item jid='bob@sutra' subscription='remove'/></query></iq>")
	if resp, err = cl.Recv(); err != nil || !strings.Contains(resp, "type='result'") {
		t.Fatalf("roster remove: %s %v", resp, err)
	}
	if got := rosterGet(t, cl); strings.Contains(got, "<item") {
		t.Fatalf("roster not empty after remove: %s", got)
	}
}

func TestRosterPerUserIsolation(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	alice := dialXMPP(t, addr)
	if err := alice.Auth("alice@sutra", "wonderland"); err != nil {
		t.Fatal(err)
	}
	alice.Bind("phone")
	alice.Send("<iq type='set' id='s'><query xmlns='jabber:iq:roster'><item jid='carol@sutra'/></query></iq>")
	if _, err := alice.Recv(); err != nil {
		t.Fatal(err)
	}
	bob := dialXMPP(t, addr)
	if err := bob.Auth("bob@sutra", "builder"); err != nil {
		t.Fatal(err)
	}
	bob.Bind("phone")
	if got := rosterGet(t, bob); strings.Contains(got, "carol@sutra") {
		t.Fatalf("bob sees alice's roster: %s", got)
	}
}

func TestSASLFailureThenRetry(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	cl := dialXMPP(t, addr)
	err := cl.Auth("alice@sutra", "wrong")
	if err == nil || !strings.Contains(err.Error(), "not-authorized") {
		t.Fatalf("wrong password: err = %v", err)
	}
	// Stream stays open after failure; retry succeeds, and a
	// server-generated resource is assigned when none is requested.
	if err := cl.Auth("alice@sutra", "wonderland"); err != nil {
		t.Fatal(err)
	}
	full, err := cl.Bind("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(full, "alice@sutra/sutra-") {
		t.Fatalf("generated full JID = %q", full)
	}
}

func TestSASLInvalidMechanismAndMalformed(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	cl := dialXMPP(t, addr)
	cases := []struct{ send, want string }{
		{"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='DIGEST-MD5'/>", "invalid-mechanism"},
		{"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>!!!not-base64!!!</auth>", "malformed-request"},
		{"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" +
			base64.StdEncoding.EncodeToString([]byte("onlyonefield")) + "</auth>", "malformed-request"},
		{"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" +
			base64.StdEncoding.EncodeToString([]byte("\x00\x00pass")) + "</auth>", "malformed-request"},
	}
	for _, tc := range cases {
		if err := cl.Send(tc.send); err != nil {
			t.Fatal(err)
		}
		resp, err := cl.Recv()
		if err != nil || !strings.Contains(resp, "<failure") ||
			!strings.Contains(resp, "urn:ietf:params:xml:ns:xmpp-sasl") ||
			!strings.Contains(resp, tc.want) {
			t.Fatalf("send %s: got %s %v, want failure %s", tc.send, resp, err, tc.want)
		}
	}
}

func TestAuthRequiredWhenCheckAuthSet(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	cl := dialXMPP(t, addr)
	cl.Send("<message to='bob@sutra' type='chat'><body>hi</body></message>")
	resp, err := cl.Recv()
	if err != nil || !strings.Contains(resp, "not-authorized") {
		t.Fatalf("unauthenticated stanza: %s %v", resp, err)
	}
}

func TestStreamFeaturesAdvertiseSASLThenBind(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(nc)
	readUntil := func(substr string) string {
		var sb strings.Builder
		buf := make([]byte, 256)
		for !strings.Contains(sb.String(), substr) {
			n, err := r.Read(buf)
			if err != nil {
				t.Fatalf("reading until %q: %v (got %q)", substr, err, sb.String())
			}
			sb.Write(buf[:n])
		}
		return sb.String()
	}
	nc.Write([]byte("<?xml version='1.0'?><stream:stream to='sutra' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"))
	head := readUntil("</stream:features>")
	if !strings.Contains(head, "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>") {
		t.Fatalf("pre-auth features: %s", head)
	}
	payload := base64.StdEncoding.EncodeToString([]byte("\x00alice@sutra\x00wonderland"))
	nc.Write([]byte("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" + payload + "</auth>"))
	if got := readUntil("<success"); !strings.Contains(got, "urn:ietf:params:xml:ns:xmpp-sasl") {
		t.Fatalf("auth success: %s", got)
	}
	// Stream restart after auth: bind is now advertised, SASL is not.
	nc.Write([]byte("<stream:stream to='sutra' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"))
	head = readUntil("</stream:features>")
	if !strings.Contains(head, "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>") ||
		strings.Contains(head, "mechanism") {
		t.Fatalf("post-auth features: %s", head)
	}
	nc.Write([]byte("<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>phone</resource></bind></iq>"))
	got := readUntil("</iq>")
	if !strings.Contains(got, "type='result'") || !strings.Contains(got, "<jid>alice@sutra/phone</jid>") {
		t.Fatalf("bind result: %s", got)
	}
}

func TestBindAndRosterUnauthenticatedLegacy(t *testing.T) {
	// Default Serve: no CheckAuth, legacy clients keep working.
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cl := dialXMPP(t, ln.Addr().String())
	// Any credentials are accepted when CheckAuth is nil.
	if err := cl.Auth("carol", "anything"); err != nil {
		t.Fatal(err)
	}
	full, err := cl.Bind("web")
	if err != nil || full != "carol@sutra/web" {
		t.Fatalf("full = %q err = %v", full, err)
	}
	cl.Send("<iq type='set' id='s'><query xmlns='jabber:iq:roster'><item jid='dave@sutra' name='Dave'/></query></iq>")
	if _, err := cl.Recv(); err != nil {
		t.Fatal(err)
	}
	if got := rosterGet(t, cl); !strings.Contains(got, "jid='dave@sutra'") {
		t.Fatalf("roster: %s", got)
	}
	// Non-bind/roster iq still falls through to the echo fallback.
	cl.Send("<iq type='get' id='d1' from='carol@sutra/web' to='sutra'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
	resp, err := cl.Recv()
	if err != nil || !strings.Contains(resp, "disco#info") || !strings.Contains(resp, "id='d1'") {
		t.Fatalf("disco iq echo: %s %v", resp, err)
	}
}

func TestSASLAuthzidMismatchRejected(t *testing.T) {
	addr := serveXMPP(t, Options{CheckAuth: checkAliceBob})
	cl := dialXMPP(t, addr)
	payload := base64.StdEncoding.EncodeToString([]byte("bob@sutra\x00alice@sutra\x00wonderland"))
	cl.Send("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" + payload + "</auth>")
	resp, err := cl.Recv()
	if err != nil || !strings.Contains(resp, "not-authorized") {
		t.Fatalf("authzid mismatch: %s %v", resp, err)
	}
}
