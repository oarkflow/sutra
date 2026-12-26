package ldap

import (
	"bufio"
	"net"
	"testing"
	"time"
)

func TestFilterStringRoundTrip(t *testing.T) {
	cases := []string{
		"(objectClass=*)",
		"(cn=Alice)",
		"(cn=Al*ce*)",
		"(cn=*lice)",
		"(cn=A*e)",
		"(&(objectClass=person)(|(cn=Alice)(cn=Bob)))",
		"(!(uidNumber>=1000))",
		"(uidNumber<=2000)",
		"(cn~=alice)",
		"(cn=Al\\2a\\28ce\\29)", // escaped * ( )
		"(o=Example Inc)",       // \20 in input canonicalizes to a literal space below
		"(cn:dn:2.5.13.2:=Alice)",
		"(:dn:2.5.13.2:=Alice)",
		"(cn:=Alice)",
	}
	for _, in := range cases {
		f, err := ParseFilterString(in)
		if err != nil {
			t.Fatalf("ParseFilterString(%q): %v", in, err)
		}
		if got := f.String(); got != in {
			t.Fatalf("round trip %q -> %q", in, got)
		}
		// Wire round trip through a search request.
		raw, err := EncodeSearchRequest(7, "dc=example,dc=test", 2, f, nil)
		if err != nil {
			t.Fatalf("encode %q: %v", in, err)
		}
		msg, err := Decode(raw)
		if err != nil {
			t.Fatalf("decode %q: %v", in, err)
		}
		if got := msg.Filter.String(); got != in {
			t.Fatalf("wire round trip %q -> %q", in, got)
		}
	}
	// Escaped star is a literal, not a substring wildcard.
	f, err := ParseFilterString("(cn=Al\\2ace)")
	if err != nil || f.Tag != FilterEquality || f.Value != "Al*ce" {
		t.Fatalf("escaped star %+v err=%v", f, err)
	}
	// Presence vs substrings shapes.
	f, _ = ParseFilterString("(cn=A*B*C)")
	if f.Tag != FilterSubstrings || f.Initial != "A" ||
		len(f.Any) != 1 || f.Any[0] != "B" || f.Final != "C" {
		t.Fatalf("substrings %+v", f)
	}
	for _, bad := range []string{
		"", "cn=Alice", "(cn=Alice", "(&(cn=Alice)", "(&)",
		"(cn=Alice)extra", "(=Alice)", "(cn=A\\zz)", "(cn=A(lice)",
		"(!)", "(cn>Alice)",
	} {
		if _, err := ParseFilterString(bad); err == nil {
			t.Fatalf("bad filter %q accepted", bad)
		}
	}
}

func TestFilterStringSearch(t *testing.T) {
	dir := NewDirectory(
		Entry{DN: "dc=example,dc=test", Attrs: map[string][]string{"dc": {"example"}}},
		Entry{DN: "cn=Alice,dc=example,dc=test", Attrs: map[string][]string{
			"cn": {"Alice"}, "objectClass": {"person"}, "uidNumber": {"1001"}}},
		Entry{DN: "cn=Bob,dc=example,dc=test", Attrs: map[string][]string{
			"cn": {"Bob"}, "objectClass": {"person"}, "uidNumber": {"0999"}}},
	)
	f, err := ParseFilterString("(&(objectClass=person)(uidNumber>=1000))")
	if err != nil {
		t.Fatal(err)
	}
	entries, code := dir.Search("dc=example,dc=test", 2, f, nil, 0)
	if code != ResultSuccess || len(entries) != 1 || entries[0].DN != "cn=Alice,dc=example,dc=test" {
		t.Fatalf("search %+v code %d", entries, code)
	}
}

func TestModifyDN(t *testing.T) {
	dir := NewDirectory(
		Entry{DN: "dc=example,dc=test", Attrs: map[string][]string{"dc": {"example"}}},
		Entry{DN: "ou=people,dc=example,dc=test", Attrs: map[string][]string{"ou": {"people"}}},
		Entry{DN: "ou=staff,dc=example,dc=test", Attrs: map[string][]string{"ou": {"staff"}}},
		Entry{DN: "cn=Alice,ou=people,dc=example,dc=test", Attrs: map[string][]string{
			"cn": {"Alice"}, "objectClass": {"person"}}},
		Entry{DN: "cn=Bob,cn=Alice,ou=people,dc=example,dc=test", Attrs: map[string][]string{
			"cn": {"Bob"}}},
	)
	events, cancel := dir.Subscribe(4)
	defer cancel()

	// Rename in place, deleting the old RDN value.
	if code := dir.ModifyDN("cn=Alice,ou=people,dc=example,dc=test",
		"cn=Alicia", true, ""); code != ResultSuccess {
		t.Fatalf("rename code %d", code)
	}
	e, ok := dir.Get("cn=Alicia,ou=people,dc=example,dc=test")
	if !ok || len(e.Attrs["cn"]) != 1 || e.Attrs["cn"][0] != "Alicia" {
		t.Fatalf("renamed entry %+v ok=%v", e, ok)
	}
	if _, ok := dir.Get("cn=Alice,ou=people,dc=example,dc=test"); ok {
		t.Fatal("old DN still present")
	}
	// Subtree followed.
	if _, ok := dir.Get("cn=Bob,cn=Alicia,ou=people,dc=example,dc=test"); !ok {
		t.Fatal("descendant did not move with subtree")
	}
	select {
	case ev := <-events:
		if ev.Type != ChangeModDN || ev.PreviousDN != "cn=Alice,ou=people,dc=example,dc=test" {
			t.Fatalf("event %+v", ev)
		}
	default:
		t.Fatal("no ModDN change event")
	}

	// Move to a new superior, keeping old RDN value.
	if code := dir.ModifyDN("cn=Alicia,ou=people,dc=example,dc=test",
		"cn=Alicia", false, "ou=staff,dc=example,dc=test"); code != ResultSuccess {
		t.Fatalf("move code %d", code)
	}
	if _, ok := dir.Get("cn=Alicia,ou=staff,dc=example,dc=test"); !ok {
		t.Fatal("moved entry missing")
	}
	if _, ok := dir.Get("cn=Bob,cn=Alicia,ou=staff,dc=example,dc=test"); !ok {
		t.Fatal("descendant missing after move")
	}

	// Errors: missing entry, missing superior, clash, bad RDN,
	// move under own subtree.
	if code := dir.ModifyDN("cn=Nobody,dc=example,dc=test", "cn=X", true, ""); code != ResultNoSuchObject {
		t.Fatalf("missing entry code %d", code)
	}
	if code := dir.ModifyDN("cn=Alicia,ou=staff,dc=example,dc=test",
		"cn=Alicia", true, "ou=nowhere,dc=example,dc=test"); code != ResultNoSuchObject {
		t.Fatalf("missing superior code %d", code)
	}
	if code := dir.ModifyDN("ou=people,dc=example,dc=test",
		"ou=staff", true, ""); code != ResultEntryAlreadyExists {
		t.Fatalf("clash code %d", code)
	}
	if code := dir.ModifyDN("ou=people,dc=example,dc=test",
		"not-an-rdn", true, ""); code != ResultInvalidDNSyntax {
		t.Fatalf("bad rdn code %d", code)
	}
	if code := dir.ModifyDN("ou=staff,dc=example,dc=test",
		"ou=staff", true, "cn=Alicia,ou=staff,dc=example,dc=test"); code != ResultUnwillingToPerform {
		t.Fatalf("move under self code %d", code)
	}

	// Wire round trip.
	raw := EncodeModifyDNRequest(9, "cn=Alice,dc=example,dc=test",
		"cn=Alicia", true, "ou=staff,dc=example,dc=test")
	msg, err := Decode(raw)
	if err != nil || msg.Op != TagModifyDNRequest ||
		msg.EntryDN != "cn=Alice,dc=example,dc=test" ||
		msg.NewRDN != "cn=Alicia" || !msg.DeleteOldRDN ||
		msg.NewSuperior != "ou=staff,dc=example,dc=test" {
		t.Fatalf("modifyDN wire %+v err=%v", msg, err)
	}
}

func TestAbandonCodecAndTracker(t *testing.T) {
	raw := EncodeAbandonRequest(10, 3)
	msg, err := Decode(raw)
	if err != nil || msg.Op != TagAbandonRequest ||
		msg.MessageID != 10 || msg.AbandonID != 3 {
		t.Fatalf("abandon wire %+v err=%v", msg, err)
	}
	// Large abandon ID (multi-byte INTEGER).
	raw = EncodeAbandonRequest(11, 70000)
	msg, err = Decode(raw)
	if err != nil || msg.AbandonID != 70000 {
		t.Fatalf("large abandon %+v err=%v", msg, err)
	}

	tracker := &AbandonTracker{}
	cancelled := false
	done := tracker.Register(3, func() { cancelled = true })
	if tracker.InFlight() != 1 {
		t.Fatal("in-flight count")
	}
	if !tracker.Abandon(3) || !cancelled {
		t.Fatal("abandon did not cancel")
	}
	if tracker.Abandon(3) {
		t.Fatal("second abandon reported found")
	}
	done() // unregister after abandon is harmless
	if tracker.InFlight() != 0 {
		t.Fatal("tracker not empty")
	}
}

func TestAbandonAndModifyDNOverTCP(t *testing.T) {
	dir := NewDirectory(
		Entry{DN: "dc=example,dc=test", Attrs: map[string][]string{"dc": {"example"}}},
		Entry{DN: "cn=Alice,dc=example,dc=test", Attrs: map[string][]string{"cn": {"Alice"}}},
	)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(conn)

	// Abandon (of a nonexistent op) gets no response; the next
	// request on the same connection is answered normally.
	if _, err := conn.Write(EncodeAbandonRequest(2, 1)); err != nil {
		t.Fatal(err)
	}
	search, _ := EncodeSearchRequest(3, "dc=example,dc=test", 2,
		&Filter{Tag: FilterPresent, Attribute: "cn"}, nil)
	if _, err := conn.Write(search); err != nil {
		t.Fatal(err)
	}
	raw, err := readMessage(r)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Decode(raw)
	if err != nil || msg.Op != TagSearchResultEntry || msg.MessageID != 3 {
		t.Fatalf("after abandon: %+v err=%v", msg, err)
	}
	raw, err = readMessage(r) // SearchResultDone
	if err != nil {
		t.Fatal(err)
	}
	if msg, err = Decode(raw); err != nil || msg.Op != TagSearchResultDone {
		t.Fatalf("done %+v err=%v", msg, err)
	}

	// ModifyDN over the wire.
	if _, err := conn.Write(EncodeModifyDNRequest(4,
		"cn=Alice,dc=example,dc=test", "cn=Alicia", true, "")); err != nil {
		t.Fatal(err)
	}
	raw, err = readMessage(r)
	if err != nil {
		t.Fatal(err)
	}
	msg, err = Decode(raw)
	if err != nil || msg.Op != TagModifyDNResponse || msg.ResultCode != ResultSuccess {
		t.Fatalf("modifyDN response %+v err=%v", msg, err)
	}
	if _, ok := dir.Get("cn=Alicia,dc=example,dc=test"); !ok {
		t.Fatal("entry not renamed via server")
	}
}
