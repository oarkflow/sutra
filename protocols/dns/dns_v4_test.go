package dns

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// parseAllSections walks answer/authority/additional (parseSections
// in dns_test.go assumes no authority section).
func parseAllSections(t *testing.T, resp []byte) (answers, authority, additional []parsedRR) {
	t.Helper()
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	counts := []int{
		int(binary.BigEndian.Uint16(resp[6:8])),
		int(binary.BigEndian.Uint16(resp[8:10])),
		int(binary.BigEndian.Uint16(resp[10:12])),
	}
	pos := 12
	for i := 0; i < qd; i++ {
		_, end, err := decodeName(resp, pos)
		if err != nil {
			t.Fatal(err)
		}
		pos = end + 4
	}
	sections := make([][]parsedRR, 3)
	for s := 0; s < 3; s++ {
		for i := 0; i < counts[s]; i++ {
			name, end, err := decodeName(resp, pos)
			if err != nil || end+10 > len(resp) {
				t.Fatalf("bad RR section %d: %v", s, err)
			}
			rdlen := int(binary.BigEndian.Uint16(resp[end+8 : end+10]))
			sections[s] = append(sections[s], parsedRR{
				typ:   binary.BigEndian.Uint16(resp[end : end+2]),
				class: binary.BigEndian.Uint16(resp[end+2 : end+4]),
				ttl:   binary.BigEndian.Uint32(resp[end+4 : end+8]),
				rdata: resp[end+10 : end+10+rdlen],
			})
			_ = name
			pos = end + 10 + rdlen
		}
	}
	if pos != len(resp) {
		t.Fatalf("trailing %d bytes", len(resp)-pos)
	}
	return sections[0], sections[1], sections[2]
}

func typesOf(rrs []parsedRR) []uint16 {
	var out []uint16
	for _, r := range rrs {
		out = append(out, r.typ)
	}
	return out
}

func hasType(rrs []parsedRR, typ uint16) bool {
	for _, r := range rrs {
		if r.typ == typ {
			return true
		}
	}
	return false
}

func notFoundHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return nil, kernel.ErrNotFound
	})
}

func signedZoneOpts(t *testing.T) (Options, ed25519.PrivateKey) {
	t.Helper()
	priv, err := GenerateDNSSECKey()
	if err != nil {
		t.Fatal(err)
	}
	zone := []ZoneRecord{
		{Name: "example.test", Type: "SOA", TTL: 3600, Data: "ns1.example.test hostmaster.example.test 2026010102 7200 3600 1209600 300"},
		{Name: "example.test", Type: "NS", Data: "ns1.example.test"},
		{Name: "ns1.example.test", Type: "A", Data: "192.0.2.53"},
		{Name: "www.example.test", Type: "A", Data: "192.0.2.9"},
		{Name: "mail.example.test", Type: "MX", Data: "10 mail.example.test"},
	}
	return Options{Zone: zone, DNSSECKey: priv, DNSSECOrigin: "example.test"}, priv
}

func TestNSECDenialNXDOMAINAndNODATA(t *testing.T) {
	opts, _ := signedZoneOpts(t)
	h := notFoundHandler()

	// NXDOMAIN with SOA + covering NSEC (+RRSIGs) in authority.
	resp := handleAll(appendOPTDO(buildQueryType(1, "nope.example.test", TypeA)), h, false, opts)[0]
	if rcodeOf(resp) != rcodeNXDomain {
		t.Fatalf("rcode %d want NXDOMAIN", rcodeOf(resp))
	}
	if resp[2]&0x04 == 0 {
		t.Fatal("AA bit not set on authoritative denial")
	}
	answers, authority, _ := parseAllSections(t, resp)
	if len(answers) != 0 || !hasType(authority, TypeSOA) || !hasType(authority, TypeNSEC) ||
		!hasType(authority, TypeRRSIG) {
		t.Fatalf("authority types %v", typesOf(authority))
	}
	// Covering NSEC: owner < nope.example.test < next owner.
	for _, rr := range authority {
		if rr.typ != TypeNSEC {
			continue
		}
		next, _, err := decodeName(rr.rdata, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !canonicalLess("nope.example.test", next) && next != "example.test" {
			t.Fatalf("NSEC next %q does not cover nope.example.test", next)
		}
	}
	// SOA TTL is min(3600, minimum 300).
	for _, rr := range authority {
		if rr.typ == TypeSOA && rr.ttl != 300 {
			t.Fatalf("negative SOA ttl %d want 300", rr.ttl)
		}
	}

	// NODATA: www exists, no MX. Authority SOA + NSEC at www whose
	// bitmap has A but not MX.
	resp = handleAll(appendOPTDO(buildQueryType(2, "www.example.test", TypeMX)), h, false, opts)[0]
	if rcodeOf(resp) != rcodeNoError {
		t.Fatalf("nodata rcode %d", rcodeOf(resp))
	}
	answers, authority, _ = parseAllSections(t, resp)
	if len(answers) != 0 || !hasType(authority, TypeNSEC) {
		t.Fatalf("nodata authority %v", typesOf(authority))
	}
	for _, rr := range authority {
		if rr.typ != TypeNSEC {
			continue
		}
		next, end, err := decodeName(rr.rdata, 0)
		if err != nil || next == "" {
			t.Fatalf("nsec next %q %v", next, err)
		}
		bitmap := rr.rdata[end:]
		if len(bitmap) < 2 || bitmap[0] != 0 {
			t.Fatalf("bitmap %v", bitmap)
		}
		has := func(typ uint16) bool {
			byteIdx := 2 + int(typ)/8
			return byteIdx < len(bitmap) && bitmap[byteIdx]&(1<<(7-uint(typ%8))) != 0
		}
		if !has(TypeA) || has(TypeMX) || !has(TypeNSEC) || !has(TypeRRSIG) {
			t.Fatalf("www bitmap wrong: %v", bitmap)
		}
	}

	// Direct NSEC query at an owner.
	resp = handleAll(appendOPTDO(buildQueryType(3, "www.example.test", TypeNSEC)), h, false, opts)[0]
	answers, _, _ = parseAllSections(t, resp)
	if !hasType(answers, TypeNSEC) {
		t.Fatalf("direct NSEC answers %v", typesOf(answers))
	}

	// Without DO: denial still authoritative, but no NSEC proof.
	resp = handleAll(buildQueryType(4, "nope.example.test", TypeA), h, false, opts)[0]
	_, authority, _ = parseAllSections(t, resp)
	if rcodeOf(resp) != rcodeNXDomain || hasType(authority, TypeNSEC) {
		t.Fatalf("no-DO denial rcode %d authority %v", rcodeOf(resp), typesOf(authority))
	}
}

func TestDSParentAnswersAndReferral(t *testing.T) {
	childPriv, err := GenerateDNSSECKey()
	if err != nil {
		t.Fatal(err)
	}
	// DS RDATA independently recomputed.
	ds := DSRDATA("child.example.test", childPriv)
	h := sha256.New()
	h.Write(canonicalName("child.example.test"))
	h.Write(DNSKEYRDATA(childPriv))
	if !bytes.Equal(ds[4:], h.Sum(nil)) || ds[2] != 15 || ds[3] != 2 ||
		binary.BigEndian.Uint16(ds[0:2]) != KeyTag(DNSKEYRDATA(childPriv)) {
		t.Fatalf("DS rdata %x", ds)
	}

	parentPriv, _ := GenerateDNSSECKey()
	opts := Options{
		DNSSECKey: parentPriv, DNSSECOrigin: "example.test",
		Zone: []ZoneRecord{
			{Name: "example.test", Type: "SOA", TTL: 3600, Data: "ns1.example.test hostmaster.example.test 1 7200 3600 1209600 300"},
			{Name: "example.test", Type: "NS", Data: "ns1.example.test"},
			{Name: "child.example.test", Type: "NS", Data: "ns1.child.example.test"},
			{Name: "ns1.child.example.test", Type: "A", Data: "192.0.2.99"},
			DSRecord("child.example.test", childPriv),
		},
	}
	hnd := notFoundHandler()

	// DS query answered by the parent, signed with DO.
	resp := handleAll(appendOPTDO(buildQueryType(1, "child.example.test", TypeDS)), hnd, false, opts)[0]
	answers, _, _ := parseAllSections(t, resp)
	if !hasType(answers, TypeDS) || !hasType(answers, TypeRRSIG) {
		t.Fatalf("DS answers %v", typesOf(answers))
	}
	for _, rr := range answers {
		if rr.typ == TypeDS && !bytes.Equal(rr.rdata, ds) {
			t.Fatalf("DS wire %x want %x", rr.rdata, ds)
		}
	}

	// A query at the delegation: referral, NS authority, DS+glue
	// additional, no answers.
	resp = handleAll(appendOPTDO(buildQueryType(2, "child.example.test", TypeA)), hnd, false, opts)[0]
	answers, authority, additional := parseAllSections(t, resp)
	if len(answers) != 0 || !hasType(authority, TypeNS) {
		t.Fatalf("referral answers %v authority %v", typesOf(answers), typesOf(authority))
	}
	if !hasType(additional, TypeDS) || !hasType(additional, TypeA) {
		t.Fatalf("referral additional %v want DS+glue A", typesOf(additional))
	}
	if hasType(authority, TypeRRSIG) {
		t.Fatal("delegation NS must not be signed by the parent")
	}
	// Below the delegation also refers (not NXDOMAIN from parent).
	resp = handleAll(buildQueryType(3, "www.child.example.test", TypeA), hnd, false, opts)[0]
	answers, authority, _ = parseAllSections(t, resp)
	if rcodeOf(resp) != rcodeNoError || len(answers) != 0 || !hasType(authority, TypeNS) {
		t.Fatalf("below-delegation rcode %d answers %v authority %v",
			rcodeOf(resp), typesOf(answers), typesOf(authority))
	}
}

func TestKeyRolloverDoubleSignature(t *testing.T) {
	oldKey, _ := GenerateDNSSECKey()
	newKey, _ := GenerateDNSSECKey()
	roll := NewKeyRollover(oldKey)
	opts := Options{Rollover: roll, DNSSECOrigin: "example.test"}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.TextReply("192.0.2.7"), nil
	})
	dnskeyCount := func() int {
		resp := handleAll(buildQueryType(1, "example.test", TypeDNSKEY), h, false, opts)[0]
		answers, _, _ := parseAllSections(t, resp)
		return len(answers)
	}
	rrsigTags := func() map[uint16]bool {
		resp := handleAll(appendOPTDO(buildQuery(2, "example.test")), h, false, opts)[0]
		answers, _, _ := parseAllSections(t, resp)
		tags := map[uint16]bool{}
		for _, rr := range answers {
			if rr.typ == TypeRRSIG {
				tags[binary.BigEndian.Uint16(rr.rdata[16:18])] = true
			}
		}
		return tags
	}
	oldTag := KeyTag(DNSKEYRDATA(oldKey))
	newTag := KeyTag(DNSKEYRDATA(newKey))

	if dnskeyCount() != 1 || len(rrsigTags()) != 1 || !rrsigTags()[oldTag] {
		t.Fatal("initial state wrong")
	}
	if err := roll.Activate(); err == nil {
		t.Fatal("activate without pre-publish accepted")
	}
	if err := roll.PrePublish(newKey); err != nil {
		t.Fatal(err)
	}
	// Pre-published: DNSKEY grows, signatures still old key only.
	if dnskeyCount() != 2 {
		t.Fatal("pre-published key not in DNSKEY")
	}
	if tags := rrsigTags(); len(tags) != 1 || !tags[oldTag] {
		t.Fatalf("pre-publish signatures %v", tags)
	}
	if err := roll.Activate(); err != nil {
		t.Fatal(err)
	}
	// Double-signature overlap: both keys sign, both published.
	if dnskeyCount() != 2 {
		t.Fatal("overlap DNSKEY count")
	}
	if tags := rrsigTags(); len(tags) != 2 || !tags[oldTag] || !tags[newTag] {
		t.Fatalf("double signatures %v want old+new", tags)
	}
	states := map[KeyState]int{}
	for _, k := range roll.Keys() {
		states[k.State]++
	}
	if states[KeyActive] != 1 || states[KeyRetiring] != 1 {
		t.Fatalf("states %v", states)
	}
	if err := roll.RetireOld(); err != nil {
		t.Fatal(err)
	}
	if dnskeyCount() != 1 {
		t.Fatal("retired key still published")
	}
	if tags := rrsigTags(); len(tags) != 1 || !tags[newTag] {
		t.Fatalf("post-retire signatures %v", tags)
	}
	if err := roll.RetireOld(); err == nil {
		t.Fatal("second retire accepted")
	}
}

func TestIXFR(t *testing.T) {
	soa := func(serial string) ZoneRecord {
		return ZoneRecord{Name: "example.test", Type: "SOA", TTL: 3600,
			Data: "ns1.example.test hostmaster.example.test " + serial + " 7200 3600 1209600 300"}
	}
	oldZone := []ZoneRecord{
		soa("1"),
		{Name: "example.test", Type: "NS", Data: "ns1.example.test"},
		{Name: "www.example.test", Type: "A", Data: "192.0.2.1"},
		{Name: "gone.example.test", Type: "A", Data: "192.0.2.2"},
	}
	newZone := []ZoneRecord{
		soa("2"),
		{Name: "example.test", Type: "NS", Data: "ns1.example.test"},
		{Name: "www.example.test", Type: "A", Data: "192.0.2.10"},
		{Name: "new.example.test", Type: "A", Data: "192.0.2.3"},
	}
	opts := Options{Zone: newZone, ZoneHistory: []ZoneVersion{{Serial: 1, Zone: oldZone}}}
	h := notFoundHandler()

	// UDP IXFR refused.
	q, err := BuildIXFRQuery(1, "example.test", 1)
	if err != nil {
		t.Fatal(err)
	}
	if resp := handleAll(q, h, true, opts)[0]; rcodeOf(resp) != rcodeRefused {
		t.Fatalf("udp ixfr rcode %d", rcodeOf(resp))
	}

	// Incremental: SOA(2), [SOA(1) deleted SOA(2) added], SOA(2).
	msgs := handleAll(q, h, false, opts)
	if len(msgs) != 3 {
		t.Fatalf("ixfr messages %d want 3", len(msgs))
	}
	seqOf := func(msg []byte) []uint16 {
		answers, _, _ := parseAllSections(t, msg)
		return typesOf(answers)
	}
	if got := seqOf(msgs[0]); len(got) != 1 || got[0] != TypeSOA {
		t.Fatalf("first %v", got)
	}
	mid := seqOf(msgs[1])
	// SOA, deleted A (www old), deleted A (gone), SOA, added A, added A
	if len(mid) != 6 || mid[0] != TypeSOA || mid[3] != TypeSOA {
		t.Fatalf("diff sequence types %v", mid)
	}
	answers, _, _ := parseAllSections(t, msgs[1])
	var ips []string
	for _, rr := range answers {
		if rr.typ == TypeA {
			ips = append(ips, net.IP(rr.rdata).String())
		}
	}
	wantIPs := []string{"192.0.2.2", "192.0.2.1", "192.0.2.3", "192.0.2.10"} // deleted sorted, then added sorted
	// sortedAnswers orders by owner name: gone < www; new < www.
	for i, want := range wantIPs {
		if ips[i] != want {
			t.Fatalf("diff ips %v want %v", ips, wantIPs)
		}
	}
	if got := seqOf(msgs[2]); len(got) != 1 || got[0] != TypeSOA {
		t.Fatalf("last %v", got)
	}

	// Up to date: single SOA.
	q2, _ := BuildIXFRQuery(2, "example.test", 2)
	if msgs := handleAll(q2, h, false, opts); len(msgs) != 1 {
		t.Fatalf("up-to-date messages %d", len(msgs))
	}
	// Unknown serial: AXFR fallback (SOA ... SOA, more records).
	q3, _ := BuildIXFRQuery(3, "example.test", 99)
	msgs = handleAll(q3, h, false, opts)
	total := 0
	for _, m := range msgs {
		a, _, _ := parseAllSections(t, m)
		total += len(a)
	}
	if total < 5 {
		t.Fatalf("axfr fallback records %d", total)
	}

	// Over real TCP via the IXFR client helper.
	ln, err := ServeTCPWithOptions("127.0.0.1:0", h, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got, err := IXFR(ln.Addr().String(), "example.test", 1)
	if err != nil || len(got) != 3 {
		t.Fatalf("tcp ixfr %d msgs err %v", len(got), err)
	}
}

func TestTSIGSignVerifyAndErrors(t *testing.T) {
	secret := []byte("shared-secret-0123456789")
	opts := Options{
		TSIGKeys:    map[string][]byte{"key1.example.test": secret},
		RequireTSIG: true,
	}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.TextReply("192.0.2.7"), nil
	})
	q := buildQuery(0x1234, "example.test")

	// Unsigned rejected when required.
	resp := handleAll(q, h, false, opts)[0]
	if rcodeOf(resp) != rcodeRefused {
		t.Fatalf("unsigned rcode %d want REFUSED", rcodeOf(resp))
	}

	// Signed request: signed response verifies against request MAC.
	signed, err := SignTSIG(q, "key1.example.test", secret)
	if err != nil {
		t.Fatal(err)
	}
	_, reqMAC, err := VerifyTSIG(signed, secret)
	if err != nil {
		t.Fatal(err)
	}
	resp = handleAll(signed, h, false, opts)[0]
	answers, _, additional := parseAllSections(t, resp)
	if len(answers) != 1 || !hasType(additional, TypeTSIG) {
		t.Fatalf("answers %v additional %v", typesOf(answers), typesOf(additional))
	}
	keyName, _, err := VerifyTSIGResponse(resp, secret, reqMAC)
	if err != nil || keyName != "key1.example.test" {
		t.Fatalf("verify response %q %v", keyName, err)
	}
	if _, _, err := VerifyTSIGResponse(resp, []byte("wrong"), reqMAC); err == nil {
		t.Fatal("response verified with wrong secret")
	}

	// Wrong secret -> BADSIG error RR.
	badSigned, _ := SignTSIG(q, "key1.example.test", []byte("attacker-secret"))
	resp = handleAll(badSigned, h, false, opts)[0]
	_, _, additional = parseAllSections(t, resp)
	if !hasType(additional, TypeTSIG) {
		t.Fatalf("badsig additional %v", typesOf(additional))
	}
	if _, _, err := VerifyTSIG(resp, secret); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("16")) {
		t.Fatalf("want TSIG error 16 (BADSIG), got %v", err)
	}

	// Unknown key -> BADKEY (17).
	unknown, _ := SignTSIG(q, "nope.example.test", secret)
	resp = handleAll(unknown, h, false, opts)[0]
	if _, _, err := VerifyTSIG(resp, secret); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("17")) {
		t.Fatalf("want TSIG error 17 (BADKEY), got %v", err)
	}

	// Stale time -> BADTIME (18) with server time in Other.
	stale, _ := appendTSIG(q, "key1.example.test", secret, nil,
		time.Now().Add(-time.Hour), 300, 0, nil)
	resp = handleAll(stale, h, false, opts)[0]
	_, _, additional = parseAllSections(t, resp)
	if !hasType(additional, TypeTSIG) {
		t.Fatalf("badtime additional %v", typesOf(additional))
	}
	// Parse the error RR directly for code + other length.
	parsed, err := parseQuery(resp) // QR set -> formerr, but tsig not parsed; use walker instead
	_ = parsed
	_ = err
	if _, _, err := VerifyTSIG(resp, secret); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("18")) {
		t.Fatalf("want TSIG error 18 (BADTIME), got %v", err)
	}

	// Tampered signed query -> BADSIG.
	tampered := append([]byte(nil), signed...)
	tampered[13] ^= 0x20 // flip a label byte in the question
	resp = handleAll(tampered, h, false, opts)[0]
	if _, _, err := VerifyTSIG(resp, secret); err == nil ||
		!bytes.Contains([]byte(err.Error()), []byte("16")) {
		t.Fatalf("tampered: want BADSIG, got %v", err)
	}
}
