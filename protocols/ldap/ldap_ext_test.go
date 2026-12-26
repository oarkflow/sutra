package ldap

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func extDirectory() *Directory {
	seed := []Entry{{DN: "dc=example,dc=test",
		Attrs: map[string][]string{"objectClass": {"domain"}}}}
	for i := 0; i < 5; i++ {
		seed = append(seed, Entry{
			DN: fmt.Sprintf("cn=user%d,dc=example,dc=test", i),
			Attrs: map[string][]string{
				"objectClass": {"person"},
				"cn":          {fmt.Sprintf("user%d", i)},
			},
		})
	}
	return NewDirectory(seed...)
}

func dialLDAP(t *testing.T, ln net.Listener) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c, bufio.NewReader(c)
}

func readMsg(t *testing.T, r *bufio.Reader) *Message {
	t.Helper()
	raw, err := readMessage(r)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestControlCodecs(t *testing.T) {
	paged := &PagedResults{Size: 2, Cookie: []byte("tok")}
	back, err := DecodePagedResultsValue(paged.EncodeValue())
	if err != nil || back.Size != 2 || string(back.Cookie) != "tok" {
		t.Fatalf("paged %+v err=%v", back, err)
	}
	ps := &PersistentSearch{ChangeTypes: ChangeAdd | ChangeDelete,
		ChangesOnly: true, ReturnECs: true}
	backPS, err := DecodePersistentSearchValue(ps.EncodeValue())
	if err != nil || *backPS != *ps {
		t.Fatalf("psearch %+v err=%v", backPS, err)
	}
	ecn := &EntryChangeNotification{ChangeType: ChangeModify,
		PreviousDN: "cn=old,dc=x", ChangeNumber: 12345, HasChangeNumber: true}
	backECN, err := DecodeEntryChangeNotificationValue(ecn.EncodeValue())
	if err != nil || *backECN != *ecn {
		t.Fatalf("ecn %+v err=%v", backECN, err)
	}
	// Controls survive a full message round trip.
	req, err := EncodeSearchRequestWithControls(9, "dc=example,dc=test", 2,
		&Filter{Tag: FilterPresent, Attribute: "objectClass"}, nil,
		[]Control{paged.Control(true),
			{Type: "1.2.3.4", Critical: false}}) // no value
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(req)
	if err != nil || len(m.Controls) != 2 {
		t.Fatalf("controls %+v err=%v", m, err)
	}
	gotPaged, present, err := FindPagedResults(m.Controls)
	if !present || err != nil || gotPaged.Size != 2 {
		t.Fatalf("find paged %+v %v %v", gotPaged, present, err)
	}
	if !m.Controls[0].Critical || m.Controls[1].HasValue {
		t.Fatalf("control flags %+v", m.Controls)
	}
	if _, err := DecodePagedResultsValue([]byte{0x30, 0x00}); err == nil {
		t.Fatal("empty paged value accepted")
	}
}

func TestDirectorySearchPagedSnapshot(t *testing.T) {
	dir := extDirectory()
	filter := &Filter{Tag: FilterEquality, Attribute: "objectClass", Value: "person"}
	page1, cookie, total, code := dir.SearchPaged("dc=example,dc=test", 2,
		filter, nil, 2, nil)
	if code != ResultSuccess || len(page1) != 2 || total != 5 || len(cookie) == 0 {
		t.Fatalf("page1 n=%d total=%d code=%d cookie=%q", len(page1), total, code, cookie)
	}
	// Mutating the directory must not disturb the snapshot.
	if code := dir.Add("cn=user9,dc=example,dc=test",
		map[string][]string{"objectClass": {"person"}}); code != ResultSuccess {
		t.Fatal("add failed")
	}
	page2, cookie, _, _ := dir.SearchPaged("dc=example,dc=test", 2, filter, nil, 2, cookie)
	page3, cookie, _, _ := dir.SearchPaged("dc=example,dc=test", 2, filter, nil, 2, cookie)
	if len(page2) != 2 || len(page3) != 1 || len(cookie) != 0 {
		t.Fatalf("pages %d/%d cookie %q", len(page2), len(page3), cookie)
	}
	seen := map[string]bool{}
	for _, e := range append(append(page1, page2...), page3...) {
		if seen[e.DN] {
			t.Fatalf("duplicate across pages: %s", e.DN)
		}
		seen[e.DN] = true
	}
	if seen["cn=user9,dc=example,dc=test"] {
		t.Fatal("snapshot leaked post-start addition")
	}
	// Unknown cookie and abandon.
	if _, _, _, code := dir.SearchPaged("dc=example,dc=test", 2, filter,
		nil, 2, []byte("bogus")); code != ResultOperationsError {
		t.Fatalf("bogus cookie code %d", code)
	}
	_, cookie, _, _ = dir.SearchPaged("dc=example,dc=test", 2, filter, nil, 2, nil)
	if _, next, _, code := dir.SearchPaged("dc=example,dc=test", 2, filter,
		nil, 0, cookie); code != ResultSuccess || len(next) != 0 {
		t.Fatalf("abandon code=%d next=%q", code, next)
	}
	if _, _, _, code := dir.SearchPaged("dc=example,dc=test", 2, filter,
		nil, 2, cookie); code != ResultOperationsError {
		t.Fatal("abandoned cookie still valid")
	}
}

func TestPagedResultsOverTCP(t *testing.T) {
	dir := extDirectory()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, r := dialLDAP(t, ln)
	filter := &Filter{Tag: FilterEquality, Attribute: "objectClass", Value: "person"}
	var cookie []byte
	var dns []string
	for page := 0; ; page++ {
		if page > 5 {
			t.Fatal("paging did not terminate")
		}
		req, err := EncodeSearchRequestWithControls(int64(page+1),
			"dc=example,dc=test", 2, filter, []string{"cn"},
			[]Control{(&PagedResults{Size: 2, Cookie: cookie}).Control(true)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		for {
			m := readMsg(t, r)
			if m.Op == TagSearchResultEntry {
				dns = append(dns, m.EntryDN)
				continue
			}
			if m.Op != TagSearchResultDone || m.ResultCode != ResultSuccess {
				t.Fatalf("done op=%#x code=%d", m.Op, m.ResultCode)
			}
			resp, present, err := FindPagedResults(m.Controls)
			if !present || err != nil {
				t.Fatalf("response control present=%v err=%v", present, err)
			}
			if resp.Size != 5 {
				t.Fatalf("estimated total %d want 5", resp.Size)
			}
			cookie = resp.Cookie
			break
		}
		if len(cookie) == 0 {
			break
		}
	}
	if len(dns) != 5 {
		t.Fatalf("paged entries %v", dns)
	}
	// Unknown critical control refused with 12.
	req, _ := EncodeSearchRequestWithControls(99, "dc=example,dc=test", 2,
		filter, nil, []Control{{Type: "1.2.3.999", Critical: true}})
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(t, r); m.ResultCode != ResultUnavailableCriticalExtension {
		t.Fatalf("critical control code %d", m.ResultCode)
	}
}

func TestDirectorySubscribeEvents(t *testing.T) {
	dir := extDirectory()
	events, cancel := dir.Subscribe(8)
	defer cancel()
	dir.Add("cn=new,dc=example,dc=test",
		map[string][]string{"objectClass": {"person"}, "cn": {"new"}})
	dir.Modify("cn=new,dc=example,dc=test",
		[]ModifyChange{{Operation: ModifyReplace, Type: "cn", Values: []string{"renamed"}}})
	dir.Delete("cn=new,dc=example,dc=test")
	// Failed writes emit nothing.
	dir.Add("cn=user0,dc=example,dc=test", nil)
	var types []int64
	var numbers []int64
	for i := 0; i < 3; i++ {
		select {
		case ev := <-events:
			types = append(types, ev.Type)
			numbers = append(numbers, ev.ChangeNumber)
			if ev.Type == ChangeDelete && ev.Entry.Attrs["cn"][0] != "renamed" {
				t.Fatalf("delete pre-image %+v", ev.Entry)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing change event")
		}
	}
	if fmt.Sprint(types) != "[1 4 2]" {
		t.Fatalf("event types %v", types)
	}
	if !(numbers[0] < numbers[1] && numbers[1] < numbers[2]) {
		t.Fatalf("change numbers %v", numbers)
	}
	select {
	case ev := <-events:
		t.Fatalf("unexpected extra event %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPersistentSearchOverTCP(t *testing.T) {
	dir := extDirectory()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, r := dialLDAP(t, ln)
	ps := &PersistentSearch{ChangeTypes: ChangeAdd | ChangeModify | ChangeDelete,
		ChangesOnly: false, ReturnECs: true}
	req, err := EncodeSearchRequestWithControls(7, "dc=example,dc=test", 2,
		&Filter{Tag: FilterEquality, Attribute: "objectClass", Value: "person"},
		nil, []Control{ps.Control(true)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	// Initial set: 5 entries, no ECN controls, no Done.
	for i := 0; i < 5; i++ {
		m := readMsg(t, r)
		if m.Op != TagSearchResultEntry || len(m.Controls) != 0 {
			t.Fatalf("initial entry op=%#x controls=%v", m.Op, m.Controls)
		}
	}
	// A change streams in with an ECN control.
	dir.Add("cn=late,dc=example,dc=test",
		map[string][]string{"objectClass": {"person"}, "cn": {"late"}})
	m := readMsg(t, r)
	if m.EntryDN != "cn=late,dc=example,dc=test" {
		t.Fatalf("notification DN %q", m.EntryDN)
	}
	ecn, present, err := FindEntryChangeNotification(m.Controls)
	if !present || err != nil || ecn.ChangeType != ChangeAdd || !ecn.HasChangeNumber {
		t.Fatalf("ecn %+v present=%v err=%v", ecn, present, err)
	}
	// Non-matching change (filter) is not delivered; the next matching
	// one is. Delete carries the pre-image.
	dir.Add("cn=group1,dc=example,dc=test",
		map[string][]string{"objectClass": {"group"}})
	dir.Delete("cn=late,dc=example,dc=test")
	m = readMsg(t, r)
	ecn, _, _ = FindEntryChangeNotification(m.Controls)
	if ecn.ChangeType != ChangeDelete || m.EntryAttrs["cn"][0] != "late" {
		t.Fatalf("delete notification ecn=%+v attrs=%v", ecn, m.EntryAttrs)
	}
	c.Close()
}

func TestReferralHandlingOverTCP(t *testing.T) {
	dir := extDirectory()
	opts := &Options{Directory: dir, Referrals: []ReferralRule{
		{BaseDN: "dc=other,dc=test",
			URLs: []string{"ldap://other.example/dc=other,dc=test"}},
		{BaseDN: "ou=remote,dc=example,dc=test",
			URLs: []string{"ldap://remote.example/ou=remote,dc=example,dc=test"}},
	}}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, r := dialLDAP(t, ln)
	presence := &Filter{Tag: FilterPresent, Attribute: "objectClass"}

	// Search into the referred naming context: reference + done.
	req, _ := EncodeSearchRequest(1, "cn=x,dc=other,dc=test", 2, presence, nil)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	m := readMsg(t, r)
	if m.Op != TagSearchResultReference || len(m.ReferralURLs) != 1 ||
		!strings.Contains(m.ReferralURLs[0], "other.example") {
		t.Fatalf("reference %+v", m)
	}
	if m = readMsg(t, r); m.Op != TagSearchResultDone || m.ResultCode != ResultSuccess {
		t.Fatalf("done after reference %+v", m)
	}

	// Subtree search crossing a referral: local entries, then reference.
	req, _ = EncodeSearchRequest(2, "dc=example,dc=test", 2, presence, nil)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	entries, refs := 0, 0
	for {
		m = readMsg(t, r)
		switch m.Op {
		case TagSearchResultEntry:
			entries++
		case TagSearchResultReference:
			refs++
			if !strings.Contains(m.ReferralURLs[0], "remote.example") {
				t.Fatalf("crossing reference %v", m.ReferralURLs)
			}
		case TagSearchResultDone:
			goto done
		}
	}
done:
	if entries != 6 || refs != 1 {
		t.Fatalf("entries=%d refs=%d", entries, refs)
	}

	// Referral in an LDAPResult round-trips through Decode.
	raw := EncodeResultResponseReferral(3, TagSearchResultDone, ResultReferral,
		"dc=other,dc=test", "", []string{"ldap://other.example/dc=other,dc=test"})
	m, err = Decode(raw)
	if err != nil || m.ResultCode != ResultReferral ||
		m.MatchedDN != "dc=other,dc=test" || len(m.ReferralURLs) != 1 {
		t.Fatalf("result referral %+v err=%v", m, err)
	}
}

func TestLDAPURLAndChaseReferrals(t *testing.T) {
	u, err := ParseLDAPURL(
		"ldaps://dir.example:636/dc=example,dc=test?cn,mail?sub?(objectClass=person)")
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "ldaps" || u.Host != "dir.example:636" ||
		u.DN != "dc=example,dc=test" || u.Scope != 2 ||
		len(u.Attributes) != 2 || u.Filter != "(objectClass=person)" {
		t.Fatalf("url %+v", u)
	}
	if _, err := ParseLDAPURL("http://x/dc=y"); err == nil {
		t.Fatal("http URL accepted")
	}
	// Chase with a loop back to the start: visited set terminates it.
	graph := map[string][]string{
		"ldap://a/dc=x": {"ldap://b/dc=x"},
		"ldap://b/dc=x": {"ldap://a/dc=x", "ldap://c/dc=x"},
		"ldap://c/dc=x": {},
	}
	entries, err := ChaseReferrals([]string{"ldap://a/dc=x"}, 10,
		func(url string) ([]Entry, []string, error) {
			return []Entry{{DN: "cn=from-" + url[7:8]}}, graph[url], nil
		})
	if err != nil || len(entries) != 3 {
		t.Fatalf("chase entries=%v err=%v", entries, err)
	}
	// Hop limit.
	if _, err := ChaseReferrals([]string{"ldap://a/dc=x"}, 1,
		func(url string) ([]Entry, []string, error) {
			return nil, graph[url], nil
		}); err == nil {
		t.Fatal("hop limit not enforced")
	}
}
