package bgp

import (
	"net"
	"testing"
	"time"
)

func mustPrefix(t *testing.T, s string) Prefix {
	t.Helper()
	p, err := ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrefixCodec(t *testing.T) {
	in := []Prefix{mustPrefix(t, "0.0.0.0/0"), mustPrefix(t, "10.0.0.0/8"),
		mustPrefix(t, "192.168.1.128/25"), mustPrefix(t, "203.0.113.7/32"),
		mustPrefix(t, "172.16.0.0/12")}
	b, err := EncodePrefixes(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodePrefixes(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("prefixes %v want %v", out, in)
	}
	for i := range in {
		if out[i] != in[i] {
			t.Fatalf("prefix %d = %v want %v", i, out[i], in[i])
		}
	}
	if got := mustPrefix(t, "10.1.2.3/8").String(); got != "10.0.0.0/8" {
		t.Fatalf("masked string = %s", got)
	}
	if !mustPrefix(t, "10.0.0.0/8").Contains([4]byte{10, 9, 9, 9}) {
		t.Fatal("contains failed")
	}
	if _, err := DecodePrefixes([]byte{33, 1, 2, 3, 4, 5}); err == nil {
		t.Fatal("length 33 accepted")
	}
	if _, err := DecodePrefixes([]byte{24, 10, 0}); err == nil {
		t.Fatal("truncated prefix accepted")
	}
	if _, err := ParsePrefix("999.0.0.0/8"); err == nil {
		t.Fatal("bad address accepted")
	}
}

func sampleAttrs() *Attributes {
	return &Attributes{
		Origin: OriginIGP, HasOrigin: true,
		ASPath: []ASPathSegment{
			{Type: SegmentASSequence, ASNs: []uint32{65001, 65002}},
			{Type: SegmentASSet, ASNs: []uint32{65003, 65004, 65005}},
		},
		NextHop: [4]byte{192, 0, 2, 1}, HasNextHop: true,
		MED: 50, HasMED: true,
		LocalPref: 200, HasLocalPref: true,
		Communities: []Community{65001<<16 | 100, CommunityNoExport},
		Unknown:     []PathAttr{{Flags: FlagOptional | FlagTransitive, Code: AttrLargeCommunity, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}}},
	}
}

func TestAttributesRoundTrip(t *testing.T) {
	for _, fourByte := range []bool{false, true} {
		raw, err := sampleAttrs().Encode(fourByte)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseAttributes(raw, fourByte)
		if err != nil {
			t.Fatal(err)
		}
		if !got.HasOrigin || got.Origin != OriginIGP || !got.HasNextHop ||
			got.NextHop != [4]byte{192, 0, 2, 1} || got.MED != 50 || got.LocalPref != 200 {
			t.Fatalf("fourByte=%v attrs mismatch %+v", fourByte, got)
		}
		if got.ASPathLength() != 3 { // 2 sequence + set counts 1
			t.Fatalf("as path length = %d", got.ASPathLength())
		}
		if len(got.Communities) != 2 || !got.HasCommunity(CommunityNoExport) ||
			got.Communities[0].String() != "65001:100" {
			t.Fatalf("communities = %v", got.Communities)
		}
		if len(got.Unknown) != 1 || got.Unknown[0].Code != AttrLargeCommunity {
			t.Fatalf("unknown not preserved: %+v", got.Unknown)
		}
		// Re-encode is byte-stable.
		raw2, err := got.Encode(fourByte)
		if err != nil || string(raw2) != string(raw) {
			t.Fatalf("re-encode differs err=%v", err)
		}
	}
	// 4-byte ASN rejected in 2-byte mode, accepted in 4-byte mode.
	big := &Attributes{ASPath: []ASPathSegment{{Type: SegmentASSequence, ASNs: []uint32{131072}}}}
	if _, err := big.Encode(false); err == nil {
		t.Fatal("oversize ASN encoded as 2-byte")
	}
	raw, err := big.Encode(true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseAttributes(raw, true)
	if err != nil || got.ASPath[0].ASNs[0] != 131072 {
		t.Fatalf("as4 parse %+v err=%v", got, err)
	}
	// Malformed values.
	if _, err := ParseAttributes([]byte{0x40, AttrOrigin, 1, 9}, false); err == nil {
		t.Fatal("bad origin accepted")
	}
	if _, err := ParseAttributes([]byte{0x40, AttrNextHop, 3, 1, 2, 3}, false); err == nil {
		t.Fatal("short next hop accepted")
	}
	if _, err := ParseAttributes([]byte{0xc0, AttrCommunities, 3, 1, 2, 3}, false); err == nil {
		t.Fatal("odd communities accepted")
	}
	dup := []byte{0x40, AttrOrigin, 1, 0, 0x40, AttrOrigin, 1, 0}
	if _, err := ParseAttributes(dup, false); err == nil {
		t.Fatal("duplicate origin accepted")
	}
	if c, err := ParseCommunity("no-export"); err != nil || c != CommunityNoExport {
		t.Fatalf("community name parse %v %v", c, err)
	}
}

func TestUpdateBuildParseAndTable(t *testing.T) {
	table := NewTable()
	upd, err := BuildUpdate(
		[]Prefix{mustPrefix(t, "198.51.100.0/24")},
		sampleAttrs(),
		[]Prefix{mustPrefix(t, "10.0.0.0/8"), mustPrefix(t, "10.1.0.0/16")},
		false)
	if err != nil {
		t.Fatal(err)
	}
	installed, withdrawn, err := table.ApplyRaw("peer-a", upd, false)
	if err != nil || installed != 2 || withdrawn != 0 {
		t.Fatalf("apply installed=%d withdrawn=%d err=%v", installed, withdrawn, err)
	}
	if table.Len() != 2 {
		t.Fatalf("table len %d", table.Len())
	}
	// Second peer, lower local-pref but shorter path: local-pref wins.
	other := sampleAttrs()
	other.LocalPref = 100
	other.ASPath = []ASPathSegment{{Type: SegmentASSequence, ASNs: []uint32{65009}}}
	upd2, _ := BuildUpdate(nil, other, []Prefix{mustPrefix(t, "10.0.0.0/8")}, false)
	if _, _, err := table.ApplyRaw("peer-b", upd2, false); err != nil {
		t.Fatal(err)
	}
	best, ok := table.Best(mustPrefix(t, "10.0.0.0/8"))
	if !ok || best.Peer != "peer-a" {
		t.Fatalf("best = %+v ok=%v", best, ok)
	}
	// Longest-prefix lookup prefers /16.
	route, ok := table.Lookup([4]byte{10, 1, 2, 3})
	if !ok || route.Prefix.String() != "10.1.0.0/16" {
		t.Fatalf("lookup = %+v ok=%v", route, ok)
	}
	// Withdraw peer-a's /8: peer-b becomes best; /16 disappears with peer.
	wd, _ := BuildUpdate([]Prefix{mustPrefix(t, "10.0.0.0/8")}, nil, nil, false)
	if _, withdrawn, err = table.ApplyRaw("peer-a", wd, false); err != nil || withdrawn != 1 {
		t.Fatalf("withdrawn=%d err=%v", withdrawn, err)
	}
	if best, _ = table.Best(mustPrefix(t, "10.0.0.0/8")); best.Peer != "peer-b" {
		t.Fatalf("best after withdraw = %+v", best)
	}
	if n := table.RemovePeer("peer-a"); n != 1 || table.Len() != 1 {
		t.Fatalf("remove peer n=%d len=%d", n, table.Len())
	}
	// NLRI without attributes rejected, table untouched.
	bad, _ := BuildUpdate(nil, nil, []Prefix{mustPrefix(t, "10.2.0.0/16")}, false)
	if _, _, err := table.ApplyRaw("peer-c", bad, false); err == nil {
		t.Fatal("attribute-less NLRI accepted")
	}
	if table.Len() != 1 {
		t.Fatalf("table mutated by bad update, len=%d", table.Len())
	}
}

func TestNotificationCodecAndNames(t *testing.T) {
	msg := NewNotification(NotifyCease, NotifySubCeaseAdminShutdown, []byte("bye"))
	b, err := EncodeMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	n := got.Notification
	if n.Code != NotifyCease || n.Subcode != NotifySubCeaseAdminShutdown || string(n.Data) != "bye" {
		t.Fatalf("notification %+v", n)
	}
	if n.CodeName() != "cease" || n.SubcodeName() != "administrative shutdown" {
		t.Fatalf("names %q / %q", n.CodeName(), n.SubcodeName())
	}
	if s := n.String(); s != "bgp notification 6/2 cease: administrative shutdown" {
		t.Fatalf("string = %q", s)
	}
	unknown := &Notification{Code: 99, Subcode: 7}
	if unknown.CodeName() != "" || unknown.SubcodeName() != "" {
		t.Fatal("unknown code named")
	}
}

func TestServeTableAndNotification(t *testing.T) {
	table := NewTable()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Table: table})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		return c
	}
	// UPDATE before OPEN -> NOTIFICATION FSM error.
	c := dial()
	upd, _ := BuildUpdate(nil, sampleAttrs(), []Prefix{mustPrefix(t, "10.0.0.0/8")}, false)
	if err := WriteMessage(c, &Message{Type: TypeUpdate, Update: upd}); err != nil {
		t.Fatal(err)
	}
	m, err := ReadMessage(c)
	if err != nil || m.Type != TypeNotification || m.Notification.Code != NotifyFSMError {
		t.Fatalf("expected FSM notification, got %+v err=%v", m, err)
	}
	c.Close()

	// Bad OPEN version -> NOTIFICATION open-message/unsupported-version.
	c = dial()
	if err := WriteMessage(c, &Message{Type: TypeOpen, Open: &Open{Version: 3, ASN: 65001}}); err != nil {
		t.Fatal(err)
	}
	m, err = ReadMessage(c)
	if err != nil || m.Type != TypeNotification ||
		m.Notification.Code != NotifyOpenMessage ||
		m.Notification.Subcode != NotifySubUnsupportedVersion {
		t.Fatalf("expected version notification, got %+v err=%v", m, err)
	}
	c.Close()

	// Normal session: UPDATE lands in the table, removed on disconnect.
	c = dial()
	if err := WriteMessage(c, &Message{Type: TypeOpen, Open: &Open{
		Version: 4, ASN: 65001, HoldTime: 90, RouterID: [4]byte{192, 168, 0, 2}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMessage(c); err != nil { // server OPEN
		t.Fatal(err)
	}
	if _, err := ReadMessage(c); err != nil { // KEEPALIVE
		t.Fatal(err)
	}
	if err := WriteMessage(c, &Message{Type: TypeUpdate, Update: upd}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for table.Len() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if table.Len() != 1 {
		t.Fatalf("table len after update = %d", table.Len())
	}
	best, ok := table.Best(mustPrefix(t, "10.0.0.0/8"))
	if !ok || best.Peer != "192.168.0.2" || best.Attrs.LocalPref != 200 {
		t.Fatalf("table best %+v ok=%v", best, ok)
	}
	c.Close()
	deadline = time.Now().Add(2 * time.Second)
	for table.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if table.Len() != 0 {
		t.Fatalf("routes not removed on disconnect, len=%d", table.Len())
	}
}
