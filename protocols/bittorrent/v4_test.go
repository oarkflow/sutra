package bittorrent

import (
	"net"
	"testing"
	"time"
)

func TestPEXIPv6RoundTrip(t *testing.T) {
	msg := &PEXMessage{
		Added:       []TrackerPeer{{IP: net.ParseIP("192.0.2.1"), Port: 6881}},
		AddedFlags:  []byte{PEXFlagSeed},
		Dropped:     []TrackerPeer{{IP: net.ParseIP("192.0.2.2"), Port: 6882}},
		Added6:      []TrackerPeer{{IP: net.ParseIP("2001:db8::1"), Port: 6883}, {IP: net.ParseIP("2001:db8::2"), Port: 6884}},
		Added6Flags: []byte{PEXFlagUTP, 0},
		Dropped6:    []TrackerPeer{{IP: net.ParseIP("2001:db8::3"), Port: 6885}},
	}
	frame, err := EncodePEXMessage(3, msg)
	if err != nil {
		t.Fatal(err)
	}
	// Strip peer-wire framing: 4-byte length, id 20, ext id.
	payload := frame[6:]
	got, err := DecodePEXMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Added6) != 2 || got.Added6[0].IP.String() != "2001:db8::1" ||
		got.Added6[0].Port != 6883 || got.Added6[1].Port != 6884 ||
		len(got.Added6Flags) != 2 || got.Added6Flags[0] != PEXFlagUTP ||
		len(got.Dropped6) != 1 || got.Dropped6[0].IP.String() != "2001:db8::3" ||
		len(got.Added) != 1 || len(got.Dropped) != 1 {
		t.Fatalf("pex6 round trip %+v", got)
	}
	// IPv4 peer in Added6 is rejected; flag length mismatch too.
	bad := &PEXMessage{Added6: []TrackerPeer{{IP: net.ParseIP("192.0.2.9"), Port: 1}}}
	if _, err := EncodePEXMessage(3, bad); err == nil {
		t.Fatal("IPv4 in added6 accepted")
	}
	bad2 := &PEXMessage{
		Added6:      []TrackerPeer{{IP: net.ParseIP("2001:db8::1"), Port: 1}},
		Added6Flags: []byte{1, 2},
	}
	if _, err := EncodePEXMessage(3, bad2); err == nil {
		t.Fatal("added6.f length mismatch accepted")
	}
	// IPv4-only message still encodes without added6 keys.
	frame, err = EncodePEXMessage(3, &PEXMessage{Added: msg.Added})
	if err != nil {
		t.Fatal(err)
	}
	got, err = DecodePEXMessage(frame[6:])
	if err != nil || len(got.Added6) != 0 {
		t.Fatalf("v4-only pex %+v %v", got, err)
	}
}

func nodeIDWithBit(bit int, fill byte) [20]byte {
	var id [20]byte
	for i := range id {
		id[i] = fill
	}
	id[19-bit/8] ^= 1 << (uint(bit) % 8)
	return id
}

func TestRoutingTableBucketsEvictionClosest(t *testing.T) {
	var own [20]byte
	rt := NewRoutingTable(own, 2) // small K for eviction tests
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	mk := func(id [20]byte, port uint16) DHTNode {
		return DHTNode{ID: id, IP: net.ParseIP("192.0.2.1"), Port: port}
	}
	// Own ID rejected; bucket index sanity.
	if rt.Insert(mk(own, 1), now) {
		t.Fatal("own id inserted")
	}
	if BucketIndex(own, nodeIDWithBit(159, 0)) != 159 || BucketIndex(own, nodeIDWithBit(0, 0)) != 0 {
		t.Fatal("bucket index wrong")
	}
	// Fill bucket 10 (ids differing from own only at bit 10 + low bits).
	a := nodeIDWithBit(10, 0)
	b := a
	b[19] ^= 0x01
	c := a
	c[19] ^= 0x02
	if BucketIndex(own, a) != 10 || BucketIndex(own, b) != 10 || BucketIndex(own, c) != 10 {
		t.Fatal("test ids not in bucket 10")
	}
	if !rt.Insert(mk(a, 1001), now) || !rt.Insert(mk(b, 1002), now) {
		t.Fatal("initial inserts rejected")
	}
	// Full bucket of live nodes: new node rejected, head is candidate.
	if rt.Insert(mk(c, 1003), now) {
		t.Fatal("insert into full live bucket accepted")
	}
	if cand, ok := rt.EvictionCandidate(c); !ok || cand.ID != a {
		t.Fatalf("eviction candidate %+v %v", cand, ok)
	}
	// Refreshing a moves it to tail; b becomes head.
	if !rt.Insert(mk(a, 2001), now.Add(time.Minute)) {
		t.Fatal("refresh rejected")
	}
	if cand, _ := rt.EvictionCandidate(c); cand.ID != b {
		t.Fatal("refresh did not move a to tail")
	}
	// After head goes stale, c evicts b.
	if !rt.Insert(mk(c, 1003), now.Add(20*time.Minute)) {
		t.Fatal("stale-head eviction rejected")
	}
	if rt.Contains(b) || !rt.Contains(c) || rt.Len() != 2 {
		t.Fatal("eviction result wrong")
	}
	// Failures evict.
	rt.MarkFailure(a)
	rt.MarkFailure(a)
	if !rt.MarkFailure(a) || rt.Contains(a) {
		t.Fatal("failure eviction wrong")
	}
	// Closest: nodes near target first.
	rt2 := NewRoutingTable(own, 8)
	for _, bit := range []int{159, 100, 50, 10, 3} {
		rt2.Insert(mk(nodeIDWithBit(bit, 0), uint16(1000+bit)), now)
	}
	target := nodeIDWithBit(3, 0)
	closest := rt2.Closest(target, 3)
	if len(closest) != 3 || closest[0].ID != target ||
		BucketIndex(target, closest[1].ID) > BucketIndex(target, closest[2].ID) {
		t.Fatalf("closest %+v", closest)
	}
	// Refresh bookkeeping.
	stale := rt2.BucketsNeedingRefresh(now.Add(20*time.Minute), 15*time.Minute)
	if len(stale) == 0 {
		t.Fatal("no buckets needing refresh")
	}
	for _, idx := range []int{0, 7, 63, 159} {
		if got := BucketIndex(own, rt2.RefreshTarget(idx)); got != idx {
			t.Fatalf("refresh target bucket %d, want %d", got, idx)
		}
	}
	rt2.MarkRefreshed(159, now.Add(20*time.Minute))
	for _, idx := range rt2.BucketsNeedingRefresh(now.Add(20*time.Minute), 15*time.Minute) {
		if idx == 159 {
			t.Fatal("refreshed bucket still stale")
		}
	}
}

func TestDHTServerUsesRoutingTable(t *testing.T) {
	var own [20]byte
	srv := NewDHTServer(own, []byte("secret"))
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	srv.Now = func() time.Time { return now }
	// Two senders ping; both land in the routing table.
	for i, bit := range []int{5, 6} {
		q := PingQuery("aa", nodeIDWithBit(bit, 0))
		wire, err := EncodeKRPC(q)
		if err != nil {
			t.Fatal(err)
		}
		src := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 6881 + i}
		if _, err := srv.HandleDatagram(wire, src); err != nil {
			t.Fatal(err)
		}
	}
	if srv.Routing.Len() != 2 {
		t.Fatalf("routing len %d", srv.Routing.Len())
	}
	// find_node for target near bit-5 node returns it first.
	target := nodeIDWithBit(5, 0)
	q := FindNodeQuery("bb", nodeIDWithBit(7, 0), target)
	wire, _ := EncodeKRPC(q)
	respWire, err := srv.HandleDatagram(wire, &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 6883})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := DecodeKRPC(respWire)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := resp.ResponseNodes()
	if err != nil || len(nodes) == 0 || nodes[0].ID != target {
		t.Fatalf("find_node nodes %+v %v", nodes, err)
	}
}
