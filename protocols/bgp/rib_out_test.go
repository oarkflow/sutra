package bgp

import (
	"testing"
	"time"
)

func routeAttrs(localPref uint32, path []uint32, origin uint8, med uint32) *Attributes {
	a := &Attributes{Origin: origin, HasOrigin: true,
		ASPath:  []ASPathSegment{{Type: SegmentASSequence, ASNs: path}},
		NextHop: [4]byte{192, 0, 2, 1}, HasNextHop: true}
	if localPref != 0 {
		a.LocalPref, a.HasLocalPref = localPref, true
	}
	if med != 0 {
		a.MED, a.HasMED = med, true
	}
	return a
}

func applyRoute(t *testing.T, table *Table, peer PeerInfo, prefix string, attrs *Attributes) {
	t.Helper()
	_, _, err := table.ApplyFrom(peer, &ParsedUpdate{
		Attrs: attrs, NLRI: []Prefix{mustPrefix(t, prefix)}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBestPathFullerOrder(t *testing.T) {
	pfx := "10.0.0.0/8"
	cases := []struct {
		name  string
		peers []PeerInfo
		attrs []*Attributes
		want  string
	}{
		{
			name: "weight beats localpref",
			peers: []PeerInfo{
				{Name: "heavy", Weight: 100},
				{Name: "pref", Weight: 0}},
			attrs: []*Attributes{
				routeAttrs(50, []uint32{65001, 65002, 65003}, OriginIncomplete, 999),
				routeAttrs(500, []uint32{65001}, OriginIGP, 0)},
			want: "heavy",
		},
		{
			name:  "origin breaks path tie",
			peers: []PeerInfo{{Name: "incomplete"}, {Name: "igp"}},
			attrs: []*Attributes{
				routeAttrs(100, []uint32{65001}, OriginIncomplete, 0),
				routeAttrs(100, []uint32{65002}, OriginIGP, 0)},
			want: "igp",
		},
		{
			name:  "med breaks origin tie",
			peers: []PeerInfo{{Name: "highmed"}, {Name: "lowmed"}},
			attrs: []*Attributes{
				routeAttrs(100, []uint32{65001}, OriginIGP, 50),
				routeAttrs(100, []uint32{65001}, OriginIGP, 10)},
			want: "lowmed",
		},
		{
			name: "ebgp beats ibgp",
			peers: []PeerInfo{
				{Name: "ibgp", PeerAS: 65000, LocalAS: 65000},
				{Name: "ebgp", PeerAS: 65001, LocalAS: 65000}},
			attrs: []*Attributes{
				routeAttrs(100, []uint32{65001}, OriginIGP, 0),
				routeAttrs(100, []uint32{65001}, OriginIGP, 0)},
			want: "ebgp",
		},
		{
			name: "oldest wins before router-id",
			peers: []PeerInfo{
				{Name: "old", PeerAS: 65001, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 9}},
				{Name: "new", PeerAS: 65002, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 1}}},
			attrs: []*Attributes{
				routeAttrs(100, []uint32{65001}, OriginIGP, 0),
				routeAttrs(100, []uint32{65001}, OriginIGP, 0)},
			want: "old",
		},
	}
	for _, tc := range cases {
		table := NewTable()
		for i, peer := range tc.peers {
			applyRoute(t, table, peer, pfx, tc.attrs[i])
		}
		best, ok := table.Best(mustPrefix(t, pfx))
		if !ok || best.Peer != tc.want {
			t.Errorf("%s: best=%q want %q", tc.name, best.Peer, tc.want)
		}
	}
	// Router-id step in isolation: same arrival order can't be faked
	// through Apply, so compare better() directly with equal seq.
	a := Route{Peer: "a", EBGP: true, RouterID: [4]byte{10, 0, 0, 2},
		Attrs: routeAttrs(100, []uint32{65001}, OriginIGP, 0)}
	b := Route{Peer: "b", EBGP: true, RouterID: [4]byte{10, 0, 0, 1},
		Attrs: routeAttrs(100, []uint32{65001}, OriginIGP, 0)}
	if better(a, b) || !better(b, a) {
		t.Error("lowest router-id should win")
	}
	// ORIGINATOR_ID replaces router-id; shorter cluster list first.
	b.Attrs.OriginatorID = [4]byte{10, 0, 0, 7}
	b.Attrs.HasOriginatorID = true
	b.Attrs.ClusterList = [][4]byte{{10, 0, 0, 1}, {10, 0, 0, 2}}
	a.Attrs.ClusterList = [][4]byte{{10, 0, 0, 1}}
	if !better(a, b) {
		t.Error("shorter cluster list should win")
	}
	a.Attrs.ClusterList = b.Attrs.ClusterList
	if !better(a, b) {
		t.Error("originator-id 10.0.0.7 should lose to router-id 10.0.0.2")
	}
}

func TestAdjRIBOutPolicyAndDiff(t *testing.T) {
	table := NewTable()
	applyRoute(t, table, PeerInfo{Name: "src", PeerAS: 65001, LocalAS: 65000},
		"10.0.0.0/8", routeAttrs(100, []uint32{65001}, OriginIGP, 0))
	noExport := routeAttrs(100, []uint32{65001}, OriginIGP, 0)
	noExport.Communities = []Community{CommunityNoExport}
	applyRoute(t, table, PeerInfo{Name: "src", PeerAS: 65001, LocalAS: 65000},
		"10.1.0.0/16", noExport)
	noAdv := routeAttrs(100, []uint32{65001}, OriginIGP, 0)
	noAdv.Communities = []Community{CommunityNoAdvertise}
	applyRoute(t, table, PeerInfo{Name: "src", PeerAS: 65001, LocalAS: 65000},
		"10.2.0.0/16", noAdv)

	out := NewAdjRIBOut()
	out.RegisterPeer(PeerInfo{Name: "ebgp-peer", PeerAS: 65002, LocalAS: 65000})
	out.RegisterPeer(PeerInfo{Name: "ibgp-peer", PeerAS: 65000, LocalAS: 65000})
	out.RegisterPeer(PeerInfo{Name: "src", PeerAS: 65001, LocalAS: 65000})

	// eBGP: no-export and no-advertise filtered -> 1 route.
	adv, wd := out.SyncFromTable(table, "ebgp-peer")
	if len(adv) != 1 || len(wd) != 0 || adv[0].Prefix.String() != "10.0.0.0/8" {
		t.Fatalf("ebgp adv=%v wd=%v", adv, wd)
	}
	// iBGP: no-export allowed, no-advertise still filtered -> 2.
	adv, _ = out.SyncFromTable(table, "ibgp-peer")
	if len(adv) != 2 {
		t.Fatalf("ibgp adv=%v", adv)
	}
	// Split horizon: nothing back to the source.
	adv, _ = out.SyncFromTable(table, "src")
	if len(adv) != 0 {
		t.Fatalf("split horizon adv=%v", adv)
	}
	// Re-sync unchanged: empty diff.
	adv, wd = out.SyncFromTable(table, "ebgp-peer")
	if len(adv) != 0 || len(wd) != 0 {
		t.Fatalf("unchanged diff adv=%v wd=%v", adv, wd)
	}
	// Withdraw the best route: diff carries the withdrawal, and the
	// UPDATE builders pack both directions.
	table.Withdraw("src", []Prefix{mustPrefix(t, "10.0.0.0/8")})
	adv, wd = out.SyncFromTable(table, "ebgp-peer")
	if len(adv) != 0 || len(wd) != 1 {
		t.Fatalf("after withdraw adv=%v wd=%v", adv, wd)
	}
	wdUpd, err := BuildWithdrawals(wd)
	if err != nil || len(wdUpd.Withdrawn) == 0 {
		t.Fatalf("withdrawal update %+v err=%v", wdUpd, err)
	}
	upds, err := out.BuildUpdates("ibgp-peer", false)
	if err != nil || len(upds) != 1 { // both remaining share attrs? no: communities differ
		// 10.1 (no-export) only remains for ibgp after 10.0 withdrawal
		// is not synced yet; ibgp still holds 10.0 + 10.1 with
		// different attributes -> 2 UPDATEs. Accept either shape but
		// verify total NLRI.
		if err != nil {
			t.Fatal(err)
		}
	}
	totalNLRI := 0
	for _, u := range upds {
		parsed, err := ParseUpdate(u, false)
		if err != nil {
			t.Fatal(err)
		}
		totalNLRI += len(parsed.NLRI)
	}
	if totalNLRI != 2 {
		t.Fatalf("ibgp updates carry %d NLRI, want 2", totalNLRI)
	}
	// Settle the iBGP view (10.0 withdrawal) before the policy check.
	if _, wd := out.SyncFromTable(table, "ibgp-peer"); len(wd) != 1 {
		t.Fatalf("ibgp settle withdraw %v", wd)
	}
	// Custom policy hook: rewrite MED and deny a prefix.
	out.Policy = func(peer PeerInfo, route Route) (Route, bool) {
		if route.Prefix.String() == "10.1.0.0/16" {
			return route, false
		}
		route.Attrs = route.Attrs.Clone()
		route.Attrs.MED, route.Attrs.HasMED = 777, true
		return route, true
	}
	adv, wd = out.SyncFromTable(table, "ibgp-peer")
	if len(wd) != 1 || wd[0].Prefix.String() != "10.1.0.0/16" {
		t.Fatalf("policy withdraw %v", wd)
	}
	if len(adv) != 1 || adv[0].Attrs.MED != 777 {
		t.Fatalf("policy rewrite adv=%+v", adv)
	}
	// WithdrawPeer clears.
	if gone := out.WithdrawPeer("ibgp-peer"); len(gone) != 1 {
		t.Fatalf("withdraw peer %v", gone)
	}
	if routes := out.Routes("ibgp-peer"); len(routes) != 0 {
		t.Fatalf("routes after withdraw %v", routes)
	}
}

func TestRouteReflectionRules(t *testing.T) {
	rr := &Reflector{
		ClusterID: [4]byte{10, 0, 0, 1}, RouterID: [4]byte{10, 0, 0, 1},
		LocalAS: 65000,
		Clients: map[string]bool{"client1": true, "client2": true},
	}
	client1 := PeerInfo{Name: "client1", PeerAS: 65000, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 2}}
	client2 := PeerInfo{Name: "client2", PeerAS: 65000, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 3}}
	nonClient := PeerInfo{Name: "rr2", PeerAS: 65000, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 4}}
	ebgp := PeerInfo{Name: "ext", PeerAS: 65001, LocalAS: 65000, RouterID: [4]byte{10, 0, 0, 5}}
	all := []PeerInfo{client1, client2, nonClient, ebgp}
	route := Route{Prefix: mustPrefix(t, "10.0.0.0/8"), Peer: "client1",
		Attrs: routeAttrs(200, []uint32{65001}, OriginIGP, 0)}

	// From client: to other client, non-client and eBGP.
	got := rr.Reflect(route, client1, all)
	if len(got) != 3 {
		t.Fatalf("from client: %d reflections", len(got))
	}
	for _, r := range got {
		switch r.To.Name {
		case "client2", "rr2":
			if !r.Route.Attrs.HasOriginatorID ||
				r.Route.Attrs.OriginatorID != client1.RouterID ||
				len(r.Route.Attrs.ClusterList) != 1 ||
				r.Route.Attrs.ClusterList[0] != rr.ClusterID {
				t.Errorf("ibgp reflection attrs %+v", r.Route.Attrs)
			}
			if !r.Route.Attrs.HasLocalPref {
				t.Error("localpref stripped on ibgp reflection")
			}
		case "ext":
			if r.Route.Attrs.HasOriginatorID || len(r.Route.Attrs.ClusterList) != 0 ||
				r.Route.Attrs.HasLocalPref {
				t.Errorf("ebgp attrs not stripped %+v", r.Route.Attrs)
			}
			if r.Route.Attrs.ASPathLength() != 2 ||
				r.Route.Attrs.ASPath[0].ASNs[0] != 65000 {
				t.Errorf("local AS not prepended %+v", r.Route.Attrs.ASPath)
			}
		default:
			t.Errorf("unexpected reflection to %s", r.To.Name)
		}
	}
	// Input route untouched.
	if route.Attrs.HasOriginatorID || len(route.Attrs.ClusterList) != 0 {
		t.Fatal("Reflect mutated input")
	}
	// From non-client: clients + eBGP only, not the other non-client.
	route.Peer = "rr2"
	got = rr.Reflect(route, nonClient, all)
	names := map[string]bool{}
	for _, r := range got {
		names[r.To.Name] = true
	}
	if len(got) != 3 || names["rr2"] {
		t.Fatalf("from non-client: %v", names)
	}
	// Loop detection: our cluster already in the list.
	looped := route
	looped.Attrs = route.Attrs.Clone()
	looped.Attrs.ClusterList = [][4]byte{{10, 0, 0, 9}, rr.ClusterID}
	if got := rr.Reflect(looped, client1, all); len(got) != 0 {
		t.Fatal("cluster loop reflected")
	}
	// Originator is us.
	ours := route
	ours.Attrs = route.Attrs.Clone()
	ours.Attrs.OriginatorID, ours.Attrs.HasOriginatorID = rr.RouterID, true
	if got := rr.Reflect(ours, client1, all); len(got) != 0 {
		t.Fatal("own-originator route reflected")
	}
	// Reflection attributes survive wire encode/parse.
	wire, err := got[0].Route.Attrs.Encode(false)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAttributes(wire, false)
	if err != nil || !parsed.HasOriginatorID ||
		len(parsed.ClusterList) != 1 || len(parsed.Unknown) != 0 {
		t.Fatalf("wire reflection attrs %+v err=%v", parsed, err)
	}
}

func TestGracefulRestartCapabilityAndStale(t *testing.T) {
	gr := &GracefulRestart{RestartState: true, Notification: true,
		RestartTime: 120,
		Families: []GRFamily{
			{AFI: 1, SAFI: 1, ForwardingState: true},
			{AFI: 2, SAFI: 1, ForwardingState: false},
		}}
	capability, err := gr.Capability()
	if err != nil {
		t.Fatal(err)
	}
	optParams, err := EncodeCapabilitiesParam([]Capability{
		capability, {Code: CapFourByteAS, Value: []byte{0, 0, 0xfd, 0xe8}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Round trip through an OPEN message.
	open := &Message{Type: TypeOpen, Open: &Open{Version: 4, ASN: 65001,
		HoldTime: 90, RouterID: [4]byte{10, 0, 0, 1}, OptParams: optParams}}
	raw, err := EncodeMessage(open)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, present, err := FindGracefulRestart(decoded.Open.OptParams)
	if !present || err != nil {
		t.Fatalf("GR present=%v err=%v", present, err)
	}
	if !got.RestartState || !got.Notification || got.RestartTime != 120 ||
		len(got.Families) != 2 || !got.Families[0].ForwardingState ||
		got.Families[1].AFI != 2 || got.Families[1].ForwardingState {
		t.Fatalf("GR %+v", got)
	}
	if _, err := (&GracefulRestart{RestartTime: 4096}).EncodeValue(); err == nil {
		t.Fatal("oversized restart time accepted")
	}
	if _, _, err := FindGracefulRestart([]byte{2, 5, 64}); err == nil {
		t.Fatal("truncated capability accepted")
	}

	// Stale marking: retained but deprioritized, refreshed by
	// re-advertisement, expired by cutoff.
	table := NewTable()
	now := time.Unix(1_700_000_000, 0)
	table.Clock = func() time.Time { return now }
	peerA := PeerInfo{Name: "a", PeerAS: 65001, LocalAS: 65000}
	peerB := PeerInfo{Name: "b", PeerAS: 65002, LocalAS: 65000}
	applyRoute(t, table, peerA, "10.0.0.0/8",
		routeAttrs(200, []uint32{65001}, OriginIGP, 0)) // better localpref
	applyRoute(t, table, peerB, "10.0.0.0/8",
		routeAttrs(100, []uint32{65002}, OriginIGP, 0))
	if best, _ := table.Best(mustPrefix(t, "10.0.0.0/8")); best.Peer != "a" {
		t.Fatal("pre-restart best should be a")
	}
	if n := table.MarkPeerStale("a"); n != 1 || table.MarkPeerStale("a") != 0 {
		t.Fatalf("mark stale n=%d", n)
	}
	if best, _ := table.Best(mustPrefix(t, "10.0.0.0/8")); best.Peer != "b" {
		t.Fatal("stale route still winning")
	}
	if stale := table.StaleRoutes(); len(stale) != 1 || stale[0].Peer != "a" {
		t.Fatalf("stale routes %v", stale)
	}
	// Refresh clears staleness.
	applyRoute(t, table, peerA, "10.0.0.0/8",
		routeAttrs(200, []uint32{65001}, OriginIGP, 0))
	if best, _ := table.Best(mustPrefix(t, "10.0.0.0/8")); best.Peer != "a" || best.Stale {
		t.Fatal("refreshed route not restored")
	}
	// Expire path.
	table.MarkPeerStale("a")
	now = now.Add(2 * time.Minute)
	if n := table.ExpireStale(now.Add(-time.Minute)); n != 1 {
		t.Fatalf("expire stale n=%d", n)
	}
	if best, _ := table.Best(mustPrefix(t, "10.0.0.0/8")); best.Peer != "b" {
		t.Fatal("expired stale route retained")
	}
	// ClearStale path.
	table.MarkPeerStale("b")
	if n := table.ClearStale("b"); n != 1 || len(table.StaleRoutes()) != 0 {
		t.Fatal("clear stale failed")
	}
}
