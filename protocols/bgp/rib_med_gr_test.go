package bgp

import (
	"testing"
	"time"
)

func medAttrs(path []uint32, med uint32, cluster int) *Attributes {
	a := routeAttrs(100, path, OriginIGP, med)
	for i := 0; i < cluster; i++ {
		a.ClusterList = append(a.ClusterList, [4]byte{10, 0, 0, byte(i + 1)})
	}
	return a
}

func TestMEDNeighborScoped(t *testing.T) {
	pfx := "10.0.0.0/8"
	build := func(table *Table) {
		// Older route via AS 65001 with terrible MED; newer via
		// AS 65002 with MED 1. Cross-AS MED must not decide.
		applyRoute(t, table, PeerInfo{Name: "as1", PeerAS: 65001, LocalAS: 65000},
			pfx, medAttrs([]uint32{65001}, 500, 0))
		applyRoute(t, table, PeerInfo{Name: "as2", PeerAS: 65002, LocalAS: 65000},
			pfx, medAttrs([]uint32{65002}, 1, 0))
	}
	table := NewTable()
	build(table)
	best, ok := table.Best(mustPrefix(t, pfx))
	if !ok || best.Peer != "as1" {
		t.Fatalf("neighbor-scoped MED: best %q (MED compared across ASes?)", best.Peer)
	}
	// always-compare-med: MED 1 wins across ASes.
	table = NewTable()
	table.AlwaysCompareMED = true
	build(table)
	if best, _ := table.Best(mustPrefix(t, pfx)); best.Peer != "as2" {
		t.Fatalf("always-compare-med: best %q", best.Peer)
	}
	// Same neighboring AS: MED decides (also covered by existing
	// tests, asserted here with PeerAS set).
	table = NewTable()
	applyRoute(t, table, PeerInfo{Name: "hi", PeerAS: 65001, LocalAS: 65000},
		pfx, medAttrs([]uint32{65001}, 50, 0))
	applyRoute(t, table, PeerInfo{Name: "lo", PeerAS: 65001, LocalAS: 65000},
		pfx, medAttrs([]uint32{65001}, 10, 0))
	if best, _ := table.Best(mustPrefix(t, pfx)); best.Peer != "lo" {
		t.Fatalf("same-AS MED: best %q", best.Peer)
	}
	// Missing MED: 0 by default, worst with MissingMEDAsWorst.
	for _, worst := range []bool{false, true} {
		table = NewTable()
		table.MissingMEDAsWorst = worst
		applyRoute(t, table, PeerInfo{Name: "nomed", PeerAS: 65001, LocalAS: 65000},
			pfx, medAttrs([]uint32{65001}, 0, 0))
		applyRoute(t, table, PeerInfo{Name: "med999", PeerAS: 65001, LocalAS: 65000},
			pfx, medAttrs([]uint32{65001}, 999, 0))
		want := "nomed"
		if worst {
			want = "med999"
		}
		if best, _ := table.Best(mustPrefix(t, pfx)); best.Peer != want {
			t.Fatalf("missing-as-worst=%v: best %q want %q", worst, best.Peer, want)
		}
	}
}

func TestDeterministicMED(t *testing.T) {
	// A1: AS65001 MED10 cluster2; A2: AS65001 MED20 cluster0;
	// B: AS65002 MED15 cluster1. Arrival A2, B, A1.
	// Pairwise: A2 beats B (cluster), A1 beats A2 (same-AS MED) -> A1.
	// Deterministic: AS65001 group winner A1 (MED), then A1 vs B
	// without MED -> B (shorter cluster list).
	// Always-compare: lowest MED overall -> A1.
	pfx := "10.0.0.0/8"
	build := func(table *Table) {
		applyRoute(t, table, PeerInfo{Name: "a2", PeerAS: 65001, LocalAS: 65000},
			pfx, medAttrs([]uint32{65001}, 20, 0))
		applyRoute(t, table, PeerInfo{Name: "b", PeerAS: 65002, LocalAS: 65000},
			pfx, medAttrs([]uint32{65002}, 15, 1))
		applyRoute(t, table, PeerInfo{Name: "a1", PeerAS: 65001, LocalAS: 65000},
			pfx, medAttrs([]uint32{65001}, 10, 2))
	}
	for _, tc := range []struct {
		name  string
		setup func(*Table)
		want  string
	}{
		{"pairwise default", func(*Table) {}, "a1"},
		{"deterministic", func(t *Table) { t.DeterministicMED = true }, "b"},
		{"always-compare", func(t *Table) { t.AlwaysCompareMED = true }, "a1"},
	} {
		table := NewTable()
		tc.setup(table)
		build(table)
		if best, _ := table.Best(mustPrefix(t, pfx)); best.Peer != tc.want {
			t.Fatalf("%s: best %q want %q", tc.name, best.Peer, tc.want)
		}
		// Lookup and BestRoutes agree with Best.
		if got, ok := table.Lookup([4]byte{10, 1, 2, 3}); !ok || got.Peer != tc.want {
			t.Fatalf("%s: lookup %q", tc.name, got.Peer)
		}
		if routes := table.BestRoutes(); len(routes) != 1 || routes[0].Peer != tc.want {
			t.Fatalf("%s: bestRoutes %+v", tc.name, routes)
		}
	}
}

func TestGracefulRestartForwardingAndEndOfRIB(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	table := NewTable()
	table.Clock = func() time.Time { return now }
	peer := PeerInfo{Name: "peer1", PeerAS: 65001, LocalAS: 65000}
	applyRoute(t, table, peer, "10.0.0.0/8", medAttrs([]uint32{65001}, 10, 0))
	applyRoute(t, table, peer, "172.16.0.0/12", medAttrs([]uint32{65001}, 10, 0))
	// A second peer also reaches 10/8 (non-stale alternative).
	applyRoute(t, table, PeerInfo{Name: "peer2", PeerAS: 65002, LocalAS: 65000},
		"10.0.0.0/8", medAttrs([]uint32{65002}, 10, 0))

	// Peer1 restarts WITHOUT forwarding state: its stale-only
	// prefix leaves the forwarding set; 10/8 forwards via peer2.
	if n := table.BeginGracefulRestart("peer1", false, 120); n != 2 {
		t.Fatalf("marked stale %d", n)
	}
	if st, ok := table.GracefulRestartState("peer1"); !ok ||
		st.ForwardingState || !st.Deadline.Equal(now.Add(120*time.Second)) {
		t.Fatalf("GR state %+v ok=%v", st, ok)
	}
	fwd := table.ForwardingRoutes()
	if len(fwd) != 1 || fwd[0].Peer != "peer2" {
		t.Fatalf("forwarding without F bit: %+v", fwd)
	}
	// Routes are retained in the table meanwhile.
	if table.Len() != 2 || len(table.StaleRoutes()) != 2 {
		t.Fatalf("retained prefixes %d stale %d", table.Len(), len(table.StaleRoutes()))
	}

	// Peer1 re-establishes, refreshes only 10/8, sends End-of-RIB:
	// the unrefreshed 172.16/12 stale route is deleted.
	applyRoute(t, table, peer, "10.0.0.0/8", medAttrs([]uint32{65001}, 10, 0))
	if !IsEndOfRIB(BuildEndOfRIB()) {
		t.Fatal("empty UPDATE not recognized as End-of-RIB")
	}
	if removed := table.HandleEndOfRIB("peer1"); removed != 1 {
		t.Fatalf("EoR removed %d", removed)
	}
	if _, ok := table.Best(mustPrefix(t, "172.16.0.0/12")); ok {
		t.Fatal("unrefreshed stale route survived End-of-RIB")
	}
	if st, _ := table.GracefulRestartState("peer1"); !st.EndOfRIB {
		t.Fatalf("EoR not marked: %+v", st)
	}
	table.ClearGracefulRestart("peer1")
	if _, ok := table.GracefulRestartState("peer1"); ok {
		t.Fatal("GR state not cleared")
	}

	// With forwarding state preserved, stale routes stay in the
	// forwarding set; expiry removes them.
	table2 := NewTable()
	table2.Clock = func() time.Time { return now }
	applyRoute(t, table2, peer, "10.0.0.0/8", medAttrs([]uint32{65001}, 10, 0))
	table2.BeginGracefulRestart("peer1", true, 60)
	if fwd := table2.ForwardingRoutes(); len(fwd) != 1 || !fwd[0].Stale {
		t.Fatalf("forwarding with F bit: %+v", fwd)
	}
	if removed := table2.ExpireGracefulRestart("peer1"); removed != 1 {
		t.Fatalf("expire removed %d", removed)
	}
	if table2.Len() != 0 {
		t.Fatal("stale route survived GR expiry")
	}
	if _, ok := table2.GracefulRestartState("peer1"); ok {
		t.Fatal("GR state survived expiry")
	}
	// Non-empty UPDATE is not End-of-RIB.
	upd, err := BuildUpdate(nil, medAttrs([]uint32{65001}, 10, 0),
		[]Prefix{mustPrefix(t, "10.0.0.0/8")}, false)
	if err != nil {
		t.Fatal(err)
	}
	if IsEndOfRIB(upd) {
		t.Fatal("NLRI UPDATE mistaken for End-of-RIB")
	}
	if !IsEndOfRIB(NewAdjRIBOut().EndOfRIBUpdate()) {
		t.Fatal("AdjRIBOut End-of-RIB")
	}
}
