package bgp

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// PeerInfo describes one BGP peer for best-path selection, export
// policy and route reflection. LocalAS is our AS; the peer is eBGP
// when PeerAS != LocalAS (both non-zero), iBGP when equal, and of
// unknown type when either is zero (treated as iBGP for the
// eBGP-over-iBGP step, matching the old peer-name-only behavior).
type PeerInfo struct {
	Name     string // caller-chosen identity (router-id, address, name)
	PeerAS   uint32
	LocalAS  uint32
	RouterID [4]byte
	Weight   uint32 // local weight applied to routes from this peer
}

// IsEBGP reports whether the peer is in a different AS.
func (p PeerInfo) IsEBGP() bool {
	return p.PeerAS != 0 && p.LocalAS != 0 && p.PeerAS != p.LocalAS
}

// IsIBGP reports whether the peer is in our AS.
func (p PeerInfo) IsIBGP() bool {
	return p.PeerAS != 0 && p.LocalAS != 0 && p.PeerAS == p.LocalAS
}

// Route is one prefix as advertised by one peer. Attrs is shared with
// the ParsedUpdate it came from; treat it as read-only (Clone it to
// modify, as the reflector and export policy do).
type Route struct {
	Prefix Prefix
	Attrs  *Attributes
	Peer   string // caller-chosen peer identity (router-id, address, name)

	// Best-path inputs beyond the wire attributes (set by ApplyFrom).
	Weight     uint32 // local weight, highest wins (Cisco-style step 0)
	PeerAS     uint32
	LocalAS    uint32
	RouterID   [4]byte // advertising peer's router-id
	EBGP       bool    // learned via eBGP
	ReceivedAt time.Time
	// Stale marks a graceful-restart retained route (RFC 4724): kept
	// for forwarding but deprioritized behind any non-stale route
	// until refreshed or expired.
	Stale      bool
	StaleSince time.Time

	receivedSeq uint64 // table-local arrival order, for the age step
}

// Table is an Adj-RIB-In + best-path view: it stores every peer's
// route per prefix and picks a winner with this subset of the
// RFC 4271 §9.1 decision process, in order:
//
//  0. non-stale over stale (graceful-restart retention)
//  1. highest weight (local, per-peer)
//  2. highest LOCAL_PREF (default 100)
//  3. shortest AS_PATH (set = 1 hop)
//  4. lowest ORIGIN (IGP < EGP < INCOMPLETE; missing counts incomplete)
//  5. lowest MED, compared only between routes from the same
//     neighboring AS (first AS of the AS_PATH, else PeerInfo.PeerAS)
//     unless AlwaysCompareMED is set; DeterministicMED groups by
//     neighboring AS first so the result is arrival-order
//     independent. Missing MED counts as 0 unless MissingMEDAsWorst.
//  6. eBGP over iBGP
//  7. shortest CLUSTER_LIST (RFC 4456)
//  8. oldest route (earliest arrival in this table)
//  9. lowest ORIGINATOR_ID, else lowest peer router-id
//
// 10. lowest peer string, as a deterministic final tiebreak
//
// Not implemented: IGP metric to NEXT_HOP, AIGP, confederation steps,
// dampening. Adj-RIB-Out, export policy, route reflection and graceful
// restart live in rib_out.go. Safe for concurrent use.
type Table struct {
	// DeterministicMED groups routes by neighboring AS, picks each
	// group's best (MED compared inside the group), then compares
	// group winners without MED: arrival-order independent
	// (Cisco deterministic-med).
	DeterministicMED bool
	// AlwaysCompareMED compares MED even across neighboring ASes
	// (Cisco always-compare-med). Overrides DeterministicMED.
	AlwaysCompareMED bool
	// MissingMEDAsWorst treats an absent MED as infinity instead of
	// 0 (Cisco bestpath med-confed missing-as-worst analogue).
	MissingMEDAsWorst bool

	mu     sync.RWMutex
	routes map[Prefix]map[string]Route // prefix -> peer -> route
	seq    uint64
	gr     map[string]*grPeerState // graceful-restart state per peer (rib_gr.go)
	// Clock supplies "now" for ReceivedAt/StaleSince; nil = time.Now.
	// Set before use (tests).
	Clock func() time.Time
}

// NewTable returns an empty route table.
func NewTable() *Table {
	return &Table{routes: map[Prefix]map[string]Route{}}
}

// Apply folds one peer UPDATE into the table: withdrawn prefixes drop
// that peer's route, NLRI prefixes install/replace that peer's route
// with the UPDATE's attributes. An UPDATE with NLRI but no attributes
// is rejected (RFC 4271 requires ORIGIN/AS_PATH/NEXT_HOP; this subset
// checks only that attributes are present). Returns the number of
// routes installed and withdrawn (withdrawals of routes the peer never
// sent count as 0).
func (t *Table) Apply(peer string, upd *ParsedUpdate) (installed, withdrawn int, err error) {
	return t.ApplyFrom(PeerInfo{Name: peer}, upd)
}

func (t *Table) now() time.Time {
	if t.Clock != nil {
		return t.Clock()
	}
	return time.Now()
}

// ApplyFrom is Apply with peer metadata (weight, AS numbers, router-id)
// recorded on each installed route for best-path selection. Installing
// a route also clears any stale marking for that prefix/peer.
func (t *Table) ApplyFrom(peerInfo PeerInfo, upd *ParsedUpdate) (installed, withdrawn int, err error) {
	peer := peerInfo.Name
	if upd == nil {
		return 0, 0, fmt.Errorf("%w: nil update", kernel.ErrMalformed)
	}
	if len(upd.NLRI) > 0 && upd.Attrs == nil {
		return 0, 0, fmt.Errorf("%w: UPDATE with NLRI but no path attributes", kernel.ErrMalformed)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range upd.Withdrawn {
		p = p.Masked()
		if peers, ok := t.routes[p]; ok {
			if _, had := peers[peer]; had {
				delete(peers, peer)
				withdrawn++
				if len(peers) == 0 {
					delete(t.routes, p)
				}
			}
		}
	}
	for _, p := range upd.NLRI {
		p = p.Masked()
		peers := t.routes[p]
		if peers == nil {
			peers = map[string]Route{}
			t.routes[p] = peers
		}
		t.seq++
		peers[peer] = Route{Prefix: p, Attrs: upd.Attrs, Peer: peer,
			Weight: peerInfo.Weight, PeerAS: peerInfo.PeerAS,
			LocalAS: peerInfo.LocalAS, RouterID: peerInfo.RouterID,
			EBGP: peerInfo.IsEBGP(), ReceivedAt: t.now(),
			receivedSeq: t.seq}
		installed++
	}
	return installed, withdrawn, nil
}

// ApplyRaw parses a raw UPDATE (see ParseAttributes for fourByteAS) and
// applies it. A parse error leaves the table untouched.
func (t *Table) ApplyRaw(peer string, u *Update, fourByteAS bool) (installed, withdrawn int, err error) {
	parsed, err := ParseUpdate(u, fourByteAS)
	if err != nil {
		return 0, 0, err
	}
	return t.Apply(peer, parsed)
}

// Withdraw removes one peer's routes for the given prefixes and returns
// how many were actually present.
func (t *Table) Withdraw(peer string, prefixes []Prefix) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, p := range prefixes {
		p = p.Masked()
		if peers, ok := t.routes[p]; ok {
			if _, had := peers[peer]; had {
				delete(peers, peer)
				n++
				if len(peers) == 0 {
					delete(t.routes, p)
				}
			}
		}
	}
	return n
}

// RemovePeer drops every route from peer (session teardown) and returns
// how many were removed.
func (t *Table) RemovePeer(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for p, peers := range t.routes {
		if _, had := peers[peer]; had {
			delete(peers, peer)
			n++
			if len(peers) == 0 {
				delete(t.routes, p)
			}
		}
	}
	return n
}

// Best returns the winning route for an exact prefix, if any.
func (t *Table) Best(p Prefix) (Route, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	peers := t.routes[p.Masked()]
	if len(peers) == 0 {
		return Route{}, false
	}
	routes := make([]Route, 0, len(peers))
	for _, r := range peers {
		routes = append(routes, r)
	}
	return t.bestOf(routes), true
}

// Lookup returns the best route whose prefix contains ip, preferring
// the longest matching prefix, then the Best() ordering.
func (t *Table) Lookup(ip [4]byte) (Route, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	bestLen := -1
	var candidates []Route
	for p, peers := range t.routes {
		if !p.Contains(ip) {
			continue
		}
		if int(p.Len) > bestLen {
			bestLen = int(p.Len)
			candidates = candidates[:0]
		}
		if int(p.Len) == bestLen {
			for _, r := range peers {
				candidates = append(candidates, r)
			}
		}
	}
	if len(candidates) == 0 {
		return Route{}, false
	}
	return t.bestOf(candidates), true
}

// Routes returns a snapshot of every stored route (all peers), sorted
// by prefix then peer for deterministic output.
func (t *Table) Routes() []Route {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []Route
	for _, peers := range t.routes {
		for _, r := range peers {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Prefix.Len != b.Prefix.Len {
			return a.Prefix.Len < b.Prefix.Len
		}
		if a.Prefix.IP != b.Prefix.IP {
			return fmt.Sprint(a.Prefix.IP) < fmt.Sprint(b.Prefix.IP)
		}
		return a.Peer < b.Peer
	})
	return out
}

// Len returns the number of distinct prefixes with at least one route.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.routes)
}

// BestRoutes returns the winning route for every prefix, sorted by
// prefix. This is the candidate set Adj-RIB-Out syncs from.
func (t *Table) BestRoutes() []Route {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Route, 0, len(t.routes))
	for _, peers := range t.routes {
		if len(peers) == 0 {
			continue
		}
		routes := make([]Route, 0, len(peers))
		for _, r := range peers {
			routes = append(routes, r)
		}
		out = append(out, t.bestOf(routes))
	}
	sortRoutes(out)
	return out
}

func sortRoutes(routes []Route) {
	sort.Slice(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.Prefix.Len != b.Prefix.Len {
			return a.Prefix.Len < b.Prefix.Len
		}
		if a.Prefix.IP != b.Prefix.IP {
			return bytes.Compare(a.Prefix.IP[:], b.Prefix.IP[:]) < 0
		}
		return a.Peer < b.Peer
	})
}

// MarkPeerStale marks every route from peer stale (graceful restart:
// the peer restarted and its routes are retained pending refresh,
// RFC 4724 §4.2) instead of removing them. Returns how many routes
// were newly marked.
func (t *Table) MarkPeerStale(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, peers := range t.routes {
		if r, ok := peers[peer]; ok && !r.Stale {
			r.Stale = true
			r.StaleSince = t.now()
			peers[peer] = r
			n++
		}
	}
	return n
}

// ClearStale unmarks the peer's stale routes (end-of-RIB received:
// the peer finished re-advertising; routes it did not refresh should
// be withdrawn by the caller or expired). Returns how many cleared.
func (t *Table) ClearStale(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, peers := range t.routes {
		if r, ok := peers[peer]; ok && r.Stale {
			r.Stale = false
			r.StaleSince = time.Time{}
			peers[peer] = r
			n++
		}
	}
	return n
}

// ExpireStale removes stale routes marked before cutoff (the restart
// timer expiring) and returns how many were removed.
func (t *Table) ExpireStale(cutoff time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for p, peers := range t.routes {
		for peer, r := range peers {
			if r.Stale && r.StaleSince.Before(cutoff) {
				delete(peers, peer)
				n++
			}
		}
		if len(peers) == 0 {
			delete(t.routes, p)
		}
	}
	return n
}

// StaleRoutes returns the currently stale routes, sorted.
func (t *Table) StaleRoutes() []Route {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []Route
	for _, peers := range t.routes {
		for _, r := range peers {
			if r.Stale {
				out = append(out, r)
			}
		}
	}
	sortRoutes(out)
	return out
}

// neighborAS is the neighboring AS for MED comparison: the first AS
// of the AS_PATH when the first segment is a sequence, else the
// peer's AS (0 when unknown; unknown neighbors group together, which
// preserves MED comparison for routes applied without peer metadata).
func neighborAS(r Route) uint32 {
	if r.Attrs != nil && len(r.Attrs.ASPath) > 0 {
		seg := r.Attrs.ASPath[0]
		if seg.Type == SegmentASSequence && len(seg.ASNs) > 0 {
			return seg.ASNs[0]
		}
	}
	return r.PeerAS
}

// bestOf picks the winning route among candidates for one prefix
// under the table's MED options. Caller holds at least t.mu.RLock
// (options are read, routes are copies).
func (t *Table) bestOf(routes []Route) Route {
	if len(routes) == 1 {
		return routes[0]
	}
	if t.AlwaysCompareMED {
		best := routes[0]
		for _, r := range routes[1:] {
			if betterMED(r, best, true, t.MissingMEDAsWorst) {
				best = r
			}
		}
		return best
	}
	if t.DeterministicMED {
		groups := map[uint32][]Route{}
		var order []uint32
		for _, r := range routes {
			nas := neighborAS(r)
			if _, ok := groups[nas]; !ok {
				order = append(order, nas)
			}
			groups[nas] = append(groups[nas], r)
		}
		sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
		var best Route
		first := true
		for _, nas := range order {
			group := groups[nas]
			winner := group[0]
			for _, r := range group[1:] {
				if betterMED(r, winner, true, t.MissingMEDAsWorst) {
					winner = r
				}
			}
			if first || betterMED(winner, best, false, t.MissingMEDAsWorst) {
				best, first = winner, false
			}
		}
		return best
	}
	// Default (RFC 4271 pairwise): fold in arrival order, comparing
	// MED only when both routes share a neighboring AS. This is
	// order-dependent by design, as in real BGP without
	// deterministic-med.
	ordered := append([]Route(nil), routes...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].receivedSeq < ordered[j].receivedSeq
	})
	best := ordered[0]
	for _, r := range ordered[1:] {
		compareMED := neighborAS(r) == neighborAS(best)
		if betterMED(r, best, compareMED, t.MissingMEDAsWorst) {
			best = r
		}
	}
	return best
}

// better reports whether route a beats b under the decision process
// documented on Table, with MED always compared and missing MED = 0.
// Table.bestOf is the MED-option-aware entry point.
func better(a, b Route) bool {
	return betterMED(a, b, true, false)
}

func betterMED(a, b Route, compareMED, missingMEDAsWorst bool) bool {
	if a.Stale != b.Stale {
		return !a.Stale
	}
	if a.Weight != b.Weight {
		return a.Weight > b.Weight
	}
	if la, lb := a.Attrs.EffectiveLocalPref(), b.Attrs.EffectiveLocalPref(); la != lb {
		return la > lb
	}
	if pa, pb := a.Attrs.ASPathLength(), b.Attrs.ASPathLength(); pa != pb {
		return pa < pb
	}
	if oa, ob := originOf(a.Attrs), originOf(b.Attrs); oa != ob {
		return oa < ob
	}
	if compareMED {
		if ma, mb := medValue(a.Attrs, missingMEDAsWorst),
			medValue(b.Attrs, missingMEDAsWorst); ma != mb {
			return ma < mb
		}
	}
	if a.EBGP != b.EBGP {
		return a.EBGP
	}
	if ca, cb := clusterLen(a.Attrs), clusterLen(b.Attrs); ca != cb {
		return ca < cb
	}
	if a.receivedSeq != 0 && b.receivedSeq != 0 && a.receivedSeq != b.receivedSeq {
		return a.receivedSeq < b.receivedSeq // oldest wins
	}
	if ia, ib := routerIDOf(a), routerIDOf(b); ia != ib {
		if ia == ([4]byte{}) {
			return false // unknown id loses to a known one
		}
		if ib == ([4]byte{}) {
			return true
		}
		return bytes.Compare(ia[:], ib[:]) < 0
	}
	return a.Peer < b.Peer
}

func originOf(a *Attributes) uint8 {
	if a == nil || !a.HasOrigin {
		return OriginIncomplete
	}
	return a.Origin
}

func clusterLen(a *Attributes) int {
	if a == nil {
		return 0
	}
	return len(a.ClusterList)
}

// routerIDOf is the ORIGINATOR_ID when present (RFC 4456: it replaces
// the router-id in best-path selection), else the peer router-id.
func routerIDOf(r Route) [4]byte {
	if r.Attrs != nil && r.Attrs.HasOriginatorID {
		return r.Attrs.OriginatorID
	}
	return r.RouterID
}

func medOf(a *Attributes) uint32 {
	return medValue(a, false)
}

func medValue(a *Attributes, missingAsWorst bool) uint32 {
	if a == nil || !a.HasMED {
		if missingAsWorst {
			return ^uint32(0)
		}
		return 0
	}
	return a.MED
}
