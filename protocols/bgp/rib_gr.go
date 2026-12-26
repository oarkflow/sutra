package bgp

// Graceful Restart forwarding state (RFC 4724 §4.2) and End-of-RIB
// marking, on top of the stale-route retention in rib.go and the GR
// capability codec in rib_out.go.
//
// Flow: when a GR-capable peer's session drops, call
// BeginGracefulRestart(peer, forwardingState, restartTime) instead
// of RemovePeer: its routes are marked stale and kept. While the
// peer restarts, ForwardingRoutes is the FIB candidate set: stale
// routes from peers that preserved forwarding state (the capability
// F bit) remain eligible; stale routes without forwarding state are
// excluded so traffic is not black-holed into a peer that dropped
// its forwarding plane. When the peer re-establishes and finishes
// re-advertising, it sends End-of-RIB (an empty UPDATE for IPv4
// unicast); HandleEndOfRIB then deletes the stale routes it did not
// refresh. If the restart timer expires first, ExpireGracefulRestart
// (or ExpireStale with a cutoff) removes them.
//
// Honest limits: IPv4-unicast End-of-RIB only (the MP-BGP
// route-refresh EoR form is not generated, since MP NLRI is not
// interpreted), no LLGR stale-community handling, and timers are
// the caller's (state records the deadline; nothing fires on its
// own).

import "time"

// grPeerState is one peer's graceful-restart state.
type grPeerState struct {
	forwardingState bool
	restartTime     uint16 // seconds from the GR capability
	since           time.Time
	endOfRIB        bool
}

// GRState is a snapshot of a peer's graceful-restart state.
type GRState struct {
	Peer            string
	ForwardingState bool // F bit: peer preserved forwarding
	RestartTime     uint16
	Since           time.Time
	Deadline        time.Time // Since + RestartTime (zero when RestartTime is 0)
	EndOfRIB        bool
}

// BeginGracefulRestart marks peer's routes stale and records its GR
// state (forwardingState is the F bit for IPv4 unicast from the
// peer's GR capability; restartTime its advertised restart time in
// seconds). Returns how many routes were newly marked stale.
func (t *Table) BeginGracefulRestart(peer string, forwardingState bool, restartTime uint16) int {
	n := t.MarkPeerStale(peer)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gr == nil {
		t.gr = map[string]*grPeerState{}
	}
	t.gr[peer] = &grPeerState{forwardingState: forwardingState,
		restartTime: restartTime, since: t.now()}
	return n
}

// GracefulRestartState returns peer's GR state, if a restart is in
// progress (or End-of-RIB was received and not yet cleared by
// ClearGracefulRestart).
func (t *Table) GracefulRestartState(peer string) (GRState, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st, ok := t.gr[peer]
	if !ok {
		return GRState{}, false
	}
	out := GRState{Peer: peer, ForwardingState: st.forwardingState,
		RestartTime: st.restartTime, Since: st.since, EndOfRIB: st.endOfRIB}
	if st.restartTime > 0 {
		out.Deadline = st.since.Add(time.Duration(st.restartTime) * time.Second)
	}
	return out, true
}

// ForwardingRoutes returns the best route per prefix for forwarding
// during graceful restart: like BestRoutes, except stale routes
// from peers whose forwarding state was NOT preserved are excluded
// from candidacy (a non-stale or forwarding-preserved alternative
// wins; a prefix whose only route is such a stale route is absent).
func (t *Table) ForwardingRoutes() []Route {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Route, 0, len(t.routes))
	for _, peers := range t.routes {
		var candidates []Route
		for _, r := range peers {
			if r.Stale {
				if st, ok := t.gr[r.Peer]; ok && !st.forwardingState {
					continue
				}
			}
			candidates = append(candidates, r)
		}
		if len(candidates) > 0 {
			out = append(out, t.bestOf(candidates))
		}
	}
	sortRoutes(out)
	return out
}

// HandleEndOfRIB records End-of-RIB from peer: stale routes the
// peer did not refresh during re-advertisement are deleted (they
// are gone), refreshed routes stay. Returns how many stale routes
// were removed. The GR state is kept, marked EndOfRIB, until
// ClearGracefulRestart.
func (t *Table) HandleEndOfRIB(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for p, peers := range t.routes {
		if r, ok := peers[peer]; ok && r.Stale {
			delete(peers, peer)
			removed++
			if len(peers) == 0 {
				delete(t.routes, p)
			}
		}
	}
	if t.gr == nil {
		t.gr = map[string]*grPeerState{}
	}
	st, ok := t.gr[peer]
	if !ok {
		st = &grPeerState{since: t.now()}
		t.gr[peer] = st
	}
	st.endOfRIB = true
	return removed
}

// ExpireGracefulRestart ends peer's restart without End-of-RIB
// (restart timer expired): its stale routes are removed and the GR
// state cleared. Returns how many routes were removed.
func (t *Table) ExpireGracefulRestart(peer string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for p, peers := range t.routes {
		if r, ok := peers[peer]; ok && r.Stale {
			delete(peers, peer)
			removed++
			if len(peers) == 0 {
				delete(t.routes, p)
			}
		}
	}
	delete(t.gr, peer)
	return removed
}

// ClearGracefulRestart drops peer's GR state without touching
// routes (e.g. after HandleEndOfRIB has been processed).
func (t *Table) ClearGracefulRestart(peer string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.gr, peer)
}

// BuildEndOfRIB returns the IPv4-unicast End-of-RIB marker: an
// UPDATE with no withdrawn routes, no path attributes and no NLRI
// (RFC 4724 §2). Send it after the initial advertisement burst.
func BuildEndOfRIB() *Update {
	return &Update{}
}

// IsEndOfRIB reports whether u is the IPv4-unicast End-of-RIB
// marker (empty UPDATE).
func IsEndOfRIB(u *Update) bool {
	return u != nil && len(u.Withdrawn) == 0 &&
		len(u.PathAttrs) == 0 && len(u.NLRI) == 0
}

// EndOfRIBUpdate is BuildEndOfRIB for Adj-RIB-Out callers: append it
// after BuildUpdates for the initial sync to a GR-capable peer.
func (o *AdjRIBOut) EndOfRIBUpdate() *Update {
	return BuildEndOfRIB()
}
