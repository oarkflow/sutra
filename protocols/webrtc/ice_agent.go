package webrtc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// ICE agent subset (RFC 8445 + RFC 7675 consent freshness).
//
// Implemented: host candidate gathering from the socket address (plus
// interface enumeration for wildcard UDP sockets), server-reflexive
// gathering via a STUN binding request, candidate-pair formation and
// priority ordering, connectivity checks with MESSAGE-INTEGRITY and
// ICE-CONTROLLING/ICE-CONTROLLED tie-breakers including 487 role
// conflict handling, peer-reflexive candidate learning, regular and
// aggressive nomination, trickle remote candidates, consent-freshness
// checks with expiry, and RFC 7983 demultiplexing of STUN / DTLS /
// RTP(SRTP) on the one socket.
//
// Not implemented: TURN/relay candidates, TCP candidates, mDNS host
// candidates, ICE restart, checklist pacing/freezing (checks run in
// parallel, bounded by the pair count), retransmission backoff
// doubling (fixed interval), and full RFC 7675 state machinery
// (consent expiry reports "disconnected" and keeps checking so the
// pair can recover; it never escalates to "failed" on its own).

// ICE connection states (subset of the W3C RTCIceConnectionState).
const (
	ICEStateNew          = "new"
	ICEStateChecking     = "checking"
	ICEStateConnected    = "connected"
	ICEStateCompleted    = "completed"
	ICEStateDisconnected = "disconnected"
	ICEStateFailed       = "failed"
	ICEStateClosed       = "closed"
)

// Candidate pair states.
const (
	PairWaiting    = "waiting"
	PairInProgress = "in-progress"
	PairSucceeded  = "succeeded"
	PairFailed     = "failed"
	PairNominated  = "nominated"
)

// Nomination modes.
const (
	NominationRegular    = "regular"    // nominate best succeeded pair once checks resolve
	NominationAggressive = "aggressive" // USE-CANDIDATE on every check
)

// ICEAgentConfig configures an ICEAgent. Zero values get defaults.
type ICEAgentConfig struct {
	// Controlling is the initial role (offerer: true). Role conflict
	// resolution may flip it.
	Controlling bool
	// LocalCredentials; generated when empty.
	LocalCredentials Credentials
	// STUNServer, when set, is queried for a server-reflexive
	// candidate during Gather.
	STUNServer net.Addr
	// Nomination: NominationRegular (default) or NominationAggressive.
	Nomination string
	// CheckInterval is the connectivity-check retransmit interval
	// (default 500ms). CheckAttempts bounds retransmits per pair
	// (default 7, ~3.5s at the default interval).
	CheckInterval time.Duration
	CheckAttempts int
	// ConsentInterval is the consent-freshness check period after
	// nomination (default 5s; negative disables consent checks).
	// ConsentTimeout is how long without a consent response (or an
	// inbound check) before the state drops to "disconnected"
	// (default 30s).
	ConsentInterval time.Duration
	ConsentTimeout  time.Duration

	OnStateChange     func(state string)
	OnLocalCandidate  func(c *Candidate) // trickle: each gathered candidate
	OnGatheringDone   func()
	OnSelectedPair    func(p *CandidatePair)
	OnConsentExpired  func()
	OnConsentRestored func()
}

// CandidatePair is one local/remote candidate combination.
type CandidatePair struct {
	Local    *Candidate
	Remote   *Candidate
	Priority uint64
	State    string

	remoteAddr net.Addr
	nominated  bool
}

func (p *CandidatePair) String() string {
	return fmt.Sprintf("%s:%d/%s <-> %s:%d/%s prio=%d %s",
		p.Local.Address, p.Local.Port, p.Local.Type,
		p.Remote.Address, p.Remote.Port, p.Remote.Type, p.Priority, p.State)
}

// ICEAgent runs ICE over one PacketConn (UDP socket or MemPacketConn).
// It owns the conn: Close closes it.
type ICEAgent struct {
	conn net.PacketConn
	cfg  ICEAgentConfig

	mu            sync.Mutex
	localCreds    Credentials
	remoteCreds   Credentials
	haveRemote    bool
	controlling   bool
	tieBreaker    uint64
	state         string
	localCands    []*Candidate
	remoteCands   []*Candidate
	pairs         []*CandidatePair
	selected      *CandidatePair
	pending       map[[12]byte]chan []byte
	started       bool
	gathered      bool
	nominating    bool
	nominateTries int
	lastConsentOK time.Time
	consentLost   bool

	dtlsQueue  *queuePacketConn
	mediaQueue *queuePacketConn

	done      chan struct{}
	closeOnce sync.Once
	connected chan struct{}
	connOnce  sync.Once
}

// NewICEAgent creates an agent over conn. Call Gather, then
// SetRemoteCredentials + AddRemoteCandidate (trickle) in any order;
// checks start once both remote credentials and at least one pair
// exist.
func NewICEAgent(conn net.PacketConn, cfg ICEAgentConfig) (*ICEAgent, error) {
	if conn == nil {
		return nil, errors.New("webrtc: ICE agent needs a PacketConn")
	}
	if cfg.Nomination == "" {
		cfg.Nomination = NominationRegular
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = 500 * time.Millisecond
	}
	if cfg.CheckAttempts <= 0 {
		cfg.CheckAttempts = 7
	}
	if cfg.ConsentInterval == 0 {
		cfg.ConsentInterval = 5 * time.Second
	}
	if cfg.ConsentTimeout <= 0 {
		cfg.ConsentTimeout = 30 * time.Second
	}
	creds := cfg.LocalCredentials
	if creds.Ufrag == "" || creds.Pwd == "" {
		var err error
		if creds, err = GenerateCredentials(); err != nil {
			return nil, err
		}
	}
	var tb [8]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil, err
	}
	a := &ICEAgent{
		conn: conn, cfg: cfg, localCreds: creds,
		controlling: cfg.Controlling,
		tieBreaker:  binary.BigEndian.Uint64(tb[:]),
		state:       ICEStateNew,
		pending:     map[[12]byte]chan []byte{},
		done:        make(chan struct{}),
		connected:   make(chan struct{}),
	}
	a.dtlsQueue = newQueuePacketConn(conn.LocalAddr(), a.selectedAddr, a.Send)
	a.mediaQueue = newQueuePacketConn(conn.LocalAddr(), a.selectedAddr, a.Send)
	return a, nil
}

// LocalCredentials returns the agent's ufrag/pwd for SDP.
func (a *ICEAgent) LocalCredentials() Credentials { return a.localCreds }

// State returns the current ICE connection state.
func (a *ICEAgent) State() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

// Controlling reports the current role (may flip on role conflict).
func (a *ICEAgent) Controlling() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.controlling
}

// SetControlling sets the ICE role. Call before checks start
// (PeerConnection does: offerer controlling, answerer controlled);
// pair priorities of already-formed pairs are not recomputed.
func (a *ICEAgent) SetControlling(controlling bool) {
	a.mu.Lock()
	a.controlling = controlling
	a.mu.Unlock()
}

// LocalCandidates returns gathered candidates (after Gather).
func (a *ICEAgent) LocalCandidates() []*Candidate {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*Candidate(nil), a.localCands...)
}

// Pairs returns a snapshot of candidate pairs in priority order.
func (a *ICEAgent) Pairs() []*CandidatePair {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*CandidatePair(nil), a.pairs...)
}

// SelectedPair returns the nominated pair, or nil.
func (a *ICEAgent) SelectedPair() *CandidatePair {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.selected
}

func (a *ICEAgent) selectedAddr() net.Addr {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selected == nil {
		return nil
	}
	return a.selected.remoteAddr
}

// DTLSConn is the virtual PacketConn carrying demultiplexed DTLS
// datagrams; hand it to dtls.Client/Server. Writes go to the
// selected pair (and fail before nomination).
func (a *ICEAgent) DTLSConn() net.PacketConn { return a.dtlsQueue }

// MediaConn is the virtual PacketConn carrying demultiplexed
// RTP/RTCP (SRTP/SRTCP) datagrams.
func (a *ICEAgent) MediaConn() net.PacketConn { return a.mediaQueue }

// Send writes one datagram (DTLS or SRTP) to the selected peer.
func (a *ICEAgent) Send(p []byte) error {
	a.mu.Lock()
	sel := a.selected
	a.mu.Unlock()
	if sel == nil {
		return errors.New("webrtc: ICE not connected (no nominated pair)")
	}
	_, err := a.conn.WriteTo(p, sel.remoteAddr)
	return err
}

// WaitConnected blocks until a pair is nominated or ctx expires.
func (a *ICEAgent) WaitConnected(ctx context.Context) error {
	select {
	case <-a.connected:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-a.done:
		return errors.New("webrtc: ICE agent closed")
	}
}

// Gather collects host candidates and, when a STUN server is
// configured, one server-reflexive candidate. It also starts the
// demultiplexing read loop. Safe to call once; later calls return
// the already-gathered candidates.
func (a *ICEAgent) Gather(ctx context.Context) ([]*Candidate, error) {
	a.mu.Lock()
	if a.gathered {
		c := append([]*Candidate(nil), a.localCands...)
		a.mu.Unlock()
		return c, nil
	}
	a.gathered = true
	a.mu.Unlock()

	a.startReadLoop()

	var cands []*Candidate
	seen := map[string]bool{}
	add := func(c *Candidate) {
		key := fmt.Sprintf("%s:%d/%s", c.Address, c.Port, c.Type)
		if seen[key] {
			return
		}
		seen[key] = true
		cands = append(cands, c)
	}
	ip, port, ok := splitIPPort(a.conn.LocalAddr())
	if ok && !ip.IsUnspecified() {
		add(hostCandidate(ip, port, len(cands)+1))
	} else if ok {
		// Wildcard UDP socket: enumerate interface addresses.
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, ia := range addrs {
				if ipnet, ok := ia.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
					add(hostCandidate(ipnet.IP, port, len(cands)+1))
				}
			}
		}
		if len(cands) == 0 {
			add(hostCandidate(net.IPv4(127, 0, 0, 1), port, 1))
		}
	}
	if a.cfg.STUNServer != nil {
		if srflx, err := a.gatherSrflx(ctx, cands); err == nil && srflx != nil {
			add(srflx)
		}
		// A failed STUN query is not fatal: host candidates may
		// still connect (RFC 8445 gathering is best-effort).
	}

	a.mu.Lock()
	a.localCands = append(a.localCands, cands...)
	remotes := append([]*Candidate(nil), a.remoteCands...)
	a.mu.Unlock()
	for _, c := range cands {
		if a.cfg.OnLocalCandidate != nil {
			a.cfg.OnLocalCandidate(c)
		}
	}
	for _, rc := range remotes {
		a.formPairs(rc)
	}
	a.maybeStartChecks()
	if a.cfg.OnGatheringDone != nil {
		a.cfg.OnGatheringDone()
	}
	return cands, nil
}

func hostCandidate(ip net.IP, port, foundation int) *Candidate {
	return &Candidate{
		Foundation: fmt.Sprintf("%d", foundation), Component: 1,
		Transport: "udp", Priority: ComputePriority("host", 65535, 1),
		Address: ip.String(), Port: port, Type: "host",
	}
}

// gatherSrflx sends one STUN binding request (no credentials, RFC
// 8489) to the configured server and turns XOR-MAPPED-ADDRESS into a
// srflx candidate.
func (a *ICEAgent) gatherSrflx(ctx context.Context, hosts []*Candidate) (*Candidate, error) {
	req, err := NewBindingRequest()
	if err != nil {
		return nil, err
	}
	respCh := make(chan []byte, 1)
	a.mu.Lock()
	a.pending[req.TransactionID] = respCh
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.pending, req.TransactionID)
		a.mu.Unlock()
	}()
	if _, err := a.conn.WriteTo(req.Encode(), a.cfg.STUNServer); err != nil {
		return nil, err
	}
	timeout := a.cfg.CheckInterval * time.Duration(a.cfg.CheckAttempts)
	select {
	case raw := <-respCh:
		m, err := ParseMessage(raw)
		if err != nil || m.Type != BindingSuccess {
			return nil, fmt.Errorf("webrtc: STUN binding failed: %v", err)
		}
		ip, port, err := m.XORMappedAddress()
		if err != nil {
			return nil, err
		}
		c := &Candidate{
			Foundation: fmt.Sprintf("%d", len(hosts)+1), Component: 1,
			Transport: "udp", Priority: ComputePriority("srflx", 65535, 1),
			Address: ip.String(), Port: port, Type: "srflx",
		}
		if len(hosts) > 0 {
			c.RelatedAddress = hosts[0].Address
			c.RelatedPort = hosts[0].Port
		}
		return c, nil
	case <-time.After(timeout):
		return nil, errors.New("webrtc: STUN binding timed out")
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-a.done:
		return nil, errors.New("webrtc: ICE agent closed")
	}
}

// SetRemoteCredentials records the peer's ufrag/pwd from SDP and
// starts checks for any pairs already formed.
func (a *ICEAgent) SetRemoteCredentials(creds Credentials) {
	a.mu.Lock()
	a.remoteCreds = creds
	a.haveRemote = true
	a.mu.Unlock()
	a.maybeStartChecks()
}

// AddRemoteCandidate is the trickle entry point: it forms pairs with
// every local candidate and starts checks immediately when remote
// credentials are known. Duplicate candidates are ignored.
func (a *ICEAgent) AddRemoteCandidate(c *Candidate) error {
	if c == nil {
		return errors.New("webrtc: nil candidate")
	}
	if c.Transport != "" && c.Transport != "udp" {
		return fmt.Errorf("webrtc: unsupported candidate transport %q (udp only)", c.Transport)
	}
	a.mu.Lock()
	for _, rc := range a.remoteCands {
		if rc.Address == c.Address && rc.Port == c.Port && rc.Type == c.Type {
			a.mu.Unlock()
			return nil
		}
	}
	a.remoteCands = append(a.remoteCands, c)
	a.mu.Unlock()
	a.formPairs(c)
	a.maybeStartChecks()
	return nil
}

func (a *ICEAgent) addrFor(c *Candidate) net.Addr {
	s := net.JoinHostPort(c.Address, fmt.Sprintf("%d", c.Port))
	switch a.conn.LocalAddr().(type) {
	case *net.UDPAddr:
		if ip := net.ParseIP(c.Address); ip != nil {
			return &net.UDPAddr{IP: ip, Port: c.Port}
		}
	case *MemAddr:
		if ma, err := ParseMemAddr(s); err == nil {
			return ma
		}
	}
	return &MemAddr{s}
}

func (a *ICEAgent) formPairs(rc *Candidate) {
	a.mu.Lock()
	var fresh []*CandidatePair
	for _, lc := range a.localCands {
		exists := false
		for _, p := range a.pairs {
			if p.Local == lc && p.Remote == rc {
				exists = true
			}
		}
		if exists {
			continue
		}
		p := &CandidatePair{Local: lc, Remote: rc, State: PairWaiting,
			remoteAddr: a.addrFor(rc)}
		p.Priority = a.pairPriorityLocked(lc, rc)
		a.pairs = append(a.pairs, p)
		fresh = append(fresh, p)
	}
	sort.SliceStable(a.pairs, func(i, j int) bool {
		return a.pairs[i].Priority > a.pairs[j].Priority
	})
	a.mu.Unlock()
	_ = fresh
}

func (a *ICEAgent) pairPriorityLocked(lc, rc *Candidate) uint64 {
	if a.controlling {
		return PairPriority(lc.Priority, rc.Priority)
	}
	return PairPriority(rc.Priority, lc.Priority)
}

func (a *ICEAgent) maybeStartChecks() {
	a.mu.Lock()
	if !a.haveRemote || a.state == ICEStateClosed || a.state == ICEStateFailed {
		a.mu.Unlock()
		return
	}
	var todo []*CandidatePair
	for _, p := range a.pairs {
		if p.State == PairWaiting {
			p.State = PairInProgress
			todo = append(todo, p)
		}
	}
	if len(todo) > 0 && a.selected == nil {
		a.setStateLocked(ICEStateChecking)
	}
	a.mu.Unlock()
	for _, p := range todo {
		go a.runCheck(p, a.cfg.Nomination == NominationAggressive && a.Controlling())
	}
}

func (a *ICEAgent) setStateLocked(s string) {
	if a.state == s {
		return
	}
	a.state = s
	if a.cfg.OnStateChange != nil {
		cb := a.cfg.OnStateChange
		go cb(s) // never call user code under the lock / on read loop
	}
}

// runCheck performs connectivity checks on one pair until a valid
// response arrives or attempts run out. nominate=true adds
// USE-CANDIDATE (aggressive nomination or the regular-nomination
// re-check).
func (a *ICEAgent) runCheck(p *CandidatePair, nominate bool) {
	for attempt := 0; attempt < a.cfg.CheckAttempts; attempt++ {
		select {
		case <-a.done:
			return
		default:
		}
		a.mu.Lock()
		local, remote, controlling := a.localCreds, a.remoteCreds, a.controlling
		a.mu.Unlock()
		// PRIORITY: priority the peer should assign our prflx candidate.
		prio := ComputePriority("prflx", 65535, 1)
		raw, req, err := BuildConnectivityCheck(local, remote, prio,
			controlling, a.tieBreaker, nominate && controlling)
		if err != nil {
			continue
		}
		respCh := make(chan []byte, 1)
		a.mu.Lock()
		a.pending[req.TransactionID] = respCh
		a.mu.Unlock()
		_, werr := a.conn.WriteTo(raw, p.remoteAddr)
		var resp []byte
		if werr == nil {
			select {
			case resp = <-respCh:
			case <-time.After(a.cfg.CheckInterval):
			case <-a.done:
			}
		}
		a.mu.Lock()
		delete(a.pending, req.TransactionID)
		a.mu.Unlock()
		if resp == nil {
			continue
		}
		if code, isErr := bindingErrorCode(resp); isErr {
			if code == 487 { // role conflict: flip and retry now
				a.mu.Lock()
				// Only flip if we still hold the role this check
				// was sent with; an inbound check may already have
				// flipped us, making this 487 stale.
				if a.controlling == controlling {
					a.controlling = !a.controlling
				}
				a.mu.Unlock()
				attempt-- // don't burn an attempt on role flip
				if attempt < -3 {
					break
				}
				continue
			}
			continue
		}
		if _, _, err := ValidateBindingResponse(resp, req, remote); err != nil {
			continue // unauthenticated / mismatched response: ignore
		}
		a.onPairSucceeded(p, nominate && controlling)
		return
	}
	a.mu.Lock()
	if p.State == PairInProgress {
		p.State = PairFailed
	}
	allFailed := a.selected == nil && len(a.pairs) > 0
	for _, q := range a.pairs {
		if q.State != PairFailed {
			allFailed = false
		}
	}
	if allFailed {
		a.setStateLocked(ICEStateFailed)
	}
	a.mu.Unlock()
	a.maybeNominateRegular()
}

func bindingErrorCode(raw []byte) (int, bool) {
	m, err := ParseMessage(raw)
	if err != nil || m.Type != BindingError {
		return 0, false
	}
	v, ok := m.Get(AttrErrorCode)
	if !ok || len(v) < 4 {
		return 0, true
	}
	return int(v[2])*100 + int(v[3]), true
}

func (a *ICEAgent) onPairSucceeded(p *CandidatePair, nominated bool) {
	a.mu.Lock()
	if p.State != PairNominated {
		p.State = PairSucceeded
	}
	a.lastConsentOK = time.Now()
	shouldSelect := nominated && a.selected == nil
	a.mu.Unlock()
	if shouldSelect {
		a.selectPair(p)
		return
	}
	a.maybeNominateRegular()
}

// maybeNominateRegular implements regular nomination: once every
// pair has resolved (succeeded or failed) the controlling agent
// re-checks the best succeeded pair with USE-CANDIDATE.
func (a *ICEAgent) maybeNominateRegular() {
	a.mu.Lock()
	if !a.controlling || a.selected != nil || a.nominating ||
		a.cfg.Nomination != NominationRegular {
		a.mu.Unlock()
		return
	}
	var best *CandidatePair
	for _, p := range a.pairs { // priority order
		if p.State == PairWaiting || p.State == PairInProgress {
			a.mu.Unlock()
			return // checks still running
		}
		if p.State == PairSucceeded && best == nil {
			best = p
		}
	}
	if best == nil {
		a.mu.Unlock()
		return
	}
	if a.nominateTries >= 3 {
		a.mu.Unlock()
		return
	}
	a.nominating = true
	a.nominateTries++
	a.mu.Unlock()
	go func() {
		a.runCheck(best, true)
		a.mu.Lock()
		a.nominating = false
		a.mu.Unlock()
		a.maybeNominateRegular() // bounded retry if nomination check failed
	}()
}

func (a *ICEAgent) selectPair(p *CandidatePair) {
	a.mu.Lock()
	if a.selected != nil {
		a.mu.Unlock()
		return
	}
	a.selected = p
	p.State = PairNominated
	p.nominated = true
	a.lastConsentOK = time.Now()
	a.consentLost = false
	a.setStateLocked(ICEStateConnected)
	cb := a.cfg.OnSelectedPair
	a.mu.Unlock()
	a.connOnce.Do(func() { close(a.connected) })
	if cb != nil {
		go cb(p)
	}
	if a.cfg.ConsentInterval > 0 {
		go a.consentLoop(p)
	}
}

// consentLoop sends periodic consent checks on the selected pair and
// reports expiry/restoration (RFC 7675 subset).
func (a *ICEAgent) consentLoop(p *CandidatePair) {
	ticker := time.NewTicker(a.cfg.ConsentInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case <-ticker.C:
		}
		a.mu.Lock()
		local, remote, controlling := a.localCreds, a.remoteCreds, a.controlling
		stale := time.Since(a.lastConsentOK) > a.cfg.ConsentTimeout
		lost := a.consentLost
		if stale && !lost {
			a.consentLost = true
			a.setStateLocked(ICEStateDisconnected)
		}
		a.mu.Unlock()
		if stale && !lost && a.cfg.OnConsentExpired != nil {
			a.cfg.OnConsentExpired()
		}
		raw, req, err := BuildConnectivityCheck(local, remote,
			ComputePriority("prflx", 65535, 1), controlling, a.tieBreaker, false)
		if err != nil {
			continue
		}
		respCh := make(chan []byte, 1)
		a.mu.Lock()
		a.pending[req.TransactionID] = respCh
		a.mu.Unlock()
		_, _ = a.conn.WriteTo(raw, p.remoteAddr)
		select {
		case resp := <-respCh:
			if _, _, err := ValidateBindingResponse(resp, req, remote); err == nil {
				a.noteConsent()
			}
		case <-time.After(a.cfg.ConsentInterval):
		case <-a.done:
			a.mu.Lock()
			delete(a.pending, req.TransactionID)
			a.mu.Unlock()
			return
		}
		a.mu.Lock()
		delete(a.pending, req.TransactionID)
		a.mu.Unlock()
	}
}

func (a *ICEAgent) noteConsent() {
	a.mu.Lock()
	a.lastConsentOK = time.Now()
	restored := a.consentLost
	a.consentLost = false
	if restored && a.selected != nil {
		a.setStateLocked(ICEStateConnected)
	}
	a.mu.Unlock()
	if restored && a.cfg.OnConsentRestored != nil {
		a.cfg.OnConsentRestored()
	}
}

func (a *ICEAgent) startReadLoop() {
	a.mu.Lock()
	if a.started {
		a.mu.Unlock()
		return
	}
	a.started = true
	a.mu.Unlock()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := a.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			a.demux(pkt, from)
		}
	}()
}

// demux implements the RFC 7983 first-byte ranges: STUN (top two bits
// zero + magic), DTLS 20-63, RTP/RTCP 128-191. TURN channel data
// (64-79) is not supported.
func (a *ICEAgent) demux(pkt []byte, from net.Addr) {
	if len(pkt) == 0 {
		return
	}
	switch {
	case IsSTUN(pkt):
		a.handleSTUN(pkt, from)
	case pkt[0] >= 20 && pkt[0] <= 63:
		a.dtlsQueue.deliver(pkt, from)
	case pkt[0] >= 128 && pkt[0] <= 191:
		a.mediaQueue.deliver(pkt, from)
	default:
		// unknown: drop
	}
}

func (a *ICEAgent) handleSTUN(raw []byte, from net.Addr) {
	m, err := ParseMessage(raw)
	if err != nil {
		return
	}
	switch m.Type {
	case BindingSuccess, BindingError:
		a.mu.Lock()
		ch := a.pending[m.TransactionID]
		a.mu.Unlock()
		if ch != nil {
			select {
			case ch <- raw:
			default:
			}
		}
	case BindingRequest:
		a.handleCheckRequest(raw, m, from)
	case BindingIndication:
		// Consent indications are not used by this subset.
	}
}

// handleCheckRequest validates an inbound connectivity check, applies
// role-conflict rules, learns peer-reflexive candidates, honours
// USE-CANDIDATE nomination, and replies with a signed success
// response carrying the observed address.
func (a *ICEAgent) handleCheckRequest(raw []byte, m *Message, from net.Addr) {
	a.mu.Lock()
	local, haveRemote := a.localCreds, a.haveRemote
	a.mu.Unlock()
	if !haveRemote {
		return // no remote credentials yet: cannot authenticate
	}
	_, prio, useCandidate, err := ValidateConnectivityCheckRequest(raw, local)
	if err != nil {
		return // unauthenticated check: silently drop (RFC 8445 §7.3)
	}
	// Role conflict (RFC 8445 §7.3.1.1).
	peerControlling, peerTie, hasRole := roleAttrs(m)
	if hasRole {
		a.mu.Lock()
		conflict := peerControlling == a.controlling
		weWin := a.tieBreaker >= peerTie
		a.mu.Unlock()
		if conflict {
			if (a.Controlling() && weWin) || (!a.Controlling() && !weWin) {
				_, _ = a.conn.WriteTo(BuildBindingError(m, 487, "Role Conflict", local.Pwd), from)
				return
			}
			a.mu.Lock()
			a.controlling = !a.controlling
			a.mu.Unlock()
		}
	}
	a.noteConsent()

	// Find or learn the pair this check arrived on.
	pair := a.pairForRemoteAddr(from, prio)
	// Reply first so the peer's check succeeds even if we then select.
	ip, port, ok := splitIPPort(from)
	if !ok {
		ip, port = net.IPv4zero, 0
	}
	_, _ = a.conn.WriteTo(BuildBindingSuccess(m, ip, port, local.Pwd), from)

	if useCandidate && pair != nil {
		// Controlled side: nomination by the controlling peer.
		// (If we are controlling, USE-CANDIDATE from the peer is
		// ignored; we nominate.)
		if !a.Controlling() {
			a.selectPair(pair)
		}
	}
}

func roleAttrs(m *Message) (controlling bool, tieBreaker uint64, ok bool) {
	if v, has := m.Get(AttrICEControlling); has && len(v) == 8 {
		return true, binary.BigEndian.Uint64(v), true
	}
	if v, has := m.Get(AttrICEControlled); has && len(v) == 8 {
		return false, binary.BigEndian.Uint64(v), true
	}
	return false, 0, false
}

// pairForRemoteAddr returns the pair matching the source address, or
// learns a peer-reflexive remote candidate and forms pairs for it.
func (a *ICEAgent) pairForRemoteAddr(from net.Addr, prio uint32) *CandidatePair {
	ip, port, ok := splitIPPort(from)
	if !ok {
		return nil
	}
	a.mu.Lock()
	for _, p := range a.pairs {
		if p.Remote.Address == ip.String() && p.Remote.Port == port {
			a.mu.Unlock()
			return p
		}
	}
	a.mu.Unlock()
	if prio == 0 {
		prio = ComputePriority("prflx", 65535, 1)
	}
	rc := &Candidate{
		Foundation: "prflx", Component: 1, Transport: "udp",
		Priority: prio, Address: ip.String(), Port: port, Type: "prflx",
	}
	if err := a.AddRemoteCandidate(rc); err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.pairs {
		if p.Remote == rc {
			// Preserve the exact source address for replies/sends.
			p.remoteAddr = from
			return p
		}
	}
	return nil
}

// Close stops the agent, its queues, and the underlying PacketConn.
func (a *ICEAgent) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.setStateLocked(ICEStateClosed)
		a.mu.Unlock()
		close(a.done)
		_ = a.dtlsQueue.Close()
		_ = a.mediaQueue.Close()
		err = a.conn.Close()
	})
	return err
}
