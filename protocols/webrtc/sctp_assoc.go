package webrtc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// SCTP association subset (RFC 4960 + RFC 8832 DCEP carriage).
//
// Implemented: INIT / INIT-ACK (stateless HMAC state cookie) /
// COOKIE-ECHO / COOKIE-ACK handshake, DATA with fragmentation and
// reassembly, SACK with cumulative TSN + gap blocks + duplicate TSN
// reporting, ordered delivery per stream, unordered delivery,
// RTO retransmission with bounded retries, fast retransmit on SACK
// gap reports, heartbeat/heartbeat-ack, shutdown/shutdown-ack, and
// RE-CONFIG outgoing-stream reset (RFC 6525 subset: request/response,
// SSN reset both directions).
//
// Congestion control: cwnd/ssthresh accounting (slow start /
// congestion avoidance, halving on fast retransmit), optionally
// blocking Send when in flight exceeds cwnd
// (SCTPConfig.CongestionControl). PR-SCTP: SendWithPolicy with
// retransmit/lifetime limits, FORWARD-TSN abandonment.
// Not implemented: multihoming, AUTH, dynamic address
// reconfiguration beyond stream reset, TSN wraparound arithmetic
// (comparisons are plain uint32), simultaneous-open collision
// resolution, and association restart. Receive window is advertised
// but not enforced as flow control beyond dropping nothing: a fast
// sender can grow the peer's reassembly buffer (bounded per message
// by MaxMessageSize).

// ChunkReconfig is the RE-CONFIG chunk type (RFC 6525).
const ChunkReconfig = 130

// RE-CONFIG parameter types (RFC 6525 §4).
const (
	ParamOutgoingSSNResetRequest  = 13
	ParamIncomingSSNResetRequest  = 14
	ParamSSNResetResponse         = 16
	ResetResultSuccess            = 0
	ResetResultDenied             = 1
	ResetResultWrongSSN           = 2
	ResetResultInProgress         = 3
	ResetResultBadSequence        = 4
	ResetResultInProgressDeferred = 5
	sctpDefaultARwnd              = 131072
	sctpCookieLifetime            = 60 * time.Second
)

// DatagramTransport is the packet seam under SCTP: one Send is one
// SCTP packet. Over DTLS the PeerConnection maps one SCTP packet to
// one DTLS record via dtls.RecordConn (RFC 8831).
type DatagramTransport interface {
	Send(p []byte) error
	Recv() ([]byte, error)
	Close() error
}

// SCTPConfig configures an Association. Zero values get defaults.
type SCTPConfig struct {
	LocalPort  uint16 // default 5000
	RemotePort uint16 // default 5000
	NumStreams uint16 // default 1024
	// FragmentSize caps user data per DATA chunk (default 1024,
	// keeping DTLS records under the dtls package's 1200 chunk).
	FragmentSize int
	// MaxMessageSize bounds one reassembled message (default 256KiB).
	MaxMessageSize int
	// RTO is the retransmission timer (default 1s; doubles per
	// retransmit of the same chunk, capped at 8x).
	RTO time.Duration
	// MaxRetransmits bounds retransmissions of one chunk before the
	// association fails (default 10).
	MaxRetransmits int
	// HandshakeTimeout bounds INIT/COOKIE exchanges (default 10s).
	HandshakeTimeout time.Duration

	// OnMessage delivers one complete user message. Called on the
	// receive goroutine; must not block for long.
	OnMessage func(stream uint16, ppid uint32, data []byte)
	// OnStreamReset is called when the peer resets a stream (its
	// next ordered SSN on that stream restarts at 0).
	OnStreamReset func(stream uint16)
	// CongestionControl makes Send block while bytes in flight
	// exceed cwnd (accounting always runs; see Stats).
	CongestionControl bool
	// OnError is called once if the association fails (retransmit
	// exhaustion, peer ABORT, transport error after establishment).
	OnError func(err error)
}

func (c *SCTPConfig) withDefaults() {
	if c.LocalPort == 0 {
		c.LocalPort = 5000
	}
	if c.RemotePort == 0 {
		c.RemotePort = 5000
	}
	if c.NumStreams == 0 {
		c.NumStreams = 1024
	}
	if c.FragmentSize <= 0 {
		c.FragmentSize = 1024
	}
	if c.MaxMessageSize <= 0 {
		c.MaxMessageSize = 262144
	}
	if c.RTO <= 0 {
		c.RTO = time.Second
	}
	if c.MaxRetransmits <= 0 {
		c.MaxRetransmits = 10
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
}

type unackedChunk struct {
	data        *DataChunk
	sentAt      time.Time
	retransmits int
	policy      ReliabilityPolicy
	queuedAt    time.Time
}

// ReliabilityPolicy is a PR-SCTP policy (RFC 3758). MaxRetransmits
// <0 means reliable; 0 means abandon after first send if unacked at
// RTO. Lifetime >0 abandons after that duration.
type ReliabilityPolicy struct {
	MaxRetransmits int
	Lifetime       time.Duration
}

type inboundMessage struct {
	stream    uint16
	seq       uint16
	ppid      uint32
	unordered bool
	data      []byte
}

// Association is one SCTP association. Create with DialSCTP (client,
// sends INIT) or AcceptSCTP (server, answers INIT); both block until
// established or the handshake times out.
type Association struct {
	t   DatagramTransport
	cfg SCTPConfig

	mu          sync.Mutex
	localTag    uint32
	peerTag     uint32
	nextTSN     uint32
	peerInitTSN uint32
	established bool
	failed      error
	closed      bool

	// send state
	unacked  map[uint32]*unackedChunk
	sendSeq  map[uint16]uint16 // next ordered SSN per stream
	resetSeq uint32            // RE-CONFIG request sequence

	// receive state
	cumTSN      uint32 // highest contiguous TSN received (peerInitTSN-1 initially)
	haveCum     bool
	cumMoved    bool                  // cumTSN has advanced past its initial value
	received    map[uint32]*DataChunk // out-of-order / fragment buffer
	dupTSNs     []uint32
	expectSeq   map[uint16]uint16 // next ordered SSN expected per stream
	heldOrdered map[uint16]map[uint16]*inboundMessage

	cwnd          int
	ssthresh      int
	bytesInFlight int
	srtt          time.Duration
	rttvar        time.Duration
	cookieSecret  []byte
	done          chan struct{}
	closeOnce     sync.Once
	errOnce       sync.Once
}

func newAssociation(t DatagramTransport, cfg SCTPConfig) (*Association, error) {
	cfg.withDefaults()
	var b [36]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	a := &Association{
		t: t, cfg: cfg,
		localTag:     binary.BigEndian.Uint32(b[0:]),
		nextTSN:      binary.BigEndian.Uint32(b[4:]),
		cookieSecret: b[8:],
		unacked:      map[uint32]*unackedChunk{},
		sendSeq:      map[uint16]uint16{},
		received:     map[uint32]*DataChunk{},
		expectSeq:    map[uint16]uint16{},
		heldOrdered:  map[uint16]map[uint16]*inboundMessage{},
		cwnd:         4 * 1200,
		done:         make(chan struct{}),
	}
	if a.localTag == 0 {
		a.localTag = 1
	}
	return a, nil
}

// DialSCTP runs the client handshake: INIT, INIT-ACK, COOKIE-ECHO,
// COOKIE-ACK.
func DialSCTP(t DatagramTransport, cfg SCTPConfig) (*Association, error) {
	a, err := newAssociation(t, cfg)
	if err != nil {
		return nil, err
	}
	if err := a.clientHandshake(); err != nil {
		return nil, err
	}
	a.startLoops()
	return a, nil
}

// AcceptSCTP runs the server handshake. The state cookie is an HMAC
// over both tags/TSNs and an expiry, so no state is committed before
// COOKIE-ECHO (RFC 4960 §5.1) — although this subset keeps the
// Association object allocated either way.
func AcceptSCTP(t DatagramTransport, cfg SCTPConfig) (*Association, error) {
	a, err := newAssociation(t, cfg)
	if err != nil {
		return nil, err
	}
	if err := a.serverHandshake(); err != nil {
		return nil, err
	}
	a.startLoops()
	return a, nil
}

func (a *Association) sendPacket(vtag uint32, chunks ...Chunk) error {
	p := &Packet{SrcPort: a.cfg.LocalPort, DstPort: a.cfg.RemotePort,
		VTag: vtag, Chunks: chunks}
	return a.t.Send(p.Encode())
}

func (a *Association) recvPacket(deadline time.Time) (*Packet, error) {
	// The transport has no deadline API; run Recv on a goroutine for
	// the handshake. After establishment the read loop owns Recv.
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := a.t.Recv()
		ch <- res{b, err}
	}()
	var timer <-chan time.Time
	if !deadline.IsZero() {
		timer = time.After(time.Until(deadline))
	}
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return ParsePacket(r.b)
	case <-timer:
		return nil, errors.New("webrtc: SCTP handshake timed out")
	}
}

func (a *Association) initChunk() *InitChunk {
	return &InitChunk{
		InitiateTag: a.localTag, ARwnd: sctpDefaultARwnd,
		NumOutStreams: a.cfg.NumStreams, NumInStreams: a.cfg.NumStreams,
		InitialTSN: a.nextTSN,
	}
}

func (a *Association) clientHandshake() error {
	deadline := time.Now().Add(a.cfg.HandshakeTimeout)
	init := a.initChunk()
	rto := a.cfg.RTO
	for {
		if err := a.sendPacket(0, init.EncodeInit()); err != nil {
			return err
		}
		pkt, err := a.recvPacket(time.Now().Add(rto))
		if err != nil {
			if time.Now().After(deadline) {
				return err
			}
			rto *= 2
			continue
		}
		for _, ch := range pkt.Chunks {
			if ch.Type == ChunkAbort {
				return errors.New("webrtc: SCTP INIT refused (ABORT)")
			}
			if ch.Type != ChunkInitAck {
				continue
			}
			ack, err := DecodeInit(ch)
			if err != nil {
				return err
			}
			if pkt.VTag != a.localTag {
				return errors.New("webrtc: SCTP INIT-ACK vtag mismatch")
			}
			var cookie []byte
			for _, p := range ack.Params {
				if p.Type == ParamStateCookie {
					cookie = p.Value
				}
			}
			if len(cookie) == 0 {
				return errors.New("webrtc: SCTP INIT-ACK without state cookie")
			}
			a.mu.Lock()
			a.peerTag = ack.InitiateTag
			a.peerInitTSN = ack.InitialTSN
			a.cumTSN = ack.InitialTSN - 1
			a.haveCum = true
			a.mu.Unlock()
			// COOKIE-ECHO, retransmitted until COOKIE-ACK.
			for {
				if err := a.sendPacket(a.peerTag,
					Chunk{Type: ChunkCookieEcho, Value: cookie}); err != nil {
					return err
				}
				pkt2, err := a.recvPacket(time.Now().Add(rto))
				if err != nil {
					if time.Now().After(deadline) {
						return err
					}
					continue
				}
				for _, ch2 := range pkt2.Chunks {
					if ch2.Type == ChunkCookieAck {
						a.mu.Lock()
						a.established = true
						a.mu.Unlock()
						return nil
					}
					if ch2.Type == ChunkAbort {
						return errors.New("webrtc: SCTP cookie refused (ABORT)")
					}
				}
			}
		}
	}
}

func (a *Association) makeCookie(peerTag, peerTSN uint32) []byte {
	// cookie = peerTag || peerTSN || localTag || localTSN || expiry || HMAC
	body := make([]byte, 24)
	binary.BigEndian.PutUint32(body[0:], peerTag)
	binary.BigEndian.PutUint32(body[4:], peerTSN)
	binary.BigEndian.PutUint32(body[8:], a.localTag)
	binary.BigEndian.PutUint32(body[12:], a.nextTSN)
	binary.BigEndian.PutUint64(body[16:],
		uint64(time.Now().Add(sctpCookieLifetime).Unix()))
	mac := hmac.New(sha256.New, a.cookieSecret)
	mac.Write(body)
	return append(body, mac.Sum(nil)...)
}

func (a *Association) verifyCookie(cookie []byte) (peerTag, peerTSN uint32, err error) {
	if len(cookie) != 24+32 {
		return 0, 0, errors.New("webrtc: bad SCTP state cookie length")
	}
	mac := hmac.New(sha256.New, a.cookieSecret)
	mac.Write(cookie[:24])
	if !hmac.Equal(mac.Sum(nil), cookie[24:]) {
		return 0, 0, errors.New("webrtc: SCTP state cookie HMAC mismatch")
	}
	if time.Now().Unix() > int64(binary.BigEndian.Uint64(cookie[16:])) {
		return 0, 0, errors.New("webrtc: SCTP state cookie expired")
	}
	if binary.BigEndian.Uint32(cookie[8:]) != a.localTag {
		return 0, 0, errors.New("webrtc: SCTP state cookie for another association")
	}
	return binary.BigEndian.Uint32(cookie[0:]),
		binary.BigEndian.Uint32(cookie[4:]), nil
}

func (a *Association) serverHandshake() error {
	deadline := time.Now().Add(a.cfg.HandshakeTimeout)
	for {
		pkt, err := a.recvPacket(deadline)
		if err != nil {
			return err
		}
		for _, ch := range pkt.Chunks {
			switch ch.Type {
			case ChunkInit:
				init, err := DecodeInit(ch)
				if err != nil {
					continue
				}
				ack := a.initChunk()
				ack.Params = []SCTPParam{{
					Type:  ParamStateCookie,
					Value: a.makeCookie(init.InitiateTag, init.InitialTSN),
				}}
				_ = a.sendPacket(init.InitiateTag, ack.EncodeInitAck())
			case ChunkCookieEcho:
				peerTag, peerTSN, err := a.verifyCookie(ch.Value)
				if err != nil {
					_ = a.sendPacket(pkt.VTag, Chunk{Type: ChunkAbort})
					return err
				}
				a.mu.Lock()
				a.peerTag = peerTag
				a.peerInitTSN = peerTSN
				a.cumTSN = peerTSN - 1
				a.haveCum = true
				a.established = true
				a.mu.Unlock()
				return a.sendPacket(peerTag, Chunk{Type: ChunkCookieAck})
			}
		}
	}
}

func (a *Association) startLoops() {
	go a.readLoop()
	go a.retransmitLoop()
}

// Established reports whether the handshake completed.
func (a *Association) Established() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.established && a.failed == nil && !a.closed
}

// Send transmits one user message, fragmenting as needed. Ordered
// messages consume a per-stream SSN and are delivered in order;
// unordered messages may overtake. Empty messages send one empty
// DATA chunk (callers wanting RFC 8832 empty-string/binary PPIDs set
// ppid themselves).
func (a *Association) Send(stream uint16, ppid uint32, data []byte, unordered bool) error {
	return a.SendWithPolicy(stream, ppid, data, unordered, ReliabilityPolicy{MaxRetransmits: -1})
}

// SendWithPolicy is Send with a PR-SCTP reliability policy.
func (a *Association) SendWithPolicy(stream uint16, ppid uint32, data []byte, unordered bool, policy ReliabilityPolicy) error {
	if len(data) > a.cfg.MaxMessageSize {
		return fmt.Errorf("webrtc: SCTP message %d bytes exceeds max %d",
			len(data), a.cfg.MaxMessageSize)
	}
	a.mu.Lock()
	if a.failed != nil {
		err := a.failed
		a.mu.Unlock()
		return err
	}
	if a.closed || !a.established {
		a.mu.Unlock()
		return errors.New("webrtc: SCTP association not established")
	}
	var seq uint16
	if !unordered {
		seq = a.sendSeq[stream]
		a.sendSeq[stream]++
	}
	frag := a.cfg.FragmentSize
	var chunks []Chunk
	now := time.Now()
	for off := 0; ; off += frag {
		end := off + frag
		if end > len(data) {
			end = len(data)
		}
		var flags uint8
		if off == 0 {
			flags |= DataFlagBegin
		}
		if end == len(data) {
			flags |= DataFlagEnd
		}
		if unordered {
			flags |= DataFlagUnordered
		}
		dc := &DataChunk{
			TSN: a.nextTSN, StreamID: stream, StreamSeq: seq,
			PPID: ppid, UserData: append([]byte(nil), data[off:end]...),
			Flags: flags,
		}
		a.nextTSN++
		a.unacked[dc.TSN] = &unackedChunk{data: dc, sentAt: now, policy: policy, queuedAt: now}
		a.bytesInFlight += len(dc.UserData)
		chunks = append(chunks, dc.Encode())
		if end == len(data) {
			break
		}
	}
	peerTag := a.peerTag
	a.mu.Unlock()
	if a.cfg.CongestionControl {
		deadline := time.Now().Add(10 * a.cfg.RTO)
		for {
			a.mu.Lock()
			ok := a.bytesInFlight <= a.cwnd || a.closed || a.failed != nil
			a.mu.Unlock()
			if ok || time.Now().After(deadline) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// One packet per chunk: simple, and keeps packets under the DTLS
	// record chunk size. Bundling is a possible optimisation.
	for _, ch := range chunks {
		if err := a.sendPacket(peerTag, ch); err != nil {
			return err
		}
	}
	return nil
}

// ResetStream sends a RE-CONFIG outgoing SSN reset for one stream and
// restarts our ordered SSN for it at 0. The peer resets its expected
// SSN and replies; the reply is consumed asynchronously (this subset
// does not block on it, and in-flight ordered data on the stream can
// be misdelivered — reset only idle streams).
func (a *Association) ResetStream(stream uint16) error {
	a.mu.Lock()
	if !a.established || a.closed {
		a.mu.Unlock()
		return errors.New("webrtc: SCTP association not established")
	}
	a.resetSeq++
	seq := a.resetSeq
	lastTSN := a.nextTSN - 1
	a.sendSeq[stream] = 0
	peerTag := a.peerTag
	a.mu.Unlock()
	// Outgoing SSN Reset Request parameter (RFC 6525 §4.1):
	// type, length, reconfig request seq, response seq, last TSN,
	// then stream IDs.
	param := make([]byte, 16+2)
	binary.BigEndian.PutUint16(param[0:], ParamOutgoingSSNResetRequest)
	binary.BigEndian.PutUint16(param[2:], uint16(len(param)))
	binary.BigEndian.PutUint32(param[4:], seq)
	binary.BigEndian.PutUint32(param[8:], seq) // response seq (subset)
	binary.BigEndian.PutUint32(param[12:], lastTSN)
	binary.BigEndian.PutUint16(param[16:], stream)
	return a.sendPacket(peerTag, Chunk{Type: ChunkReconfig, Value: param})
}

func (a *Association) readLoop() {
	for {
		raw, err := a.t.Recv()
		if err != nil {
			a.fail(fmt.Errorf("webrtc: SCTP transport: %w", err))
			return
		}
		pkt, err := ParsePacket(raw)
		if err != nil {
			continue
		}
		a.mu.Lock()
		peerTag, localTag := a.peerTag, a.localTag
		a.mu.Unlock()
		_ = peerTag
		if pkt.VTag != localTag && pkt.VTag != 0 {
			continue // not for this association
		}
		for _, ch := range pkt.Chunks {
			a.handleChunk(ch)
		}
	}
}

func (a *Association) handleChunk(ch Chunk) {
	switch ch.Type {
	case ChunkData:
		dc, err := DecodeData(ch)
		if err == nil {
			a.handleData(dc)
		}
	case ChunkSack:
		if sack, err := DecodeSack(ch); err == nil {
			a.handleSack(sack)
		}
	case ChunkHeartbeat:
		a.mu.Lock()
		peerTag := a.peerTag
		a.mu.Unlock()
		_ = a.sendPacket(peerTag, Chunk{Type: ChunkHeartbeatAck, Value: ch.Value})
	case ChunkForwardTSN:
		a.handleForwardTSN(ch.Value)
	case ChunkReconfig:
		a.handleReconfig(ch.Value)
	case ChunkShutdown:
		a.mu.Lock()
		peerTag := a.peerTag
		a.mu.Unlock()
		_ = a.sendPacket(peerTag, Chunk{Type: ChunkShutdownAck})
		a.fail(errors.New("webrtc: SCTP peer shutdown"))
	case ChunkShutdownAck:
		a.mu.Lock()
		peerTag := a.peerTag
		a.mu.Unlock()
		_ = a.sendPacket(peerTag, Chunk{Type: ChunkShutdownComplete})
	case ChunkAbort:
		a.fail(errors.New("webrtc: SCTP peer ABORT"))
	case ChunkCookieEcho:
		// Retransmitted COOKIE-ECHO after establishment: re-ACK.
		a.mu.Lock()
		peerTag := a.peerTag
		a.mu.Unlock()
		_ = a.sendPacket(peerTag, Chunk{Type: ChunkCookieAck})
	}
}

func (a *Association) handleData(dc *DataChunk) {
	a.mu.Lock()
	if dc.TSN <= a.cumTSN && a.cumMoved {
		// Already cumulatively acked: duplicate.
		a.dupTSNs = append(a.dupTSNs, dc.TSN)
		a.mu.Unlock()
		a.sendSack()
		return
	}
	if _, dup := a.received[dc.TSN]; dup {
		a.dupTSNs = append(a.dupTSNs, dc.TSN)
		a.mu.Unlock()
		a.sendSack()
		return
	}
	a.received[dc.TSN] = dc
	// Advance cumulative TSN over contiguous chunks.
	for {
		if _, ok := a.received[a.cumTSN+1]; ok {
			a.cumTSN++
			a.cumMoved = true
		} else {
			break
		}
	}
	// Extract complete messages: Begin..End runs of contiguous TSNs.
	var deliver []*inboundMessage
	for {
		msg, consumed := a.extractMessageLocked()
		if msg == nil {
			break
		}
		_ = consumed
		deliver = append(deliver, msg)
	}
	a.mu.Unlock()
	a.sendSack()
	for _, m := range deliver {
		a.deliverOrdered(m)
	}
}

// extractMessageLocked finds the lowest-TSN complete message in the
// fragment buffer. Fragments of one message have consecutive TSNs.
func (a *Association) extractMessageLocked() (*inboundMessage, bool) {
	// Find Begin chunks whose full fragment run is present.
	var begins []uint32
	for tsn, dc := range a.received {
		if dc.Flags&DataFlagBegin != 0 {
			begins = append(begins, tsn)
		}
	}
	sort.Slice(begins, func(i, j int) bool { return begins[i] < begins[j] })
	for _, start := range begins {
		var data []byte
		tsn := start
		for {
			dc, ok := a.received[tsn]
			if !ok {
				break
			}
			data = append(data, dc.UserData...)
			if len(data) > a.cfg.MaxMessageSize {
				// Oversize: drop the fragments to bound memory.
				for t := start; t <= tsn; t++ {
					delete(a.received, t)
				}
				return nil, true
			}
			if dc.Flags&DataFlagEnd != 0 {
				first := a.received[start]
				msg := &inboundMessage{
					stream: first.StreamID, seq: first.StreamSeq,
					ppid:      first.PPID,
					unordered: first.Flags&DataFlagUnordered != 0,
					data:      data,
				}
				for t := start; t <= tsn; t++ {
					delete(a.received, t)
				}
				return msg, true
			}
			tsn++
		}
	}
	return nil, false
}

func (a *Association) deliverOrdered(m *inboundMessage) {
	if m.unordered {
		if a.cfg.OnMessage != nil {
			a.cfg.OnMessage(m.stream, m.ppid, m.data)
		}
		return
	}
	a.mu.Lock()
	expect := a.expectSeq[m.stream]
	if m.seq != expect {
		held := a.heldOrdered[m.stream]
		if held == nil {
			held = map[uint16]*inboundMessage{}
			a.heldOrdered[m.stream] = held
		}
		held[m.seq] = m
		a.mu.Unlock()
		return
	}
	var out []*inboundMessage
	out = append(out, m)
	expect++
	for {
		next, ok := a.heldOrdered[m.stream][expect]
		if !ok {
			break
		}
		delete(a.heldOrdered[m.stream], expect)
		out = append(out, next)
		expect++
	}
	a.expectSeq[m.stream] = expect
	a.mu.Unlock()
	if a.cfg.OnMessage != nil {
		for _, o := range out {
			a.cfg.OnMessage(o.stream, o.ppid, o.data)
		}
	}
}

func (a *Association) sendSack() {
	a.mu.Lock()
	sack := &SackChunk{CumulativeTSN: a.cumTSN, ARwnd: sctpDefaultARwnd,
		DuplicateTSNs: a.dupTSNs}
	a.dupTSNs = nil
	// Gap blocks: contiguous received runs above cumTSN.
	var tsns []uint32
	for tsn := range a.received {
		if tsn > a.cumTSN {
			tsns = append(tsns, tsn)
		}
	}
	sort.Slice(tsns, func(i, j int) bool { return tsns[i] < tsns[j] })
	for i := 0; i < len(tsns); {
		j := i
		for j+1 < len(tsns) && tsns[j+1] == tsns[j]+1 {
			j++
		}
		sack.GapBlocks = append(sack.GapBlocks, [2]uint16{
			uint16(tsns[i] - a.cumTSN), uint16(tsns[j] - a.cumTSN)})
		i = j + 1
	}
	peerTag := a.peerTag
	a.mu.Unlock()
	_ = a.sendPacket(peerTag, sack.Encode())
}

func (a *Association) handleSack(sack *SackChunk) {
	a.mu.Lock()
	acked := map[uint32]bool{}
	for tsn := range a.unacked {
		if tsn <= sack.CumulativeTSN {
			acked[tsn] = true
		}
	}
	for _, g := range sack.GapBlocks {
		for off := uint32(g[0]); off <= uint32(g[1]); off++ {
			acked[sack.CumulativeTSN+off] = true
		}
	}
	ackedBytes := 0
	for tsn := range acked {
		if u, ok := a.unacked[tsn]; ok {
			ackedBytes += len(u.data.UserData)
			if rtt := time.Since(u.sentAt); rtt > 0 {
				if a.srtt == 0 {
					a.srtt, a.rttvar = rtt, rtt/2
				} else {
					diff := a.srtt - rtt
					if diff < 0 {
						diff = -diff
					}
					a.rttvar = 3*a.rttvar/4 + diff/4
					a.srtt = 7*a.srtt/8 + rtt/8
				}
			}
		}
		delete(a.unacked, tsn)
	}
	a.bytesInFlight -= ackedBytes
	if a.bytesInFlight < 0 {
		a.bytesInFlight = 0
	}
	if ackedBytes > 0 {
		if a.ssthresh == 0 || a.cwnd < a.ssthresh {
			a.cwnd += ackedBytes // slow start
		} else if a.cwnd > 0 {
			a.cwnd += 1200 * ackedBytes / a.cwnd
		}
	}
	// Fast retransmit subset: chunks below the highest gap-acked TSN
	// that are still unacked are presumed lost; retransmit now
	// (RFC 4960 fast retransmit normally waits for 3 duplicate SACKs;
	// this subset retransmits on the first gap report, trading a
	// little duplicate traffic for latency).
	var fast []*DataChunk
	if len(sack.GapBlocks) > 0 {
		// Congestion response once per SACK with gaps.
		a.ssthresh = a.cwnd / 2
		a.cwnd = a.ssthresh
		if a.cwnd < 2*1200 {
			a.cwnd = 2 * 1200
		}
		highest := sack.CumulativeTSN + uint32(sack.GapBlocks[len(sack.GapBlocks)-1][1])
		for tsn, u := range a.unacked {
			if tsn < highest {
				u.sentAt = time.Now()
				u.retransmits++
				fast = append(fast, u.data)
			}
		}
	}
	peerTag := a.peerTag
	a.mu.Unlock()
	for _, dc := range fast {
		_ = a.sendPacket(peerTag, dc.Encode())
	}
}

func (a *Association) handleReconfig(value []byte) {
	// Parameters are TLVs padded to 4 bytes.
	for len(value) >= 4 {
		ptype := binary.BigEndian.Uint16(value[0:])
		plen := int(binary.BigEndian.Uint16(value[2:]))
		if plen < 4 || plen > len(value) {
			return
		}
		param := value[:plen]
		switch ptype {
		case ParamOutgoingSSNResetRequest:
			if plen < 16 {
				return
			}
			reqSeq := binary.BigEndian.Uint32(param[4:])
			var streams []uint16
			for off := 16; off+2 <= plen; off += 2 {
				streams = append(streams, binary.BigEndian.Uint16(param[off:]))
			}
			a.mu.Lock()
			for _, s := range streams {
				a.expectSeq[s] = 0
				delete(a.heldOrdered, s)
			}
			peerTag := a.peerTag
			a.mu.Unlock()
			// SSN Reset Response parameter.
			resp := make([]byte, 12)
			binary.BigEndian.PutUint16(resp[0:], ParamSSNResetResponse)
			binary.BigEndian.PutUint16(resp[2:], uint16(len(resp)))
			binary.BigEndian.PutUint32(resp[4:], reqSeq)
			binary.BigEndian.PutUint32(resp[8:], ResetResultSuccess)
			_ = a.sendPacket(peerTag, Chunk{Type: ChunkReconfig, Value: resp})
			if a.cfg.OnStreamReset != nil {
				for _, s := range streams {
					a.cfg.OnStreamReset(s)
				}
			}
		case ParamSSNResetResponse:
			// Consumed; ResetStream does not block on it.
		}
		if padded := (plen + 3) / 4 * 4; padded < len(value) {
			value = value[padded:]
		} else {
			return
		}
	}
}

func (a *Association) retransmitLoop() {
	interval := a.cfg.RTO / 4
	if interval < 5*time.Millisecond {
		interval = 5 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-a.done:
			return
		case now := <-ticker.C:
			a.mu.Lock()
			var resend []*DataChunk
			var failErr error
			var abandoned []*unackedChunk
			for tsn, u := range a.unacked {
				// PR-SCTP abandonment.
				if (u.policy.MaxRetransmits >= 0 && u.retransmits > u.policy.MaxRetransmits) ||
					(u.policy.Lifetime > 0 && now.Sub(u.queuedAt) > u.policy.Lifetime) {
					abandoned = append(abandoned, u)
					a.bytesInFlight -= len(u.data.UserData)
					delete(a.unacked, tsn)
					continue
				}
				rto := a.cfg.RTO << min(u.retransmits, 3)
				if now.Sub(u.sentAt) < rto {
					continue
				}
				if u.retransmits >= a.cfg.MaxRetransmits {
					failErr = fmt.Errorf(
						"webrtc: SCTP TSN %d unacked after %d retransmits",
						tsn, u.retransmits)
					break
				}
				u.retransmits++
				u.sentAt = now
				resend = append(resend, u.data)
			}
			peerTag := a.peerTag
			a.mu.Unlock()
			if len(abandoned) > 0 {
				_ = a.sendPacket(peerTag, forwardTSNChunk(abandoned))
			}
			if failErr != nil {
				a.fail(failErr)
				return
			}
			for _, dc := range resend {
				_ = a.sendPacket(peerTag, dc.Encode())
			}
		}
	}
}

func (a *Association) fail(err error) {
	a.mu.Lock()
	if a.closed || a.failed != nil {
		a.mu.Unlock()
		return
	}
	a.failed = err
	a.mu.Unlock()
	a.errOnce.Do(func() {
		if a.cfg.OnError != nil {
			a.cfg.OnError(err)
		}
	})
}

// Close sends SHUTDOWN (best effort) and closes the transport.
func (a *Association) Close() error {
	var err error
	a.closeOnce.Do(func() {
		a.mu.Lock()
		a.closed = true
		peerTag, established := a.peerTag, a.established
		a.mu.Unlock()
		if established {
			_ = a.sendPacket(peerTag, Chunk{Type: ChunkShutdown})
		}
		close(a.done)
		err = a.t.Close()
	})
	return err
}

// MemDatagramTransport adapts a MemPacketConn pair end to
// DatagramTransport, for tests and in-process peers.
type MemDatagramTransport struct {
	Conn *MemPacketConn
	Peer netAddr
}

// netAddr is a local alias to avoid importing net under a second name
// in signatures above.
type netAddr interface {
	Network() string
	String() string
}

func (m *MemDatagramTransport) Send(p []byte) error {
	_, err := m.Conn.WriteTo(p, m.Peer)
	return err
}

func (m *MemDatagramTransport) Recv() ([]byte, error) {
	buf := make([]byte, 65535)
	n, _, err := m.Conn.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (m *MemDatagramTransport) Close() error { return m.Conn.Close() }

// ChunkForwardTSN is the FORWARD-TSN chunk type (RFC 3758).
const ChunkForwardTSN = 192

func forwardTSNChunk(abandoned []*unackedChunk) Chunk {
	var newCum uint32
	type ss struct{ stream, seq uint16 }
	seen := map[ss]bool{}
	var pairs []ss
	for _, u := range abandoned {
		if u.data.TSN > newCum {
			newCum = u.data.TSN
		}
		k := ss{u.data.StreamID, u.data.StreamSeq}
		if !seen[k] && u.data.Flags&DataFlagUnordered == 0 {
			seen[k] = true
			pairs = append(pairs, k)
		}
	}
	val := make([]byte, 4+4*len(pairs))
	binary.BigEndian.PutUint32(val[0:], newCum)
	for i, p := range pairs {
		binary.BigEndian.PutUint16(val[4+i*4:], p.stream)
		binary.BigEndian.PutUint16(val[6+i*4:], p.seq)
	}
	return Chunk{Type: ChunkForwardTSN, Value: val}
}

func (a *Association) handleForwardTSN(value []byte) {
	if len(value) < 4 {
		return
	}
	newCum := binary.BigEndian.Uint32(value[0:])
	a.mu.Lock()
	if newCum > a.cumTSN {
		a.cumTSN = newCum
		a.cumMoved = true
		for tsn := range a.received {
			if tsn <= newCum {
				delete(a.received, tsn)
			}
		}
	}
	for off := 4; off+4 <= len(value); off += 4 {
		stream := binary.BigEndian.Uint16(value[off:])
		seq := binary.BigEndian.Uint16(value[off+2:])
		if seq >= a.expectSeq[stream] {
			a.expectSeq[stream] = seq + 1
			// Deliver held messages now unblocked.
			if held := a.heldOrdered[stream]; held != nil {
				for s := range held {
					if s < a.expectSeq[stream] {
						delete(held, s)
					}
				}
			}
		}
	}
	a.mu.Unlock()
	a.sendSack()
}

// SCTPStats is a congestion-control snapshot.
type SCTPStats struct {
	Cwnd, Ssthresh, BytesInFlight int
	SRTT, RTTVar                  time.Duration
	Unacked                       int
}

func (a *Association) Stats() SCTPStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return SCTPStats{Cwnd: a.cwnd, Ssthresh: a.ssthresh,
		BytesInFlight: a.bytesInFlight, SRTT: a.srtt, RTTVar: a.rttvar,
		Unacked: len(a.unacked)}
}
