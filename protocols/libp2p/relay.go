package libp2p

// Circuit Relay v2 subset (/libp2p/circuit/relay/0.2.0/hop and
// /stop): HOP/STOP protobuf codecs (RESERVE / CONNECT / STATUS,
// reservation expiry, duration/data limits), an in-memory relay
// that grants reservations and splices connections between
// registered peers, and limit enforcement on spliced connections.
//
// Honest limits: peers and multiaddrs are opaque ids/bytes (no
// multiaddr codec, no /p2p-circuit address construction),
// reservation vouchers are carried but not signed/verified, the
// splice is in-memory (net.Pipe) rather than over real streams,
// and there is no ACL/rate-limit policy beyond reservation count
// and expiry.

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Circuit relay protocol ids.
const (
	RelayHopProtocolID  = "/libp2p/circuit/relay/0.2.0/hop"
	RelayStopProtocolID = "/libp2p/circuit/relay/0.2.0/stop"
)

// HopMessage types.
const (
	HopReserve = 0
	HopConnect = 1
	HopStatus  = 2
)

// StopMessage types.
const (
	StopConnect = 0
	StopStatus  = 1
)

// Relay status codes.
const (
	RelayStatusOK                    = 100
	RelayStatusReservationRefused    = 200
	RelayStatusResourceLimitExceeded = 201
	RelayStatusPermissionDenied      = 202
	RelayStatusConnectionFailed      = 203
	RelayStatusNoReservation         = 204
	RelayStatusMalformedMessage      = 400
	RelayStatusUnexpectedMessage     = 401
)

// RelayPeer is the PeerInfo in relay messages.
type RelayPeer struct {
	ID    string
	Addrs [][]byte
}

// RelayReservation is a granted reservation.
type RelayReservation struct {
	Expire  uint64 // unix seconds
	Addrs   [][]byte
	Voucher []byte
}

// RelayLimit bounds a relayed connection (0 = unlimited).
type RelayLimit struct {
	Duration uint32 // seconds
	Data     uint64 // bytes, each direction
}

// HopMessage is the HOP protocol message.
type HopMessage struct {
	Type        int
	Peer        *RelayPeer
	Reservation *RelayReservation
	Limit       *RelayLimit
	Status      int
}

// StopMessage is the STOP protocol message.
type StopMessage struct {
	Type   int
	Peer   *RelayPeer
	Limit  *RelayLimit
	Status int
}

func encodeRelayPeer(p *RelayPeer) []byte {
	var out []byte
	out = appendProtoString(out, 1, p.ID)
	for _, addr := range p.Addrs {
		out = appendProtoBytes(out, 2, addr)
	}
	return out
}

func decodeRelayPeer(data []byte) (*RelayPeer, error) {
	peer := &RelayPeer{}
	err := scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			peer.ID = string(data)
		case 2:
			peer.Addrs = append(peer.Addrs, append([]byte(nil), data...))
		}
		return nil
	})
	return peer, err
}

func encodeRelayLimit(l *RelayLimit) []byte {
	var out []byte
	if l.Duration != 0 {
		out = appendProtoVarintField(out, 1, uint64(l.Duration))
	}
	if l.Data != 0 {
		out = appendProtoVarintField(out, 2, l.Data)
	}
	return out
}

func decodeRelayLimit(data []byte) (*RelayLimit, error) {
	limit := &RelayLimit{}
	err := scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			limit.Duration = uint32(varint)
		case 2:
			limit.Data = varint
		}
		return nil
	})
	return limit, err
}

// EncodeHopMessage marshals a HOP message:
// {1: type, 2: peer, 3: reservation{1: expire, 2: addrs,
// 3: voucher}, 4: limit{1: duration, 2: data}, 5: status}.
func EncodeHopMessage(m *HopMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil hop message", kernel.ErrMalformed)
	}
	var out []byte
	out = appendProtoVarintField(out, 1, uint64(m.Type))
	if m.Peer != nil {
		out = appendProtoBytes(out, 2, encodeRelayPeer(m.Peer))
	}
	if m.Reservation != nil {
		var res []byte
		res = appendProtoVarintField(res, 1, m.Reservation.Expire)
		for _, addr := range m.Reservation.Addrs {
			res = appendProtoBytes(res, 2, addr)
		}
		if len(m.Reservation.Voucher) > 0 {
			res = appendProtoBytes(res, 3, m.Reservation.Voucher)
		}
		out = appendProtoBytes(out, 3, res)
	}
	if m.Limit != nil {
		out = appendProtoBytes(out, 4, encodeRelayLimit(m.Limit))
	}
	if m.Type == HopStatus {
		out = appendProtoVarintField(out, 5, uint64(m.Status))
	}
	return out, nil
}

// DecodeHopMessage parses a HOP message.
func DecodeHopMessage(b []byte) (*HopMessage, error) {
	m := &HopMessage{}
	err := scanProtoFields(b, func(field, wireType int, varint uint64, data []byte) error {
		var err error
		switch field {
		case 1:
			m.Type = int(varint)
		case 2:
			m.Peer, err = decodeRelayPeer(data)
		case 3:
			res := &RelayReservation{}
			err = scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
				switch field {
				case 1:
					res.Expire = varint
				case 2:
					res.Addrs = append(res.Addrs, append([]byte(nil), data...))
				case 3:
					res.Voucher = append([]byte(nil), data...)
				}
				return nil
			})
			m.Reservation = res
		case 4:
			m.Limit, err = decodeRelayLimit(data)
		case 5:
			m.Status = int(varint)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// EncodeStopMessage marshals a STOP message:
// {1: type, 2: peer, 3: limit, 4: status}.
func EncodeStopMessage(m *StopMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil stop message", kernel.ErrMalformed)
	}
	var out []byte
	out = appendProtoVarintField(out, 1, uint64(m.Type))
	if m.Peer != nil {
		out = appendProtoBytes(out, 2, encodeRelayPeer(m.Peer))
	}
	if m.Limit != nil {
		out = appendProtoBytes(out, 3, encodeRelayLimit(m.Limit))
	}
	if m.Type == StopStatus {
		out = appendProtoVarintField(out, 4, uint64(m.Status))
	}
	return out, nil
}

// DecodeStopMessage parses a STOP message.
func DecodeStopMessage(b []byte) (*StopMessage, error) {
	m := &StopMessage{}
	err := scanProtoFields(b, func(field, wireType int, varint uint64, data []byte) error {
		var err error
		switch field {
		case 1:
			m.Type = int(varint)
		case 2:
			m.Peer, err = decodeRelayPeer(data)
		case 3:
			m.Limit, err = decodeRelayLimit(data)
		case 4:
			m.Status = int(varint)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// --- in-memory relay ---------------------------------------------------

// CircuitRelay grants reservations and splices connections
// between registered peers.
type CircuitRelay struct {
	mu              sync.Mutex
	reservations    map[string]*RelayReservation
	endpoints       map[string]*RelayEndpoint
	MaxReservations int           // 0 = unlimited
	ReservationTTL  time.Duration // default 1h
	Limit           *RelayLimit   // applied to spliced conns
	RelayAddrs      [][]byte      // addresses returned in reservations
	Now             func() time.Time
}

// NewCircuitRelay returns an empty relay.
func NewCircuitRelay() *CircuitRelay {
	return &CircuitRelay{
		reservations: map[string]*RelayReservation{},
		endpoints:    map[string]*RelayEndpoint{},
	}
}

func (r *CircuitRelay) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *CircuitRelay) ttl() time.Duration {
	if r.ReservationTTL > 0 {
		return r.ReservationTTL
	}
	return time.Hour
}

// RelayEndpoint is a peer's registration with the relay; incoming
// relayed connections arrive on Accept.
type RelayEndpoint struct {
	ID       string
	incoming chan relayIncoming
}

type relayIncoming struct {
	conn net.Conn
	from string
}

// RegisterPeer registers a peer endpoint for incoming relayed
// connections.
func (r *CircuitRelay) RegisterPeer(peerID string) *RelayEndpoint {
	r.mu.Lock()
	defer r.mu.Unlock()
	ep := &RelayEndpoint{ID: peerID, incoming: make(chan relayIncoming, 16)}
	r.endpoints[peerID] = ep
	return ep
}

// Accept waits for the next incoming relayed connection.
func (e *RelayEndpoint) Accept() (net.Conn, string, error) {
	inc, ok := <-e.incoming
	if !ok {
		return nil, "", fmt.Errorf("libp2p: relay endpoint closed")
	}
	return inc.conn, inc.from, nil
}

// Reserve grants (or renews) a reservation for peerID.
func (r *CircuitRelay) Reserve(peerID string) (*RelayReservation, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	// Prune expired reservations.
	for id, res := range r.reservations {
		if int64(res.Expire) <= now.Unix() {
			delete(r.reservations, id)
		}
	}
	if _, exists := r.reservations[peerID]; !exists &&
		r.MaxReservations > 0 && len(r.reservations) >= r.MaxReservations {
		return nil, RelayStatusReservationRefused
	}
	res := &RelayReservation{
		Expire: uint64(now.Add(r.ttl()).Unix()),
		Addrs:  r.RelayAddrs,
	}
	r.reservations[peerID] = res
	return res, RelayStatusOK
}

// HasReservation reports a live reservation for peerID.
func (r *CircuitRelay) HasReservation(peerID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	res, ok := r.reservations[peerID]
	return ok && int64(res.Expire) > r.now().Unix()
}

// HandleHopMessage processes one HOP message from fromPeer and
// returns the STATUS response. CONNECT is answered here only for
// status purposes; use DialViaRelay to actually splice.
func (r *CircuitRelay) HandleHopMessage(fromPeer string, msgBytes []byte) ([]byte, error) {
	msg, err := DecodeHopMessage(msgBytes)
	if err != nil {
		return EncodeHopMessage(&HopMessage{Type: HopStatus, Status: RelayStatusMalformedMessage})
	}
	switch msg.Type {
	case HopReserve:
		res, status := r.Reserve(fromPeer)
		resp := &HopMessage{Type: HopStatus, Status: status}
		if status == RelayStatusOK {
			resp.Reservation = res
			resp.Limit = r.Limit
		}
		return EncodeHopMessage(resp)
	case HopConnect:
		if msg.Peer == nil || msg.Peer.ID == "" {
			return EncodeHopMessage(&HopMessage{Type: HopStatus, Status: RelayStatusMalformedMessage})
		}
		if !r.HasReservation(msg.Peer.ID) {
			return EncodeHopMessage(&HopMessage{Type: HopStatus, Status: RelayStatusNoReservation})
		}
		return EncodeHopMessage(&HopMessage{Type: HopStatus, Status: RelayStatusOK, Limit: r.Limit})
	}
	return EncodeHopMessage(&HopMessage{Type: HopStatus, Status: RelayStatusUnexpectedMessage})
}

// HandleStopMessage is the destination side: validate a STOP
// CONNECT and produce the STATUS reply. accept decides policy.
func HandleStopMessage(msgBytes []byte, accept func(fromPeer string, limit *RelayLimit) bool) ([]byte, bool, error) {
	msg, err := DecodeStopMessage(msgBytes)
	if err != nil {
		resp, _ := EncodeStopMessage(&StopMessage{Type: StopStatus, Status: RelayStatusMalformedMessage})
		return resp, false, nil
	}
	if msg.Type != StopConnect || msg.Peer == nil {
		resp, _ := EncodeStopMessage(&StopMessage{Type: StopStatus, Status: RelayStatusUnexpectedMessage})
		return resp, false, nil
	}
	if accept != nil && !accept(msg.Peer.ID, msg.Limit) {
		resp, _ := EncodeStopMessage(&StopMessage{Type: StopStatus, Status: RelayStatusPermissionDenied})
		return resp, false, nil
	}
	resp, err := EncodeStopMessage(&StopMessage{Type: StopStatus, Status: RelayStatusOK, Limit: msg.Limit})
	return resp, true, err
}

// limitedConn enforces a relay data/duration limit.
type limitedConn struct {
	net.Conn
	mu        sync.Mutex
	remaining int64 // -1 = unlimited
	deadline  time.Time
}

func (c *limitedConn) Read(b []byte) (int, error) {
	if !c.deadline.IsZero() && time.Now().After(c.deadline) {
		return 0, fmt.Errorf("libp2p: relay duration limit exceeded")
	}
	c.mu.Lock()
	if c.remaining == 0 {
		c.mu.Unlock()
		return 0, io.EOF
	}
	if c.remaining > 0 && int64(len(b)) > c.remaining {
		b = b[:c.remaining]
	}
	c.mu.Unlock()
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	if c.remaining > 0 {
		c.remaining -= int64(n)
	}
	c.mu.Unlock()
	return n, err
}

func (c *limitedConn) Write(b []byte) (int, error) {
	if !c.deadline.IsZero() && time.Now().After(c.deadline) {
		return 0, fmt.Errorf("libp2p: relay duration limit exceeded")
	}
	c.mu.Lock()
	if c.remaining == 0 {
		c.mu.Unlock()
		return 0, fmt.Errorf("libp2p: relay data limit exceeded")
	}
	truncated := false
	if c.remaining > 0 && int64(len(b)) > c.remaining {
		b = b[:c.remaining]
		truncated = true
	}
	c.mu.Unlock()
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	if c.remaining > 0 {
		c.remaining -= int64(n)
	}
	c.mu.Unlock()
	if err == nil && truncated {
		err = fmt.Errorf("libp2p: relay data limit exceeded")
	}
	return n, err
}

func wrapLimit(conn net.Conn, limit *RelayLimit) net.Conn {
	if limit == nil || (limit.Data == 0 && limit.Duration == 0) {
		return conn
	}
	lc := &limitedConn{Conn: conn, remaining: -1}
	if limit.Data > 0 {
		lc.remaining = int64(limit.Data)
	}
	if limit.Duration > 0 {
		lc.deadline = time.Now().Add(time.Duration(limit.Duration) * time.Second)
	}
	return lc
}

// DialViaRelay splices a connection from fromPeer to dstPeer,
// which must hold a live reservation and be registered. The
// destination receives the other end via its RelayEndpoint.Accept.
// Data/duration limits apply to both ends.
func (r *CircuitRelay) DialViaRelay(fromPeer, dstPeer string) (net.Conn, error) {
	r.mu.Lock()
	res, hasRes := r.reservations[dstPeer]
	ep, registered := r.endpoints[dstPeer]
	limit := r.Limit
	r.mu.Unlock()
	if !hasRes || int64(res.Expire) <= r.now().Unix() {
		return nil, fmt.Errorf("%w: no reservation for peer %q (status %d)",
			kernel.ErrMalformed, dstPeer, RelayStatusNoReservation)
	}
	if !registered {
		return nil, fmt.Errorf("%w: peer %q not registered with relay (status %d)",
			kernel.ErrMalformed, dstPeer, RelayStatusConnectionFailed)
	}
	srcEnd, relaySrc := net.Pipe()
	relayDst, dstEnd := net.Pipe()
	go func() {
		_, _ = io.Copy(relayDst, relaySrc)
		relayDst.Close()
	}()
	go func() {
		_, _ = io.Copy(relaySrc, relayDst)
		relaySrc.Close()
	}()
	select {
	case ep.incoming <- relayIncoming{conn: wrapLimit(dstEnd, limit), from: fromPeer}:
	default:
		srcEnd.Close()
		dstEnd.Close()
		return nil, fmt.Errorf("%w: destination %q not accepting (status %d)",
			kernel.ErrMalformed, dstPeer, RelayStatusConnectionFailed)
	}
	return wrapLimit(srcEnd, limit), nil
}
