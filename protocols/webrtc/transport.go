package webrtc

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// This file provides the in-memory datagram transport used by the ICE
// agent / PeerConnection tests and by embedders that want to run two
// peers without sockets (the sandbox this package is developed in
// blocks some UDP reply paths, so loopback UDP is not a reliable test
// transport). It is also the seam a real UDP socket plugs into: the
// ICE agent only needs a net.PacketConn.

// MemAddr is the address type of a MemPacketConn. It carries an
// IP:port-shaped string so ICE host candidates and STUN
// XOR-MAPPED-ADDRESS values can be derived from it exactly as they
// would be from a UDP socket address.
type MemAddr struct{ s string }

func (a *MemAddr) Network() string { return "mem" }
func (a *MemAddr) String() string  { return a.s }

// ParseMemAddr builds a MemAddr from "ip:port".
func ParseMemAddr(s string) (*MemAddr, error) {
	if _, _, err := net.SplitHostPort(s); err != nil {
		return nil, fmt.Errorf("webrtc: bad mem address %q: %w", s, err)
	}
	return &MemAddr{s}, nil
}

// splitIPPort extracts IP and port from a net.Addr whose String() is
// "ip:port" (UDP and MemAddr both qualify). ok is false for other
// address shapes (e.g. mDNS ".local" host candidates, not supported).
func splitIPPort(a net.Addr) (net.IP, int, bool) {
	if a == nil {
		return nil, 0, false
	}
	if udp, ok := a.(*net.UDPAddr); ok {
		return udp.IP, udp.Port, true
	}
	host, portStr, err := net.SplitHostPort(a.String())
	if err != nil {
		return nil, 0, false
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portStr)
	if ip == nil || err != nil {
		return nil, 0, false
	}
	return ip, port, true
}

type memPacket struct {
	data []byte
	from net.Addr
}

// MemPacketConn is one end of an in-memory packet pipe. Datagrams are
// delivered whole, in order, unless a drop filter discards them.
// WriteTo ignores the destination address except that a third
// MemPacketConn can be wired in with ConnectTo for STUN-server tests:
// delivery always goes to the single peer set by NewMemPacketConnPair
// or ConnectTo. That models a connected socket, not a routed network.
type MemPacketConn struct {
	local *MemAddr

	mu       sync.Mutex
	peer     *MemPacketConn
	drop     func(p []byte) bool
	closed   bool
	readDL   time.Time
	writeDL  time.Time
	deadline time.Time

	inbox  chan memPacket
	done   chan struct{}
	once   sync.Once
	dlWake chan struct{} // closed/recreated when read deadline changes
}

// NewMemPacketConnPair returns two connected in-memory PacketConns
// with the given "ip:port" local addresses.
func NewMemPacketConnPair(aAddr, bAddr string) (*MemPacketConn, *MemPacketConn, error) {
	aa, err := ParseMemAddr(aAddr)
	if err != nil {
		return nil, nil, err
	}
	ba, err := ParseMemAddr(bAddr)
	if err != nil {
		return nil, nil, err
	}
	a := newMemPacketConn(aa)
	b := newMemPacketConn(ba)
	a.peer = b
	b.peer = a
	return a, b, nil
}

// NewMemPacketConn returns an unconnected in-memory PacketConn; wire
// it to a peer with ConnectTo (both directions must be wired).
func NewMemPacketConn(addr string) (*MemPacketConn, error) {
	a, err := ParseMemAddr(addr)
	if err != nil {
		return nil, err
	}
	return newMemPacketConn(a), nil
}

func newMemPacketConn(local *MemAddr) *MemPacketConn {
	return &MemPacketConn{
		local:  local,
		inbox:  make(chan memPacket, 512),
		done:   make(chan struct{}),
		dlWake: make(chan struct{}),
	}
}

// ConnectTo sets the peer datagrams are delivered to.
func (c *MemPacketConn) ConnectTo(peer *MemPacketConn) {
	c.mu.Lock()
	c.peer = peer
	c.mu.Unlock()
}

// SetDropFilter installs a loss-injection hook: datagrams for which f
// returns true are silently discarded on write. Used to exercise
// SCTP/ICE retransmission. Pass nil to clear.
func (c *MemPacketConn) SetDropFilter(f func(p []byte) bool) {
	c.mu.Lock()
	c.drop = f
	c.mu.Unlock()
}

func (c *MemPacketConn) LocalAddr() net.Addr { return c.local }

func (c *MemPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		dl := c.readDL
		if c.deadline.After(dl) {
			dl = c.deadline
		}
		wake := c.dlWake
		closed := c.closed
		c.mu.Unlock()
		if closed {
			// Drain what is already queued before reporting closed,
			// like a socket with buffered datagrams.
			select {
			case pkt := <-c.inbox:
				return copy(p, pkt.data), pkt.from, nil
			default:
				return 0, nil, net.ErrClosed
			}
		}
		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, timeoutErr{}
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timer = t.C
		}
		select {
		case pkt := <-c.inbox:
			return copy(p, pkt.data), pkt.from, nil
		case <-c.done:
			// loop to drain / report closed
		case <-wake:
			// deadline changed; recompute
		case <-timer:
			return 0, nil, timeoutErr{}
		}
	}
}

func (c *MemPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	peer, drop, closed := c.peer, c.drop, c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if peer == nil {
		return 0, errors.New("webrtc: mem packet conn not connected")
	}
	if drop != nil && drop(p) {
		return len(p), nil
	}
	pkt := memPacket{data: append([]byte(nil), p...), from: c.local}
	select {
	case peer.inbox <- pkt:
		return len(p), nil
	case <-peer.done:
		return 0, net.ErrClosed
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *MemPacketConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		close(c.done)
	})
	return nil
}

func (c *MemPacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.wakeLocked()
	c.mu.Unlock()
	return nil
}

func (c *MemPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.wakeLocked()
	c.mu.Unlock()
	return nil
}

func (c *MemPacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL = t
	c.mu.Unlock()
	return nil
}

func (c *MemPacketConn) wakeLocked() {
	close(c.dlWake)
	c.dlWake = make(chan struct{})
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "webrtc: i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// queuePacketConn is a virtual net.PacketConn fed by the ICE agent's
// demultiplexer (DTLS and SRTP streams). Writes go through the agent
// to the selected peer. It satisfies the net.PacketConn the dtls
// package's Client/Server constructors require.
type queuePacketConn struct {
	local  net.Addr
	remote func() net.Addr
	send   func(p []byte) error

	inbox chan memPacket
	done  chan struct{}
	once  sync.Once

	mu     sync.Mutex
	readDL time.Time
	dlWake chan struct{}
}

func newQueuePacketConn(local net.Addr, remote func() net.Addr, send func([]byte) error) *queuePacketConn {
	return &queuePacketConn{
		local: local, remote: remote, send: send,
		inbox: make(chan memPacket, 512), done: make(chan struct{}),
		dlWake: make(chan struct{}),
	}
}

// deliver queues an inbound datagram; returns false if the queue is
// full or closed (datagram dropped, as UDP would).
func (q *queuePacketConn) deliver(data []byte, from net.Addr) bool {
	select {
	case q.inbox <- memPacket{data: append([]byte(nil), data...), from: from}:
		return true
	default:
		return false
	}
}

func (q *queuePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		q.mu.Lock()
		dl, wake := q.readDL, q.dlWake
		q.mu.Unlock()
		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, timeoutErr{}
			}
			t := time.NewTimer(d)
			defer t.Stop()
			timer = t.C
		}
		select {
		case pkt := <-q.inbox:
			return copy(p, pkt.data), pkt.from, nil
		case <-q.done:
			select {
			case pkt := <-q.inbox:
				return copy(p, pkt.data), pkt.from, nil
			default:
				return 0, nil, net.ErrClosed
			}
		case <-wake:
		case <-timer:
			return 0, nil, timeoutErr{}
		}
	}
}

func (q *queuePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-q.done:
		return 0, net.ErrClosed
	default:
	}
	if err := q.send(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (q *queuePacketConn) Close() error {
	q.once.Do(func() { close(q.done) })
	return nil
}

func (q *queuePacketConn) LocalAddr() net.Addr { return q.local }

func (q *queuePacketConn) SetDeadline(t time.Time) error      { return q.SetReadDeadline(t) }
func (q *queuePacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (q *queuePacketConn) SetReadDeadline(t time.Time) error {
	q.mu.Lock()
	q.readDL = t
	close(q.dlWake)
	q.dlWake = make(chan struct{})
	q.mu.Unlock()
	return nil
}
