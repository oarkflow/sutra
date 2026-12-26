package wireguard

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// MemoryAddr is a net.Addr for in-memory transports. Use "host:port"
// form so cookie source-IP binding behaves as it does for UDP.
type MemoryAddr string

func (a MemoryAddr) Network() string { return "memory" }
func (a MemoryAddr) String() string  { return string(a) }

// MemoryHub is an in-memory datagram network: MemoryPacketConns
// registered on it exchange datagrams addressed by MemoryAddr, like
// UDP sockets on a LAN. It exists for tests and simulations; delivery
// is reliable and in-order per sender unless a receiver's buffer is
// full, in which case datagrams are dropped (UDP-like).
type MemoryHub struct {
	mu    sync.Mutex
	conns map[string]*MemoryPacketConn
}

func NewMemoryHub() *MemoryHub {
	return &MemoryHub{conns: make(map[string]*MemoryPacketConn)}
}

// Conn registers a new endpoint at addr ("host:port").
func (h *MemoryHub) Conn(addr string) (*MemoryPacketConn, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, taken := h.conns[addr]; taken {
		return nil, fmt.Errorf("wireguard: memory address %s already in use", addr)
	}
	c := &MemoryPacketConn{
		hub:   h,
		addr:  MemoryAddr(addr),
		inbox: make(chan memoryDatagram, 1024),
		done:  make(chan struct{}),
	}
	h.conns[addr] = c
	return c, nil
}

// Pair is a convenience for the common two-endpoint case.
func NewMemoryPacketConnPair() (a, b *MemoryPacketConn, err error) {
	hub := NewMemoryHub()
	a, err = hub.Conn("10.255.0.1:51820")
	if err != nil {
		return nil, nil, err
	}
	b, err = hub.Conn("10.255.0.2:51820")
	if err != nil {
		return nil, nil, err
	}
	return a, b, nil
}

type memoryDatagram struct {
	data []byte
	src  net.Addr
}

// MemoryPacketConn is a PacketConn on a MemoryHub.
type MemoryPacketConn struct {
	hub   *MemoryHub
	inbox chan memoryDatagram
	done  chan struct{}

	mu     sync.Mutex
	addr   MemoryAddr
	closed bool
	once   sync.Once
}

func (c *MemoryPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case dg := <-c.inbox:
		return copy(p, dg.data), dg.src, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *MemoryPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	closed, src := c.closed, c.addr
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	c.hub.mu.Lock()
	dst := c.hub.conns[addr.String()]
	c.hub.mu.Unlock()
	if dst == nil {
		return 0, fmt.Errorf("wireguard: memory network: no endpoint %s", addr)
	}
	dg := memoryDatagram{data: append([]byte(nil), p...), src: src}
	select {
	case dst.inbox <- dg:
	default: // receiver buffer full: drop, like UDP
	}
	return len(p), nil
}

func (c *MemoryPacketConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.hub.mu.Lock()
		for addr, conn := range c.hub.conns {
			if conn == c {
				delete(c.hub.conns, addr)
			}
		}
		c.hub.mu.Unlock()
		close(c.done)
	})
	return nil
}

func (c *MemoryPacketConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addr
}

// SetLocalAddr moves the endpoint to a new address (the old address
// stops receiving), simulating NAT rebinding / endpoint roaming.
func (c *MemoryPacketConn) SetLocalAddr(addr string) error {
	c.hub.mu.Lock()
	defer c.hub.mu.Unlock()
	if other, taken := c.hub.conns[addr]; taken && other != c {
		return fmt.Errorf("wireguard: memory address %s already in use", addr)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	delete(c.hub.conns, string(c.addr))
	c.addr = MemoryAddr(addr)
	c.hub.conns[addr] = c
	return nil
}

// Deadline methods satisfy net.PacketConn; deadlines are not
// supported on the in-memory transport.
func (c *MemoryPacketConn) SetDeadline(time.Time) error {
	return errors.New("wireguard: deadlines unsupported on MemoryPacketConn")
}
func (c *MemoryPacketConn) SetReadDeadline(time.Time) error {
	return errors.New("wireguard: deadlines unsupported on MemoryPacketConn")
}
func (c *MemoryPacketConn) SetWriteDeadline(time.Time) error {
	return errors.New("wireguard: deadlines unsupported on MemoryPacketConn")
}

// MemoryTUN is an in-memory TUN. A pair is cross-connected: packets
// written to one are read from the other, so a test can attach one
// end to a Device and act as the host stack on the other end.
type MemoryTUN struct {
	inbox chan []byte
	done  chan struct{}
	peer  *MemoryTUN
	once  sync.Once
}

func NewMemoryTUNPair() (a, b *MemoryTUN) {
	a = &MemoryTUN{inbox: make(chan []byte, 256), done: make(chan struct{})}
	b = &MemoryTUN{inbox: make(chan []byte, 256), done: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (t *MemoryTUN) ReadPacket(p []byte) (int, error) {
	select {
	case <-t.done:
		return 0, net.ErrClosed
	default:
	}
	select {
	case packet := <-t.inbox:
		return copy(p, packet), nil
	case <-t.done:
		return 0, net.ErrClosed
	}
}

func (t *MemoryTUN) WritePacket(p []byte) error {
	select {
	case <-t.done:
		return net.ErrClosed
	case <-t.peer.done:
		return net.ErrClosed
	default:
	}
	packet := append([]byte(nil), p...)
	select {
	case t.peer.inbox <- packet:
		return nil
	case <-t.done:
		return net.ErrClosed
	case <-t.peer.done:
		return net.ErrClosed
	}
}

// TryReadPacket returns a queued packet without blocking.
func (t *MemoryTUN) TryReadPacket() ([]byte, bool) {
	select {
	case packet := <-t.inbox:
		return packet, true
	default:
		return nil, false
	}
}

func (t *MemoryTUN) Close() error {
	t.once.Do(func() { close(t.done) })
	return nil
}
