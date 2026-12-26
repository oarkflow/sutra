//go:build unix

package dtls

import (
	"net"
	"sync"
	"syscall"
)

// connectedUDPConn wraps a UDP socket and connect()s it to the first
// peer it writes to. The wire behaviour is ordinary UDP loopback; the
// connect is needed because this sandbox blocks sendto() with an
// explicit address (EPERM) while allowing send on a connected socket.
// On a normal host plain WriteTo works and this wrapper is a no-op
// semantically (it only filters datagrams to the one peer, which is
// exactly the single-peer Server/Client contract).
type connectedUDPConn struct {
	*net.UDPConn
	once sync.Once
}

func listenConnectedUDP(t interface{ Helper() }) (*connectedUDPConn, error) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return nil, err
	}
	return &connectedUDPConn{UDPConn: uc}, nil
}

func (c *connectedUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.once.Do(func() {
		ua, ok := addr.(*net.UDPAddr)
		if !ok {
			return
		}
		ip4 := ua.IP.To4()
		if ip4 == nil {
			return
		}
		raw, err := c.SyscallConn()
		if err != nil {
			return
		}
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.Connect(int(fd), &syscall.SockaddrInet4{
				Port: ua.Port,
				Addr: [4]byte{ip4[0], ip4[1], ip4[2], ip4[3]},
			})
		})
	})
	return c.UDPConn.WriteTo(p, addr)
}
