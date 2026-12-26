//go:build linux

package wireguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
)

// Linux NETLINK_ROUTE transport: one short-lived AF_NETLINK socket
// per operation, request + ACK (NLMSG_ERROR with error 0). Kernel
// errors are returned as wrapped syscall.Errno values, so callers
// can errors.Is(err, syscall.EPERM) for the usual missing
// CAP_NET_ADMIN case.

var netlinkSeq atomic.Uint32

type netlinkConn struct {
	fd int
}

func dialNetlink() (*netlinkConn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK,
		syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("wireguard: netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("wireguard: netlink bind: %w", err)
	}
	// Bound every request: a wedged kernel reply must not hang the
	// caller forever.
	tv := syscall.Timeval{Sec: 5}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("wireguard: netlink rcvtimeo: %w", err)
	}
	return &netlinkConn{fd: fd}, nil
}

func (c *netlinkConn) close() { syscall.Close(c.fd) }

// request sends one message (built with the returned sequence
// number) and waits for its ACK.
func (c *netlinkConn) request(build func(seq uint32) []byte) error {
	seq := netlinkSeq.Add(1)
	msg := build(seq)
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(c.fd, msg, 0, dst); err != nil {
		return fmt.Errorf("wireguard: netlink send: %w", err)
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := syscall.Recvfrom(c.fd, buf, 0)
		if err != nil {
			return fmt.Errorf("wireguard: netlink recv: %w", err)
		}
		// One datagram may carry several nlmsghdr-framed replies.
		for rest := buf[:n]; len(rest) >= 16; {
			length := int(binary.NativeEndian.Uint32(rest[0:]))
			if length < 16 || length > len(rest) {
				return errors.New("wireguard: netlink: malformed reply header")
			}
			typ := binary.NativeEndian.Uint16(rest[4:])
			replySeq := binary.NativeEndian.Uint32(rest[8:])
			payload := rest[16:length]
			if replySeq == seq {
				switch typ {
				case nlmsgError:
					if len(payload) < 4 {
						return errors.New("wireguard: netlink: short error reply")
					}
					code := int32(binary.NativeEndian.Uint32(payload))
					if code == 0 {
						return nil // ACK
					}
					errno := syscall.Errno(-code)
					if errno == syscall.EPERM || errno == syscall.EACCES {
						return fmt.Errorf("wireguard: netlink operation not permitted (requires CAP_NET_ADMIN): %w", errno)
					}
					return fmt.Errorf("wireguard: netlink operation failed: %w", errno)
				case nlmsgDone:
					return nil
				}
			}
			// Advance, honouring 4-byte alignment.
			aligned := (length + 3) &^ 3
			if aligned >= len(rest) {
				break
			}
			rest = rest[aligned:]
		}
	}
}

func netlinkRequest(what string, build func(seq uint32) []byte) error {
	conn, err := dialNetlink()
	if err != nil {
		return err
	}
	defer conn.close()
	if err := conn.request(build); err != nil {
		return fmt.Errorf("wireguard: %s: %w", what, err)
	}
	return nil
}

// CreateWireGuardInterface creates a kernel WireGuard interface
// (RTM_NEWLINK, kind "wireguard"), like `ip link add dev NAME type
// wireguard`. It fails with EEXIST if the name is taken and EPERM
// without CAP_NET_ADMIN. Note: this package's Device is userspace
// and does not drive a kernel interface; for the Device, use
// OpenTUN + ConfigureInterface.
func CreateWireGuardInterface(name string) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	return netlinkRequest("create wireguard interface "+name, func(seq uint32) []byte {
		return buildCreateWireGuardLink(name, seq)
	})
}

// DeleteInterface deletes an interface by name (RTM_DELLINK), like
// `ip link del dev NAME`. Deleting a TUN interface also closes the
// device side; prefer closing the LinuxTUN for those.
func DeleteInterface(name string) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	return netlinkRequest("delete interface "+name, func(seq uint32) []byte {
		return buildDeleteLink(name, seq)
	})
}

// SetLinkUp brings an interface up or down (IFF_UP).
func SetLinkUp(name string, up bool) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("wireguard: interface %q: %w", name, err)
	}
	return netlinkRequest(fmt.Sprintf("set link %s up=%v", name, up), func(seq uint32) []byte {
		return buildConfigureLink(int32(iface.Index), 0, &up, seq)
	})
}

// ConfigureInterface applies cfg to an existing interface: MTU and
// link-up first, then addresses, then routes. It is not atomic —
// on error, earlier steps stay applied and the error names the step
// that failed. Re-applying the same config is safe (addresses and
// routes use REPLACE semantics).
func ConfigureInterface(cfg NetlinkConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return fmt.Errorf("wireguard: interface %q: %w", cfg.Interface, err)
	}
	index := int32(iface.Index)
	conn, err := dialNetlink()
	if err != nil {
		return err
	}
	defer conn.close()
	step := func(what string, build func(seq uint32) []byte) error {
		if err := conn.request(build); err != nil {
			return fmt.Errorf("wireguard: configure %s: %s: %w", cfg.Interface, what, err)
		}
		return nil
	}
	if cfg.MTU > 0 || cfg.BringUp {
		var up *bool
		if cfg.BringUp {
			up = &cfg.BringUp
		}
		if err := step("link mtu/up", func(seq uint32) []byte {
			return buildConfigureLink(index, cfg.MTU, up, seq)
		}); err != nil {
			return err
		}
	}
	for _, addr := range cfg.Addresses {
		if err := step("add address "+addr.String(), func(seq uint32) []byte {
			return buildAddAddress(index, addr, seq)
		}); err != nil {
			return err
		}
	}
	for _, route := range cfg.Routes {
		if err := step("add route "+route.Destination.String(), func(seq uint32) []byte {
			return buildAddRoute(index, route, seq)
		}); err != nil {
			return err
		}
	}
	return nil
}
