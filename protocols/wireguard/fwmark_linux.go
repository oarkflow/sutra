//go:build linux

package wireguard

import (
	"fmt"
	"syscall"
)

// Linux SO_MARK: outgoing packets from the socket carry the fwmark,
// so policy routing (ip rule fwmark ...) can keep the encrypted
// underlay traffic out of the tunnel's own routes — the wg-quick
// FwMark setting. Setting it requires CAP_NET_ADMIN; without it the
// setsockopt fails with EPERM and the error is returned, never
// swallowed.

type syscallConner interface {
	SyscallConn() (syscall.RawConn, error)
}

func rawConnOf(conn PacketConn) (syscall.RawConn, error) {
	sc, ok := conn.(syscallConner)
	if !ok {
		return nil, fmt.Errorf("%w: %T does not expose a file descriptor", ErrFwMarkUnsupported, conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("wireguard: fwmark: %w", err)
	}
	return raw, nil
}

func setFwMark(conn PacketConn, mark uint32) error {
	raw, err := rawConnOf(conn)
	if err != nil {
		return err
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
	}); err != nil {
		return fmt.Errorf("wireguard: fwmark control: %w", err)
	}
	if opErr != nil {
		return fmt.Errorf("wireguard: setsockopt SO_MARK %d (requires CAP_NET_ADMIN): %w", mark, opErr)
	}
	return nil
}

func getFwMark(conn PacketConn) (uint32, error) {
	raw, err := rawConnOf(conn)
	if err != nil {
		return 0, err
	}
	var mark int
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		mark, opErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
	}); err != nil {
		return 0, fmt.Errorf("wireguard: fwmark control: %w", err)
	}
	if opErr != nil {
		return 0, fmt.Errorf("wireguard: getsockopt SO_MARK: %w", opErr)
	}
	return uint32(mark), nil
}
