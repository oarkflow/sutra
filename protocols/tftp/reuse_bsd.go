//go:build darwin || freebsd || netbsd || openbsd

package tftp

import "syscall"

// soReusePort is SO_REUSEPORT on Darwin/BSD.
const soReusePort = 0x0200

func reuseControl(network, address string, c syscall.RawConn) error {
	var opErr error
	err := c.Control(func(fd uintptr) {
		syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
	})
	if err != nil {
		return err
	}
	return opErr
}
