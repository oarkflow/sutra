//go:build linux

package tftp

import "syscall"

// soReusePort is SO_REUSEPORT on Linux (not exported by stdlib syscall).
const soReusePort = 15

// reuseControl sets SO_REUSEADDR/SO_REUSEPORT so a connected transfer
// socket can bind the server's UDP address.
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
