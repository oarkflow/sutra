//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package tftp

import "syscall"

// reuseControl is a no-op where SO_REUSEPORT is unavailable; transfer
// sockets fall back to ephemeral TIDs.
func reuseControl(network, address string, c syscall.RawConn) error {
	return nil
}
