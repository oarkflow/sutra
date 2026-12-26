package wireguard

import "errors"

// ErrFwMarkUnsupported is returned when a fwmark is requested on a
// platform without SO_MARK support in this package (non-Linux), or
// on a PacketConn that does not expose a socket file descriptor.
// It is an error, not a silent no-op: a caller who configured a
// fwmark for policy routing must learn that it was not applied.
var ErrFwMarkUnsupported = errors.New("wireguard: fwmark (SO_MARK) not supported on this platform or connection (Linux socket required)")

// SetFwMark sets the SO_MARK fwmark on a UDP PacketConn (Linux
// only, requires CAP_NET_ADMIN). DeviceConfig.FwMark applies this
// automatically at Start; SetFwMark is for callers managing their
// own socket. A mark of 0 clears the mark.
func SetFwMark(conn PacketConn, mark uint32) error {
	return setFwMark(conn, mark)
}

// FwMark returns the SO_MARK fwmark currently set on a UDP
// PacketConn (Linux only).
func FwMark(conn PacketConn) (uint32, error) {
	return getFwMark(conn)
}
