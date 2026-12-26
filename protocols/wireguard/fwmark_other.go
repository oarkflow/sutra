//go:build !linux

package wireguard

// SO_MARK is a Linux socket option. On other platforms a requested
// fwmark is an error (ErrFwMarkUnsupported), not a silent no-op, so
// policy-routing assumptions fail loudly at Start instead of
// blackholing traffic later.

func setFwMark(conn PacketConn, mark uint32) error {
	return ErrFwMarkUnsupported
}

func getFwMark(conn PacketConn) (uint32, error) {
	return 0, ErrFwMarkUnsupported
}
