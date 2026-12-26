//go:build !linux

package wireguard

// LinuxTUN is a stub on non-Linux platforms so cross-platform code
// referencing the type still compiles.
type LinuxTUN struct{}

func OpenTUN(name string) (*LinuxTUN, error) { return nil, ErrTUNUnsupported }

func (t *LinuxTUN) Name() string                     { return "" }
func (t *LinuxTUN) ReadPacket(p []byte) (int, error) { return 0, ErrTUNUnsupported }
func (t *LinuxTUN) WritePacket(p []byte) error       { return ErrTUNUnsupported }
func (t *LinuxTUN) Close() error                     { return ErrTUNUnsupported }
