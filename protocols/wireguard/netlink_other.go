//go:build !linux

package wireguard

// Netlink interface configuration is Linux-only. The operations
// still validate their arguments first, so config errors are the
// same on every platform; a valid config gets
// ErrNetlinkUnsupported.

func CreateWireGuardInterface(name string) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	return ErrNetlinkUnsupported
}

func DeleteInterface(name string) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	return ErrNetlinkUnsupported
}

func SetLinkUp(name string, up bool) error {
	if err := validateInterfaceName(name); err != nil {
		return err
	}
	return ErrNetlinkUnsupported
}

func ConfigureInterface(cfg NetlinkConfig) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	return ErrNetlinkUnsupported
}
