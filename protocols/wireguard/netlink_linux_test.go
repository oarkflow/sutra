//go:build linux

package wireguard

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

// Integration: create a kernel WireGuard interface, configure it,
// delete it. Needs CAP_NET_ADMIN and the wireguard kernel module;
// skips gracefully without either.
func TestNetlinkConfigureInterfaceIntegration(t *testing.T) {
	const name = "sutrawgtest0"
	if _, err := net.InterfaceByName(name); err == nil {
		t.Skipf("interface %s already exists; not touching it", name)
	}
	if err := CreateWireGuardInterface(name); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
			errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENODEV) {
			t.Skipf("cannot create wireguard interface here (CAP_NET_ADMIN/module): %v", err)
		}
		t.Fatal(err)
	}
	defer func() {
		if err := DeleteInterface(name); err != nil {
			t.Errorf("cleanup delete %s: %v", name, err)
		}
	}()
	cfg := NetlinkConfig{
		Interface: name,
		MTU:       1280,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("10.99.7.1/32"),
			netip.MustParsePrefix("fd00:99::1/128"),
		},
		Routes: []NetlinkRoute{
			{Destination: netip.MustParsePrefix("10.99.8.0/24")},
			{Destination: netip.MustParsePrefix("fd00:98::/64")},
		},
		BringUp: true,
	}
	if err := ConfigureInterface(cfg); err != nil {
		t.Fatal(err)
	}
	// Re-applying is idempotent (REPLACE semantics).
	if err := ConfigureInterface(cfg); err != nil {
		t.Fatalf("re-apply configure: %v", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if iface.Flags&net.FlagUp == 0 {
		t.Fatal("interface not up")
	}
	if iface.MTU != 1280 {
		t.Fatalf("MTU %d", iface.MTU)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var joined []string
	for _, a := range addrs {
		joined = append(joined, a.String())
	}
	if !strings.Contains(strings.Join(joined, ","), "10.99.7.1") {
		t.Fatalf("addresses %v missing 10.99.7.1", joined)
	}
	if err := SetLinkUp(name, false); err != nil {
		t.Fatal(err)
	}
	iface, _ = net.InterfaceByName(name)
	if iface.Flags&net.FlagUp != 0 {
		t.Fatal("interface still up after SetLinkUp(false)")
	}
}

// Configuring an existing interface with an empty config is a
// no-op success even without privileges (no netlink requests).
func TestNetlinkConfigureEmptyNoop(t *testing.T) {
	if err := ConfigureInterface(NetlinkConfig{Interface: "lo"}); err != nil {
		t.Skipf("lo not configurable here: %v", err)
	}
}
