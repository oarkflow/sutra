package wireguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Netlink (NETLINK_ROUTE) interface configuration, Linux only.
//
// This is the subset wg-quick performs with `ip link` / `ip addr` /
// `ip route`: create a kernel WireGuard interface, set MTU, bring a
// link up, add addresses, add routes. Messages are encoded by hand
// (pure Go, no x/sys/unix) and sent over an AF_NETLINK socket; the
// encoding half is platform-independent and unit-tested everywhere,
// the socket half is Linux-only and needs CAP_NET_ADMIN — without
// it, operations fail with the kernel's EPERM wrapped, never
// silently.
//
// Two ways to use it:
//   - With the userspace Device: OpenTUN creates the interface,
//     ConfigureInterface addresses/routes/ups it.
//   - CreateWireGuardInterface creates a kernel WireGuard interface
//     (kind "wireguard"); configuring its keys/peers needs the
//     kernel generic-netlink WireGuard family, which this package
//     does not implement — the Device does not drive it.
//
// Not implemented: address/route deletion, policy-routing rules
// (ip rule fwmark ...), DNS configuration, link down on teardown
// (SetLinkUp(name, false) and DeleteInterface cover manual cleanup).

// ErrNetlinkUnsupported is returned by the netlink operations on
// non-Linux platforms.
var ErrNetlinkUnsupported = errors.New("wireguard: netlink interface configuration not supported on this platform (Linux only)")

// NetlinkRoute is one route to add via the configured interface.
type NetlinkRoute struct {
	// Destination is the route prefix (masked before use).
	Destination netip.Prefix
	// Gateway, if valid, is the next hop; its family must match
	// Destination. Zero means on-link via the interface.
	Gateway netip.Addr
	// Table is the routing table ID; 0 means the main table (254).
	// IDs above 255 are sent via RTA_TABLE.
	Table uint32
	// Metric is the route priority; 0 leaves the kernel default.
	Metric uint32
}

// NetlinkConfig describes interface configuration applied by
// ConfigureInterface. Zero fields are skipped, so a config with only
// Addresses just adds addresses.
type NetlinkConfig struct {
	// Interface is the existing interface name (e.g. from
	// LinuxTUN.Name, or one created by CreateWireGuardInterface).
	Interface string
	// MTU, if > 0, is set on the link.
	MTU int
	// Addresses are added to the interface (bare host prefixes like
	// 10.0.0.1/32 are the WireGuard norm). Adding an address that
	// already exists replaces it, so re-applying a config is safe.
	Addresses []netip.Prefix
	// Routes are added via the interface.
	Routes []NetlinkRoute
	// BringUp brings the link up (IFF_UP). ConfigureInterface never
	// brings a link down; use SetLinkUp for that.
	BringUp bool
}

func validateInterfaceName(name string) error {
	if name == "" || len(name) >= 16 || strings.ContainsAny(name, "/\x00 \t") {
		return fmt.Errorf("wireguard: invalid interface name %q", name)
	}
	return nil
}

func (c NetlinkConfig) validate() error {
	if err := validateInterfaceName(c.Interface); err != nil {
		return err
	}
	if c.MTU < 0 || c.MTU > 65535 {
		return fmt.Errorf("wireguard: invalid MTU %d", c.MTU)
	}
	for _, a := range c.Addresses {
		if !a.IsValid() {
			return fmt.Errorf("wireguard: invalid interface address %v", a)
		}
	}
	for _, r := range c.Routes {
		if err := r.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (r NetlinkRoute) validate() error {
	if !r.Destination.IsValid() {
		return fmt.Errorf("wireguard: invalid route destination %v", r.Destination)
	}
	if r.Gateway.IsValid() && r.Gateway.Unmap().Is4() != r.Destination.Addr().Unmap().Is4() {
		return fmt.Errorf("wireguard: route gateway %s family does not match destination %s",
			r.Gateway, r.Destination)
	}
	return nil
}

// --- NETLINK_ROUTE message encoding (Linux UAPI values) ---

const (
	nlmsgError = 2
	nlmsgDone  = 3

	rtmNewLink  = 16
	rtmDelLink  = 17
	rtmNewAddr  = 20
	rtmNewRoute = 24

	nlmFRequest = 0x0001
	nlmFAck     = 0x0004
	nlmFReplace = 0x0100
	nlmFExcl    = 0x0200
	nlmFCreate  = 0x0400

	iflaIfName   = 3
	iflaMTU      = 4
	iflaLinkInfo = 18
	iflaInfoKind = 1

	ifaAddress = 1
	ifaLocal   = 2

	rtaDst      = 1
	rtaOIF      = 4
	rtaGateway  = 5
	rtaPriority = 6
	rtaTable    = 15

	rtTableMain     = 254
	rtProtoStatic   = 4
	rtScopeUniverse = 0
	rtScopeLink     = 253
	rtnUnicast      = 1

	iffUp = 0x1

	afInet  = 2
	afInet6 = 10
)

func familyOf(addr netip.Addr) byte {
	if addr.Unmap().Is4() {
		return afInet
	}
	return afInet6
}

func addrBytes(addr netip.Addr) []byte {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return b[:]
	}
	b := addr.As16()
	return b[:]
}

// appendAttr appends one rtattr (len, type, data, padding to 4).
func appendAttr(b []byte, typ uint16, data []byte) []byte {
	length := 4 + len(data)
	b = binary.NativeEndian.AppendUint16(b, uint16(length))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func appendAttrU32(b []byte, typ uint16, v uint32) []byte {
	var data [4]byte
	binary.NativeEndian.PutUint32(data[:], v)
	return appendAttr(b, typ, data[:])
}

func appendAttrString(b []byte, typ uint16, s string) []byte {
	return appendAttr(b, typ, append([]byte(s), 0))
}

// nlMessage wraps a payload in an nlmsghdr.
func nlMessage(typ, flags uint16, seq uint32, payload []byte) []byte {
	msg := make([]byte, 16, 16+len(payload))
	binary.NativeEndian.PutUint32(msg[0:], uint32(16+len(payload)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags)
	binary.NativeEndian.PutUint32(msg[8:], seq)
	// pid (msg[12:]) stays 0: the kernel assigns the port ID.
	return append(msg, payload...)
}

// ifinfomsgPayload builds struct ifinfomsg + attributes.
func ifinfomsgPayload(index int32, flags, change uint32, attrs []byte) []byte {
	p := make([]byte, 16)
	// family (0 = AF_UNSPEC), pad, type: all zero.
	binary.NativeEndian.PutUint32(p[4:], uint32(index))
	binary.NativeEndian.PutUint32(p[8:], flags)
	binary.NativeEndian.PutUint32(p[12:], change)
	return append(p, attrs...)
}

// buildCreateWireGuardLink encodes RTM_NEWLINK creating a kernel
// WireGuard interface: IFLA_IFNAME + nested IFLA_LINKINFO /
// IFLA_INFO_KIND "wireguard".
func buildCreateWireGuardLink(name string, seq uint32) []byte {
	var attrs []byte
	attrs = appendAttrString(attrs, iflaIfName, name)
	var info []byte
	info = appendAttrString(info, iflaInfoKind, "wireguard")
	attrs = appendAttr(attrs, iflaLinkInfo, info)
	return nlMessage(rtmNewLink, nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl,
		seq, ifinfomsgPayload(0, 0, 0, attrs))
}

// buildDeleteLink encodes RTM_DELLINK for a named interface.
func buildDeleteLink(name string, seq uint32) []byte {
	attrs := appendAttrString(nil, iflaIfName, name)
	return nlMessage(rtmDelLink, nlmFRequest|nlmFAck, seq,
		ifinfomsgPayload(0, 0, 0, attrs))
}

// buildConfigureLink encodes RTM_NEWLINK setting MTU (if > 0) and/or
// link state (up != nil) on an interface index.
func buildConfigureLink(index int32, mtu int, up *bool, seq uint32) []byte {
	var flags, change uint32
	if up != nil {
		change |= iffUp
		if *up {
			flags |= iffUp
		}
	}
	var attrs []byte
	if mtu > 0 {
		attrs = appendAttrU32(attrs, iflaMTU, uint32(mtu))
	}
	return nlMessage(rtmNewLink, nlmFRequest|nlmFAck, seq,
		ifinfomsgPayload(index, flags, change, attrs))
}

// buildAddAddress encodes RTM_NEWADDR for one interface address.
// IPv4 gets IFA_LOCAL + IFA_ADDRESS (point-to-point form, as
// `ip addr add 10.0.0.1/32 dev wg0` sends); IPv6 gets IFA_ADDRESS.
func buildAddAddress(index int32, prefix netip.Prefix, seq uint32) []byte {
	addr := prefix.Addr().Unmap()
	p := make([]byte, 8) // struct ifaddrmsg
	p[0] = familyOf(addr)
	p[1] = byte(prefix.Bits())
	// flags, scope: zero (universe).
	binary.NativeEndian.PutUint32(p[4:], uint32(index))
	data := addrBytes(addr)
	if addr.Is4() {
		p = appendAttr(p, ifaLocal, data)
	}
	p = appendAttr(p, ifaAddress, data)
	return nlMessage(rtmNewAddr, nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace, seq, p)
}

// buildAddRoute encodes RTM_NEWROUTE for one route via an interface
// index.
func buildAddRoute(index int32, route NetlinkRoute, seq uint32) []byte {
	dst := route.Destination.Masked()
	addr := dst.Addr().Unmap()
	p := make([]byte, 12) // struct rtmsg
	p[0] = familyOf(addr)
	p[1] = byte(dst.Bits()) // dst_len
	// src_len, tos: zero.
	table := route.Table
	if table == 0 {
		table = rtTableMain
	}
	if table <= 255 {
		p[4] = byte(table)
	} // else table byte stays 0 (RT_TABLE_UNSPEC) + RTA_TABLE below
	p[5] = rtProtoStatic
	if route.Gateway.IsValid() {
		p[6] = rtScopeUniverse
	} else {
		p[6] = rtScopeLink // on-link via the tunnel interface
	}
	p[7] = rtnUnicast
	// flags (p[8:12]): zero.
	if dst.Bits() > 0 {
		p = appendAttr(p, rtaDst, addrBytes(addr))
	} // default route: RTA_DST omitted, as iproute2 sends it
	if route.Gateway.IsValid() {
		p = appendAttr(p, rtaGateway, addrBytes(route.Gateway))
	}
	p = appendAttrU32(p, rtaOIF, uint32(index))
	if table > 255 {
		p = appendAttrU32(p, rtaTable, table)
	}
	if route.Metric > 0 {
		p = appendAttrU32(p, rtaPriority, route.Metric)
	}
	return nlMessage(rtmNewRoute, nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace, seq, p)
}
