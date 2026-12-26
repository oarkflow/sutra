package wireguard

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// parseNLHeader splits an encoded message into header fields and
// payload, checking the length field.
func parseNLHeader(t *testing.T, msg []byte) (typ, flags uint16, seq uint32, payload []byte) {
	t.Helper()
	if len(msg) < 16 {
		t.Fatalf("message too short: %d bytes", len(msg))
	}
	if got := int(binary.NativeEndian.Uint32(msg)); got != len(msg) {
		t.Fatalf("nlmsg_len %d != message length %d", got, len(msg))
	}
	return binary.NativeEndian.Uint16(msg[4:]),
		binary.NativeEndian.Uint16(msg[6:]),
		binary.NativeEndian.Uint32(msg[8:]),
		msg[16:]
}

// parseAttrs decodes an rtattr stream into type -> data (first
// occurrence wins in the map; order is returned separately).
func parseAttrs(t *testing.T, b []byte) (map[uint16][]byte, []uint16) {
	t.Helper()
	attrs := make(map[uint16][]byte)
	var order []uint16
	for len(b) >= 4 {
		length := int(binary.NativeEndian.Uint16(b))
		typ := binary.NativeEndian.Uint16(b[2:])
		if length < 4 || length > len(b) {
			t.Fatalf("bad attr length %d (remaining %d)", length, len(b))
		}
		if _, seen := attrs[typ]; !seen {
			attrs[typ] = b[4:length]
		}
		order = append(order, typ)
		aligned := (length + 3) &^ 3
		if aligned >= len(b) {
			break
		}
		b = b[aligned:]
	}
	return attrs, order
}

func attrU32(t *testing.T, attrs map[uint16][]byte, typ uint16) uint32 {
	t.Helper()
	data, ok := attrs[typ]
	if !ok || len(data) != 4 {
		t.Fatalf("attr %d missing or %d bytes", typ, len(data))
	}
	return binary.NativeEndian.Uint32(data)
}

func TestNetlinkCreateWireGuardLinkEncoding(t *testing.T) {
	msg := buildCreateWireGuardLink("wg0", 77)
	typ, flags, seq, payload := parseNLHeader(t, msg)
	if typ != rtmNewLink || seq != 77 {
		t.Fatalf("type %d seq %d", typ, seq)
	}
	if flags != nlmFRequest|nlmFAck|nlmFCreate|nlmFExcl {
		t.Fatalf("flags %#x", flags)
	}
	if len(payload) < 16 {
		t.Fatal("short ifinfomsg")
	}
	attrs, _ := parseAttrs(t, payload[16:])
	if got := string(attrs[iflaIfName]); got != "wg0\x00" {
		t.Fatalf("IFLA_IFNAME %q", got)
	}
	info, ok := attrs[iflaLinkInfo]
	if !ok {
		t.Fatal("missing IFLA_LINKINFO")
	}
	nested, _ := parseAttrs(t, info)
	if got := string(nested[iflaInfoKind]); got != "wireguard\x00" {
		t.Fatalf("IFLA_INFO_KIND %q", got)
	}
}

func TestNetlinkDeleteAndConfigureLinkEncoding(t *testing.T) {
	typ, flags, _, payload := parseNLHeader(t, buildDeleteLink("wg0", 1))
	if typ != rtmDelLink || flags != nlmFRequest|nlmFAck {
		t.Fatalf("delete type %d flags %#x", typ, flags)
	}
	attrs, _ := parseAttrs(t, payload[16:])
	if string(attrs[iflaIfName]) != "wg0\x00" {
		t.Fatal("delete missing ifname")
	}

	up := true
	typ, _, _, payload = parseNLHeader(t, buildConfigureLink(7, 1280, &up, 2))
	if typ != rtmNewLink {
		t.Fatalf("configure type %d", typ)
	}
	if index := int32(binary.NativeEndian.Uint32(payload[4:])); index != 7 {
		t.Fatalf("ifindex %d", index)
	}
	if flags32 := binary.NativeEndian.Uint32(payload[8:]); flags32&iffUp == 0 {
		t.Fatal("IFF_UP not set in flags")
	}
	if change := binary.NativeEndian.Uint32(payload[12:]); change&iffUp == 0 {
		t.Fatal("IFF_UP not set in change mask")
	}
	attrs, _ = parseAttrs(t, payload[16:])
	if mtu := attrU32(t, attrs, iflaMTU); mtu != 1280 {
		t.Fatalf("MTU attr %d", mtu)
	}

	down := false
	_, _, _, payload = parseNLHeader(t, buildConfigureLink(7, 0, &down, 3))
	if flags32 := binary.NativeEndian.Uint32(payload[8:]); flags32&iffUp != 0 {
		t.Fatal("IFF_UP set for link-down")
	}
	if change := binary.NativeEndian.Uint32(payload[12:]); change&iffUp == 0 {
		t.Fatal("change mask missing IFF_UP for link-down")
	}
	if len(payload) != 16 {
		t.Fatal("MTU attr present when mtu=0")
	}
}

func TestNetlinkAddAddressEncoding(t *testing.T) {
	// IPv4: IFA_LOCAL + IFA_ADDRESS, host bits preserved.
	typ, flags, _, payload := parseNLHeader(t,
		buildAddAddress(7, netip.MustParsePrefix("10.0.0.1/24"), 5))
	if typ != rtmNewAddr || flags != nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace {
		t.Fatalf("addr type %d flags %#x", typ, flags)
	}
	if payload[0] != afInet || payload[1] != 24 {
		t.Fatalf("family %d prefixlen %d", payload[0], payload[1])
	}
	if index := binary.NativeEndian.Uint32(payload[4:]); index != 7 {
		t.Fatalf("ifindex %d", index)
	}
	attrs, _ := parseAttrs(t, payload[8:])
	want := []byte{10, 0, 0, 1}
	if !bytes.Equal(attrs[ifaLocal], want) || !bytes.Equal(attrs[ifaAddress], want) {
		t.Fatalf("v4 attrs local=%v address=%v", attrs[ifaLocal], attrs[ifaAddress])
	}

	// IPv6: IFA_ADDRESS only.
	_, _, _, payload = parseNLHeader(t,
		buildAddAddress(7, netip.MustParsePrefix("fd00::1/128"), 6))
	if payload[0] != afInet6 || payload[1] != 128 {
		t.Fatalf("v6 family %d prefixlen %d", payload[0], payload[1])
	}
	attrs, _ = parseAttrs(t, payload[8:])
	if _, ok := attrs[ifaLocal]; ok {
		t.Fatal("v6 address should not carry IFA_LOCAL")
	}
	if len(attrs[ifaAddress]) != 16 || attrs[ifaAddress][0] != 0xfd {
		t.Fatalf("v6 address attr %v", attrs[ifaAddress])
	}
}

func TestNetlinkAddRouteEncoding(t *testing.T) {
	// On-link route via the tunnel, main table.
	typ, _, _, payload := parseNLHeader(t, buildAddRoute(7, NetlinkRoute{
		Destination: netip.MustParsePrefix("10.0.0.0/24"),
	}, 9))
	if typ != rtmNewRoute {
		t.Fatalf("route type %d", typ)
	}
	if payload[0] != afInet || payload[1] != 24 || payload[4] != rtTableMain ||
		payload[5] != rtProtoStatic || payload[6] != rtScopeLink || payload[7] != rtnUnicast {
		t.Fatalf("rtmsg header %v", payload[:12])
	}
	attrs, _ := parseAttrs(t, payload[12:])
	if !bytes.Equal(attrs[rtaDst], []byte{10, 0, 0, 0}) {
		t.Fatalf("RTA_DST %v", attrs[rtaDst])
	}
	if oif := attrU32(t, attrs, rtaOIF); oif != 7 {
		t.Fatalf("RTA_OIF %d", oif)
	}
	if _, ok := attrs[rtaGateway]; ok {
		t.Fatal("gateway attr on on-link route")
	}

	// Default route with gateway, big table ID, metric.
	_, _, _, payload = parseNLHeader(t, buildAddRoute(7, NetlinkRoute{
		Destination: netip.MustParsePrefix("0.0.0.0/0"),
		Gateway:     netip.MustParseAddr("10.0.0.254"),
		Table:       1000,
		Metric:      50,
	}, 10))
	if payload[1] != 0 || payload[4] != 0 || payload[6] != rtScopeUniverse {
		t.Fatalf("default rtmsg header %v", payload[:12])
	}
	attrs, _ = parseAttrs(t, payload[12:])
	if _, ok := attrs[rtaDst]; ok {
		t.Fatal("RTA_DST present on default route")
	}
	if !bytes.Equal(attrs[rtaGateway], []byte{10, 0, 0, 254}) {
		t.Fatalf("RTA_GATEWAY %v", attrs[rtaGateway])
	}
	if table := attrU32(t, attrs, rtaTable); table != 1000 {
		t.Fatalf("RTA_TABLE %d", table)
	}
	if metric := attrU32(t, attrs, rtaPriority); metric != 50 {
		t.Fatalf("RTA_PRIORITY %d", metric)
	}

	// Small table ID goes in the rtmsg table byte, no RTA_TABLE.
	_, _, _, payload = parseNLHeader(t, buildAddRoute(7, NetlinkRoute{
		Destination: netip.MustParsePrefix("fd00::/8"), Table: 100,
	}, 11))
	if payload[0] != afInet6 || payload[4] != 100 {
		t.Fatalf("v6 rtmsg header %v", payload[:12])
	}
	attrs, _ = parseAttrs(t, payload[12:])
	if _, ok := attrs[rtaTable]; ok {
		t.Fatal("RTA_TABLE present for small table ID")
	}
}

func TestNetlinkValidation(t *testing.T) {
	for _, name := range []string{"", "this-name-is-too-long", "a/b", "a b"} {
		if err := CreateWireGuardInterface(name); err == nil {
			t.Fatalf("invalid interface name %q accepted", name)
		}
		if err := DeleteInterface(name); err == nil {
			t.Fatalf("invalid interface name %q accepted (delete)", name)
		}
	}
	bad := []NetlinkConfig{
		{Interface: ""},
		{Interface: "wg0", MTU: -1},
		{Interface: "wg0", MTU: 70000},
		{Interface: "wg0", Addresses: []netip.Prefix{{}}},
		{Interface: "wg0", Routes: []NetlinkRoute{{}}},
		{Interface: "wg0", Routes: []NetlinkRoute{{
			Destination: netip.MustParsePrefix("10.0.0.0/8"),
			Gateway:     netip.MustParseAddr("fd00::1"), // family mismatch
		}}},
	}
	for i, cfg := range bad {
		if err := ConfigureInterface(cfg); err == nil {
			t.Fatalf("bad config %d accepted: %+v", i, cfg)
		}
	}
	// Nonexistent interface: an error on every platform (not-found
	// on Linux, unsupported elsewhere) — never a silent success.
	if err := ConfigureInterface(NetlinkConfig{
		Interface: "sutra-no-such-if0", BringUp: true,
	}); err == nil {
		t.Fatal("configure of nonexistent interface succeeded")
	}
	if err := SetLinkUp("sutra-no-such-if0", true); err == nil {
		t.Fatal("SetLinkUp on nonexistent interface succeeded")
	}
}
