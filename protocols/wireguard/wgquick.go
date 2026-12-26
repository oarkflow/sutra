package wireguard

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// wg-quick configuration files: [Interface] + [Peer] sections.
//
// ParseQuickConfig parses the format wg-quick consumes, including
// the wg-quick-only keys (Address, DNS, MTU, Table, SaveConfig and
// the PreUp/PostUp/PreDown/PostDown hooks). Hooks are recorded,
// never executed by parsing or by building a Device; running them
// is an explicit opt-in via ExecHooks, because a config file is
// shell code if you let it be.
//
// From a parsed config you can get:
//   - DeviceConfig + []PeerConfig (DeviceConfig method), or a ready
//     Device with peers added (NewDevice method; not started),
//   - a NetlinkConfig for ConfigureInterface (NetlinkConfig
//     method): addresses, MTU, link-up, and routes from peers'
//     AllowedIPs unless Table = off,
//   - canonical wg-quick text (String), which re-parses to the same
//     config.
//
// Not applied anywhere by this package: DNS (no resolvconf
// integration), SaveConfig (no write-back on shutdown), and the
// policy-routing rules wg-quick installs for FwMark/Table = auto
// with a default route (ip rule ...). Those stay the caller's job;
// the values are preserved for rendering and inspection.

// QuickConfig is a parsed wg-quick file.
type QuickConfig struct {
	// Name is the interface name (wg-quick takes it from the file
	// name, e.g. wg0.conf). It is not part of the file format and
	// is not rendered; it is used for %i substitution in hooks and
	// as the interface name in NetlinkConfig.
	Name string
	// HookRunner, if set, executes one hook command for ExecHooks.
	// Nil uses `sh -c`. Not rendered.
	HookRunner func(command string) error

	Interface QuickInterface
	Peers     []QuickPeer
}

// QuickInterface is the [Interface] section.
type QuickInterface struct {
	PrivateKey [32]byte
	ListenPort int    // 0 = unset (ephemeral)
	FwMark     uint32 // meaningful only if FwMarkSet
	FwMarkSet  bool   // FwMark key present ("off" parses to set + 0)
	Address    []netip.Prefix
	DNS        []string // resolver IPs and/or search domains, as written
	MTU        int      // 0 = unset
	Table      string   // "", "auto", "off", or a table number as written
	SaveConfig bool
	PreUp      []string
	PostUp     []string
	PreDown    []string
	PostDown   []string
}

// QuickPeer is one [Peer] section.
type QuickPeer struct {
	PublicKey    [32]byte
	PresharedKey [32]byte
	// HasPresharedKey distinguishes "no preshared key" from an
	// all-zero one (both are cryptographically the zero PSK, but
	// rendering preserves what the file said).
	HasPresharedKey     bool
	AllowedIPs          []netip.Prefix
	Endpoint            string
	PersistentKeepalive int // seconds; 0 = off/unset
}

// HookStage identifies a hook list for ExecHooks.
type HookStage int

const (
	HookPreUp HookStage = iota
	HookPostUp
	HookPreDown
	HookPostDown
)

func (s HookStage) String() string {
	switch s {
	case HookPreUp:
		return "PreUp"
	case HookPostUp:
		return "PostUp"
	case HookPreDown:
		return "PreDown"
	case HookPostDown:
		return "PostDown"
	}
	return fmt.Sprintf("HookStage(%d)", int(s))
}

func (c *QuickConfig) hooks(stage HookStage) []string {
	switch stage {
	case HookPreUp:
		return c.Interface.PreUp
	case HookPostUp:
		return c.Interface.PostUp
	case HookPreDown:
		return c.Interface.PreDown
	case HookPostDown:
		return c.Interface.PostDown
	}
	return nil
}

// ExecHooks runs one stage's hook commands in order, substituting
// %i with the interface name (QuickConfig.Name), and stops at the
// first failure. This is the opt-in execution path: nothing else in
// this package runs hooks. Only call it for config files you trust
// — hooks are arbitrary shell commands (default runner: sh -c).
func (c *QuickConfig) ExecHooks(stage HookStage) error {
	runner := c.HookRunner
	if runner == nil {
		runner = func(command string) error {
			out, err := exec.Command("sh", "-c", command).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	for _, hook := range c.hooks(stage) {
		command := strings.ReplaceAll(hook, "%i", c.Name)
		if err := runner(command); err != nil {
			return fmt.Errorf("wireguard: %s hook %q: %w", stage, command, err)
		}
	}
	return nil
}

// ParseQuickConfig parses wg-quick config text. Keys are matched
// case-insensitively and rendered canonically; unknown keys and
// sections are errors (with line numbers), as are malformed keys,
// addresses, and numbers. Full-line comments start with # or ;;
// a " #..." trailing comment is stripped from non-hook values.
func ParseQuickConfig(data []byte) (*QuickConfig, error) {
	cfg := &QuickConfig{}
	section := "" // "", "interface", "peer"
	seenInterface := false
	var peer *QuickPeer

	finishPeer := func(line int) error {
		if peer != nil && peer.PublicKey == ([32]byte{}) {
			return fmt.Errorf("wireguard: config line %d: [Peer] section missing or zero PublicKey", line)
		}
		peer = nil
		return nil
	}

	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		lineNo := i + 1
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if err := finishPeer(lineNo); err != nil {
				return nil, err
			}
			switch strings.ToLower(line) {
			case "[interface]":
				if seenInterface {
					return nil, fmt.Errorf("wireguard: config line %d: duplicate [Interface] section", lineNo)
				}
				seenInterface = true
				section = "interface"
			case "[peer]":
				cfg.Peers = append(cfg.Peers, QuickPeer{})
				peer = &cfg.Peers[len(cfg.Peers)-1]
				section = "peer"
			default:
				return nil, fmt.Errorf("wireguard: config line %d: unknown section %q", lineNo, line)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("wireguard: config line %d: expected Key = Value, got %q", lineNo, line)
		}
		if section == "" {
			return nil, fmt.Errorf("wireguard: config line %d: key %q before any [Interface]/[Peer] section", lineNo, strings.TrimSpace(key))
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		isHook := key == "preup" || key == "postup" || key == "predown" || key == "postdown"
		if !isHook {
			// Strip a trailing comment; hook commands keep their
			// text verbatim (a # there is shell, not a comment
			// for us to second-guess).
			if idx := strings.Index(value, " #"); idx >= 0 {
				value = strings.TrimSpace(value[:idx])
			}
		}
		var err error
		switch section {
		case "interface":
			err = cfg.Interface.set(key, value)
		case "peer":
			err = peer.set(key, value)
		}
		if err != nil {
			return nil, fmt.Errorf("wireguard: config line %d: %w", lineNo, err)
		}
	}
	if err := finishPeer(len(lines)); err != nil {
		return nil, err
	}
	if !seenInterface {
		return nil, fmt.Errorf("wireguard: config: missing [Interface] section")
	}
	if cfg.Interface.PrivateKey == ([32]byte{}) {
		return nil, fmt.Errorf("wireguard: config: [Interface] missing or zero PrivateKey")
	}
	return cfg, nil
}

func parseKey(value string) ([32]byte, error) {
	var key [32]byte
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		// Accept unpadded base64 too; wg writes padded.
		decoded, err = base64.RawStdEncoding.DecodeString(value)
		if err != nil {
			return key, fmt.Errorf("invalid base64 key %q", value)
		}
	}
	if len(decoded) != 32 {
		return key, fmt.Errorf("key must decode to 32 bytes, got %d", len(decoded))
	}
	copy(key[:], decoded)
	return key, nil
}

func formatKey(key [32]byte) string {
	return base64.StdEncoding.EncodeToString(key[:])
}

// parsePrefixes parses a comma-separated list of prefixes / bare
// IPs. With mask=false the host bits are preserved (interface
// Address: 10.0.0.1/24 is the host .1 on a /24, not the network);
// AllowedIPs are masked to the network prefix.
func parsePrefixes(value string, mask bool) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !mask && strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("wireguard: address %q: %w", item, err)
			}
			out = append(out, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()))
			continue
		}
		prefixes, err := ParseAllowedIPs(item)
		if err != nil {
			return nil, err
		}
		out = append(out, prefixes...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty address list")
	}
	return out, nil
}

func parseIntRange(value string, min, max int) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("invalid value %q (want %d-%d)", value, min, max)
	}
	return n, nil
}

// parseFwMark parses wg-quick's FwMark: "off", decimal, or 0x hex.
func parseFwMark(value string) (uint32, error) {
	if strings.EqualFold(value, "off") {
		return 0, nil
	}
	n, err := strconv.ParseUint(value, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid FwMark %q (want off, decimal, or 0x hex)", value)
	}
	return uint32(n), nil
}

func (iface *QuickInterface) set(key, value string) error {
	switch key {
	case "privatekey":
		k, err := parseKey(value)
		if err != nil {
			return fmt.Errorf("PrivateKey: %w", err)
		}
		iface.PrivateKey = k
	case "listenport":
		n, err := parseIntRange(value, 0, 65535)
		if err != nil {
			return fmt.Errorf("ListenPort: %w", err)
		}
		iface.ListenPort = n
	case "fwmark":
		n, err := parseFwMark(value)
		if err != nil {
			return err
		}
		iface.FwMark, iface.FwMarkSet = n, true
	case "address":
		prefixes, err := parsePrefixes(value, false)
		if err != nil {
			return fmt.Errorf("Address: %w", err)
		}
		iface.Address = append(iface.Address, prefixes...)
	case "dns":
		for _, item := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			iface.DNS = append(iface.DNS, item)
		}
		if value == "" {
			return fmt.Errorf("DNS: empty value")
		}
	case "mtu":
		n, err := parseIntRange(value, 1, 65535)
		if err != nil {
			return fmt.Errorf("MTU: %w", err)
		}
		iface.MTU = n
	case "table":
		if !strings.EqualFold(value, "auto") && !strings.EqualFold(value, "off") {
			if _, err := strconv.ParseUint(value, 0, 32); err != nil {
				return fmt.Errorf("Table: invalid value %q (want auto, off, or a table number)", value)
			}
			iface.Table = value
		} else {
			iface.Table = strings.ToLower(value)
		}
	case "saveconfig":
		switch strings.ToLower(value) {
		case "true":
			iface.SaveConfig = true
		case "false":
			iface.SaveConfig = false
		default:
			return fmt.Errorf("SaveConfig: invalid value %q (want true/false)", value)
		}
	case "preup":
		iface.PreUp = append(iface.PreUp, value)
	case "postup":
		iface.PostUp = append(iface.PostUp, value)
	case "predown":
		iface.PreDown = append(iface.PreDown, value)
	case "postdown":
		iface.PostDown = append(iface.PostDown, value)
	default:
		return fmt.Errorf("unknown [Interface] key %q", key)
	}
	return nil
}

func (peer *QuickPeer) set(key, value string) error {
	switch key {
	case "publickey":
		k, err := parseKey(value)
		if err != nil {
			return fmt.Errorf("PublicKey: %w", err)
		}
		peer.PublicKey = k
	case "presharedkey":
		k, err := parseKey(value)
		if err != nil {
			return fmt.Errorf("PresharedKey: %w", err)
		}
		peer.PresharedKey, peer.HasPresharedKey = k, true
	case "allowedips":
		prefixes, err := parsePrefixes(value, true)
		if err != nil {
			return fmt.Errorf("AllowedIPs: %w", err)
		}
		peer.AllowedIPs = append(peer.AllowedIPs, prefixes...)
	case "endpoint":
		if value == "" {
			return fmt.Errorf("Endpoint: empty value")
		}
		peer.Endpoint = value
	case "persistentkeepalive":
		if strings.EqualFold(value, "off") {
			peer.PersistentKeepalive = 0
			return nil
		}
		n, err := parseIntRange(value, 0, 65535)
		if err != nil {
			return fmt.Errorf("PersistentKeepalive: %w", err)
		}
		peer.PersistentKeepalive = n
	default:
		return fmt.Errorf("unknown [Peer] key %q", key)
	}
	return nil
}

// String renders the config in canonical wg-quick format. Parsing
// the output yields the same config (Name and HookRunner excepted:
// they are not part of the file format).
func (c *QuickConfig) String() string {
	var b strings.Builder
	iface := c.Interface
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", formatKey(iface.PrivateKey))
	if iface.ListenPort != 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", iface.ListenPort)
	}
	if iface.FwMarkSet {
		if iface.FwMark == 0 {
			b.WriteString("FwMark = off\n")
		} else {
			fmt.Fprintf(&b, "FwMark = %d\n", iface.FwMark)
		}
	}
	if len(iface.Address) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", joinPrefixes(iface.Address))
	}
	if len(iface.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(iface.DNS, ", "))
	}
	if iface.MTU != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", iface.MTU)
	}
	if iface.Table != "" {
		fmt.Fprintf(&b, "Table = %s\n", iface.Table)
	}
	if iface.SaveConfig {
		b.WriteString("SaveConfig = true\n")
	}
	writeHooks := func(name string, hooks []string) {
		for _, hook := range hooks {
			fmt.Fprintf(&b, "%s = %s\n", name, hook)
		}
	}
	writeHooks("PreUp", iface.PreUp)
	writeHooks("PostUp", iface.PostUp)
	writeHooks("PreDown", iface.PreDown)
	writeHooks("PostDown", iface.PostDown)
	for _, peer := range c.Peers {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", formatKey(peer.PublicKey))
		if peer.HasPresharedKey {
			fmt.Fprintf(&b, "PresharedKey = %s\n", formatKey(peer.PresharedKey))
		}
		if len(peer.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", joinPrefixes(peer.AllowedIPs))
		}
		if peer.Endpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", peer.Endpoint)
		}
		if peer.PersistentKeepalive != 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", peer.PersistentKeepalive)
		}
	}
	return b.String()
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ", ")
}

// DeviceConfig converts the config to a DeviceConfig plus peer
// configs. Address/DNS/MTU/Table/hooks are interface-level settings
// for NetlinkConfig/ExecHooks, not the Device; ListenPort and
// FwMark map onto the Device. The caller sets PacketConn/TUN/
// OnPacket on the returned DeviceConfig before NewDevice, or uses
// the NewDevice method with a tweak function.
func (c *QuickConfig) DeviceConfig() (DeviceConfig, []PeerConfig, error) {
	local, err := KeyPairFromPrivate(c.Interface.PrivateKey)
	if err != nil {
		return DeviceConfig{}, nil, fmt.Errorf("wireguard: config PrivateKey: %w", err)
	}
	cfg := DeviceConfig{Local: local, FwMark: c.Interface.FwMark}
	if c.Interface.ListenPort != 0 {
		cfg.ListenAddr = fmt.Sprintf(":%d", c.Interface.ListenPort)
	}
	peers := make([]PeerConfig, 0, len(c.Peers))
	for _, peer := range c.Peers {
		peers = append(peers, PeerConfig{
			PublicKey:           peer.PublicKey,
			PresharedKey:        peer.PresharedKey,
			Endpoint:            peer.Endpoint,
			AllowedIPs:          append([]netip.Prefix(nil), peer.AllowedIPs...),
			PersistentKeepalive: time.Duration(peer.PersistentKeepalive) * time.Second,
		})
	}
	return cfg, peers, nil
}

// NewDevice builds a Device from the config and adds all peers. It
// does not Start the device, run hooks, or configure any interface.
// tweak, if non-nil, adjusts the DeviceConfig first (PacketConn,
// TUN, OnPacket, Resolver, ...). Peer endpoints are resolved at
// AddPeer time, so a hostname endpoint needs working DNS (or a
// Resolver supplied via tweak).
func (c *QuickConfig) NewDevice(tweak func(*DeviceConfig)) (*Device, error) {
	cfg, peers, err := c.DeviceConfig()
	if err != nil {
		return nil, err
	}
	if tweak != nil {
		tweak(&cfg)
	}
	dev, err := NewDevice(cfg)
	if err != nil {
		return nil, err
	}
	for _, peer := range peers {
		if _, err := dev.AddPeer(peer); err != nil {
			dev.Close()
			return nil, err
		}
	}
	return dev, nil
}

// NetlinkConfig converts the interface-level settings to a
// NetlinkConfig for ConfigureInterface on the named interface
// (QuickConfig.Name if name is empty): addresses, MTU, link-up, and
// one route per peer AllowedIPs prefix — unless Table = off, in
// which case no routes are added. A numeric Table becomes the route
// table; "auto" and unset use the main table (wg-quick's separate
// policy-routing table + ip rules for default routes are not
// reproduced; see the package comment in this file).
func (c *QuickConfig) NetlinkConfig(name string) NetlinkConfig {
	if name == "" {
		name = c.Name
	}
	cfg := NetlinkConfig{
		Interface: name,
		MTU:       c.Interface.MTU,
		Addresses: append([]netip.Prefix(nil), c.Interface.Address...),
		BringUp:   true,
	}
	if strings.EqualFold(c.Interface.Table, "off") {
		return cfg
	}
	var table uint32
	if n, err := strconv.ParseUint(c.Interface.Table, 0, 32); err == nil {
		table = uint32(n)
	}
	for _, peer := range c.Peers {
		for _, prefix := range peer.AllowedIPs {
			cfg.Routes = append(cfg.Routes, NetlinkRoute{Destination: prefix, Table: table})
		}
	}
	return cfg
}
