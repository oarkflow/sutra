package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func quickConfigText(t *testing.T) (string, KeyPair, KeyPair, KeyPair) {
	t.Helper()
	local, peer1, peer2 := mustKeyPair(t), mustKeyPair(t), mustKeyPair(t)
	psk := mustKeyPair(t)
	text := fmt.Sprintf(`# wg0 client config
[Interface]
PrivateKey = %s
ListenPort = 51820
FwMark = 51820
Address = 10.0.0.1/24, fd00::1/64
Address = 10.0.0.2
DNS = 1.1.1.1, 9.9.9.9 example.internal
MTU = 1280
Table = 1000
SaveConfig = true
PreUp = echo pre %%i
PostUp = iptables -A FORWARD -i %%i -j ACCEPT # keep this comment
PostUp = echo second
PreDown = echo predown
PostDown = echo postdown %%i

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 10.0.0.9/8, fd00::/8
Endpoint = peer.example:51820
PersistentKeepalive = 25

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.5:51820
`, formatKey(local.Private), formatKey(peer1.Public), formatKey(psk.Private), formatKey(peer2.Public))
	return text, local, peer1, peer2
}

func TestParseQuickConfigFull(t *testing.T) {
	text, local, peer1, peer2 := quickConfigText(t)
	cfg, err := ParseQuickConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	iface := cfg.Interface
	if iface.PrivateKey != local.Private || iface.ListenPort != 51820 ||
		iface.FwMark != 51820 || !iface.FwMarkSet || iface.MTU != 1280 ||
		iface.Table != "1000" || !iface.SaveConfig {
		t.Fatalf("interface %+v", iface)
	}
	// Address host bits preserved; bare IP becomes /32.
	wantAddr := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.1/24"),
		netip.MustParsePrefix("fd00::1/64"),
		netip.MustParsePrefix("10.0.0.2/32"),
	}
	if !reflect.DeepEqual(iface.Address, wantAddr) {
		t.Fatalf("address %v want %v", iface.Address, wantAddr)
	}
	if !reflect.DeepEqual(iface.DNS, []string{"1.1.1.1", "9.9.9.9", "example.internal"}) {
		t.Fatalf("dns %v", iface.DNS)
	}
	if len(iface.PreUp) != 1 || len(iface.PostUp) != 2 ||
		!strings.Contains(iface.PostUp[0], "# keep this comment") ||
		len(iface.PreDown) != 1 || len(iface.PostDown) != 1 {
		t.Fatalf("hooks %+v", iface)
	}
	if len(cfg.Peers) != 2 {
		t.Fatalf("peers %d", len(cfg.Peers))
	}
	p1 := cfg.Peers[0]
	if p1.PublicKey != peer1.Public || !p1.HasPresharedKey ||
		p1.Endpoint != "peer.example:51820" || p1.PersistentKeepalive != 25 {
		t.Fatalf("peer1 %+v", p1)
	}
	// AllowedIPs masked to the network.
	if p1.AllowedIPs[0] != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("allowedips not masked: %v", p1.AllowedIPs)
	}
	if cfg.Peers[1].PublicKey != peer2.Public || cfg.Peers[1].HasPresharedKey {
		t.Fatalf("peer2 %+v", cfg.Peers[1])
	}
}

func TestQuickConfigRoundTrip(t *testing.T) {
	text, _, _, _ := quickConfigText(t)
	cfg, err := ParseQuickConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	rendered := cfg.String()
	cfg2, err := ParseQuickConfig([]byte(rendered))
	if err != nil {
		t.Fatalf("re-parse rendered config: %v\n%s", err, rendered)
	}
	if !reflect.DeepEqual(cfg, cfg2) {
		t.Fatalf("round-trip mismatch:\n%+v\n%+v\nrendered:\n%s", cfg, cfg2, rendered)
	}
	if cfg2.String() != rendered {
		t.Fatalf("render not stable:\n%s\n---\n%s", rendered, cfg2.String())
	}
	for _, want := range []string{
		"[Interface]", "ListenPort = 51820", "FwMark = 51820",
		"Address = 10.0.0.1/24, fd00::1/64, 10.0.0.2/32",
		"Table = 1000", "SaveConfig = true", "[Peer]",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered config missing %q:\n%s", want, rendered)
		}
	}
}

func TestQuickConfigVariants(t *testing.T) {
	local := mustKeyPair(t)
	peer := mustKeyPair(t)
	text := fmt.Sprintf(`
[interface]
privatekey = %s # inline comment
fwmark = off
table = OFF

[peer]
publickey = %s
allowedips = 10.0.0.0/8
persistentkeepalive = off
`, formatKey(local.Private), formatKey(peer.Public))
	cfg, err := ParseQuickConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Interface.FwMarkSet || cfg.Interface.FwMark != 0 || cfg.Interface.Table != "off" {
		t.Fatalf("interface %+v", cfg.Interface)
	}
	if cfg.Peers[0].PersistentKeepalive != 0 {
		t.Fatalf("keepalive %+v", cfg.Peers[0])
	}
	if !strings.Contains(cfg.String(), "FwMark = off") {
		t.Fatalf("render:\n%s", cfg.String())
	}
	// Hex fwmark.
	text = strings.Replace(text, "fwmark = off", "FwMark = 0xca6c", 1)
	cfg, err = ParseQuickConfig([]byte(text))
	if err != nil || cfg.Interface.FwMark != 0xca6c {
		t.Fatalf("hex fwmark cfg=%+v err=%v", cfg, err)
	}
}

func TestQuickConfigDeviceAndNetlink(t *testing.T) {
	text, local, peer1, _ := quickConfigText(t)
	cfg, err := ParseQuickConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Name = "wg0"
	devCfg, peers, err := cfg.DeviceConfig()
	if err != nil {
		t.Fatal(err)
	}
	if devCfg.Local.Public != local.Public || devCfg.ListenAddr != ":51820" ||
		devCfg.FwMark != 51820 {
		t.Fatalf("device config %+v", devCfg)
	}
	if len(peers) != 2 || peers[0].PublicKey != peer1.Public ||
		peers[0].Endpoint != "peer.example:51820" ||
		peers[0].PersistentKeepalive != 25*time.Second {
		t.Fatalf("peers %+v", peers)
	}

	nl := cfg.NetlinkConfig("")
	if nl.Interface != "wg0" || nl.MTU != 1280 || !nl.BringUp || len(nl.Addresses) != 3 {
		t.Fatalf("netlink config %+v", nl)
	}
	// Routes: 2 allowed prefixes from peer1 + default from peer2,
	// all in table 1000.
	if len(nl.Routes) != 3 {
		t.Fatalf("routes %+v", nl.Routes)
	}
	for _, r := range nl.Routes {
		if r.Table != 1000 {
			t.Fatalf("route table %+v", r)
		}
	}
	// Table = off: no routes.
	cfg.Interface.Table = "off"
	if nl := cfg.NetlinkConfig("wg9"); nl.Interface != "wg9" || len(nl.Routes) != 0 {
		t.Fatalf("table off netlink %+v", nl)
	}

	// NewDevice adds peers without starting or running hooks.
	ran := 0
	cfg.HookRunner = func(string) error { ran++; return nil }
	hub := NewMemoryHub()
	conn, err := hub.Conn("10.255.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	resolver := &fakeResolver{addr: "10.255.0.2:51820"}
	dev, err := cfg.NewDevice(func(c *DeviceConfig) {
		c.PacketConn = conn
		c.Resolver = resolver.resolve
		c.FwMark = 0 // memory conn cannot take a mark; caller override
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if len(dev.Peers()) != 2 || dev.started {
		t.Fatalf("device peers=%d started=%v", len(dev.Peers()), dev.started)
	}
	if ran != 0 {
		t.Fatal("hooks executed without opt-in")
	}
}

func TestQuickConfigHooksOptIn(t *testing.T) {
	text, _, _, _ := quickConfigText(t)
	cfg, err := ParseQuickConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Name = "wg0"
	var commands []string
	cfg.HookRunner = func(command string) error {
		commands = append(commands, command)
		return nil
	}
	if err := cfg.ExecHooks(HookPostUp); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"iptables -A FORWARD -i wg0 -j ACCEPT # keep this comment",
		"echo second",
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("hook commands %q want %q (%%i substitution)", commands, want)
	}
	// Failure stops the stage and is reported with the command.
	commands = nil
	cfg.HookRunner = func(command string) error {
		commands = append(commands, command)
		return errors.New("boom")
	}
	err = cfg.ExecHooks(HookPostUp)
	if err == nil || !strings.Contains(err.Error(), "PostUp") || len(commands) != 1 {
		t.Fatalf("hook failure err=%v commands=%q", err, commands)
	}
	if err := cfg.ExecHooks(HookStage(99)); err != nil {
		t.Fatalf("unknown stage should run nothing: %v", err)
	}
}

func TestParseQuickConfigErrors(t *testing.T) {
	local := formatKey(mustKeyPair(t).Private)
	peer := formatKey(mustKeyPair(t).Public)
	iface := "[Interface]\nPrivateKey = " + local + "\n"
	cases := map[string]string{
		"empty":               "",
		"no interface":        "[Peer]\nPublicKey = " + peer + "\n",
		"missing private key": "[Interface]\nListenPort = 51820\n",
		"duplicate interface": iface + iface,
		"unknown section":     iface + "[Server]\n",
		"key before section":  "PrivateKey = " + local + "\n" + iface,
		"no equals":           iface + "ListenPort 51820\n",
		"unknown iface key":   iface + "Bogus = 1\n",
		"unknown peer key":    iface + "[Peer]\nPublicKey = " + peer + "\nBogus = 1\n",
		"peer missing public": iface + "[Peer]\nAllowedIPs = 10.0.0.0/8\n",
		"bad private key":     "[Interface]\nPrivateKey = not-base64!!\n",
		"short key":           "[Interface]\nPrivateKey = aGVsbG8=\n",
		"bad listen port":     iface + "ListenPort = 70000\n",
		"bad fwmark":          iface + "FwMark = banana\n",
		"bad mtu":             iface + "MTU = 0\n",
		"bad table":           iface + "Table = banana\n",
		"bad saveconfig":      iface + "SaveConfig = yes\n",
		"bad address":         iface + "Address = 10.0.0.300/24\n",
		"bad allowed ips":     iface + "[Peer]\nPublicKey = " + peer + "\nAllowedIPs = nowhere\n",
		"bad keepalive":       iface + "[Peer]\nPublicKey = " + peer + "\nPersistentKeepalive = 99999\n",
		"empty endpoint":      iface + "[Peer]\nPublicKey = " + peer + "\nEndpoint =\n",
	}
	for name, text := range cases {
		if _, err := ParseQuickConfig([]byte(text)); err == nil {
			t.Fatalf("%s: malformed config accepted:\n%s", name, text)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// Line numbers point at the offending line.
	_, err := ParseQuickConfig([]byte(iface + "ListenPort = 1\nBogus = 2\n"))
	if err == nil || !strings.Contains(err.Error(), "line 4") {
		t.Fatalf("error should name line 4: %v", err)
	}
}
