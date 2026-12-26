package webrtc

// v0.4.0 additions: TURN client subset (RFC 5766/8656), ICE TCP and
// mDNS candidates, ICE restart, renegotiation helpers, PR-SCTP partial
// reliability + SCTP congestion control, simulcast SDP (RFC 8853 subset).

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- TURN client ---

const (
	turnAllocate       = 0x003
	turnRefresh        = 0x004
	turnSend           = 0x006
	turnData           = 0x007
	turnCreatePerm     = 0x008
	turnChannelBind    = 0x009
	attrChannelNumber  = 0x000C
	attrLifetime       = 0x000D
	attrXORPeerAddress = 0x0012
	attrData           = 0x0013
	attrRealm          = 0x0014
	attrNonce          = 0x0015
	attrXORRelayed     = 0x0016
	attrRequestedTrans = 0x0019
	attrEvenPort       = 0x0018
	attrDontFragment   = 0x001A
	attrReservationTok = 0x0022
)

// TURNConfig configures a TURNClient over an existing PacketConn.
type TURNConfig struct {
	Server   net.Addr
	Username string
	Password string
	Realm    string // learned from 401 if empty
	Timeout  time.Duration
}

// TURNClient is a TURN allocation client subset: Allocate (with
// long-term credential 401 challenge), Refresh, CreatePermission,
// ChannelBind, Send/Data indications and ChannelData.
type TURNClient struct {
	conn net.PacketConn
	cfg  TURNConfig
	mu   sync.Mutex
	// RelayedAddress is the allocated relay address.
	RelayedAddress net.Addr
	MappedAddress  net.Addr
	Lifetime       time.Duration
	realm, nonce   string
	channels       map[uint16]net.Addr
	peerChannels   map[string]uint16
	nextChannel    uint16
}

func NewTURNClient(conn net.PacketConn, cfg TURNConfig) *TURNClient {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &TURNClient{conn: conn, cfg: cfg, realm: cfg.Realm,
		channels: map[uint16]net.Addr{}, peerChannels: map[string]uint16{},
		nextChannel: 0x4000}
}

func turnType(method uint16, class uint16) uint16 {
	// RFC 8489 message type encoding.
	return (method & 0x000f) | ((method & 0x0070) << 1) | ((method & 0x0f80) << 2) |
		((class & 0x01) << 4) | ((class & 0x02) << 7)
}

func (c *TURNClient) key() string {
	sum := md5.Sum([]byte(c.cfg.Username + ":" + c.realm + ":" + c.cfg.Password))
	return string(sum[:])
}

func (c *TURNClient) request(method uint16, attrs []Attribute, signed bool) (*Message, error) {
	m := &Message{Type: turnType(method, 0)}
	if _, err := rand.Read(m.TransactionID[:]); err != nil {
		return nil, err
	}
	m.Attributes = append(m.Attributes, attrs...)
	if signed {
		m.AddString(AttrUsername, c.cfg.Username)
		m.AddString(attrRealm, c.realm)
		m.AddString(attrNonce, c.nonce)
	}
	var raw []byte
	if signed {
		raw = m.EncodeSigned(c.key())
	} else {
		raw = m.Encode()
	}
	if _, err := c.conn.WriteTo(raw, c.cfg.Server); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	deadline := time.Now().Add(c.cfg.Timeout)
	for {
		if dl, ok := c.conn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(deadline)
			defer dl.SetReadDeadline(time.Time{})
		}
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		resp, err := ParseMessage(buf[:n])
		if err != nil {
			continue
		}
		if resp.TransactionID != m.TransactionID {
			continue
		}
		return resp, nil
	}
}

func stunErrorCode(m *Message) int {
	v, ok := m.Get(AttrErrorCode)
	if !ok || len(v) < 4 {
		return 0
	}
	return int(v[2]&0x07)*100 + int(v[3])
}

func xorAddressValue(txn [12]byte, addr net.Addr) ([]byte, error) {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		host, portStr, err := net.SplitHostPort(addr.String())
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(portStr)
		udp = &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	}
	if udp.IP == nil {
		return nil, fmt.Errorf("webrtc: TURN peer address %v not IP", addr)
	}
	return EncodeXORMappedAddress(txn, udp.IP, udp.Port), nil
}

func decodeXORAddr(m *Message, attr uint16) (net.Addr, error) {
	v, ok := m.Get(attr)
	if !ok || len(v) < 8 {
		return nil, fmt.Errorf("webrtc: TURN response missing attr 0x%x", attr)
	}
	port := int(binary.BigEndian.Uint16(v[2:]) ^ (stunMagic >> 16))
	if v[1] == 0x01 {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(v[4:])^stunMagic)
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ip := make(net.IP, 16)
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:], stunMagic)
	copy(mask[4:], m.TransactionID[:])
	for i := 0; i < 16; i++ {
		ip[i] = v[4+i] ^ mask[i]
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

// Allocate requests a relay allocation, handling the 401 long-term
// credential challenge.
func (c *TURNClient) Allocate(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	attrs := []Attribute{{attrRequestedTrans, []byte{17, 0, 0, 0}}} // UDP
	resp, err := c.request(turnAllocate, attrs, false)
	if err != nil {
		return err
	}
	if stunErrorCode(resp) == 401 {
		if v, ok := resp.Get(attrRealm); ok {
			c.realm = string(v)
		}
		if v, ok := resp.Get(attrNonce); ok {
			c.nonce = string(v)
		}
		resp, err = c.request(turnAllocate, attrs, true)
		if err != nil {
			return err
		}
	}
	if code := stunErrorCode(resp); code != 0 {
		return fmt.Errorf("webrtc: TURN allocate error %d", code)
	}
	relayed, err := decodeXORAddr(resp, attrXORRelayed)
	if err != nil {
		return err
	}
	c.RelayedAddress = relayed
	if mapped, err := decodeXORAddr(resp, AttrXORMappedAddress); err == nil {
		c.MappedAddress = mapped
	}
	if v, ok := resp.Get(attrLifetime); ok && len(v) == 4 {
		c.Lifetime = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
	}
	return nil
}

// Refresh extends (or with 0, deletes) the allocation.
func (c *TURNClient) Refresh(lifetime time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], uint32(lifetime/time.Second))
	resp, err := c.request(turnRefresh, []Attribute{{attrLifetime, v[:]}}, true)
	if err != nil {
		return err
	}
	if code := stunErrorCode(resp); code != 0 {
		return fmt.Errorf("webrtc: TURN refresh error %d", code)
	}
	if lv, ok := resp.Get(attrLifetime); ok && len(lv) == 4 {
		c.Lifetime = time.Duration(binary.BigEndian.Uint32(lv)) * time.Second
	}
	return nil
}

// CreatePermission installs a permission for peer.
func (c *TURNClient) CreatePermission(peer net.Addr) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// XOR-PEER-ADDRESS needs the transaction ID; build manually.
	m := &Message{Type: turnType(turnCreatePerm, 0)}
	_, _ = rand.Read(m.TransactionID[:])
	xor, err := xorAddressValue(m.TransactionID, peer)
	if err != nil {
		return err
	}
	resp, err := c.requestWith(m, []Attribute{{attrXORPeerAddress, xor}})
	if err != nil {
		return err
	}
	if code := stunErrorCode(resp); code != 0 {
		return fmt.Errorf("webrtc: TURN create-permission error %d", code)
	}
	return nil
}

func (c *TURNClient) requestWith(m *Message, attrs []Attribute) (*Message, error) {
	m.Attributes = append(m.Attributes, attrs...)
	m.AddString(AttrUsername, c.cfg.Username)
	m.AddString(attrRealm, c.realm)
	m.AddString(attrNonce, c.nonce)
	if _, err := c.conn.WriteTo(m.EncodeSigned(c.key()), c.cfg.Server); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	if dl, ok := c.conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = dl.SetReadDeadline(time.Now().Add(c.cfg.Timeout))
		defer dl.SetReadDeadline(time.Time{})
	}
	for {
		n, _, err := c.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		resp, err := ParseMessage(buf[:n])
		if err == nil && resp.TransactionID == m.TransactionID {
			return resp, nil
		}
	}
}

// ChannelBind binds a channel number to peer and returns it.
func (c *TURNClient) ChannelBind(peer net.Addr) (uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch, ok := c.peerChannels[peer.String()]; ok {
		return ch, nil
	}
	ch := c.nextChannel
	c.nextChannel++
	m := &Message{Type: turnType(turnChannelBind, 0)}
	_, _ = rand.Read(m.TransactionID[:])
	xor, err := xorAddressValue(m.TransactionID, peer)
	if err != nil {
		return 0, err
	}
	var chVal [4]byte
	binary.BigEndian.PutUint16(chVal[0:], ch)
	resp, err := c.requestWith(m, []Attribute{
		{attrChannelNumber, chVal[:]}, {attrXORPeerAddress, xor}})
	if err != nil {
		return 0, err
	}
	if code := stunErrorCode(resp); code != 0 {
		return 0, fmt.Errorf("webrtc: TURN channel-bind error %d", code)
	}
	c.channels[ch] = peer
	c.peerChannels[peer.String()] = ch
	return ch, nil
}

// SendTo sends data to peer via ChannelData if bound, else Send indication.
func (c *TURNClient) SendTo(data []byte, peer net.Addr) error {
	c.mu.Lock()
	ch, bound := c.peerChannels[peer.String()]
	c.mu.Unlock()
	if bound {
		pkt := make([]byte, 4+len(data))
		binary.BigEndian.PutUint16(pkt[0:], ch)
		binary.BigEndian.PutUint16(pkt[2:], uint16(len(data)))
		copy(pkt[4:], data)
		_, err := c.conn.WriteTo(pkt, c.cfg.Server)
		return err
	}
	m := &Message{Type: turnType(turnSend, 1)} // indication
	_, _ = rand.Read(m.TransactionID[:])
	xor, err := xorAddressValue(m.TransactionID, peer)
	if err != nil {
		return err
	}
	m.Add(attrXORPeerAddress, xor)
	m.Add(attrData, data)
	_, err = c.conn.WriteTo(m.Encode(), c.cfg.Server)
	return err
}

// Recv receives one relayed datagram (ChannelData or Data indication).
func (c *TURNClient) Recv() ([]byte, net.Addr, error) {
	buf := make([]byte, 65535)
	n, _, err := c.conn.ReadFrom(buf)
	if err != nil {
		return nil, nil, err
	}
	if n >= 4 && buf[0]&0xc0 == 0x40 { // ChannelData
		ch := binary.BigEndian.Uint16(buf[0:])
		length := int(binary.BigEndian.Uint16(buf[2:]))
		if 4+length > n {
			length = n - 4
		}
		c.mu.Lock()
		peer := c.channels[ch]
		c.mu.Unlock()
		return append([]byte(nil), buf[4:4+length]...), peer, nil
	}
	m, err := ParseMessage(buf[:n])
	if err != nil {
		return nil, nil, err
	}
	data, _ := m.Get(attrData)
	peer, _ := decodeXORAddr(m, attrXORPeerAddress)
	return append([]byte(nil), data...), peer, nil
}

// RelayCandidate returns the relay ICE candidate for this allocation.
func (c *TURNClient) RelayCandidate(foundation string) *Candidate {
	if c.RelayedAddress == nil {
		return nil
	}
	host, portStr, _ := net.SplitHostPort(c.RelayedAddress.String())
	port, _ := strconv.Atoi(portStr)
	cand := &Candidate{Foundation: foundation, Component: 1, Transport: "udp",
		Address: host, Port: port, Type: "relay"}
	cand.Priority = ComputePriority(cand.Type, 65535, 1)
	if c.MappedAddress != nil {
		rh, rp, _ := net.SplitHostPort(c.MappedAddress.String())
		cand.RelatedAddress = rh
		cand.RelatedPort, _ = strconv.Atoi(rp)
	}
	return cand
}

// --- ICE TCP / mDNS candidates ---

// TCPCandidate builds a host TCP candidate (tcptype active/passive/so).
func TCPCandidate(ip net.IP, port int, tcpType string, foundation string) *Candidate {
	c := &Candidate{Foundation: foundation, Component: 1, Transport: "tcp",
		Address: ip.String(), Port: port, Type: "host", TCPType: tcpType}
	c.Priority = ComputePriority("host", 65535, 1)
	if tcpType == "active" {
		c.Priority -= 1 // RFC 8445: active < passive preference shaping
	}
	return c
}

// MDNSName generates an mDNS .local name for a host candidate.
func MDNSName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x.local", b), nil
}

// MDNSCandidate replaces the IP with an mDNS name (privacy subset:
// resolution is via the hook below, no multicast responder bundled).
func MDNSCandidate(c *Candidate) (*Candidate, string, error) {
	name, err := MDNSName()
	if err != nil {
		return nil, "", err
	}
	out := *c
	out.Address = name
	return &out, name, nil
}

// IsMDNSCandidate reports whether the candidate address is .local.
func IsMDNSCandidate(c *Candidate) bool {
	return strings.HasSuffix(c.Address, ".local")
}

// ResolveMDNSCandidate resolves a .local candidate via resolver
// (application hook; nil uses net.DefaultResolver).
func ResolveMDNSCandidate(ctx context.Context, c *Candidate,
	resolver func(ctx context.Context, name string) (net.IP, error)) (*Candidate, error) {
	if !IsMDNSCandidate(c) {
		return c, nil
	}
	if resolver == nil {
		resolver = func(ctx context.Context, name string) (net.IP, error) {
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", name)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("webrtc: mDNS resolve %s: %v", name, err)
			}
			return ips[0], nil
		}
	}
	ip, err := resolver(ctx, c.Address)
	if err != nil {
		return nil, err
	}
	out := *c
	out.Address = ip.String()
	return &out, nil
}

// --- ICE restart ---

// RestartICE regenerates local credentials and clears pairs/remote
// candidates; the caller re-gathers and re-signals (new ufrag/pwd in
// SDP), then SetRemoteCredentials/AddRemoteCandidate as usual.
func (a *ICEAgent) RestartICE() (Credentials, error) {
	creds, err := GenerateCredentials()
	if err != nil {
		return Credentials{}, err
	}
	a.mu.Lock()
	a.localCreds = creds
	a.remoteCreds = Credentials{}
	a.haveRemote = false
	a.remoteCands = nil
	a.pairs = nil
	a.selected = nil
	a.started = false
	a.gathered = false
	a.localCands = nil
	a.nominating = false
	a.consentLost = false
	a.state = ICEStateNew
	a.mu.Unlock()
	return creds, nil
}

// --- renegotiation ---

// RenegotiationNeeded reports whether local tracks/channels differ
// from the current local description (add/remove track or channel).
func (pc *PeerConnection) RenegotiationNeeded() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.localDesc == nil {
		return true
	}
	media := 0
	for _, m := range pc.localDesc.SDP.Media {
		if m.Type == "audio" || m.Type == "video" {
			media++
		}
	}
	return media != len(pc.localTracks)
}

// RemoveTrack removes a local track; next CreateOffer omits it
// (renegotiation). Returns false if not present.
func (pc *PeerConnection) RemoveTrack(t *LocalTrack) bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	for i, lt := range pc.localTracks {
		if lt == t {
			pc.localTracks = append(pc.localTracks[:i], pc.localTracks[i+1:]...)
			return true
		}
	}
	return false
}

// --- simulcast SDP (RFC 8853 subset) ---

// SimulcastLayer is one rid layer.
type SimulcastLayer struct {
	RID       string
	Direction string // send/recv
	Formats   []string
	Params    map[string]string
}

// AddSimulcast adds rid/simulcast attributes to a media section.
func AddSimulcast(m *Media, layers []SimulcastLayer) {
	var send, recv []string
	for _, l := range layers {
		rid := "rid:" + l.RID + " " + l.Direction
		if len(l.Formats) > 0 {
			rid += " pt=" + strings.Join(l.Formats, ",")
		}
		for k, v := range l.Params {
			rid += ";" + k + "=" + v
		}
		m.Extra = append(m.Extra, rid)
		if l.Direction == "recv" {
			recv = append(recv, l.RID)
		} else {
			send = append(send, l.RID)
		}
	}
	if len(send) > 0 {
		m.Extra = append(m.Extra, "simulcast:send "+strings.Join(send, ";"))
	}
	if len(recv) > 0 {
		m.Extra = append(m.Extra, "simulcast:recv "+strings.Join(recv, ";"))
	}
}

// ParseSimulcast extracts rid layers from a media section.
func ParseSimulcast(m *Media) []SimulcastLayer {
	var out []SimulcastLayer
	for _, e := range m.Extra {
		if !strings.HasPrefix(e, "rid:") {
			continue
		}
		rest := e[4:]
		f := strings.Fields(rest)
		if len(f) < 2 {
			continue
		}
		l := SimulcastLayer{RID: f[0], Direction: f[1], Params: map[string]string{}}
		if len(f) > 2 {
			for _, p := range strings.Split(f[2], ";") {
				k, v, ok := strings.Cut(p, "=")
				if !ok {
					continue
				}
				if k == "pt" {
					l.Formats = strings.Split(v, ",")
				} else {
					l.Params[k] = v
				}
			}
		}
		out = append(out, l)
	}
	return out
}

var errUnused = errors.New("unused")
var _ = errUnused
