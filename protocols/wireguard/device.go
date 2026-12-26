package wireguard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// PacketConn is the datagram transport a Device runs over. A
// *net.UDPConn (from net.ListenPacket) satisfies it, as does the
// in-memory MemoryPacketConn in this package.
type PacketConn interface {
	ReadFrom(p []byte) (n int, addr net.Addr, err error)
	WriteTo(p []byte, addr net.Addr) (n int, err error)
	Close() error
	LocalAddr() net.Addr
}

// TUN is a packet-oriented tunnel interface: each ReadPacket returns
// exactly one inner IP packet and each WritePacket sends one. The
// packet pump in Device connects a TUN to the peer set; without a TUN,
// decrypted packets go to DeviceConfig.OnPacket and outbound packets
// are submitted with Device.SendPacket.
type TUN interface {
	ReadPacket(p []byte) (n int, err error)
	WritePacket(p []byte) error
	Close() error
}

var (
	ErrNoRoute      = errors.New("wireguard: no peer route for destination")
	ErrNoPeer       = errors.New("wireguard: unknown peer")
	ErrNoEndpoint   = errors.New("wireguard: peer has no endpoint")
	ErrQueueFull    = errors.New("wireguard: peer packet queue full")
	ErrDeviceClosed = errors.New("wireguard: device closed")
	ErrBadPacket    = errors.New("wireguard: malformed inner IP packet")
	// ErrTUNUnsupported is returned by OpenTUN on platforms without a
	// TUN implementation in this package (currently: non-Linux). The
	// TUN interface is platform-independent; supply your own (utun,
	// Wintun, ...) via DeviceConfig.TUN.
	ErrTUNUnsupported = errors.New("wireguard: TUN device not supported on this platform (Linux only)")
)

// DeviceConfig configures a Device. Zero values get the WireGuard
// specification defaults noted per field.
type DeviceConfig struct {
	// Local is the device static key pair. If Private is zero a fresh
	// pair is generated; if only Public is zero it is derived.
	Local KeyPair
	// ListenAddr is the UDP address to bind when PacketConn is nil
	// (default ":0", all interfaces, ephemeral port).
	ListenAddr string
	// PacketConn injects a transport (UDP socket, MemoryPacketConn).
	// Device.Close closes it.
	PacketConn PacketConn
	// TUN, if set, is pumped to/from the peer set. Device.Close
	// closes it.
	TUN TUN
	// OnPacket receives decrypted inner packets when TUN is nil. It is
	// called without the device lock held; packet is freshly allocated.
	OnPacket func(peer *Peer, packet []byte)
	// Now overrides the clock (tests). Timers are driven by Tick, which
	// the background loop calls with Now() when running.
	Now func() time.Time
	// TimerInterval is the background timer tick period (default 250ms).
	TimerInterval time.Duration
	// RekeyAfterTime / RejectAfterTime / RekeyTimeout /
	// RekeyAttemptTime / KeepaliveTimeout override the specification
	// constants of the same names when > 0.
	RekeyAfterTime   time.Duration
	RejectAfterTime  time.Duration
	RekeyTimeout     time.Duration
	RekeyAttemptTime time.Duration
	KeepaliveTimeout time.Duration
	// RetryJitter is the maximum random jitter added to handshake
	// retry intervals (default 333ms, per spec; negative disables).
	RetryJitter time.Duration
	// HandshakeRateLimit is the number of handshake initiations
	// accepted per HandshakeRateWindow before the device considers
	// itself under load and requires a valid mac2 cookie (default 100
	// per second; negative disables cookie-under-load entirely).
	HandshakeRateLimit  int
	HandshakeRateWindow time.Duration
	// CookieSecretLifetime is how often the cookie secret rotates
	// (default 2 minutes). The previous secret stays valid for mac2
	// verification until the next rotation, so a cookie issued just
	// before rotation still works.
	CookieSecretLifetime time.Duration
	// ForceRequireCookie requires a valid mac2 for every initiation,
	// regardless of load.
	ForceRequireCookie bool
	// MaxQueuedPackets bounds per-peer queueing while a handshake is
	// in flight (default 128). Excess packets are dropped with
	// ErrQueueFull.
	MaxQueuedPackets int
	// ReceiveBufferSize is the datagram read buffer (default 65535).
	ReceiveBufferSize int
	// FwMark, if non-zero, is applied to the UDP socket at Start via
	// SO_MARK (Linux only; requires CAP_NET_ADMIN). Start fails if
	// the mark cannot be applied — unsupported platform, a
	// PacketConn that does not expose a file descriptor, or a
	// permission error — rather than silently running unmarked.
	// Zero means "do not set a mark" (wg-quick's FwMark = off).
	FwMark uint32
	// Resolver resolves peer Endpoint hostnames ("host:port") to
	// addresses, at AddPeer time and on re-resolution (see
	// EndpointResolveInterval). Nil uses net.ResolveUDPAddr. A
	// custom resolver is also consulted for IP-literal endpoints;
	// with the default resolver, IP literals are never re-resolved.
	// It is called without the device lock held and should apply
	// its own timeout.
	Resolver EndpointResolver
	// EndpointResolveInterval is how often a peer endpoint hostname
	// is re-resolved while the peer has no healthy session (no
	// session, or last handshake older than the interval), so a
	// moved peer is found again without restarting. Re-resolution
	// also happens before a handshake retry after a failure,
	// throttled to at most once per RekeyTimeout. Default 30s;
	// negative disables the periodic re-resolution (the
	// failure-triggered one still applies). A healthy session's
	// endpoint is never overwritten by DNS — endpoint roaming from
	// authenticated packets wins until the session goes stale.
	EndpointResolveInterval time.Duration
	// PreviousKeypairGrace is how long packets under the previous
	// session keypair are still accepted after a rekey demotes it
	// (in-flight packets encrypted before the peer saw the new
	// session). Sending always uses the current keypair. The
	// previous keypair is dropped at the earlier of grace expiry
	// and RejectAfterTime from its establishment. Default 30s;
	// negative keeps it until RejectAfterTime (the pre-grace
	// behaviour).
	PreviousKeypairGrace time.Duration
}

// EndpointResolver resolves a peer endpoint "host:port" to an
// address. See DeviceConfig.Resolver.
type EndpointResolver func(endpoint string) (net.Addr, error)

func defaultEndpointResolver(endpoint string) (net.Addr, error) {
	return net.ResolveUDPAddr("udp", endpoint)
}

func (c *DeviceConfig) applyDefaults() {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.TimerInterval <= 0 {
		c.TimerInterval = 250 * time.Millisecond
	}
	if c.RekeyAfterTime <= 0 {
		c.RekeyAfterTime = RekeyAfterTime
	}
	if c.RejectAfterTime <= 0 {
		c.RejectAfterTime = RejectAfterTime
	}
	if c.RekeyTimeout <= 0 {
		c.RekeyTimeout = RekeyTimeout
	}
	if c.RekeyAttemptTime <= 0 {
		c.RekeyAttemptTime = RekeyAttemptTime
	}
	if c.KeepaliveTimeout <= 0 {
		c.KeepaliveTimeout = KeepaliveTimeout
	}
	if c.RetryJitter == 0 {
		c.RetryJitter = 333 * time.Millisecond
	}
	if c.HandshakeRateLimit == 0 {
		c.HandshakeRateLimit = 100
	}
	if c.HandshakeRateWindow <= 0 {
		c.HandshakeRateWindow = time.Second
	}
	if c.CookieSecretLifetime <= 0 {
		c.CookieSecretLifetime = 2 * time.Minute
	}
	if c.MaxQueuedPackets <= 0 {
		c.MaxQueuedPackets = 128
	}
	if c.ReceiveBufferSize <= 0 {
		c.ReceiveBufferSize = 65535
	}
	if c.Resolver == nil {
		c.Resolver = defaultEndpointResolver
	}
	if c.EndpointResolveInterval == 0 {
		c.EndpointResolveInterval = 30 * time.Second
	}
	if c.PreviousKeypairGrace == 0 {
		c.PreviousKeypairGrace = 30 * time.Second
	}
}

// PeerConfig configures one peer. Adding a peer whose public key is
// already present updates its configuration in place.
type PeerConfig struct {
	PublicKey    [32]byte
	PresharedKey [32]byte
	// Endpoint is "host:port", resolved at AddPeer time and
	// re-resolved later (see DeviceConfig.EndpointResolveInterval)
	// so a hostname whose address changes is followed.
	// EndpointAddr takes precedence and disables re-resolution.
	Endpoint     string
	EndpointAddr net.Addr
	// AllowedIPs are the cryptokey-routing prefixes for this peer:
	// outbound packets are routed by longest-prefix match on the
	// destination, inbound packets must have a source inside them.
	// Prefixes are masked; if two peers claim the identical prefix,
	// the most recently added peer wins.
	AllowedIPs []netip.Prefix
	// PersistentKeepalive, if > 0, sends an empty transport packet
	// (or a handshake initiation, if no session) whenever nothing has
	// been sent to the peer for this long.
	PersistentKeepalive time.Duration
}

// ParseAllowedIPs parses "10.0.0.0/8", "fd00::/8" or bare IPs
// (treated as /32 or /128) into prefixes.
func ParseAllowedIPs(s ...string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(s))
	for _, item := range s {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("wireguard: allowed IP %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("wireguard: allowed IP %q: %w", item, err)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

// PeerStats is a snapshot of one peer's counters.
type PeerStats struct {
	TxPackets     uint64
	RxPackets     uint64
	TxBytes       uint64 // inner packet bytes (keepalives count 0)
	RxBytes       uint64
	Handshakes    uint64
	LastHandshake time.Time
	LastSent      time.Time
	LastReceived  time.Time
	// PreviousSessionPackets counts authenticated transport packets
	// accepted under the previous keypair during its grace period.
	PreviousSessionPackets uint64
	// EndpointResolutions / EndpointResolveFailures count endpoint
	// hostname re-resolutions after the initial AddPeer resolution.
	EndpointResolutions     uint64
	EndpointResolveFailures uint64
}

// DeviceStats is a snapshot of device-wide counters.
type DeviceStats struct {
	InitiationsReceived uint64
	ResponsesReceived   uint64
	CookieRepliesSent   uint64
	CookiesReceived     uint64
	TransportReceived   uint64
	TransportSent       uint64
	Dropped             uint64 // unauthenticated, unknown, replayed, unrouted...
	UnderLoad           bool
}

// Peer is one configured remote. All state is guarded by the device
// lock; methods are safe for concurrent use.
type Peer struct {
	dev       *Device
	pub       [32]byte
	psk       [32]byte
	endpoint  net.Addr
	allowed   []netip.Prefix
	keepalive time.Duration

	// endpointHost is the configured "host:port" for DNS
	// re-resolution ("" when EndpointAddr was given or the endpoint
	// was only learned by roaming). endpointGen is bumped whenever
	// the endpoint changes by roaming or reconfiguration, so a
	// resolution that was in flight across the change is discarded
	// instead of clobbering the newer endpoint.
	endpointHost    string
	endpointGen     uint64
	lastResolveTry  time.Time
	resolveInFlight bool

	conn        *Conn // current session
	prevConn    *Conn // previous session, decrypt-only grace
	prevExpires time.Time
	pendingConn *Conn // initiation in flight

	lastTimestamp     [12]byte
	handshakeStarted  time.Time
	lastInitiation    time.Time
	nextRetry         time.Time
	keepaliveDeadline time.Time
	queue             [][]byte
	stats             PeerStats
	removed           bool
}

func (p *Peer) PublicKey() [32]byte { return p.pub }

func (p *Peer) Endpoint() net.Addr {
	p.dev.mu.Lock()
	defer p.dev.mu.Unlock()
	return p.endpoint
}

func (p *Peer) AllowedIPs() []netip.Prefix {
	p.dev.mu.Lock()
	defer p.dev.mu.Unlock()
	return append([]netip.Prefix(nil), p.allowed...)
}

func (p *Peer) Established() bool {
	p.dev.mu.Lock()
	defer p.dev.mu.Unlock()
	return p.conn != nil && p.conn.Established()
}

func (p *Peer) Stats() PeerStats {
	p.dev.mu.Lock()
	defer p.dev.mu.Unlock()
	return p.stats
}

type indexEntry struct {
	peer    *Peer
	conn    *Conn
	pending bool
}

type outbound struct {
	data []byte
	addr net.Addr
}

type delivery struct {
	peer   *Peer
	packet []byte
}

// handshakeLimiter is a fixed-window initiation counter. When the
// count in the current window exceeds the limit the device is "under
// load" for the rest of the window and requires mac2 cookies, which
// prove return routability before any DH work is done. Cookie replies
// (64 bytes) are smaller than initiations (148), so replying does not
// amplify.
type handshakeLimiter struct {
	windowStart time.Time
	count       int
	limit       int
	window      time.Duration
}

func (l *handshakeLimiter) note(now time.Time) (underLoad bool) {
	if l.limit < 0 {
		return false
	}
	if l.windowStart.IsZero() || now.Sub(l.windowStart) >= l.window {
		l.windowStart = now
		l.count = 0
	}
	l.count++
	return l.count > l.limit
}

func (l *handshakeLimiter) underLoad(now time.Time) bool {
	if l.limit < 0 || l.windowStart.IsZero() || now.Sub(l.windowStart) >= l.window {
		return false
	}
	return l.count > l.limit
}

// Device is a multi-peer WireGuard endpoint. The zero value is not
// usable; construct with NewDevice, AddPeer, then Start. HandlePacket
// and Tick may also be driven manually without Start (custom
// transports, deterministic tests).
type Device struct {
	cfg DeviceConfig
	// customResolver records whether the caller injected a Resolver
	// (applyDefaults replaces a nil one with the default, after
	// which the distinction would be lost). IP-literal endpoints
	// are re-resolved only through a custom resolver.
	customResolver bool

	mu       sync.Mutex
	peers    map[[32]byte]*Peer
	peerList []*Peer // insertion order, for deterministic iteration
	byIndex  map[uint32]*indexEntry
	routes4  []trieNode
	routes6  []trieNode
	limiter  handshakeLimiter
	stats    DeviceStats

	cookieSecret     [32]byte
	prevCookieSecret [32]byte
	hasPrevCookie    bool
	cookieRotatedAt  time.Time

	conn    PacketConn
	started bool
	closed  bool
	done    chan struct{}
	wg      sync.WaitGroup
}

func NewDevice(cfg DeviceConfig) (*Device, error) {
	customResolver := cfg.Resolver != nil
	cfg.applyDefaults()
	if cfg.Local.Private == ([32]byte{}) {
		kp, err := GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		cfg.Local = kp
	} else if cfg.Local.Public == ([32]byte{}) {
		kp, err := KeyPairFromPrivate(cfg.Local.Private)
		if err != nil {
			return nil, err
		}
		cfg.Local = kp
	}
	d := &Device{
		cfg:            cfg,
		customResolver: customResolver,
		peers:          make(map[[32]byte]*Peer),
		byIndex:        make(map[uint32]*indexEntry),
		limiter:        handshakeLimiter{limit: cfg.HandshakeRateLimit, window: cfg.HandshakeRateWindow},
		done:           make(chan struct{}),
	}
	if _, err := rand.Read(d.cookieSecret[:]); err != nil {
		return nil, err
	}
	d.cookieRotatedAt = cfg.Now()
	if cfg.PacketConn != nil {
		d.conn = cfg.PacketConn
	}
	return d, nil
}

// PublicKey returns the device static public key.
func (d *Device) PublicKey() [32]byte { return d.cfg.Local.Public }

// LocalAddr returns the transport address, or nil before Start when
// the device binds its own UDP socket.
func (d *Device) LocalAddr() net.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn == nil {
		return nil
	}
	return d.conn.LocalAddr()
}

func (d *Device) now() time.Time { return d.cfg.Now() }

// AddPeer adds or updates a peer.
func (d *Device) AddPeer(cfg PeerConfig) (*Peer, error) {
	if cfg.PublicKey == ([32]byte{}) {
		return nil, errors.New("wireguard: peer public key required")
	}
	endpoint := cfg.EndpointAddr
	if endpoint == nil && cfg.Endpoint != "" {
		addr, err := d.cfg.Resolver(cfg.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("wireguard: resolve endpoint %q: %w", cfg.Endpoint, err)
		}
		if addr == nil {
			return nil, fmt.Errorf("wireguard: resolve endpoint %q: resolver returned no address", cfg.Endpoint)
		}
		endpoint = addr
	}
	allowed := make([]netip.Prefix, 0, len(cfg.AllowedIPs))
	for _, p := range cfg.AllowedIPs {
		if !p.IsValid() {
			return nil, fmt.Errorf("wireguard: invalid allowed IP prefix %v", p)
		}
		allowed = append(allowed, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrDeviceClosed
	}
	p, ok := d.peers[cfg.PublicKey]
	if !ok {
		p = &Peer{dev: d, pub: cfg.PublicKey}
		d.peers[cfg.PublicKey] = p
		d.peerList = append(d.peerList, p)
	}
	p.psk = cfg.PresharedKey
	if endpoint != nil {
		p.endpoint = endpoint
		p.endpointGen++
		if cfg.EndpointAddr != nil {
			p.endpointHost = "" // explicit address: no re-resolution
		} else {
			p.endpointHost = cfg.Endpoint
			p.lastResolveTry = d.now()
		}
	}
	p.allowed = allowed
	p.keepalive = cfg.PersistentKeepalive
	d.rebuildRoutesLocked()
	return p, nil
}

// RemovePeer removes a peer, its routes and its sessions.
func (d *Device) RemovePeer(pub [32]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.peers[pub]
	if !ok {
		return false
	}
	p.removed = true
	d.unregisterConnLocked(p.conn)
	d.unregisterConnLocked(p.prevConn)
	d.unregisterConnLocked(p.pendingConn)
	p.conn, p.prevConn, p.pendingConn = nil, nil, nil
	p.prevExpires = time.Time{}
	p.queue = nil
	delete(d.peers, pub)
	for i, q := range d.peerList {
		if q == p {
			d.peerList = append(d.peerList[:i], d.peerList[i+1:]...)
			break
		}
	}
	d.rebuildRoutesLocked()
	return true
}

// Peer returns the peer with the given public key, or nil.
func (d *Device) Peer(pub [32]byte) *Peer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peers[pub]
}

// Peers returns all configured peers in insertion order.
func (d *Device) Peers() []*Peer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]*Peer(nil), d.peerList...)
}

// Stats returns device counters.
func (d *Device) Stats() DeviceStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.stats
	s.UnderLoad = d.limiter.underLoad(d.now())
	return s
}

// --- cryptokey routing: binary trie, longest-prefix match ---

type trieNode struct {
	child [2]int32
	peer  *Peer
}

func newTrie() []trieNode {
	return []trieNode{{child: [2]int32{-1, -1}}}
}

func (d *Device) rebuildRoutesLocked() {
	d.routes4 = newTrie()
	d.routes6 = newTrie()
	for _, p := range d.peerList {
		for _, prefix := range p.allowed {
			addr := prefix.Addr()
			if addr.Is4() {
				b := addr.As4()
				trieInsert(&d.routes4, b[:], prefix.Bits(), p)
			} else {
				b := addr.As16()
				trieInsert(&d.routes6, b[:], prefix.Bits(), p)
			}
		}
	}
}

func trieInsert(trie *[]trieNode, addr []byte, bits int, p *Peer) {
	node := 0
	for i := 0; i < bits; i++ {
		bit := (addr[i/8] >> (7 - uint(i%8))) & 1
		next := (*trie)[node].child[bit]
		if next < 0 {
			next = int32(len(*trie))
			(*trie)[node].child[bit] = next
			*trie = append(*trie, trieNode{child: [2]int32{-1, -1}})
		}
		node = int(next)
	}
	(*trie)[node].peer = p // identical prefix: last peer added wins
}

func trieLookup(trie []trieNode, addr []byte) *Peer {
	if len(trie) == 0 {
		return nil
	}
	var best *Peer
	node := 0
	if trie[node].peer != nil {
		best = trie[node].peer
	}
	for i := 0; i < len(addr)*8; i++ {
		bit := (addr[i/8] >> (7 - uint(i%8))) & 1
		next := trie[node].child[bit]
		if next < 0 {
			break
		}
		node = int(next)
		if trie[node].peer != nil {
			best = trie[node].peer
		}
	}
	return best
}

// Route returns the peer whose allowed-IPs longest-prefix-match dst,
// or nil.
func (d *Device) Route(dst netip.Addr) *Peer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.routeLocked(dst)
}

func (d *Device) routeLocked(dst netip.Addr) *Peer {
	dst = dst.Unmap()
	if dst.Is4() {
		b := dst.As4()
		return trieLookup(d.routes4, b[:])
	}
	b := dst.As16()
	return trieLookup(d.routes6, b[:])
}

func peerAllows(p *Peer, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range p.allowed {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// --- inner IP packet parsing ---

// parseInnerIP extracts source/destination and the true length (the
// transport plaintext is zero-padded to a multiple of 16).
func parseInnerIP(packet []byte) (src, dst netip.Addr, length int, err error) {
	if len(packet) == 0 {
		return src, dst, 0, ErrBadPacket
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return src, dst, 0, ErrBadPacket
		}
		length = int(binary.BigEndian.Uint16(packet[2:4]))
		if length < 20 || length > len(packet) {
			return src, dst, 0, ErrBadPacket
		}
		src = netip.AddrFrom4([4]byte(packet[12:16]))
		dst = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 {
			return src, dst, 0, ErrBadPacket
		}
		length = 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if length > len(packet) {
			return src, dst, 0, ErrBadPacket
		}
		src = netip.AddrFrom16([16]byte(packet[8:24]))
		dst = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return src, dst, 0, ErrBadPacket
	}
	return src, dst, length, nil
}

// --- session bookkeeping (device lock held) ---

func (d *Device) registerConnLocked(p *Peer, conn *Conn, pending bool) {
	if conn == nil || conn.localIndex == 0 {
		return
	}
	// Receiver indices are random 32-bit values; a collision between
	// two live sessions is possible in principle (~2^-32 per pair).
	// The newest registration wins, matching the "one index, one
	// session" demultiplexing model.
	d.byIndex[conn.localIndex] = &indexEntry{peer: p, conn: conn, pending: pending}
}

func (d *Device) unregisterConnLocked(conn *Conn) {
	if conn == nil {
		return
	}
	if e, ok := d.byIndex[conn.localIndex]; ok && e.conn == conn {
		delete(d.byIndex, conn.localIndex)
	}
}

// promoteLocked installs conn as the peer's current session, demoting
// the old current to previous (decrypt-only, for the grace period in
// DeviceConfig.PreviousKeypairGrace) and dropping any pending
// initiation.
func (d *Device) promoteLocked(p *Peer, conn *Conn, now time.Time) {
	d.unregisterConnLocked(p.prevConn)
	p.prevConn = p.conn
	p.prevExpires = time.Time{}
	if p.prevConn != nil {
		// Grace runs from demotion, capped by RejectAfterTime from
		// the previous session's own establishment.
		p.prevExpires = p.prevConn.establishedAt.Add(d.cfg.RejectAfterTime)
		if grace := d.cfg.PreviousKeypairGrace; grace > 0 {
			if until := now.Add(grace); until.Before(p.prevExpires) {
				p.prevExpires = until
			}
		}
	}
	p.conn = conn
	if p.pendingConn != nil && p.pendingConn != conn {
		d.unregisterConnLocked(p.pendingConn)
	}
	p.pendingConn = nil
	p.handshakeStarted = time.Time{}
	p.nextRetry = time.Time{}
	d.registerConnLocked(p, p.prevConn, false)
	d.registerConnLocked(p, conn, false)
	p.stats.Handshakes++
	p.stats.LastHandshake = now
}

func (d *Device) expireSessionLocked(p *Peer) {
	d.unregisterConnLocked(p.conn)
	d.unregisterConnLocked(p.prevConn)
	p.conn, p.prevConn = nil, nil
	p.prevExpires = time.Time{}
}

// dropPreviousLocked ends the previous keypair's grace period now.
func (d *Device) dropPreviousLocked(p *Peer) {
	d.unregisterConnLocked(p.prevConn)
	p.prevConn = nil
	p.prevExpires = time.Time{}
}

// previousExpiredLocked reports whether the previous keypair's grace
// period has ended at now.
func (d *Device) previousExpiredLocked(p *Peer, now time.Time) bool {
	return p.prevConn != nil && !p.prevExpires.IsZero() && !now.Before(p.prevExpires)
}

// roamLocked moves the peer endpoint to an authenticated packet's
// source. The configured hostname is kept for future re-resolution
// if the session later goes stale.
func (d *Device) roamLocked(p *Peer, src net.Addr) {
	if src == nil {
		return
	}
	if p.endpoint == nil || p.endpoint.String() != src.String() {
		p.endpointGen++
	}
	p.endpoint = src
}

func (d *Device) noteSentLocked(p *Peer, now time.Time) {
	p.stats.LastSent = now
	p.keepaliveDeadline = time.Time{}
}

// initiateLocked builds and queues a handshake initiation for p.
func (d *Device) initiateLocked(p *Peer, now time.Time) ([]outbound, error) {
	if p.endpoint == nil {
		return nil, ErrNoEndpoint
	}
	if p.pendingConn == nil {
		p.pendingConn = NewConn(Config{
			Local:        d.cfg.Local,
			RemotePub:    p.pub,
			PresharedKey: p.psk,
			Now:          d.cfg.Now,
		})
		p.handshakeStarted = now
	} else {
		d.unregisterConnLocked(p.pendingConn) // Initiate picks a new index
	}
	msg, err := p.pendingConn.Initiate()
	if err != nil {
		return nil, err
	}
	d.registerConnLocked(p, p.pendingConn, true)
	p.lastInitiation = now
	retry := d.cfg.RekeyTimeout
	if d.cfg.RetryJitter > 0 {
		var b [4]byte
		if _, err := rand.Read(b[:]); err == nil {
			retry += time.Duration(binary.LittleEndian.Uint32(b[:]) % uint32(d.cfg.RetryJitter))
		}
	}
	p.nextRetry = now.Add(retry)
	d.noteSentLocked(p, now)
	return []outbound{{data: msg, addr: p.endpoint}}, nil
}

// encryptLocked encrypts one inner packet (nil = keepalive) on the
// peer's current session.
func (d *Device) encryptLocked(p *Peer, packet []byte, now time.Time) (outbound, error) {
	msg, err := p.conn.Encrypt(packet)
	if err != nil {
		return outbound{}, err
	}
	p.stats.TxPackets++
	p.stats.TxBytes += uint64(len(packet))
	d.stats.TransportSent++
	d.noteSentLocked(p, now)
	return outbound{data: msg, addr: p.endpoint}, nil
}

// flushQueueLocked encrypts queued packets after a handshake.
func (d *Device) flushQueueLocked(p *Peer, now time.Time) []outbound {
	if len(p.queue) == 0 || p.conn == nil || p.endpoint == nil {
		return nil
	}
	var outs []outbound
	for _, packet := range p.queue {
		out, err := d.encryptLocked(p, packet, now)
		if err != nil {
			break
		}
		outs = append(outs, out)
	}
	p.queue = nil
	return outs
}

// maybeRekeyLocked starts a rekey handshake if the current session is
// due (initiator time limit, or message-count limit for either side).
func (d *Device) maybeRekeyLocked(p *Peer, now time.Time) []outbound {
	if p.conn == nil || !p.conn.Established() || p.pendingConn != nil || p.endpoint == nil {
		return nil
	}
	age := now.Sub(p.conn.establishedAt)
	due := p.conn.sendCounter >= RekeyAfterMessages ||
		(p.conn.initiator && age >= d.cfg.RekeyAfterTime)
	if !due {
		return nil
	}
	outs, _ := d.initiateLocked(p, now)
	return outs
}

// InitiateHandshake starts (or restarts) a handshake with a peer.
func (d *Device) InitiateHandshake(pub [32]byte) error {
	d.mu.Lock()
	p := d.peers[pub]
	if p == nil {
		d.mu.Unlock()
		return ErrNoPeer
	}
	outs, err := d.initiateLocked(p, d.now())
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.flush(outs)
}

// SendPacket routes one inner IP packet by cryptokey routing and
// sends it, queueing it and initiating a handshake if no session is
// established yet.
func (d *Device) SendPacket(packet []byte) error {
	_, dst, length, err := parseInnerIP(packet)
	if err != nil {
		return err
	}
	packet = packet[:length]
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDeviceClosed
	}
	p := d.routeLocked(dst)
	if p == nil {
		d.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrNoRoute, dst)
	}
	outs, err := d.sendToPeerLocked(p, packet, d.now())
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.flush(outs)
}

func (d *Device) sendToPeerLocked(p *Peer, packet []byte, now time.Time) ([]outbound, error) {
	if p.conn != nil && p.conn.Established() &&
		now.Sub(p.conn.establishedAt) < d.cfg.RejectAfterTime {
		out, err := d.encryptLocked(p, packet, now)
		if err != nil {
			return nil, err
		}
		outs := []outbound{out}
		outs = append(outs, d.maybeRekeyLocked(p, now)...)
		return outs, nil
	}
	if p.conn != nil && p.conn.Established() {
		d.expireSessionLocked(p) // past RejectAfterTime
	}
	if len(p.queue) >= d.cfg.MaxQueuedPackets {
		return nil, ErrQueueFull
	}
	p.queue = append(p.queue, append([]byte(nil), packet...))
	if p.pendingConn == nil && p.endpoint != nil {
		return d.initiateLocked(p, now)
	}
	return nil, nil
}

// --- inbound datagram handling ---

// cookieAddrBytes is the byte string a cookie is bound to: the source
// IP only (per spec), so a NAT port change does not invalidate it.
func cookieAddrBytes(src net.Addr) []byte {
	if src == nil {
		return nil
	}
	if udp, ok := src.(*net.UDPAddr); ok && udp.IP != nil {
		return []byte(udp.IP.String())
	}
	if host, _, err := net.SplitHostPort(src.String()); err == nil {
		return []byte(host)
	}
	return []byte(src.String())
}

func (d *Device) validMAC2Locked(msg []byte, src net.Addr) bool {
	addr := cookieAddrBytes(src)
	cookie := CookieFor(d.cookieSecret, addr)
	want := macWithCookie(cookie, msg[:132])
	if subtle.ConstantTimeCompare(msg[132:148], want[:]) == 1 {
		return true
	}
	if d.hasPrevCookie {
		cookie = CookieFor(d.prevCookieSecret, addr)
		want = macWithCookie(cookie, msg[:132])
		if subtle.ConstantTimeCompare(msg[132:148], want[:]) == 1 {
			return true
		}
	}
	return false
}

// HandlePacket processes one inbound datagram from src. It does not
// retain data. Unauthenticated or unknown datagrams are dropped
// silently (counted in Stats), as WireGuard requires; the returned
// error is only for transport write failures.
func (d *Device) HandlePacket(data []byte, src net.Addr) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDeviceClosed
	}
	outs, deliveries := d.handleLocked(data, src, d.now())
	d.mu.Unlock()
	if err := d.flush(outs); err != nil {
		return err
	}
	for _, del := range deliveries {
		d.deliver(del)
	}
	return nil
}

func (d *Device) handleLocked(data []byte, src net.Addr, now time.Time) ([]outbound, []delivery) {
	if len(data) < 4 {
		d.stats.Dropped++
		return nil, nil
	}
	switch binary.LittleEndian.Uint32(data) {
	case MessageInitiation:
		return d.handleInitiationLocked(data, src, now), nil
	case MessageResponse:
		return d.handleResponseLocked(data, src, now), nil
	case MessageCookie:
		return d.handleCookieLocked(data, src, now), nil
	case MessageTransport:
		return d.handleTransportLocked(data, src, now)
	default:
		d.stats.Dropped++
		return nil, nil
	}
}

func (d *Device) handleInitiationLocked(data []byte, src net.Addr, now time.Time) []outbound {
	d.stats.InitiationsReceived++
	if len(data) != InitiationSize {
		d.stats.Dropped++
		return nil
	}
	underLoad := d.limiter.note(now)
	// mac1 first: cheap, and cookie replies are only issued for
	// initiations addressed to us.
	if !verifyMAC1(data, 116, d.cfg.Local.Public) {
		d.stats.Dropped++
		return nil
	}
	if (d.cfg.ForceRequireCookie || underLoad) && !d.validMAC2Locked(data, src) {
		cookie := CookieFor(d.cookieSecret, cookieAddrBytes(src))
		reply, err := makeCookieReply(d.cfg.Local.Public, data, cookie)
		if err != nil {
			d.stats.Dropped++
			return nil
		}
		d.stats.CookieRepliesSent++
		return []outbound{{data: reply, addr: src}}
	}
	// The initiator static key is encrypted; try each configured peer
	// with a fresh candidate Conn restricted to that peer. A candidate
	// that fails (wrong peer, replayed timestamp, bad DH) mutates only
	// itself. Cost is one DH per configured peer until a match; the
	// cookie check above is what bounds this under flood.
	for _, p := range d.peerList {
		cand := NewConn(Config{
			Local:         d.cfg.Local,
			AllowedRemote: p.pub,
			PresharedKey:  p.psk,
			Now:           d.cfg.Now,
		})
		cand.lastTimestamp = p.lastTimestamp
		resp, err := cand.Respond(data, cookieAddrBytes(src))
		if err != nil || len(resp) != ResponseSize {
			continue
		}
		p.lastTimestamp = cand.lastTimestamp
		d.promoteLocked(p, cand, now)
		if src != nil {
			d.roamLocked(p, src) // authenticated: endpoint roaming
		}
		outs := []outbound{{data: resp, addr: src}}
		d.noteSentLocked(p, now)
		outs = append(outs, d.flushQueueLocked(p, now)...)
		return outs
	}
	d.stats.Dropped++ // unknown peer or replayed initiation
	return nil
}

func (d *Device) handleResponseLocked(data []byte, src net.Addr, now time.Time) []outbound {
	d.stats.ResponsesReceived++
	if len(data) != ResponseSize {
		d.stats.Dropped++
		return nil
	}
	entry := d.byIndex[binary.LittleEndian.Uint32(data[8:])]
	if entry == nil || !entry.pending || entry.peer.pendingConn != entry.conn {
		d.stats.Dropped++
		return nil
	}
	p := entry.peer
	if err := entry.conn.ConsumeResponse(data); err != nil {
		// ConsumeResponse partially advances handshake state before
		// failing; the pending attempt is unusable, drop it. The
		// retry timer / next packet will start a fresh one.
		d.unregisterConnLocked(p.pendingConn)
		p.pendingConn = nil
		p.handshakeStarted = time.Time{}
		d.stats.Dropped++
		return nil
	}
	d.promoteLocked(p, entry.conn, now)
	if src != nil {
		d.roamLocked(p, src)
	}
	outs := d.flushQueueLocked(p, now)
	if len(outs) == 0 {
		// Spec: initiator sends a keepalive immediately after the
		// handshake if it has no data, so the responder learns the
		// session works and NAT mappings open.
		if out, err := d.encryptLocked(p, nil, now); err == nil {
			outs = append(outs, out)
		}
	}
	return outs
}

func (d *Device) handleCookieLocked(data []byte, src net.Addr, now time.Time) []outbound {
	d.stats.CookiesReceived++
	if len(data) != CookieSize {
		d.stats.Dropped++
		return nil
	}
	entry := d.byIndex[binary.LittleEndian.Uint32(data[4:])]
	if entry == nil || !entry.pending || entry.peer.pendingConn != entry.conn {
		d.stats.Dropped++
		return nil
	}
	p := entry.peer
	if err := entry.conn.ConsumeCookieReply(data); err != nil {
		d.stats.Dropped++
		return nil
	}
	if p.endpoint == nil && src != nil {
		d.roamLocked(p, src)
	}
	// Re-initiate immediately, now carrying a valid mac2. The pending
	// Conn retains the cookie across Initiate calls.
	outs, err := d.initiateLocked(p, now)
	if err != nil {
		d.stats.Dropped++
		return nil
	}
	return outs
}

func (d *Device) handleTransportLocked(data []byte, src net.Addr, now time.Time) ([]outbound, []delivery) {
	d.stats.TransportReceived++
	if len(data) < TransportOverhead {
		d.stats.Dropped++
		return nil, nil
	}
	entry := d.byIndex[binary.LittleEndian.Uint32(data[4:])]
	if entry == nil || entry.pending {
		d.stats.Dropped++
		return nil, nil
	}
	p := entry.peer
	isPrevious := entry.conn == p.prevConn && p.prevConn != nil
	if isPrevious && d.previousExpiredLocked(p, now) {
		// Rekey grace period over: the previous keypair is gone,
		// even if it is younger than RejectAfterTime.
		d.dropPreviousLocked(p)
		d.stats.Dropped++
		return nil, nil
	}
	if entry.conn.Established() && now.Sub(entry.conn.establishedAt) >= d.cfg.RejectAfterTime {
		d.stats.Dropped++ // session past RejectAfterTime
		if entry.conn == p.conn {
			d.expireSessionLocked(p)
		} else if isPrevious {
			d.dropPreviousLocked(p)
		}
		return nil, nil
	}
	plain, err := entry.conn.Decrypt(data)
	if err != nil {
		d.stats.Dropped++
		return nil, nil
	}
	// Authenticated packet: roam the endpoint to its source.
	if src != nil {
		d.roamLocked(p, src)
	}
	p.stats.RxPackets++
	if isPrevious {
		p.stats.PreviousSessionPackets++
	}
	p.stats.LastReceived = now
	if len(plain) == 0 {
		return nil, nil // keepalive
	}
	srcIP, _, length, err := parseInnerIP(plain)
	if err != nil || !peerAllows(p, srcIP) {
		// Cryptokey routing inbound check: source must belong to
		// this peer's allowed-IPs.
		d.stats.Dropped++
		return nil, nil
	}
	packet := plain[:length]
	p.stats.RxBytes += uint64(len(packet))
	if p.keepaliveDeadline.IsZero() {
		p.keepaliveDeadline = now.Add(d.cfg.KeepaliveTimeout)
	}
	return nil, []delivery{{peer: p, packet: packet}}
}

// --- timers ---

// Tick processes timers at time now: endpoint DNS re-resolution,
// cookie-secret rotation, handshake retries, rekey, session
// rejection, previous-keypair grace expiry, persistent and passive
// keepalives. The background loop calls it every TimerInterval;
// tests may call it directly with a fake clock.
func (d *Device) Tick(now time.Time) error {
	d.reresolveDue(now) // resolver runs without the lock; see resolve.go
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDeviceClosed
	}
	var outs []outbound
	if now.Sub(d.cookieRotatedAt) >= d.cfg.CookieSecretLifetime {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err == nil {
			d.prevCookieSecret = d.cookieSecret
			d.hasPrevCookie = true
			d.cookieSecret = secret
			d.cookieRotatedAt = now
		}
	}
	for _, p := range d.peerList {
		outs = append(outs, d.tickPeerLocked(p, now)...)
	}
	d.mu.Unlock()
	return d.flush(outs)
}

func (d *Device) tickPeerLocked(p *Peer, now time.Time) []outbound {
	var outs []outbound
	// Previous-keypair grace expiry.
	if d.previousExpiredLocked(p, now) {
		d.dropPreviousLocked(p)
	}
	// Handshake retry / attempt expiry.
	if p.pendingConn != nil && !p.nextRetry.IsZero() && !now.Before(p.nextRetry) {
		if now.Sub(p.handshakeStarted) >= d.cfg.RekeyAttemptTime {
			d.unregisterConnLocked(p.pendingConn)
			p.pendingConn = nil
			p.handshakeStarted = time.Time{}
			p.nextRetry = time.Time{}
		} else if retry, err := d.initiateLocked(p, now); err == nil {
			outs = append(outs, retry...)
		}
	}
	// Session rejection.
	if p.conn != nil && p.conn.Established() &&
		now.Sub(p.conn.establishedAt) >= d.cfg.RejectAfterTime {
		d.expireSessionLocked(p)
		if (p.keepalive > 0 || len(p.queue) > 0) && p.pendingConn == nil && p.endpoint != nil {
			if init, err := d.initiateLocked(p, now); err == nil {
				outs = append(outs, init...)
			}
		}
		return outs
	}
	// Rekey due.
	outs = append(outs, d.maybeRekeyLocked(p, now)...)
	// Persistent keepalive.
	if p.keepalive > 0 && now.Sub(p.stats.LastSent) >= p.keepalive {
		if p.conn != nil && p.conn.Established() {
			if out, err := d.encryptLocked(p, nil, now); err == nil {
				outs = append(outs, out)
			}
		} else if p.pendingConn == nil && p.endpoint != nil {
			if init, err := d.initiateLocked(p, now); err == nil {
				outs = append(outs, init...)
			}
		}
	}
	// Passive keepalive: we received data and have sent nothing since.
	if p.conn != nil && p.conn.Established() && !p.keepaliveDeadline.IsZero() &&
		!now.Before(p.keepaliveDeadline) {
		if out, err := d.encryptLocked(p, nil, now); err == nil {
			outs = append(outs, out)
		}
	}
	return outs
}

// --- transport loops ---

func (d *Device) flush(outs []outbound) error {
	if len(outs) == 0 {
		return nil
	}
	d.mu.Lock()
	conn := d.conn
	d.mu.Unlock()
	if conn == nil {
		return errors.New("wireguard: device not started and no PacketConn injected")
	}
	var firstErr error
	for _, out := range outs {
		if out.addr == nil {
			continue
		}
		if _, err := conn.WriteTo(out.data, out.addr); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (d *Device) deliver(del delivery) {
	if d.cfg.TUN != nil {
		_ = d.cfg.TUN.WritePacket(del.packet)
		return
	}
	if d.cfg.OnPacket != nil {
		d.cfg.OnPacket(del.peer, del.packet)
	}
}

// Start binds UDP if needed, applies DeviceConfig.FwMark to the
// socket, and launches the receive loop, TUN pump and timer loop.
// Peers with persistent keepalive and an endpoint initiate
// immediately. If the fwmark cannot be applied Start fails and the
// device is not started (a socket Start created itself is closed; an
// injected PacketConn is left open for the caller).
func (d *Device) Start() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrDeviceClosed
	}
	if d.started {
		d.mu.Unlock()
		return errors.New("wireguard: device already started")
	}
	ownConn := false
	if d.conn == nil {
		addr := d.cfg.ListenAddr
		if addr == "" {
			addr = ":0"
		}
		conn, err := net.ListenPacket("udp", addr)
		if err != nil {
			d.mu.Unlock()
			return fmt.Errorf("wireguard: listen %s: %w", addr, err)
		}
		d.conn = conn
		ownConn = true
	}
	if d.cfg.FwMark != 0 {
		if err := setFwMark(d.conn, d.cfg.FwMark); err != nil {
			if ownConn {
				d.conn.Close()
				d.conn = nil
			}
			d.mu.Unlock()
			return err
		}
	}
	d.started = true
	d.mu.Unlock()

	d.wg.Add(2)
	go d.readLoop()
	go d.timerLoop()
	if d.cfg.TUN != nil {
		d.wg.Add(1)
		go d.tunPump()
	}
	return d.Tick(d.now())
}

// Close stops the loops and closes the transport and TUN. Idempotent.
func (d *Device) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	conn := d.conn
	started := d.started
	d.mu.Unlock()
	close(d.done)
	var err error
	if conn != nil {
		err = conn.Close()
	}
	if d.cfg.TUN != nil {
		if terr := d.cfg.TUN.Close(); err == nil {
			err = terr
		}
	}
	if started {
		d.wg.Wait()
	}
	return err
}

func (d *Device) isClosed() bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

func (d *Device) readLoop() {
	defer d.wg.Done()
	buf := make([]byte, d.cfg.ReceiveBufferSize)
	for {
		n, src, err := d.conn.ReadFrom(buf)
		if err != nil {
			if d.isClosed() {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return
		}
		_ = d.HandlePacket(buf[:n], src)
	}
}

func (d *Device) tunPump() {
	defer d.wg.Done()
	buf := make([]byte, d.cfg.ReceiveBufferSize)
	for {
		n, err := d.cfg.TUN.ReadPacket(buf)
		if err != nil {
			return
		}
		// Unrouted / queue-full packets are dropped, as a kernel TUN
		// would drop them; the pump keeps running.
		_ = d.SendPacket(buf[:n])
	}
}

func (d *Device) timerLoop() {
	defer d.wg.Done()
	ticker := time.NewTicker(d.cfg.TimerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.done:
			return
		case <-ticker.C:
			_ = d.Tick(d.now())
		}
	}
}
