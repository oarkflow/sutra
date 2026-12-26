package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Encryption levels / packet number spaces. 0-RTT packets share the
// Application packet number space (RFC 9001 §5.4) with separate keys.
const (
	levelInitial = iota
	levelHandshake
	levelApp
	numLevels
)

const (
	connIDLen       = 8
	maxPacketFrames = 1100 // frame bytes per packet (keeps datagrams ~1200)
	initialMaxData  = 10 << 20
	initialMaxStr   = 1 << 20
	maxStreams      = 100
	ackDelayExp     = 3 // advertised ack_delay_exponent
)

// Handler answers an HTTP/3 request: method and path in, status and body out.
type Handler func(method, path string) (int, []byte)

// Options tunes a Server or a client Dial. The zero value is usable:
// no Retry requirement, no 0-RTT, DATAGRAM frames enabled with a 1200
// byte advertised maximum, 30s idle timeout.
type Options struct {
	// RequireRetry (server): answer the first Initial with a Retry
	// packet and only create connection state after the client
	// returns a valid address-validation token (RFC 9000 §8.1.2).
	RequireRetry bool
	// RetryKey is the 32-byte token sealing key. If nil, a random key
	// is generated per Server (tokens then do not survive restarts or
	// validate across server instances).
	RetryKey []byte
	// Enable0RTT: server issues session tickets permitting early data
	// and accepts 0-RTT; client offers early data when it holds a
	// ticket. Client resumption across Dial calls requires a session
	// cache: Options.SessionCache or tls.Config.ClientSessionCache.
	// Resumption across server instances/restarts additionally
	// requires stable ticket keys (tls.Config.SessionTicketKey),
	// since each cloned config otherwise generates its own.
	Enable0RTT   bool
	SessionCache tls.ClientSessionCache
	// EarlyGET (client): if 0-RTT keys become available, send this
	// HTTP/3 GET path in 0-RTT packets. The response is available
	// from Client.EarlyResponse; if the server rejects early data
	// the request is retransmitted at 1-RTT automatically.
	EarlyGET string
	// EarlyDatagram (client): sent as a DATAGRAM frame in 0-RTT if
	// early keys become available.
	EarlyDatagram []byte
	// Token (client): a NEW_TOKEN token from a previous connection
	// (Client.Token) to present in the first Initial.
	Token []byte
	// OnDatagram, if set, is called (in its own goroutine) for each
	// received DATAGRAM frame. Datagrams are also queued for
	// ReceiveDatagram.
	OnDatagram func(peer *Peer, data []byte)
	// DisableDatagrams turns off DATAGRAM support (advertises
	// max_datagram_frame_size 0 by omission).
	DisableDatagrams bool
	// MaxDatagramFrameSize is the advertised max_datagram_frame_size
	// transport parameter (default 1200).
	MaxDatagramFrameSize uint64
	// IdleTimeout is the advertised max_idle_timeout (default 30s).
	// The effective timeout is the smaller of the two peers' values.
	IdleTimeout time.Duration
	// KeyUpdateAfterPackets, if >0, initiates a 1-RTT key update
	// after that many application packets have been sent.
	KeyUpdateAfterPackets uint64
	// EnableECN makes ACKs be sent as ACK_ECN. Counts are always
	// zero: net.PacketConn gives no access to IP ECN marks, so this
	// only exercises the wire format; CE marks reported by the peer
	// still trigger a congestion response.
	EnableECN bool
	// PreferredAddress (server): advertised in the preferred_address
	// transport parameter. Clients can read it via
	// Client.PreferredAddress and migrate explicitly with
	// Client.MigrateTo; there is no automatic migration to it.
	PreferredAddress *net.UDPAddr
	// CongestionControl: "newreno" (default) or "bbr" (subset).
	CongestionControl string
	// Version: 0 or 1 = QUIC v1, Version2 = QUIC v2 subset (client
	// dials v2; server accepts v1 and v2).
	Version uint32
	// StatelessResetKey enables stateless reset: tokens for issued
	// CIDs are HMAC-derived from this key, advertised in
	// NEW_CONNECTION_ID / stateless_reset_token TP, and unknown-CID
	// short-header packets get a reset reply. If nil, a random key
	// is generated per Server.
	StatelessResetKey []byte
	// DisableStatelessReset turns off reset replies.
	DisableStatelessReset bool
}

func (o *Options) orDefault() *Options {
	if o == nil {
		return &Options{}
	}
	return o
}

func (o *Options) idleTimeout() time.Duration {
	if o.IdleTimeout > 0 {
		return o.IdleTimeout
	}
	return 30 * time.Second
}

func (o *Options) maxDatagram() uint64 {
	if o.DisableDatagrams {
		return 0
	}
	if o.MaxDatagramFrameSize > 0 {
		return o.MaxDatagramFrameSize
	}
	return 1200
}

// Server is an HTTP/3-over-QUIC server.
type Server struct {
	TLSConfig *tls.Config
	Handler   Handler
	Options   *Options
}

// Serve serves on conn (UDP or Pipe) until conn fails/closes. Multiple
// client connections are demultiplexed by Destination Connection ID
// (any of the connection IDs issued to the client).
func (s *Server) Serve(pc net.PacketConn) error {
	if s.TLSConfig == nil {
		return errors.New("quic: Server.TLSConfig is nil")
	}
	if s.Handler == nil {
		return errors.New("quic: Server.Handler is nil")
	}
	opts := s.Options.orDefault()
	retryKey := opts.RetryKey
	if len(retryKey) == 0 {
		retryKey = make([]byte, 32)
		if _, err := rand.Read(retryKey); err != nil {
			return err
		}
	} else if len(retryKey) != 32 {
		return errors.New("quic: Options.RetryKey must be 32 bytes")
	}
	resetKey := opts.StatelessResetKey
	if len(resetKey) == 0 {
		resetKey = make([]byte, 32)
		_, _ = rand.Read(resetKey)
	}
	srv := &serverState{s: s, opts: opts, conn: pc, conns: map[string]*conn{}, retryKey: retryKey, resetKey: resetKey, retries: map[string]time.Time{}}
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		data := append([]byte(nil), buf[:n]...)
		srv.dispatch(data, addr)
	}
}

// ServeAddr listens on a UDP address and serves.
func (s *Server) ServeAddr(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	return s.Serve(pc)
}

type serverState struct {
	s        *Server
	opts     *Options
	conn     net.PacketConn
	retryKey []byte
	resetKey []byte
	mu       sync.Mutex
	conns    map[string]*conn     // by every local CID we issued + original DCID
	retries  map[string]time.Time // ODCID+addr -> last Retry sent (dedup)
}

func (srv *serverState) register(cid []byte, c *conn) {
	srv.mu.Lock()
	srv.conns[string(cid)] = c
	srv.mu.Unlock()
}

func (srv *serverState) unregister(cid []byte, c *conn) {
	srv.mu.Lock()
	if srv.conns[string(cid)] == c {
		delete(srv.conns, string(cid))
	}
	srv.mu.Unlock()
}

func (srv *serverState) dispatch(data []byte, addr net.Addr) {
	h, err := parseHeader(data, connIDLen)
	if err != nil {
		return
	}
	if h.long && h.version != quicVersion1 && h.version != Version2 {
		if h.version != 0 {
			srv.sendVersionNegotiation(h, addr)
		}
		return
	}
	srv.mu.Lock()
	c := srv.conns[string(h.dcid)]
	srv.mu.Unlock()
	if c == nil && h.long && h.typ == pktInitial {
		c = srv.acceptInitial(h, data, addr)
		if c == nil {
			return // Retry sent, or invalid token dropped
		}
	}
	if c == nil {
		// Stateless reset (RFC 9000 §10.3): short-header packet for an
		// unknown CID gets a reset bearing the token derived from
		// that CID, shorter than the triggering packet.
		if !h.long && !srv.opts.DisableStatelessReset && len(data) >= 22 {
			tok := StatelessResetToken(srv.resetKey, h.dcid)
			pkt := buildStatelessReset(tok, len(data)-1)
			_, _ = srv.conn.WriteTo(pkt, addr)
		}
		return
	}
	c.handleDatagram(data, addr)
}

// acceptInitial decides whether a first Initial creates connection
// state, applying Retry / token validation. Returns nil if a Retry
// was sent or the packet was dropped.
func (srv *serverState) acceptInitial(h *packetHeader, data []byte, addr net.Addr) *conn {
	origDCID := append([]byte(nil), h.dcid...)
	validated := false
	var retrySCID []byte
	if len(h.token) > 0 {
		if tok, err := validateToken(srv.retryKey, h.token, tokenTypeRetry, addr, time.Now()); err == nil {
			if string(tok.retrySCID) != string(h.dcid) {
				return nil // token was issued for a different Retry SCID
			}
			origDCID = tok.origDCID
			retrySCID = append([]byte(nil), h.dcid...)
			validated = true
		} else if _, err := validateToken(srv.retryKey, h.token, tokenTypeNewToken, addr, time.Now()); err == nil {
			validated = true // address validated by NEW_TOKEN token
		} else if srv.opts.RequireRetry {
			srv.sendRetry(h, addr)
			return nil
		}
		// Invalid token and Retry not required: proceed unvalidated,
		// ignoring the token (RFC 9000 §8.1.3 permits either).
	} else if srv.opts.RequireRetry {
		srv.sendRetry(h, addr)
		return nil
	}
	c, err := newServerConn(srv, h, addr, origDCID, retrySCID, validated)
	if err != nil {
		return nil
	}
	srv.register(c.scid, c)
	srv.register(c.origDCID, c)
	if len(c.retrySCID) > 0 {
		srv.register(c.retrySCID, c)
	}
	if len(c.prefCID) > 0 {
		srv.register(c.prefCID, c)
	}
	return c
}

func (srv *serverState) sendRetry(h *packetHeader, addr net.Addr) {
	// A client flight may contain several Initial packets sent
	// before the first Retry arrives; answer only the first.
	key := tokenAddrKey(addr) + "|" + string(h.dcid)
	srv.mu.Lock()
	if last, ok := srv.retries[key]; ok && time.Since(last) < retryTokenLifetime {
		srv.mu.Unlock()
		return
	}
	if len(srv.retries) > 1024 {
		for k, t := range srv.retries {
			if time.Since(t) >= retryTokenLifetime {
				delete(srv.retries, k)
			}
		}
	}
	srv.retries[key] = time.Now()
	srv.mu.Unlock()
	retrySCID := randomCID()
	tok, err := sealToken(srv.retryKey, &validationToken{
		typ:       tokenTypeRetry,
		expiry:    time.Now().Add(retryTokenLifetime),
		addr:      tokenAddrKey(addr),
		origDCID:  append([]byte(nil), h.dcid...),
		retrySCID: retrySCID,
	})
	if err != nil {
		return
	}
	pkt := buildRetryPacket(h.scid, retrySCID, tok, h.dcid)
	_, _ = srv.conn.WriteTo(pkt, addr)
}

func (srv *serverState) sendVersionNegotiation(h *packetHeader, addr net.Addr) {
	var pkt []byte
	pkt = append(pkt, 0x80)
	var v [4]byte
	pkt = append(pkt, v[:]...) // version 0
	pkt = append(pkt, byte(len(h.scid)))
	pkt = append(pkt, h.scid...)
	pkt = append(pkt, byte(len(h.dcid)))
	pkt = append(pkt, h.dcid...)
	pkt = append(pkt, 0, 0, 0, 1) // supported: QUIC v1
	var v2 [4]byte
	binary.BigEndian.PutUint32(v2[:], Version2)
	pkt = append(pkt, v2[:]...) // and v2 subset
	_, _ = srv.conn.WriteTo(pkt, addr)
}

// Client is an HTTP/3-over-QUIC client connection.
type Client struct {
	c *conn
}

// Peer is a handle to a connection, passed to datagram callbacks and
// usable for sending datagrams / initiating key updates.
type Peer struct{ c *conn }

// SendDatagram sends one DATAGRAM frame (RFC 9221). Delivery is
// unreliable and unordered; the frame is ack-eliciting but never
// retransmitted.
func (p *Peer) SendDatagram(data []byte) error { return p.c.sendDatagram(data) }

// ReceiveDatagram waits for the next received DATAGRAM frame.
func (p *Peer) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return p.c.receiveDatagram(ctx)
}

// RemoteAddr is the peer's current address (changes on migration).
func (p *Peer) RemoteAddr() net.Addr {
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	return p.c.peer
}

// UpdateKeys initiates a 1-RTT key update (RFC 9001 §6).
func (p *Peer) UpdateKeys() error { return p.c.updateKeys() }

// Dial establishes a QUIC connection to peer over conn (UDP or Pipe) and
// completes the TLS 1.3 handshake. tlsConf must verify the server (or set
// InsecureSkipVerify explicitly); ALPN "h3" is forced if absent.
func Dial(pc net.PacketConn, peer net.Addr, tlsConf *tls.Config) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return DialContext(ctx, pc, peer, tlsConf)
}

// DialContext is Dial with a caller context for the handshake.
func DialContext(ctx context.Context, pc net.PacketConn, peer net.Addr, tlsConf *tls.Config) (*Client, error) {
	return DialWithOptions(ctx, pc, peer, tlsConf, nil)
}

// DialWithOptions is DialContext with Options (0-RTT, tokens, datagrams).
func DialWithOptions(ctx context.Context, pc net.PacketConn, peer net.Addr, tlsConf *tls.Config, opts *Options) (*Client, error) {
	if tlsConf == nil {
		return nil, errors.New("quic: nil tls config")
	}
	c, err := newClientConn(pc, peer, tlsConf, opts.orDefault())
	if err != nil {
		return nil, err
	}
	go c.readLoop(c.pc)
	c.mu.Lock()
	err = c.startTLSLocked()
	c.mu.Unlock()
	if err != nil {
		c.Close()
		return nil, err
	}
	select {
	case <-c.handshakeDone:
		return &Client{c: c}, nil
	case err := <-c.errCh:
		c.Close()
		return nil, err
	case <-ctx.Done():
		c.Close()
		return nil, fmt.Errorf("quic: handshake: %w", ctx.Err())
	}
}

// Get performs an HTTP/3 GET and returns status and body.
func (cl *Client) Get(path string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return cl.GetContext(ctx, path)
}

// Close sends CONNECTION_CLOSE and closes the underlying PacketConn.
func (cl *Client) Close() error { return cl.c.Close() }

// SendDatagram sends one DATAGRAM frame (RFC 9221).
func (cl *Client) SendDatagram(data []byte) error { return cl.c.sendDatagram(data) }

// ReceiveDatagram waits for the next received DATAGRAM frame.
func (cl *Client) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return cl.c.receiveDatagram(ctx)
}

// UpdateKeys initiates a 1-RTT key update (RFC 9001 §6).
func (cl *Client) UpdateKeys() error { return cl.c.updateKeys() }

// Token returns the NEW_TOKEN address-validation token the server
// issued on this connection, for presentation on a later Dial
// (Options.Token). Empty if none was received.
func (cl *Client) Token() []byte {
	cl.c.mu.Lock()
	defer cl.c.mu.Unlock()
	return append([]byte(nil), cl.c.newToken...)
}

// EarlyDataOffered reports whether 0-RTT data was offered on this
// connection; EarlyDataAccepted whether the server accepted it
// (determined once the handshake completes).
func (cl *Client) EarlyDataOffered() bool {
	cl.c.mu.Lock()
	defer cl.c.mu.Unlock()
	return cl.c.earlyOffered
}

func (cl *Client) EarlyDataAccepted() bool {
	cl.c.mu.Lock()
	defer cl.c.mu.Unlock()
	return cl.c.earlyOffered && !cl.c.earlyRejected && cl.c.handshakeOK
}

// EarlyResponse waits for the response to Options.EarlyGET.
func (cl *Client) EarlyResponse(ctx context.Context) (int, []byte, error) {
	cl.c.mu.Lock()
	waiter := cl.c.earlyWaiter
	cl.c.mu.Unlock()
	if waiter == nil {
		return 0, nil, errors.New("quic: no EarlyGET was configured")
	}
	select {
	case resp := <-waiter:
		return resp.status, resp.body, resp.err
	case <-ctx.Done():
		return 0, nil, fmt.Errorf("quic: early GET: %w", ctx.Err())
	}
}

// PreferredAddress returns the server's preferred_address transport
// parameter, if it advertised one.
func (cl *Client) PreferredAddress() (*net.UDPAddr, []byte, bool) {
	cl.c.mu.Lock()
	defer cl.c.mu.Unlock()
	if cl.c.peerPrefAddr == nil {
		return nil, nil, false
	}
	return cl.c.peerPrefAddr, append([]byte(nil), cl.c.peerPrefCID...), true
}

// MigrateTo moves the connection to a new local PacketConn and/or peer
// address (connection migration, RFC 9000 §9): it rotates to an unused
// peer connection ID if one is available, sends PATH_CHALLENGE on the
// new path, and waits for the matching PATH_RESPONSE. The old
// PacketConn is closed if a different one is supplied. Subset limit:
// there is no fallback to the old path if validation fails.
func (cl *Client) MigrateTo(ctx context.Context, pc net.PacketConn, peer net.Addr) error {
	return cl.c.migrateTo(ctx, pc, peer)
}

// --- connection core ---

type streamState struct {
	// receive reassembly
	chunks   map[uint64][]byte
	nextOff  uint64 // contiguous bytes assembled into buf (absolute)
	buf      []byte
	fin      bool
	finOff   uint64
	complete bool // fin && nextOff == finOff
	reset    bool
	early    bool // data arrived in 0-RTT packets
	// flow control
	maxRecvOff      uint64 // highest receive offset seen
	recvAdvertised  uint64 // MAX_STREAM_DATA we have advertised
	sendMax         uint64 // peer's MAX_STREAM_DATA for this stream
	blockedNotified uint64 // last STREAM_DATA_BLOCKED value sent
	// send
	sendOff    uint64
	sendBuf    []byte
	finPending bool
	finSent    bool
	// http3 uni-stream parsing
	uniType   int64 // -1 unknown
	h3Off     int   // bytes of buf consumed by h3/qpack parser
	responded bool
	waiter    chan h3Response
}

type sentPacket struct {
	frames       []byte
	ackEliciting bool
	sentAt       time.Time
	size         int // wire size, for congestion accounting
}

type conn struct {
	mu        sync.Mutex
	isClient  bool
	pc        net.PacketConn
	peer      net.Addr
	handler   Handler
	authority string
	opts      *Options
	srv       *serverState // server side only

	scid      []byte // our initial connection ID
	peerCID   []byte // peer's connection ID (DCID we send to)
	origDCID  []byte // client-chosen DCID (Initial keys / TP check)
	retrySCID []byte // set if a Retry was processed/issued
	token     []byte // token to present in Initial (client)
	newToken  []byte // NEW_TOKEN token received (client)
	prefCID   []byte // preferred-address CID (server)
	prefReset []byte

	// connection ID pools (RFC 9000 §5.1)
	localCIDs     map[uint64][]byte // seq -> CID we issued
	nextLocalSeq  uint64
	peerCIDs      map[uint64][]byte // seq -> CID peer issued
	peerCIDSeq    uint64            // seq of peerCID currently in use
	retirePriorTo uint64

	tlsConn   *tls.QUICConn
	readKeys  [numLevels]*packetKeys
	writeKeys [numLevels]*packetKeys
	// key update generations for the application space
	readKeysPrev       *packetKeys
	writePhase         bool
	readPhase          bool
	appPktsSinceUpdate uint64
	// writeUpdatePending blocks a further key update until a packet
	// sent in the new phase is acknowledged (RFC 9001 §6.1).
	writeUpdatePending bool
	writeUpdateAckPN   uint64
	// 0-RTT
	earlyWriteKeys *packetKeys // client
	earlyReadKeys  *packetKeys // server
	earlyOffered   bool
	earlyRejected  bool
	earlyAccepted  bool     // server: 0-RTT packet processed
	earlyFrames    [][]byte // retained for resend after Retry/rejection
	pendingEarly   [][]byte
	earlyQueued    bool
	earlyWaiter    chan h3Response
	retryDone      bool

	nextPN      [numLevels]uint64
	largestRecv [numLevels]uint64
	haveRecv    [numLevels]bool
	recvPNs     [numLevels]map[uint64]bool
	ackPending  [numLevels]bool
	ackElicitAt [numLevels]time.Time
	pending     [numLevels][][]byte // encoded frames awaiting keys/packing
	sent        [numLevels]map[uint64]*sentPacket

	cryptoChunks  [numLevels]map[uint64][]byte
	cryptoNext    [numLevels]uint64
	cryptoSend    [numLevels]uint64
	initialCrypto [][]byte // client: Initial CRYPTO frames, for Retry resend

	// recovery / congestion / pacing
	rtt               *rttEstimator
	cc                *congestionController
	pacer             *pacer
	ptoCount          uint
	lastAckElicitSent [numLevels]time.Time
	peerAckDelayExp   uint64
	peerECNCE         uint64
	amp               antiAmplification
	pathValidated     bool
	pathChallenge     []byte
	pathWaiter        chan struct{}
	version           uint32
	peerResetTokens   [][]byte
	ecnCounts         [3]uint64 // ECT0, ECT1, CE received

	// flow control (send side, from peer transport parameters)
	peerMaxData         uint64
	connSent            uint64
	peerStreamMax       [3]uint64 // bidi_local, bidi_remote, uni (peer's view)
	peerMaxStreamsBidi  uint64
	peerMaxStreamsUni   uint64
	peerMaxDatagram     uint64
	peerIdleTimeout     time.Duration
	peerPrefAddr        *net.UDPAddr
	peerPrefCID         []byte
	dataBlockedNotified uint64
	// flow control (receive side, what we advertised)
	connRecvAdvertised uint64
	connRecvTotal      uint64
	advMaxStreamsBidi  uint64
	advMaxStreamsUni   uint64
	completedBidi      uint64

	streams            map[uint64]*streamState
	nextBidiID         uint64
	h3Started          bool
	handshakeOK        bool
	handshakeConfirmed bool // client: HANDSHAKE_DONE received
	ticketSent         bool
	closed             bool
	closeErr           error
	handshakeDone      chan struct{}
	errCh              chan error
	done               chan struct{}
	peerParams         map[uint64][]byte
	peerParamsRaw      []byte
	rememberedParams   map[uint64][]byte
	createdAt          time.Time
	lastRecvAt         time.Time

	datagramQueue    chan []byte
	droppedDatagrams int

	// QPACK (http3.go)
	qpackEnc     *qpackEncoder
	qpackDec     *qpackDecoder
	controlID    uint64
	encStreamID  uint64
	decStreamID  uint64
	sentRIC      map[uint64]uint64
	qpackNotify  chan struct{}
	qpackBlocked int
	peerSettings map[uint64]uint64
}

func randomCID() []byte {
	b := make([]byte, connIDLen)
	_, _ = rand.Read(b)
	return b
}

func cloneTLSConfig(cfg *tls.Config, client bool) *tls.Config {
	cfg = cfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	hasH3 := false
	for _, p := range cfg.NextProtos {
		if p == "h3" {
			hasH3 = true
		}
	}
	if !hasH3 {
		cfg.NextProtos = append([]string{"h3"}, cfg.NextProtos...)
	}
	if client && cfg.ServerName == "" {
		cfg.ServerName = "localhost"
	}
	return cfg
}

func newConnBase(isClient bool, pc net.PacketConn, peer net.Addr, opts *Options) *conn {
	now := time.Now()
	c := &conn{
		isClient: isClient, pc: pc, peer: peer, opts: opts,
		streams:            map[uint64]*streamState{},
		handshakeDone:      make(chan struct{}),
		errCh:              make(chan error, 1),
		done:               make(chan struct{}),
		localCIDs:          map[uint64][]byte{},
		peerCIDs:           map[uint64][]byte{},
		rtt:                newRTTEstimator(),
		cc:                 newCongestionController(),
		pacer:              newPacer(now),
		peerAckDelayExp:    3,
		peerMaxData:        initialMaxData,
		peerMaxStreamsBidi: maxStreams,
		peerMaxStreamsUni:  maxStreams,
		connRecvAdvertised: initialMaxData,
		advMaxStreamsBidi:  maxStreams,
		advMaxStreamsUni:   maxStreams,
		createdAt:          now,
		lastRecvAt:         now,
		datagramQueue:      make(chan []byte, 64),
		qpackEnc:           newQPACKEncoder(),
		qpackDec:           newQPACKDecoder(),
		sentRIC:            map[uint64]uint64{},
		qpackNotify:        make(chan struct{}),
		peerSettings:       map[uint64]uint64{},
		pathValidated:      true,
	}
	c.version = opts.Version
	if c.version == 0 {
		c.version = quicVersion1
	}
	if opts.CongestionControl == "bbr" {
		c.cc.bbr = &bbrState{}
	}
	c.peerStreamMax = [3]uint64{initialMaxStr, initialMaxStr, initialMaxStr}
	for i := 0; i < numLevels; i++ {
		c.recvPNs[i] = map[uint64]bool{}
		c.sent[i] = map[uint64]*sentPacket{}
		c.cryptoChunks[i] = map[uint64][]byte{}
	}
	if isClient {
		c.nextBidiID = 0
		c.amp.validated = true // clients are not amplification-limited
	} else {
		c.nextBidiID = 1
	}
	return c
}

func newClientConn(pc net.PacketConn, peer net.Addr, tlsConf *tls.Config, opts *Options) (*conn, error) {
	c := newConnBase(true, pc, peer, opts)
	c.scid = randomCID()
	c.origDCID = randomCID()
	c.peerCID = c.origDCID // until server's SCID is learned
	c.token = opts.Token
	c.localCIDs[0] = c.scid
	cfg := cloneTLSConfig(tlsConf, true)
	if opts.SessionCache != nil {
		cfg.ClientSessionCache = opts.SessionCache
	} else if cfg.ClientSessionCache == nil && opts.Enable0RTT {
		// Without a cache the ticket cannot be stored; install one so
		// this process can resume if the caller reuses... it cannot:
		// the clone is per-Dial. Documented in Options: callers must
		// supply a cache for cross-Dial resumption. Installing one
		// here at least lets the ticket be stored for this conn.
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(16)
	}
	c.authority = cfg.ServerName
	ck, sk, err := initialKeysV(c.origDCID, c.version)
	if err != nil {
		return nil, err
	}
	c.writeKeys[levelInitial] = ck
	c.readKeys[levelInitial] = sk
	c.tlsConn = tls.QUICClient(&tls.QUICConfig{TLSConfig: cfg, EnableSessionEvents: true})
	go c.timerLoop()
	return c, nil
}

func newServerConn(srv *serverState, h *packetHeader, addr net.Addr, origDCID, retrySCID []byte, validated bool) (*conn, error) {
	c := newConnBase(false, srv.conn, addr, srv.opts)
	c.version = h.version
	c.srv = srv
	c.handler = srv.s.Handler
	c.scid = randomCID()
	c.origDCID = origDCID
	c.retrySCID = retrySCID
	c.peerCID = append([]byte(nil), h.scid...)
	c.localCIDs[0] = c.scid
	c.amp.validated = validated
	if srv.opts.PreferredAddress != nil {
		c.prefCID = randomCID()
		c.prefReset = make([]byte, 16)
		_, _ = rand.Read(c.prefReset)
		c.localCIDs[1] = c.prefCID
		c.nextLocalSeq = 1
	}
	cfg := cloneTLSConfig(srv.s.TLSConfig, false)
	// Initial keys are derived from the DCID of the Initial packet
	// actually received (the Retry SCID after a Retry).
	ck, sk, err := initialKeysV(h.dcid, c.version)
	if err != nil {
		return nil, err
	}
	c.readKeys[levelInitial] = ck
	c.writeKeys[levelInitial] = sk
	c.tlsConn = tls.QUICServer(&tls.QUICConfig{TLSConfig: cfg, EnableSessionEvents: true})
	c.mu.Lock()
	err = c.startTLSLocked()
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	go c.timerLoop()
	return c, nil
}

func (c *conn) transportParameters() []byte {
	var b []byte
	put := func(id, v uint64) {
		b = AppendVarint(b, id)
		val := AppendVarint(nil, v)
		b = AppendVarint(b, uint64(len(val)))
		b = append(b, val...)
	}
	putBytes := func(id uint64, val []byte) {
		b = AppendVarint(b, id)
		b = AppendVarint(b, uint64(len(val)))
		b = append(b, val...)
	}
	if !c.isClient {
		putBytes(0x00, c.origDCID) // original_destination_connection_id
		if c.srv != nil && len(c.srv.resetKey) > 0 {
			putBytes(0x02, StatelessResetToken(c.srv.resetKey, c.scid))
		}
		if len(c.retrySCID) > 0 {
			putBytes(0x10, c.retrySCID) // retry_source_connection_id
		}
		if c.opts.PreferredAddress != nil && len(c.prefCID) > 0 {
			pa := c.opts.PreferredAddress
			var v []byte
			ip4 := pa.IP.To4()
			if ip4 == nil {
				ip4 = []byte{0, 0, 0, 0}
			}
			v = append(v, ip4...)
			v = append(v, byte(pa.Port>>8), byte(pa.Port))
			ip6 := pa.IP.To16()
			if ip6 == nil {
				ip6 = make([]byte, 16)
			}
			v = append(v, ip6...)
			v = append(v, byte(pa.Port>>8), byte(pa.Port))
			v = append(v, byte(len(c.prefCID)))
			v = append(v, c.prefCID...)
			v = append(v, c.prefReset...)
			putBytes(0x0d, v) // preferred_address
		}
	}
	put(0x01, uint64(c.opts.idleTimeout()/time.Millisecond)) // max_idle_timeout
	put(0x03, 16383)                                         // max_udp_payload_size
	put(0x04, initialMaxData)
	put(0x05, initialMaxStr) // initial_max_stream_data_bidi_local
	put(0x06, initialMaxStr) // initial_max_stream_data_bidi_remote
	put(0x07, initialMaxStr) // initial_max_stream_data_uni
	put(0x08, maxStreams)    // initial_max_streams_bidi
	put(0x09, maxStreams)    // initial_max_streams_uni
	put(0x0a, ackDelayExp)   // ack_delay_exponent
	put(0x0b, 25)            // max_ack_delay
	// disable_active_migration (0x0c) deliberately absent: migration
	// is supported (subset, see MigrateTo).
	put(0x0e, 4)           // active_connection_id_limit
	putBytes(0x0f, c.scid) // initial_source_connection_id
	if md := c.opts.maxDatagram(); md > 0 {
		put(0x20, md) // max_datagram_frame_size (RFC 9221)
	}
	return b
}

func parseTransportParameters(b []byte) map[uint64][]byte {
	out := map[uint64][]byte{}
	for len(b) > 0 {
		id, n, err := ParseVarint(b)
		if err != nil {
			break
		}
		b = b[n:]
		l, n, err := ParseVarint(b)
		if err != nil || l > uint64(len(b)-n) {
			break
		}
		b = b[n:]
		out[id] = append([]byte(nil), b[:l]...)
		b = b[l:]
	}
	return out
}

func tpVarint(params map[uint64][]byte, id uint64) (uint64, bool) {
	v, ok := params[id]
	if !ok {
		return 0, false
	}
	n, _, err := ParseVarint(v)
	return n, err == nil
}

// applyPeerParamsLocked records the peer's transport parameters and
// the flow-control credit they grant. remembered=true for parameters
// restored from a session ticket (0-RTT limits).
func (c *conn) applyPeerParamsLocked(params map[uint64][]byte) {
	if v, ok := tpVarint(params, 0x04); ok {
		c.peerMaxData = v
	}
	if v, ok := tpVarint(params, 0x05); ok {
		c.peerStreamMax[0] = v
	}
	if v, ok := tpVarint(params, 0x06); ok {
		c.peerStreamMax[1] = v
	}
	if v, ok := tpVarint(params, 0x07); ok {
		c.peerStreamMax[2] = v
	}
	if v, ok := tpVarint(params, 0x08); ok {
		c.peerMaxStreamsBidi = v
	}
	if v, ok := tpVarint(params, 0x09); ok {
		c.peerMaxStreamsUni = v
	}
	if v, ok := tpVarint(params, 0x0a); ok && v <= 20 {
		c.peerAckDelayExp = v
	}
	if v, ok := tpVarint(params, 0x0b); ok {
		c.rtt.maxAckDelay = time.Duration(v) * time.Millisecond
	}
	if v, ok := tpVarint(params, 0x01); ok {
		c.peerIdleTimeout = time.Duration(v) * time.Millisecond
	}
	if v, ok := tpVarint(params, 0x20); ok {
		c.peerMaxDatagram = v
	}
	if v, ok := params[0x0d]; ok && len(v) >= 4+2+16+2+1+16 {
		// preferred_address: IPv4, port, IPv6, port, CID len, CID, token.
		ip4 := net.IPv4(v[0], v[1], v[2], v[3])
		port := int(v[4])<<8 | int(v[5])
		cidLen := int(v[24])
		if len(v) >= 25+cidLen+16 {
			c.peerPrefAddr = &net.UDPAddr{IP: ip4, Port: port}
			c.peerPrefCID = append([]byte(nil), v[25:25+cidLen]...)
		}
	}
	// Refresh per-stream send credit and pump anything blocked.
	for id, st := range c.streams {
		if credit := c.streamSendCredit(id); credit > st.sendMax {
			st.sendMax = credit
		}
	}
	c.pumpAllStreamsLocked()
}

// streamSendCredit is the peer's initial MAX_STREAM_DATA for a stream
// we send on, by stream type/initiator (RFC 9000 §18.2: the peer's
// bidi_local applies to streams the peer initiated, bidi_remote to
// streams we initiated, uni to our unidirectional streams).
func (c *conn) streamSendCredit(id uint64) uint64 {
	initiatorIsClient := id&0x01 == 0
	weInitiated := initiatorIsClient == c.isClient
	if id&0x02 != 0 {
		return c.peerStreamMax[2]
	}
	if weInitiated {
		return c.peerStreamMax[1]
	}
	return c.peerStreamMax[0]
}

// validatePeerParamsLocked checks the connection-ID transport
// parameters against what we observed on the wire (RFC 9000 §7.3).
func (c *conn) validatePeerParamsLocked() error {
	if !c.isClient {
		return nil
	}
	if v, ok := c.peerParams[0x00]; ok && string(v) != string(c.origDCID) {
		return errors.New("quic: original_destination_connection_id mismatch")
	}
	if len(c.retrySCID) > 0 {
		v, ok := c.peerParams[0x10]
		if !ok || string(v) != string(c.retrySCID) {
			return errors.New("quic: retry_source_connection_id mismatch")
		}
	}
	return nil
}

const sessionTPEntryPrefix = "sutra-quic-tp-v1:"

func tlsLevel(l tls.QUICEncryptionLevel) (int, bool) {
	switch l {
	case tls.QUICEncryptionLevelInitial:
		return levelInitial, true
	case tls.QUICEncryptionLevelHandshake:
		return levelHandshake, true
	case tls.QUICEncryptionLevelApplication:
		return levelApp, true
	}
	return 0, false // Early handled separately
}

func goTLSLevel(level int) tls.QUICEncryptionLevel {
	switch level {
	case levelInitial:
		return tls.QUICEncryptionLevelInitial
	case levelHandshake:
		return tls.QUICEncryptionLevelHandshake
	default:
		return tls.QUICEncryptionLevelApplication
	}
}

// startTLSLocked begins the handshake and drains initial events.
func (c *conn) startTLSLocked() error {
	if err := c.tlsConn.Start(context.Background()); err != nil {
		return err
	}
	return c.drainTLSEventsLocked()
}

// drainTLSEventsLocked processes all pending crypto/tls QUIC events.
// Caller holds c.mu.
func (c *conn) drainTLSEventsLocked() error {
	for {
		ev := c.tlsConn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			c.flushAllLocked()
			return nil
		case tls.QUICTransportParametersRequired:
			c.tlsConn.SetTransportParameters(c.transportParameters())
		case tls.QUICTransportParameters:
			c.peerParamsRaw = append([]byte(nil), ev.Data...)
			c.peerParams = parseTransportParameters(ev.Data)
			c.applyPeerParamsLocked(c.peerParams)
			if err := c.validatePeerParamsLocked(); err != nil {
				return err
			}
		case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
			keys, err := keysFromSecretV(ev.Suite, ev.Data, c.version)
			if err != nil {
				return err
			}
			if ev.Level == tls.QUICEncryptionLevelEarly {
				if ev.Kind == tls.QUICSetWriteSecret {
					c.earlyWriteKeys = keys
					c.earlyOffered = true
					c.queueEarlyDataLocked()
				} else {
					c.earlyReadKeys = keys
				}
				continue
			}
			level, ok := tlsLevel(ev.Level)
			if !ok {
				continue
			}
			if ev.Kind == tls.QUICSetReadSecret {
				c.readKeys[level] = keys
			} else {
				c.writeKeys[level] = keys
				if level == levelHandshake {
					c.discardSpaceLocked(levelInitial)
				}
			}
		case tls.QUICWriteData:
			level, ok := tlsLevel(ev.Level)
			if !ok {
				continue
			}
			data := append([]byte(nil), ev.Data...)
			for len(data) > 0 {
				chunk := data
				if len(chunk) > maxPacketFrames-16 {
					chunk = chunk[:maxPacketFrames-16]
				}
				f := &frame{typ: frameCrypto, offset: c.cryptoSend[level], data: chunk}
				c.cryptoSend[level] += uint64(len(chunk))
				enc := encodeFrame(nil, f)
				if c.isClient && level == levelInitial {
					c.initialCrypto = append(c.initialCrypto, enc)
				}
				c.queueFrameLocked(level, enc)
				data = data[len(chunk):]
			}
		case tls.QUICHandshakeDone:
			if !c.handshakeOK {
				c.handshakeOK = true
				close(c.handshakeDone)
				c.onHandshakeDoneLocked()
			}
		case tls.QUICRejectedEarlyData:
			c.earlyRejected = true
			// Retransmit early frames at 1-RTT (they were discarded
			// by the server). Stream offsets are unchanged.
			for _, fr := range c.earlyFrames {
				c.pending[levelApp] = append(c.pending[levelApp], fr)
			}
			c.earlyFrames = nil
			c.pendingEarly = nil
		case tls.QUICResumeSession:
			if ev.SessionState != nil {
				if !c.opts.Enable0RTT {
					// Decline 0-RTT even if the ticket permits it.
					ev.SessionState.EarlyData = false
				}
				if c.isClient {
					for _, extra := range ev.SessionState.Extra {
						if len(extra) > len(sessionTPEntryPrefix) &&
							string(extra[:len(sessionTPEntryPrefix)]) == sessionTPEntryPrefix {
							c.rememberedParams = parseTransportParameters(extra[len(sessionTPEntryPrefix):])
							c.applyPeerParamsLocked(c.rememberedParams)
						}
					}
				}
			}
		case tls.QUICStoreSession:
			if ev.SessionState != nil {
				// Remember the server's transport parameters with
				// the session (RFC 9001 §4.6.2): they bound 0-RTT
				// flow control on the next connection. Extra entries
				// must be append-only and self-identifying.
				if len(c.peerParamsRaw) > 0 {
					entry := append([]byte(sessionTPEntryPrefix), c.peerParamsRaw...)
					ev.SessionState.Extra = append(ev.SessionState.Extra, entry)
				}
				_ = c.tlsConn.StoreSession(ev.SessionState)
			}
		default:
			// Unknown future event: ignore.
		}
	}
}

// queueEarlyDataLocked builds the configured early GET / datagram
// frames once early write keys exist. Frames are retained in
// earlyFrames for resend after Retry or rejection.
func (c *conn) queueEarlyDataLocked() {
	if c.earlyQueued || !c.isClient {
		return
	}
	c.earlyQueued = true
	if c.opts.EarlyGET != "" {
		id := c.nextBidiID
		c.nextBidiID += 4
		st := c.streamLocked(id)
		st.waiter = make(chan h3Response, 1)
		c.earlyWaiter = st.waiter
		headers := qpackEncode([]hpackField{ // static only: no QPACK state yet
			{":method", "GET"},
			{":scheme", "https"},
			{":path", c.opts.EarlyGET},
			{":authority", c.authority},
		})
		req := encodeH3Frame(h3FrameHeaders, headers)
		f := &frame{typ: frameStreamBase, streamID: id, offset: 0, data: req, fin: true}
		st.sendOff = uint64(len(req))
		st.finSent = true
		enc := encodeFrame(nil, f)
		c.earlyFrames = append(c.earlyFrames, enc)
		c.pendingEarly = append(c.pendingEarly, enc)
	}
	if len(c.opts.EarlyDatagram) > 0 {
		enc := encodeFrame(nil, &frame{typ: frameDatagramLen, data: c.opts.EarlyDatagram})
		c.earlyFrames = append(c.earlyFrames, enc)
		c.pendingEarly = append(c.pendingEarly, enc)
	}
}

// discardSpaceLocked drops sent-packet tracking for a packet number
// space whose keys are being discarded (RFC 9001 §4.9). Pending
// frames and keys are kept until handshake completion so an
// already-queued flight still goes out.
func (c *conn) discardSpaceLocked(level int) {
	for _, sp := range c.sent[level] {
		if sp.ackEliciting {
			c.cc.bytesInFlight -= sp.size
		}
	}
	if c.cc.bytesInFlight < 0 {
		c.cc.bytesInFlight = 0
	}
	c.sent[level] = map[uint64]*sentPacket{}
	c.ackPending[level] = false
}

func (c *conn) onHandshakeDoneLocked() {
	c.discardSpaceLocked(levelHandshake)
	if !c.isClient {
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameHandshakeDone}))
		c.handshakeConfirmed = true
	}
	// Issue spare connection IDs up to the peer's limit (default 2,
	// we advertise 4; peer limit parsed if present).
	limit := uint64(2)
	if v, ok := tpVarint(c.peerParams, 0x0e); ok && v > 0 {
		limit = v
	}
	for uint64(len(c.localCIDs)) < limit {
		c.issueCIDLocked()
	}
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxData, max: c.connRecvAdvertised}))
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamsBidi, max: c.advMaxStreamsBidi}))
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamsUni, max: c.advMaxStreamsUni}))
	if !c.isClient && c.srv != nil {
		// NEW_TOKEN for future address validation.
		if tok, err := sealToken(c.srv.retryKey, &validationToken{
			typ:    tokenTypeNewToken,
			expiry: time.Now().Add(newTokenLifetime),
			addr:   tokenAddrKey(c.peer),
		}); err == nil {
			c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameNewToken, token: tok}))
		}
		// Session ticket for resumption / 0-RTT. crypto/tls allows
		// exactly one ticket per connection; Extra carries our
		// transport parameters for the client's remembered limits.
		if !c.ticketSent {
			c.ticketSent = true
			extra := append([]byte(sessionTPEntryPrefix), c.transportParameters()...)
			_ = c.tlsConn.SendSessionTicket(tls.QUICSessionTicketOptions{
				EarlyData: c.opts.Enable0RTT,
				Extra:     [][]byte{extra},
			})
		}
	}
	c.startHTTP3Locked()
	// Flush Initial/Handshake flights, then discard their keys.
	c.flushLocked(levelInitial)
	c.flushLocked(levelHandshake)
	c.readKeys[levelInitial], c.writeKeys[levelInitial] = nil, nil
	c.readKeys[levelHandshake], c.writeKeys[levelHandshake] = nil, nil
	c.earlyReadKeys = nil
}

// issueCIDLocked creates a new local connection ID, registers it for
// server demultiplexing, and queues NEW_CONNECTION_ID.
func (c *conn) issueCIDLocked() {
	c.nextLocalSeq++
	seq := c.nextLocalSeq
	cid := randomCID()
	var resetToken []byte
	if c.srv != nil && len(c.srv.resetKey) > 0 {
		resetToken = StatelessResetToken(c.srv.resetKey, cid)
	} else {
		resetToken = make([]byte, 16)
		_, _ = rand.Read(resetToken)
	}
	c.localCIDs[seq] = cid
	if c.srv != nil {
		c.srv.register(cid, c)
	}
	f := &frame{typ: frameNewConnectionID, seq: seq, retire: 0, connID: cid, token: resetToken}
	c.queueFrameLocked(levelApp, encodeFrame(nil, f))
}

func (c *conn) queueFrameLocked(level int, encoded []byte) {
	c.pending[level] = append(c.pending[level], encoded)
}

func (c *conn) flushAllLocked() {
	for level := 0; level < numLevels; level++ {
		c.flushLocked(level)
	}
	c.flushEarlyLocked()
}

// flushEarlyLocked sends queued 0-RTT frames in 0-RTT packets.
func (c *conn) flushEarlyLocked() {
	if c.closed || c.earlyWriteKeys == nil || c.handshakeOK || c.earlyRejected {
		return
	}
	for len(c.pendingEarly) > 0 {
		var payload []byte
		for len(c.pendingEarly) > 0 && len(payload)+len(c.pendingEarly[0]) <= maxPacketFrames {
			payload = append(payload, c.pendingEarly[0]...)
			c.pendingEarly = c.pendingEarly[1:]
		}
		if len(payload) == 0 {
			payload = c.pendingEarly[0]
			c.pendingEarly = c.pendingEarly[1:]
		}
		pn := c.nextPN[levelApp]
		c.nextPN[levelApp]++
		pkt := protectPacket(c.earlyWriteKeys, true, pktZeroRTT, c.peerCID, c.scid, nil, pn, payload)
		c.recordSentLocked(levelApp, pn, payload, len(pkt))
		_, _ = c.pc.WriteTo(pkt, c.peer)
	}
}

// flushLocked packs pending frames (plus a pending ACK) into packets,
// gated by congestion window, pacing (application space), and the
// anti-amplification limit. Blocked payloads stay queued; the timer
// loop retries as ACKs/tokens arrive.
func (c *conn) flushLocked(level int) {
	if c.closed || c.writeKeys[level] == nil {
		return
	}
	for len(c.pending[level]) > 0 || c.ackPending[level] {
		var payload []byte
		if c.ackPending[level] && len(c.recvPNs[level]) > 0 {
			ack := &frame{typ: frameAck, ackRanges: ackRangesFromSet(c.recvPNs[level])}
			if c.opts.EnableECN {
				ack.typ = frameAckECN
				ack.ecn0, ack.ecn1, ack.ecnCE = c.ecnCounts[0], c.ecnCounts[1], c.ecnCounts[2]
			}
			if !c.ackElicitAt[level].IsZero() {
				delayUS := uint64(time.Since(c.ackElicitAt[level]) / time.Microsecond)
				ack.ackDelay = delayUS >> ackDelayExp
			}
			payload = encodeFrame(payload, ack)
		}
		c.ackPending[level] = false
		for len(c.pending[level]) > 0 && len(payload)+len(c.pending[level][0]) <= maxPacketFrames {
			payload = append(payload, c.pending[level][0]...)
			c.pending[level] = c.pending[level][1:]
		}
		if len(payload) == 0 {
			if len(c.pending[level]) == 0 {
				break
			}
			// Single frame larger than packet budget: send it alone.
			payload = c.pending[level][0]
			c.pending[level] = c.pending[level][1:]
		}
		eliciting := payloadAckEliciting(payload)
		estSize := len(payload) + 40
		if !c.amp.canSend(estSize) {
			c.pending[level] = append([][]byte{payload}, c.pending[level]...)
			return
		}
		if level == levelApp && eliciting {
			if !c.cc.canSend(estSize) {
				c.pending[level] = append([][]byte{payload}, c.pending[level]...)
				return
			}
			c.pacer.refresh(c.cc, c.rtt, time.Now())
			if !c.pacer.allow(estSize) {
				c.pending[level] = append([][]byte{payload}, c.pending[level]...)
				return
			}
		}
		c.sendPacketLocked(level, payload, eliciting)
	}
}

func payloadAckEliciting(payload []byte) bool {
	frames, err := decodeFrames(payload)
	if err != nil {
		return true
	}
	for _, f := range frames {
		if f.ackEliciting() {
			return true
		}
	}
	return false
}

func (c *conn) recordSentLocked(level int, pn uint64, payload []byte, wireSize int) {
	eliciting := payloadAckEliciting(payload)
	c.cc.onPacketSent(wireSize, eliciting)
	c.amp.onSent(wireSize)
	if eliciting {
		c.sent[level][pn] = &sentPacket{
			frames: append([]byte(nil), payload...), ackEliciting: true,
			sentAt: time.Now(), size: wireSize,
		}
		c.lastAckElicitSent[level] = time.Now()
	}
}

func (c *conn) sendPacketLocked(level int, payload []byte, eliciting bool) {
	// Client Initial datagrams are padded to 1200 bytes (RFC 9000 §14.1).
	if c.isClient && level == levelInitial {
		for len(payload) < 1160 {
			payload = append(payload, 0) // PADDING
		}
	}
	if level == levelApp && c.handshakeConfirmed &&
		c.opts.KeyUpdateAfterPackets > 0 && !c.writeUpdatePending &&
		c.appPktsSinceUpdate >= c.opts.KeyUpdateAfterPackets {
		_ = c.updateWriteKeysLocked()
	}
	pn := c.nextPN[level]
	c.nextPN[level]++
	var pkt []byte
	switch level {
	case levelInitial:
		pkt = protectPacket(c.writeKeys[level], true, pktInitial, c.peerCID, c.scid, c.token, pn, payload)
	case levelHandshake:
		pkt = protectPacket(c.writeKeys[level], true, pktHandshake, c.peerCID, c.scid, nil, pn, payload)
	default:
		pkt = protectPacketPhase(c.writeKeys[level], false, 0, c.peerCID, nil, nil, pn, payload, c.writePhase)
		c.appPktsSinceUpdate++
	}
	_ = eliciting // recomputed exactly in recordSentLocked
	c.recordSentLocked(level, pn, payload, len(pkt))
	if ec, ok := c.pc.(ECNConn); ok && c.opts.EnableECN {
		_ = ec.SetECN(2) // ECT(0)
	}
	_, _ = c.pc.WriteTo(pkt, c.peer)
}

func (c *conn) readLoop(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			// Only fail if this is still the active PacketConn
			// (migration closes the old one).
			c.mu.Lock()
			active := c.pc == pc
			c.mu.Unlock()
			if active {
				c.fail(err)
			}
			return
		}
		c.handleDatagram(append([]byte(nil), buf[:n]...), addr)
	}
}

func (c *conn) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failLocked(err)
}

func (c *conn) failLocked(err error) {
	if c.closed {
		return
	}
	c.closed = true
	c.closeErr = err
	close(c.done)
	select {
	case c.errCh <- err:
	default:
	}
	for _, st := range c.streams {
		if st.waiter != nil {
			select {
			case st.waiter <- h3Response{err: err}:
			default:
			}
		}
	}
}

// closeWithErrorLocked sends CONNECTION_CLOSE (transport) and fails.
func (c *conn) closeWithErrorLocked(code uint64, reason string) {
	if c.writeKeys[levelApp] != nil && !c.closed {
		f := &frame{typ: frameConnCloseTransp, errorCode: code, reason: reason}
		payload := encodeFrame(nil, f)
		pn := c.nextPN[levelApp]
		c.nextPN[levelApp]++
		pkt := protectPacketPhase(c.writeKeys[levelApp], false, 0, c.peerCID, nil, nil, pn, payload, c.writePhase)
		_, _ = c.pc.WriteTo(pkt, c.peer)
	}
	c.failLocked(fmt.Errorf("quic: %s (code 0x%x)", reason, code))
}

// Close terminates the connection. For a client it also closes the
// PacketConn it was dialed with; for a server-side connection the shared
// listener socket is left alone.
func (c *conn) Close() error {
	c.mu.Lock()
	if !c.closed {
		if c.writeKeys[levelApp] != nil {
			f := &frame{typ: frameConnCloseApp, errorCode: 0, reason: "closed"}
			payload := encodeFrame(nil, f)
			pn := c.nextPN[levelApp]
			c.nextPN[levelApp]++
			pkt := protectPacketPhase(c.writeKeys[levelApp], false, 0, c.peerCID, nil, nil, pn, payload, c.writePhase)
			_, _ = c.pc.WriteTo(pkt, c.peer)
		}
		c.closed = true
		close(c.done)
	}
	isClient := c.isClient
	c.mu.Unlock()
	if isClient {
		return c.pc.Close()
	}
	return nil
}

func (c *conn) handleDatagram(data []byte, addr net.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if isStatelessReset(data, c.peerResetTokens) {
		c.failLocked(errors.New("quic: stateless reset received"))
		return
	}
	if ec, ok := c.pc.(ECNConn); ok && c.opts.EnableECN {
		switch ec.LastECN() {
		case 2:
			c.ecnCounts[0]++
		case 1:
			c.ecnCounts[1]++
		case 3:
			c.ecnCounts[2]++
		}
	}
	now := time.Now()
	c.lastRecvAt = now
	c.amp.onReceived(len(data))
	// Path handling: before handshake completion an address change is
	// treated as NAT rebinding; afterwards it starts path validation
	// (migration): we answer on the new path but limit sending to 3x
	// received there until PATH_RESPONSE validates it.
	if addr != nil && c.peer != nil && addr.String() != c.peer.String() {
		if c.handshakeOK {
			c.peer = addr
			c.pathValidated = false
			c.amp = antiAmplification{received: int64(len(data))}
			challenge := make([]byte, 8)
			_, _ = rand.Read(challenge)
			c.pathChallenge = challenge
			c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePathChallenge, data: challenge}))
		} else {
			c.peer = addr
		}
	}
	for len(data) > 0 {
		h, err := parseHeader(data, connIDLen)
		if err != nil {
			return
		}
		if h.long && h.version == 0 {
			// Version Negotiation: ignore if it lists our version
			// (spoofed / not for us), else fail.
			for off := h.pnOffset; off+4 <= len(data); off += 4 {
				if data[off] == 0 && data[off+1] == 0 && data[off+2] == 0 && data[off+3] == 1 {
					return
				}
			}
			c.failLocked(errors.New("quic: peer sent Version Negotiation (no common version)"))
			return
		}
		if h.long && h.typ == pktRetry {
			c.handleRetryLocked(data, h)
			return
		}
		level := levelApp
		early := false
		if h.long {
			switch h.typ {
			case pktInitial:
				level = levelInitial
			case pktHandshake:
				level = levelHandshake
			case pktZeroRTT:
				early = true
			}
			if len(h.scid) > 0 && level != levelApp {
				c.peerCID = append([]byte(nil), h.scid...)
			}
		}
		var keys *packetKeys
		if early {
			keys = c.earlyReadKeys
		} else {
			keys = c.readKeys[level]
		}
		if keys == nil {
			// Keys not installed yet (reordered datagram) or 0-RTT
			// rejected/not offered: drop; loss recovery resends.
			return
		}
		_, pn, payload, consumed, phase, err := unprotectPacketPhase(keys, data, connIDLen, c.largestRecv[level], c.haveRecv[level])
		if err != nil && level == levelApp && !h.long {
			// Try the next key generation (peer key update) and the
			// previous one (reordered pre-update packet).
			if next, nerr := keys.next(); nerr == nil {
				if _, pn2, payload2, consumed2, phase2, err2 := unprotectPacketPhase(next, data, connIDLen, c.largestRecv[level], c.haveRecv[level]); err2 == nil {
					c.readKeysPrev = keys
					c.readKeys[levelApp] = next
					c.readPhase = phase2
					// Receiving a key update obliges us to update
					// our sending keys (RFC 9001 §6.2).
					if c.writePhase != c.readPhase {
						_ = c.updateWriteKeysLocked()
					}
					pn, payload, consumed, phase, err = pn2, payload2, consumed2, phase2, nil
				}
			}
			if err != nil && c.readKeysPrev != nil {
				if _, pn2, payload2, consumed2, phase2, err2 := unprotectPacketPhase(c.readKeysPrev, data, connIDLen, c.largestRecv[level], c.haveRecv[level]); err2 == nil {
					pn, payload, consumed, phase, err = pn2, payload2, consumed2, phase2, nil
				}
			}
		}
		_ = phase
		if err != nil {
			return // undecryptable: drop silently per RFC 9001 §5.5
		}
		data = data[consumed:]
		if c.recvPNs[level][pn] {
			continue // duplicate
		}
		c.recvPNs[level][pn] = true
		if !c.haveRecv[level] || pn > c.largestRecv[level] {
			c.largestRecv[level] = pn
			c.haveRecv[level] = true
		}
		// Successfully decrypted Handshake/1-RTT packets validate the
		// peer address (they prove receipt of our packets).
		if level == levelHandshake || (level == levelApp && !early) {
			c.amp.validated = true
		}
		if early {
			c.earlyAccepted = true
		}
		frames, err := decodeFrames(payload)
		if err != nil {
			continue
		}
		if !framesAllowedAtLevel(frames, level, early) {
			continue // protocol violation in this subset: drop packet
		}
		eliciting := false
		for _, f := range frames {
			if f.ackEliciting() {
				eliciting = true
			}
			c.handleFrameLocked(level, f, early)
			if c.closed {
				return
			}
		}
		if eliciting {
			if !c.ackPending[level] {
				c.ackElicitAt[level] = now
			}
			c.ackPending[level] = true
		}
		if err := c.drainTLSEventsLocked(); err != nil {
			c.failLocked(err)
			return
		}
		c.flushAllLocked()
	}
}

// framesAllowedAtLevel enforces RFC 9000 §12.4 / RFC 9001 §5.5 frame
// placement in subset form.
func framesAllowedAtLevel(frames []*frame, level int, early bool) bool {
	for _, f := range frames {
		if early {
			switch f.typ {
			case framePadding, framePing, frameResetStream, frameStopSending,
				frameStreamBase, frameMaxData, frameMaxStreamData, frameMaxStreamsBidi,
				frameMaxStreamsUni, frameDataBlocked, frameStreamDataBlocked,
				frameStreamsBlockedBi, frameStreamsBlockedUni, framePathChallenge,
				frameConnCloseApp, frameDatagram, frameDatagramLen:
			default:
				return false
			}
			continue
		}
		if level == levelInitial || level == levelHandshake {
			switch f.typ {
			case framePadding, framePing, frameAck, frameAckECN, frameCrypto,
				frameConnCloseTransp, frameConnCloseApp:
			default:
				return false
			}
		}
	}
	return true
}

// handleRetryLocked processes a Retry packet on the client: verify
// integrity, adopt the Retry SCID as DCID, re-derive Initial keys,
// and resend the ClientHello (and any 0-RTT data) with the token.
func (c *conn) handleRetryLocked(data []byte, h *packetHeader) {
	if !c.isClient || c.retryDone || c.handshakeOK {
		return // second Retry / server side: drop (RFC 9000 §17.2.5)
	}
	if string(h.dcid) != string(c.scid) {
		return // not addressed to us
	}
	retrySCID, token, err := parseRetryPacket(data, c.origDCID)
	if err != nil {
		return // integrity failure: drop
	}
	if string(retrySCID) == string(c.origDCID) {
		return
	}
	c.retryDone = true
	c.retrySCID = retrySCID
	c.peerCID = retrySCID
	c.token = token
	ck, sk, err := initialKeysV(retrySCID, c.version)
	if err != nil {
		c.failLocked(err)
		return
	}
	c.writeKeys[levelInitial] = ck
	c.readKeys[levelInitial] = sk
	// Initial packet number space continues; previously sent Initial
	// packets are discarded from loss recovery (RFC 9000 §17.2.5.3
	// shape) and the CRYPTO frames are resent in new packets.
	c.discardSpaceLocked(levelInitial)
	c.pending[levelInitial] = append(append([][]byte{}, c.initialCrypto...), c.pending[levelInitial]...)
	// 0-RTT packets sent to the old DCID were discarded by the
	// server; resend the early frames to the new DCID.
	if len(c.earlyFrames) > 0 && !c.earlyRejected {
		c.pendingEarly = append(append([][]byte{}, c.earlyFrames...), c.pendingEarly...)
	}
	c.flushAllLocked()
}

func (c *conn) handleFrameLocked(level int, f *frame, early bool) {
	switch {
	case f.typ == framePadding || f.typ == framePing:
		// Ack-eliciting handled by caller.
	case f.typ == frameHandshakeDone:
		c.handshakeConfirmed = true
		c.discardSpaceLocked(levelHandshake)
	case f.typ == frameAck || f.typ == frameAckECN:
		c.processAckLocked(level, f)
	case f.typ == frameCrypto:
		if f.offset < c.cryptoNext[level] {
			// Trim already-consumed prefix (retransmission).
			skip := c.cryptoNext[level] - f.offset
			if skip >= uint64(len(f.data)) {
				return
			}
			f = &frame{typ: frameCrypto, offset: c.cryptoNext[level], data: f.data[skip:]}
		}
		c.cryptoChunks[level][f.offset] = append([]byte(nil), f.data...)
		for {
			chunk, ok := c.cryptoChunks[level][c.cryptoNext[level]]
			if !ok {
				break
			}
			delete(c.cryptoChunks[level], c.cryptoNext[level])
			c.cryptoNext[level] += uint64(len(chunk))
			if err := c.tlsConn.HandleData(goTLSLevel(level), chunk); err != nil {
				c.failLocked(fmt.Errorf("quic: TLS handshake data: %w", err))
				return
			}
		}
	case f.typ == frameStreamBase:
		c.handleStreamFrameLocked(f, early)
	case f.typ == frameMaxData:
		if f.max > c.peerMaxData {
			c.peerMaxData = f.max
			c.dataBlockedNotified = 0
			c.pumpAllStreamsLocked()
		}
	case f.typ == frameMaxStreamData:
		st := c.streamLocked(f.streamID)
		if f.max > st.sendMax {
			st.sendMax = f.max
			st.blockedNotified = 0
			c.pumpStreamLocked(f.streamID, st)
		}
	case f.typ == frameMaxStreamsBidi:
		if f.max > c.peerMaxStreamsBidi {
			c.peerMaxStreamsBidi = f.max
		}
	case f.typ == frameMaxStreamsUni:
		if f.max > c.peerMaxStreamsUni {
			c.peerMaxStreamsUni = f.max
		}
	case f.typ == frameDataBlocked:
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxData, max: c.connRecvAdvertised}))
	case f.typ == frameStreamDataBlocked:
		st := c.streamLocked(f.streamID)
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamData, streamID: f.streamID, max: st.recvAdvertised}))
	case f.typ == frameStreamsBlockedBi:
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamsBidi, max: c.advMaxStreamsBidi}))
	case f.typ == frameStreamsBlockedUni:
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamsUni, max: c.advMaxStreamsUni}))
	case f.typ == frameNewToken:
		if c.isClient {
			c.newToken = append([]byte(nil), f.token...)
		}
	case f.typ == frameNewConnectionID:
		c.handleNewCIDLocked(f)
	case f.typ == frameRetireConnID:
		if cid, ok := c.localCIDs[f.seq]; ok {
			delete(c.localCIDs, f.seq)
			if c.srv != nil {
				c.srv.unregister(cid, c)
			}
			if c.handshakeOK {
				c.issueCIDLocked() // replacement
			}
		}
	case f.typ == framePathChallenge:
		resp := &frame{typ: framePathResponse, data: append([]byte(nil), f.data...)}
		c.queueFrameLocked(levelApp, encodeFrame(nil, resp))
	case f.typ == framePathResponse:
		if len(c.pathChallenge) > 0 && string(f.data) == string(c.pathChallenge) {
			c.pathValidated = true
			c.amp.validated = true
			c.pathChallenge = nil
			if c.pathWaiter != nil {
				select {
				case c.pathWaiter <- struct{}{}:
				default:
				}
			}
		}
	case f.typ == frameDatagram || f.typ == frameDatagramLen:
		if uint64(len(f.data)) > c.opts.maxDatagram() {
			c.closeWithErrorLocked(0x0a, "datagram exceeds max_datagram_frame_size")
			return
		}
		data := append([]byte(nil), f.data...)
		select {
		case c.datagramQueue <- data:
		default:
			c.droppedDatagrams++
		}
		if c.opts.OnDatagram != nil {
			cb := c.opts.OnDatagram
			peer := &Peer{c: c}
			go cb(peer, data)
		}
	case f.typ == frameResetStream:
		st := c.streamLocked(f.streamID)
		st.reset = true
		st.complete = true
		if st.waiter != nil {
			select {
			case st.waiter <- h3Response{err: fmt.Errorf("quic: stream %d reset (code 0x%x)", f.streamID, f.errorCode)}:
			default:
			}
		}
	case f.typ == frameStopSending:
		// Answer with RESET_STREAM for our sending side.
		st := c.streamLocked(f.streamID)
		st.sendBuf = nil
		st.finPending = false
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{
			typ: frameResetStream, streamID: f.streamID, errorCode: 0x100, max: st.sendOff,
		}))
	case f.typ == frameConnCloseTransp || f.typ == frameConnCloseApp:
		c.failLocked(fmt.Errorf("quic: peer closed connection (code 0x%x): %s", f.errorCode, f.reason))
	default:
		// Unknown-but-decodable frames: no action in this subset.
	}
}

// handleStreamFrameLocked does reassembly plus receive flow-control
// and stream-limit enforcement.
func (c *conn) handleStreamFrameLocked(f *frame, early bool) {
	// Stream limit enforcement for peer-initiated streams.
	initiatorIsClient := f.streamID&0x01 == 0
	peerInitiated := initiatorIsClient != c.isClient
	if peerInitiated {
		idx := f.streamID >> 2
		if f.streamID&0x02 != 0 {
			if idx >= c.advMaxStreamsUni {
				c.closeWithErrorLocked(0x04, "stream limit exceeded (uni)")
				return
			}
		} else if idx >= c.advMaxStreamsBidi {
			c.closeWithErrorLocked(0x04, "stream limit exceeded (bidi)")
			return
		}
	}
	st := c.streamLocked(f.streamID)
	if early {
		st.early = true
	}
	endOff := f.offset + uint64(len(f.data))
	if endOff > st.recvAdvertised {
		c.closeWithErrorLocked(0x03, "stream flow control limit exceeded")
		return
	}
	if endOff > st.maxRecvOff {
		c.connRecvTotal += endOff - st.maxRecvOff
		st.maxRecvOff = endOff
		if c.connRecvTotal > c.connRecvAdvertised {
			c.closeWithErrorLocked(0x03, "connection flow control limit exceeded")
			return
		}
	}
	if len(f.data) > 0 && endOff > st.nextOff {
		data := f.data
		off := f.offset
		if off < st.nextOff {
			data = data[st.nextOff-off:]
			off = st.nextOff
		}
		st.chunks[off] = append([]byte(nil), data...)
	}
	if f.fin {
		st.fin = true
		st.finOff = endOff
	}
	for {
		chunk, ok := st.chunks[st.nextOff]
		if !ok {
			break
		}
		delete(st.chunks, st.nextOff)
		st.buf = append(st.buf, chunk...)
		st.nextOff += uint64(len(chunk))
	}
	wasComplete := st.complete
	if st.fin && st.nextOff >= st.finOff && !st.complete {
		st.complete = true
	}
	c.onStreamDataLocked(f.streamID, st)
	if c.closed {
		return
	}
	// Replenish receive windows as data is consumed/assembled.
	if st.recvAdvertised-st.maxRecvOff < initialMaxStr/2 {
		st.recvAdvertised = st.maxRecvOff + initialMaxStr
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{
			typ: frameMaxStreamData, streamID: f.streamID, max: st.recvAdvertised,
		}))
	}
	if c.connRecvAdvertised-c.connRecvTotal < initialMaxData/2 {
		c.connRecvAdvertised = c.connRecvTotal + initialMaxData
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxData, max: c.connRecvAdvertised}))
	}
	if st.complete && !wasComplete && peerInitiated && f.streamID&0x02 == 0 {
		c.completedBidi++
		c.advMaxStreamsBidi = maxStreams + c.completedBidi
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameMaxStreamsBidi, max: c.advMaxStreamsBidi}))
	}
}

// handleNewCIDLocked records a peer connection ID, retiring older
// ones as instructed and switching the DCID we send to.
func (c *conn) handleNewCIDLocked(f *frame) {
	if len(f.connID) == 0 || len(f.connID) > 20 {
		c.closeWithErrorLocked(0x0a, "invalid NEW_CONNECTION_ID length")
		return
	}
	if existing, ok := c.peerCIDs[f.seq]; ok && string(existing) != string(f.connID) {
		c.closeWithErrorLocked(0x0a, "NEW_CONNECTION_ID sequence reused with different CID")
		return
	}
	c.peerCIDs[f.seq] = append([]byte(nil), f.connID...)
	if len(f.token) == 16 {
		c.peerResetTokens = append(c.peerResetTokens, append([]byte(nil), f.token...))
	}
	if f.retire > c.retirePriorTo {
		// Retire every sequence number below retire_prior_to,
		// including the initial CID (seq 0, not in peerCIDs).
		for seq := c.retirePriorTo; seq < f.retire; seq++ {
			delete(c.peerCIDs, seq)
			c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameRetireConnID, seq: seq}))
		}
		c.retirePriorTo = f.retire
	}
	// Switch to this CID if the one in use was retired.
	if c.peerCIDSeq < c.retirePriorTo && f.seq >= c.retirePriorTo {
		c.peerCID = append([]byte(nil), f.connID...)
		c.peerCIDSeq = f.seq
	}
}

// processAckLocked handles ACK/ACK_ECN: RTT sample, congestion
// growth, ECN-CE response, and loss detection (RFC 9002 §6.1).
func (c *conn) processAckLocked(level int, f *frame) {
	if len(f.ackRanges) == 0 {
		return
	}
	largestAcked := f.ackRanges[0][1]
	if largestAcked >= c.nextPN[level] && c.nextPN[level] > 0 {
		// ACK for a packet never sent: protocol violation; drop ACK.
		return
	}
	now := time.Now()
	var largestNewly *sentPacket
	newlyAcked := 0
	for _, r := range f.ackRanges {
		for pn := r[0]; pn <= r[1]; pn++ {
			if sp, ok := c.sent[level][pn]; ok {
				delete(c.sent[level], pn)
				newlyAcked++
				c.cc.onPacketAcked(sp.size, sp.sentAt)
				c.cc.exitRecoveryIfAckedAfter(sp.sentAt)
				if pn == largestAcked {
					largestNewly = sp
				}
			}
			if pn == r[1] {
				break
			}
		}
	}
	if largestNewly != nil && largestNewly.ackEliciting {
		sample := now.Sub(largestNewly.sentAt)
		ackDelay := time.Duration(f.ackDelay<<c.peerAckDelayExp) * time.Microsecond
		c.rtt.update(sample, ackDelay, c.handshakeConfirmed || !c.isClient)
	}
	if newlyAcked > 0 {
		c.ptoCount = 0
	}
	if level == levelApp && c.writeUpdatePending && largestAcked >= c.writeUpdateAckPN {
		c.writeUpdatePending = false
	}
	if f.typ == frameAckECN {
		if f.ecnCE > c.peerECNCE {
			c.cc.onCongestionEvent(now)
		}
		c.peerECNCE = f.ecnCE
	}
	// Loss detection in this packet number space.
	lost := detectLostPackets(c.sent[level], largestAcked, now, c.rtt)
	if len(lost) == 0 {
		return
	}
	var firstLost, lastLost time.Time
	for i, pn := range lost {
		sp := c.sent[level][pn]
		if sp == nil {
			continue
		}
		if i == 0 {
			firstLost = sp.sentAt
		}
		lastLost = sp.sentAt
		c.declareLostLocked(level, pn, sp, now)
	}
	// Persistent congestion: losses spanning > 3 PTO with the acked
	// packet after them (no acked packet sent between first/last
	// lost is approximated by largestAcked being newer than all).
	if persistentCongestion(firstLost, lastLost, false, c.rtt) {
		c.cc.collapseToMinimum()
	}
}

// declareLostLocked removes a lost packet, halves the window via
// NewReno, and requeues its retransmittable frames.
func (c *conn) declareLostLocked(level int, pn uint64, sp *sentPacket, now time.Time) {
	delete(c.sent[level], pn)
	c.cc.onPacketLost(sp.size, sp.sentAt, now)
	if frames := filterRetransmitFrames(sp.frames); len(frames) > 0 {
		c.pending[level] = append(c.pending[level], frames)
	}
}

func (c *conn) streamLocked(id uint64) *streamState {
	st, ok := c.streams[id]
	if !ok {
		st = &streamState{
			chunks:         map[uint64][]byte{},
			uniType:        -1,
			recvAdvertised: initialMaxStr,
			sendMax:        c.streamSendCredit(id),
		}
		c.streams[id] = st
	}
	return st
}

// sendStreamDataLocked queues stream data subject to peer flow
// control; unsent bytes stay in the stream buffer until MAX_DATA /
// MAX_STREAM_DATA credit arrives.
func (c *conn) sendStreamDataLocked(id uint64, data []byte, fin bool) {
	st := c.streamLocked(id)
	st.sendBuf = append(st.sendBuf, data...)
	if fin {
		st.finPending = true
	}
	c.pumpStreamLocked(id, st)
}

func (c *conn) pumpAllStreamsLocked() {
	for id, st := range c.streams {
		if len(st.sendBuf) > 0 || st.finPending {
			c.pumpStreamLocked(id, st)
		}
	}
}

func (c *conn) pumpStreamLocked(id uint64, st *streamState) {
	for len(st.sendBuf) > 0 {
		streamCredit := int64(st.sendMax) - int64(st.sendOff)
		connCredit := int64(c.peerMaxData) - int64(c.connSent)
		if streamCredit <= 0 {
			if st.blockedNotified != st.sendMax {
				st.blockedNotified = st.sendMax
				c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{
					typ: frameStreamDataBlocked, streamID: id, max: st.sendMax,
				}))
			}
			return
		}
		if connCredit <= 0 {
			if c.dataBlockedNotified != c.peerMaxData {
				c.dataBlockedNotified = c.peerMaxData
				c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{
					typ: frameDataBlocked, max: c.peerMaxData,
				}))
			}
			return
		}
		chunk := st.sendBuf
		if len(chunk) > maxPacketFrames-16 {
			chunk = chunk[:maxPacketFrames-16]
		}
		if int64(len(chunk)) > streamCredit {
			chunk = chunk[:streamCredit]
		}
		if int64(len(chunk)) > connCredit {
			chunk = chunk[:connCredit]
		}
		last := len(chunk) == len(st.sendBuf)
		fin := st.finPending && last
		f := &frame{typ: frameStreamBase, streamID: id, offset: st.sendOff, data: chunk, fin: fin}
		st.sendOff += uint64(len(chunk))
		c.connSent += uint64(len(chunk))
		st.sendBuf = st.sendBuf[len(chunk):]
		if fin {
			st.finPending = false
			st.finSent = true
		}
		c.queueFrameLocked(levelApp, encodeFrame(nil, f))
	}
	if st.finPending && !st.finSent {
		f := &frame{typ: frameStreamBase, streamID: id, offset: st.sendOff, fin: true}
		st.finPending = false
		st.finSent = true
		c.queueFrameLocked(levelApp, encodeFrame(nil, f))
	}
}

// sendDatagram queues a DATAGRAM frame if the peer advertised a
// large enough max_datagram_frame_size.
func (c *conn) sendDatagram(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("quic: connection closed")
	}
	if c.peerMaxDatagram == 0 {
		return errors.New("quic: peer did not advertise max_datagram_frame_size")
	}
	if uint64(len(data)) > c.peerMaxDatagram {
		return fmt.Errorf("quic: datagram of %d bytes exceeds peer max_datagram_frame_size %d", len(data), c.peerMaxDatagram)
	}
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameDatagramLen, data: data}))
	c.flushAllLocked()
	return nil
}

func (c *conn) receiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case data := <-c.datagramQueue:
		return data, nil
	case <-c.done:
		return nil, errors.New("quic: connection closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// updateWriteKeysLocked rolls the 1-RTT write keys to the next
// generation and flips the key phase bit.
func (c *conn) updateWriteKeysLocked() error {
	if c.writeKeys[levelApp] == nil {
		return errors.New("quic: no application write keys yet")
	}
	next, err := c.writeKeys[levelApp].next()
	if err != nil {
		return err
	}
	c.writeKeys[levelApp] = next
	c.writePhase = !c.writePhase
	c.appPktsSinceUpdate = 0
	c.writeUpdatePending = true
	c.writeUpdateAckPN = c.nextPN[levelApp]
	return nil
}

func (c *conn) updateKeys() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("quic: connection closed")
	}
	if !c.handshakeConfirmed && c.isClient {
		return errors.New("quic: key update before handshake confirmed")
	}
	if !c.handshakeOK {
		return errors.New("quic: key update before handshake complete")
	}
	if c.writeUpdatePending {
		return errors.New("quic: previous key update not yet acknowledged")
	}
	if err := c.updateWriteKeysLocked(); err != nil {
		return err
	}
	// PING in the new phase so the peer rotates promptly.
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePing}))
	c.flushAllLocked()
	return nil
}

func (c *conn) migrateTo(ctx context.Context, pc net.PacketConn, peer net.Addr) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("quic: connection closed")
	}
	oldPC, oldPeer := c.pc, c.peer
	oldCID, oldSeq := c.peerCID, c.peerCIDSeq
	if pc != nil && pc != c.pc {
		c.pc = pc
		go c.readLoop(c.pc)
		// Old PacketConn kept open until validation succeeds
		// (old-path fallback); closed on success below.
	}
	c.peer = peer
	// Rotate to an unused peer CID if available, retiring the old.
	for seq, cid := range c.peerCIDs {
		if seq != c.peerCIDSeq {
			oldSeq := c.peerCIDSeq
			c.peerCID = append([]byte(nil), cid...)
			c.peerCIDSeq = seq
			delete(c.peerCIDs, oldSeq)
			c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameRetireConnID, seq: oldSeq}))
			break
		}
	}
	challenge := make([]byte, 8)
	_, _ = rand.Read(challenge)
	c.pathChallenge = challenge
	c.pathValidated = false
	c.pathWaiter = make(chan struct{}, 1)
	waiter := c.pathWaiter
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePathChallenge, data: challenge}))
	c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePing}))
	c.flushAllLocked()
	c.mu.Unlock()

	var err error
	select {
	case <-waiter:
		if oldPC != nil && oldPC != pc && pc != nil {
			_ = oldPC.Close()
		}
		return nil
	case <-ctx.Done():
		err = fmt.Errorf("quic: path validation: %w", ctx.Err())
	case <-time.After(5 * time.Second):
		err = errors.New("quic: path validation timed out")
	}
	// Old-path fallback: restore previous PacketConn/peer/CID and
	// re-validate the old path with a fresh challenge.
	c.mu.Lock()
	if !c.closed {
		if pc != nil && pc != oldPC {
			c.pc = oldPC
		}
		c.peer = oldPeer
		c.peerCID, c.peerCIDSeq = oldCID, oldSeq
		challenge := make([]byte, 8)
		_, _ = rand.Read(challenge)
		c.pathChallenge = challenge
		c.pathValidated = false
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePathChallenge, data: challenge}))
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: framePing}))
		c.flushAllLocked()
	}
	c.mu.Unlock()
	return err
}

// timerLoop drives PTO probes, pacing/anti-amplification deferred
// flushes, and the idle timeout. Loss detection proper runs on ACK
// receipt (processAckLocked); the PTO here covers the no-ACK case
// with exponential backoff (RFC 9002 §6.2).
func (c *conn) timerLoop() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			c.mu.Lock()
			if !c.closed {
				c.checkIdleLocked(now)
				if !c.closed {
					c.checkPTOLocked(now)
					c.flushAllLocked()
				}
			}
			c.mu.Unlock()
		}
	}
}

func (c *conn) effectiveIdleTimeout() time.Duration {
	ours := c.opts.idleTimeout()
	if c.peerIdleTimeout > 0 && c.peerIdleTimeout < ours {
		return c.peerIdleTimeout
	}
	return ours
}

func (c *conn) checkIdleLocked(now time.Time) {
	idle := c.effectiveIdleTimeout()
	if idle <= 0 {
		return
	}
	// Before the handshake completes, allow the full idle period
	// from creation (Dial's context usually bounds this anyway).
	if now.Sub(c.lastRecvAt) > idle && now.Sub(c.createdAt) > idle {
		c.failLocked(fmt.Errorf("quic: idle timeout (%s) exceeded", idle))
	}
}

func (c *conn) checkPTOLocked(now time.Time) {
	// Find the lowest packet number space with ack-eliciting packets
	// in flight (application space once the handshake is done).
	for level := 0; level < numLevels; level++ {
		if len(c.sent[level]) == 0 || c.writeKeys[level] == nil {
			continue
		}
		if c.handshakeOK && level != levelApp {
			continue
		}
		pto := c.rtt.ptoPeriod() << min(c.ptoCount, 10)
		deadline := c.lastAckElicitSent[level].Add(pto)
		if now.Before(deadline) {
			return
		}
		// Probe: retransmit the oldest unacked frames, or PING.
		var oldestPN uint64
		var oldest *sentPacket
		for pn, sp := range c.sent[level] {
			if oldest == nil || pn < oldestPN {
				oldestPN, oldest = pn, sp
			}
		}
		probe := filterRetransmitFrames(oldest.frames)
		if len(probe) == 0 {
			probe = encodeFrame(nil, &frame{typ: framePing})
		}
		c.queueFrameLocked(level, probe)
		c.lastAckElicitSent[level] = now
		c.ptoCount++
		return
	}
}

// --- in-memory PacketConn pipe ---

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipePacket struct {
	data []byte
	from net.Addr
}

type pipeConn struct {
	local  pipeAddr
	peer   *pipeConn
	inbox  chan pipePacket
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	rdead  time.Time
}

// Pipe returns two connected in-memory net.PacketConns. It is the primary
// test transport (some sandboxes block UDP loopback replies) and is also
// useful for embedding. Delivery is ordered and lossless unless a buffer
// fills (4096 datagrams), in which case WriteTo blocks.
func Pipe() (a, b net.PacketConn) {
	pa := &pipeConn{local: "pipe-a", inbox: make(chan pipePacket, 4096), closed: make(chan struct{})}
	pb := &pipeConn{local: "pipe-b", inbox: make(chan pipePacket, 4096), closed: make(chan struct{})}
	pa.peer = pb
	pb.peer = pa
	return pa, pb
}

func (p *pipeConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	p.mu.Lock()
	deadline := p.rdead
	p.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d < 0 {
			d = 0
		}
		timeout = time.After(d)
	}
	select {
	case pkt := <-p.inbox:
		return copy(buf, pkt.data), pkt.from, nil
	case <-p.closed:
		// Drain anything already queued before reporting closure.
		select {
		case pkt := <-p.inbox:
			return copy(buf, pkt.data), pkt.from, nil
		default:
		}
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, &net.DNSError{IsTimeout: true, Name: "pipe read"}
	}
}

func (p *pipeConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	data := append([]byte(nil), b...)
	select {
	case p.peer.inbox <- pipePacket{data: data, from: p.local}:
		return len(b), nil
	case <-p.closed:
		return 0, net.ErrClosed
	case <-p.peer.closed:
		return 0, net.ErrClosed
	}
}

func (p *pipeConn) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *pipeConn) LocalAddr() net.Addr { return p.local }

func (p *pipeConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.rdead = t
	p.mu.Unlock()
	return nil
}
func (p *pipeConn) SetReadDeadline(t time.Time) error  { return p.SetDeadline(t) }
func (p *pipeConn) SetWriteDeadline(t time.Time) error { return nil }
