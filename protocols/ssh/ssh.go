// Package ssh implements an SSH transport server (RFC 4253/4252/4254
// subset) built only on standard-library primitives. It is Sutra's
// tier-C (native-core) protocol made real: the wire machinery below is a
// dedicated implementation, not a declarative definition, and the
// Definition constant is only the BCL sketch describing its planes.
//
// Negotiated algorithms, exactly:
//
//	kex:         curve25519-sha256 (RFC 8731; @libssh.org alias accepted),
//	             ecdh-sha2-nistp256/384/521, diffie-hellman-group14-sha256,
//	             plus the ext-info-s (RFC 8308) and
//	             kex-strict-s-v00@openssh.com pseudo-algorithms
//	host key:    ssh-ed25519, RSA (rsa-sha2-512/256, ssh-rsa), or ECDSA
//	             (nistp256/384/521), optionally presented as an OpenSSH
//	             host certificate (HostCertBlob)
//	cipher:      chacha20-poly1305@openssh.com (ChaCha20 and Poly1305
//	             implemented in chacha.go), aes256/128-gcm@openssh.com,
//	             aes256/128-ctr
//	mac:         hmac-sha2-256/512 and -etm@openssh.com variants for
//	             CTR (EtM: length in clear, MAC over ciphertext);
//	             implicit for AEAD ciphers.
//	compression: zlib@openssh.com (delayed), zlib (immediate), none
//	auth:        password, keyboard-interactive (password prompt),
//	             publickey with ed25519/RSA/ECDSA keys, and OpenSSH
//	             user certificates signed by TrustedUserCAKeys
//	             (principals, validity, force-command, source-address
//	             critical options enforced; unknown critical options
//	             rejected; permit-* extensions honored for forwarding)
//	channels:    session (subsystem/exec/shell, env/pty/window-change/
//	             signal), direct-tcpip (-L/-D), forwarded-tcpip (-R),
//	             auth-agent@openssh.com (agent forwarding, via
//	             Channel.DialAgent); window flow control both ways
//	rekey:       client-initiated and server-initiated (RekeyAfterBytes
//	             / RekeyAfter)
//
// Forwarding and agent forwarding are off unless explicitly allowed
// (AllowDirectTCPIP / AllowRemoteForwarding / AllowAgentForwarding).
//
// Strict-kex (the OpenSSH Terrapin countermeasure) is advertised and,
// when the client also advertises kex-strict-c-v00@openssh.com,
// enforced: packet sequence numbers reset to zero after each NEWKEYS,
// only key exchange messages are accepted during the initial exchange,
// and no other packet is sent between KEXINIT and NEWKEYS (concurrent
// channel writes block until the rekey completes; in-flight non-kex
// packets received during a rekey are queued, not dropped). Ext-info:
// when the client advertises ext-info-c, an SSH_MSG_EXT_INFO carrying
// server-sig-algs is sent after each NEWKEYS.
//
// X11 forwarding (x11-req + x11 channels), hostbased auth,
// gssapi-with-mic framing (mechanism via GSSAPIMechanism hook; no
// Kerberos bundled), and certificate generation (SignCertificate)
// are supported. Deliberately not supported: keyboard-interactive
// methods beyond a password prompt and the OpenSSH hostkeys extension. A client that requires any of those
// will fail negotiation or the specific request, loudly, rather than
// being silently mis-served.
package ssh

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: C (native core, dedicated implementation); oracle: OpenSSH ssh/sftp
protocol ssh {
  version "2.0"
  bearer <redacted>
  security curve25519_sha256 + ecdh_nistp256 + dh_group14_sha256
  security hostkey ed25519|rsa_sha2|ecdsa|openssh_certificate
  security cipher chacha20_poly1305|aes_gcm|aes_ctr_hmac_sha2
  framing packet_length_u32be padding_length_u8 payload padding [mac|tag]
  message kexinit { cookie bytes16; algorithms name_list[10]; guess boolean }
  message userauth_request { user string; service string; method string }
  message channel_open { type string; sender u32be; window u32be; max_packet u32be }
  message channel_data { recipient u32be; data string }
  message channel_request { recipient u32be; type string; want_reply boolean }
  map channel_request.subsystem -> session.subsystem
  map channel_request.exec -> session.exec
  map channel_request.shell -> session.shell
  map channel_open.direct_tcpip -> tcp.dial
  map global_request.tcpip_forward -> tcp.listen
  compliance { strict_kex: openssh_v00, ext_info: server_sig_algs,
               max_packet: 1mb, rekey: client_and_server_initiated }
}
`

const serverVersion = "SSH-2.0-sutra"

// Server configures an SSH server. The zero value is usable but, with no
// auth callbacks set, accepts "none" authentication (any user, no
// credential) — convenient for local testing, unsafe to expose. Set at
// least one auth callback for any real deployment; a method whose
// callback is nil is not offered.
type Server struct {
	// HostKey is the ssh-ed25519 host private key. If nil (and
	// HostSigner is nil), a fresh key is generated per Serve call
	// (clients will see a new host key each run). A 32-byte seed is
	// also accepted. Ignored when HostSigner is set.
	HostKey ed25519.PrivateKey
	// HostSigner is the host key signer: ed25519.PrivateKey,
	// *rsa.PrivateKey, or *ecdsa.PrivateKey. Takes precedence over
	// HostKey.
	HostSigner crypto.Signer
	// HostCertBlob, if set, is an OpenSSH host certificate blob for
	// the host key; it is presented as the host key when the client
	// negotiates the certificate algorithm. The certified key must
	// match the host signer.
	HostCertBlob []byte
	// PasswordAuth, if non-nil, enables password and keyboard-interactive
	// auth; it reports whether user/pass is acceptable.
	PasswordAuth func(user, pass string) bool
	// PublicKeyAuth, if non-nil, enables ssh-ed25519 publickey auth; it
	// reports whether key is acceptable for user. It is called both for
	// the unsigned query and after signature verification.
	PublicKeyAuth func(user string, key ed25519.PublicKey) bool
	// PublicKeyAuthAny, if non-nil, enables publickey auth for
	// ed25519/RSA/ECDSA keys and certificates; it reports whether key
	// is acceptable for user. For a certificate, key.Cert is set and
	// the CA/principal/validity checks have already passed when
	// TrustedUserCAKeys is configured; the callback is an additional
	// gate. Called for both the unsigned query and the signed request.
	PublicKeyAuthAny func(user string, key *PublicKey) bool
	// TrustedUserCAKeys are CA public keys (ed25519.PublicKey,
	// *rsa.PublicKey, *ecdsa.PublicKey) trusted to sign user
	// certificates. Setting it enables certificate auth: a user
	// certificate signed by one of these CAs, valid now, listing the
	// login user as a principal, is accepted (subject to
	// PublicKeyAuthAny / PublicKeyAuth if those are also set).
	TrustedUserCAKeys []crypto.PublicKey
	// SubsystemHandler is invoked (in its own goroutine) for a subsystem
	// request, e.g. name "sftp". If nil, subsystem requests fail.
	SubsystemHandler func(name string, ch *Channel)
	// ExecHandler is invoked (in its own goroutine) for an exec request
	// with the command string. If ShellHandler is nil it is also invoked
	// with cmd == "" for a shell request. If nil, exec requests fail.
	ExecHandler func(cmd string, ch *Channel)
	// ShellHandler, if non-nil, is invoked for a shell request instead of
	// ExecHandler("").
	ShellHandler func(ch *Channel)

	// AllowDirectTCPIP allows direct-tcpip channels (client -L/-D
	// local/dynamic forwarding). The server dials the requested
	// host:port via DialFunc.
	AllowDirectTCPIP bool
	// AllowRemoteForwarding allows tcpip-forward global requests
	// (client -R): the server listens via ListenFunc and opens
	// forwarded-tcpip channels back to the client per connection.
	// The requested bind address is honored as-is (like
	// GatewayPorts yes); restrict via ListenFunc if needed.
	AllowRemoteForwarding bool
	// HostbasedAuth enables hostbased auth (RFC 4252 §9).
	HostbasedAuth HostbasedAuthFunc
	// TrustedHostCAKeys verify host certificates in hostbased auth.
	TrustedHostCAKeys []crypto.PublicKey
	// GSSAPIMechanism enables gssapi-with-mic (RFC 4462 framing;
	// mechanism supplied by application, no Kerberos bundled).
	GSSAPIMechanism GSSAPIMechanism
	// GSSAPIPrincipalAuth optionally gates principal -> user mapping.
	GSSAPIPrincipalAuth func(user, principal string) bool
	// AllowX11Forwarding accepts x11-req; X11Handler (optional) is
	// notified with the request. Handlers open x11 channels to the
	// client via Channel.DialX11.
	AllowX11Forwarding bool
	X11Handler         func(req X11Request, ch *Channel)
	// AllowAgentForwarding accepts auth-agent-req@openssh.com channel
	// requests; handlers can then reach the client's agent with
	// Channel.DialAgent.
	AllowAgentForwarding bool
	// DialFunc dials forwarding targets; nil means net.DialTimeout
	// with a 30s timeout.
	DialFunc func(network, addr string) (net.Conn, error)
	// ListenFunc creates remote-forward listeners; nil means
	// net.Listen.
	ListenFunc func(network, addr string) (net.Listener, error)

	// CompressionAlgorithms restricts the offered compression
	// algorithms (subset of "zlib@openssh.com", "zlib", "none").
	// Nil offers all three, delayed first.
	CompressionAlgorithms []string
	// RekeyAfterBytes, if > 0, initiates a server rekey after roughly
	// this many wire bytes (sent+received) since the last key
	// exchange, like OpenSSH RekeyLimit.
	RekeyAfterBytes int64
	// RekeyAfter, if > 0, initiates a server rekey when this much
	// time has passed since the last key exchange.
	RekeyAfter time.Duration

	kexCount atomic.Int64 // completed rekeys, for tests/diagnostics
}

func (s *Server) authMethods() []string {
	var m []string
	if s.PublicKeyAuth != nil || s.PublicKeyAuthAny != nil ||
		len(s.TrustedUserCAKeys) > 0 {
		m = append(m, "publickey")
	}
	if s.PasswordAuth != nil {
		m = append(m, "password", "keyboard-interactive")
	}
	if s.HostbasedAuth != nil {
		m = append(m, "hostbased")
	}
	if s.GSSAPIMechanism != nil {
		m = append(m, "gssapi-with-mic")
	}
	return m
}

// resolveHostKey validates and returns the signer and optional host
// certificate for one Serve call.
func (s *Server) resolveHostKey() (crypto.Signer, *Certificate, error) {
	var signer crypto.Signer
	if s.HostSigner != nil {
		signer = s.HostSigner
	} else {
		hostKey := s.HostKey
		switch len(hostKey) {
		case 0:
			_, k, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			hostKey = k
		case ed25519.SeedSize:
			hostKey = ed25519.NewKeyFromSeed(hostKey)
		case ed25519.PrivateKeySize:
			hostKey = append(ed25519.PrivateKey(nil), hostKey...)
		default:
			return nil, nil, fmt.Errorf("ssh: bad host key length %d", len(hostKey))
		}
		signer = hostKey
	}
	if _, _, err := EncodePublicKeyBlob(signer.Public()); err != nil {
		return nil, nil, fmt.Errorf("ssh: unsupported host signer: %w", err)
	}
	for _, ca := range s.TrustedUserCAKeys {
		if _, _, err := EncodePublicKeyBlob(ca); err != nil {
			return nil, nil, fmt.Errorf("ssh: unsupported trusted CA key: %w", err)
		}
	}
	for _, comp := range s.CompressionAlgorithms {
		if comp != "zlib@openssh.com" && comp != "zlib" && comp != "none" {
			return nil, nil, fmt.Errorf("ssh: unknown compression algorithm %q", comp)
		}
	}
	var cert *Certificate
	if len(s.HostCertBlob) > 0 {
		var err error
		cert, err = ParseCertificate(s.HostCertBlob)
		if err != nil {
			return nil, nil, fmt.Errorf("ssh: bad host certificate: %w", err)
		}
		if cert.CertType != CertTypeHost {
			return nil, nil, errors.New("ssh: host certificate is not a host certificate")
		}
		if !publicKeysEqual(cert.Key, signer.Public()) {
			return nil, nil, errors.New("ssh: host certificate key does not match host signer")
		}
	}
	return signer, cert, nil
}

// Serve binds addr and serves SSH in a goroutine. The caller closes the
// listener to stop accepting; existing connections are unaffected.
func Serve(addr string, srv *Server) (net.Listener, error) {
	if srv == nil {
		srv = &Server{}
	}
	signer, hostCert, err := srv.resolveHostKey()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conn := &conn{
				nc:           c,
				br:           bufio.NewReader(c),
				srv:          srv,
				signer:       signer,
				hostCert:     hostCert,
				channels:     map[uint32]*Channel{},
				pendingOpens: map[uint32]chan openResult{},
				listeners:    map[string]net.Listener{},
				done:         make(chan struct{}),
				rekeySignal:  make(chan struct{}, 1),
				pktCh:        make(chan inbound),
			}
			conn.sendCond = sync.NewCond(&conn.sendMu)
			go conn.serve()
		}
	}()
	return ln, nil
}

// conn is one SSH connection. A reader goroutine owns the receive
// cipher/compression state and hands packets to the serve goroutine,
// which dispatches them and drives key exchange (including
// server-initiated rekey). Handler goroutines write through
// writePacket, which serializes packets and blocks non-kex packets
// while a rekey is in progress.
type conn struct {
	nc       net.Conn
	br       *bufio.Reader
	srv      *Server
	signer   crypto.Signer
	hostCert *Certificate

	sendMu     sync.Mutex
	sendCond   *sync.Cond
	rekeying   bool
	sendCipher *packetCipher
	sendSeq    uint32
	sendComp   *compressor
	recvCipher *packetCipher
	recvSeq    uint32
	recvComp   *decompressor
	compC2S    string
	compS2C    string

	sessionID     []byte
	clientVersion string
	strictKex     bool // negotiated with this client
	extInfo       bool // client advertised ext-info-c
	authed        bool
	user          string
	authTries     int
	kbdPending    string // user awaiting keyboard-interactive response; "" = none
	kbdActive     bool
	gssUser       string
	gssPrincipal  string
	gssActive     bool
	gssComplete   bool
	forceCommand  string       // from user certificate, if any
	authCert      *Certificate // certificate used to authenticate, if any

	mu           sync.Mutex
	channels     map[uint32]*Channel // by our channel number
	nextChan     uint32
	pendingOpens map[uint32]chan openResult
	listeners    map[string]net.Listener // remote forwards, by requested addr
	closed       bool
	done         chan struct{}
	doneOnce     sync.Once
	pktCh        chan inbound
	queued       [][]byte // non-kex packets queued during rekey
	rekeySignal  chan struct{}
	bytesTotal   atomic.Int64
	lastKexBytes atomic.Int64
	lastKexTime  atomic.Int64 // UnixNano
	pendingApply func()       // recv-state change for the current packet's ack
}

const maxAuthTries = 10
const maxChannels = 64

// maybeSignalRekey wakes the serve loop when the byte threshold for a
// server-initiated rekey has been crossed. The serve loop re-checks
// before acting, so spurious signals are harmless.
func (c *conn) maybeSignalRekey() {
	if c.srv.RekeyAfterBytes <= 0 {
		return
	}
	if c.bytesTotal.Load()-c.lastKexBytes.Load() >= c.srv.RekeyAfterBytes {
		select {
		case c.rekeySignal <- struct{}{}:
		default:
		}
	}
}

func (c *conn) rekeyDue() bool {
	if c.srv.RekeyAfterBytes > 0 &&
		c.bytesTotal.Load()-c.lastKexBytes.Load() >= c.srv.RekeyAfterBytes {
		return true
	}
	if c.srv.RekeyAfter > 0 {
		last := c.lastKexTime.Load()
		if last > 0 && time.Since(time.Unix(0, last)) >= c.srv.RekeyAfter {
			return true
		}
	}
	return false
}

func (c *conn) serve() {
	defer c.shutdown()
	c.nc.SetDeadline(time.Now().Add(2 * time.Minute))
	// The reader goroutine is not started until after the handshake;
	// nextInbound reads directly while pktCh is nil. Temporarily hide
	// pktCh so handshake reads are direct.
	pktCh := c.pktCh
	c.pktCh = nil
	err := c.handshake()
	c.pktCh = pktCh
	if err != nil {
		return
	}
	go c.reader()
	for {
		if len(c.queued) > 0 {
			pkt := c.queued[0]
			c.queued = c.queued[1:]
			if !c.processPacket(pkt, func(func()) {}) {
				return
			}
			continue
		}
		if c.rekeyDue() {
			if err := c.initiateRekey(); err != nil {
				return
			}
			continue
		}
		var timer *time.Timer
		var timerCh <-chan time.Time
		if c.srv.RekeyAfter > 0 {
			last := time.Unix(0, c.lastKexTime.Load())
			wait := time.Until(last.Add(c.srv.RekeyAfter))
			if wait < 0 {
				wait = 0
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}
		select {
		case in := <-c.pktCh:
			if timer != nil {
				timer.Stop()
			}
			if in.err != nil {
				in.ack(nil)
				return
			}
			if !c.processPacket(in.pkt, in.ack) {
				return
			}
		case <-c.rekeySignal:
			if timer != nil {
				timer.Stop()
			}
			// Loop re-checks rekeyDue and initiates if still due.
		case <-timerCh:
			// Loop re-checks rekeyDue and initiates if still due.
		}
	}
}

// reader owns readPacket and the receive state. It hands each packet
// to the serve goroutine and waits for the ack (applying any
// receive-state change) before reading the next packet, so cipher and
// compression switches are exactly ordered with the packet stream.
func (c *conn) reader() {
	for {
		pkt, err := c.readPacket()
		ackCh := make(chan func(), 1)
		var once sync.Once
		in := inbound{pkt: pkt, err: err, ack: func(apply func()) {
			once.Do(func() { ackCh <- apply })
		}}
		select {
		case c.pktCh <- in:
		case <-c.done:
			return
		}
		if err != nil {
			return
		}
		select {
		case apply := <-ackCh:
			if apply != nil {
				apply()
			}
		case <-c.done:
			return
		}
	}
}

// processPacket dispatches one packet and acks it exactly once. It
// returns false when the connection should be dropped.
func (c *conn) processPacket(pkt []byte, ack func(func())) bool {
	if len(pkt) == 0 {
		ack(nil)
		return false
	}
	switch pkt[0] {
	case msgDisconnect:
		ack(nil)
		return false
	case msgIgnore, msgDebug, msgUnimplemented, msgExtInfo:
		// Tolerated outside key exchange.
		ack(nil)
		return true
	case msgKexInit:
		// Client-initiated rekey. Only meaningful once encrypted;
		// a plaintext second KEXINIT is a protocol error.
		encrypted := c.recvCipher != nil
		ack(nil)
		if !encrypted {
			return false
		}
		return c.keyExchange(pkt, nil) == nil
	case msgServiceRequest:
		ack(nil)
		p := &parser{buf: pkt[1:]}
		svc := string(p.str())
		if p.err != nil || (svc != "ssh-userauth" && svc != "ssh-connection") {
			c.disconnect("unknown service")
			return false
		}
		var b bytes.Buffer
		b.WriteByte(msgServiceAccept)
		putString(&b, []byte(svc))
		c.writePacket(b.Bytes())
		return true
	case msgUserauthRequest:
		if c.authed {
			ack(nil)
			return true
		}
		ok := c.handleAuth(pkt[1:])
		ack(c.pendingApply)
		c.pendingApply = nil
		if c.authed {
			c.nc.SetDeadline(time.Time{})
		}
		return ok
	case msgUserauthInfoResponse:
		if c.authed {
			ack(nil)
			return true
		}
		var ok bool
		if c.gssActive {
			ok = c.handleGSSAPIToken(pkt)
		} else {
			ok = c.handleKbdResponse(pkt[1:])
		}
		ack(c.pendingApply)
		c.pendingApply = nil
		if c.authed {
			c.nc.SetDeadline(time.Time{})
		}
		return ok
	case msgUserauthGSSAPIMIC:
		if c.authed {
			ack(nil)
			return true
		}
		ok := c.handleGSSAPIToken(pkt)
		ack(c.pendingApply)
		c.pendingApply = nil
		if c.authed {
			c.nc.SetDeadline(time.Time{})
		}
		return ok
	case msgGlobalRequest:
		ack(nil)
		c.handleGlobalRequest(pkt[1:])
		return true
	case msgChannelOpen:
		ack(nil)
		c.handleChannelOpen(pkt[1:])
		return true
	case msgChannelOpenConf, msgChannelOpenFail:
		ack(nil)
		c.handleOpenResult(pkt)
		return true
	case msgChannelWindow:
		ack(nil)
		p := &parser{buf: pkt[1:]}
		id := p.uint32()
		add := p.uint32()
		if p.err == nil {
			if ch := c.channel(id); ch != nil {
				ch.addWindow(add)
			}
		}
		return true
	case msgChannelData, msgChannelExtData:
		ack(nil)
		p := &parser{buf: pkt[1:]}
		id := p.uint32()
		if pkt[0] == msgChannelExtData {
			p.uint32() // data type (stderr); merged into stdin
		}
		data := p.str()
		if p.err != nil {
			return false
		}
		ch := c.channel(id)
		if ch == nil {
			return true
		}
		if !ch.deliver(data) {
			c.disconnect("channel window exceeded")
			return false
		}
		return true
	case msgChannelEOF:
		ack(nil)
		p := &parser{buf: pkt[1:]}
		if ch := c.channel(p.uint32()); ch != nil && p.err == nil {
			ch.peerEOF()
		}
		return true
	case msgChannelClose:
		ack(nil)
		p := &parser{buf: pkt[1:]}
		if ch := c.channel(p.uint32()); ch != nil && p.err == nil {
			ch.peerClose()
			c.removeChannel(ch.id)
		}
		return true
	case msgChannelRequest:
		ack(nil)
		c.handleChannelRequest(pkt[1:])
		return true
	default:
		// RFC 4253 §11.4: reply UNIMPLEMENTED with the sequence
		// number of the offending packet. Capture recvSeq before
		// acking: it is reader-owned and stable only while the
		// reader is parked waiting for this packet's ack.
		seq := c.recvSeq
		ack(nil)
		if seq > 0 {
			seq--
		}
		var b bytes.Buffer
		b.WriteByte(msgUnimplemented)
		putUint32(&b, seq)
		c.writePacket(b.Bytes())
		return true
	}
}

func (c *conn) shutdown() {
	c.doneOnce.Do(func() { close(c.done) })
	c.nc.Close()
	c.mu.Lock()
	c.closed = true
	chs := make([]*Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chs = append(chs, ch)
	}
	c.channels = map[uint32]*Channel{}
	pending := c.pendingOpens
	c.pendingOpens = map[uint32]chan openResult{}
	listeners := c.listeners
	c.listeners = map[string]net.Listener{}
	c.mu.Unlock()
	for _, ln := range listeners {
		ln.Close()
	}
	for _, ch := range pending {
		select {
		case ch <- openResult{err: errors.New("ssh: connection closed")}:
		default:
		}
	}
	for _, ch := range chs {
		ch.peerClose()
	}
}

func (c *conn) channel(id uint32) *Channel {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.channels[id]
}

func (c *conn) removeChannel(id uint32) {
	c.mu.Lock()
	delete(c.channels, id)
	c.mu.Unlock()
}

var errClosed = errors.New("ssh: channel closed")

func (c *conn) disconnect(reason string) {
	var b bytes.Buffer
	b.WriteByte(msgDisconnect)
	putUint32(&b, 11) // SSH_DISCONNECT_BY_APPLICATION
	putString(&b, []byte(reason))
	putString(&b, nil)
	// Bypass the rekey gate: disconnect is also sent from inside key
	// exchange (no common algorithm), where writePacket would block.
	c.writeKexPacket(b.Bytes())
}
