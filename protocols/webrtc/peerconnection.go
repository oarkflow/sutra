package webrtc

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/protocols/dtls"
	"github.com/oarkflow/sutra/protocols/rtp"
)

// PeerConnection subset: SDP offer/answer + ICE agent + DTLS-SRTP
// (RFC 5764: ECDSA certificate presented in both roles, SDP
// fingerprint pinned against it, use_srtp negotiation, SRTP keys
// from the RFC 5705 exporter — see dtls_srtp.go) + SCTP data
// channels + SRTP / SRTCP media, tied together over one PacketConn
// with RFC 7983 demultiplexing.
//
// Deliberate subset limits: one bundled transport for all m-lines,
// renegotiation/ICE-restart/simulcast helpers in v04.go (re-offer
// state machine subset), no codec
// negotiation beyond echoing payload types, data channels are
// reliable (ordered or unordered; partial reliability parameters are
// carried in DCEP but not enforced), and SCTP packets are
// length-framed over the dtls stream Conn rather than mapped
// one-per-record (see dtlsDatagramTransport). Browser/pion interop
// is therefore still unproven — no such oracle has been run against
// this stack — and is not claimed.

// ICEServer is one STUN server entry ("stun:host:port" URLs only;
// TURN is not implemented and turn: URLs are rejected).
type ICEServer struct {
	URLs []string
}

// PeerConnectionConfig configures a PeerConnection.
type PeerConnectionConfig struct {
	// PacketConn is the transport (UDP socket or MemPacketConn).
	// When nil, a UDP socket on :0 is created.
	PacketConn net.PacketConn
	ICEServers []ICEServer
	// Certificate is the DTLS identity presented to the peer; its
	// leaf fingerprint is signaled in SDP. When nil, a self-signed
	// ECDSA P-256 certificate is generated per PeerConnection
	// (GenerateCertificate). Supply one (ECDSA or RSA leaf) to keep
	// a stable fingerprint across PeerConnections.
	Certificate *tls.Certificate
	// Controlling overrides the default role (offerer controlling).
	Controlling *bool
	Nomination  string // NominationRegular (default) or Aggressive

	CheckInterval   time.Duration
	CheckAttempts   int
	ConsentInterval time.Duration
	ConsentTimeout  time.Duration
	ConnectTimeout  time.Duration // default 30s

	OnDataChannel              func(*DataChannel)
	OnTrack                    func(*RemoteTrack)
	OnICEConnectionStateChange func(state string)
	OnConnectionStateChange    func(state string)
	OnLocalCandidate           func(c *Candidate) // trickle
}

// PeerConnection is the top-level API.
type PeerConnection struct {
	cfg   PeerConnectionConfig
	agent *ICEAgent
	cert  tls.Certificate
	fp    Fingerprint

	mu           sync.Mutex
	localDesc    *Description
	remoteDesc   *Description
	isOfferer    bool
	roleKnown    bool
	state        string
	channels     map[uint16]*DataChannel
	pendingChans []*DataChannel
	pendingAcks  []uint16 // DCEP opens received before pc.sctp was set
	localTracks  []*LocalTrack
	remoteTracks []*RemoteTrack
	sctp         *Association
	srtp         *SRTPSession
	dtlsConn     *dtls.Conn
	dtlsClient   bool
	remoteFP     *Fingerprint
	srtpProfile  uint16
	srtpSendKeys MediaKeys
	srtpRecvKeys MediaKeys
	connectErr   error
	nextStream   uint16
	streamInit   bool

	connectOnce sync.Once
	ready       chan struct{}
	done        chan struct{}
	closeOnce   sync.Once
}

// NewPeerConnection creates a PeerConnection (no I/O until
// CreateOffer/CreateAnswer gathers candidates).
func NewPeerConnection(cfg PeerConnectionConfig) (*PeerConnection, error) {
	conn := cfg.PacketConn
	if conn == nil {
		var err error
		conn, err = net.ListenPacket("udp", ":0")
		if err != nil {
			return nil, err
		}
	}
	var stunServer net.Addr
	for _, srv := range cfg.ICEServers {
		for _, u := range srv.URLs {
			addr, err := parseICEServerURL(u, conn)
			if err != nil {
				return nil, err
			}
			if stunServer == nil {
				stunServer = addr
			}
		}
	}
	agent, err := NewICEAgent(conn, ICEAgentConfig{
		Controlling:      true,
		STUNServer:       stunServer,
		Nomination:       cfg.Nomination,
		CheckInterval:    cfg.CheckInterval,
		CheckAttempts:    cfg.CheckAttempts,
		ConsentInterval:  cfg.ConsentInterval,
		ConsentTimeout:   cfg.ConsentTimeout,
		OnLocalCandidate: cfg.OnLocalCandidate,
		OnStateChange: func(s string) {
			if cfg.OnICEConnectionStateChange != nil {
				cfg.OnICEConnectionStateChange(s)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	var cert tls.Certificate
	var fp Fingerprint
	if cfg.Certificate != nil {
		cert = *cfg.Certificate
		fp, err = certificateFingerprint(&cert)
		if err != nil {
			return nil, err
		}
	} else {
		cert, fp, err = GenerateCertificate()
		if err != nil {
			return nil, err
		}
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 30 * time.Second
	}
	return &PeerConnection{
		cfg: cfg, agent: agent, cert: cert, fp: fp, state: "new",
		channels: map[uint16]*DataChannel{},
		ready:    make(chan struct{}),
		done:     make(chan struct{}),
	}, nil
}

func parseICEServerURL(u string, conn net.PacketConn) (net.Addr, error) {
	if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
		return nil, fmt.Errorf("webrtc: TURN not implemented (%q)", u)
	}
	hostport := strings.TrimPrefix(u, "stun:")
	hostport = strings.Split(hostport, "?")[0]
	if _, isMem := conn.LocalAddr().(*MemAddr); isMem {
		return ParseMemAddr(hostport)
	}
	return net.ResolveUDPAddr("udp", hostport)
}

// ICEAgent exposes the underlying agent (state, pairs, consent).
func (pc *PeerConnection) ICEAgent() *ICEAgent { return pc.agent }

// LocalFingerprint is the SDP fingerprint of this peer's DTLS
// certificate.
func (pc *PeerConnection) LocalFingerprint() Fingerprint { return pc.fp }

// RemoteFingerprint returns the peer fingerprint signaled in the
// remote SDP, once a remote description is set.
func (pc *PeerConnection) RemoteFingerprint() (Fingerprint, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.remoteFP == nil {
		return Fingerprint{}, false
	}
	return *pc.remoteFP, true
}

// SelectedSRTPProfile returns the use_srtp profile negotiated in
// the DTLS handshake (SRTPProfileAES128CMHMACSHA180), once connected.
func (pc *PeerConnection) SelectedSRTPProfile() (uint16, bool) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.srtpProfile, pc.srtpProfile != 0
}

// DTLSClientRole reports whether this peer took the DTLS client
// role (a=setup:active), once the role is resolved in connect.
func (pc *PeerConnection) DTLSClientRole() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.dtlsClient
}

// ConnectionState returns new/connecting/connected/failed/closed.
func (pc *PeerConnection) ConnectionState() string {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.state
}

func (pc *PeerConnection) setState(s string) {
	pc.mu.Lock()
	pc.state = s
	cb := pc.cfg.OnConnectionStateChange
	pc.mu.Unlock()
	if cb != nil {
		go cb(s)
	}
}

// --- Data channels ---

// DataChannelOptions for CreateDataChannel.
type DataChannelOptions struct {
	Unordered bool
	Protocol  string
}

// DataChannel is one SCTP stream with DCEP establishment.
type DataChannel struct {
	Label    string
	Protocol string
	// OnMessage receives payloads; isString distinguishes PPID
	// string vs binary.
	OnMessage func(data []byte, isString bool)
	OnOpen    func()
	OnClose   func()

	pc        *PeerConnection
	mu        sync.Mutex
	id        int // SCTP stream, -1 until assigned
	state     string
	unordered bool
}

// ID returns the SCTP stream ID, or -1 before assignment.
func (dc *DataChannel) ID() int {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return dc.id
}

// ReadyState: connecting/open/closed.
func (dc *DataChannel) ReadyState() string {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return dc.state
}

func (dc *DataChannel) setOpen() {
	dc.mu.Lock()
	already := dc.state == "open"
	dc.state = "open"
	cb := dc.OnOpen
	dc.mu.Unlock()
	if !already && cb != nil {
		go cb()
	}
}

// Send transmits binary data.
func (dc *DataChannel) Send(data []byte) error {
	ppid := uint32(PPIDBinary)
	if len(data) == 0 {
		ppid = PPIDBinaryEmpty
	}
	return dc.send(ppid, data)
}

// SendText transmits a string message.
func (dc *DataChannel) SendText(s string) error {
	ppid := uint32(PPIDString)
	if len(s) == 0 {
		ppid = PPIDStringEmpty
	}
	return dc.send(ppid, []byte(s))
}

func (dc *DataChannel) send(ppid uint32, data []byte) error {
	dc.mu.Lock()
	id, state := dc.id, dc.state
	dc.mu.Unlock()
	if state != "open" || id < 0 {
		return fmt.Errorf("webrtc: data channel %q not open (state %s)", dc.Label, state)
	}
	pc := dc.pc
	pc.mu.Lock()
	sctp := pc.sctp
	pc.mu.Unlock()
	if sctp == nil {
		return errors.New("webrtc: SCTP not established")
	}
	return sctp.Send(uint16(id), ppid, data, dc.unordered)
}

// Close resets the SCTP stream (subset: no DCEP close handshake).
func (dc *DataChannel) Close() error {
	dc.mu.Lock()
	id := dc.id
	dc.state = "closed"
	cb := dc.OnClose
	dc.mu.Unlock()
	if cb != nil {
		go cb()
	}
	pc := dc.pc
	pc.mu.Lock()
	sctp := pc.sctp
	if id >= 0 {
		delete(pc.channels, uint16(id))
	}
	pc.mu.Unlock()
	if sctp != nil && id >= 0 {
		return sctp.ResetStream(uint16(id))
	}
	return nil
}

// CreateDataChannel registers a channel to open once SCTP is up.
// Call before CreateOffer for the application m-line to be the only
// one; the m-line is always included in this subset.
func (pc *PeerConnection) CreateDataChannel(label string, opts *DataChannelOptions) (*DataChannel, error) {
	dc := &DataChannel{Label: label, pc: pc, id: -1, state: "connecting"}
	if opts != nil {
		dc.unordered = opts.Unordered
		dc.Protocol = opts.Protocol
	}
	pc.mu.Lock()
	pc.pendingChans = append(pc.pendingChans, dc)
	sctp := pc.sctp
	pc.mu.Unlock()
	if sctp != nil {
		if err := pc.openChannel(dc); err != nil {
			return nil, err
		}
	}
	return dc, nil
}

// openChannel assigns a stream ID by DTLS role (RFC 8832 §6: DTLS
// client uses even stream IDs, DTLS server odd — note this is the
// DTLS role from a=setup, not offer/answer: with our actpass offer
// and active answer the answerer is the client and takes even IDs)
// and sends DCEP open.
func (pc *PeerConnection) openChannel(dc *DataChannel) error {
	pc.mu.Lock()
	if !pc.streamInit {
		pc.streamInit = true
		if pc.dtlsClient {
			pc.nextStream = 0
		} else {
			pc.nextStream = 1
		}
	}
	id := pc.nextStream
	pc.nextStream += 2
	pc.channels[id] = dc
	sctp := pc.sctp
	pc.mu.Unlock()
	dc.mu.Lock()
	dc.id = int(id)
	dc.mu.Unlock()
	chanType := uint8(ChannelReliableOrdered)
	if dc.unordered {
		chanType = ChannelReliableUnordered
	}
	open := &DCEPOpenMessage{ChannelType: chanType, Priority: 256,
		Label: dc.Label, Protocol: dc.Protocol}
	return sctp.Send(id, PPIDDCEP, open.Encode(), false)
}

// --- Tracks ---

// LocalTrack is an outbound media source.
type LocalTrack struct {
	Kind        string // audio/video
	PayloadType uint8
	SSRC        uint32
	pc          *PeerConnection
}

// SendRTP SRTP-protects and sends one RTP packet. The packet's SSRC
// is set from the track when zero.
func (t *LocalTrack) SendRTP(pkt *rtp.Packet) error {
	pc := t.pc
	pc.mu.Lock()
	srtp := pc.srtp
	pc.mu.Unlock()
	if srtp == nil {
		return errors.New("webrtc: media not connected yet")
	}
	cp := *pkt
	if cp.SSRC == 0 {
		cp.SSRC = t.SSRC
	}
	if cp.PayloadType == 0 {
		cp.PayloadType = t.PayloadType
	}
	raw, err := rtp.Encode(&cp)
	if err != nil {
		return err
	}
	protected, err := srtp.ProtectRTP(raw)
	if err != nil {
		return err
	}
	return pc.agent.Send(protected)
}

// SendRTCP SRTCP-protects and sends one (compound) RTCP packet.
func (t *LocalTrack) SendRTCP(raw []byte) error {
	pc := t.pc
	pc.mu.Lock()
	srtp := pc.srtp
	pc.mu.Unlock()
	if srtp == nil {
		return errors.New("webrtc: media not connected yet")
	}
	protected, err := srtp.ProtectRTCP(raw)
	if err != nil {
		return err
	}
	return pc.agent.Send(protected)
}

// RemoteTrack is an inbound media sink announced via OnTrack.
type RemoteTrack struct {
	Kind string
	Mid  string
	SSRC uint32 // from SDP a=ssrc, 0 if absent
	// OnRTP / OnRTCP are called on the media read goroutine.
	OnRTP  func(pkt *rtp.Packet)
	OnRTCP func(raw []byte)
}

// AddTrack registers an outbound track. Call before CreateOffer so
// it appears in SDP; sending works regardless once connected (no
// renegotiation in this subset).
func (pc *PeerConnection) AddTrack(kind string, payloadType uint8) *LocalTrack {
	var b [4]byte
	_, _ = rand.Read(b[:])
	t := &LocalTrack{Kind: kind, PayloadType: payloadType,
		SSRC: binary.BigEndian.Uint32(b[:]), pc: pc}
	pc.mu.Lock()
	pc.localTracks = append(pc.localTracks, t)
	pc.mu.Unlock()
	return t
}

// --- SDP offer/answer ---

func (pc *PeerConnection) gather() ([]*Candidate, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return pc.agent.Gather(ctx)
}

func (pc *PeerConnection) mediaSection(mid string, cands []*Candidate, setup string) *Media {
	creds := pc.agent.LocalCredentials()
	fp := pc.fp
	return &Media{
		Port: 9, Connection: "IN IP4 0.0.0.0", Mid: mid,
		ICEUfrag: creds.Ufrag, ICEPwd: creds.Pwd, ICEOptions: "trickle",
		Fingerprint: &fp, Setup: setup, Candidates: cands,
		EndOfCandidates: true,
		RTPMap:          map[string]string{}, Fmtp: map[string]string{},
	}
}

// CreateOffer gathers candidates and builds an offer SDP.
func (pc *PeerConnection) CreateOffer() (*Description, error) {
	pc.mu.Lock()
	pc.isOfferer = true
	pc.roleKnown = true
	tracks := append([]*LocalTrack(nil), pc.localTracks...)
	pc.mu.Unlock()
	if pc.cfg.Controlling == nil {
		pc.agent.SetControlling(true)
	} else {
		pc.agent.SetControlling(*pc.cfg.Controlling)
	}
	cands, err := pc.gather()
	if err != nil {
		return nil, err
	}
	var media []*Media
	var mids []string
	for i, t := range tracks {
		mid := strconv.Itoa(i)
		m := pc.mediaSection(mid, cands, "actpass")
		m.Type = t.Kind
		m.Proto = "UDP/TLS/RTP/SAVPF"
		m.Formats = []string{strconv.Itoa(int(t.PayloadType))}
		m.Direction = "sendrecv"
		codec := "VP8/90000"
		if t.Kind == "audio" {
			codec = "opus/48000/2"
		}
		m.RTPMap[m.Formats[0]] = codec
		m.Extra = []string{"rtcp-mux", fmt.Sprintf("ssrc:%d cname:sutra", t.SSRC)}
		media = append(media, m)
		mids = append(mids, mid)
	}
	appMid := strconv.Itoa(len(media))
	app := pc.mediaSection(appMid, cands, "actpass")
	app.Type = "application"
	app.Proto = "UDP/DTLS/SCTP"
	app.Formats = []string{"webrtc-datachannel"}
	app.SCTPPort = 5000
	app.MaxMessageSize = 262144
	media = append(media, app)
	mids = append(mids, appMid)
	return &Description{Type: "offer", SDP: &Session{
		Name: "-", BundleMids: mids, Media: media,
	}}, nil
}

// CreateAnswer builds an answer mirroring the remote offer's m-lines.
// The DTLS setup answers the offer's (answerSetup): actpass/passive
// offers get "active" (this peer is DTLS client), an active offer
// gets "passive" (DTLS server).
func (pc *PeerConnection) CreateAnswer() (*Description, error) {
	pc.mu.Lock()
	remote := pc.remoteDesc
	tracks := append([]*LocalTrack(nil), pc.localTracks...)
	pc.mu.Unlock()
	if remote == nil || remote.Type != "offer" {
		return nil, errors.New("webrtc: CreateAnswer needs a remote offer first")
	}
	setup, err := answerSetup(remoteSetup(remote.SDP))
	if err != nil {
		return nil, err
	}
	if pc.cfg.Controlling == nil {
		pc.agent.SetControlling(false)
	} else {
		pc.agent.SetControlling(*pc.cfg.Controlling)
	}
	cands, err := pc.gather()
	if err != nil {
		return nil, err
	}
	var media []*Media
	var mids []string
	for _, rm := range remote.SDP.Media {
		m := pc.mediaSection(rm.Mid, cands, setup)
		m.Type = rm.Type
		m.Proto = rm.Proto
		m.Formats = append([]string(nil), rm.Formats...)
		m.RTPMap = rm.RTPMap
		m.Fmtp = rm.Fmtp
		if rm.Type == "application" {
			m.SCTPPort = 5000
			m.MaxMessageSize = 262144
		} else {
			m.Direction = "sendrecv"
			m.Extra = []string{"rtcp-mux"}
			for _, t := range tracks {
				if t.Kind == rm.Type {
					m.Extra = append(m.Extra,
						fmt.Sprintf("ssrc:%d cname:sutra", t.SSRC))
					break
				}
			}
		}
		media = append(media, m)
		mids = append(mids, rm.Mid)
	}
	return &Description{Type: "answer", SDP: &Session{
		Name: "-", BundleMids: mids, Media: media,
	}}, nil
}

// SetLocalDescription records the offer/answer we created.
func (pc *PeerConnection) SetLocalDescription(desc *Description) error {
	if desc == nil || desc.SDP == nil {
		return errors.New("webrtc: nil local description")
	}
	pc.mu.Lock()
	pc.localDesc = desc
	if desc.Type == "offer" {
		pc.isOfferer = true
		pc.roleKnown = true
	}
	pc.mu.Unlock()
	pc.maybeConnect()
	return nil
}

// SetRemoteDescription records the peer's offer/answer, feeds its ICE
// credentials and candidates to the agent, and announces remote
// tracks.
func (pc *PeerConnection) SetRemoteDescription(desc *Description) error {
	if desc == nil || desc.SDP == nil {
		return errors.New("webrtc: nil remote description")
	}
	remoteFP, hasFP, err := remoteFingerprint(desc.SDP)
	if err != nil {
		return err
	}
	pc.mu.Lock()
	pc.remoteDesc = desc
	if hasFP {
		fp := remoteFP
		pc.remoteFP = &fp
	}
	if desc.Type == "offer" {
		pc.isOfferer = false
		pc.roleKnown = true
	}
	pc.mu.Unlock()

	creds, ok := remoteCredentials(desc.SDP)
	if !ok {
		return errors.New("webrtc: remote SDP has no ICE credentials")
	}
	pc.agent.SetRemoteCredentials(creds)
	seen := map[string]bool{}
	for _, m := range desc.SDP.Media {
		for _, c := range m.Candidates {
			key := c.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			_ = pc.agent.AddRemoteCandidate(c)
		}
		if m.Type == "audio" || m.Type == "video" {
			rt := &RemoteTrack{Kind: m.Type, Mid: m.Mid, SSRC: ssrcFromMedia(m)}
			pc.mu.Lock()
			pc.remoteTracks = append(pc.remoteTracks, rt)
			cb := pc.cfg.OnTrack
			pc.mu.Unlock()
			if cb != nil {
				cb(rt)
			}
		}
	}
	pc.maybeConnect()
	return nil
}

func remoteCredentials(s *Session) (Credentials, bool) {
	if s.ICEUfrag != "" && s.ICEPwd != "" {
		return Credentials{s.ICEUfrag, s.ICEPwd}, true
	}
	for _, m := range s.Media {
		if m.ICEUfrag != "" && m.ICEPwd != "" {
			return Credentials{m.ICEUfrag, m.ICEPwd}, true
		}
	}
	return Credentials{}, false
}

func remoteSetup(s *Session) string {
	for _, m := range s.Media {
		if m.Setup != "" {
			return m.Setup
		}
	}
	return ""
}

func ssrcFromMedia(m *Media) uint32 {
	for _, e := range m.Extra {
		if strings.HasPrefix(e, "ssrc:") {
			f := strings.Fields(e[len("ssrc:"):])
			if len(f) > 0 {
				if v, err := strconv.ParseUint(f[0], 10, 32); err == nil {
					return uint32(v)
				}
			}
		}
	}
	return 0
}

// AddICECandidate trickles one remote candidate.
func (pc *PeerConnection) AddICECandidate(c *Candidate) error {
	return pc.agent.AddRemoteCandidate(c)
}

// AddICECandidateString trickles one remote candidate in SDP form.
func (pc *PeerConnection) AddICECandidateString(s string) error {
	c, err := ParseCandidate(s)
	if err != nil {
		return err
	}
	return pc.agent.AddRemoteCandidate(c)
}

// LocalDescription / RemoteDescription accessors.
func (pc *PeerConnection) LocalDescription() *Description {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.localDesc
}

func (pc *PeerConnection) RemoteDescription() *Description {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.remoteDesc
}

// WaitConnected blocks until ICE+DTLS+SCTP are up (data channels may
// still be opening) or ctx expires.
func (pc *PeerConnection) WaitConnected(ctx context.Context) error {
	select {
	case <-pc.ready:
		pc.mu.Lock()
		defer pc.mu.Unlock()
		return pc.connectErr
	case <-ctx.Done():
		return ctx.Err()
	case <-pc.done:
		return errors.New("webrtc: peer connection closed")
	}
}

func (pc *PeerConnection) maybeConnect() {
	pc.mu.Lock()
	ready := pc.localDesc != nil && pc.remoteDesc != nil
	pc.mu.Unlock()
	if !ready {
		return
	}
	pc.connectOnce.Do(func() { go pc.connect() })
}

func (pc *PeerConnection) connect() {
	pc.setState("connecting")
	err := pc.doConnect()
	pc.mu.Lock()
	pc.connectErr = err
	pc.mu.Unlock()
	if err != nil {
		pc.setState("failed")
	} else {
		pc.setState("connected")
	}
	close(pc.ready)
}

func (pc *PeerConnection) doConnect() error {
	ctx, cancel := context.WithTimeout(context.Background(), pc.cfg.ConnectTimeout)
	defer cancel()
	if err := pc.agent.WaitConnected(ctx); err != nil {
		return fmt.Errorf("webrtc: ICE: %w", err)
	}
	pc.mu.Lock()
	isOfferer := pc.isOfferer
	remote := pc.remoteDesc
	local := pc.localDesc
	pc.mu.Unlock()

	// DTLS-SRTP (RFC 5764): the remote SDP must carry a fingerprint
	// to pin the presented certificate against; without one there
	// is no authenticated peer identity, so refuse rather than fall
	// back to any unauthenticated keying.
	remoteFP, hasFP, err := remoteFingerprint(remote.SDP)
	if err != nil {
		return err
	}
	if !hasFP {
		return errors.New("webrtc: remote SDP has no DTLS fingerprint (a=fingerprint required for DTLS-SRTP)")
	}

	// DTLS role from the a=setup pair (RFC 4145/5763): our offer is
	// actpass and our answer resolves it (active unless the offer
	// forced passive), so normally the answerer is DTLS client.
	dtlsClient, err := dtlsClientRole(localSetup(local.SDP), remoteSetup(remote.SDP), isOfferer)
	if err != nil {
		return err
	}
	pc.mu.Lock()
	pc.dtlsClient = dtlsClient
	pc.mu.Unlock()

	dtlsCfg := pc.dtlsConfig(remoteFP, dtlsClient)
	var dconn *dtls.Conn
	if dtlsClient {
		sel := pc.agent.SelectedPair()
		if sel == nil {
			return errors.New("webrtc: no selected ICE pair for DTLS")
		}
		dconn, err = dtls.Client(pc.agent.DTLSConn(), sel.remoteAddr, dtlsCfg)
	} else {
		dconn, err = dtls.Server(pc.agent.DTLSConn(), dtlsCfg)
	}
	if err != nil {
		return fmt.Errorf("webrtc: DTLS handshake: %w", err)
	}
	// Pin the presented certificate before deriving or using any
	// keying material. (The client already verified in-handshake;
	// the server's check happens here — see dtlsConfig.)
	if err := verifyPeerFingerprint(dconn, remoteFP); err != nil {
		_ = dconn.Close()
		return fmt.Errorf("webrtc: %w", err)
	}
	profile, _ := dconn.SelectedSRTPProfile()
	sendKeys, recvKeys, err := deriveSRTPKeysFromDTLS(dconn, dtlsClient)
	if err != nil {
		_ = dconn.Close()
		return err
	}
	srtpSess, err := NewSRTPSession(sendKeys, recvKeys)
	if err != nil {
		_ = dconn.Close()
		return err
	}

	transport := &dtlsDatagramTransport{conn: dconn}
	sctpCfg := SCTPConfig{
		HandshakeTimeout: pc.cfg.ConnectTimeout,
		OnMessage:        pc.onSCTPMessage,
		OnStreamReset:    pc.onStreamReset,
	}
	var assoc *Association
	if dtlsClient {
		assoc, err = DialSCTP(transport, sctpCfg)
	} else {
		assoc, err = AcceptSCTP(transport, sctpCfg)
	}
	if err != nil {
		return fmt.Errorf("webrtc: SCTP association: %w", err)
	}

	pc.mu.Lock()
	pc.dtlsConn = dconn
	pc.srtpProfile = profile
	pc.srtpSendKeys = sendKeys
	pc.srtpRecvKeys = recvKeys
	pc.srtp = srtpSess
	pc.sctp = assoc
	pending := pc.pendingChans
	pc.pendingChans = nil
	acks := pc.pendingAcks
	pc.pendingAcks = nil
	pc.mu.Unlock()
	for _, stream := range acks {
		_ = assoc.Send(stream, PPIDDCEP, DCEPAckMessage(), false)
	}

	go pc.mediaLoop()
	for _, dc := range pending {
		if err := pc.openChannel(dc); err != nil {
			return fmt.Errorf("webrtc: open data channel %q: %w", dc.Label, err)
		}
	}
	return nil
}

func (pc *PeerConnection) onSCTPMessage(stream uint16, ppid uint32, data []byte) {
	switch ppid {
	case PPIDDCEP:
		if len(data) == 0 {
			return
		}
		switch data[0] {
		case DCEPOpen:
			open, err := DecodeDCEPOpen(data)
			if err != nil {
				return
			}
			dc := &DataChannel{
				Label: open.Label, Protocol: open.Protocol, pc: pc,
				id: int(stream), state: "connecting",
				unordered: open.ChannelType&0x80 != 0,
			}
			pc.mu.Lock()
			pc.channels[stream] = dc
			cb := pc.cfg.OnDataChannel
			sctp := pc.sctp
			if sctp == nil {
				// SCTP association exists (it delivered this) but
				// doConnect has not published it yet; queue the ack
				// or it would be lost (the DATA was already SACKed).
				pc.pendingAcks = append(pc.pendingAcks, stream)
			}
			pc.mu.Unlock()
			if sctp != nil {
				_ = sctp.Send(stream, PPIDDCEP, DCEPAckMessage(), false)
			}
			dc.setOpen()
			if cb != nil {
				cb(dc)
			}
		case DCEPAck:
			pc.mu.Lock()
			dc := pc.channels[stream]
			pc.mu.Unlock()
			if dc != nil {
				dc.setOpen()
			}
		}
	case PPIDString, PPIDBinary, PPIDStringEmpty, PPIDBinaryEmpty:
		pc.mu.Lock()
		dc := pc.channels[stream]
		pc.mu.Unlock()
		if dc == nil {
			return
		}
		dc.mu.Lock()
		cb := dc.OnMessage
		dc.mu.Unlock()
		if cb != nil {
			isString := ppid == PPIDString || ppid == PPIDStringEmpty
			cb(append([]byte(nil), data...), isString)
		}
	}
}

func (pc *PeerConnection) onStreamReset(stream uint16) {
	pc.mu.Lock()
	dc := pc.channels[stream]
	delete(pc.channels, stream)
	pc.mu.Unlock()
	if dc != nil {
		dc.mu.Lock()
		dc.state = "closed"
		cb := dc.OnClose
		dc.mu.Unlock()
		if cb != nil {
			go cb()
		}
	}
}

func (pc *PeerConnection) mediaLoop() {
	conn := pc.agent.MediaConn()
	buf := make([]byte, 65535)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		pc.mu.Lock()
		srtpSess := pc.srtp
		tracks := append([]*RemoteTrack(nil), pc.remoteTracks...)
		pc.mu.Unlock()
		if srtpSess == nil || len(pkt) < 2 {
			continue
		}
		// RFC 5761 mux demux: RTCP PT 64-95 in low 7 bits of byte 1.
		pt := pkt[1] & 0x7f
		if pt >= 64 && pt <= 95 {
			plain, err := srtpSess.UnprotectRTCP(pkt)
			if err != nil {
				continue
			}
			for _, t := range tracks {
				if t.OnRTCP != nil {
					t.OnRTCP(plain)
				}
			}
			continue
		}
		plain, err := srtpSess.UnprotectRTP(pkt)
		if err != nil {
			continue // replay / unauthenticated: drop
		}
		rtpPkt, err := rtp.Decode(plain)
		if err != nil {
			continue
		}
		delivered := false
		for _, t := range tracks {
			if t.SSRC != 0 && t.SSRC == rtpPkt.SSRC && t.OnRTP != nil {
				t.OnRTP(rtpPkt)
				delivered = true
			}
		}
		if !delivered {
			for _, t := range tracks {
				if t.OnRTP != nil {
					t.OnRTP(rtpPkt)
					break
				}
			}
		}
	}
}

// Close tears down SCTP, DTLS, and the ICE agent (and its socket).
func (pc *PeerConnection) Close() error {
	var err error
	pc.closeOnce.Do(func() {
		pc.setState("closed")
		close(pc.done)
		pc.mu.Lock()
		sctp := pc.sctp
		pc.mu.Unlock()
		if sctp != nil {
			_ = sctp.Close() // closes DTLS transport too
		}
		err = pc.agent.Close()
	})
	return err
}

// dtlsDatagramTransport maps one SCTP packet to one DTLS record via
// the dtls package RecordConn API (RFC 8831), so browser/pion peers
// see correct framing (no length prefix).
type dtlsDatagramTransport struct {
	conn *dtls.Conn
	rc   *dtls.RecordConn
	wmu  sync.Mutex
}

func (t *dtlsDatagramTransport) Send(p []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if t.rc == nil {
		t.rc = t.conn.RecordConn()
	}
	return t.rc.WriteRecord(p)
}

func (t *dtlsDatagramTransport) Recv() ([]byte, error) {
	if t.rc == nil {
		t.rc = t.conn.RecordConn()
	}
	return t.rc.ReadRecord()
}

func (t *dtlsDatagramTransport) Close() error { return t.conn.Close() }
