package bittorrent

// Peer exchange (ut_pex, BEP 11 subset), DHT announce_peer/get_peers
// flow with token validation (BEP 5), magnet URI parsing (BEP 9),
// and ut_metadata piece assembly + fetch (BEP 9/10) — v0.3.0.
//
// v0.4.0: PEX also carries IPv6 peers (added6/dropped6/added6.f,
// BEP 11) and the DHT server maintains a Kademlia routing table
// (routing.go) used for find_node/get_peers node replies.
// Honest limits: the DHT server is an in-memory single-node subset
// (no iterative lookup, peers expire only via Prune); metadata
// fetch is sequential from one peer.

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// --- ut_pex (BEP 11) -------------------------------------------------

// PEX flag bits (added.f, one byte per added peer).
const (
	PEXFlagEncryption = 0x01
	PEXFlagSeed       = 0x02
	PEXFlagUTP        = 0x04
	PEXFlagHolepunch  = 0x08
	PEXFlagOutgoing   = 0x10
)

// PEXMessage is one ut_pex message: peers added/dropped since the
// last message. AddedFlags, when present, has one flag byte per
// Added peer.
type PEXMessage struct {
	Added      []TrackerPeer
	AddedFlags []byte
	Dropped    []TrackerPeer
	// IPv6 peers (BEP 11 added6/dropped6, 18-byte compact records);
	// Added6Flags, when present, has one flag byte per Added6 peer.
	Added6      []TrackerPeer
	Added6Flags []byte
	Dropped6    []TrackerPeer
}

// PeerExchangeExtID returns the peer's ut_pex extension id.
func (h *ExtendedHandshake) PeerExchangeExtID() (byte, bool) {
	id, ok := h.Extensions["ut_pex"]
	if !ok || id <= 0 || id > 255 {
		return 0, false
	}
	return byte(id), true
}

// EncodeExtendedHandshakeWith builds the ext-id-0 handshake frame
// advertising the given extension ids (name -> local ext id), e.g.
// {"ut_metadata": 1, "ut_pex": 2}.
func EncodeExtendedHandshakeWith(extIDs map[string]int64, metadataSize int64) ([]byte, error) {
	m := map[string]any{}
	for name, id := range extIDs {
		if id <= 0 || id > 255 {
			return nil, fmt.Errorf("%w: extension %s id %d", kernel.ErrMalformed, name, id)
		}
		m[name] = id
	}
	d := map[string]any{"m": m}
	if metadataSize >= 0 {
		d["metadata_size"] = metadataSize
	}
	payload, err := EncodeBencode(d)
	if err != nil {
		return nil, err
	}
	return EncodeExtendedMessage(0, payload)
}

// EncodePEXMessage frames a ut_pex message with the peer's ut_pex
// extension id.
func EncodePEXMessage(peerExtID byte, msg *PEXMessage) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("%w: nil PEX message", kernel.ErrMalformed)
	}
	if len(msg.AddedFlags) != 0 && len(msg.AddedFlags) != len(msg.Added) {
		return nil, fmt.Errorf("%w: PEX added.f %d bytes for %d peers",
			kernel.ErrMalformed, len(msg.AddedFlags), len(msg.Added))
	}
	if len(msg.Added6Flags) != 0 && len(msg.Added6Flags) != len(msg.Added6) {
		return nil, fmt.Errorf("%w: PEX added6.f %d bytes for %d peers",
			kernel.ErrMalformed, len(msg.Added6Flags), len(msg.Added6))
	}
	added, err := EncodeCompactPeers(msg.Added)
	if err != nil {
		return nil, err
	}
	dropped, err := EncodeCompactPeers(msg.Dropped)
	if err != nil {
		return nil, err
	}
	d := map[string]any{"added": string(added), "dropped": string(dropped)}
	if len(msg.AddedFlags) > 0 {
		d["added.f"] = string(msg.AddedFlags)
	}
	if len(msg.Added6) > 0 || len(msg.Dropped6) > 0 {
		added6, err := EncodeCompactPeers6(msg.Added6)
		if err != nil {
			return nil, err
		}
		dropped6, err := EncodeCompactPeers6(msg.Dropped6)
		if err != nil {
			return nil, err
		}
		d["added6"] = string(added6)
		d["dropped6"] = string(dropped6)
		if len(msg.Added6Flags) > 0 {
			d["added6.f"] = string(msg.Added6Flags)
		}
	}
	payload, err := EncodeBencode(d)
	if err != nil {
		return nil, err
	}
	return EncodeExtendedMessage(peerExtID, payload)
}

// DecodePEXMessage parses a ut_pex payload (bytes after the ext id).
func DecodePEXMessage(payload []byte) (*PEXMessage, error) {
	v, err := DecodeBencode(payload)
	if err != nil {
		return nil, err
	}
	d, ok := bDict(v)
	if !ok {
		return nil, fmt.Errorf("%w: PEX message is not a dict", kernel.ErrMalformed)
	}
	msg := &PEXMessage{}
	if s, ok := bString(d, "added"); ok {
		if msg.Added, err = DecodeCompactPeers([]byte(s)); err != nil {
			return nil, err
		}
	}
	if s, ok := bString(d, "dropped"); ok {
		if msg.Dropped, err = DecodeCompactPeers([]byte(s)); err != nil {
			return nil, err
		}
	}
	if s, ok := bString(d, "added.f"); ok {
		if len(s) != len(msg.Added) {
			return nil, fmt.Errorf("%w: PEX added.f %d bytes for %d peers",
				kernel.ErrMalformed, len(s), len(msg.Added))
		}
		msg.AddedFlags = []byte(s)
	}
	if s, ok := bString(d, "added6"); ok {
		if msg.Added6, err = DecodeCompactPeers6([]byte(s)); err != nil {
			return nil, err
		}
	}
	if s, ok := bString(d, "dropped6"); ok {
		if msg.Dropped6, err = DecodeCompactPeers6([]byte(s)); err != nil {
			return nil, err
		}
	}
	if s, ok := bString(d, "added6.f"); ok {
		if len(s) != len(msg.Added6) {
			return nil, fmt.Errorf("%w: PEX added6.f %d bytes for %d peers",
				kernel.ErrMalformed, len(s), len(msg.Added6))
		}
		msg.Added6Flags = []byte(s)
	}
	return msg, nil
}

// --- DHT announce_peer + tokens (BEP 5) ------------------------------

// AnnouncePeerQuery builds an announce_peer query. impliedPort
// (BEP 5) means "use my source UDP port, ignore port".
func AnnouncePeerQuery(tid string, id, infoHash [20]byte, port uint16, token string, impliedPort bool) *KRPCMessage {
	args := map[string]any{
		"id": idArg(id), "info_hash": idArg(infoHash),
		"port": int64(port), "token": token,
	}
	if impliedPort {
		args["implied_port"] = int64(1)
	}
	return &KRPCMessage{TransactionID: tid, Type: KRPCQuery, Query: DHTAnnounce, Args: args}
}

// AnnouncePeerResponse builds the announce_peer response (id only).
func AnnouncePeerResponse(tid string, id [20]byte) *KRPCMessage {
	return PingResponse(tid, id)
}

// DHTTokenIssuer issues/validates BEP 5 announce tokens:
// token = first 8 bytes of HMAC-SHA1(secret, ip || window), where
// window is a 5-minute epoch; validation accepts the current and
// previous window (so tokens live 5-10 minutes). The secret should
// be random per node and rotated by the caller if desired.
type DHTTokenIssuer struct {
	secret []byte
	Window time.Duration // default 5m
}

// NewDHTTokenIssuer creates an issuer with the given secret.
func NewDHTTokenIssuer(secret []byte) *DHTTokenIssuer {
	return &DHTTokenIssuer{secret: append([]byte(nil), secret...), Window: 5 * time.Minute}
}

func (t *DHTTokenIssuer) tokenFor(ip net.IP, epoch int64) string {
	mac := hmac.New(sha1.New, t.secret)
	if ip4 := ip.To4(); ip4 != nil {
		mac.Write(ip4)
	} else {
		mac.Write(ip.To16())
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(epoch))
	mac.Write(b[:])
	return string(mac.Sum(nil)[:8])
}

func (t *DHTTokenIssuer) epoch(now time.Time) int64 {
	w := t.Window
	if w <= 0 {
		w = 5 * time.Minute
	}
	return now.Unix() / int64(w/time.Second)
}

// Issue returns a token bound to ip at time now.
func (t *DHTTokenIssuer) Issue(ip net.IP, now time.Time) string {
	return t.tokenFor(ip, t.epoch(now))
}

// Validate reports whether token is a current/previous-window token
// for ip.
func (t *DHTTokenIssuer) Validate(token string, ip net.IP, now time.Time) bool {
	e := t.epoch(now)
	return hmac.Equal([]byte(token), []byte(t.tokenFor(ip, e))) ||
		hmac.Equal([]byte(token), []byte(t.tokenFor(ip, e-1)))
}

// DHTServer is an in-memory single-node DHT subset: it answers
// ping/find_node/get_peers/announce_peer KRPC datagrams, issuing
// tokens on get_peers and validating them on announce_peer.
// Announced peers are returned by later get_peers for the same
// info-hash. No routing table: find_node/get_peers "nodes" replies
// carry nodes learned from query senders (capped). Safe for
// concurrent use.
type DHTServer struct {
	ID     [20]byte
	Tokens *DHTTokenIssuer
	Now    func() time.Time // nil = time.Now
	// Routing is the Kademlia routing table (v0.4.0); senders are
	// inserted on every query and find_node/get_peers node replies
	// are the closest known nodes to the target.
	Routing *RoutingTable

	mu    sync.Mutex
	peers map[[20]byte]map[string]dhtPeerEntry // infohash -> ip:port
	nodes map[string]DHTNode
}

type dhtPeerEntry struct {
	peer TrackerPeer
	seen time.Time
}

// NewDHTServer creates a server with node id and token secret.
func NewDHTServer(id [20]byte, tokenSecret []byte) *DHTServer {
	return &DHTServer{
		ID: id, Tokens: NewDHTTokenIssuer(tokenSecret),
		Routing: NewRoutingTable(id, DefaultBucketSize),
		peers:   map[[20]byte]map[string]dhtPeerEntry{},
		nodes:   map[string]DHTNode{},
	}
}

func (s *DHTServer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Peers returns announced peers for infoHash.
func (s *DHTServer) Peers(infoHash [20]byte) []TrackerPeer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TrackerPeer
	for _, e := range s.peers[infoHash] {
		out = append(out, e.peer)
	}
	return out
}

// Prune drops peers/nodes not seen since cutoff.
func (s *DHTServer) Prune(cutoff time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ih, set := range s.peers {
		for k, e := range set {
			if e.seen.Before(cutoff) {
				delete(set, k)
			}
		}
		if len(set) == 0 {
			delete(s.peers, ih)
		}
	}
}

func (s *DHTServer) knownNodesLocked(limit int) []DHTNode {
	var out []DHTNode
	for _, n := range s.nodes {
		out = append(out, n)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// HandleDatagram processes one KRPC datagram from src and returns
// the response datagram. Protocol errors (bad token, missing args)
// return a KRPC error message, not a Go error; a Go error means the
// datagram was not KRPC at all.
func (s *DHTServer) HandleDatagram(b []byte, src *net.UDPAddr) ([]byte, error) {
	msg, err := DecodeKRPC(b)
	if err != nil {
		return nil, err
	}
	if msg.Type != KRPCQuery {
		return nil, fmt.Errorf("%w: DHT server got %q message", kernel.ErrMalformed, msg.Type)
	}
	now := s.now()
	senderID, _ := msg.QueryID()
	if src != nil && senderID != ([20]byte{}) {
		node := DHTNode{ID: senderID, IP: src.IP, Port: uint16(src.Port)}
		s.mu.Lock()
		s.nodes[src.String()] = node
		s.mu.Unlock()
		if s.Routing != nil {
			s.Routing.Insert(node, now)
		}
	}
	errResp := func(code int64, text string) ([]byte, error) {
		return EncodeKRPC(KRPCErrorMessage(msg.TransactionID, code, text))
	}
	switch msg.Query {
	case DHTPing:
		return EncodeKRPC(PingResponse(msg.TransactionID, s.ID))
	case DHTFindNode:
		var nodes []DHTNode
		if targetStr, ok := bString(msg.Args, "target"); ok && s.Routing != nil {
			if target, err := parseIDArg(targetStr, "target"); err == nil {
				nodes = s.Routing.Closest(target, 8)
			}
		}
		if nodes == nil {
			s.mu.Lock()
			nodes = s.knownNodesLocked(8)
			s.mu.Unlock()
		}
		resp, err := FindNodeResponse(msg.TransactionID, s.ID, nodes)
		if err != nil {
			return nil, err
		}
		return EncodeKRPC(resp)
	case DHTGetPeers:
		ihStr, ok := bString(msg.Args, "info_hash")
		if !ok {
			return errResp(KRPCErrorProtocol, "get_peers without info_hash")
		}
		infoHash, err := parseIDArg(ihStr, "info_hash")
		if err != nil {
			return errResp(KRPCErrorProtocol, "bad info_hash")
		}
		if src == nil {
			return errResp(KRPCErrorServer, "get_peers without source address")
		}
		token := s.Tokens.Issue(src.IP, now)
		peers := s.Peers(infoHash)
		var nodes []DHTNode
		if len(peers) == 0 {
			if s.Routing != nil {
				nodes = s.Routing.Closest(infoHash, 8)
			}
			if len(nodes) == 0 {
				s.mu.Lock()
				nodes = s.knownNodesLocked(8)
				s.mu.Unlock()
			}
		}
		resp, err := GetPeersResponse(msg.TransactionID, s.ID, token, peers, nodes)
		if err != nil {
			return nil, err
		}
		return EncodeKRPC(resp)
	case DHTAnnounce:
		ihStr, ok := bString(msg.Args, "info_hash")
		token, tokOK := bString(msg.Args, "token")
		if !ok || !tokOK || src == nil {
			return errResp(KRPCErrorProtocol, "announce_peer missing info_hash/token")
		}
		infoHash, err := parseIDArg(ihStr, "info_hash")
		if err != nil {
			return errResp(KRPCErrorProtocol, "bad info_hash")
		}
		if !s.Tokens.Validate(token, src.IP, now) {
			return errResp(KRPCErrorProtocol, "invalid token")
		}
		port := uint16(0)
		if p, ok := bInt(msg.Args, "port"); ok && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		if implied, ok := bInt(msg.Args, "implied_port"); ok && implied != 0 {
			port = uint16(src.Port)
		}
		if port == 0 {
			return errResp(KRPCErrorProtocol, "announce_peer without port")
		}
		peer := TrackerPeer{IP: append(net.IP(nil), src.IP...), Port: port}
		s.mu.Lock()
		set := s.peers[infoHash]
		if set == nil {
			set = map[string]dhtPeerEntry{}
			s.peers[infoHash] = set
		}
		set[peer.String()] = dhtPeerEntry{peer: peer, seen: now}
		s.mu.Unlock()
		return EncodeKRPC(AnnouncePeerResponse(msg.TransactionID, s.ID))
	default:
		return errResp(KRPCErrorMethod, "unknown method "+msg.Query)
	}
}

// ServeDHT serves s on a UDP socket until the socket is closed.
// Returns the bound address. The caller closes the returned conn.
func ServeDHT(addr string, s *DHTServer) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			udpSrc, _ := src.(*net.UDPAddr)
			resp, err := s.HandleDatagram(append([]byte(nil), buf[:n]...), udpSrc)
			if err == nil && resp != nil {
				_, _ = conn.WriteTo(resp, src)
			}
		}
	}()
	return conn, nil
}

// DHTExchange sends one KRPC query over conn to addr and waits for
// the response with the same transaction id (other datagrams are
// skipped until the deadline).
func DHTExchange(conn net.PacketConn, addr net.Addr, query *KRPCMessage, timeout time.Duration) (*KRPCMessage, error) {
	wire, err := EncodeKRPC(query)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.WriteTo(wire, addr); err != nil {
		return nil, err
	}
	buf := make([]byte, 65536)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		resp, err := DecodeKRPC(buf[:n])
		if err != nil {
			continue
		}
		if resp.TransactionID != query.TransactionID {
			continue
		}
		if resp.Type == KRPCError {
			return resp, fmt.Errorf("bittorrent: DHT error %d: %s", resp.ErrorCode, resp.ErrorMessage)
		}
		return resp, nil
	}
}

// DHTGetPeersAndAnnounce runs the BEP 5 flow against one node:
// get_peers (collect peers + token), then announce_peer with that
// token. Returns the peers from get_peers.
func DHTGetPeersAndAnnounce(conn net.PacketConn, addr net.Addr, id, infoHash [20]byte, port uint16, timeout time.Duration) ([]TrackerPeer, error) {
	resp, err := DHTExchange(conn, addr, GetPeersQuery("gp", id, infoHash), timeout)
	if err != nil {
		return nil, err
	}
	peers, err := resp.ResponseValues()
	if err != nil {
		return nil, err
	}
	token := resp.ResponseToken()
	if token == "" {
		return peers, fmt.Errorf("bittorrent: get_peers response without token")
	}
	if _, err := DHTExchange(conn, addr,
		AnnouncePeerQuery("ap", id, infoHash, port, token, false), timeout); err != nil {
		return peers, err
	}
	return peers, nil
}

// --- Magnet URI (BEP 9) ----------------------------------------------

// MagnetLink is a parsed magnet:?xt=urn:btih:... URI.
type MagnetLink struct {
	InfoHash    [20]byte
	DisplayName string   // dn
	Trackers    []string // tr (repeated)
	ExactLength int64    // xl, -1 when absent
	Peers       []string // x.pe (repeated, host:port)
	Keywords    string   // kt
}

// ParseMagnetURI parses a magnet URI. xt=urn:btih: accepts the
// 40-char hex and 32-char base32 info-hash forms.
func ParseMagnetURI(uri string) (*MagnetLink, error) {
	return parseMagnetURI(uri)
}

// String renders the magnet URI (hex info-hash form).
func (m *MagnetLink) String() string { return buildMagnetURI(m) }

// --- ut_metadata assembly + fetch (BEP 9) ----------------------------

// MetadataAssembler collects ut_metadata pieces and verifies the
// assembled info dict against the info-hash (SHA-1).
type MetadataAssembler struct {
	InfoHash  [20]byte
	TotalSize int64 // -1 until known
	pieces    map[int64][]byte
}

// NewMetadataAssembler creates an assembler for infoHash; totalSize
// may be -1 if not yet known from the extended handshake.
func NewMetadataAssembler(infoHash [20]byte, totalSize int64) *MetadataAssembler {
	return &MetadataAssembler{InfoHash: infoHash, TotalSize: totalSize,
		pieces: map[int64][]byte{}}
}

// PieceCount returns the expected piece count, or -1 if total size
// is unknown.
func (a *MetadataAssembler) PieceCount() int64 {
	if a.TotalSize < 0 {
		return -1
	}
	return MetadataPieceCount(a.TotalSize)
}

// Missing returns the piece indices not yet received.
func (a *MetadataAssembler) Missing() []int64 {
	var out []int64
	for i := int64(0); i < a.PieceCount(); i++ {
		if _, ok := a.pieces[i]; !ok {
			out = append(out, i)
		}
	}
	return out
}

// Complete reports whether every piece has arrived.
func (a *MetadataAssembler) Complete() bool {
	return a.TotalSize >= 0 && len(a.Missing()) == 0
}

// Add records one metadata piece, validating size/consistency.
func (a *MetadataAssembler) Add(piece int64, data []byte, totalSize int64) error {
	if totalSize >= 0 {
		if a.TotalSize >= 0 && a.TotalSize != totalSize {
			return fmt.Errorf("%w: metadata total_size changed %d -> %d",
				kernel.ErrMalformed, a.TotalSize, totalSize)
		}
		a.TotalSize = totalSize
	}
	if a.TotalSize < 0 {
		return fmt.Errorf("%w: metadata piece without total_size", kernel.ErrMalformed)
	}
	if piece < 0 || piece >= a.PieceCount() {
		return fmt.Errorf("%w: metadata piece %d of %d", kernel.ErrMalformed, piece, a.PieceCount())
	}
	want := int64(MetadataPieceSize)
	if rem := a.TotalSize - piece*MetadataPieceSize; rem < want {
		want = rem
	}
	if int64(len(data)) != want {
		return fmt.Errorf("%w: metadata piece %d is %d bytes, want %d",
			kernel.ErrMalformed, piece, len(data), want)
	}
	a.pieces[piece] = append([]byte(nil), data...)
	return nil
}

// AddMessage records a decoded MetadataData message.
func (a *MetadataAssembler) AddMessage(m *MetadataMessage) error {
	if m.Type != MetadataData {
		return fmt.Errorf("%w: metadata message type %d is not data", kernel.ErrMalformed, m.Type)
	}
	return a.Add(m.Piece, m.Data, m.TotalSize)
}

// Assemble concatenates the pieces and verifies SHA-1 == info-hash.
// It errors if incomplete or the hash mismatches (bad peer data).
func (a *MetadataAssembler) Assemble() ([]byte, error) {
	if !a.Complete() {
		return nil, fmt.Errorf("bittorrent: metadata incomplete, missing %v", a.Missing())
	}
	out := make([]byte, 0, a.TotalSize)
	for i := int64(0); i < a.PieceCount(); i++ {
		out = append(out, a.pieces[i]...)
	}
	if sha1.Sum(out) != a.InfoHash {
		return nil, fmt.Errorf("bittorrent: metadata SHA-1 does not match info-hash")
	}
	return out, nil
}

// MetadataFetchOptions configures FetchMetadata.
type MetadataFetchOptions struct {
	PeerExtID  byte  // peer's ut_metadata id (from their handshake)
	LocalExtID byte  // our advertised ut_metadata id (peer replies to it)
	TotalSize  int64 // from peer's handshake metadata_size; -1 if unknown
	InfoHash   [20]byte
}

// FetchMetadata sequentially requests every metadata piece from one
// peer over rw (an established peer connection after handshakes),
// skipping keep-alives and unrelated messages, and returns the
// hash-verified info dict bytes. A reject or hash mismatch errors.
func FetchMetadata(rw io.ReadWriter, opts MetadataFetchOptions) ([]byte, error) {
	if opts.TotalSize <= 0 {
		return nil, fmt.Errorf("%w: metadata fetch needs total_size from extended handshake", kernel.ErrMalformed)
	}
	asm := NewMetadataAssembler(opts.InfoHash, opts.TotalSize)
	for piece := int64(0); piece < asm.PieceCount(); piece++ {
		req, err := EncodeMetadataMessage(opts.PeerExtID,
			&MetadataMessage{Type: MetadataRequest, Piece: piece})
		if err != nil {
			return nil, err
		}
		if _, err := rw.Write(req); err != nil {
			return nil, err
		}
		for {
			msg, err := ReadMessage(rw)
			if err != nil {
				return nil, err
			}
			if msg.KeepAlive || msg.ID != MsgExtended || len(msg.Payload) < 1 {
				continue
			}
			if msg.Payload[0] != opts.LocalExtID {
				continue // other extension / handshake
			}
			mm, err := DecodeMetadataMessage(msg.Payload[1:])
			if err != nil {
				return nil, err
			}
			if mm.Type == MetadataReject {
				return nil, fmt.Errorf("bittorrent: peer rejected metadata piece %d", mm.Piece)
			}
			if err := asm.AddMessage(mm); err != nil {
				return nil, err
			}
			break
		}
	}
	return asm.Assemble()
}
