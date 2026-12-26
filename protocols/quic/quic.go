// Package quic is a QUIC v1 (RFC 9000) + TLS 1.3 integration (RFC 9001)
// + HTTP/3 (RFC 9114) / QPACK (RFC 9204) subset, standard library only.
//
// What is implemented:
//   - Variable-length integers, long/short header parse/build, packet-number
//     encoding and truncated packet-number reconstruction.
//   - Initial secret/key derivation (HKDF-Expand-Label, RFC 9001 salt),
//     AES-128-GCM and AES-256-GCM packet protection, AES-ECB header
//     protection. ChaCha20-Poly1305 is NOT implemented (no stdlib AEAD);
//     if TLS negotiates it the connection fails with an explicit error.
//     In practice crypto/tls prefers AES-GCM when the CPU supports it,
//     and this package is normally the side choosing the suite.
//   - Frames: PADDING, PING, ACK/ACK_ECN (ranges + ECN counts),
//     RESET_STREAM, STOP_SENDING, CRYPTO, NEW_TOKEN, STREAM, MAX_DATA,
//     MAX_STREAM_DATA, MAX_STREAMS (bidi/uni), DATA_BLOCKED,
//     STREAM_DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID,
//     RETIRE_CONNECTION_ID, PATH_CHALLENGE/RESPONSE, CONNECTION_CLOSE
//     (transport + application), HANDSHAKE_DONE, DATAGRAM (RFC 9221,
//     send + receive, max_datagram_frame_size).
//   - Transport over any net.PacketConn (UDP or the in-memory Pipe):
//     crypto/tls QUIC API drives the handshake, stream reassembly with
//     offsets, flow-control enforcement both directions (connection and
//     stream credit, MAX_STREAMS), idle timeout, and ACK generation.
//   - Loss recovery and congestion control (RFC 9002 subset): RTT
//     estimation, packet- and time-threshold loss detection, PTO with
//     exponential backoff, NewReno (slow start, congestion avoidance,
//     recovery, persistent congestion), token-bucket pacing, ECN-CE
//     response. See recovery.go for the exact limits.
//   - Retry packets with stateless AEAD address-validation tokens,
//     NEW_TOKEN tokens, anti-amplification limit (3x before address
//     validation), 0-RTT via session tickets (EnableSessionEvents,
//     early-data keys, accept/reject with 1-RTT retransmission),
//     connection migration subset (PATH_CHALLENGE/RESPONSE validation,
//     CID rotation, preferred_address advertised/parsed), and 1-RTT
//     key update both directions.
//   - HTTP/3: control stream with SETTINGS, QPACK encoder/decoder
//     streams with a dynamic table (capacity 4096, blocked streams),
//     Huffman-coded strings, HEADERS/DATA frames, server GET handling,
//     client Get.
//
// v0.4.0: ChaCha20-Poly1305, stateless reset, BBR subset, ECN marking
// hook (ECNConn), migration old-path fallback, QUIC v2 subset (frame
// types not remapped; own-peer only). Honest gaps: preferred_address
// not used automatically, ECN counts zero unless conn implements
// ECNConn, crypto/tls
// issues exactly one session ticket per connection and 0-RTT acceptance
// is inferred from the absence of QUICRejectedEarlyData (the stdlib has
// no explicit accepted event), QPACK encoder never blocks the peer (it
// only references acknowledged inserts) though the decoder supports
// blocked streams, and there is no BBR/CUBIC, ACK-frequency negotiation,
// or spurious-loss undo.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
)

const Definition = `protocol quic {
  version "1" tier "native" oracle "curl --http3, quic-go, browsers"
  bearer <redacted>
  security tls13_integrated { initial_keys: hkdf_expand_label, aead: aes_128_gcm|aes_256_gcm, header_protection: aes_ecb }
  framing long_short_header_packets { varint: rfc9000, frames: padding|ping|ack|crypto|stream|max_data|max_stream_data|max_streams|data_blocked|connection_close|handshake_done|new_connection_id }
  session { initial -- CRYPTO --> handshake -- CRYPTO --> established }
  map stream.bidi -> rpc.call
  map stream.uni -> stream.message
  compliance { congestion_control: newreno_pacing_rfc9002_subset, zero_rtt: session_tickets, retry: stateless_token, migration: path_validation_subset, key_update: supported, datagram: rfc9221, chacha20poly1305: unsupported }
}`

const HTTP3Definition = `protocol http3 {
  version "3" tier "native" oracle "curl --http3, browsers"
  bearer <redacted>
  security tls13_integrated
  framing qpack_frames_over_quic_streams { control_stream: settings, request_stream: headers|data }
  compression qpack { static_table: full, dynamic_table_capacity: 4096, blocked_streams: 16, huffman: supported }
  map request.get -> rpc.call
  compliance { push: unsupported, trailers: unsupported }
}`

const quicVersion1 = 0x00000001

// initialSalt is the RFC 9001 §5.2 salt for QUIC v1.
var initialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

// --- variable-length integers (RFC 9000 §16) ---

// AppendVarint appends v in QUIC variable-length integer encoding.
func AppendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], v|(0xc0<<56))
		return append(b, tmp[:]...)
	}
}

func varintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	default:
		return 8
	}
}

// ParseVarint decodes a QUIC variable-length integer, returning the value
// and bytes consumed.
func ParseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("quic: truncated varint")
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, errors.New("quic: truncated varint")
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n, nil
}

// --- key derivation (RFC 9001 §5.1, RFC 8446 HKDF-Expand-Label) ---

func expandLabel[H hash.Hash](h func() H, secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1)
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	return hkdf.Expand(h, secret, string(info), length)
}

// initialSecrets derives the client and server Initial secrets from the
// client-chosen Destination Connection ID (RFC 9001 §5.2).
func initialSecrets(dcid []byte) (client, server []byte, err error) {
	return initialSecretsV(dcid, quicVersion1)
}
func initialSecretsV(dcid []byte, version uint32) (client, server []byte, err error) {
	salt := initialSalt
	if version == Version2 {
		salt = initialSaltV2
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, err
	}
	if client, err = expandLabel(sha256.New, initial, "client in", 32); err != nil {
		return nil, nil, err
	}
	if server, err = expandLabel(sha256.New, initial, "server in", 32); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

type packetKeys struct {
	aead    cipher.AEAD
	iv      []byte
	hp      cipher.Block // AES block for header protection (nil for ChaCha)
	hpKey   []byte
	chacha  bool
	suite   uint16
	version uint32
	secret  []byte // traffic secret, retained for key update (RFC 9001 §6)
}

// keysFromSecret derives packet protection keys from a traffic secret for
// the negotiated TLS 1.3 cipher suite. Only AES-GCM suites are supported.
func keysFromSecret(suite uint16, secret []byte) (*packetKeys, error) {
	return keysFromSecretV(suite, secret, quicVersion1)
}

func keysFromSecretV(suite uint16, secret []byte, version uint32) (*packetKeys, error) {
	prefix := "quic "
	if version == Version2 {
		prefix = "quicv2 "
	}
	var keyLen int
	var chacha bool
	var derive func(label string, length int) ([]byte, error)
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		keyLen = 16
		derive = func(label string, length int) ([]byte, error) {
			return expandLabel(sha256.New, secret, label, length)
		}
	case tls.TLS_AES_256_GCM_SHA384:
		keyLen = 32
		derive = func(label string, length int) ([]byte, error) {
			return expandLabel(sha512.New384, secret, label, length)
		}
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		keyLen = 32
		chacha = true
		derive = func(label string, length int) ([]byte, error) {
			return expandLabel(sha256.New, secret, label, length)
		}
	default:
		return nil, fmt.Errorf("quic: unsupported TLS cipher suite 0x%04x", suite)
	}
	key, err := derive(prefix+"key", keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := derive(prefix+"iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := derive(prefix+"hp", keyLen)
	if err != nil {
		return nil, err
	}
	pk := &packetKeys{iv: iv, hpKey: hpKey, chacha: chacha, suite: suite,
		version: version, secret: append([]byte(nil), secret...)}
	if chacha {
		pk.aead, err = newChaChaAEAD(key)
		return pk, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pk.aead, err = cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pk.hp, err = aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return pk, nil
}

// next derives the next generation of 1-RTT keys for a key update
// (RFC 9001 §6.1): next_secret = HKDF-Expand-Label(secret, "quic ku").
// The header-protection key does not change across key updates.
func (k *packetKeys) next() (*packetKeys, error) {
	var hashLen int
	var expand func(label string, length int) ([]byte, error)
	switch k.suite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_CHACHA20_POLY1305_SHA256:
		hashLen = 32
		expand = func(label string, length int) ([]byte, error) {
			return expandLabel(sha256.New, k.secret, label, length)
		}
	case tls.TLS_AES_256_GCM_SHA384:
		hashLen = 48
		expand = func(label string, length int) ([]byte, error) {
			return expandLabel(sha512.New384, k.secret, label, length)
		}
	default:
		return nil, fmt.Errorf("quic: key update with unsupported suite 0x%04x", k.suite)
	}
	kuLabel := "quic ku"
	if k.version == Version2 {
		kuLabel = "quicv2 ku"
	}
	nextSecret, err := expand(kuLabel, hashLen)
	if err != nil {
		return nil, err
	}
	nk, err := keysFromSecretV(k.suite, nextSecret, k.version)
	if err != nil {
		return nil, err
	}
	nk.hp = k.hp // header protection key is unchanged by key update
	nk.hpKey = k.hpKey
	return nk, nil
}

// initialKeys returns client-write/server-write Initial packet keys.
func initialKeys(dcid []byte) (client, server *packetKeys, err error) {
	return initialKeysV(dcid, quicVersion1)
}
func initialKeysV(dcid []byte, version uint32) (client, server *packetKeys, err error) {
	cs, ss, err := initialSecretsV(dcid, version)
	if err != nil {
		return nil, nil, err
	}
	if client, err = keysFromSecretV(tls.TLS_AES_128_GCM_SHA256, cs, version); err != nil {
		return nil, nil, err
	}
	if server, err = keysFromSecretV(tls.TLS_AES_128_GCM_SHA256, ss, version); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

// --- packet headers and protection (RFC 9000 §17, RFC 9001 §5) ---

const (
	pktInitial   = 0
	pktZeroRTT   = 1
	pktHandshake = 2
	pktRetry     = 3
)

type packetHeader struct {
	long     bool
	typ      int // long-header packet type
	version  uint32
	dcid     []byte
	scid     []byte
	token    []byte
	pnOffset int
	length   int // long header: pn + payload + tag length; 0 for short
}

// parseHeader parses the unprotected part of a packet header. The first
// byte's packet-number-length bits are still header-protected, so pnLen is
// only known after unprotectHeader. shortDCIDLen is the length of our own
// connection ID, which is how a short header's DCID length is known.
func parseHeader(data []byte, shortDCIDLen int) (*packetHeader, error) {
	if len(data) == 0 {
		return nil, errors.New("quic: empty packet")
	}
	h := &packetHeader{long: data[0]&0x80 != 0}
	if !h.long {
		if len(data) < 1+shortDCIDLen {
			return nil, errors.New("quic: truncated short header")
		}
		h.dcid = data[1 : 1+shortDCIDLen]
		h.pnOffset = 1 + shortDCIDLen
		return h, nil
	}
	if len(data) < 7 {
		return nil, errors.New("quic: truncated long header")
	}
	h.typ = int(data[0]>>4) & 0x03
	h.version = binary.BigEndian.Uint32(data[1:5])
	if h.version == Version2 {
		// RFC 9369 long-header types: Retry=0, Initial=1, 0-RTT=2, Handshake=3.
		h.typ = [...]int{pktRetry, pktInitial, pktZeroRTT, pktHandshake}[h.typ]
	}
	off := 5
	dlen := int(data[off])
	off++
	if len(data) < off+dlen+1 {
		return nil, errors.New("quic: truncated long header dcid")
	}
	h.dcid = data[off : off+dlen]
	off += dlen
	slen := int(data[off])
	off++
	if len(data) < off+slen {
		return nil, errors.New("quic: truncated long header scid")
	}
	h.scid = data[off : off+slen]
	off += slen
	if h.version == 0 {
		// Version Negotiation: rest is supported versions.
		h.pnOffset = off
		return h, nil
	}
	if h.typ == pktRetry {
		h.pnOffset = off // token + integrity tag follow
		return h, nil
	}
	if h.typ == pktInitial {
		tlen, n, err := ParseVarint(data[off:])
		if err != nil {
			return nil, err
		}
		off += n
		if uint64(len(data)-off) < tlen {
			return nil, errors.New("quic: truncated initial token")
		}
		h.token = data[off : off+int(tlen)]
		off += int(tlen)
	}
	length, n, err := ParseVarint(data[off:])
	if err != nil {
		return nil, err
	}
	off += n
	h.length = int(length)
	h.pnOffset = off
	if h.length < 0 || off+h.length > len(data) {
		return nil, errors.New("quic: packet length exceeds datagram")
	}
	return h, nil
}

func pnLenFor(pn uint64) int {
	if pn < 1<<16 {
		return 2
	}
	return 4
}

// decodePacketNumber reconstructs a full packet number from its truncated
// encoding (RFC 9000 Appendix A).
func decodePacketNumber(largest, truncated uint64, pnLen int) uint64 {
	// RFC 9000 Appendix A, in signed arithmetic so expected-half does
	// not underflow when largest is 0.
	expected := int64(largest) + 1
	window := int64(1) << (8 * pnLen)
	half := window / 2
	mask := window - 1
	candidate := (expected &^ mask) | int64(truncated)
	if candidate <= expected-half && candidate < (1<<62)-window {
		return uint64(candidate + window)
	}
	if candidate > expected+half && candidate >= window {
		return uint64(candidate - window)
	}
	return uint64(candidate)
}

func headerMask(keys *packetKeys, sample []byte) [5]byte {
	if keys.chacha {
		counter := binary.LittleEndian.Uint32(sample[0:4])
		block := chachaBlock(keys.hpKey, counter, sample[4:16])
		var mask [5]byte
		copy(mask[:], block[:5])
		return mask
	}
	var out [16]byte
	keys.hp.Encrypt(out[:], sample)
	var mask [5]byte
	copy(mask[:], out[:5])
	return mask
}

// protectPacket builds and protects one packet. For long headers typ is
// pktInitial/pktHandshake and token applies to Initial; for short headers
// long=false. payload is the frame bytes (already padded by the caller if
// needed so the header-protection sample exists).
func protectPacket(keys *packetKeys, long bool, typ int, dcid, scid, token []byte, pn uint64, payload []byte) []byte {
	return protectPacketPhase(keys, long, typ, dcid, scid, token, pn, payload, false)
}

// protectPacketPhase is protectPacket with an explicit 1-RTT key phase
// bit (short headers only; RFC 9001 §6).
func protectPacketPhase(keys *packetKeys, long bool, typ int, dcid, scid, token []byte, pn uint64, payload []byte, keyPhase bool) []byte {
	pnLen := pnLenFor(pn)
	// Ensure the 16-byte HP sample (starting 4 bytes after pn start) exists:
	// ciphertext is payload+16 tag; need (4-pnLen)+16 <= len(payload)+16.
	for len(payload) < 4-pnLen+4 {
		payload = append(payload, 0) // PADDING frame
	}
	var hdr []byte
	if long {
		wireTyp := typ
		version := keys.version
		if version == 0 {
			version = quicVersion1
		}
		if version == Version2 {
			wireTyp = [...]int{1, 2, 3, 0}[typ]
		}
		hdr = append(hdr, 0xc0|byte(wireTyp)<<4|byte(pnLen-1))
		var v [4]byte
		binary.BigEndian.PutUint32(v[:], version)
		hdr = append(hdr, v[:]...)
		hdr = append(hdr, byte(len(dcid)))
		hdr = append(hdr, dcid...)
		hdr = append(hdr, byte(len(scid)))
		hdr = append(hdr, scid...)
		if typ == pktInitial {
			hdr = AppendVarint(hdr, uint64(len(token)))
			hdr = append(hdr, token...)
		}
		hdr = AppendVarint(hdr, uint64(pnLen+len(payload)+keys.aead.Overhead()))
	} else {
		first := byte(0x40 | byte(pnLen-1))
		if keyPhase {
			first |= 0x04
		}
		hdr = append(hdr, first)
		hdr = append(hdr, dcid...)
	}
	pnOffset := len(hdr)
	for i := pnLen - 1; i >= 0; i-- {
		hdr = append(hdr, byte(pn>>(8*i)))
	}
	nonce := make([]byte, len(keys.iv))
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	ciphertext := keys.aead.Seal(nil, nonce, payload, hdr)
	sample := ciphertext[4-pnLen : 4-pnLen+16]
	mask := headerMask(keys, sample)
	if long {
		hdr[0] ^= mask[0] & 0x0f
	} else {
		hdr[0] ^= mask[0] & 0x1f
	}
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
	}
	return append(hdr, ciphertext...)
}

// unprotectPacket removes header and packet protection from the first
// packet in data, returning its header, full packet number, plaintext
// payload, and total bytes consumed (for coalesced packets).
func unprotectPacket(keys *packetKeys, data []byte, shortDCIDLen int, largestRecv uint64, haveLargest bool) (*packetHeader, uint64, []byte, int, error) {
	h, pn, payload, consumed, _, err := unprotectPacketPhase(keys, data, shortDCIDLen, largestRecv, haveLargest)
	return h, pn, payload, consumed, err
}

// unprotectPacketPhase additionally returns the short-header key phase
// bit (false for long headers). Note the phase bit is only readable
// after header protection removal, which needs the right hp key; all
// key generations share one hp key, so this works for any generation.
func unprotectPacketPhase(keys *packetKeys, data []byte, shortDCIDLen int, largestRecv uint64, haveLargest bool) (*packetHeader, uint64, []byte, int, bool, error) {
	h, err := parseHeader(data, shortDCIDLen)
	if err != nil {
		return nil, 0, nil, 0, false, err
	}
	total := len(data)
	if h.long {
		total = h.pnOffset + h.length
	}
	if total < h.pnOffset+4+16 {
		return nil, 0, nil, 0, false, errors.New("quic: packet too short for header protection sample")
	}
	sample := data[h.pnOffset+4 : h.pnOffset+4+16]
	mask := headerMask(keys, sample)
	// Work on a copy of the header so the caller's datagram is untouched.
	hdr := make([]byte, total)
	copy(hdr, data[:total])
	if h.long {
		hdr[0] ^= mask[0] & 0x0f
	} else {
		hdr[0] ^= mask[0] & 0x1f
	}
	pnLen := int(hdr[0]&0x03) + 1
	if h.pnOffset+pnLen > total {
		return nil, 0, nil, 0, false, errors.New("quic: truncated packet number")
	}
	var truncated uint64
	for i := 0; i < pnLen; i++ {
		hdr[h.pnOffset+i] ^= mask[1+i]
		truncated = truncated<<8 | uint64(hdr[h.pnOffset+i])
	}
	largest := uint64(0)
	if haveLargest {
		largest = largestRecv
	}
	pn := decodePacketNumber(largest, truncated, pnLen)
	nonce := make([]byte, len(keys.iv))
	copy(nonce, keys.iv)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	aad := hdr[:h.pnOffset+pnLen]
	payload, err := keys.aead.Open(nil, nonce, hdr[h.pnOffset+pnLen:], aad)
	if err != nil {
		return nil, 0, nil, 0, false, fmt.Errorf("quic: packet decryption failed: %w", err)
	}
	return h, pn, payload, total, !h.long && hdr[0]&0x04 != 0, nil
}

// --- frames (RFC 9000 §19) ---

const (
	framePadding           = 0x00
	framePing              = 0x01
	frameAck               = 0x02
	frameAckECN            = 0x03
	frameResetStream       = 0x04
	frameStopSending       = 0x05
	frameCrypto            = 0x06
	frameNewToken          = 0x07
	frameStreamBase        = 0x08 // 0x08-0x0f
	frameMaxData           = 0x10
	frameMaxStreamData     = 0x11
	frameMaxStreamsBidi    = 0x12
	frameMaxStreamsUni     = 0x13
	frameDataBlocked       = 0x14
	frameStreamDataBlocked = 0x15
	frameStreamsBlockedBi  = 0x16
	frameStreamsBlockedUni = 0x17
	frameNewConnectionID   = 0x18
	frameRetireConnID      = 0x19
	framePathChallenge     = 0x1a
	framePathResponse      = 0x1b
	frameConnCloseTransp   = 0x1c
	frameConnCloseApp      = 0x1d
	frameHandshakeDone     = 0x1e
	frameDatagram          = 0x30
	frameDatagramLen       = 0x31
)

type frame struct {
	typ       uint64
	streamID  uint64
	offset    uint64
	data      []byte
	fin       bool
	max       uint64 // MAX_*/BLOCKED value
	errorCode uint64
	frameType uint64 // CONNECTION_CLOSE transport: offending frame type
	reason    string
	seq       uint64 // NEW_CONNECTION_ID / RETIRE_CONNECTION_ID
	retire    uint64
	connID    []byte
	token     []byte // NEW_TOKEN token or NEW_CONNECTION_ID reset token
	// ACK
	ackDelay  uint64
	ackRanges [][2]uint64 // inclusive [low, high], descending by high
	ecn0      uint64      // ACK_ECN counts (RFC 9000 §19.3.2)
	ecn1      uint64
	ecnCE     uint64
}

func (f *frame) ackEliciting() bool {
	switch f.typ {
	case framePadding, frameAck, frameAckECN, frameConnCloseTransp, frameConnCloseApp:
		return false
	}
	return true
}

func encodeFrame(b []byte, f *frame) []byte {
	switch {
	case f.typ == framePadding, f.typ == framePing, f.typ == frameHandshakeDone:
		return AppendVarint(b, f.typ)
	case f.typ == frameAck || f.typ == frameAckECN:
		b = AppendVarint(b, f.typ)
		if len(f.ackRanges) == 0 {
			b = AppendVarint(b, 0)
			b = AppendVarint(b, f.ackDelay)
			b = AppendVarint(b, 0)
			b = AppendVarint(b, 0)
		} else {
			b = AppendVarint(b, f.ackRanges[0][1]) // largest
			b = AppendVarint(b, f.ackDelay)
			b = AppendVarint(b, uint64(len(f.ackRanges)-1))
			b = AppendVarint(b, f.ackRanges[0][1]-f.ackRanges[0][0])
			for i := 1; i < len(f.ackRanges); i++ {
				gap := f.ackRanges[i-1][0] - f.ackRanges[i][1] - 2
				b = AppendVarint(b, gap)
				b = AppendVarint(b, f.ackRanges[i][1]-f.ackRanges[i][0])
			}
		}
		if f.typ == frameAckECN {
			b = AppendVarint(b, f.ecn0)
			b = AppendVarint(b, f.ecn1)
			b = AppendVarint(b, f.ecnCE)
		}
		return b
	case f.typ == frameCrypto:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.offset)
		b = AppendVarint(b, uint64(len(f.data)))
		return append(b, f.data...)
	case f.typ >= frameStreamBase && f.typ <= 0x0f:
		t := uint64(frameStreamBase) | 0x04 | 0x02 // OFF + LEN always
		if f.fin {
			t |= 0x01
		}
		b = AppendVarint(b, t)
		b = AppendVarint(b, f.streamID)
		b = AppendVarint(b, f.offset)
		b = AppendVarint(b, uint64(len(f.data)))
		return append(b, f.data...)
	case f.typ == frameMaxData || f.typ == frameMaxStreamsBidi || f.typ == frameMaxStreamsUni ||
		f.typ == frameDataBlocked || f.typ == frameStreamsBlockedBi || f.typ == frameStreamsBlockedUni:
		b = AppendVarint(b, f.typ)
		return AppendVarint(b, f.max)
	case f.typ == frameMaxStreamData || f.typ == frameStreamDataBlocked:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.streamID)
		return AppendVarint(b, f.max)
	case f.typ == frameResetStream:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.streamID)
		b = AppendVarint(b, f.errorCode)
		return AppendVarint(b, f.max) // final size
	case f.typ == frameStopSending:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.streamID)
		return AppendVarint(b, f.errorCode)
	case f.typ == frameNewToken:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, uint64(len(f.token)))
		return append(b, f.token...)
	case f.typ == frameNewConnectionID:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.seq)
		b = AppendVarint(b, f.retire)
		b = append(b, byte(len(f.connID)))
		b = append(b, f.connID...)
		return append(b, f.token...) // 16-byte stateless reset token
	case f.typ == frameRetireConnID:
		b = AppendVarint(b, f.typ)
		return AppendVarint(b, f.seq)
	case f.typ == framePathChallenge || f.typ == framePathResponse:
		b = AppendVarint(b, f.typ)
		return append(b, f.data...) // 8 bytes
	case f.typ == frameConnCloseTransp || f.typ == frameConnCloseApp:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, f.errorCode)
		if f.typ == frameConnCloseTransp {
			b = AppendVarint(b, f.frameType)
		}
		b = AppendVarint(b, uint64(len(f.reason)))
		return append(b, f.reason...)
	case f.typ == frameDatagramLen:
		b = AppendVarint(b, f.typ)
		b = AppendVarint(b, uint64(len(f.data)))
		return append(b, f.data...)
	case f.typ == frameDatagram:
		b = AppendVarint(b, f.typ)
		return append(b, f.data...)
	}
	return b
}

type frameReader struct {
	b   []byte
	off int
	err error
}

func (r *frameReader) varint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n, err := ParseVarint(r.b[r.off:])
	if err != nil {
		r.err = err
		return 0
	}
	r.off += n
	return v
}

func (r *frameReader) bytes(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)-r.off) {
		r.err = errors.New("quic: truncated frame")
		return nil
	}
	out := r.b[r.off : r.off+int(n)]
	r.off += int(n)
	return out
}

func decodeFrames(payload []byte) ([]*frame, error) {
	var frames []*frame
	r := &frameReader{b: payload}
	for r.off < len(payload) {
		f := &frame{typ: r.varint()}
		if r.err != nil {
			return nil, r.err
		}
		switch {
		case f.typ == framePadding || f.typ == framePing || f.typ == frameHandshakeDone:
		case f.typ == frameAck || f.typ == frameAckECN:
			largest := r.varint()
			f.ackDelay = r.varint()
			count := r.varint()
			if count > 10000 {
				return nil, errors.New("quic: ack range count too large")
			}
			first := r.varint()
			if first > largest {
				return nil, errors.New("quic: ack first range exceeds largest")
			}
			f.ackRanges = append(f.ackRanges, [2]uint64{largest - first, largest})
			low := largest - first
			for i := uint64(0); i < count; i++ {
				gap := r.varint()
				length := r.varint()
				if gap+2 > low {
					return nil, errors.New("quic: ack gap underflow")
				}
				high := low - gap - 2
				if length > high {
					return nil, errors.New("quic: ack range underflow")
				}
				f.ackRanges = append(f.ackRanges, [2]uint64{high - length, high})
				low = high - length
			}
			if f.typ == frameAckECN {
				f.ecn0 = r.varint()
				f.ecn1 = r.varint()
				f.ecnCE = r.varint()
			}
		case f.typ == frameCrypto:
			f.offset = r.varint()
			f.data = r.bytes(r.varint())
		case f.typ >= frameStreamBase && f.typ <= 0x0f:
			f.fin = f.typ&0x01 != 0
			f.streamID = r.varint()
			if f.typ&0x04 != 0 {
				f.offset = r.varint()
			}
			if f.typ&0x02 != 0 {
				f.data = r.bytes(r.varint())
			} else {
				f.data = r.bytes(uint64(len(payload) - r.off))
			}
			f.typ = frameStreamBase
		case f.typ == frameMaxData || f.typ == frameMaxStreamsBidi || f.typ == frameMaxStreamsUni ||
			f.typ == frameDataBlocked || f.typ == frameStreamsBlockedBi || f.typ == frameStreamsBlockedUni:
			f.max = r.varint()
		case f.typ == frameMaxStreamData || f.typ == frameStreamDataBlocked:
			f.streamID = r.varint()
			f.max = r.varint()
		case f.typ == frameResetStream:
			f.streamID = r.varint()
			f.errorCode = r.varint()
			f.max = r.varint()
		case f.typ == frameStopSending:
			f.streamID = r.varint()
			f.errorCode = r.varint()
		case f.typ == frameNewToken:
			f.token = r.bytes(r.varint())
		case f.typ == frameNewConnectionID:
			f.seq = r.varint()
			f.retire = r.varint()
			if r.off >= len(payload) {
				return nil, errors.New("quic: truncated new_connection_id")
			}
			clen := uint64(payload[r.off])
			r.off++
			f.connID = r.bytes(clen)
			f.token = r.bytes(16)
		case f.typ == frameRetireConnID:
			f.seq = r.varint()
		case f.typ == framePathChallenge || f.typ == framePathResponse:
			f.data = r.bytes(8)
		case f.typ == frameConnCloseTransp || f.typ == frameConnCloseApp:
			f.errorCode = r.varint()
			if f.typ == frameConnCloseTransp {
				f.frameType = r.varint()
			}
			f.reason = string(r.bytes(r.varint()))
		case f.typ == frameDatagramLen:
			f.data = r.bytes(r.varint())
		case f.typ == frameDatagram:
			f.data = r.bytes(uint64(len(payload) - r.off))
		default:
			return nil, fmt.Errorf("quic: unknown frame type 0x%x", f.typ)
		}
		if r.err != nil {
			return nil, r.err
		}
		frames = append(frames, f)
	}
	return frames, nil
}

// ackRangesFromSet builds descending inclusive ranges from received PNs.
func ackRangesFromSet(set map[uint64]bool) [][2]uint64 {
	if len(set) == 0 {
		return nil
	}
	var largest uint64
	for pn := range set {
		if pn > largest {
			largest = pn
		}
	}
	var ranges [][2]uint64
	high := largest
	for {
		low := high
		for low > 0 && set[low-1] {
			low--
		}
		ranges = append(ranges, [2]uint64{low, high})
		if low == 0 {
			break
		}
		// find next received below low
		next := low - 1
		for next > 0 && !set[next] {
			next--
		}
		if !set[next] {
			break
		}
		high = next
	}
	return ranges
}
