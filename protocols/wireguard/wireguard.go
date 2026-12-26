// Package wireguard implements the WireGuard protocol (Noise
// IKpsk2_25519_ChaChaPoly_BLAKE2s): handshake initiation/response,
// cookie replies under load, transport data with a 2048-bit replay
// window, and a multi-peer Device with UDP (or any PacketConn)
// transport, endpoint roaming and DNS re-resolution, allowed-IPs
// cryptokey routing, rekey/keepalive timers with previous-keypair
// grace, handshake rate limiting, a TUN abstraction (in-memory pair
// for tests, Linux /dev/net/tun), Linux SO_MARK fwmark and
// NETLINK_ROUTE interface configuration, and a wg-quick config
// file parser/renderer (hooks recorded, executed only on opt-in).
// ChaCha20-Poly1305 (constant-time 26-bit limb Poly1305),
// XChaCha20-Poly1305 and BLAKE2s are implemented from scratch in
// crypto.go (Go stdlib has neither chacha20 nor blake2s); X25519 uses
// crypto/ecdh. Conn is the single-peer packet-layer state machine;
// Device is the concurrent multi-peer layer built on it.
package wireguard

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const Definition = `protocol wireguard {
  version "1" tier "C" oracle "wireguard-go/kernel (not run: wg absent)"
  bearer udp
  security noise_ikpsk2_25519_chachapoly_blake2s
  framing message { type: u32le, sender: u32le, receiver: u32le, counter: u64le }
  session { idle -- HandshakeInitiation --> awaiting_response -- HandshakeResponse --> established }
  map TransportData -> tunnel.packet(plaintext)
  compliance { replay_window: 2048, mac1: required, cookie_under_load: supported, unknown_fields: reject }
}`

// Message types.
const (
	MessageInitiation = 1
	MessageResponse   = 2
	MessageCookie     = 3
	MessageTransport  = 4
)

// Wire sizes.
const (
	InitiationSize    = 148
	ResponseSize      = 92
	CookieSize        = 64
	TransportOverhead = 16 + 16 // header + AEAD tag
)

// Rekey / rejection limits from the WireGuard specification.
const (
	RekeyAfterMessages  = uint64(1) << 60
	RejectAfterMessages = ^uint64(0) - (1 << 13) - 1
	RekeyAfterTime      = 120 * time.Second
	RejectAfterTime     = 180 * time.Second
	RekeyAttemptTime    = 90 * time.Second
	RekeyTimeout        = 5 * time.Second
	KeepaliveTimeout    = 10 * time.Second
)

const (
	construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	labelMAC1    = "mac1----"
	labelCookie  = "cookie--"
)

// KeyPair is an X25519 static key pair.
type KeyPair struct {
	Private [32]byte
	Public  [32]byte
}

// GenerateKeyPair creates a fresh X25519 key pair.
func GenerateKeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	var kp KeyPair
	copy(kp.Private[:], priv.Bytes())
	copy(kp.Public[:], priv.PublicKey().Bytes())
	return kp, nil
}

// KeyPairFromPrivate derives the public key for a private key.
func KeyPairFromPrivate(private [32]byte) (KeyPair, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return KeyPair{}, err
	}
	kp := KeyPair{Private: private}
	copy(kp.Public[:], priv.PublicKey().Bytes())
	return kp, nil
}

func dh(private, public [32]byte) ([]byte, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(public[:])
	if err != nil {
		return nil, err
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err // includes low-order public keys
	}
	if len(secret) != 32 {
		return nil, errors.New("wireguard: bad DH output")
	}
	return secret, nil
}

// Config configures one peer session.
type Config struct {
	Local     KeyPair
	RemotePub [32]byte // required for initiator; learned from initiation for responder if zero-check via AllowedRemote
	// AllowedRemote, if non-zero, restricts which static key a
	// responder accepts initiations from.
	AllowedRemote [32]byte
	PresharedKey  [32]byte // zero = no PSK (still mixed, per spec)
	// CookieSecret enables cookie issuance on the responder: when set
	// and RequireCookie is true, Respond returns a cookie reply until
	// the initiator presents a valid mac2.
	CookieSecret  [32]byte
	RequireCookie bool
	// Now overrides the clock (tests). Defaults to time.Now.
	Now func() time.Time
}

// Conn is one WireGuard peer session state machine. Not safe for
// concurrent use; serialize calls per peer.
type Conn struct {
	cfg Config

	// handshake state
	ck, hash      [32]byte
	localEph      KeyPair
	remoteEphPub  [32]byte
	remoteStatic  [32]byte
	localIndex    uint32
	remoteIndex   uint32
	lastTimestamp [12]byte
	cookie        *[16]byte // cookie received from responder
	lastMAC1      [16]byte  // mac1 of last initiation we sent (cookie AD)
	initiator     bool
	pending       bool // initiation sent / consumed, awaiting completion

	// transport state
	sendKey, recvKey [32]byte
	sendCounter      uint64
	replay           replayWindow
	establishedAt    time.Time
	established      bool
}

func NewConn(cfg Config) *Conn {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Conn{cfg: cfg}
}

func (c *Conn) now() time.Time { return c.cfg.Now() }

// Established reports whether transport keys are installed.
func (c *Conn) Established() bool { return c.established }

// RemoteStatic returns the peer static public key (learned or configured).
func (c *Conn) RemoteStatic() [32]byte { return c.remoteStatic }

// LocalIndex / RemoteIndex expose session indices for demultiplexing.
func (c *Conn) LocalIndex() uint32  { return c.localIndex }
func (c *Conn) RemoteIndex() uint32 { return c.remoteIndex }

func randIndex() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	idx := binary.LittleEndian.Uint32(b[:])
	if idx == 0 {
		idx = 1
	}
	return idx, nil
}

func (c *Conn) initHandshake(remoteStaticPub [32]byte) {
	c.ck = Hash([]byte(construction))
	c.hash = Hash(c.ck[:], []byte(identifier))
	c.hash = Hash(c.hash[:], remoteStaticPub[:])
}

func aeadZeroNonce(key [32]byte, plaintext, ad []byte) []byte {
	var nonce [12]byte
	return ChaCha20Poly1305Seal(key, nonce, plaintext, ad)
}
func aeadZeroNonceOpen(key [32]byte, ciphertext, ad []byte) ([]byte, error) {
	var nonce [12]byte
	return ChaCha20Poly1305Open(key, nonce, ciphertext, ad)
}

func tai64n(t time.Time) [12]byte {
	var out [12]byte
	sec := uint64(t.Unix()) + 4611686018427387914 // 2^62 + 10 (TAI offset approx)
	binary.BigEndian.PutUint64(out[:8], sec)
	binary.BigEndian.PutUint32(out[8:], uint32(t.Nanosecond()))
	return out
}

func mac1Key(remoteStaticPub [32]byte) [32]byte {
	return Hash([]byte(labelMAC1), remoteStaticPub[:])
}

func macWithCookie(cookie [16]byte, data []byte) [16]byte {
	var out [16]byte
	copy(out[:], BLAKE2s(16, cookie[:], data))
	return out
}

func verifyMAC1(msg []byte, macOffset int, localStaticPub [32]byte) bool {
	want := Mac(mac1Key(localStaticPub), msg[:macOffset])
	return subtle.ConstantTimeCompare(msg[macOffset:macOffset+16], want[:]) == 1
}

// Initiate builds a HandshakeInitiation (148 bytes) as initiator.
func (c *Conn) Initiate() ([]byte, error) {
	if c.cfg.RemotePub == ([32]byte{}) {
		return nil, errors.New("wireguard: RemotePub required to initiate")
	}
	eph, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	idx, err := randIndex()
	if err != nil {
		return nil, err
	}
	c.initiator, c.pending, c.established = true, true, false
	c.localEph, c.localIndex = eph, idx
	c.remoteStatic = c.cfg.RemotePub
	c.initHandshake(c.cfg.RemotePub)

	msg := make([]byte, InitiationSize)
	binary.LittleEndian.PutUint32(msg[0:], MessageInitiation)
	binary.LittleEndian.PutUint32(msg[4:], idx)
	copy(msg[8:40], eph.Public[:])
	c.hash = Hash(c.hash[:], eph.Public[:])
	outs := hkdfBLAKE2s(c.ck, eph.Public[:], 2)
	c.ck = outs[0]
	encStatic := aeadZeroNonce(outs[1], c.cfg.Local.Public[:], c.hash[:])
	copy(msg[40:88], encStatic)
	c.hash = Hash(c.hash[:], encStatic)
	shared, err := dh(eph.Private, c.cfg.RemotePub)
	if err != nil {
		return nil, err
	}
	outs = hkdfBLAKE2s(c.ck, shared, 2)
	c.ck = outs[0]
	ts := tai64n(c.now())
	encTS := aeadZeroNonce(outs[1], ts[:], c.hash[:])
	copy(msg[88:116], encTS)
	c.hash = Hash(c.hash[:], encTS)
	c.addMACsFixed(msg, 116, c.cfg.RemotePub)
	copy(c.lastMAC1[:], msg[116:132])
	return msg, nil
}

func (c *Conn) addMACsFixed(msg []byte, macOffset int, remoteStaticPub [32]byte) {
	m1 := Mac(mac1Key(remoteStaticPub), msg[:macOffset])
	copy(msg[macOffset:], m1[:])
	if c.cookie != nil {
		m2 := macWithCookie(*c.cookie, msg[:macOffset+16])
		copy(msg[macOffset+16:], m2[:])
	} else {
		for i := macOffset + 16; i < macOffset+32; i++ {
			msg[i] = 0
		}
	}
}

// CookieFor derives the cookie a responder issues for a source
// address (any stable byte string, e.g. "ip:port"): Mac(secret, addr).
// Exported so callers/tests can predict it; in production the secret
// rotates every ~2 minutes (caller's job).
func CookieFor(secret [32]byte, sourceAddr []byte) [16]byte {
	return Mac(secret, sourceAddr)
}

// Respond consumes a HandshakeInitiation and returns either a
// HandshakeResponse (92 bytes) or, when RequireCookie is set and mac2
// is absent/invalid, a CookieReply (64 bytes). sourceAddr identifies
// the initiator for cookie derivation (e.g. UDP source "ip:port").
func (c *Conn) Respond(msg []byte, sourceAddr []byte) ([]byte, error) {
	if len(msg) != InitiationSize || binary.LittleEndian.Uint32(msg) != MessageInitiation {
		return nil, fmt.Errorf("wireguard: bad initiation size/type")
	}
	if !verifyMAC1(msg, 116, c.cfg.Local.Public) {
		return nil, errors.New("wireguard: mac1 verification failed")
	}
	if c.cfg.RequireCookie {
		cookie := CookieFor(c.cfg.CookieSecret, sourceAddr)
		want := macWithCookie(cookie, msg[:132])
		if subtle.ConstantTimeCompare(msg[132:148], want[:]) != 1 {
			return c.cookieReply(msg, cookie)
		}
	}
	c.initiator = false
	c.initHandshake(c.cfg.Local.Public)
	var ephPub [32]byte
	copy(ephPub[:], msg[8:40])
	c.hash = Hash(c.hash[:], ephPub[:])
	outs := hkdfBLAKE2s(c.ck, ephPub[:], 2)
	c.ck = outs[0]
	staticPlain, err := aeadZeroNonceOpen(outs[1], msg[40:88], c.hash[:])
	if err != nil {
		return nil, fmt.Errorf("wireguard: decrypt static: %w", err)
	}
	copy(c.remoteStatic[:], staticPlain)
	if c.cfg.AllowedRemote != ([32]byte{}) && c.cfg.AllowedRemote != c.remoteStatic {
		return nil, errors.New("wireguard: initiator static key not allowed")
	}
	c.hash = Hash(c.hash[:], msg[40:88])
	shared, err := dh(c.cfg.Local.Private, ephPub)
	if err != nil {
		return nil, err
	}
	outs = hkdfBLAKE2s(c.ck, shared, 2)
	c.ck = outs[0]
	tsPlain, err := aeadZeroNonceOpen(outs[1], msg[88:116], c.hash[:])
	if err != nil {
		return nil, fmt.Errorf("wireguard: decrypt timestamp: %w", err)
	}
	var ts [12]byte
	copy(ts[:], tsPlain)
	if bytes.Compare(ts[:], c.lastTimestamp[:]) <= 0 && c.lastTimestamp != ([12]byte{}) {
		return nil, errors.New("wireguard: timestamp replay")
	}
	c.lastTimestamp = ts
	c.hash = Hash(c.hash[:], msg[88:116])
	c.remoteEphPub = ephPub
	c.remoteIndex = binary.LittleEndian.Uint32(msg[4:])

	// Build response.
	eph, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	idx, err := randIndex()
	if err != nil {
		return nil, err
	}
	c.localEph, c.localIndex = eph, idx
	resp := make([]byte, ResponseSize)
	binary.LittleEndian.PutUint32(resp[0:], MessageResponse)
	binary.LittleEndian.PutUint32(resp[4:], idx)
	binary.LittleEndian.PutUint32(resp[8:], c.remoteIndex)
	copy(resp[12:44], eph.Public[:])
	c.hash = Hash(c.hash[:], eph.Public[:])
	c.ck = hkdfBLAKE2s(c.ck, eph.Public[:], 1)[0]
	shared, err = dh(eph.Private, c.remoteEphPub)
	if err != nil {
		return nil, err
	}
	c.ck = hkdfBLAKE2s(c.ck, shared, 1)[0]
	shared, err = dh(eph.Private, c.remoteStatic)
	if err != nil {
		return nil, err
	}
	c.ck = hkdfBLAKE2s(c.ck, shared, 1)[0]
	outs3 := hkdfBLAKE2s(c.ck, c.cfg.PresharedKey[:], 3)
	c.ck = outs3[0]
	c.hash = Hash(c.hash[:], outs3[1][:])
	encEmpty := aeadZeroNonce(outs3[2], nil, c.hash[:])
	copy(resp[44:60], encEmpty)
	c.hash = Hash(c.hash[:], encEmpty)
	// Responder: (ck, receiving, sending)
	keys := hkdfBLAKE2s(c.ck, nil, 3)
	c.ck, c.recvKey, c.sendKey = keys[0], keys[1], keys[2]
	c.addMACsFixed(resp, 60, c.remoteStatic)
	c.finishEstablish()
	return resp, nil
}

func (c *Conn) cookieReply(initiation []byte, cookie [16]byte) ([]byte, error) {
	return makeCookieReply(c.cfg.Local.Public, initiation, cookie)
}

// makeCookieReply builds a CookieReply for an initiation without
// touching any session state (the Device issues these under load
// before identifying the peer).
func makeCookieReply(localPub [32]byte, initiation []byte, cookie [16]byte) ([]byte, error) {
	msg := make([]byte, CookieSize)
	binary.LittleEndian.PutUint32(msg[0:], MessageCookie)
	copy(msg[4:8], initiation[4:8]) // receiver = initiator index
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	copy(msg[8:32], nonce[:])
	key := Hash([]byte(labelCookie), localPub[:])
	enc := XChaCha20Poly1305Seal(key, nonce, cookie[:], initiation[116:132]) // AD = mac1
	copy(msg[32:64], enc)
	return msg, nil
}

// ConsumeCookieReply decrypts a cookie reply (initiator side) and
// stores the cookie so the next Initiate() carries a valid mac2.
func (c *Conn) ConsumeCookieReply(msg []byte) error {
	if len(msg) != CookieSize || binary.LittleEndian.Uint32(msg) != MessageCookie {
		return errors.New("wireguard: bad cookie reply")
	}
	if binary.LittleEndian.Uint32(msg[4:]) != c.localIndex {
		return errors.New("wireguard: cookie reply for other index")
	}
	var nonce [24]byte
	copy(nonce[:], msg[8:32])
	key := Hash([]byte(labelCookie), c.cfg.RemotePub[:])
	plain, err := XChaCha20Poly1305Open(key, nonce, msg[32:64], c.lastMAC1[:])
	if err != nil {
		return fmt.Errorf("wireguard: decrypt cookie: %w", err)
	}
	var cookie [16]byte
	copy(cookie[:], plain)
	c.cookie = &cookie
	return nil
}

// ConsumeResponse completes the handshake on the initiator side.
func (c *Conn) ConsumeResponse(msg []byte) error {
	if !c.pending || !c.initiator {
		return errors.New("wireguard: no pending initiation")
	}
	if len(msg) != ResponseSize || binary.LittleEndian.Uint32(msg) != MessageResponse {
		return errors.New("wireguard: bad response size/type")
	}
	if binary.LittleEndian.Uint32(msg[8:]) != c.localIndex {
		return errors.New("wireguard: response for other index")
	}
	if !verifyMAC1(msg, 60, c.cfg.Local.Public) {
		return errors.New("wireguard: response mac1 verification failed")
	}
	var ephPub [32]byte
	copy(ephPub[:], msg[12:44])
	c.hash = Hash(c.hash[:], ephPub[:])
	c.ck = hkdfBLAKE2s(c.ck, ephPub[:], 1)[0]
	shared, err := dh(c.localEph.Private, ephPub)
	if err != nil {
		return err
	}
	c.ck = hkdfBLAKE2s(c.ck, shared, 1)[0]
	shared, err = dh(c.cfg.Local.Private, ephPub)
	if err != nil {
		return err
	}
	c.ck = hkdfBLAKE2s(c.ck, shared, 1)[0]
	outs3 := hkdfBLAKE2s(c.ck, c.cfg.PresharedKey[:], 3)
	c.ck = outs3[0]
	c.hash = Hash(c.hash[:], outs3[1][:])
	if _, err := aeadZeroNonceOpen(outs3[2], msg[44:60], c.hash[:]); err != nil {
		return fmt.Errorf("wireguard: decrypt response empty field: %w", err)
	}
	c.hash = Hash(c.hash[:], msg[44:60])
	// Initiator: (ck, sending, receiving)
	keys := hkdfBLAKE2s(c.ck, nil, 3)
	c.ck, c.sendKey, c.recvKey = keys[0], keys[1], keys[2]
	c.remoteIndex = binary.LittleEndian.Uint32(msg[4:])
	c.remoteEphPub = ephPub
	c.pending = false
	c.finishEstablish()
	return nil
}

func (c *Conn) finishEstablish() {
	c.established = true
	c.establishedAt = c.now()
	c.sendCounter = 0
	c.replay.reset()
}

// ShouldRekey reports whether a new handshake should be initiated
// (message-count or time limit for the initiator's sending key).
func (c *Conn) ShouldRekey() bool {
	if !c.established {
		return true
	}
	return c.sendCounter >= RekeyAfterMessages ||
		c.now().Sub(c.establishedAt) >= RekeyAfterTime
}

// Expired reports whether the session must be rejected outright.
func (c *Conn) Expired() bool {
	if !c.established {
		return false
	}
	return c.sendCounter >= RejectAfterMessages ||
		c.now().Sub(c.establishedAt) >= RejectAfterTime
}

// Encrypt builds a transport data message. Plaintext is zero-padded
// to a multiple of 16 bytes per spec; Decrypt returns the padded
// plaintext (the inner IP packet length disambiguates in real use).
// An empty plaintext produces a keepalive.
func (c *Conn) Encrypt(plaintext []byte) ([]byte, error) {
	if !c.established {
		return nil, errors.New("wireguard: not established")
	}
	if c.sendCounter >= RejectAfterMessages {
		return nil, errors.New("wireguard: send counter exhausted, rekey required")
	}
	padded := plaintext
	if rem := len(plaintext) % 16; rem != 0 {
		padded = make([]byte, len(plaintext)+16-rem)
		copy(padded, plaintext)
	}
	msg := make([]byte, 16, 16+len(padded)+16)
	binary.LittleEndian.PutUint32(msg[0:], MessageTransport)
	binary.LittleEndian.PutUint32(msg[4:], c.remoteIndex)
	binary.LittleEndian.PutUint64(msg[8:], c.sendCounter)
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], c.sendCounter)
	c.sendCounter++
	enc := ChaCha20Poly1305Seal(c.sendKey, nonce, padded, nil)
	return append(msg, enc...), nil
}

// Decrypt verifies and decrypts a transport data message, enforcing
// the 2048-bit replay window.
func (c *Conn) Decrypt(msg []byte) ([]byte, error) {
	if !c.established {
		return nil, errors.New("wireguard: not established")
	}
	if len(msg) < TransportOverhead || binary.LittleEndian.Uint32(msg) != MessageTransport {
		return nil, errors.New("wireguard: bad transport message")
	}
	if binary.LittleEndian.Uint32(msg[4:]) != c.localIndex {
		return nil, errors.New("wireguard: transport for other index")
	}
	counter := binary.LittleEndian.Uint64(msg[8:])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err := ChaCha20Poly1305Open(c.recvKey, nonce, msg[16:], nil)
	if err != nil {
		return nil, err
	}
	// Only mark replay window after successful authentication.
	if !c.replay.checkAndMark(counter) {
		return nil, errors.New("wireguard: replayed or too-old counter")
	}
	return plain, nil
}

// replayWindow is a 2048-bit sliding window (WireGuard uses 2048).
type replayWindow struct {
	highest uint64
	bits    [2048 / 64]uint64
	seen    bool
}

func (w *replayWindow) reset() { *w = replayWindow{} }

func (w *replayWindow) checkAndMark(counter uint64) bool {
	if !w.seen {
		w.seen = true
		w.highest = counter
		w.bits[0] = 1
		return true
	}
	if counter > w.highest {
		shift := counter - w.highest
		if shift >= 2048 {
			w.bits = [2048 / 64]uint64{}
		} else {
			// shift bitmap left by `shift` (bit i = highest-i)
			wordShift, bitShift := int(shift/64), uint(shift%64)
			var nb [2048 / 64]uint64
			for i := len(w.bits) - 1; i >= 0; i-- {
				var v uint64
				if src := i - wordShift; src >= 0 {
					v = w.bits[src] << bitShift
					if bitShift > 0 && src > 0 {
						v |= w.bits[src-1] >> (64 - bitShift)
					}
				}
				nb[i] = v
			}
			w.bits = nb
		}
		w.highest = counter
		w.bits[0] |= 1
		return true
	}
	diff := w.highest - counter
	if diff >= 2048 {
		return false
	}
	word, bit := diff/64, uint(diff%64)
	if w.bits[word]&(1<<bit) != 0 {
		return false
	}
	w.bits[word] |= 1 << bit
	return true
}
