package rtp

// MKI support, replay protection, ROC estimation and SRTCP (RFC 3711
// §3.2-3.4, §4.1, Appendix A). Honest limits: MKI length must be uniform
// across a key ring (the wire format carries no MKI length, so peers must
// agree it out of band, as in real SRTP), replay state is per-receiver
// object (one SSRC stream), and SRTCP protects a whole (possibly
// compound) RTCP packet with one index, encrypting everything after the
// first 8 octets when the E bit is set.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// ErrReplay is returned when a packet index was already seen or falls
// behind the replay window.
var ErrReplay = errors.New("rtp: replayed or too-old SRTP packet")

// DeriveSRTCPSessionKeys derives the SRTCP session keys (labels
// 0x03/0x04/0x05, RFC 3711 §4.3.2), same shapes as DeriveSessionKeys.
func DeriveSRTCPSessionKeys(masterKey, masterSalt []byte) (encKey, authKey, salt []byte, err error) {
	if len(masterSalt) != 14 {
		return nil, nil, nil, malformed("master salt must be 14 bytes, got %d", len(masterSalt))
	}
	if _, err := aes.NewCipher(masterKey); err != nil {
		return nil, nil, nil, malformed("bad master key length %d", len(masterKey))
	}
	return deriveKey(masterKey, masterSalt, labelSRTCPEnc, len(masterKey)),
		deriveKey(masterKey, masterSalt, labelSRTCPAuth, 20),
		deriveKey(masterKey, masterSalt, labelSRTCPSalt, 14), nil
}

// --- MKI (Master Key Identifier, RFC 3711 §3.2) ---

// ProtectWithMKI is Protect plus an MKI inserted between the encrypted
// payload and the authentication tag. The MKI is authenticated (the tag
// covers header || encrypted payload || MKI || ROC) but not encrypted.
// An empty mki behaves exactly like Protect.
func (c *SRTPContext) ProtectWithMKI(packet []byte, roc uint32, mki []byte) ([]byte, error) {
	if len(packet) >= 12 {
		if ec := c.epochContext(packetIndex(packet, roc)); ec != c {
			return ec.ProtectWithMKI(packet, roc, mki)
		}
	}
	off, err := headerLen(packet)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), packet...)
	c.cryptPayload(out, off, roc)
	out = append(out, mki...)
	return append(out, c.authTag(out, roc)...), nil
}

// UnprotectWithMKI verifies and decrypts a packet carrying an MKI of
// mkiLen bytes (0 = none), returning the plaintext packet and the MKI.
func (c *SRTPContext) UnprotectWithMKI(packet []byte, roc uint32, mkiLen int) ([]byte, []byte, error) {
	if len(packet) >= 12 {
		if ec := c.epochContext(packetIndex(packet, roc)); ec != c {
			return ec.UnprotectWithMKI(packet, roc, mkiLen)
		}
	}
	if mkiLen < 0 {
		return nil, nil, malformed("negative MKI length %d", mkiLen)
	}
	if len(packet) < 12+mkiLen+c.tagLen {
		return nil, nil, malformed("SRTP packet too short (%d) for MKI %d + tag %d",
			len(packet), mkiLen, c.tagLen)
	}
	body := packet[:len(packet)-c.tagLen]
	tag := packet[len(packet)-c.tagLen:]
	if subtle.ConstantTimeCompare(tag, c.authTag(body, roc)) != 1 {
		return nil, nil, malformed("SRTP authentication tag mismatch")
	}
	mki := append([]byte(nil), body[len(body)-mkiLen:]...)
	plain := body[:len(body)-mkiLen]
	off, err := headerLen(plain)
	if err != nil {
		return nil, nil, err
	}
	out := append([]byte(nil), plain...)
	c.cryptPayload(out, off, roc)
	return out, mki, nil
}

// MKIKey binds one master key/salt pair to its MKI value.
type MKIKey struct {
	MKI        []byte
	MasterKey  []byte
	MasterSalt []byte
	KDR        uint64 // key-derivation rate for this key (0 = none)
}

// SRTPKeyRing selects session keys by MKI on receipt and inserts the
// chosen MKI on send. All MKIs must have the same length (1..16 bytes in
// this subset); the authentication tag length is shared.
type SRTPKeyRing struct {
	mu     sync.RWMutex
	byMKI  map[string]*SRTPContext
	mkiLen int
	tagLen int
}

// NewSRTPKeyRing builds a key ring from MKI-keyed master keys.
// authTagLen follows NewSRTPContext (0 = 10).
func NewSRTPKeyRing(keys []MKIKey, authTagLen int) (*SRTPKeyRing, error) {
	if len(keys) == 0 {
		return nil, malformed("key ring needs at least one key")
	}
	if authTagLen == 0 {
		authTagLen = 10
	}
	r := &SRTPKeyRing{byMKI: map[string]*SRTPContext{}, tagLen: authTagLen}
	for _, k := range keys {
		if err := r.AddKey(k); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// AddKey adds or replaces the key for k.MKI (rekeying with a fresh MKI
// is the normal rotation path; replacing in place is allowed).
func (r *SRTPKeyRing) AddKey(k MKIKey) error {
	if len(k.MKI) == 0 || len(k.MKI) > 16 {
		return malformed("MKI length %d out of range 1..16", len(k.MKI))
	}
	tagLen := r.tagLen // 0 during construction -> context default 10
	ctx, err := NewSRTPContextWithKDR(k.MasterKey, k.MasterSalt, tagLen, k.KDR)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mkiLen == 0 {
		r.mkiLen = len(k.MKI)
		if r.tagLen == 0 {
			r.tagLen = ctx.tagLen
		}
	} else if len(k.MKI) != r.mkiLen {
		return malformed("MKI length %d, ring uses %d (must be uniform)",
			len(k.MKI), r.mkiLen)
	}
	r.byMKI[string(k.MKI)] = ctx
	return nil
}

// RemoveKey drops the key for mki; reports whether it existed. Packets
// carrying a removed MKI are rejected by Unprotect.
func (r *SRTPKeyRing) RemoveKey(mki []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byMKI[string(mki)]; !ok {
		return false
	}
	delete(r.byMKI, string(mki))
	return true
}

// MKILen returns the uniform MKI length of the ring.
func (r *SRTPKeyRing) MKILen() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mkiLen
}

func (r *SRTPKeyRing) contextFor(mki []byte) (*SRTPContext, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ctx, ok := r.byMKI[string(mki)]
	if !ok {
		return nil, malformed("unknown MKI %x", mki)
	}
	return ctx, nil
}

// Protect encrypts packet with the key selected by mki and inserts mki.
func (r *SRTPKeyRing) Protect(packet []byte, roc uint32, mki []byte) ([]byte, error) {
	ctx, err := r.contextFor(mki)
	if err != nil {
		return nil, err
	}
	return ctx.ProtectWithMKI(packet, roc, mki)
}

// Unprotect reads the MKI out of the packet, selects its key, verifies
// and decrypts. Returns the plaintext packet and the MKI used.
func (r *SRTPKeyRing) Unprotect(packet []byte, roc uint32) ([]byte, []byte, error) {
	r.mu.RLock()
	mkiLen, tagLen := r.mkiLen, r.tagLen
	r.mu.RUnlock()
	if len(packet) < 12+mkiLen+tagLen {
		return nil, nil, malformed("SRTP packet too short (%d)", len(packet))
	}
	mki := packet[len(packet)-tagLen-mkiLen : len(packet)-tagLen]
	ctx, err := r.contextFor(mki)
	if err != nil {
		return nil, nil, err
	}
	return ctx.UnprotectWithMKI(packet, roc, mkiLen)
}

// --- Replay window (RFC 3711 §3.3.2, 64-packet window) ---

// ReplayWindow tracks seen extended packet indices (ROC||SEQ, or the
// SRTCP index) in a 64-bit sliding window. Safe for concurrent use.
type ReplayWindow struct {
	mu      sync.Mutex
	started bool
	highest uint64
	bits    uint64 // bit i set = index (highest-i) seen; bit 0 = highest
}

// Check reports whether index would be accepted, without marking it.
func (w *ReplayWindow) Check(index uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkLocked(index)
}

func (w *ReplayWindow) checkLocked(index uint64) bool {
	if !w.started || index > w.highest {
		return true
	}
	diff := w.highest - index
	if diff >= 64 {
		return false // too old
	}
	return w.bits&(1<<diff) == 0
}

// CheckAndMark accepts and records index, or returns ErrReplay for a
// duplicate / too-old index. Callers must authenticate the packet
// before marking, so forged packets cannot burn window slots.
func (w *ReplayWindow) CheckAndMark(index uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.checkLocked(index) {
		return fmt.Errorf("%w: index %d, highest %d", ErrReplay, index, w.highest)
	}
	switch {
	case !w.started:
		w.started, w.highest, w.bits = true, index, 1
	case index > w.highest:
		shift := index - w.highest
		if shift >= 64 {
			w.bits = 0
		} else {
			w.bits <<= shift
		}
		w.highest = index
		w.bits |= 1
	default:
		w.bits |= 1 << (w.highest - index)
	}
	return nil
}

// Highest returns the highest marked index and whether any was marked.
func (w *ReplayWindow) Highest() (uint64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.highest, w.started
}

// --- ROC estimation (RFC 3711 Appendix A) ---

// ROCEstimator estimates the rollover counter for incoming sequence
// numbers of one SSRC stream from the highest sequence seen so far
// (s_l) and the current ROC. Safe for concurrent use.
type ROCEstimator struct {
	mu      sync.Mutex
	started bool
	roc     uint32
	sl      uint16 // highest sequence number seen in the current ROC cycle
}

// NewROCEstimator returns an estimator starting at initialROC (usually
// 0; non-zero when joining a stream mid-flight with a signalled ROC).
func NewROCEstimator(initialROC uint32) *ROCEstimator {
	return &ROCEstimator{roc: initialROC}
}

// Peek estimates (roc, extended index) for seq without updating state,
// following the Appendix A guess. Use it to authenticate first, then
// Commit on success.
func (e *ROCEstimator) Peek(seq uint16) (roc uint32, index uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.peekLocked(seq)
}

func (e *ROCEstimator) peekLocked(seq uint16) (uint32, uint64) {
	if !e.started {
		return e.roc, uint64(e.roc)<<16 | uint64(seq)
	}
	v := e.roc
	if e.sl < 32768 {
		if int(seq)-int(e.sl) > 32768 {
			v = e.roc - 1 // old packet from previous cycle
		}
	} else {
		if int(e.sl)-32768 > int(seq) {
			v = e.roc + 1 // sequence wrapped
		}
	}
	return v, uint64(v)<<16 | uint64(seq)
}

// Commit records an authenticated packet: it advances s_l (and ROC on
// wrap) per Appendix A. Packets from the previous cycle (roc-1) and
// out-of-order packets below s_l leave the state unchanged.
func (e *ROCEstimator) Commit(seq uint16) (roc uint32, index uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	roc, index = e.peekLocked(seq)
	if !e.started {
		e.started, e.sl = true, seq
		return roc, index
	}
	switch {
	case roc == e.roc && seq > e.sl:
		e.sl = seq
	case roc == e.roc+1:
		e.roc, e.sl = roc, seq
	}
	return roc, index
}

// Estimate is Peek+Commit in one step, for callers that authenticate
// by other means or accept updating state before verification.
func (e *ROCEstimator) Estimate(seq uint16) (roc uint32, index uint64) {
	return e.Commit(seq)
}

// ROC returns the current rollover counter estimate.
func (e *ROCEstimator) ROC() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.roc
}

// --- Sender / receiver helpers tying ROC + replay together ---

// SRTPSender protects one stream, tracking ROC across sequence wraps.
// The first packet's sequence number seeds the tracker; a later packet
// whose sequence jumps backwards by more than half the space is treated
// as a wrap, matching the receiver-side Appendix A assumption.
type SRTPSender struct {
	mu      sync.Mutex
	ctx     *SRTPContext
	ring    *SRTPKeyRing
	mki     []byte
	roc     uint32
	lastSeq uint16
	started bool
}

// NewSRTPSender returns a sender using a single context (no MKI).
func NewSRTPSender(ctx *SRTPContext, initialROC uint32) *SRTPSender {
	return &SRTPSender{ctx: ctx, roc: initialROC}
}

// NewSRTPSenderWithKeyRing returns a sender inserting mki on every
// packet; SetMKI rotates to another ring key mid-stream.
func NewSRTPSenderWithKeyRing(ring *SRTPKeyRing, mki []byte, initialROC uint32) *SRTPSender {
	return &SRTPSender{ring: ring, mki: append([]byte(nil), mki...), roc: initialROC}
}

// SetMKI switches the MKI (key) used for subsequent packets.
func (s *SRTPSender) SetMKI(mki []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mki = append([]byte(nil), mki...)
}

func (s *SRTPSender) nextROC(seq uint16) uint32 {
	if s.started && int(s.lastSeq)-int(seq) > 32768 {
		s.roc++
	}
	s.started, s.lastSeq = true, seq
	return s.roc
}

// Protect protects one encoded RTP packet with the tracked ROC.
func (s *SRTPSender) Protect(packet []byte) ([]byte, error) {
	if len(packet) < 12 {
		return nil, malformed("packet too short (%d < 12)", len(packet))
	}
	seq := binary.BigEndian.Uint16(packet[2:])
	s.mu.Lock()
	roc, mki := s.nextROC(seq), append([]byte(nil), s.mki...)
	s.mu.Unlock()
	if s.ring != nil {
		return s.ring.Protect(packet, roc, mki)
	}
	return s.ctx.Protect(packet, roc)
}

// SRTPReceiver unprotects one stream with ROC estimation and replay
// protection: estimate ROC, verify the tag, then check/mark the replay
// window and commit the estimator, in that order.
type SRTPReceiver struct {
	mu     sync.Mutex // serializes estimate->verify->mark per stream
	ctx    *SRTPContext
	ring   *SRTPKeyRing
	est    *ROCEstimator
	replay *ReplayWindow
}

// NewSRTPReceiver returns a receiver for a single context (no MKI).
func NewSRTPReceiver(ctx *SRTPContext, initialROC uint32) *SRTPReceiver {
	return &SRTPReceiver{ctx: ctx, est: NewROCEstimator(initialROC),
		replay: &ReplayWindow{}}
}

// NewSRTPReceiverWithKeyRing returns a receiver selecting keys by MKI.
func NewSRTPReceiverWithKeyRing(ring *SRTPKeyRing, initialROC uint32) *SRTPReceiver {
	return &SRTPReceiver{ring: ring, est: NewROCEstimator(initialROC),
		replay: &ReplayWindow{}}
}

// Unprotect verifies, replay-checks and decrypts one SRTP packet.
// Replayed or too-old packets return an error wrapping ErrReplay and
// no plaintext.
func (r *SRTPReceiver) Unprotect(packet []byte) ([]byte, error) {
	out, _, err := r.UnprotectMKI(packet)
	return out, err
}

// UnprotectMKI is Unprotect also returning the MKI used (nil without a
// key ring).
func (r *SRTPReceiver) UnprotectMKI(packet []byte) ([]byte, []byte, error) {
	if len(packet) < 12 {
		return nil, nil, malformed("SRTP packet too short (%d)", len(packet))
	}
	seq := binary.BigEndian.Uint16(packet[2:])
	r.mu.Lock()
	defer r.mu.Unlock()
	roc, index := r.est.Peek(seq)
	var (
		out []byte
		mki []byte
		err error
	)
	if r.ring != nil {
		out, mki, err = r.ring.Unprotect(packet, roc)
	} else {
		out, err = r.ctx.Unprotect(packet, roc)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := r.replay.CheckAndMark(index); err != nil {
		return nil, nil, err
	}
	r.est.Commit(seq)
	return out, mki, nil
}

// --- SRTCP (RFC 3711 §3.4) ---

// MaxSRTCPIndex is the largest 31-bit SRTCP index.
const MaxSRTCPIndex = 1<<31 - 1

func (c *SRTPContext) srtcpIV(ssrc uint32, index uint32) []byte {
	iv := make([]byte, 16)
	copy(iv, c.srtcpSalt)
	binary.BigEndian.PutUint32(iv[4:], binary.BigEndian.Uint32(iv[4:])^ssrc)
	// Packet index occupies the low 48 bits like SRTP's ROC||SEQ; the
	// SRTCP index is 31 bits, so it lands in iv[10:14].
	binary.BigEndian.PutUint32(iv[10:], binary.BigEndian.Uint32(iv[10:])^index)
	return iv
}

func (c *SRTPContext) srtcpCrypt(pkt []byte, index uint32) {
	// First 8 octets (RTCP header + SSRC) stay in the clear.
	ssrc := binary.BigEndian.Uint32(pkt[4:])
	block, _ := aes.NewCipher(c.srtcpEncKey)
	cipher.NewCTR(block, c.srtcpIV(ssrc, index)).XORKeyStream(pkt[8:], pkt[8:])
}

func (c *SRTPContext) srtcpTag(authenticated []byte) []byte {
	mac := hmac.New(sha1.New, c.srtcpAuthKey)
	mac.Write(authenticated)
	return mac.Sum(nil)[:c.tagLen]
}

// ProtectSRTCP protects one RTCP packet (SR, RR, or a compound packet)
// with the given 31-bit SRTCP index. When encrypt is true the E bit is
// set and everything after the first 8 octets is AES-CM encrypted;
// otherwise the payload stays in the clear but is still authenticated.
// Wire layout: packet || (E<<31 | index) || auth tag. The tag covers
// the whole packet including the E/index word. Input is not modified.
func (c *SRTPContext) ProtectSRTCP(packet []byte, index uint32, encrypt bool) ([]byte, error) {
	return c.protectSRTCP(packet, index, encrypt, nil)
}

// ProtectSRTCPWithMKI is ProtectSRTCP with an MKI between the E/index
// word and the auth tag.
func (c *SRTPContext) ProtectSRTCPWithMKI(packet []byte, index uint32, encrypt bool, mki []byte) ([]byte, error) {
	return c.protectSRTCP(packet, index, encrypt, mki)
}

func (c *SRTPContext) protectSRTCP(packet []byte, index uint32, encrypt bool, mki []byte) ([]byte, error) {
	if ec := c.epochContext(uint64(index)); ec != c {
		return ec.protectSRTCP(packet, index, encrypt, mki)
	}
	if index > MaxSRTCPIndex {
		return nil, malformed("SRTCP index %d exceeds 31 bits", index)
	}
	h, total, err := DecodeRTCPHeader(packet)
	if err != nil {
		return nil, err
	}
	if total != len(packet) {
		// Compound packet: validate members, protect as one unit.
		if _, err := SplitRTCP(packet); err != nil {
			return nil, err
		}
	} else if h.PacketType < RTCPSenderReport || h.PacketType > RTCPApp {
		return nil, malformed("packet type %d is not RTCP", h.PacketType)
	}
	if len(packet) < 8 {
		return nil, malformed("RTCP packet too short for SRTCP (%d < 8)", len(packet))
	}
	out := append([]byte(nil), packet...)
	if encrypt {
		c.srtcpCrypt(out, index)
	}
	word := index
	if encrypt {
		word |= 1 << 31 // E bit
	}
	out = binary.BigEndian.AppendUint32(out, word)
	out = append(out, mki...)
	return append(out, c.srtcpTag(out)...), nil
}

// UnprotectSRTCP verifies and (when the E bit is set) decrypts one
// SRTCP packet, returning the RTCP packet, its index and whether it
// was encrypted. Replay checking the index is the caller's job (see
// ReplayWindow / SRTCPReceiver).
func (c *SRTPContext) UnprotectSRTCP(packet []byte) (plain []byte, index uint32, encrypted bool, err error) {
	plain, index, encrypted, _, err = c.unprotectSRTCP(packet, 0)
	return plain, index, encrypted, err
}

// UnprotectSRTCPWithMKI is UnprotectSRTCP for packets carrying an MKI
// of mkiLen bytes, also returning the MKI.
func (c *SRTPContext) UnprotectSRTCPWithMKI(packet []byte, mkiLen int) (plain []byte, index uint32, encrypted bool, mki []byte, err error) {
	return c.unprotectSRTCP(packet, mkiLen)
}

func (c *SRTPContext) unprotectSRTCP(packet []byte, mkiLen int) ([]byte, uint32, bool, []byte, error) {
	if mkiLen < 0 || len(packet) < 8+4+mkiLen+c.tagLen {
		return nil, 0, false, nil, malformed("SRTCP packet too short (%d)", len(packet))
	}
	body := packet[:len(packet)-c.tagLen]
	tag := packet[len(packet)-c.tagLen:]
	// The E/index word is in the clear; read it first so kdr epoch
	// keys can be selected before tag verification.
	rest0 := body[:len(body)-mkiLen]
	word0 := binary.BigEndian.Uint32(rest0[len(rest0)-4:])
	if ec := c.epochContext(uint64(word0 & MaxSRTCPIndex)); ec != c {
		return ec.unprotectSRTCP(packet, mkiLen)
	}
	if subtle.ConstantTimeCompare(tag, c.srtcpTag(body)) != 1 {
		return nil, 0, false, nil, malformed("SRTCP authentication tag mismatch")
	}
	mki := append([]byte(nil), body[len(body)-mkiLen:]...)
	rest := body[:len(body)-mkiLen]
	word := binary.BigEndian.Uint32(rest[len(rest)-4:])
	encrypted := word&(1<<31) != 0
	index := word & MaxSRTCPIndex
	out := append([]byte(nil), rest[:len(rest)-4]...)
	if encrypted {
		c.srtcpCrypt(out, index)
	}
	return out, index, encrypted, mki, nil
}

// SRTCPSender protects RTCP packets with a monotonically increasing
// index starting at a caller-chosen value (random per RFC 3711 §3.4;
// the caller supplies entropy). It refuses to wrap past 2^31-1, where
// rekeying is required.
type SRTCPSender struct {
	mu      sync.Mutex
	ctx     *SRTPContext
	index   uint32
	encrypt bool
}

// NewSRTCPSender returns a sender starting at initialIndex.
func NewSRTCPSender(ctx *SRTPContext, initialIndex uint32, encrypt bool) *SRTCPSender {
	return &SRTCPSender{ctx: ctx, index: initialIndex, encrypt: encrypt}
}

// Protect protects one RTCP packet and advances the index.
func (s *SRTCPSender) Protect(packet []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index > MaxSRTCPIndex {
		return nil, malformed("SRTCP index exhausted; rekey required")
	}
	out, err := s.ctx.ProtectSRTCP(packet, s.index, s.encrypt)
	if err != nil {
		return nil, err
	}
	s.index++
	return out, nil
}

// SRTCPReceiver unprotects SRTCP with replay protection on the index.
type SRTCPReceiver struct {
	mu     sync.Mutex
	ctx    *SRTPContext
	replay *ReplayWindow
}

// NewSRTCPReceiver returns a replay-checking SRTCP receiver.
func NewSRTCPReceiver(ctx *SRTPContext) *SRTCPReceiver {
	return &SRTCPReceiver{ctx: ctx, replay: &ReplayWindow{}}
}

// Unprotect verifies the tag, replay-checks the index, and decrypts.
func (r *SRTCPReceiver) Unprotect(packet []byte) ([]byte, uint32, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	plain, index, encrypted, err := r.ctx.UnprotectSRTCP(packet)
	if err != nil {
		return nil, 0, false, err
	}
	if err := r.replay.CheckAndMark(uint64(index)); err != nil {
		return nil, 0, false, err
	}
	return plain, index, encrypted, nil
}
