package webrtc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/oarkflow/sutra/protocols/rtp"
)

// DTLS-SRTP media protection subset (RFC 5764 profile
// SRTP_AES128_CM_HMAC_SHA1_80, RFC 3711 transforms).
//
// Keying: PeerConnection derives the SRTP master key/salt for each
// direction from the DTLS exporter (RFC 5764 §4.2, label
// "EXTRACTOR-dtls_srtp") after negotiating use_srtp and pinning the
// peer certificate fingerprint from SDP — see dtls_srtp.go. The
// ICE-password PSK helpers below (SharedSecretFromICEPasswords,
// DeriveDTLSPSK, DeriveMediaKeys) are the pre-DTLS-SRTP workaround,
// retained only as a secondary compatibility surface for existing
// tests/callers; PeerConnection does not use them and no PSK cipher
// suite is offered in its handshake.
//
// SRTP protect/unprotect delegates AES-CM + HMAC-SHA1 to
// protocols/rtp's SRTPContext and adds what that package leaves to
// the caller: per-SSRC ROC estimation on both sides and a 64-packet
// replay window on unprotect. SRTCP (not in protocols/rtp) is
// implemented here per RFC 3711 §3.4 with its own session keys
// (labels 0x03/0x04/0x05).

// SRTPProfileAES128CMHMACSHA180 is the RFC 5764 profile ID 0x0001.
const SRTPProfileAES128CMHMACSHA180 = 0x0001

// MediaKeys is one direction's SRTP master key (16 bytes) and master
// salt (14 bytes).
type MediaKeys struct {
	MasterKey  []byte
	MasterSalt []byte
}

// DeriveMediaKeys derives client->server and server->client SRTP
// master key/salt from a shared secret with a local HMAC KDF.
//
// Deprecated: legacy ICE-password keying, retained for compatibility
// tests/callers only. PeerConnection uses the RFC 5764 DTLS
// exporter instead (dtls_srtp.go); this is not DTLS-SRTP.
func DeriveMediaKeys(secret []byte) (client, server MediaKeys) {
	derive := func(label string) MediaKeys {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte("sutra-webrtc srtp " + label))
		sum := mac.Sum(nil)
		mac2 := hmac.New(sha256.New, secret)
		mac2.Write([]byte("sutra-webrtc srtp salt " + label))
		salt := mac2.Sum(nil)
		return MediaKeys{MasterKey: sum[:16], MasterSalt: salt[:14]}
	}
	return derive("client"), derive("server")
}

// DeriveDTLSPSK derives a DTLS pre-shared key from a shared secret,
// domain-separated from the legacy SRTP keys.
//
// Deprecated: legacy ICE-password keying, retained for compatibility
// tests/callers only. PeerConnection handshakes are certificate
// mode and offer no PSK suites.
func DeriveDTLSPSK(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("sutra-webrtc dtls psk"))
	return mac.Sum(nil)
}

// SharedSecretFromICEPasswords combines both peers' ICE passwords in
// offerer/answerer order so both sides derive identical material.
// Both passwords travel in SDP, so this authenticates exactly as
// much as the signaling channel does — no more.
//
// Deprecated: legacy ICE-password keying, retained for compatibility
// tests/callers only. PeerConnection authenticates via the DTLS
// certificate fingerprint in SDP (dtls_srtp.go).
func SharedSecretFromICEPasswords(offererPwd, answererPwd string) []byte {
	mac := hmac.New(sha256.New, []byte("sutra-webrtc ice-password secret"))
	mac.Write([]byte(offererPwd))
	mac.Write([]byte{0})
	mac.Write([]byte(answererPwd))
	return mac.Sum(nil)
}

type ssrcState struct {
	roc     uint32
	lastSeq uint16
	started bool
	// replay window over packet index (roc<<16|seq), receiver side
	highest uint64
	window  uint64 // bit i set = index highest-i seen
	seenAny bool
}

// SRTPSession protects one direction and unprotects the other.
// Safe for concurrent use.
type SRTPSession struct {
	sendCtx *rtp.SRTPContext
	recvCtx *rtp.SRTPContext

	// SRTCP session keys (derived locally; protocols/rtp has none).
	sendRTCPEnc, sendRTCPAuth, sendRTCPSalt []byte
	recvRTCPEnc, recvRTCPAuth, recvRTCPSalt []byte

	mu       sync.Mutex
	sendSSRC map[uint32]*ssrcState
	recvSSRC map[uint32]*ssrcState
	rtcpIdx  uint32 // SRTCP sender index
}

// NewSRTPSession builds a session from this peer's send keys and the
// peer's send keys (our receive keys).
func NewSRTPSession(send, recv MediaKeys) (*SRTPSession, error) {
	sendCtx, err := rtp.NewSRTPContext(send.MasterKey, send.MasterSalt, 10)
	if err != nil {
		return nil, err
	}
	recvCtx, err := rtp.NewSRTPContext(recv.MasterKey, recv.MasterSalt, 10)
	if err != nil {
		return nil, err
	}
	s := &SRTPSession{
		sendCtx: sendCtx, recvCtx: recvCtx,
		sendSSRC: map[uint32]*ssrcState{}, recvSSRC: map[uint32]*ssrcState{},
	}
	s.sendRTCPEnc, s.sendRTCPAuth, s.sendRTCPSalt = deriveSRTCPKeys(send)
	s.recvRTCPEnc, s.recvRTCPAuth, s.recvRTCPSalt = deriveSRTCPKeys(recv)
	return s, nil
}

// deriveSRTCPKeys is the RFC 3711 §4.3.1 AES-CM PRF with SRTCP
// labels 0x03 (encryption), 0x04 (auth), 0x05 (salt).
func deriveSRTCPKeys(k MediaKeys) (enc, auth, salt []byte) {
	derive := func(label byte, n int) []byte {
		iv := make([]byte, 16)
		copy(iv, k.MasterSalt)
		iv[7] ^= label
		block, _ := aes.NewCipher(k.MasterKey)
		out := make([]byte, n)
		cipher.NewCTR(block, iv).XORKeyStream(out, out)
		return out
	}
	return derive(0x03, len(k.MasterKey)), derive(0x04, 20), derive(0x05, 14)
}

// ProtectRTP encrypts+authenticates one encoded RTP packet, tracking
// the ROC per SSRC from sequence-number wraparound.
func (s *SRTPSession) ProtectRTP(packet []byte) ([]byte, error) {
	if len(packet) < 12 {
		return nil, errors.New("webrtc: RTP packet too short")
	}
	seq := binary.BigEndian.Uint16(packet[2:])
	ssrc := binary.BigEndian.Uint32(packet[8:])
	s.mu.Lock()
	st := s.sendSSRC[ssrc]
	if st == nil {
		st = &ssrcState{}
		s.sendSSRC[ssrc] = st
	}
	if st.started && seq < st.lastSeq && st.lastSeq-seq > 0x8000 {
		st.roc++ // sequence wrapped forward
	}
	st.started = true
	st.lastSeq = seq
	roc := st.roc
	s.mu.Unlock()
	return s.sendCtx.Protect(packet, roc)
}

// UnprotectRTP verifies, replay-checks, and decrypts one SRTP
// packet. The ROC is estimated from the highest index seen so far
// (RFC 3711 Appendix A algorithm, simplified to a 64-packet window).
func (s *SRTPSession) UnprotectRTP(packet []byte) ([]byte, error) {
	if len(packet) < 12+10 {
		return nil, errors.New("webrtc: SRTP packet too short")
	}
	seq := binary.BigEndian.Uint16(packet[2:])
	ssrc := binary.BigEndian.Uint32(packet[8:])
	s.mu.Lock()
	st := s.recvSSRC[ssrc]
	if st == nil {
		st = &ssrcState{}
		s.recvSSRC[ssrc] = st
	}
	roc := estimateROC(st, seq)
	s.mu.Unlock()
	// Authenticate first; only mark replay state for valid packets.
	plain, err := s.recvCtx.Unprotect(packet, roc)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := uint64(roc)<<16 | uint64(seq)
	if !st.seenAny {
		st.seenAny = true
		st.highest = idx
		st.window = 1
		return plain, nil
	}
	if idx > st.highest {
		shift := idx - st.highest
		if shift >= 64 {
			st.window = 0
		} else {
			st.window <<= shift
		}
		st.window |= 1
		st.highest = idx
		return plain, nil
	}
	diff := st.highest - idx
	if diff >= 64 {
		return nil, fmt.Errorf("webrtc: SRTP packet index %d too old (replay window)", idx)
	}
	if st.window&(1<<diff) != 0 {
		return nil, fmt.Errorf("webrtc: SRTP replay detected (index %d)", idx)
	}
	st.window |= 1 << diff
	return plain, nil
}

func estimateROC(st *ssrcState, seq uint16) uint32 {
	if !st.seenAny {
		return 0
	}
	highestSeq := uint16(st.highest)
	roc := uint32(st.highest >> 16)
	// If seq is far behind highestSeq, it belongs to the next ROC
	// cycle only when highestSeq is near wrap and seq is small... the
	// standard rule: guess the ROC that puts seq closest to highest.
	switch {
	case highestSeq < 0x8000 && seq > highestSeq+0x8000:
		// seq from previous cycle
		if roc > 0 {
			return roc - 1
		}
		return 0
	case highestSeq >= 0x8000 && seq < highestSeq-0x8000:
		return roc + 1
	default:
		return roc
	}
}

// ProtectRTCP encrypts+authenticates one RTCP packet (compound or
// single) per RFC 3711 §3.4: payload after the 8-byte header
// (V/P/RC, PT, length, SSRC) is AES-CM encrypted, then E-flag||index
// and a 10-byte HMAC-SHA1 tag are appended. The IV uses the SRTCP
// index in place of ROC||SEQ.
func (s *SRTPSession) ProtectRTCP(packet []byte) ([]byte, error) {
	if len(packet) < 8 {
		return nil, errors.New("webrtc: RTCP packet too short")
	}
	s.mu.Lock()
	s.rtcpIdx++
	idx := s.rtcpIdx
	s.mu.Unlock()
	out := append([]byte(nil), packet...)
	ssrc := binary.BigEndian.Uint32(out[4:])
	srtcpCrypt(s.sendRTCPEnc, s.sendRTCPSalt, ssrc, idx, out[8:])
	var tail [4]byte
	binary.BigEndian.PutUint32(tail[:], idx|0x80000000) // E=1
	out = append(out, tail[:]...)
	mac := hmac.New(sha1.New, s.sendRTCPAuth)
	mac.Write(out)
	out = append(out, mac.Sum(nil)[:10]...)
	return out, nil
}

// UnprotectRTCP verifies and decrypts one SRTCP packet. Replay
// checking for SRTCP is not implemented (index is monotonic-checked
// only loosely: duplicates are accepted) — documented subset limit.
func (s *SRTPSession) UnprotectRTCP(packet []byte) ([]byte, error) {
	if len(packet) < 8+4+10 {
		return nil, errors.New("webrtc: SRTCP packet too short")
	}
	body, tag := packet[:len(packet)-10], packet[len(packet)-10:]
	mac := hmac.New(sha1.New, s.recvRTCPAuth)
	mac.Write(body)
	if subtle.ConstantTimeCompare(tag, mac.Sum(nil)[:10]) != 1 {
		return nil, errors.New("webrtc: SRTCP authentication tag mismatch")
	}
	idxWord := binary.BigEndian.Uint32(body[len(body)-4:])
	encrypted := idxWord&0x80000000 != 0
	idx := idxWord & 0x7fffffff
	out := append([]byte(nil), body[:len(body)-4]...)
	if encrypted {
		ssrc := binary.BigEndian.Uint32(out[4:])
		srtcpCrypt(s.recvRTCPEnc, s.recvRTCPSalt, ssrc, idx, out[8:])
	}
	return out, nil
}

func srtcpCrypt(key, salt []byte, ssrc, idx uint32, payload []byte) {
	iv := make([]byte, 16)
	copy(iv, salt)
	binary.BigEndian.PutUint32(iv[4:], binary.BigEndian.Uint32(iv[4:])^ssrc)
	// packet index occupies the low 32 bits of the 48-bit index field
	binary.BigEndian.PutUint32(iv[10:], binary.BigEndian.Uint32(iv[10:])^idx)
	block, _ := aes.NewCipher(key)
	cipher.NewCTR(block, iv).XORKeyStream(payload, payload)
}
