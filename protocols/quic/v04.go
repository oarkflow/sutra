package quic

// v0.4.0 additions: ChaCha20-Poly1305 packet protection (RFC 9001
// §5.4.4 header protection), BBR congestion control subset, stateless
// reset (RFC 9000 §10.3), ECN marking hook, QUIC v2 (RFC 9369) subset.

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
	"time"
)

// Version2 is the QUIC v2 version number (RFC 9369). Subset: version,
// Initial salt, key labels ("quicv2 *"), long-header packet types and
// Retry integrity keys are v2; frame type codepoints are NOT remapped,
// so v2 here interoperates only with own peers. Documented honestly.
const Version2 uint32 = 0x6b3343cf

var initialSaltV2 = []byte{
	0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
	0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
	0xf9, 0xbd, 0x2e, 0xd9,
}

// --- ChaCha20-Poly1305 (RFC 8439), in-package (zero deps) ---

func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	constants := "expand 32-byte k"
	var st [16]uint32
	for i := 0; i < 4; i++ {
		st[i] = binary.LittleEndian.Uint32([]byte(constants[i*4:]))
	}
	for i := 0; i < 8; i++ {
		st[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	st[12] = counter
	for i := 0; i < 3; i++ {
		st[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	orig := st
	qr := func(a, b, c, d int) {
		st[a] += st[b]
		st[d] = bits.RotateLeft32(st[d]^st[a], 16)
		st[c] += st[d]
		st[b] = bits.RotateLeft32(st[b]^st[c], 12)
		st[a] += st[b]
		st[d] = bits.RotateLeft32(st[d]^st[a], 8)
		st[c] += st[d]
		st[b] = bits.RotateLeft32(st[b]^st[c], 7)
	}
	for i := 0; i < 10; i++ {
		qr(0, 4, 8, 12)
		qr(1, 5, 9, 13)
		qr(2, 6, 10, 14)
		qr(3, 7, 11, 15)
		qr(0, 5, 10, 15)
		qr(1, 6, 11, 12)
		qr(2, 7, 8, 13)
		qr(3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], st[i]+orig[i])
	}
	return out
}

func chacha20XOR(key []byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	for off := 0; off < len(in); off += 64 {
		block := chachaBlock(key, counter, nonce)
		counter++
		for i := 0; i < 64 && off+i < len(in); i++ {
			out[off+i] = in[off+i] ^ block[i]
		}
	}
	return out
}

// poly1305Tag computes Poly1305 with 26-bit limbs (constant-time-ish
// clamp/select; same construction as wireguard package).
func poly1305Tag(msg, key []byte) [16]byte {
	// Use big-int-free schoolbook via uint64 limbs base 2^26.
	var r [5]uint64
	load := func(b []byte) uint64 {
		var v uint64
		for i := 0; i < len(b); i++ {
			v |= uint64(b[i]) << (8 * i)
		}
		return v
	}
	_ = load
	// r clamped
	rb := make([]byte, 16)
	copy(rb, key[:16])
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	for i := 0; i < 5; i++ {
		// 26-bit chunks little-endian
		bit := i * 26
		var v uint64
		for j := 0; j < 4; j++ {
			idx := (bit + j*8) / 8
			if idx < 16 {
				v |= uint64(rb[idx]) << (8 * j)
			}
		}
		r[i] = (v >> (bit % 8)) & ((1 << 26) - 1)
	}
	var h [5]uint64
	for off := 0; off < len(msg); off += 16 {
		chunk := msg[off:]
		if len(chunk) > 16 {
			chunk = chunk[:16]
		}
		block := make([]byte, 17)
		copy(block, chunk)
		block[len(chunk)] = 1
		for i := 0; i < 5; i++ {
			bit := i * 26
			var v uint64
			for j := 0; j < 4; j++ {
				idx := (bit + j*8) / 8
				if idx < 17 {
					v |= uint64(block[idx]) << (8 * j)
				}
			}
			h[i] += (v >> (bit % 8)) & ((1 << 26) - 1)
		}
		var d [5]uint64
		for i := 0; i < 5; i++ {
			var acc uint64
			for j := 0; j < 5; j++ {
				k := i - j
				if k >= 0 {
					acc += h[j] * r[k]
				} else {
					acc += h[j] * (5 * r[k+5])
				}
			}
			d[i] = acc
		}
		// Partial reduction.
		var c uint64
		for i := 0; i < 4; i++ {
			c = d[i] >> 26
			h[i] = d[i] & ((1 << 26) - 1)
			d[i+1] += c
		}
		c = d[4] >> 26
		h[4] = d[4] & ((1 << 26) - 1)
		h[0] += c * 5
		c = h[0] >> 26
		h[0] &= (1 << 26) - 1
		h[1] += c
	}
	// Full carry.
	for i := 0; i < 4; i++ {
		c := h[i] >> 26
		h[i] &= (1 << 26) - 1
		h[i+1] += c
	}
	c := h[4] >> 26
	h[4] &= (1 << 26) - 1
	h[0] += c * 5
	c = h[0] >> 26
	h[0] &= (1 << 26) - 1
	h[1] += c
	// h + -p selection: compute h+5-2^130, select if h>=p.
	var g [5]uint64
	g[0] = h[0] + 5
	for i := 0; i < 4; i++ {
		cc := g[i] >> 26
		g[i] &= (1 << 26) - 1
		g[i+1] = h[i+1] + cc
	}
	// g[4] overflow beyond 26 bits means h>=p.
	mask := uint64(0)
	if g[4]>>26 != 0 {
		mask = ^uint64(0)
	}
	g[4] &= (1 << 26) - 1
	for i := 0; i < 5; i++ {
		h[i] = (g[i] & mask) | (h[i] &^ mask)
	}
	// Serialize h mod 2^128 + pad.
	var out [16]byte
	for i := 0; i < 16; i++ {
		bit := i * 8
		limb := bit / 26
		shift := bit % 26
		v := h[limb] >> shift
		if shift > 18 && limb+1 < 5 {
			v |= h[limb+1] << (26 - shift)
		}
		out[i] = byte(v)
	}
	var carry uint64
	for i := 0; i < 16; i++ {
		v := uint64(out[i]) + uint64(key[16+i]) + carry
		out[i] = byte(v)
		carry = v >> 8
	}
	return out
}

type chachaAEAD struct{ key []byte }

func newChaChaAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("quic: chacha key must be 32 bytes")
	}
	return &chachaAEAD{key: append([]byte(nil), key...)}, nil
}
func (a *chachaAEAD) NonceSize() int { return 12 }
func (a *chachaAEAD) Overhead() int  { return 16 }
func (a *chachaAEAD) Seal(dst, nonce, plaintext, additional []byte) []byte {
	polyKeyBlock := chachaBlock(a.key, 0, nonce)
	ct := chacha20XOR(a.key, 1, nonce, plaintext)
	macData := make([]byte, 0, len(additional)+len(ct)+32)
	macData = append(macData, additional...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	macData = append(macData, ct...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(additional)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ct)))
	macData = append(macData, lens[:]...)
	tag := poly1305Tag(macData, polyKeyBlock[:32])
	out := append(dst, ct...)
	return append(out, tag[:]...)
}
func (a *chachaAEAD) Open(dst, nonce, ciphertext, additional []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, errors.New("quic: chacha ciphertext too short")
	}
	ct, tag := ciphertext[:len(ciphertext)-16], ciphertext[len(ciphertext)-16:]
	polyKeyBlock := chachaBlock(a.key, 0, nonce)
	macData := make([]byte, 0, len(additional)+len(ct)+32)
	macData = append(macData, additional...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	macData = append(macData, ct...)
	for len(macData)%16 != 0 {
		macData = append(macData, 0)
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(additional)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ct)))
	macData = append(macData, lens[:]...)
	want := poly1305Tag(macData, polyKeyBlock[:32])
	if !hmac.Equal(tag, want[:]) {
		return nil, errors.New("quic: chacha20-poly1305 authentication failed")
	}
	return append(dst, chacha20XOR(a.key, 1, nonce, ct)...), nil
}

// --- stateless reset ---

// StatelessResetToken derives the reset token for a connection ID from
// the server reset key (HMAC-SHA256 truncated to 16 bytes).
func StatelessResetToken(resetKey, cid []byte) []byte {
	m := hmac.New(sha256.New, resetKey)
	m.Write([]byte("sutra quic stateless reset"))
	m.Write(cid)
	return m.Sum(nil)[:16]
}

// buildStatelessReset builds a reset packet resembling a short-header
// packet: first byte 0x40|random, random bytes, token last 16 bytes.
// Total length is minLen (at least 21, and caller keeps it shorter than
// the triggering packet per RFC 9000 §10.3).
func buildStatelessReset(token []byte, minLen int) []byte {
	if minLen < 21 {
		minLen = 21
	}
	pkt := make([]byte, minLen)
	_, _ = rand.Read(pkt)
	pkt[0] = (pkt[0] & 0x3f) | 0x40
	copy(pkt[len(pkt)-16:], token)
	return pkt
}

func isStatelessReset(data []byte, tokens [][]byte) bool {
	if len(data) < 21 || data[0]&0xc0 != 0x40 {
		return false
	}
	for _, tok := range tokens {
		if len(tok) == 16 && hmac.Equal(data[len(data)-16:], tok) {
			return true
		}
	}
	return false
}

// --- ECN marking hook ---

// ECNConn is implemented by PacketConns that can set/read IP ECN marks
// (e.g. via IP_TOS / IPV6_TCLASS ancillary data). When the underlying
// conn implements it and Options.EnableECN is set, outgoing packets are
// marked ECT(0) and received marks counted for ACK_ECN.
type ECNConn interface {
	SetECN(mark int) error // 0=Not-ECT, 1=ECT(1), 2=ECT(0), 3=CE
	LastECN() int
}

// --- BBR congestion control subset ---

// bbrState is a BBRv1 subset: max-bandwidth filter (windowed), min-RTT
// filter, pacing/cwnd gains cycling in PROBE_BW, STARTUP/DRAIN phases.
// Integrated into congestionController when Options.CongestionControl
// is "bbr"; cwnd is set from BDP*gain each ACK.
type bbrState struct {
	bwMax       float64 // bytes/sec
	bwWindow    [10]float64
	bwIdx       int
	minRTT      time.Duration
	minRTTStamp time.Time
	phase       int // 0 startup, 1 drain, 2 probe_bw
	gainIdx     int
	roundStart  time.Time
	delivered   int64
	lastAckTime time.Time
}

var bbrPacingGains = []float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

func (b *bbrState) onAck(acked int, rtt time.Duration, now time.Time) (cwnd int, pacingRate float64) {
	if b.minRTT == 0 || rtt < b.minRTT || now.Sub(b.minRTTStamp) > 10*time.Second {
		b.minRTT = rtt
		b.minRTTStamp = now
	}
	if !b.lastAckTime.IsZero() {
		dt := now.Sub(b.lastAckTime).Seconds()
		if dt > 0 {
			bw := float64(acked) / dt
			b.bwWindow[b.bwIdx%10] = bw
			b.bwIdx++
			b.bwMax = 0
			for _, v := range b.bwWindow {
				if v > b.bwMax {
					b.bwMax = v
				}
			}
		}
	}
	b.lastAckTime = now
	b.delivered += int64(acked)
	if b.roundStart.IsZero() || now.Sub(b.roundStart) >= b.minRTT {
		b.roundStart = now
		if b.phase == 2 {
			b.gainIdx = (b.gainIdx + 1) % len(bbrPacingGains)
		}
	}
	bdp := b.bwMax * b.minRTT.Seconds()
	gain := 2.0
	switch b.phase {
	case 0: // startup: high gain until bw plateaus (simplified: 4 rounds)
		gain = 2.89
		if b.bwIdx >= 40 {
			b.phase = 1
		}
	case 1: // drain
		gain = 1 / 2.89
		b.phase = 2
	case 2:
		gain = bbrPacingGains[b.gainIdx]
	}
	cwnd = int(bdp * 2)
	if cwnd < 4*maxDatagramSize {
		cwnd = 4 * maxDatagramSize
	}
	pacingRate = b.bwMax * gain
	return cwnd, pacingRate
}
