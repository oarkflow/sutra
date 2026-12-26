package ssh

// ChaCha20 (RFC 8439) and Poly1305 implemented from scratch: the
// standard library has neither, and chacha20-poly1305@openssh.com
// (PROTOCOL.chacha20poly1305) needs both. Poly1305 uses the classic
// 26-bit-limb (donna-32 style) arithmetic: fixed-size limb operations
// with no secret-dependent branches or table lookups, though Go
// compiler output is not formally constant-time.

import (
	"encoding/binary"
	"math/bits"
)

// chacha20Block computes one 64-byte ChaCha20 block. nonce is the
// 12-byte IETF nonce; counter is the 32-bit block counter.
func chacha20Block(key, nonce []byte, counter uint32, out *[64]byte) {
	var state [16]uint32
	state[0] = 0x61707865 // "expa"
	state[1] = 0x3320646e // "nd 3"
	state[2] = 0x79622d32 // "2-by"
	state[3] = 0x6b206574 // "te k"
	for i := 0; i < 8; i++ {
		state[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	state[12] = counter
	for i := 0; i < 3; i++ {
		state[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	work := state
	qr := func(a, b, c, d int) {
		work[a] += work[b]
		work[d] = bits.RotateLeft32(work[d]^work[a], 16)
		work[c] += work[d]
		work[b] = bits.RotateLeft32(work[b]^work[c], 12)
		work[a] += work[b]
		work[d] = bits.RotateLeft32(work[d]^work[a], 8)
		work[c] += work[d]
		work[b] = bits.RotateLeft32(work[b]^work[c], 7)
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
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], work[i]+state[i])
	}
}

// chacha20XOR XORs src with the ChaCha20 keystream starting at the
// given block counter, writing to dst (which may alias src).
func chacha20XOR(dst, src, key, nonce []byte, counter uint32) {
	var block [64]byte
	for len(src) > 0 {
		chacha20Block(key, nonce, counter, &block)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ block[i]
		}
		dst = dst[n:]
		src = src[n:]
	}
}

// poly1305Tag computes the Poly1305 one-time authenticator of msg
// under the 32-byte one-time key (r || s), per RFC 8439 §2.5.
func poly1305Tag(key, msg []byte) [16]byte {
	// Load r with clamping, in 26-bit limbs.
	t0 := binary.LittleEndian.Uint32(key[0:])
	t1 := binary.LittleEndian.Uint32(key[4:])
	t2 := binary.LittleEndian.Uint32(key[8:])
	t3 := binary.LittleEndian.Uint32(key[12:])
	r0 := uint64(t0 & 0x3ffffff)
	r1 := uint64(((t0 >> 26) | (t1 << 6)) & 0x3ffff03)
	r2 := uint64(((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff)
	r3 := uint64(((t2 >> 14) | (t3 << 18)) & 0x3f03fff)
	r4 := uint64((t3 >> 8) & 0x00fffff)
	s1, s2, s3, s4 := r1*5, r2*5, r3*5, r4*5

	var h0, h1, h2, h3, h4 uint64
	for len(msg) > 0 {
		n := len(msg)
		if n > 16 {
			n = 16
		}
		var block [16]byte
		copy(block[:], msg[:n])
		hibit := uint64(1) << 24 // 2^128 in limb terms for a full block
		if n < 16 {
			block[n] = 1
			hibit = 0
		}
		b0 := binary.LittleEndian.Uint32(block[0:])
		b1 := binary.LittleEndian.Uint32(block[4:])
		b2 := binary.LittleEndian.Uint32(block[8:])
		b3 := binary.LittleEndian.Uint32(block[12:])
		h0 += uint64(b0 & 0x3ffffff)
		h1 += uint64(((b0 >> 26) | (b1 << 6)) & 0x3ffffff)
		h2 += uint64(((b1 >> 20) | (b2 << 12)) & 0x3ffffff)
		h3 += uint64(((b2 >> 14) | (b3 << 18)) & 0x3ffffff)
		h4 += uint64(b3>>8) | hibit

		d0 := h0*r0 + h1*s4 + h2*s3 + h3*s2 + h4*s1
		d1 := h0*r1 + h1*r0 + h2*s4 + h3*s3 + h4*s2
		d2 := h0*r2 + h1*r1 + h2*r0 + h3*s4 + h4*s3
		d3 := h0*r3 + h1*r2 + h2*r1 + h3*r0 + h4*s4
		d4 := h0*r4 + h1*r3 + h2*r2 + h3*r1 + h4*r0

		var c uint64
		c = d0 >> 26
		h0 = d0 & 0x3ffffff
		d1 += c
		c = d1 >> 26
		h1 = d1 & 0x3ffffff
		d2 += c
		c = d2 >> 26
		h2 = d2 & 0x3ffffff
		d3 += c
		c = d3 >> 26
		h3 = d3 & 0x3ffffff
		d4 += c
		c = d4 >> 26
		h4 = d4 & 0x3ffffff
		h0 += c * 5
		c = h0 >> 26
		h0 &= 0x3ffffff
		h1 += c

		msg = msg[n:]
	}

	// Full carry propagation.
	var c uint64
	c = h1 >> 26
	h1 &= 0x3ffffff
	h2 += c
	c = h2 >> 26
	h2 &= 0x3ffffff
	h3 += c
	c = h3 >> 26
	h3 &= 0x3ffffff
	h4 += c
	c = h4 >> 26
	h4 &= 0x3ffffff
	h0 += c * 5
	c = h0 >> 26
	h0 &= 0x3ffffff
	h1 += c

	// Compute h + -p and select h if h < p, else h-p, without branches
	// on the comparison result (mask arithmetic).
	g0 := h0 + 5
	c = g0 >> 26
	g0 &= 0x3ffffff
	g1 := h1 + c
	c = g1 >> 26
	g1 &= 0x3ffffff
	g2 := h2 + c
	c = g2 >> 26
	g2 &= 0x3ffffff
	g3 := h3 + c
	c = g3 >> 26
	g3 &= 0x3ffffff
	g4 := h4 + c - (1 << 26)

	// If h >= p then g4 does not borrow (top bit clear): mask = all 1s
	// selects g; otherwise mask = 0 selects h.
	mask := (g4 >> 63) - 1 // borrow -> g4 huge -> mask 0; else ^uint64(0)
	nmask := ^mask
	h0 = (h0 & nmask) | (g0 & mask)
	h1 = (h1 & nmask) | (g1 & mask)
	h2 = (h2 & nmask) | (g2 & mask)
	h3 = (h3 & nmask) | (g3 & mask)
	h4 = (h4 & nmask) | (g4 & mask)

	// Serialize h mod 2^128 and add s (key[16:]) mod 2^128.
	f0 := h0 | (h1 << 26)
	f1 := (h1 >> 6) | (h2 << 20)
	f2 := (h2 >> 12) | (h3 << 14)
	f3 := (h3 >> 18) | (h4 << 8)
	var tag [16]byte
	acc := uint64(uint32(f0)) + uint64(binary.LittleEndian.Uint32(key[16:]))
	binary.LittleEndian.PutUint32(tag[0:], uint32(acc))
	acc = (acc >> 32) + uint64(uint32(f1)) + uint64(binary.LittleEndian.Uint32(key[20:]))
	binary.LittleEndian.PutUint32(tag[4:], uint32(acc))
	acc = (acc >> 32) + uint64(uint32(f2)) + uint64(binary.LittleEndian.Uint32(key[24:]))
	binary.LittleEndian.PutUint32(tag[8:], uint32(acc))
	acc = (acc >> 32) + uint64(uint32(f3)) + uint64(binary.LittleEndian.Uint32(key[28:]))
	binary.LittleEndian.PutUint32(tag[12:], uint32(acc))
	return tag
}

// chachaPolySeal encrypts one SSH packet for
// chacha20-poly1305@openssh.com (PROTOCOL.chacha20poly1305): the
// 64-byte key splits into K_2 (first 32 bytes, payload) and K_1
// (last 32 bytes, packet length). The nonce is the packet sequence
// number as a 64-bit big-endian integer in the last 8 bytes of the
// 12-byte ChaCha20 nonce. The length is encrypted with K_1 at counter
// 0; the Poly1305 one-time key is the first 32 bytes of the K_2
// counter-0 block; the body is encrypted with K_2 starting at counter
// 1; the tag covers the encrypted length and body.
//
// plain is length-field || body; the result is ciphertext || tag.
func chachaPolySeal(key []byte, seq uint32, plain []byte) []byte {
	k2, k1 := key[:32], key[32:64]
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(seq))
	out := make([]byte, len(plain)+16)
	chacha20XOR(out[:4], plain[:4], k1, nonce[:], 0)
	var polyBlock [64]byte
	chacha20Block(k2, nonce[:], 0, &polyBlock)
	chacha20XOR(out[4:len(plain)], plain[4:], k2, nonce[:], 1)
	tag := poly1305Tag(polyBlock[:32], out[:len(plain)])
	copy(out[len(plain):], tag[:])
	return out
}

// chachaPolyLength decrypts just the 4-byte packet length field.
func chachaPolyLength(key []byte, seq uint32, encLen []byte) uint32 {
	k1 := key[32:64]
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(seq))
	var dec [4]byte
	chacha20XOR(dec[:], encLen, k1, nonce[:], 0)
	return binary.BigEndian.Uint32(dec[:])
}

// chachaPolyOpen verifies and decrypts a packet whose encrypted
// length+body is ct and whose tag is tag. Returns the body plaintext.
func chachaPolyOpen(key []byte, seq uint32, ct, tag []byte) ([]byte, bool) {
	k2 := key[:32]
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(seq))
	var polyBlock [64]byte
	chacha20Block(k2, nonce[:], 0, &polyBlock)
	want := poly1305Tag(polyBlock[:32], ct)
	if !constantTimeEqual(want[:], tag) {
		return nil, false
	}
	body := make([]byte, len(ct)-4)
	chacha20XOR(body, ct[4:], k2, nonce[:], 1)
	return body, true
}

func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
