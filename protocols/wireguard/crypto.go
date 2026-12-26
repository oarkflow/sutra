package wireguard

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

// --- ChaCha20 (RFC 8439), from scratch: Go's stdlib has no chacha20. ---

func quarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = bits.RotateLeft32(s[d], 16)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = bits.RotateLeft32(s[b], 12)
	s[a] += s[b]
	s[d] ^= s[a]
	s[d] = bits.RotateLeft32(s[d], 8)
	s[c] += s[d]
	s[b] ^= s[c]
	s[b] = bits.RotateLeft32(s[b], 7)
}

func chachaState(key [32]byte, nonce [12]byte, counter uint32) [16]uint32 {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 // "expand 32-byte k"
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	s[12] = counter
	for i := 0; i < 3; i++ {
		s[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	return s
}

func chachaRounds(s *[16]uint32) {
	for i := 0; i < 10; i++ {
		quarterRound(s, 0, 4, 8, 12)
		quarterRound(s, 1, 5, 9, 13)
		quarterRound(s, 2, 6, 10, 14)
		quarterRound(s, 3, 7, 11, 15)
		quarterRound(s, 0, 5, 10, 15)
		quarterRound(s, 1, 6, 11, 12)
		quarterRound(s, 2, 7, 8, 13)
		quarterRound(s, 3, 4, 9, 14)
	}
}

// ChaCha20Block returns the 64-byte keystream block (RFC 8439 §2.3).
func ChaCha20Block(key [32]byte, nonce [12]byte, counter uint32) [64]byte {
	s := chachaState(key, nonce, counter)
	orig := s
	chachaRounds(&s)
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], s[i]+orig[i])
	}
	return out
}

// HChaCha20 derives a subkey from key and a 16-byte nonce (draft
// arciszewski-xchacha-03 §2.2); output is state words 0-3 and 12-15
// after the rounds, without the feed-forward addition.
func HChaCha20(key [32]byte, nonce [16]byte) [32]byte {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	for i := 0; i < 4; i++ {
		s[12+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	chachaRounds(&s)
	var out [32]byte
	for i, w := range []int{0, 1, 2, 3, 12, 13, 14, 15} {
		binary.LittleEndian.PutUint32(out[i*4:], s[w])
	}
	return out
}

// ChaCha20XOR encrypts/decrypts src with ChaCha20 starting at counter.
func ChaCha20XOR(key [32]byte, nonce [12]byte, counter uint32, src []byte) []byte {
	out := make([]byte, len(src))
	chacha20XORInto(out, key, nonce, counter, src)
	return out
}

func chacha20XORInto(out []byte, key [32]byte, nonce [12]byte, counter uint32, src []byte) {
	for i := 0; i < len(src); i += 64 {
		block := ChaCha20Block(key, nonce, counter)
		counter++
		chunk := src[i:]
		if len(chunk) > 64 {
			chunk = chunk[:64]
		}
		dst := out[i : i+len(chunk)]
		j := 0
		for ; j+4 <= len(chunk); j += 4 {
			binary.LittleEndian.PutUint32(dst[j:],
				binary.LittleEndian.Uint32(chunk[j:])^binary.LittleEndian.Uint32(block[j:]))
		}
		for ; j < len(chunk); j++ {
			dst[j] = chunk[j] ^ block[j]
		}
	}
}

// --- Poly1305 (RFC 8439 §2.5), from scratch. ---
//
// Constant-time 26-bit limb implementation (5 limbs, radix 2^26, in
// the style of poly1305-donna-32): the accumulator h and clamped r are
// held in uint64 limbs, each block does h = (h + m) * r mod (2^130-5)
// with a fixed sequence of multiplications, additions and shifts, and
// the final conditional subtraction of p uses a mask derived from the
// borrow bit rather than a branch. There are no secret-dependent
// branches, table lookups, divisions or early exits; the only branches
// depend on the (public) message length. Go compiler/hardware caveat:
// this is constant-time at the source level assuming uint64 multiply
// and shift are data-independent on the target, which holds on all
// mainstream amd64/arm64 parts; it is not a formal guarantee.
//
// Limb bounds: after the per-block partial reduction h limbs are
// < 2^27, r limbs < 2^26 (r4 < 2^20 after clamping), s_i = 5*r_i
// < 2^29, so each product is < 2^56 and a 5-term dot product < 2^59,
// far inside uint64.

const polyMask26 = (1 << 26) - 1

// Poly1305 computes the 16-byte one-time authenticator tag.
func Poly1305(msg []byte, key [32]byte) [16]byte {
	var st poly1305State
	st.init(key)
	st.update(msg)
	return st.final()
}

// poly1305State is the incremental form, so the AEAD can MAC
// aad||pad||ciphertext||pad||lengths without copying them together.
type poly1305State struct {
	r0, r1, r2, r3, r4 uint64
	s1, s2, s3, s4     uint64 // 5*r_i
	h0, h1, h2, h3, h4 uint64
	pad                [4]uint32 // s = key[16:], added at the end
	buf                [16]byte
	bufLen             int
}

func (st *poly1305State) init(key [32]byte) {
	// Load and clamp r: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff.
	// The masks below fold the clamp into the limb extraction.
	t0 := uint64(binary.LittleEndian.Uint32(key[0:]))
	t1 := uint64(binary.LittleEndian.Uint32(key[4:]))
	t2 := uint64(binary.LittleEndian.Uint32(key[8:]))
	t3 := uint64(binary.LittleEndian.Uint32(key[12:]))
	st.r0 = t0 & 0x3ffffff
	st.r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03
	st.r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff
	st.r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff
	st.r4 = (t3 >> 8) & 0x00fffff
	st.s1, st.s2, st.s3, st.s4 = st.r1*5, st.r2*5, st.r3*5, st.r4*5
	for i := 0; i < 4; i++ {
		st.pad[i] = binary.LittleEndian.Uint32(key[16+i*4:])
	}
}

func (st *poly1305State) update(p []byte) {
	if st.bufLen > 0 {
		n := copy(st.buf[st.bufLen:], p)
		st.bufLen += n
		p = p[n:]
		if st.bufLen == 16 {
			st.processBlock(st.buf, true)
			st.bufLen = 0
		}
	}
	for len(p) >= 16 {
		var block [16]byte
		copy(block[:], p[:16])
		st.processBlock(block, true)
		p = p[16:]
	}
	if len(p) > 0 {
		st.bufLen = copy(st.buf[:], p)
	}
}

// processBlock does h = (h + block) * r mod (2^130-5). For a partial
// final block the caller has already set the appended 0x01 byte and
// full is false; for a full block the 2^128 term is added here.
func (st *poly1305State) processBlock(block [16]byte, full bool) {
	r0, r1, r2, r3, r4 := st.r0, st.r1, st.r2, st.r3, st.r4
	s1, s2, s3, s4 := st.s1, st.s2, st.s3, st.s4
	h0, h1, h2, h3, h4 := st.h0, st.h1, st.h2, st.h3, st.h4
	m0 := uint64(binary.LittleEndian.Uint32(block[0:]))
	m1 := uint64(binary.LittleEndian.Uint32(block[4:]))
	m2 := uint64(binary.LittleEndian.Uint32(block[8:]))
	m3 := uint64(binary.LittleEndian.Uint32(block[12:]))
	h0 += m0 & 0x3ffffff
	h1 += ((m0 >> 26) | (m1 << 6)) & 0x3ffffff
	h2 += ((m1 >> 20) | (m2 << 12)) & 0x3ffffff
	h3 += ((m2 >> 14) | (m3 << 18)) & 0x3ffffff
	h4 += (m3 >> 8) & 0x3ffffff
	if full {
		h4 += 1 << 24 // the 2^128 term
	}

	// h *= r (mod 2^130-5): terms wrapping past limb 4 fold
	// back multiplied by 5 (s_i = 5*r_i).
	d0 := h0*r0 + h1*s4 + h2*s3 + h3*s2 + h4*s1
	d1 := h0*r1 + h1*r0 + h2*s4 + h3*s3 + h4*s2
	d2 := h0*r2 + h1*r1 + h2*r0 + h3*s4 + h4*s3
	d3 := h0*r3 + h1*r2 + h2*r1 + h3*r0 + h4*s4
	d4 := h0*r4 + h1*r3 + h2*r2 + h3*r1 + h4*r0

	// Partial carry propagation.
	c := d0 >> 26
	h0 = d0 & polyMask26
	d1 += c
	c = d1 >> 26
	h1 = d1 & polyMask26
	d2 += c
	c = d2 >> 26
	h2 = d2 & polyMask26
	d3 += c
	c = d3 >> 26
	h3 = d3 & polyMask26
	d4 += c
	c = d4 >> 26
	h4 = d4 & polyMask26
	h0 += c * 5
	c = h0 >> 26
	h0 &= polyMask26
	h1 += c
	st.h0, st.h1, st.h2, st.h3, st.h4 = h0, h1, h2, h3, h4
}

func (st *poly1305State) final() [16]byte {
	if st.bufLen > 0 {
		block := st.buf
		for i := st.bufLen; i < 16; i++ {
			block[i] = 0
		}
		block[st.bufLen] = 1 // appended 2^(8n) term
		st.processBlock(block, false)
		st.bufLen = 0
	}
	h0, h1, h2, h3, h4 := st.h0, st.h1, st.h2, st.h3, st.h4

	// Full carry propagation.
	c := h1 >> 26
	h1 &= polyMask26
	h2 += c
	c = h2 >> 26
	h2 &= polyMask26
	h3 += c
	c = h3 >> 26
	h3 &= polyMask26
	h4 += c
	c = h4 >> 26
	h4 &= polyMask26
	h0 += c * 5
	c = h0 >> 26
	h0 &= polyMask26
	h1 += c

	// Compute g = h + 5 - 2^130 (= h - p) and select g iff h >= p,
	// i.e. iff the subtraction did not borrow (top bit of g4 clear).
	g0 := h0 + 5
	c = g0 >> 26
	g0 &= polyMask26
	g1 := h1 + c
	c = g1 >> 26
	g1 &= polyMask26
	g2 := h2 + c
	c = g2 >> 26
	g2 &= polyMask26
	g3 := h3 + c
	c = g3 >> 26
	g3 &= polyMask26
	g4 := h4 + c - (1 << 26) // 2^130 in limb-4 units (weight 2^104)
	// neg = 1 if h < p (borrow), else 0. sel = all-ones iff h >= p.
	neg := g4 >> 63
	sel := neg - 1
	notSel := ^sel
	h0 = (h0 & notSel) | (g0 & sel)
	h1 = (h1 & notSel) | (g1 & sel)
	h2 = (h2 & notSel) | (g2 & sel)
	h3 = (h3 & notSel) | (g3 & sel)
	h4 = (h4 & notSel) | (g4 & sel)

	// Serialize h mod 2^128 and add s = key[16:] (mod 2^128).
	f0 := uint64(uint32(h0 | (h1 << 26)))
	f1 := uint64(uint32((h1 >> 6) | (h2 << 20)))
	f2 := uint64(uint32((h2 >> 12) | (h3 << 14)))
	f3 := uint64(uint32((h3 >> 18) | (h4 << 8)))
	acc := f0 + uint64(st.pad[0])
	var tag [16]byte
	binary.LittleEndian.PutUint32(tag[0:], uint32(acc))
	acc = (acc >> 32) + f1 + uint64(st.pad[1])
	binary.LittleEndian.PutUint32(tag[4:], uint32(acc))
	acc = (acc >> 32) + f2 + uint64(st.pad[2])
	binary.LittleEndian.PutUint32(tag[8:], uint32(acc))
	acc = (acc >> 32) + f3 + uint64(st.pad[3])
	binary.LittleEndian.PutUint32(tag[12:], uint32(acc))
	return tag
}

// --- ChaCha20-Poly1305 AEAD (RFC 8439 §2.8) and XChaCha20-Poly1305. ---

var zeroPad16 [16]byte

func aeadTag(key [32]byte, nonce [12]byte, aad, ciphertext []byte) [16]byte {
	otk := ChaCha20Block(key, nonce, 0)
	var polyKey [32]byte
	copy(polyKey[:], otk[:32])
	var st poly1305State
	st.init(polyKey)
	st.update(aad)
	if rem := len(aad) % 16; rem != 0 {
		st.update(zeroPad16[:16-rem])
	}
	st.update(ciphertext)
	if rem := len(ciphertext) % 16; rem != 0 {
		st.update(zeroPad16[:16-rem])
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ciphertext)))
	st.update(lens[:])
	return st.final()
}

// ChaCha20Poly1305Seal returns ciphertext||tag(16).
func ChaCha20Poly1305Seal(key [32]byte, nonce [12]byte, plaintext, aad []byte) []byte {
	out := make([]byte, len(plaintext)+16)
	chacha20XORInto(out, key, nonce, 1, plaintext)
	tag := aeadTag(key, nonce, aad, out[:len(plaintext)])
	copy(out[len(plaintext):], tag[:])
	return out
}

var ErrDecrypt = errors.New("wireguard: AEAD decryption failed")

// ChaCha20Poly1305Open verifies and decrypts ciphertext||tag.
func ChaCha20Poly1305Open(key [32]byte, nonce [12]byte, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < 16 {
		return nil, ErrDecrypt
	}
	ct, tag := ciphertext[:len(ciphertext)-16], ciphertext[len(ciphertext)-16:]
	want := aeadTag(key, nonce, aad, ct)
	if subtle.ConstantTimeCompare(tag, want[:]) != 1 {
		return nil, ErrDecrypt
	}
	return ChaCha20XOR(key, nonce, 1, ct), nil
}

func xchachaNonce(nonce [24]byte) ([16]byte, [12]byte) {
	var n16 [16]byte
	copy(n16[:], nonce[:16])
	var n12 [12]byte
	copy(n12[4:], nonce[16:])
	return n16, n12
}

// XChaCha20Poly1305Seal is the 24-byte-nonce variant WireGuard uses for
// handshake field encryption via derived keys and cookie replies.
func XChaCha20Poly1305Seal(key [32]byte, nonce [24]byte, plaintext, aad []byte) []byte {
	n16, n12 := xchachaNonce(nonce)
	return ChaCha20Poly1305Seal(HChaCha20(key, n16), n12, plaintext, aad)
}

func XChaCha20Poly1305Open(key [32]byte, nonce [24]byte, ciphertext, aad []byte) ([]byte, error) {
	n16, n12 := xchachaNonce(nonce)
	return ChaCha20Poly1305Open(HChaCha20(key, n16), n12, ciphertext, aad)
}

// --- BLAKE2s (RFC 7693), from scratch: stdlib has no blake2s. ---

var blake2sIV = [8]uint32{0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19}

var blake2sSigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

func blake2sG(v *[16]uint32, a, b, c, d int, x, y uint32) {
	v[a] = v[a] + v[b] + x
	v[d] = bits.RotateLeft32(v[d]^v[a], -16)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft32(v[b]^v[c], -12)
	v[a] = v[a] + v[b] + y
	v[d] = bits.RotateLeft32(v[d]^v[a], -8)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft32(v[b]^v[c], -7)
}

// BLAKE2s computes BLAKE2s with output size outLen (1..32); key may be
// nil or up to 32 bytes (keyed hashing, as WireGuard's Mac uses).
func BLAKE2s(outLen int, key []byte, data ...[]byte) []byte {
	if outLen < 1 || outLen > 32 || len(key) > 32 {
		panic("wireguard: invalid BLAKE2s parameters")
	}
	h := blake2sIV
	h[0] ^= 0x01010000 ^ uint32(len(key))<<8 ^ uint32(outLen)
	var buf [64]byte
	bufLen := 0
	var total uint64 // bytes compressed so far (excluding buffered tail)
	compress := func(block []byte, count uint64, last bool) {
		var m [16]uint32
		for i := 0; i < 16; i++ {
			m[i] = binary.LittleEndian.Uint32(block[i*4:])
		}
		var v [16]uint32
		copy(v[:8], h[:])
		copy(v[8:], blake2sIV[:])
		v[12] ^= uint32(count)
		v[13] ^= uint32(count >> 32)
		if last {
			v[14] = ^v[14]
		}
		for r := 0; r < 10; r++ {
			s := blake2sSigma[r]
			blake2sG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
			blake2sG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
			blake2sG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
			blake2sG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
			blake2sG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
			blake2sG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
			blake2sG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
			blake2sG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
		}
		for i := 0; i < 8; i++ {
			h[i] ^= v[i] ^ v[i+8]
		}
	}
	feed := func(p []byte) {
		for len(p) > 0 {
			if bufLen == 64 {
				total += 64
				compress(buf[:], total, false)
				bufLen = 0
			}
			n := copy(buf[bufLen:], p)
			bufLen += n
			p = p[n:]
		}
	}
	if len(key) > 0 {
		var kb [64]byte
		copy(kb[:], key)
		feed(kb[:])
		// key block counts as a full block but must not be compressed
		// until more data or finalization; feed() left it buffered.
	}
	for _, d := range data {
		feed(d)
	}
	total += uint64(bufLen)
	for i := bufLen; i < 64; i++ {
		buf[i] = 0
	}
	compress(buf[:], total, true)
	var full [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(full[i*4:], h[i])
	}
	out := make([]byte, outLen)
	copy(out, full[:outLen])
	return out
}

// Hash is BLAKE2s-256, WireGuard's Hash function.
func Hash(data ...[]byte) [32]byte {
	var out [32]byte
	copy(out[:], BLAKE2s(32, nil, data...))
	return out
}

// Mac is WireGuard's Mac: keyed BLAKE2s with 16-byte output.
func Mac(key [32]byte, data []byte) [16]byte {
	var out [16]byte
	copy(out[:], BLAKE2s(16, key[:], data))
	return out
}

// HMACBLAKE2s is HMAC over BLAKE2s-256 (block size 64).
func HMACBLAKE2s(key, data []byte) [32]byte {
	if len(key) > 64 {
		h := Hash(key)
		key = h[:]
	}
	var ipad, opad [64]byte
	for i := range ipad {
		var k byte
		if i < len(key) {
			k = key[i]
		}
		ipad[i] = k ^ 0x36
		opad[i] = k ^ 0x5c
	}
	inner := Hash(ipad[:], data)
	return Hash(opad[:], inner[:])
}

// hkdfBLAKE2s is WireGuard's Kdf: HKDF with HMAC-BLAKE2s, n outputs.
func hkdfBLAKE2s(salt [32]byte, ikm []byte, n int) [][32]byte {
	tau0 := HMACBLAKE2s(salt[:], ikm)
	outs := make([][32]byte, n)
	var prev []byte
	for i := 0; i < n; i++ {
		data := append(append([]byte{}, prev...), byte(i+1))
		outs[i] = HMACBLAKE2s(tau0[:], data)
		prev = outs[i][:]
	}
	return outs
}
