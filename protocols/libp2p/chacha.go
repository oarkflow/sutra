package libp2p

// ChaCha20-Poly1305 AEAD implemented in-package from RFC 8439 because
// the Go standard library does not export it and this package is
// zero-dependency. It is a straightforward (not constant-time-tuned,
// not SIMD) implementation: correct against the RFC test vectors in
// chacha_test.go, but not a substitute for an audited AEAD in
// performance- or side-channel-critical deployments.

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/oarkflow/sutra/kernel"
)

// Sizes for ChaCha20-Poly1305 (RFC 8439 §2.8).
const (
	ChaChaKeySize   = 32
	ChaChaNonceSize = 12
	Poly1305TagSize = 16
)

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

// chacha20Block returns the 64-byte ChaCha20 block for key/nonce and
// the given 32-bit block counter (RFC 8439 §2.3).
func chacha20Block(key, nonce []byte, counter uint32) [64]byte {
	var st [16]uint32
	st[0], st[1], st[2], st[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		st[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	st[12] = counter
	for i := 0; i < 3; i++ {
		st[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	work := st
	for i := 0; i < 10; i++ {
		quarterRound(&work, 0, 4, 8, 12)
		quarterRound(&work, 1, 5, 9, 13)
		quarterRound(&work, 2, 6, 10, 14)
		quarterRound(&work, 3, 7, 11, 15)
		quarterRound(&work, 0, 5, 10, 15)
		quarterRound(&work, 1, 6, 11, 12)
		quarterRound(&work, 2, 7, 8, 13)
		quarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], work[i]+st[i])
	}
	return out
}

// chacha20XOR encrypts/decrypts src starting at block counter.
func chacha20XOR(key, nonce []byte, counter uint32, src []byte) []byte {
	out := make([]byte, len(src))
	for off := 0; off < len(src); off += 64 {
		block := chacha20Block(key, nonce, counter)
		counter++
		n := len(src) - off
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			out[off+i] = src[off+i] ^ block[i]
		}
	}
	return out
}

var poly1305P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))

// poly1305Tag computes the Poly1305 one-time authenticator (RFC 8439
// §2.5) over msg with the 32-byte one-time key. Implemented with
// math/big for clarity; the clamp and 2^128 block bit follow the RFC.
func poly1305Tag(oneTimeKey, msg []byte) [16]byte {
	rBytes := append([]byte(nil), oneTimeKey[:16]...)
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252
	// Little-endian to big.Int via reversal.
	leToInt := func(b []byte) *big.Int {
		rev := make([]byte, len(b))
		for i, v := range b {
			rev[len(b)-1-i] = v
		}
		return new(big.Int).SetBytes(rev)
	}
	r := leToInt(rBytes)
	s := leToInt(oneTimeKey[16:32])
	acc := new(big.Int)
	for off := 0; off < len(msg); off += 16 {
		end := off + 16
		if end > len(msg) {
			end = len(msg)
		}
		block := msg[off:end]
		n := leToInt(block)
		n.Add(n, new(big.Int).Lsh(big.NewInt(1), uint(8*len(block))))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305P)
	}
	acc.Add(acc, s)
	// Low 128 bits, little-endian.
	be := acc.Bytes()
	var out [16]byte
	for i := 0; i < 16 && i < len(be); i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

func pad16(b []byte) []byte {
	if r := len(b) % 16; r != 0 {
		return make([]byte, 16-r)
	}
	return nil
}

func poly1305AEADTag(key, nonce, ciphertext, additionalData []byte) [16]byte {
	block0 := chacha20Block(key, nonce, 0)
	var macData []byte
	macData = append(macData, additionalData...)
	macData = append(macData, pad16(additionalData)...)
	macData = append(macData, ciphertext...)
	macData = append(macData, pad16(ciphertext)...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	macData = append(macData, lens[:]...)
	return poly1305Tag(block0[:32], macData)
}

func checkChaChaArgs(key, nonce []byte) error {
	if len(key) != ChaChaKeySize {
		return fmt.Errorf("%w: chacha20-poly1305 key %d bytes, want %d", kernel.ErrMalformed, len(key), ChaChaKeySize)
	}
	if len(nonce) != ChaChaNonceSize {
		return fmt.Errorf("%w: chacha20-poly1305 nonce %d bytes, want %d", kernel.ErrMalformed, len(nonce), ChaChaNonceSize)
	}
	return nil
}

// ChaCha20Poly1305Seal encrypts plaintext and appends the 16-byte
// Poly1305 tag (RFC 8439 §2.8 AEAD construction).
func ChaCha20Poly1305Seal(key, nonce, plaintext, additionalData []byte) ([]byte, error) {
	if err := checkChaChaArgs(key, nonce); err != nil {
		return nil, err
	}
	ct := chacha20XOR(key, nonce, 1, plaintext)
	tag := poly1305AEADTag(key, nonce, ct, additionalData)
	return append(ct, tag[:]...), nil
}

// ChaCha20Poly1305Open verifies the tag (constant-time compare) and
// decrypts. Any tampering with ciphertext, tag or additional data is
// an error and no plaintext is returned.
func ChaCha20Poly1305Open(key, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if err := checkChaChaArgs(key, nonce); err != nil {
		return nil, err
	}
	if len(ciphertext) < Poly1305TagSize {
		return nil, fmt.Errorf("%w: chacha20-poly1305 ciphertext %d bytes shorter than tag", kernel.ErrMalformed, len(ciphertext))
	}
	ct, tag := ciphertext[:len(ciphertext)-Poly1305TagSize], ciphertext[len(ciphertext)-Poly1305TagSize:]
	want := poly1305AEADTag(key, nonce, ct, additionalData)
	if subtle.ConstantTimeCompare(tag, want[:]) != 1 {
		return nil, fmt.Errorf("%w: chacha20-poly1305 authentication failed", kernel.ErrMalformed)
	}
	return chacha20XOR(key, nonce, 1, ct), nil
}
