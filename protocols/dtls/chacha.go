package dtls

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
)

// ChaCha20-Poly1305 (RFC 8439) implemented in-package: the standard
// library exposes it only via golang.org/x/crypto, and this package
// is zero-dependency. Used by the DTLS 1.2 ChaCha suites (RFC 7905)
// and the DTLS 1.3 TLS_CHACHA20_POLY1305_SHA256 suite. The Poly1305
// arithmetic uses math/big and is not constant-time; the tag
// comparison is. That is a documented limitation, not a silent one.

func chachaQuarterRound(x *[16]uint32, a, b, c, d int) {
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 16)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 12)
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 8)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 7)
}

// chacha20Block is the RFC 8439 §2.3 block function: 32-byte key,
// 32-bit counter, 96-bit nonce, 64-byte output.
func chacha20Block(key []byte, counter uint32, nonce []byte) [64]byte {
	var state [16]uint32
	state[0] = 0x61707865
	state[1] = 0x3320646e
	state[2] = 0x79622d32
	state[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		state[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	state[12] = counter
	for i := 0; i < 3; i++ {
		state[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	work := state
	for i := 0; i < 10; i++ {
		chachaQuarterRound(&work, 0, 4, 8, 12)
		chachaQuarterRound(&work, 1, 5, 9, 13)
		chachaQuarterRound(&work, 2, 6, 10, 14)
		chachaQuarterRound(&work, 3, 7, 11, 15)
		chachaQuarterRound(&work, 0, 5, 10, 15)
		chachaQuarterRound(&work, 1, 6, 11, 12)
		chachaQuarterRound(&work, 2, 7, 8, 13)
		chachaQuarterRound(&work, 3, 4, 9, 14)
	}
	var out [64]byte
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], work[i]+state[i])
	}
	return out
}

func chacha20XOR(dst, src, key []byte, counter uint32, nonce []byte) {
	for len(src) > 0 {
		block := chacha20Block(key, counter, nonce)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ block[i]
		}
		dst, src = dst[n:], src[n:]
	}
}

var poly1305Prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))

// poly1305MAC computes the RFC 8439 §2.5 one-time authenticator.
func poly1305MAC(msg, key []byte) [16]byte {
	rBytes := append([]byte(nil), key[:16]...)
	// Clamp r.
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252
	// Little-endian to big.Int via reversal.
	rev := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[len(b)-1-i] = c
		}
		return out
	}
	r := new(big.Int).SetBytes(rev(rBytes))
	s := new(big.Int).SetBytes(rev(key[16:32]))
	acc := new(big.Int)
	for len(msg) > 0 {
		n := len(msg)
		if n > 16 {
			n = 16
		}
		block := append([]byte(nil), msg[:n]...)
		block = append(block, 1) // the appended 1 byte (2^(8n))
		acc.Add(acc, new(big.Int).SetBytes(rev(block)))
		acc.Mul(acc, r)
		acc.Mod(acc, poly1305Prime)
		msg = msg[n:]
	}
	acc.Add(acc, s)
	// Low 128 bits, little-endian.
	acc.Mod(acc, new(big.Int).Lsh(big.NewInt(1), 128))
	be := acc.Bytes()
	var out [16]byte
	for i := 0; i < len(be); i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

type chachaPolyAEAD struct{ key []byte }

func newChaChaPoly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("dtls: ChaCha20-Poly1305 key must be 32 bytes")
	}
	return &chachaPolyAEAD{key: append([]byte(nil), key...)}, nil
}

func (a *chachaPolyAEAD) NonceSize() int { return 12 }
func (a *chachaPolyAEAD) Overhead() int  { return 16 }

func (a *chachaPolyAEAD) polyKey(nonce []byte) []byte {
	block := chacha20Block(a.key, 0, nonce)
	return block[:32]
}

func (a *chachaPolyAEAD) tag(nonce, ciphertext, additionalData []byte) [16]byte {
	var macData []byte
	pad := func(b []byte) {
		macData = append(macData, b...)
		if rem := len(b) % 16; rem != 0 {
			macData = append(macData, make([]byte, 16-rem)...)
		}
	}
	pad(additionalData)
	pad(ciphertext)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	macData = append(macData, lens[:]...)
	return poly1305MAC(macData, a.polyKey(nonce))
}

func (a *chachaPolyAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("dtls: ChaCha20-Poly1305 nonce must be 12 bytes")
	}
	ct := make([]byte, len(plaintext))
	chacha20XOR(ct, plaintext, a.key, 1, nonce)
	tag := a.tag(nonce, ct, additionalData)
	out := append(dst, ct...)
	return append(out, tag[:]...)
}

func (a *chachaPolyAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		panic("dtls: ChaCha20-Poly1305 nonce must be 12 bytes")
	}
	if len(ciphertext) < 16 {
		return nil, errors.New("dtls: ChaCha20-Poly1305 ciphertext too short")
	}
	ct, tag := ciphertext[:len(ciphertext)-16], ciphertext[len(ciphertext)-16:]
	want := a.tag(nonce, ct, additionalData)
	if subtle.ConstantTimeCompare(tag, want[:]) != 1 {
		return nil, errors.New("dtls: ChaCha20-Poly1305 authentication failed")
	}
	pt := make([]byte, len(ct))
	chacha20XOR(pt, ct, a.key, 1, nonce)
	return append(dst, pt...), nil
}
