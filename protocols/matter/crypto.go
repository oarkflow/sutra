package matter

// Cryptographic primitives for Matter PASE/CASE, implemented
// in-package from stdlib building blocks because the package is
// zero-dependency: PBKDF2-HMAC-SHA256, HKDF-SHA256, AES-CCM
// (RFC 3610, over crypto/aes) and P-256 point helpers (crypto/elliptic
// + math/big). Straightforward implementations, checked against
// published test vectors in crypto_test.go; not constant-time tuned.
//
// Matter certification is external (CSA) and is not claimed or
// implied by anything in this package.

import (
	"crypto/aes"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/oarkflow/sutra/kernel"
)

// PBKDF2SHA256 is PBKDF2 with HMAC-SHA256 (RFC 8018).
func PBKDF2SHA256(password, salt []byte, iterations, keyLen int) ([]byte, error) {
	if iterations < 1 {
		return nil, fmt.Errorf("%w: PBKDF2 iterations %d", kernel.ErrMalformed, iterations)
	}
	if keyLen < 1 || keyLen > 1<<20 {
		return nil, fmt.Errorf("%w: PBKDF2 key length %d", kernel.ErrMalformed, keyLen)
	}
	var out []byte
	for block := uint32(1); len(out) < keyLen; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var be [4]byte
		binary.BigEndian.PutUint32(be[:], block)
		mac.Write(be[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen], nil
}

// HKDFSHA256 is HKDF extract+expand with SHA-256 (RFC 5869). A nil
// salt means HashLen zero bytes, per the RFC.
func HKDFSHA256(ikm, salt, info []byte, length int) ([]byte, error) {
	if length < 1 || length > 255*32 {
		return nil, fmt.Errorf("%w: HKDF length %d", kernel.ErrMalformed, length)
	}
	if salt == nil {
		salt = make([]byte, 32)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	prk := mac.Sum(nil)
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length], nil
}

// --- AES-CCM (RFC 3610) ----------------------------------------------

// AESCCMSeal encrypts plaintext with AES-CCM and appends the tag.
// nonce must be 7..13 bytes (Matter uses 13), tagLen even 4..16
// (Matter uses 16). additionalData may be nil.
func AESCCMSeal(key, nonce, plaintext, additionalData []byte, tagLen int) ([]byte, error) {
	return aesCCM(key, nonce, plaintext, additionalData, tagLen, true)
}

// AESCCMOpen verifies and decrypts AES-CCM ciphertext||tag.
func AESCCMOpen(key, nonce, ciphertext, additionalData []byte, tagLen int) ([]byte, error) {
	if len(ciphertext) < tagLen {
		return nil, fmt.Errorf("%w: AES-CCM ciphertext shorter than tag", kernel.ErrMalformed)
	}
	return aesCCM(key, nonce, ciphertext, additionalData, tagLen, false)
}

func aesCCM(key, nonce, input, aad []byte, tagLen int, seal bool) ([]byte, error) {
	if len(nonce) < 7 || len(nonce) > 13 {
		return nil, fmt.Errorf("%w: AES-CCM nonce %d bytes, want 7..13", kernel.ErrMalformed, len(nonce))
	}
	if tagLen < 4 || tagLen > 16 || tagLen%2 != 0 {
		return nil, fmt.Errorf("%w: AES-CCM tag length %d", kernel.ErrMalformed, tagLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plainLen := len(input)
	if !seal {
		plainLen -= tagLen
	}
	l := 15 - len(nonce) // length-field size
	if l < 8 && plainLen >= 1<<(8*uint(l)) {
		return nil, fmt.Errorf("%w: AES-CCM plaintext too long for nonce", kernel.ErrTooLarge)
	}
	// B0 block.
	b0 := make([]byte, 16)
	flags := byte((tagLen-2)/2) << 3
	flags |= byte(l - 1)
	if len(aad) > 0 {
		flags |= 0x40
	}
	b0[0] = flags
	copy(b0[1:], nonce)
	for i := 0; i < l; i++ {
		b0[15-i] = byte(plainLen >> (8 * uint(i)))
	}
	// CBC-MAC over B0 || encoded AAD || plaintext.
	plaintext := input
	if !seal {
		// Decrypt first (CTR), then MAC the recovered plaintext.
		plaintext = ccmCTR(block, nonce, l, input[:plainLen])
	}
	mac := make([]byte, 16)
	block.Encrypt(mac, b0)
	macBlock := func(b []byte) {
		for i := range mac {
			mac[i] ^= b[i]
		}
		block.Encrypt(mac, mac)
	}
	if len(aad) > 0 {
		var enc []byte
		switch {
		case len(aad) < 0xFF00:
			enc = binary.BigEndian.AppendUint16(enc, uint16(len(aad)))
		case uint64(len(aad)) < 1<<32:
			enc = append(enc, 0xFF, 0xFE)
			enc = binary.BigEndian.AppendUint32(enc, uint32(len(aad)))
		default:
			enc = append(enc, 0xFF, 0xFF)
			enc = binary.BigEndian.AppendUint64(enc, uint64(len(aad)))
		}
		enc = append(enc, aad...)
		for len(enc)%16 != 0 {
			enc = append(enc, 0)
		}
		for off := 0; off < len(enc); off += 16 {
			macBlock(enc[off : off+16])
		}
	}
	for off := 0; off < len(plaintext); off += 16 {
		var b [16]byte
		copy(b[:], plaintext[off:])
		macBlock(b[:])
	}
	// Tag is MAC XOR first tagLen bytes of S0 = AES(K, counter0).
	s0 := ccmCounterBlock(block, nonce, l, 0)
	tag := make([]byte, tagLen)
	for i := range tag {
		tag[i] = mac[i] ^ s0[i]
	}
	if seal {
		ct := ccmCTR(block, nonce, l, plaintext)
		return append(ct, tag...), nil
	}
	if subtle.ConstantTimeCompare(tag, input[plainLen:]) != 1 {
		return nil, fmt.Errorf("%w: AES-CCM authentication failed", kernel.ErrMalformed)
	}
	return plaintext, nil
}

func ccmCounterBlock(block interface{ Encrypt(dst, src []byte) }, nonce []byte, l int, counter uint64) []byte {
	ctr := make([]byte, 16)
	ctr[0] = byte(l - 1)
	copy(ctr[1:], nonce)
	for i := 0; i < l && i < 8; i++ {
		ctr[15-i] = byte(counter >> (8 * uint(i)))
	}
	out := make([]byte, 16)
	block.Encrypt(out, ctr)
	return out
}

func ccmCTR(block interface{ Encrypt(dst, src []byte) }, nonce []byte, l int, input []byte) []byte {
	out := make([]byte, len(input))
	for off, counter := 0, uint64(1); off < len(input); off, counter = off+16, counter+1 {
		s := ccmCounterBlock(block, nonce, l, counter)
		for i := 0; i < 16 && off+i < len(input); i++ {
			out[off+i] = input[off+i] ^ s[i]
		}
	}
	return out
}

// --- P-256 helpers -----------------------------------------------------

var p256 = elliptic.P256()

func p256Order() *big.Int { return new(big.Int).Set(p256.Params().N) }

// encodePoint serialises a P-256 point uncompressed (0x04||X||Y, 65
// bytes), the Matter wire form.
func encodePoint(x, y *big.Int) []byte {
	out := make([]byte, 65)
	out[0] = 0x04
	x.FillBytes(out[1:33])
	y.FillBytes(out[33:65])
	return out
}

func decodePoint(b []byte) (x, y *big.Int, err error) {
	if len(b) != 65 || b[0] != 0x04 {
		return nil, nil, fmt.Errorf("%w: P-256 point must be 65-byte uncompressed", kernel.ErrMalformed)
	}
	x = new(big.Int).SetBytes(b[1:33])
	y = new(big.Int).SetBytes(b[33:65])
	if !p256.IsOnCurve(x, y) {
		return nil, nil, fmt.Errorf("%w: P-256 point not on curve", kernel.ErrMalformed)
	}
	return x, y, nil
}

func scalarBytes(s *big.Int) []byte {
	out := make([]byte, 32)
	s.FillBytes(out)
	return out
}

// randomScalar draws a scalar in [1, n-1] from randSrc.
func randomScalar(randSrc io.Reader) (*big.Int, error) {
	if randSrc == nil {
		randSrc = rand.Reader
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(randSrc, buf); err != nil {
		return nil, err
	}
	n := p256Order()
	s := new(big.Int).Mod(new(big.Int).SetBytes(buf), new(big.Int).Sub(n, big.NewInt(1)))
	return s.Add(s, big.NewInt(1)), nil
}

func randomBytes(randSrc io.Reader, n int) ([]byte, error) {
	if randSrc == nil {
		randSrc = rand.Reader
	}
	b := make([]byte, n)
	_, err := io.ReadFull(randSrc, b)
	return b, err
}

// GenerateP256KeyPair returns a fresh operational/ephemeral key pair:
// private scalar (32 bytes) and uncompressed public point (65).
func GenerateP256KeyPair(randSrc io.Reader) (priv, pub []byte, err error) {
	d, err := randomScalar(randSrc)
	if err != nil {
		return nil, nil, err
	}
	x, y := p256.ScalarBaseMult(scalarBytes(d))
	return scalarBytes(d), encodePoint(x, y), nil
}

// P256PublicFromPrivate derives the uncompressed public point.
func P256PublicFromPrivate(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, fmt.Errorf("%w: P-256 private key %d bytes", kernel.ErrMalformed, len(priv))
	}
	x, y := p256.ScalarBaseMult(priv)
	return encodePoint(x, y), nil
}

// ECDHP256 computes the ECDH shared secret (x-coordinate, 32 bytes)
// between a private scalar and a peer uncompressed point.
func ECDHP256(priv, peerPub []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, fmt.Errorf("%w: P-256 private key %d bytes", kernel.ErrMalformed, len(priv))
	}
	x, y, err := decodePoint(peerPub)
	if err != nil {
		return nil, err
	}
	sx, _ := p256.ScalarMult(x, y, priv)
	if sx == nil {
		return nil, fmt.Errorf("%w: ECDH result is point at infinity", kernel.ErrMalformed)
	}
	return scalarBytes(sx), nil
}

func randomBytesInto(p []byte) (int, error) { return rand.Read(p) }
