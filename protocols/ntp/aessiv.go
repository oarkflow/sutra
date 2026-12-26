package ntp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
)

// AES-SIV (RFC 5297) implemented from stdlib AES: S2V (CMAC-based
// synthetic IV) + AES-CTR. This is the mandatory-to-implement NTS
// AEAD (AES-SIV-CMAC-256, algorithm 15: a 32-byte key split into
// 16-byte CMAC and CTR halves). Key sizes 32/48/64 select
// AES-128/192/256 SIV respectively.
//
// SIV is deterministic and misuse-resistant: encrypting the same
// plaintext with the same associated data yields the same
// ciphertext (that is the design; it leaks plaintext equality).
// The output is tag (16 bytes, the synthetic IV) || CTR ciphertext.
// Associated data is a list of strings (S2V vector); NTS uses a
// single AD string. Decryption verifies the tag in constant time
// before releasing plaintext.

// cmacAES computes AES-CMAC (RFC 4493) of msg under key.
func cmacAES(key, msg []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cmacBlock(block, msg), nil
}

func cmacBlock(block cipher.Block, msg []byte) []byte {
	const bs = aes.BlockSize
	// Subkeys: L = AES_K(0), K1 = dbl(L), K2 = dbl(K1) in GF(2^128)
	// with reduction polynomial x^128+x^7+x^2+x+1 (Rb = 0x87).
	var l [bs]byte
	block.Encrypt(l[:], l[:])
	k1 := dbl128(l)
	k2 := dbl128(k1)

	n := (len(msg) + bs - 1) / bs
	complete := len(msg) > 0 && len(msg)%bs == 0
	if n == 0 {
		n = 1
	}
	var last [bs]byte
	if complete {
		copy(last[:], msg[(n-1)*bs:])
		for i := range last {
			last[i] ^= k1[i]
		}
	} else {
		rem := msg[(n-1)*bs:]
		copy(last[:], rem)
		last[len(rem)] = 0x80
		for i := range last {
			last[i] ^= k2[i]
		}
	}
	var x [bs]byte
	for i := 0; i < n-1; i++ {
		for j := range x {
			x[j] ^= msg[i*bs+j]
		}
		block.Encrypt(x[:], x[:])
	}
	for j := range x {
		x[j] ^= last[j]
	}
	block.Encrypt(x[:], x[:])
	return x[:]
}

func dbl128(in [16]byte) [16]byte {
	var out [16]byte
	carry := byte(0)
	for i := 15; i >= 0; i-- {
		out[i] = in[i]<<1 | carry
		carry = in[i] >> 7
	}
	if carry != 0 {
		out[15] ^= 0x87
	}
	return out
}

func xor128(a, b []byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// s2v computes the synthetic IV over the AD vector and plaintext
// (RFC 5297 §2.4). At most 126 AD strings.
func s2v(cmacKey []byte, ads [][]byte, plaintext []byte) ([]byte, error) {
	if len(ads) > 126 {
		return nil, malformed("AES-SIV associated data vector %d strings, max 126", len(ads))
	}
	block, err := aes.NewCipher(cmacKey)
	if err != nil {
		return nil, err
	}
	d := cmacBlock(block, make([]byte, 16))
	for _, ad := range ads {
		d = xor128(dbl128Bytes(d), cmacBlock(block, ad))
	}
	var t []byte
	if len(plaintext) >= 16 {
		t = append([]byte(nil), plaintext...)
		for i := 0; i < 16; i++ {
			t[len(t)-16+i] ^= d[i]
		}
	} else {
		padded := make([]byte, 16)
		copy(padded, plaintext)
		padded[len(plaintext)] = 0x80
		t = xor128(dbl128Bytes(d), padded)
	}
	return cmacBlock(block, t), nil
}

func dbl128Bytes(b []byte) []byte {
	var in [16]byte
	copy(in[:], b)
	out := dbl128(in)
	return out[:]
}

// AESSIVEncrypt encrypts plaintext under key (32/48/64 bytes) with
// the associated-data vector ads, returning tag||ciphertext.
func AESSIVEncrypt(key []byte, ads [][]byte, plaintext []byte) ([]byte, error) {
	cmacKey, ctrKey, err := sivKeys(key)
	if err != nil {
		return nil, err
	}
	tag, err := s2v(cmacKey, ads, plaintext)
	if err != nil {
		return nil, err
	}
	ct := sivCTR(ctrKey, tag, plaintext)
	return append(tag, ct...), nil
}

// AESSIVDecrypt verifies and decrypts tag||ciphertext.
func AESSIVDecrypt(key []byte, ads [][]byte, ciphertext []byte) ([]byte, error) {
	cmacKey, ctrKey, err := sivKeys(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < 16 {
		return nil, malformed("AES-SIV ciphertext %d bytes, want at least the 16-byte tag", len(ciphertext))
	}
	tag, ct := ciphertext[:16], ciphertext[16:]
	pt := sivCTR(ctrKey, tag, ct)
	want, err := s2v(cmacKey, ads, pt)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(tag, want) != 1 {
		return nil, malformed("AES-SIV tag verification failed")
	}
	return pt, nil
}

func sivKeys(key []byte) (cmacKey, ctrKey []byte, err error) {
	switch len(key) {
	case 32, 48, 64:
		half := len(key) / 2
		return key[:half], key[half:], nil
	default:
		return nil, nil, malformed("AES-SIV key is %d bytes, want 32/48/64", len(key))
	}
}

// sivCTR is AES-CTR with the IV derived from the tag: clear the top
// bit of bytes 8 and 12 (RFC 5297 §2.6), counter is the full
// 128-bit big-endian integer.
func sivCTR(ctrKey, tag, in []byte) []byte {
	block, err := aes.NewCipher(ctrKey)
	if err != nil {
		return nil // unreachable: key length checked by sivKeys
	}
	var counter [16]byte
	copy(counter[:], tag)
	counter[8] &^= 0x80
	counter[12] &^= 0x80
	out := make([]byte, len(in))
	var keystream [16]byte
	for off := 0; off < len(in); off += 16 {
		block.Encrypt(keystream[:], counter[:])
		for i := 0; i < 16 && off+i < len(in); i++ {
			out[off+i] = in[off+i] ^ keystream[i]
		}
		// Increment the 128-bit big-endian counter.
		lo := binary.BigEndian.Uint64(counter[8:]) + 1
		binary.BigEndian.PutUint64(counter[8:], lo)
		if lo == 0 {
			hi := binary.BigEndian.Uint64(counter[:8]) + 1
			binary.BigEndian.PutUint64(counter[:8], hi)
		}
	}
	return out
}
