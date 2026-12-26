package smb2

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// SMB2 message signing subset (MS-SMB2 §3.1.4.1):
//
//   - SMB 2.0.2 / 2.1: signature = first 16 bytes of
//     HMAC-SHA256(sessionKey, message with signature field zeroed and
//     SMB2_FLAGS_SIGNED set).
//   - SMB 3.0 / 3.0.2: signature = AES-128-CMAC(signingKey, message
//     likewise), where signingKey is derived from the session key with
//     the SP800-108 counter-mode KDF (HMAC-SHA256, label
//     "SMB2AESCMAC", context "SmbSign", 128-bit output).
//
// SMB 3.1.1 signing (preauth integrity hash in the KDF context) is NOT
// implemented; dialect selection remains capped at 3.0.2. Encryption
// (SMB2 TRANSFORM_HEADER) is not implemented at all. Signing proves
// integrity/authenticity relative to the session key holder only; see
// the NTLMv2 note in ntlmv2.go for what the session key itself proves.

// SigningAlgorithm identifies a dialect's signing algorithm.
type SigningAlgorithm int

const (
	SigningNone SigningAlgorithm = iota
	SigningHMACSHA256
	SigningAESCMAC
)

// SigningAlgorithmForDialect maps a negotiated dialect to its signing
// algorithm (SigningNone for unknown/3.1.1, which this subset does not
// negotiate).
func SigningAlgorithmForDialect(dialect uint16) SigningAlgorithm {
	switch dialect {
	case Dialect202, Dialect210:
		return SigningHMACSHA256
	case Dialect300, Dialect302:
		return SigningAESCMAC
	}
	return SigningNone
}

// DeriveSMB3SigningKey is the SP800-108 KDF from MS-SMB2 §3.1.4.1:
// K1 = HMAC-SHA256(sessionKey, 0x00000001 || "SMB2AESCMAC\0" ||
// "SmbSign\0" || 0x00000080), first 16 bytes.
func DeriveSMB3SigningKey(sessionKey []byte) []byte {
	mac := hmac.New(sha256.New, sessionKey)
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], 1)
	mac.Write(ctr[:])
	mac.Write([]byte("SMB2AESCMAC\x00"))
	mac.Write([]byte("SmbSign\x00"))
	binary.BigEndian.PutUint32(ctr[:], 128)
	mac.Write(ctr[:])
	return mac.Sum(nil)[:16]
}

// signingKeyFor returns the actual MAC key for the algorithm: the
// session key itself for HMAC-SHA256, the derived key for AES-CMAC.
func signingKeyFor(alg SigningAlgorithm, sessionKey []byte) []byte {
	if alg == SigningAESCMAC {
		return DeriveSMB3SigningKey(sessionKey)
	}
	return sessionKey
}

// ComputeSignature computes the 16-byte signature over a full SMB2
// message (header+body). The message's signature field is treated as
// zero and FlagSigned as set, regardless of its current contents, per
// MS-SMB2; msg is not modified.
func ComputeSignature(alg SigningAlgorithm, sessionKey, msg []byte) ([]byte, error) {
	if len(msg) < HeaderLen {
		return nil, fmt.Errorf("%w: short message to sign", kernel.ErrMalformed)
	}
	buf := append([]byte(nil), msg...)
	flags := binary.LittleEndian.Uint32(buf[16:20]) | FlagSigned
	binary.LittleEndian.PutUint32(buf[16:20], flags)
	for i := 48; i < 64; i++ {
		buf[i] = 0
	}
	switch alg {
	case SigningHMACSHA256:
		mac := hmac.New(sha256.New, sessionKey)
		mac.Write(buf)
		return mac.Sum(nil)[:16], nil
	case SigningAESCMAC:
		return AESCMAC(signingKeyFor(alg, sessionKey), buf)
	}
	return nil, fmt.Errorf("%w: no signing algorithm", kernel.ErrMalformed)
}

// SignMessage returns a copy of msg with FlagSigned set and the
// signature filled in.
func SignMessage(alg SigningAlgorithm, sessionKey, msg []byte) ([]byte, error) {
	sig, err := ComputeSignature(alg, sessionKey, msg)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), msg...)
	flags := binary.LittleEndian.Uint32(out[16:20]) | FlagSigned
	binary.LittleEndian.PutUint32(out[16:20], flags)
	copy(out[48:64], sig)
	return out, nil
}

// VerifySignature checks msg's signature in constant time. A message
// without FlagSigned never verifies.
func VerifySignature(alg SigningAlgorithm, sessionKey, msg []byte) bool {
	if len(msg) < HeaderLen {
		return false
	}
	if binary.LittleEndian.Uint32(msg[16:20])&FlagSigned == 0 {
		return false
	}
	want, err := ComputeSignature(alg, sessionKey, msg)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(want, msg[48:64]) == 1
}

// AESCMAC computes AES-128-CMAC (RFC 4493 / NIST SP 800-38B) with a
// 16-byte key, implemented in-package (stdlib has AES but no CMAC).
// Verified against the RFC 4493 examples in tests.
func AESCMAC(key, msg []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("%w: AES-CMAC key must be 16 bytes, got %d", kernel.ErrMalformed, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// Subkey generation: L = AES_K(0), K1/K2 by doubling in GF(2^128).
	var l [16]byte
	block.Encrypt(l[:], make([]byte, 16))
	k1 := cmacDouble(l)
	k2 := cmacDouble(k1)

	n := (len(msg) + 15) / 16
	if n == 0 {
		n = 1
	}
	var last [16]byte
	if len(msg) > 0 && len(msg)%16 == 0 {
		copy(last[:], msg[len(msg)-16:])
		for i := range last {
			last[i] ^= k1[i]
		}
	} else {
		rem := msg[(n-1)*16:]
		copy(last[:], rem)
		last[len(rem)] = 0x80
		for i := range last {
			last[i] ^= k2[i]
		}
	}
	var x [16]byte
	for i := 0; i < n-1; i++ {
		for j := range x {
			x[j] ^= msg[i*16+j]
		}
		block.Encrypt(x[:], x[:])
	}
	for j := range x {
		x[j] ^= last[j]
	}
	block.Encrypt(x[:], x[:])
	return append([]byte(nil), x[:]...), nil
}

func cmacDouble(in [16]byte) [16]byte {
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
