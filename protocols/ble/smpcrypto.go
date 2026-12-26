package ble

// SMP pairing cryptography (Bluetooth Core Spec Vol 3, Part H §2.2
// cryptographic toolbox): AES-CMAC (RFC 4493, implemented in-package
// over crypto/aes), the legacy-pairing confirm c1 and STK derivation
// s1, the LE Secure Connections functions f4/f5/f6/g2, and the
// d1/ah/h6 key-derivation helpers used for LTK/IRK/CSRK handling.
//
// Byte-order convention (important): all 128-bit values, addresses
// and public-key coordinates here are in spec display order — most
// significant octet first — exactly as the spec formulas concatenate
// them. SMP wire PDUs carry confirm/random/key values little-endian
// (least significant octet first), so reverse those byte strings at
// the wire boundary. preq/pres are the 7-octet Pairing
// Request/Response PDUs in transmission order (code first), which is
// their spec display order. Address arguments are 6 octets, most
// significant first; A1/A2 arguments to f5/f6 are 7 octets:
// address-type octet followed by the 6-octet address.
//
// Honest limits: formulas only in this file — the pairing state
// machine using them is in pairing.go; no L2CAP framing.

import (
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

func checkLen128(name string, b []byte) error {
	if len(b) != 16 {
		return fmt.Errorf("%w: %s %d bytes, want 16", kernel.ErrMalformed, name, len(b))
	}
	return nil
}

// AES128Encrypt is the SMP security function e(k, plaintext): one
// AES-128 block encryption.
func AES128Encrypt(key, plaintext []byte) ([]byte, error) {
	if err := checkLen128("key", key); err != nil {
		return nil, err
	}
	if err := checkLen128("plaintext", plaintext); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out, plaintext)
	return out, nil
}

func cmacSubkeys(key []byte) (k1, k2 []byte, err error) {
	l, err := AES128Encrypt(key, make([]byte, 16))
	if err != nil {
		return nil, nil, err
	}
	shift := func(in []byte) []byte {
		out := make([]byte, 16)
		carry := byte(0)
		for i := 15; i >= 0; i-- {
			out[i] = in[i]<<1 | carry
			carry = in[i] >> 7
		}
		if in[0]&0x80 != 0 {
			out[15] ^= 0x87
		}
		return out
	}
	k1 = shift(l)
	k2 = shift(k1)
	return k1, k2, nil
}

// AESCMAC computes AES-128-CMAC (RFC 4493) over msg.
func AESCMAC(key, msg []byte) ([]byte, error) {
	if err := checkLen128("key", key); err != nil {
		return nil, err
	}
	k1, k2, err := cmacSubkeys(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	n := (len(msg) + 15) / 16
	if n == 0 {
		n = 1
	}
	var last []byte
	if len(msg) > 0 && len(msg)%16 == 0 {
		last = append([]byte(nil), msg[(n-1)*16:]...)
		for i := range last {
			last[i] ^= k1[i]
		}
	} else {
		rem := msg[(n-1)*16:]
		last = make([]byte, 16)
		copy(last, rem)
		last[len(rem)] = 0x80
		for i := range last {
			last[i] ^= k2[i]
		}
	}
	x := make([]byte, 16)
	for i := 0; i < n-1; i++ {
		for j := range x {
			x[j] ^= msg[i*16+j]
		}
		block.Encrypt(x, x)
	}
	for j := range x {
		x[j] ^= last[j]
	}
	block.Encrypt(x, x)
	return x, nil
}

func xor16(a, b []byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// ConfirmC1 is the LE legacy pairing confirm value function:
//
//	c1(k, r, preq, pres, iat, ia, rat, ra) = e(k, e(k, r XOR p1) XOR p2)
//	p1 = pres || preq || rat || iat
//	p2 = padding(4 zero octets) || ia || ra
//
// k is the Temporary Key (TK), r the pairing random.
func ConfirmC1(tk, r, preq, pres []byte, iat byte, ia []byte, rat byte, ra []byte) ([]byte, error) {
	if err := checkLen128("TK", tk); err != nil {
		return nil, err
	}
	if err := checkLen128("random", r); err != nil {
		return nil, err
	}
	if len(preq) != 7 || len(pres) != 7 {
		return nil, fmt.Errorf("%w: preq/pres must be 7-octet PDUs", kernel.ErrMalformed)
	}
	if len(ia) != 6 || len(ra) != 6 {
		return nil, fmt.Errorf("%w: ia/ra must be 6-octet addresses", kernel.ErrMalformed)
	}
	p1 := make([]byte, 0, 16)
	p1 = append(p1, pres...)
	p1 = append(p1, preq...)
	p1 = append(p1, rat, iat)
	p2 := make([]byte, 0, 16)
	p2 = append(p2, 0, 0, 0, 0)
	p2 = append(p2, ia...)
	p2 = append(p2, ra...)
	step, err := AES128Encrypt(tk, xor16(r, p1))
	if err != nil {
		return nil, err
	}
	return AES128Encrypt(tk, xor16(step, p2))
}

// VerifyConfirmC1 recomputes c1 and compares in constant time.
func VerifyConfirmC1(confirm, tk, r, preq, pres []byte, iat byte, ia []byte, rat byte, ra []byte) (bool, error) {
	want, err := ConfirmC1(tk, r, preq, pres, iat, ia, rat, ra)
	if err != nil {
		return false, err
	}
	return len(confirm) == 16 && subtle.ConstantTimeCompare(confirm, want) == 1, nil
}

// STKS1 is the LE legacy pairing key generation function
// s1(k, r1, r2) = e(k, r1' || r2') where r' is the least significant
// 64 bits of r. The STK is s1(TK, Srand, Mrand).
func STKS1(tk, r1, r2 []byte) ([]byte, error) {
	if err := checkLen128("TK", tk); err != nil {
		return nil, err
	}
	if err := checkLen128("r1", r1); err != nil {
		return nil, err
	}
	if err := checkLen128("r2", r2); err != nil {
		return nil, err
	}
	plain := append(append([]byte(nil), r1[8:]...), r2[8:]...)
	return AES128Encrypt(tk, plain)
}

// DeriveSTK derives the Short Term Key from TK and the two pairing
// randoms (responder's Srand first, initiator's Mrand second).
func DeriveSTK(tk, srand, mrand []byte) ([]byte, error) {
	return STKS1(tk, srand, mrand)
}

// TemporaryKeyFromPasskey maps a 6-digit passkey (0..999999) to the
// legacy-pairing TK: the passkey as a 128-bit big-endian integer.
func TemporaryKeyFromPasskey(passkey uint32) ([]byte, error) {
	if passkey > 999999 {
		return nil, fmt.Errorf("%w: passkey %d exceeds 999999", kernel.ErrMalformed, passkey)
	}
	tk := make([]byte, 16)
	binary.BigEndian.PutUint32(tk[12:], passkey)
	return tk, nil
}

// RandomAddressHashAH is ah(k, r) = e(k, padding || r) mod 2^24,
// used to generate/resolve resolvable private addresses with the IRK.
// r is 3 octets (prand); the result is the 3-octet hash.
func RandomAddressHashAH(irk, prand []byte) ([]byte, error) {
	if err := checkLen128("IRK", irk); err != nil {
		return nil, err
	}
	if len(prand) != 3 {
		return nil, fmt.Errorf("%w: prand %d bytes, want 3", kernel.ErrMalformed, len(prand))
	}
	plain := make([]byte, 16)
	copy(plain[13:], prand)
	out, err := AES128Encrypt(irk, plain)
	if err != nil {
		return nil, err
	}
	return out[13:], nil
}

// DiversifyD1 is d1(k, r) = e(k, padding || r) with r a 16-bit
// diversifier in the least significant bits.
func DiversifyD1(key []byte, r uint16) ([]byte, error) {
	if err := checkLen128("key", key); err != nil {
		return nil, err
	}
	plain := make([]byte, 16)
	binary.BigEndian.PutUint16(plain[14:], r)
	return AES128Encrypt(key, plain)
}

// DeriveIRKFromER / DeriveCSRKFromER derive the identity resolving
// and connection signature resolving keys from the device's
// Encryption Root (ER) via d1 with the spec diversifiers
// (IRK: r=1, CSRK: r=3). Devices may instead generate IRK/CSRK
// randomly and distribute them in phase 3; both are spec-legal.
func DeriveIRKFromER(er []byte) ([]byte, error)  { return DiversifyD1(er, 1) }
func DeriveCSRKFromER(er []byte) ([]byte, error) { return DiversifyD1(er, 3) }

// DeriveLTKFromERK derives a legacy LTK from the Encryption Root
// Key and a 16-bit diversifier (DIV): LTK = d1(ERK, DIV).
func DeriveLTKFromERK(erk []byte, div uint16) ([]byte, error) {
	return DiversifyD1(erk, div)
}

// H6 is h6(W, keyID) = AES-CMAC_W(keyID), the cross-transport key
// derivation function (keyID "brle" or "lebr", 4 octets).
func H6(w, keyID []byte) ([]byte, error) {
	if err := checkLen128("W", w); err != nil {
		return nil, err
	}
	if len(keyID) != 4 {
		return nil, fmt.Errorf("%w: keyID %d bytes, want 4", kernel.ErrMalformed, len(keyID))
	}
	return AESCMAC(w, keyID)
}

// LTKFromLinkKey / LinkKeyFromLTK are the cross-transport
// derivations h6(key, "brle") and h6(key, "lebr").
func LTKFromLinkKey(linkKey []byte) ([]byte, error) { return H6(linkKey, []byte("brle")) }
func LinkKeyFromLTK(ltk []byte) ([]byte, error)     { return H6(ltk, []byte("lebr")) }

// ConfirmF4 is the LE Secure Connections confirm function
// f4(U, V, X, Z) = AES-CMAC_X(U || V || Z), where U/V are the
// 32-octet public-key x-coordinates, X a 16-octet random (or the
// OOB random / passkey-derived value) and Z a single octet.
func ConfirmF4(u, v, x []byte, z byte) ([]byte, error) {
	if len(u) != 32 || len(v) != 32 {
		return nil, fmt.Errorf("%w: f4 public key coordinates must be 32 bytes", kernel.ErrMalformed)
	}
	if err := checkLen128("X", x); err != nil {
		return nil, err
	}
	msg := make([]byte, 0, 65)
	msg = append(msg, u...)
	msg = append(msg, v...)
	msg = append(msg, z)
	return AESCMAC(x, msg)
}

// f5Salt is the fixed salt for the f5 key generation function.
var f5Salt = []byte{0x6c, 0x88, 0x8b, 0xa3, 0x91, 0xa5, 0xa5, 0x38, 0x60, 0x37, 0x0b, 0xdb, 0x5a, 0x60, 0x70, 0x83}

// DeriveKeysF5 is the LE Secure Connections key generation function
// f5(W, N1, N2, A1, A2) returning (MacKey, LTK):
//
//	T = AES-CMAC_salt(W)
//	MacKey = AES-CMAC_T(0x00 || "btle" || N1 || N2 || A1 || A2 || 0x0100)
//	LTK    = AES-CMAC_T(0x01 || "btle" || N1 || N2 || A1 || A2 || 0x0100)
//
// W is the 32-octet DHKey, N1/N2 the initiator/responder randoms,
// A1/A2 the 7-octet (type || address) initiator/responder addresses.
func DeriveKeysF5(dhkey, n1, n2, a1, a2 []byte) (macKey, ltk []byte, err error) {
	if len(dhkey) != 32 {
		return nil, nil, fmt.Errorf("%w: DHKey %d bytes, want 32", kernel.ErrMalformed, len(dhkey))
	}
	if err := checkLen128("N1", n1); err != nil {
		return nil, nil, err
	}
	if err := checkLen128("N2", n2); err != nil {
		return nil, nil, err
	}
	if len(a1) != 7 || len(a2) != 7 {
		return nil, nil, fmt.Errorf("%w: A1/A2 must be 7 bytes (type||address)", kernel.ErrMalformed)
	}
	t, err := AESCMAC(f5Salt, dhkey)
	if err != nil {
		return nil, nil, err
	}
	derive := func(counter byte) ([]byte, error) {
		msg := []byte{counter}
		msg = append(msg, []byte("btle")...)
		msg = append(msg, n1...)
		msg = append(msg, n2...)
		msg = append(msg, a1...)
		msg = append(msg, a2...)
		msg = append(msg, 0x01, 0x00) // length 256, big-endian
		return AESCMAC(t, msg)
	}
	if macKey, err = derive(0); err != nil {
		return nil, nil, err
	}
	ltk, err = derive(1)
	return macKey, ltk, err
}

// DHKeyCheckF6 is f6(W, N1, N2, R, IOCap, A1, A2) =
// AES-CMAC_W(N1 || N2 || R || IOCap || A1 || A2), the DHKey check
// value. W is the MacKey from f5, R the 16-octet OOB/passkey value
// (zero for Just Works / numeric comparison), IOCap the 3-octet
// (authReq || OOB flag || IO capability) of the sender.
func DHKeyCheckF6(macKey, n1, n2, r, ioCap, a1, a2 []byte) ([]byte, error) {
	if err := checkLen128("MacKey", macKey); err != nil {
		return nil, err
	}
	if err := checkLen128("N1", n1); err != nil {
		return nil, err
	}
	if err := checkLen128("N2", n2); err != nil {
		return nil, err
	}
	if err := checkLen128("R", r); err != nil {
		return nil, err
	}
	if len(ioCap) != 3 {
		return nil, fmt.Errorf("%w: IOCap %d bytes, want 3", kernel.ErrMalformed, len(ioCap))
	}
	if len(a1) != 7 || len(a2) != 7 {
		return nil, fmt.Errorf("%w: A1/A2 must be 7 bytes (type||address)", kernel.ErrMalformed)
	}
	msg := make([]byte, 0, 16*3+3+14)
	msg = append(msg, n1...)
	msg = append(msg, n2...)
	msg = append(msg, r...)
	msg = append(msg, ioCap...)
	msg = append(msg, a1...)
	msg = append(msg, a2...)
	return AESCMAC(macKey, msg)
}

// NumericComparisonG2 is g2(U, V, X, Y) =
// AES-CMAC_X(U || V || Y) mod 2^32, the 6-digit numeric comparison
// value (display value mod 1_000_000). U/V are public-key
// x-coordinates, X/Y the initiator/responder randoms.
func NumericComparisonG2(u, v, x, y []byte) (uint32, error) {
	if len(u) != 32 || len(v) != 32 {
		return 0, fmt.Errorf("%w: g2 public key coordinates must be 32 bytes", kernel.ErrMalformed)
	}
	if err := checkLen128("X", x); err != nil {
		return 0, err
	}
	if err := checkLen128("Y", y); err != nil {
		return 0, err
	}
	msg := make([]byte, 0, 80)
	msg = append(msg, u...)
	msg = append(msg, v...)
	msg = append(msg, y...)
	out, err := AESCMAC(x, msg)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(out[12:]), nil
}
