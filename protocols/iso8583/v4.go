package iso8583

// v0.4.0: DUKPT (ANSI X9.24-1, TDES variant) subset.
//
// Implemented: BDK -> IPEK derivation, KSN parsing/counter handling,
// transaction-key derivation (the non-reversible key generation
// process over the 21-bit counter), working-key variants (PIN, MAC
// request/response, data request/response), ISO 9564 format-0 (ISO-0)
// PIN block encrypt/decrypt under the PIN variant key, retail MAC
// under the MAC variant key (reusing RetailMAC), and data
// encrypt/decrypt (TDES-CBC, zero IV, PKCS#7 padding) under the data
// variant key.
//
// Variant derivation follows X9.24-1: PIN/MAC working keys are the
// transaction key XOR the variant mask; data working keys are that
// XOR result encrypted with itself (each half TDES-encrypted under
// the masked key). Verified against the published X9.24-1 worked
// example (BDK 0123...3210, KSN FFFF9876543210E00001: IPEK,
// transaction key, PIN key and encrypted PIN block — see v4_test.go).
//
// Honest limits: TDES DUKPT only (no AES DUKPT X9.24-3), no key
// management/injection, no future-key register simulation (keys are
// derived on demand from IPEK+KSN, which is the host side), counter
// values with more than 10 bits set are rejected as X9.24 requires
// for generated counters (host derivation still rejects them here).

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// KSN is a 10-byte Key Serial Number: key-set/device id in the high
// 59 bits, 21-bit transaction counter in the low bits.
type KSN [10]byte

// ParseKSN parses a 20-hex-digit KSN.
func ParseKSN(s string) (KSN, error) {
	var k KSN
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 10 {
		return k, fmt.Errorf("iso8583: KSN %q is not 10 bytes hex: %w", s, kernel.ErrMalformed)
	}
	copy(k[:], b)
	return k, nil
}

// String returns the uppercase hex KSN.
func (k KSN) String() string { return strings.ToUpper(hex.EncodeToString(k[:])) }

// Counter returns the 21-bit transaction counter.
func (k KSN) Counter() uint32 {
	return uint32(k[7]&0x1F)<<16 | uint32(k[8])<<8 | uint32(k[9])
}

// WithCounter returns the KSN with its counter replaced (21 bits).
func (k KSN) WithCounter(counter uint32) KSN {
	out := k
	out[7] = k[7]&0xE0 | byte(counter>>16)&0x1F
	out[8] = byte(counter >> 8)
	out[9] = byte(counter)
	return out
}

// Initial returns the KSN with the counter cleared (device identity).
func (k KSN) Initial() KSN { return k.WithCounter(0) }

// Next returns the KSN with counter+1 (no validity check on the
// number of set bits; see ValidCounter).
func (k KSN) Next() KSN { return k.WithCounter(k.Counter() + 1) }

// ValidCounter reports whether the counter is usable: non-zero, at
// most 10 bits set (X9.24 future-key register constraint).
func (k KSN) ValidCounter() bool {
	c := k.Counter()
	return c != 0 && bits.OnesCount32(c) <= 10
}

// tdesKey expands a 16-byte double-length TDES key (K1||K2) to the
// 24-byte K1||K2||K1 form crypto/des expects.
func tdesKey(key []byte) []byte {
	if len(key) == 16 {
		return append(append([]byte(nil), key...), key[0:8]...)
	}
	return key
}

func tdesEncrypt(key, block []byte) ([]byte, error) {
	c, err := des.NewTripleDESCipher(tdesKey(key))
	if err != nil {
		return nil, fmt.Errorf("iso8583: TDES key: %w", kernel.ErrMalformed)
	}
	out := make([]byte, des.BlockSize)
	c.Encrypt(out, block)
	return out, nil
}

func tdesDecrypt(key, block []byte) ([]byte, error) {
	c, err := des.NewTripleDESCipher(tdesKey(key))
	if err != nil {
		return nil, fmt.Errorf("iso8583: TDES key: %w", kernel.ErrMalformed)
	}
	out := make([]byte, des.BlockSize)
	c.Decrypt(out, block)
	return out, nil
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

var dukptKeyMask, _ = hex.DecodeString("C0C0C0C000000000C0C0C0C000000000")

// DeriveIPEK derives the Initial PIN Encryption Key from a 16-byte
// (double-length TDES) BDK and a KSN (counter ignored/cleared).
func DeriveIPEK(bdk []byte, ksn KSN) ([]byte, error) {
	if len(bdk) != 16 {
		return nil, fmt.Errorf("iso8583: BDK is %d bytes, want 16: %w", len(bdk), kernel.ErrMalformed)
	}
	data := make([]byte, 8)
	copy(data, ksn[:8])
	data[7] &= 0xE0 // clear counter bits in the leftmost 8 bytes
	left, err := tdesEncrypt(bdk, data)
	if err != nil {
		return nil, err
	}
	right, err := tdesEncrypt(xorBytes(bdk, dukptKeyMask), data)
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

// dukptGenerate is one non-reversible key-generation step: derive a
// new 16-byte key from key and the rightmost 8 bytes of the KSN
// register.
func dukptGenerate(key, ksnRight []byte) ([]byte, error) {
	half := func(k []byte) ([]byte, error) {
		// crypto register = KSN-right XOR key-right, DES-encrypted
		// under key-left, XOR key-right again.
		reg := xorBytes(ksnRight, k[8:16])
		c, err := des.NewCipher(k[0:8])
		if err != nil {
			return nil, err
		}
		enc := make([]byte, 8)
		c.Encrypt(enc, reg)
		return xorBytes(enc, k[8:16]), nil
	}
	right, err := half(key)
	if err != nil {
		return nil, err
	}
	left, err := half(xorBytes(key, dukptKeyMask))
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

// DeriveTransactionKey derives the transaction (session) key for ksn
// from the device IPEK, walking counter bits from most significant
// (0x100000) down and applying the generation step for each set bit.
func DeriveTransactionKey(ipek []byte, ksn KSN) ([]byte, error) {
	if len(ipek) != 16 {
		return nil, fmt.Errorf("iso8583: IPEK is %d bytes, want 16: %w", len(ipek), kernel.ErrMalformed)
	}
	if !ksn.ValidCounter() {
		return nil, fmt.Errorf("iso8583: KSN counter 0x%X invalid (zero or >10 bits set): %w", ksn.Counter(), kernel.ErrMalformed)
	}
	key := append([]byte(nil), ipek...)
	reg := ksn.Initial()
	for shift := uint32(0x100000); shift > 0; shift >>= 1 {
		if ksn.Counter()&shift == 0 {
			continue
		}
		reg = reg.WithCounter(reg.Counter() | shift)
		var err error
		key, err = dukptGenerate(key, reg[2:10])
		if err != nil {
			return nil, err
		}
	}
	return key, nil
}

// DUKPTVariant selects a working-key variant.
type DUKPTVariant int

const (
	VariantPIN DUKPTVariant = iota
	VariantMACRequest
	VariantMACResponse
	VariantDataRequest
	VariantDataResponse
)

// variantMaskByte is the byte position (within each 8-byte half)
// XORed with 0xFF for the variant, per X9.24-1.
func (v DUKPTVariant) maskByte() (int, bool) {
	switch v {
	case VariantPIN:
		return 7, true // .... ..FF
	case VariantMACRequest:
		return 6, true // .... .FF.
	case VariantMACResponse:
		return 4, true // .... FF..
	case VariantDataRequest:
		return 5, true // .... .F.. (FF0000)
	case VariantDataResponse:
		return 3, true // ...F ....
	}
	return 0, false
}

// DeriveWorkingKey derives a variant working key from a transaction
// key. PIN/MAC keys are the masked key; data keys are the masked key
// encrypted with itself.
func DeriveWorkingKey(txnKey []byte, v DUKPTVariant) ([]byte, error) {
	if len(txnKey) != 16 {
		return nil, fmt.Errorf("iso8583: transaction key is %d bytes, want 16: %w", len(txnKey), kernel.ErrMalformed)
	}
	pos, ok := v.maskByte()
	if !ok {
		return nil, fmt.Errorf("iso8583: unknown DUKPT variant %d: %w", int(v), kernel.ErrMalformed)
	}
	masked := append([]byte(nil), txnKey...)
	masked[pos] ^= 0xFF
	masked[pos+8] ^= 0xFF
	if v != VariantDataRequest && v != VariantDataResponse {
		return masked, nil
	}
	left, err := tdesEncrypt(masked, masked[0:8])
	if err != nil {
		return nil, err
	}
	right, err := tdesEncrypt(masked, masked[8:16])
	if err != nil {
		return nil, err
	}
	return append(left, right...), nil
}

// DUKPTKeys bundles the keys derived for one transaction.
type DUKPTKeys struct {
	KSN            KSN
	TransactionKey []byte
	PINKey         []byte
	MACKey         []byte // request variant
	DataKey        []byte // request variant
}

// DeriveDUKPTKeys runs BDK+KSN -> IPEK -> transaction key -> PIN,
// MAC-request and data-request working keys.
func DeriveDUKPTKeys(bdk []byte, ksn KSN) (*DUKPTKeys, error) {
	ipek, err := DeriveIPEK(bdk, ksn)
	if err != nil {
		return nil, err
	}
	txn, err := DeriveTransactionKey(ipek, ksn)
	if err != nil {
		return nil, err
	}
	out := &DUKPTKeys{KSN: ksn, TransactionKey: txn}
	for _, v := range []struct {
		variant DUKPTVariant
		dst     *[]byte
	}{{VariantPIN, &out.PINKey}, {VariantMACRequest, &out.MACKey}, {VariantDataRequest, &out.DataKey}} {
		key, err := DeriveWorkingKey(txn, v.variant)
		if err != nil {
			return nil, err
		}
		*v.dst = key
	}
	return out, nil
}

// --- ISO-0 PIN block -------------------------------------------------

// ClearPINBlockISO0 builds the clear ISO 9564 format-0 PIN block:
// PIN field 0|len|PIN|F-pad XOR PAN field 0000|rightmost 12 PAN
// digits excluding the check digit.
func ClearPINBlockISO0(pin, pan string) ([]byte, error) {
	if len(pin) < 4 || len(pin) > 12 {
		return nil, fmt.Errorf("iso8583: PIN length %d, want 4-12: %w", len(pin), kernel.ErrMalformed)
	}
	for _, r := range pin + pan {
		if r < '0' || r > '9' {
			return nil, fmt.Errorf("iso8583: PIN/PAN must be digits: %w", kernel.ErrMalformed)
		}
	}
	if len(pan) < 13 {
		return nil, fmt.Errorf("iso8583: PAN length %d too short for ISO-0: %w", len(pan), kernel.ErrMalformed)
	}
	pinField := fmt.Sprintf("0%X%s", len(pin), pin)
	pinField += strings.Repeat("F", 16-len(pinField))
	panField := "0000" + pan[len(pan)-13:len(pan)-1]
	pb, _ := hex.DecodeString(pinField)
	ab, _ := hex.DecodeString(panField)
	return xorBytes(pb, ab), nil
}

// EncryptPINBlockDUKPT encrypts an ISO-0 PIN block under the PIN
// working key derived from bdk+ksn.
func EncryptPINBlockDUKPT(bdk []byte, ksn KSN, pin, pan string) ([]byte, error) {
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		return nil, err
	}
	clear, err := ClearPINBlockISO0(pin, pan)
	if err != nil {
		return nil, err
	}
	return tdesEncrypt(keys.PINKey, clear)
}

// DecryptPINBlockDUKPT decrypts and unpacks an ISO-0 PIN block,
// returning the PIN. Format/length/padding are validated.
func DecryptPINBlockDUKPT(bdk []byte, ksn KSN, block []byte, pan string) (string, error) {
	if len(block) != 8 {
		return "", fmt.Errorf("iso8583: PIN block is %d bytes, want 8: %w", len(block), kernel.ErrMalformed)
	}
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		return "", err
	}
	clear, err := tdesDecrypt(keys.PINKey, block)
	if err != nil {
		return "", err
	}
	// Re-XOR with the PAN field to recover the PIN field.
	zero, err := ClearPINBlockISO0("0000", pan) // 04 0000 F... XOR PAN
	if err != nil {
		return "", err
	}
	pinField := xorBytes(clear, zero)
	// pinField now = PIN field XOR 040000FFFFFFFFFF; undo that.
	mask, _ := hex.DecodeString("040000FFFFFFFFFF")
	pinField = xorBytes(pinField, mask)
	s := strings.ToUpper(hex.EncodeToString(pinField))
	if s[0] != '0' {
		return "", fmt.Errorf("iso8583: PIN block format %c, want 0: %w", s[0], kernel.ErrMalformed)
	}
	n := int(s[1] - '0')
	if s[1] >= 'A' && s[1] <= 'C' {
		n = int(s[1]-'A') + 10
	}
	if n < 4 || n > 12 || 2+n > 16 {
		return "", fmt.Errorf("iso8583: PIN block length nibble %c invalid: %w", s[1], kernel.ErrMalformed)
	}
	pin := s[2 : 2+n]
	for _, r := range pin {
		if r < '0' || r > '9' {
			return "", fmt.Errorf("iso8583: PIN block contains non-digit: %w", kernel.ErrMalformed)
		}
	}
	for _, r := range s[2+n:] {
		if r != 'F' {
			return "", fmt.Errorf("iso8583: PIN block padding not F: %w", kernel.ErrMalformed)
		}
	}
	return pin, nil
}

// --- MAC / data under working keys -----------------------------------

// DUKPTMAC computes the retail MAC (ISO 9797-1 alg 3, padding
// method 1) over data under the MAC-request working key.
func DUKPTMAC(bdk []byte, ksn KSN, data []byte) ([]byte, error) {
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		return nil, err
	}
	return RetailMAC(keys.MACKey, data, PaddingMethod1)
}

// DUKPTEncryptData encrypts data (TDES-CBC, zero IV, PKCS#7 pad)
// under the data-request working key.
func DUKPTEncryptData(bdk []byte, ksn KSN, data []byte) ([]byte, error) {
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		return nil, err
	}
	return dukptCryptData(keys.DataKey, data, true)
}

// DUKPTDecryptData reverses DUKPTEncryptData.
func DUKPTDecryptData(bdk []byte, ksn KSN, data []byte) ([]byte, error) {
	keys, err := DeriveDUKPTKeys(bdk, ksn)
	if err != nil {
		return nil, err
	}
	return dukptCryptData(keys.DataKey, data, false)
}

func dukptCryptData(key, data []byte, encrypt bool) ([]byte, error) {
	block, err := des.NewTripleDESCipher(tdesKey(key))
	if err != nil {
		return nil, err
	}
	iv := make([]byte, des.BlockSize)
	if encrypt {
		pad := des.BlockSize - len(data)%des.BlockSize
		padded := append(append([]byte(nil), data...), bytes.Repeat([]byte{byte(pad)}, pad)...)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
		return out, nil
	}
	if len(data) == 0 || len(data)%des.BlockSize != 0 {
		return nil, fmt.Errorf("iso8583: DUKPT data length %d not a block multiple: %w", len(data), kernel.ErrMalformed)
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > des.BlockSize || pad > len(out) {
		return nil, fmt.Errorf("iso8583: DUKPT data padding invalid: %w", kernel.ErrMalformed)
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("iso8583: DUKPT data padding invalid: %w", kernel.ErrMalformed)
		}
	}
	return out[:len(out)-pad], nil
}
