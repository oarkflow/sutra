package iso8583

// MAC computation (ISO/IEC 9797-1 Algorithm 3, "Retail MAC", as used
// by ANSI X9.19 / ISO 8583 field 64/128 schemes) and EMV field 55
// BER-TLV helpers (v0.3.0).
//
// Retail MAC: double-length DES key K = K1||K2 (16 bytes). CBC-MAC
// with K1 over the padded data; the final block is transformed by
// decrypting with K2 and re-encrypting with K1. Output is 8 bytes.
// Padding is ISO/IEC 9797-1 method 1 (zero bits; no padding when
// already block-aligned — note this is ambiguous for data ending in
// zero bytes, which is why schemes specify it) or method 2 (a 1 bit
// then zero bits; always appends, a whole block when aligned).
// DES is weak by modern standards; it is implemented because card
// schemes still mandate it. Key management/derivation (DUKPT etc.)
// is out of scope: callers supply the MAC key.
//
// Message MAC subset convention (schemes vary — check yours): the
// MAC is computed over the encoded message with the applicable MAC
// field (64 or 128) present and zeroed (MACPlaceholder), in the
// chosen wire encoding. ApplyMAC/VerifyMAC implement exactly that.

import (
	"crypto/des"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// PaddingMethod selects ISO/IEC 9797-1 padding.
type PaddingMethod int

const (
	// PaddingMethod1 appends zero bits to a block boundary
	// (no padding if already aligned; empty data -> one zero block).
	PaddingMethod1 PaddingMethod = 1
	// PaddingMethod2 appends a 1 bit then zero bits (always pads).
	PaddingMethod2 PaddingMethod = 2
)

func pad9797(data []byte, method PaddingMethod) ([]byte, error) {
	out := append([]byte(nil), data...)
	switch method {
	case PaddingMethod1:
		if len(out) == 0 {
			return make([]byte, des.BlockSize), nil
		}
		for len(out)%des.BlockSize != 0 {
			out = append(out, 0)
		}
		return out, nil
	case PaddingMethod2:
		out = append(out, 0x80)
		for len(out)%des.BlockSize != 0 {
			out = append(out, 0)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("iso8583: padding method %d: %w", method, kernel.ErrMalformed)
	}
}

// RetailMAC computes the ISO/IEC 9797-1 Algorithm 3 MAC of data
// under the 16-byte double-length DES key key (K1||K2).
func RetailMAC(key, data []byte, padding PaddingMethod) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("iso8583: retail MAC key is %d bytes, want 16 (K1||K2): %w", len(key), kernel.ErrMalformed)
	}
	k1, err := des.NewCipher(key[:8])
	if err != nil {
		return nil, err
	}
	k2, err := des.NewCipher(key[8:])
	if err != nil {
		return nil, err
	}
	padded, err := pad9797(data, padding)
	if err != nil {
		return nil, err
	}
	var block [des.BlockSize]byte
	for i := 0; i < len(padded); i += des.BlockSize {
		for j := range block {
			block[j] ^= padded[i+j]
		}
		k1.Encrypt(block[:], block[:])
	}
	// Algorithm 3 output transformation: D_K2 then E_K1.
	k2.Decrypt(block[:], block[:])
	k1.Encrypt(block[:], block[:])
	return append([]byte(nil), block[:]...), nil
}

// ComputeMessageMAC returns the MAC (16 uppercase hex chars) for m
// under the subset convention above, in the given encoding.
func ComputeMessageMAC(m Message, enc Encoding, key []byte, padding PaddingMethod) (string, error) {
	encoded, err := EncodeWith(m.WithMACPlaceholder(), enc)
	if err != nil {
		return "", err
	}
	mac, err := RetailMAC(key, encoded, padding)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(mac)), nil
}

// ApplyMAC returns a copy of m with field 64/128 set to the computed
// MAC, ready to EncodeWith in the same encoding.
func ApplyMAC(m Message, enc Encoding, key []byte, padding PaddingMethod) (Message, error) {
	mac, err := ComputeMessageMAC(m, enc, key, padding)
	if err != nil {
		return Message{}, err
	}
	out := m.WithMACPlaceholder() // copy with the right MAC field present
	out.Fields[out.MACField()] = mac
	return out, nil
}

// VerifyMAC recomputes the MAC over m (whose field 64/128 carries
// the received MAC) and compares in constant time.
func VerifyMAC(m Message, enc Encoding, key []byte, padding PaddingMethod) (bool, error) {
	received := m.Fields[m.MACField()]
	if received == "" {
		return false, fmt.Errorf("iso8583: message has no MAC field %d: %w", m.MACField(), kernel.ErrMalformed)
	}
	want, err := ComputeMessageMAC(m, enc, key, padding)
	if err != nil {
		return false, err
	}
	rb, err1 := hex.DecodeString(received)
	wb, err2 := hex.DecodeString(want)
	if err1 != nil || err2 != nil || len(rb) != len(wb) {
		return false, fmt.Errorf("iso8583: MAC field %q is not 8-byte hex: %w", received, kernel.ErrMalformed)
	}
	return subtle.ConstantTimeCompare(rb, wb) == 1, nil
}

// --- EMV field 55 BER-TLV -------------------------------------------

// TLV is one BER-TLV element (EMV Book 3 Annex B subset): multi-byte
// tags, short/long-form lengths (0x81/0x82; indefinite form rejected,
// as EMV forbids it). Constructed values are kept raw; call Children
// to parse templates (70/77/A5/BF0C...).
type TLV struct {
	Tag         []byte
	Value       []byte
	Constructed bool
}

// TagHex renders the tag as uppercase hex, e.g. "9F02".
func (t TLV) TagHex() string { return strings.ToUpper(hex.EncodeToString(t.Tag)) }

// EMVTagNames names common field-55 tags (not exhaustive).
var EMVTagNames = map[string]string{
	"4F": "Application Identifier (AID)", "50": "Application Label",
	"57": "Track 2 Equivalent Data", "5A": "Application PAN",
	"5F20": "Cardholder Name", "5F24": "Application Expiration Date",
	"5F25": "Application Effective Date", "5F28": "Issuer Country Code",
	"5F2A": "Transaction Currency Code", "5F34": "PAN Sequence Number",
	"70": "EMV Proprietary Template", "77": "Response Message Template Format 2",
	"80": "Response Message Template Format 1", "82": "Application Interchange Profile",
	"84": "Dedicated File Name", "8A": "Authorisation Response Code",
	"95": "Terminal Verification Results", "9A": "Transaction Date",
	"9C": "Transaction Type", "9F02": "Amount, Authorised",
	"9F03": "Amount, Other", "9F06": "Application Identifier (terminal)",
	"9F07": "Application Usage Control", "9F09": "Application Version Number",
	"9F10": "Issuer Application Data", "9F1A": "Terminal Country Code",
	"9F1E": "Interface Device Serial Number", "9F26": "Application Cryptogram",
	"9F27": "Cryptogram Information Data", "9F33": "Terminal Capabilities",
	"9F34": "CVM Results", "9F35": "Terminal Type",
	"9F36": "Application Transaction Counter", "9F37": "Unpredictable Number",
	"A5": "FCI Proprietary Template", "BF0C": "FCI Issuer Discretionary Data",
}

// Name returns the common name for the tag, or "".
func (t TLV) Name() string { return EMVTagNames[t.TagHex()] }

// ParseEMVTLV parses a BER-TLV sequence (e.g. decoded field 55).
func ParseEMVTLV(b []byte) ([]TLV, error) {
	var out []TLV
	for len(b) > 0 {
		t, n, err := parseOneTLV(b)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		b = b[n:]
	}
	return out, nil
}

func parseOneTLV(b []byte) (TLV, int, error) {
	if len(b) < 2 {
		return TLV{}, 0, fmt.Errorf("iso8583: truncated TLV: %w", kernel.ErrMalformed)
	}
	constructed := b[0]&0x20 != 0
	tagLen := 1
	if b[0]&0x1F == 0x1F { // multi-byte tag: continue while high bit set
		for {
			if tagLen >= len(b) {
				return TLV{}, 0, fmt.Errorf("iso8583: truncated TLV tag: %w", kernel.ErrMalformed)
			}
			c := b[tagLen]
			tagLen++
			if c&0x80 == 0 {
				break
			}
			if tagLen > 4 {
				return TLV{}, 0, fmt.Errorf("iso8583: TLV tag too long: %w", kernel.ErrMalformed)
			}
		}
	}
	if tagLen >= len(b) {
		return TLV{}, 0, fmt.Errorf("iso8583: TLV without length: %w", kernel.ErrMalformed)
	}
	pos := tagLen
	length := int(b[pos])
	pos++
	if length == 0x80 {
		return TLV{}, 0, fmt.Errorf("iso8583: indefinite TLV length not allowed in EMV: %w", kernel.ErrMalformed)
	}
	if length > 0x80 {
		n := length & 0x7F
		if n > 2 {
			return TLV{}, 0, fmt.Errorf("iso8583: TLV length-of-length %d unsupported: %w", n, kernel.ErrMalformed)
		}
		if pos+n > len(b) {
			return TLV{}, 0, fmt.Errorf("iso8583: truncated TLV length: %w", kernel.ErrMalformed)
		}
		length = 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(b[pos+i])
		}
		pos += n
	}
	if pos+length > len(b) {
		return TLV{}, 0, fmt.Errorf("iso8583: TLV %s value truncated (want %d, have %d): %w",
			strings.ToUpper(hex.EncodeToString(b[:tagLen])), length, len(b)-pos, kernel.ErrMalformed)
	}
	return TLV{
		Tag:         append([]byte(nil), b[:tagLen]...),
		Value:       append([]byte(nil), b[pos:pos+length]...),
		Constructed: constructed,
	}, pos + length, nil
}

// Children parses a constructed TLV's value as nested TLVs.
func (t TLV) Children() ([]TLV, error) {
	if !t.Constructed {
		return nil, fmt.Errorf("iso8583: TLV %s is primitive: %w", t.TagHex(), kernel.ErrMalformed)
	}
	return ParseEMVTLV(t.Value)
}

// BuildEMVTLV serialises TLVs (lengths in shortest form).
func BuildEMVTLV(tlvs []TLV) ([]byte, error) {
	var out []byte
	for _, t := range tlvs {
		if len(t.Tag) == 0 || len(t.Tag) > 4 {
			return nil, fmt.Errorf("iso8583: bad TLV tag %x: %w", t.Tag, kernel.ErrMalformed)
		}
		out = append(out, t.Tag...)
		switch n := len(t.Value); {
		case n < 0x80:
			out = append(out, byte(n))
		case n <= 0xFF:
			out = append(out, 0x81, byte(n))
		case n <= 0xFFFF:
			out = append(out, 0x82, byte(n>>8), byte(n))
		default:
			return nil, fmt.Errorf("iso8583: TLV %s value %d bytes too large: %w", t.TagHex(), n, kernel.ErrTooLarge)
		}
		out = append(out, t.Value...)
	}
	return out, nil
}

// MakeTLV builds a TLV from a hex tag and raw value.
func MakeTLV(tagHex string, value []byte) (TLV, error) {
	tag, err := hex.DecodeString(tagHex)
	if err != nil || len(tag) == 0 {
		return TLV{}, fmt.Errorf("iso8583: bad TLV tag hex %q: %w", tagHex, kernel.ErrMalformed)
	}
	return TLV{Tag: tag, Value: append([]byte(nil), value...),
		Constructed: tag[0]&0x20 != 0}, nil
}

// FindTLV returns the first TLV with the given hex tag.
func FindTLV(tlvs []TLV, tagHex string) (TLV, bool) {
	for _, t := range tlvs {
		if strings.EqualFold(t.TagHex(), tagHex) {
			return t, true
		}
	}
	return TLV{}, false
}

// ParseField55 decodes field 55 (hex by convention in this package)
// into TLVs.
func ParseField55(m Message) ([]TLV, error) {
	raw, ok := m.Fields[55]
	if !ok {
		return nil, fmt.Errorf("iso8583: message has no field 55: %w", kernel.ErrMalformed)
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("iso8583: field 55 is not hex: %w", kernel.ErrMalformed)
	}
	return ParseEMVTLV(b)
}

// BuildField55 renders TLVs as the field-55 hex string.
func BuildField55(tlvs []TLV) (string, error) {
	b, err := BuildEMVTLV(tlvs)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(b)), nil
}

// SortedTagHexes is a small diagnostic helper (sorted tag list).
func SortedTagHexes(tlvs []TLV) []string {
	out := make([]string, 0, len(tlvs))
	for _, t := range tlvs {
		out = append(out, t.TagHex())
	}
	sort.Strings(out)
	return out
}
