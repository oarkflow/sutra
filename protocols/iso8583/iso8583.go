// Package iso8583 is an ISO 8583 codec subset with two wire encodings:
//
//   - EncodingASCII (Encode/Decode): 4-digit MTI, primary bitmap as 16
//     hex ASCII characters (plus a 16-char secondary bitmap when any
//     field 65-128 is present, bit 1 set), LLVAR/LLLVAR length prefixes
//     as 2/3 ASCII digits.
//   - EncodingBCD (EncodeWith/DecodeWith): MTI as 2 BCD bytes, bitmap
//     as 8 binary bytes (+8 for the secondary), numeric fields packed
//     BCD (odd digit counts get a leading zero nibble), LLVAR length
//     as 1 BCD byte, LLLVAR length as 2 BCD bytes (leading zero
//     nibble), alphanumeric fields as raw ASCII, hex/binary fields
//     (52/64/96/128) as raw bytes from their hex-string value.
//
// Field values are strings in both encodings; numeric fields must be
// digits, alphanumeric fields printable ASCII (space-padded by the
// caller to fixed lengths), hex fields hex digits. Supported fields
// are the table below (common 1987 fields incl. secondary-bitmap
// fields); anything else is rejected rather than guessed.
//
// MAC fields 64 (primary) and 128 (secondary) are carried as 16 hex
// characters / 8 bytes. Retail MAC (ISO 9797-1 Alg 3) computation/
// verification and EMV field-55 BER-TLV helpers are in mac.go;
// WithMACPlaceholder zeroes the field for MAC computation. Not implemented: tertiary bitmap, binary
// bitmap in ASCII mode, other fields, PIN-block encryption, network
// framing (length prefixes vary by scheme). Subset, no compliance claim.
package iso8583

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: B; oracle: iso8583-spec
protocol iso8583 {
  version "1987-ascii-bcd"
  bearer <redacted>
  security none
  framing mti_bitmap_fields
  map authorization_request -> transaction.authorize
  map authorization_response -> transaction.authorize
}`

// Encoding selects the wire encoding.
type Encoding int

const (
	EncodingASCII Encoding = iota
	EncodingBCD
)

// MACPlaceholder is the zeroed MAC field value (16 hex chars) used as
// the placeholder while an external MAC is computed.
const MACPlaceholder = "0000000000000000"

// fieldSpec: fixed length, or varLen 2=LLVAR / 3=LLLVAR with max.
type fieldSpec struct {
	length int // fixed length; 0 means variable
	varLen int // 2 = LLVAR, 3 = LLLVAR (when length == 0)
	max    int
	alpha  bool // printable ASCII (else digits only)
	hex    bool // hex string; raw bytes in BCD mode
}

func fixed(n int) fieldSpec     { return fieldSpec{length: n} }
func fixedA(n int) fieldSpec    { return fieldSpec{length: n, alpha: true} }
func fixedHex(n int) fieldSpec  { return fieldSpec{length: n, hex: true} }
func llvar(max int) fieldSpec   { return fieldSpec{varLen: 2, max: max} }
func llvarA(max int) fieldSpec  { return fieldSpec{varLen: 2, max: max, alpha: true} }
func lllvarA(max int) fieldSpec { return fieldSpec{varLen: 3, max: max, alpha: true} }

// fields is the supported-field table (ISO 8583:1987 common fields).
var fields = map[int]fieldSpec{
	2:  llvar(19),    // PAN
	3:  fixed(6),     // processing code
	4:  fixed(12),    // amount, transaction
	5:  fixed(12),    // amount, settlement
	6:  fixed(12),    // amount, cardholder billing
	7:  fixed(10),    // transmission date/time
	9:  fixed(8),     // conversion rate, settlement
	10: fixed(8),     // conversion rate, cardholder billing
	11: fixed(6),     // STAN
	12: fixed(6),     // local time
	13: fixed(4),     // local date
	14: fixed(4),     // expiry date
	15: fixed(4),     // settlement date
	16: fixed(4),     // conversion date
	18: fixed(4),     // merchant type
	19: fixed(3),     // acquiring institution country
	22: fixed(3),     // POS entry mode
	23: fixed(3),     // card sequence number
	25: fixed(2),     // POS condition code
	26: fixed(2),     // POS PIN capture code
	28: fixedA(9),    // transaction fee (C/D + amount)
	32: llvar(11),    // acquiring institution id
	33: llvar(11),    // forwarding institution id
	35: llvarA(37),   // track 2 data
	37: fixedA(12),   // retrieval reference number
	38: fixedA(6),    // authorization id response
	39: fixedA(2),    // response code
	41: fixedA(8),    // terminal id
	42: fixedA(15),   // merchant id
	43: fixedA(40),   // card acceptor name/location
	44: llvarA(25),   // additional response data
	45: llvarA(76),   // track 1 data
	48: lllvarA(999), // additional data, private
	49: fixed(3),     // currency, transaction
	50: fixed(3),     // currency, settlement
	51: fixed(3),     // currency, cardholder billing
	52: fixedHex(16), // PIN block (8 bytes; encryption external)
	53: fixed(16),    // security control information
	54: lllvarA(120), // additional amounts
	55: lllvarA(999), // ICC data (hex by convention)
	56: lllvarA(999),
	57: lllvarA(999),
	58: lllvarA(999),
	59: lllvarA(999),
	60: lllvarA(999), // reserved national
	61: lllvarA(999),
	62: lllvarA(999),
	63: lllvarA(999),
	64: fixedHex(16), // MAC, primary bitmap (placeholder handling only)
	// Secondary bitmap fields 65-128 (65 itself is the tertiary-bitmap
	// indicator and is never a data field here).
	66:  fixed(1),
	67:  fixed(2),
	68:  fixed(3),
	69:  fixed(3),
	70:  fixed(3), // network management information code
	71:  fixed(4), // message number
	72:  lllvarA(999),
	73:  fixed(6),
	74:  fixed(10),
	75:  fixed(10),
	76:  fixed(10),
	77:  fixed(10),
	78:  fixed(10),
	79:  fixed(10),
	80:  fixed(10),
	81:  fixed(10),
	82:  fixed(12),
	83:  fixed(12),
	84:  fixed(12),
	85:  fixed(12),
	86:  fixed(16),
	87:  fixed(16),
	88:  fixed(16),
	89:  fixed(16),
	90:  fixed(42), // original data elements
	91:  fixedA(1),
	92:  fixedA(2),
	93:  fixedA(5),
	94:  fixedA(7),
	95:  fixedA(42),
	96:  fixedHex(16), // message security code
	97:  fixedA(17),
	98:  fixedA(25),
	99:  llvar(11), // settlement institution id
	100: llvar(11), // receiving institution id
	101: lllvarA(17),
	102: llvarA(28),
	103: llvarA(28),
	104: lllvarA(100),
	105: lllvarA(999),
	106: lllvarA(999),
	107: lllvarA(999),
	108: lllvarA(999),
	109: lllvarA(999),
	110: lllvarA(999),
	111: lllvarA(999),
	112: lllvarA(999),
	113: lllvarA(999),
	114: lllvarA(999),
	115: lllvarA(999),
	116: lllvarA(999),
	117: lllvarA(999),
	118: lllvarA(999),
	119: lllvarA(999),
	120: lllvarA(999),
	121: lllvarA(999),
	122: lllvarA(999),
	123: lllvarA(999),
	124: lllvarA(255),
	125: lllvarA(255),
	126: lllvarA(255),
	127: lllvarA(999),
	128: fixedHex(16), // MAC, secondary bitmap (placeholder only)
}

// SupportedFields returns the sorted field numbers in this subset.
func SupportedFields() []int {
	out := make([]int, 0, len(fields))
	for n := range fields {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// Message is an MTI plus field values by number.
type Message struct {
	MTI    string
	Fields map[int]string
}

// MACField returns which MAC field applies: 128 when the message uses
// any secondary-bitmap field (>64, other than 128 itself), else 64.
func (m Message) MACField() int {
	for n := range m.Fields {
		if n > 64 && n != 128 {
			return 128
		}
	}
	if _, ok := m.Fields[128]; ok {
		return 128
	}
	return 64
}

// WithMACPlaceholder returns a copy with the applicable MAC field set
// to MACPlaceholder, ready for external MAC computation over the
// encoded message (per the scheme's rules) and substitution.
func (m Message) WithMACPlaceholder() Message {
	out := Message{MTI: m.MTI, Fields: map[int]string{}}
	for n, v := range m.Fields {
		out.Fields[n] = v
	}
	out.Fields[out.MACField()] = MACPlaceholder
	return out
}

// HasMACPlaceholder reports whether the applicable MAC field is present
// and still zeroed.
func (m Message) HasMACPlaceholder() bool {
	return m.Fields[m.MACField()] == MACPlaceholder
}

// StripMAC returns a copy without fields 64/128.
func (m Message) StripMAC() Message {
	out := Message{MTI: m.MTI, Fields: map[int]string{}}
	for n, v := range m.Fields {
		if n != 64 && n != 128 {
			out.Fields[n] = v
		}
	}
	return out
}

func validateValue(n int, spec fieldSpec, v string) error {
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
		case spec.hex && ((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')):
		case spec.alpha && c >= 0x20 && c <= 0x7E:
		default:
			return fmt.Errorf("iso8583: field %d has invalid character %q: %w", n, c, kernel.ErrMalformed)
		}
	}
	if spec.length > 0 && len(v) != spec.length {
		return fmt.Errorf("iso8583: field %d must be %d chars, got %d: %w", n, spec.length, len(v), kernel.ErrMalformed)
	}
	if spec.length == 0 && (len(v) == 0 || len(v) > spec.max) {
		return fmt.Errorf("iso8583: field %d variable length %d out of range (max %d): %w", n, len(v), spec.max, kernel.ErrMalformed)
	}
	return nil
}

func validateMTI(mti string) error {
	if len(mti) != 4 {
		return fmt.Errorf("iso8583: MTI must be 4 digits: %w", kernel.ErrMalformed)
	}
	for i := 0; i < 4; i++ {
		if mti[i] < '0' || mti[i] > '9' {
			return fmt.Errorf("iso8583: MTI must be digits: %w", kernel.ErrMalformed)
		}
	}
	return nil
}

// sortedValidated returns field numbers ascending after validation,
// plus primary/secondary bitmaps.
func sortedValidated(m Message) (nums []int, primary, secondary uint64, err error) {
	if err := validateMTI(m.MTI); err != nil {
		return nil, 0, 0, err
	}
	for n, v := range m.Fields {
		spec, ok := fields[n]
		if !ok {
			return nil, 0, 0, fmt.Errorf("iso8583: field %d not in subset: %w", n, kernel.ErrMalformed)
		}
		if err := validateValue(n, spec, v); err != nil {
			return nil, 0, 0, err
		}
		if n <= 64 {
			primary |= 1 << (64 - n)
		} else {
			secondary |= 1 << (128 - n)
		}
		nums = append(nums, n)
	}
	if secondary != 0 {
		primary |= 1 << 63 // bit 1: secondary bitmap present
	}
	sort.Ints(nums)
	return nums, primary, secondary, nil
}

// Encode packs MTI + hex bitmap(s) + fields in ASCII encoding.
func Encode(m Message) ([]byte, error) { return EncodeWith(m, EncodingASCII) }

// Decode unpacks an ASCII-encoded message.
func Decode(b []byte) (Message, error) { return DecodeWith(b, EncodingASCII) }

// EncodeWith packs the message in the given encoding.
func EncodeWith(m Message, enc Encoding) ([]byte, error) {
	switch enc {
	case EncodingASCII:
		return encodeASCII(m)
	case EncodingBCD:
		return encodeBCD(m)
	default:
		return nil, fmt.Errorf("iso8583: unknown encoding %d: %w", enc, kernel.ErrMalformed)
	}
}

// DecodeWith unpacks a message in the given encoding. Trailing bytes
// and unknown set bits are errors.
func DecodeWith(b []byte, enc Encoding) (Message, error) {
	switch enc {
	case EncodingASCII:
		return decodeASCII(b)
	case EncodingBCD:
		return decodeBCD(b)
	default:
		return Message{}, fmt.Errorf("iso8583: unknown encoding %d: %w", enc, kernel.ErrMalformed)
	}
}

func encodeASCII(m Message) ([]byte, error) {
	nums, primary, secondary, err := sortedValidated(m)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString(m.MTI)
	fmt.Fprintf(&sb, "%016X", primary)
	if secondary != 0 {
		fmt.Fprintf(&sb, "%016X", secondary)
	}
	for _, n := range nums {
		v := m.Fields[n]
		switch fields[n].varLen {
		case 2:
			fmt.Fprintf(&sb, "%02d", len(v))
		case 3:
			fmt.Fprintf(&sb, "%03d", len(v))
		}
		sb.WriteString(v)
	}
	return []byte(sb.String()), nil
}

func decodeASCII(b []byte) (Message, error) {
	s := string(b)
	if len(s) < 20 {
		return Message{}, fmt.Errorf("iso8583: message too short (%d): %w", len(s), kernel.ErrMalformed)
	}
	mti := s[:4]
	if err := validateMTI(mti); err != nil {
		return Message{}, err
	}
	primary, err := strconv.ParseUint(s[4:20], 16, 64)
	if err != nil {
		return Message{}, fmt.Errorf("iso8583: bad bitmap: %w", kernel.ErrMalformed)
	}
	off := 20
	var secondary uint64
	if primary&(1<<63) != 0 {
		if len(s) < off+16 {
			return Message{}, fmt.Errorf("iso8583: truncated secondary bitmap: %w", kernel.ErrMalformed)
		}
		secondary, err = strconv.ParseUint(s[off:off+16], 16, 64)
		if err != nil {
			return Message{}, fmt.Errorf("iso8583: bad secondary bitmap: %w", kernel.ErrMalformed)
		}
		off += 16
		if secondary&(1<<63) != 0 {
			return Message{}, fmt.Errorf("iso8583: tertiary bitmap not in subset: %w", kernel.ErrMalformed)
		}
	}
	m := Message{MTI: mti, Fields: map[int]string{}}
	for n := 2; n <= 128; n++ {
		set := false
		if n <= 64 {
			set = primary&(1<<(64-n)) != 0
		} else {
			set = secondary&(1<<(128-n)) != 0
		}
		if !set {
			continue
		}
		spec, ok := fields[n]
		if !ok {
			return Message{}, fmt.Errorf("iso8583: field %d not in subset: %w", n, kernel.ErrMalformed)
		}
		length := spec.length
		if length == 0 {
			if off+spec.varLen > len(s) {
				return Message{}, fmt.Errorf("iso8583: truncated length prefix field %d: %w", n, kernel.ErrMalformed)
			}
			length, err = strconv.Atoi(s[off : off+spec.varLen])
			if err != nil || length == 0 || length > spec.max {
				return Message{}, fmt.Errorf("iso8583: bad variable length for field %d: %w", n, kernel.ErrMalformed)
			}
			off += spec.varLen
		}
		if off+length > len(s) {
			return Message{}, fmt.Errorf("iso8583: truncated field %d: %w", n, kernel.ErrMalformed)
		}
		v := s[off : off+length]
		if err := validateValue(n, spec, v); err != nil {
			return Message{}, err
		}
		m.Fields[n] = v
		off += length
	}
	if off != len(s) {
		return Message{}, fmt.Errorf("iso8583: %d trailing bytes: %w", len(s)-off, kernel.ErrMalformed)
	}
	return m, nil
}

// ---- BCD encoding ----

// packBCD packs a digit string; odd counts get a leading zero nibble.
func packBCD(digits string) []byte {
	if len(digits)%2 == 1 {
		digits = "0" + digits
	}
	out := make([]byte, len(digits)/2)
	for i := 0; i < len(out); i++ {
		out[i] = (digits[2*i]-'0')<<4 | (digits[2*i+1] - '0')
	}
	return out
}

// unpackBCD unpacks exactly n digits from ceil(n/2) bytes, requiring a
// zero pad nibble for odd n and digit nibbles throughout.
func unpackBCD(b []byte, n int) (string, error) {
	if len(b) != (n+1)/2 {
		return "", fmt.Errorf("iso8583: BCD byte count %d for %d digits: %w", len(b), n, kernel.ErrMalformed)
	}
	var sb strings.Builder
	for _, c := range b {
		hi, lo := c>>4, c&0x0F
		if hi > 9 || lo > 9 {
			return "", fmt.Errorf("iso8583: non-BCD nibble in % x: %w", b, kernel.ErrMalformed)
		}
		sb.WriteByte('0' + hi)
		sb.WriteByte('0' + lo)
	}
	s := sb.String()
	if len(s) > n {
		if s[0] != '0' {
			return "", fmt.Errorf("iso8583: BCD pad nibble not zero: %w", kernel.ErrMalformed)
		}
		s = s[1:]
	}
	return s, nil
}

func encodeBCD(m Message) ([]byte, error) {
	nums, primary, secondary, err := sortedValidated(m)
	if err != nil {
		return nil, err
	}
	out := packBCD(m.MTI)
	var bm [8]byte
	for i := 0; i < 8; i++ {
		bm[i] = byte(primary >> (56 - 8*i))
	}
	out = append(out, bm[:]...)
	if secondary != 0 {
		for i := 0; i < 8; i++ {
			bm[i] = byte(secondary >> (56 - 8*i))
		}
		out = append(out, bm[:]...)
	}
	for _, n := range nums {
		spec := fields[n]
		v := m.Fields[n]
		switch spec.varLen {
		case 2:
			out = append(out, packBCD(fmt.Sprintf("%02d", len(v)))...)
		case 3:
			out = append(out, packBCD(fmt.Sprintf("%03d", len(v)))...)
		}
		switch {
		case spec.hex:
			raw, err := strconv.ParseUint(v, 16, 64)
			if err != nil || len(v) != 16 {
				// Generic hex decode for non-16 lengths (none today).
				for i := 0; i+1 < len(v); i += 2 {
					b, err := strconv.ParseUint(v[i:i+2], 16, 8)
					if err != nil {
						return nil, fmt.Errorf("iso8583: field %d bad hex: %w", n, kernel.ErrMalformed)
					}
					out = append(out, byte(b))
				}
				continue
			}
			for i := 7; i >= 0; i-- {
				out = append(out, byte(raw>>(8*i)))
			}
		case spec.alpha:
			out = append(out, v...)
		default: // numeric BCD
			out = append(out, packBCD(v)...)
		}
	}
	return out, nil
}

func decodeBCD(b []byte) (Message, error) {
	if len(b) < 10 {
		return Message{}, fmt.Errorf("iso8583: BCD message too short (%d): %w", len(b), kernel.ErrMalformed)
	}
	mti, err := unpackBCD(b[:2], 4)
	if err != nil {
		return Message{}, err
	}
	readBitmap := func(off int) (uint64, error) {
		if len(b) < off+8 {
			return 0, fmt.Errorf("iso8583: truncated BCD bitmap: %w", kernel.ErrMalformed)
		}
		var v uint64
		for i := 0; i < 8; i++ {
			v = v<<8 | uint64(b[off+i])
		}
		return v, nil
	}
	primary, err := readBitmap(2)
	if err != nil {
		return Message{}, err
	}
	off := 10
	var secondary uint64
	if primary&(1<<63) != 0 {
		secondary, err = readBitmap(off)
		if err != nil {
			return Message{}, err
		}
		off += 8
		if secondary&(1<<63) != 0 {
			return Message{}, fmt.Errorf("iso8583: tertiary bitmap not in subset: %w", kernel.ErrMalformed)
		}
	}
	m := Message{MTI: mti, Fields: map[int]string{}}
	for n := 2; n <= 128; n++ {
		set := false
		if n <= 64 {
			set = primary&(1<<(64-n)) != 0
		} else {
			set = secondary&(1<<(128-n)) != 0
		}
		if !set {
			continue
		}
		spec, ok := fields[n]
		if !ok {
			return Message{}, fmt.Errorf("iso8583: field %d not in subset: %w", n, kernel.ErrMalformed)
		}
		length := spec.length
		if length == 0 {
			prefixBytes := (spec.varLen + 1) / 2
			if off+prefixBytes > len(b) {
				return Message{}, fmt.Errorf("iso8583: truncated BCD length field %d: %w", n, kernel.ErrMalformed)
			}
			s, err := unpackBCD(b[off:off+prefixBytes], spec.varLen)
			if err != nil {
				return Message{}, err
			}
			length, _ = strconv.Atoi(s)
			if length == 0 || length > spec.max {
				return Message{}, fmt.Errorf("iso8583: bad variable length for field %d: %w", n, kernel.ErrMalformed)
			}
			off += prefixBytes
		}
		var v string
		switch {
		case spec.hex:
			nb := length / 2
			if off+nb > len(b) {
				return Message{}, fmt.Errorf("iso8583: truncated field %d: %w", n, kernel.ErrMalformed)
			}
			v = strings.ToUpper(fmt.Sprintf("%x", b[off:off+nb]))
			off += nb
		case spec.alpha:
			if off+length > len(b) {
				return Message{}, fmt.Errorf("iso8583: truncated field %d: %w", n, kernel.ErrMalformed)
			}
			v = string(b[off : off+length])
			off += length
		default:
			nb := (length + 1) / 2
			if off+nb > len(b) {
				return Message{}, fmt.Errorf("iso8583: truncated field %d: %w", n, kernel.ErrMalformed)
			}
			v, err = unpackBCD(b[off:off+nb], length)
			if err != nil {
				return Message{}, err
			}
			off += nb
		}
		if err := validateValue(n, spec, v); err != nil {
			return Message{}, err
		}
		m.Fields[n] = v
	}
	if off != len(b) {
		return Message{}, fmt.Errorf("iso8583: %d trailing bytes: %w", len(b)-off, kernel.ErrMalformed)
	}
	return m, nil
}
