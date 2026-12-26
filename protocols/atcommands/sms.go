package atcommands

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/oarkflow/sutra/kernel"
)

// SMS PDU mode subset (3GPP TS 23.040 / 23.038): GSM 7-bit default
// alphabet packing, SMS-SUBMIT encoding and SMS-DELIVER / SMS-SUBMIT
// decoding, for use with AT+CMGF=0 / AT+CMGS=<tpdu-length>.
//
// Honest subset: GSM 7-bit text only on encode (DCS 0x00); decode also
// accepts UCS2 (DCS 0x08) deliver PDUs since networks send them.
// No concatenated-SMS reassembly (a UserDataHeader can be carried /
// is exposed, reassembly is the caller's), no status-report (MTI 10)
// or command PDUs, relative validity period only, no 8-bit data.

const gsm7Basic = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"

var gsm7Runes = []rune(gsm7Basic)

// Extension table (after 0x1b escape), TS 23.038.
var gsm7Ext = map[rune]byte{
	'\f': 0x0a, '^': 0x14, '{': 0x28, '}': 0x29, '\\': 0x2f,
	'[': 0x3c, '~': 0x3d, ']': 0x3e, '|': 0x40, '€': 0x65,
}

var gsm7ExtRev = func() map[byte]rune {
	m := map[byte]rune{}
	for r, c := range gsm7Ext {
		m[c] = r
	}
	return m
}()

func gsm7Septets(s string) ([]byte, error) {
	var out []byte
	for _, r := range s {
		if c, ok := gsm7Ext[r]; ok {
			out = append(out, 0x1b, c)
			continue
		}
		found := false
		for i, br := range gsm7Runes {
			if br == r && i != 0x1b {
				out = append(out, byte(i))
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: rune %q not in GSM 7-bit alphabet", kernel.ErrMalformed, r)
		}
	}
	return out, nil
}

// packSeptets packs septets LSB-first starting at bit offset fill
// (used to align after a user data header).
func packSeptets(septets []byte, fill int) []byte {
	totalBits := fill + 7*len(septets)
	out := make([]byte, (totalBits+7)/8)
	for i, s := range septets {
		pos := fill + 7*i
		idx, shift := pos/8, uint(pos%8)
		out[idx] |= s << shift
		if shift > 1 && idx+1 < len(out) {
			out[idx+1] |= s >> (8 - shift)
		}
	}
	return out
}

func unpackSeptets(b []byte, count, fill int) ([]byte, error) {
	if fill+7*count > 8*len(b) {
		return nil, fmt.Errorf("%w: %d septets exceed %d bytes", kernel.ErrMalformed, count, len(b))
	}
	out := make([]byte, count)
	for i := 0; i < count; i++ {
		pos := fill + 7*i
		idx, shift := pos/8, uint(pos%8)
		v := uint16(b[idx]) >> shift
		if shift > 1 && idx+1 < len(b) {
			v |= uint16(b[idx+1]) << (8 - shift)
		}
		out[i] = byte(v & 0x7f)
	}
	return out, nil
}

func septetsToString(septets []byte) string {
	var sb strings.Builder
	for i := 0; i < len(septets); i++ {
		c := septets[i]
		if c == 0x1b {
			if i+1 < len(septets) {
				if r, ok := gsm7ExtRev[septets[i+1]]; ok {
					sb.WriteRune(r)
					i++
					continue
				}
			}
			sb.WriteRune(' ') // lone/unknown escape: TS 23.038 renders space
			continue
		}
		sb.WriteRune(gsm7Runes[c])
	}
	return sb.String()
}

// EncodeGSM7 packs s, returning the packed bytes and the septet count
// (the TP-UDL value for a header-less message).
func EncodeGSM7(s string) ([]byte, int, error) {
	septets, err := gsm7Septets(s)
	if err != nil {
		return nil, 0, err
	}
	return packSeptets(septets, 0), len(septets), nil
}

// DecodeGSM7 unpacks count septets from b.
func DecodeGSM7(b []byte, count int) (string, error) {
	if count < 0 {
		return "", fmt.Errorf("%w: septet count %d", kernel.ErrMalformed, count)
	}
	septets, err := unpackSeptets(b, count, 0)
	if err != nil {
		return "", err
	}
	return septetsToString(septets), nil
}

// --- Addresses ---

// encodeAddress encodes a destination/originator address field
// (length in digits, TON/NPI, BCD semi-octets). A leading '+' means
// international (0x91); otherwise unknown/national (0x81).
func encodeAddress(number string) ([]byte, error) {
	ton := byte(0x81)
	digits := number
	if strings.HasPrefix(digits, "+") {
		ton = 0x91
		digits = digits[1:]
	}
	if len(digits) == 0 || len(digits) > 20 {
		return nil, fmt.Errorf("%w: address %q", kernel.ErrMalformed, number)
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("%w: address %q not numeric", kernel.ErrMalformed, number)
		}
	}
	out := []byte{byte(len(digits)), ton}
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0x0f)
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out, nil
}

// encodeSMSC encodes the service-centre field (length in octets that
// follow; empty means "use modem default", a single 0x00).
func encodeSMSC(number string) ([]byte, error) {
	if number == "" {
		return []byte{0x00}, nil
	}
	addr, err := encodeAddress(number)
	if err != nil {
		return nil, err
	}
	// Replace the digit-count length with octet count of TON/NPI+BCD.
	return append([]byte{byte(len(addr) - 1)}, addr[1:]...), nil
}

type pduReader struct {
	b   []byte
	pos int
}

func (r *pduReader) byte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, fmt.Errorf("%w: truncated SMS PDU", kernel.ErrMalformed)
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *pduReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, fmt.Errorf("%w: truncated SMS PDU", kernel.ErrMalformed)
	}
	v := append([]byte(nil), r.b[r.pos:r.pos+n]...)
	r.pos += n
	return v, nil
}

// decodeAddress reads a length(digits)+TON/NPI+BCD address, including
// alphanumeric originators (TON=5, GSM 7-bit packed).
func (r *pduReader) decodeAddress() (string, error) {
	n, err := r.byte()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", fmt.Errorf("%w: zero-length address", kernel.ErrMalformed)
	}
	ton, err := r.byte()
	if err != nil {
		return "", err
	}
	octets := (int(n) + 1) / 2
	raw, err := r.bytes(octets)
	if err != nil {
		return "", err
	}
	if ton&0x70 == 0x50 { // alphanumeric: n semi-octets of packed septets
		count := int(n) * 4 / 7
		return DecodeGSM7(raw, count)
	}
	var sb strings.Builder
	if ton&0x70 == 0x10 {
		sb.WriteByte('+')
	}
	for i := 0; i < int(n); i++ {
		octet := raw[i/2]
		var d byte
		if i%2 == 0 {
			d = octet & 0x0f
		} else {
			d = octet >> 4
		}
		if d > 9 {
			return "", fmt.Errorf("%w: non-digit BCD nibble %#x in address", kernel.ErrMalformed, d)
		}
		sb.WriteByte('0' + d)
	}
	return sb.String(), nil
}

func (r *pduReader) decodeSMSC() (string, error) {
	n, err := r.byte()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	// Re-frame as a digit-length address: digits = 2*(octets-1) max,
	// trimming a trailing 0xF filler.
	if r.pos+int(n) > len(r.b) {
		return "", fmt.Errorf("%w: truncated SMSC field", kernel.ErrMalformed)
	}
	ton := r.b[r.pos]
	bcd := r.b[r.pos+1 : r.pos+int(n)]
	r.pos += int(n)
	digits := len(bcd) * 2
	if len(bcd) > 0 && bcd[len(bcd)-1]>>4 == 0x0f {
		digits--
	}
	var sb strings.Builder
	if ton&0x70 == 0x10 {
		sb.WriteByte('+')
	}
	for i := 0; i < digits; i++ {
		octet := bcd[i/2]
		d := octet & 0x0f
		if i%2 == 1 {
			d = octet >> 4
		}
		if d > 9 {
			return "", fmt.Errorf("%w: non-digit BCD nibble in SMSC", kernel.ErrMalformed)
		}
		sb.WriteByte('0' + d)
	}
	return sb.String(), nil
}

// --- SMS-SUBMIT ---

// SMSSubmit is an outgoing message. ValidityPeriod, when non-nil, is
// the relative-format octet (0..143: (v+1)*5min; 144..167:
// 12h+(v-143)*30min; 168..196: (v-166) days; 197..255: (v-192)
// weeks). UserDataHeader, when set, is the raw UDH content (without
// its length byte) — e.g. a concatenation IE; UDHI is set for you.
type SMSSubmit struct {
	ServiceCentre       string // "" = modem default
	MessageReference    byte
	Destination         string
	Text                string
	ProtocolID          byte
	ValidityPeriod      *byte
	StatusReportRequest bool
	ReplyPath           bool
	UserDataHeader      []byte
}

// RelativeValidityPeriod converts a duration to the relative VP octet
// (rounded up to the next representable step).
func RelativeValidityPeriod(d time.Duration) byte {
	switch {
	case d <= 12*time.Hour:
		v := int((d + 5*time.Minute - 1) / (5 * time.Minute))
		if v < 1 {
			v = 1
		}
		return byte(v - 1)
	case d <= 24*time.Hour:
		v := 143 + int((d-12*time.Hour+30*time.Minute-1)/(30*time.Minute))
		return byte(v)
	case d <= 30*24*time.Hour:
		days := int((d + 24*time.Hour - 1) / (24 * time.Hour))
		return byte(166 + days)
	default:
		weeks := int((d + 7*24*time.Hour - 1) / (7 * 24 * time.Hour))
		if weeks > 63 {
			weeks = 63
		}
		return byte(192 + weeks)
	}
}

// EncodeSMSSubmit returns the full PDU and the TPDU length (the
// number AT+CMGS takes: everything after the SMSC field).
func EncodeSMSSubmit(m *SMSSubmit) ([]byte, int, error) {
	if m == nil {
		return nil, 0, fmt.Errorf("%w: nil SMSSubmit", kernel.ErrMalformed)
	}
	smsc, err := encodeSMSC(m.ServiceCentre)
	if err != nil {
		return nil, 0, err
	}
	dest, err := encodeAddress(m.Destination)
	if err != nil {
		return nil, 0, err
	}
	septets, err := gsm7Septets(m.Text)
	if err != nil {
		return nil, 0, err
	}
	// User data: [UDHL UDH fill-bits text] with UDL in septets.
	udhl := 0
	fill := 0
	if len(m.UserDataHeader) > 0 {
		udhl = 1 + len(m.UserDataHeader)
		fill = (7 - (udhl*8)%7) % 7
	}
	headerSeptets := (udhl*8 + fill) / 7
	udl := headerSeptets + len(septets)
	if udl > 160 {
		return nil, 0, fmt.Errorf("%w: message %d septets exceeds 160 (split with a concatenation UDH)", kernel.ErrTooLarge, udl)
	}
	first := byte(0x01) // MTI = SMS-SUBMIT
	if m.ValidityPeriod != nil {
		first |= 0x10 // VPF = relative
	}
	if m.StatusReportRequest {
		first |= 0x20
	}
	if len(m.UserDataHeader) > 0 {
		first |= 0x40 // UDHI
	}
	if m.ReplyPath {
		first |= 0x80
	}
	tpdu := []byte{first, m.MessageReference}
	tpdu = append(tpdu, dest...)
	tpdu = append(tpdu, m.ProtocolID, 0x00) // PID, DCS=GSM 7-bit
	if m.ValidityPeriod != nil {
		tpdu = append(tpdu, *m.ValidityPeriod)
	}
	tpdu = append(tpdu, byte(udl))
	if udhl > 0 {
		tpdu = append(tpdu, byte(len(m.UserDataHeader)))
		tpdu = append(tpdu, m.UserDataHeader...)
	}
	tpdu = append(tpdu, packSeptets(septets, fill)...)
	return append(smsc, tpdu...), len(tpdu), nil
}

// EncodeSMSSubmitHex is EncodeSMSSubmit as the hex string sent after
// the AT+CMGS=<len> prompt.
func EncodeSMSSubmitHex(m *SMSSubmit) (string, int, error) {
	pdu, n, err := EncodeSMSSubmit(m)
	if err != nil {
		return "", 0, err
	}
	return strings.ToUpper(hex.EncodeToString(pdu)), n, nil
}

// --- Decoding (DELIVER and SUBMIT) ---

// SMSDeliver is a decoded incoming message. Timestamp is the SMSC
// timestamp with its timezone offset applied.
type SMSDeliver struct {
	ServiceCentre  string
	Originator     string
	ProtocolID     byte
	DataCoding     byte
	Timestamp      time.Time
	Text           string
	UserDataHeader []byte // nil unless UDHI was set
	MoreMessages   bool   // TP-MMS inverted: more waiting at SMSC
	StatusReport   bool   // TP-SRI
	ReplyPath      bool
}

// decodeUserData interprets UD given DCS and UDHI; returns text + UDH.
func decodeUserData(ud []byte, udl int, dcs byte, udhi bool) (string, []byte, error) {
	var udh []byte
	rest := ud
	if udhi {
		if len(ud) < 1 || 1+int(ud[0]) > len(ud) {
			return "", nil, fmt.Errorf("%w: truncated user data header", kernel.ErrMalformed)
		}
		udh = append([]byte(nil), ud[1:1+int(ud[0])]...)
		rest = ud[1+int(ud[0]):]
	}
	switch {
	case dcs == 0x00 || dcs&0x0c == 0x00 && dcs&0xf0 == 0x00:
		// GSM 7-bit (general data coding group, alphabet 00).
		udhl := 0
		fill := 0
		if udhi {
			udhl = 1 + len(udh)
			fill = (7 - (udhl*8)%7) % 7
		}
		headerSeptets := (udhl*8 + fill) / 7
		count := udl - headerSeptets
		if count < 0 {
			return "", nil, fmt.Errorf("%w: UDL %d smaller than UDH", kernel.ErrMalformed, udl)
		}
		septets, err := unpackSeptets(rest, count, fill)
		if err != nil {
			return "", nil, err
		}
		return septetsToString(septets), udh, nil
	case dcs&0x0c == 0x08:
		// UCS2: UDL in octets.
		if udl > len(ud) {
			return "", nil, fmt.Errorf("%w: UDL %d exceeds user data %d", kernel.ErrMalformed, udl, len(ud))
		}
		data := rest
		if udhi {
			if udl-(1+len(udh)) < 0 {
				return "", nil, fmt.Errorf("%w: UDL smaller than UDH", kernel.ErrMalformed)
			}
			data = rest[:udl-(1+len(udh))]
		} else if udl < len(data) {
			data = data[:udl]
		}
		if len(data)%2 != 0 {
			return "", nil, fmt.Errorf("%w: odd UCS2 length %d", kernel.ErrMalformed, len(data))
		}
		u16 := make([]uint16, len(data)/2)
		for i := range u16 {
			u16[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
		}
		return string(utf16.Decode(u16)), udh, nil
	default:
		return "", nil, fmt.Errorf("%w: unsupported DCS %#02x (GSM 7-bit and UCS2 only)", kernel.ErrMalformed, dcs)
	}
}

func bcdSwap(b byte) int { return int(b&0x0f)*10 + int(b>>4) }

func decodeTimestamp(raw []byte) (time.Time, error) {
	if len(raw) != 7 {
		return time.Time{}, fmt.Errorf("%w: SCTS %d bytes", kernel.ErrMalformed, len(raw))
	}
	year, month, day := 2000+bcdSwap(raw[0]), bcdSwap(raw[1]), bcdSwap(raw[2])
	hour, min, sec := bcdSwap(raw[3]), bcdSwap(raw[4]), bcdSwap(raw[5])
	tz := raw[6]
	quarters := int(tz&0x07)*10 + int(tz>>4)
	offset := quarters * 15 * 60
	if tz&0x08 != 0 {
		offset = -offset
	}
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 60 {
		return time.Time{}, fmt.Errorf("%w: SCTS %04d-%02d-%02d %02d:%02d:%02d", kernel.ErrMalformed, year, month, day, hour, min, sec)
	}
	return time.Date(year, time.Month(month), day, hour, min, sec, 0, time.FixedZone("", offset)), nil
}

// DecodeSMSDeliver parses an SMS-DELIVER PDU (as returned by
// AT+CMGR / +CMT in PDU mode).
func DecodeSMSDeliver(pdu []byte) (*SMSDeliver, error) {
	r := &pduReader{b: pdu}
	smsc, err := r.decodeSMSC()
	if err != nil {
		return nil, err
	}
	first, err := r.byte()
	if err != nil {
		return nil, err
	}
	if first&0x03 != 0x00 {
		return nil, fmt.Errorf("%w: MTI %d is not SMS-DELIVER", kernel.ErrMalformed, first&0x03)
	}
	originator, err := r.decodeAddress()
	if err != nil {
		return nil, err
	}
	pid, err := r.byte()
	if err != nil {
		return nil, err
	}
	dcs, err := r.byte()
	if err != nil {
		return nil, err
	}
	scts, err := r.bytes(7)
	if err != nil {
		return nil, err
	}
	ts, err := decodeTimestamp(scts)
	if err != nil {
		return nil, err
	}
	udl, err := r.byte()
	if err != nil {
		return nil, err
	}
	ud := r.b[r.pos:]
	text, udh, err := decodeUserData(ud, int(udl), dcs, first&0x40 != 0)
	if err != nil {
		return nil, err
	}
	return &SMSDeliver{
		ServiceCentre: smsc, Originator: originator, ProtocolID: pid,
		DataCoding: dcs, Timestamp: ts, Text: text, UserDataHeader: udh,
		MoreMessages: first&0x04 == 0, StatusReport: first&0x20 != 0,
		ReplyPath: first&0x80 != 0,
	}, nil
}

// DecodeSMSDeliverHex parses a hex SMS-DELIVER PDU.
func DecodeSMSDeliverHex(s string) (*SMSDeliver, error) {
	pdu, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%w: hex PDU: %v", kernel.ErrMalformed, err)
	}
	return DecodeSMSDeliver(pdu)
}

// DecodeSMSSubmit parses an SMS-SUBMIT PDU back (e.g. from
// AT+CMGR on a stored outgoing message). Relative VP only.
func DecodeSMSSubmit(pdu []byte) (*SMSSubmit, error) {
	r := &pduReader{b: pdu}
	smsc, err := r.decodeSMSC()
	if err != nil {
		return nil, err
	}
	first, err := r.byte()
	if err != nil {
		return nil, err
	}
	if first&0x03 != 0x01 {
		return nil, fmt.Errorf("%w: MTI %d is not SMS-SUBMIT", kernel.ErrMalformed, first&0x03)
	}
	mr, err := r.byte()
	if err != nil {
		return nil, err
	}
	dest, err := r.decodeAddress()
	if err != nil {
		return nil, err
	}
	pid, err := r.byte()
	if err != nil {
		return nil, err
	}
	dcs, err := r.byte()
	if err != nil {
		return nil, err
	}
	m := &SMSSubmit{ServiceCentre: smsc, MessageReference: mr, Destination: dest,
		ProtocolID: pid, StatusReportRequest: first&0x20 != 0, ReplyPath: first&0x80 != 0}
	switch vpf := (first >> 3) & 0x03; vpf {
	case 0:
	case 2: // relative, one octet
		vp, err := r.byte()
		if err != nil {
			return nil, err
		}
		m.ValidityPeriod = &vp
	default:
		return nil, fmt.Errorf("%w: validity period format %d unsupported (relative only)", kernel.ErrMalformed, vpf)
	}
	udl, err := r.byte()
	if err != nil {
		return nil, err
	}
	text, udh, err := decodeUserData(r.b[r.pos:], int(udl), dcs, first&0x40 != 0)
	if err != nil {
		return nil, err
	}
	m.Text, m.UserDataHeader = text, udh
	return m, nil
}
