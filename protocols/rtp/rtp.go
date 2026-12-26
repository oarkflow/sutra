// Package rtp is an RTP/RTCP (RFC 3550) packet codec subset: fixed header,
// CSRC list, one header extension, padding, RTCP Sender/Receiver Reports,
// SDES and BYE bodies, compound splitting, and an SRTP subset (srtp.go:
// AES-CM + HMAC-SHA1; srtp_ext.go: MKI key selection, replay window, ROC
// estimation, SRTCP). Honest limits: no RTCP APP body, no jitter or
// session logic, no key management (SDES/DTLS-SRTP/MIKEY).
package rtp

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this codec.
const Definition = `// tier: B; oracle: RFC 3550 packet formats, Wireshark captures
protocol rtp {
  version "3550"
  bearer udp
  security none
  framing fixed_header
  map packet -> media.packet
  map report -> media.report
}
`

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: rtp: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// Packet is one RTP packet.
type Packet struct {
	Version          int // normally 2
	Padding          bool
	Extension        bool
	Marker           bool
	PayloadType      uint8 // 7 bits
	SequenceNumber   uint16
	Timestamp        uint32
	SSRC             uint32
	CSRC             []uint32 // max 15
	ExtensionProfile uint16
	ExtensionData    []byte // multiple of 4 bytes when Extension is set
	Payload          []byte
	PaddingBytes     int // trailing padding incl. count byte, when Padding
}

// Encode encodes an RTP packet.
func Encode(p *Packet) ([]byte, error) {
	if p == nil {
		return nil, malformed("nil packet")
	}
	if len(p.CSRC) > 15 {
		return nil, malformed("too many CSRCs (%d > 15)", len(p.CSRC))
	}
	if p.PayloadType > 127 {
		return nil, malformed("payload type %d > 127", p.PayloadType)
	}
	if p.Extension && len(p.ExtensionData)%4 != 0 {
		return nil, malformed("extension data must be multiple of 4 bytes")
	}
	if p.Padding && (p.PaddingBytes < 1 || p.PaddingBytes > 255) {
		return nil, malformed("padding bytes %d out of range", p.PaddingBytes)
	}
	version := p.Version
	if version == 0 {
		version = 2
	}
	if version > 3 {
		return nil, malformed("version %d > 3", version)
	}
	b0 := byte(version<<6) | byte(len(p.CSRC))
	if p.Padding {
		b0 |= 0x20
	}
	if p.Extension {
		b0 |= 0x10
	}
	b1 := p.PayloadType
	if p.Marker {
		b1 |= 0x80
	}
	out := []byte{b0, b1, byte(p.SequenceNumber >> 8), byte(p.SequenceNumber)}
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], p.Timestamp)
	out = append(out, tmp[:]...)
	binary.BigEndian.PutUint32(tmp[:], p.SSRC)
	out = append(out, tmp[:]...)
	for _, c := range p.CSRC {
		binary.BigEndian.PutUint32(tmp[:], c)
		out = append(out, tmp[:]...)
	}
	if p.Extension {
		var eh [4]byte
		binary.BigEndian.PutUint16(eh[0:], p.ExtensionProfile)
		binary.BigEndian.PutUint16(eh[2:], uint16(len(p.ExtensionData)/4))
		out = append(out, eh[:]...)
		out = append(out, p.ExtensionData...)
	}
	out = append(out, p.Payload...)
	if p.Padding {
		for i := 0; i < p.PaddingBytes-1; i++ {
			out = append(out, 0)
		}
		out = append(out, byte(p.PaddingBytes))
	}
	return out, nil
}

// Decode parses one RTP packet.
func Decode(b []byte) (*Packet, error) {
	if len(b) < 12 {
		return nil, malformed("packet too short (%d < 12)", len(b))
	}
	p := &Packet{
		Version:        int(b[0] >> 6),
		Padding:        b[0]&0x20 != 0,
		Extension:      b[0]&0x10 != 0,
		Marker:         b[1]&0x80 != 0,
		PayloadType:    b[1] & 0x7f,
		SequenceNumber: binary.BigEndian.Uint16(b[2:]),
		Timestamp:      binary.BigEndian.Uint32(b[4:]),
		SSRC:           binary.BigEndian.Uint32(b[8:]),
	}
	cc := int(b[0] & 0x0f)
	off := 12
	if len(b) < off+4*cc {
		return nil, malformed("truncated CSRC list")
	}
	for i := 0; i < cc; i++ {
		p.CSRC = append(p.CSRC, binary.BigEndian.Uint32(b[off:]))
		off += 4
	}
	if p.Extension {
		if len(b) < off+4 {
			return nil, malformed("truncated extension header")
		}
		p.ExtensionProfile = binary.BigEndian.Uint16(b[off:])
		extLen := int(binary.BigEndian.Uint16(b[off+2:])) * 4
		off += 4
		if len(b) < off+extLen {
			return nil, malformed("truncated extension data")
		}
		p.ExtensionData = append([]byte(nil), b[off:off+extLen]...)
		off += extLen
	}
	payload := b[off:]
	if p.Padding {
		if len(payload) == 0 {
			return nil, malformed("padding bit set but no payload")
		}
		pad := int(payload[len(payload)-1])
		if pad == 0 || pad > len(payload) {
			return nil, malformed("invalid padding count %d", pad)
		}
		p.PaddingBytes = pad
		payload = payload[:len(payload)-pad]
	}
	p.Payload = append([]byte(nil), payload...)
	return p, nil
}

// RTCP packet types.
const (
	RTCPSenderReport   = 200
	RTCPReceiverReport = 201
	RTCPSourceDesc     = 202
	RTCPBye            = 203
	RTCPApp            = 204
)

// RTCPHeader is the common 4-byte RTCP header. Length is in 32-bit words
// minus one, per RFC 3550 (total packet bytes = (Length+1)*4).
type RTCPHeader struct {
	Version    int
	Padding    bool
	Count      int // reception report count (5 bits)
	PacketType uint8
	Length     uint16
}

// ReportBlock is one 24-byte RTCP reception report block.
type ReportBlock struct {
	SSRC             uint32
	FractionLost     uint8
	CumulativeLost   int32 // 24-bit signed on the wire
	HighestSeq       uint32
	Jitter           uint32
	LastSR           uint32
	DelaySinceLastSR uint32
}

// SenderReport is an RTCP SR (PT=200).
type SenderReport struct {
	SSRC         uint32
	NTPTimestamp uint64
	RTPTimestamp uint32
	PacketCount  uint32
	OctetCount   uint32
	Reports      []ReportBlock
}

// ReceiverReport is an RTCP RR (PT=201).
type ReceiverReport struct {
	SSRC    uint32
	Reports []ReportBlock
}

func rtcpHeader(count int, pt uint8, totalBytes int) []byte {
	return []byte{
		byte(2<<6) | byte(count&0x1f), pt,
		byte((totalBytes/4 - 1) >> 8), byte(totalBytes/4 - 1),
	}
}

func appendBlock(out []byte, r ReportBlock) []byte {
	var tmp [4]byte
	put := func(v uint32) { binary.BigEndian.PutUint32(tmp[:], v); out = append(out, tmp[:]...) }
	put(r.SSRC)
	lost := uint32(r.CumulativeLost) & 0xffffff
	out = append(out, r.FractionLost, byte(lost>>16), byte(lost>>8), byte(lost))
	put(r.HighestSeq)
	put(r.Jitter)
	put(r.LastSR)
	put(r.DelaySinceLastSR)
	return out
}

func parseBlock(b []byte) ReportBlock {
	lost := int32(b[5])<<16 | int32(b[6])<<8 | int32(b[7])
	if lost&0x800000 != 0 {
		lost -= 1 << 24
	}
	return ReportBlock{
		SSRC: binary.BigEndian.Uint32(b), FractionLost: b[4], CumulativeLost: lost,
		HighestSeq: binary.BigEndian.Uint32(b[8:]), Jitter: binary.BigEndian.Uint32(b[12:]),
		LastSR: binary.BigEndian.Uint32(b[16:]), DelaySinceLastSR: binary.BigEndian.Uint32(b[20:]),
	}
}

// EncodeSenderReport encodes an RTCP SR.
func EncodeSenderReport(sr *SenderReport) ([]byte, error) {
	if sr == nil || len(sr.Reports) > 31 {
		return nil, malformed("invalid sender report")
	}
	total := 28 + 24*len(sr.Reports)
	out := rtcpHeader(len(sr.Reports), RTCPSenderReport, total)
	var tmp [8]byte
	binary.BigEndian.PutUint32(tmp[:4], sr.SSRC)
	out = append(out, tmp[:4]...)
	binary.BigEndian.PutUint64(tmp[:], sr.NTPTimestamp)
	out = append(out, tmp[:]...)
	for _, v := range []uint32{sr.RTPTimestamp, sr.PacketCount, sr.OctetCount} {
		binary.BigEndian.PutUint32(tmp[:4], v)
		out = append(out, tmp[:4]...)
	}
	for _, r := range sr.Reports {
		out = appendBlock(out, r)
	}
	return out, nil
}

// EncodeReceiverReport encodes an RTCP RR.
func EncodeReceiverReport(rr *ReceiverReport) ([]byte, error) {
	if rr == nil || len(rr.Reports) > 31 {
		return nil, malformed("invalid receiver report")
	}
	total := 8 + 24*len(rr.Reports)
	out := rtcpHeader(len(rr.Reports), RTCPReceiverReport, total)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], rr.SSRC)
	out = append(out, tmp[:]...)
	for _, r := range rr.Reports {
		out = appendBlock(out, r)
	}
	return out, nil
}

// DecodeRTCPHeader parses the common header and validates that the declared
// length fits the buffer. It returns the header and the packet's byte length
// so callers can walk compound packets.
func DecodeRTCPHeader(b []byte) (RTCPHeader, int, error) {
	if len(b) < 4 {
		return RTCPHeader{}, 0, malformed("RTCP packet too short")
	}
	h := RTCPHeader{
		Version: int(b[0] >> 6), Padding: b[0]&0x20 != 0,
		Count: int(b[0] & 0x1f), PacketType: b[1],
		Length: binary.BigEndian.Uint16(b[2:]),
	}
	total := (int(h.Length) + 1) * 4
	if total > len(b) {
		return h, 0, malformed("RTCP length %d exceeds buffer %d", total, len(b))
	}
	return h, total, nil
}

// DecodeSenderReport parses one RTCP SR packet (exactly one, no compound).
func DecodeSenderReport(b []byte) (*SenderReport, error) {
	h, total, err := DecodeRTCPHeader(b)
	if err != nil {
		return nil, err
	}
	if h.PacketType != RTCPSenderReport {
		return nil, malformed("packet type %d is not SR", h.PacketType)
	}
	if total < 28 || total != 28+24*h.Count {
		return nil, malformed("SR length %d inconsistent with count %d", total, h.Count)
	}
	sr := &SenderReport{
		SSRC: binary.BigEndian.Uint32(b[4:]), NTPTimestamp: binary.BigEndian.Uint64(b[8:]),
		RTPTimestamp: binary.BigEndian.Uint32(b[16:]), PacketCount: binary.BigEndian.Uint32(b[20:]),
		OctetCount: binary.BigEndian.Uint32(b[24:]),
	}
	for i := 0; i < h.Count; i++ {
		sr.Reports = append(sr.Reports, parseBlock(b[28+24*i:]))
	}
	return sr, nil
}

// DecodeReceiverReport parses one RTCP RR packet.
func DecodeReceiverReport(b []byte) (*ReceiverReport, error) {
	h, total, err := DecodeRTCPHeader(b)
	if err != nil {
		return nil, err
	}
	if h.PacketType != RTCPReceiverReport {
		return nil, malformed("packet type %d is not RR", h.PacketType)
	}
	if total < 8 || total != 8+24*h.Count {
		return nil, malformed("RR length %d inconsistent with count %d", total, h.Count)
	}
	rr := &ReceiverReport{SSRC: binary.BigEndian.Uint32(b[4:])}
	for i := 0; i < h.Count; i++ {
		rr.Reports = append(rr.Reports, parseBlock(b[8+24*i:]))
	}
	return rr, nil
}
