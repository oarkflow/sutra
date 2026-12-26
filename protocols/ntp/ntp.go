// Package ntp is an NTP (RFC 5905) packet codec plus a minimal UDP server
// subset: 48-byte packets, client mode 3 answered with stratum-2 server
// mode 4 and symmetric active (1) with symmetric passive (2), echoing the
// originate timestamp; Kiss-o'-Death and extension codec in
// features.go, NTS-KE records in ntske.go, NTS-KE over TLS +
// cookies + AES-SIV authenticator in nts.go/aessiv.go. Honest
// limits: only AEAD 15 (AES-SIV-CMAC-256) is negotiated (Autokey
// is a documented placeholder), no clock discipline, timestamps
// are wall clock (not a disciplined reference).
package ntp

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 5905, ntpdate/sntp clients
protocol ntp {
  version "5905"
  bearer udp
  security none
  framing fixed_48
  map client_request -> time.query
}
`

// PacketSize is the fixed NTP packet size without extensions.
const PacketSize = 48

// ntpEpochOffset is seconds between 1900-01-01 and 1970-01-01.
const ntpEpochOffset = 2208988800

// Packet is one 48-byte NTP packet. Timestamps are raw 64-bit NTP format
// (32-bit seconds since 1900, 32-bit fraction).
type Packet struct {
	LeapIndicator  uint8 // 2 bits
	Version        uint8 // 3 bits
	Mode           uint8 // 3 bits; 3=client, 4=server
	Stratum        uint8
	Poll           int8
	Precision      int8
	RootDelay      uint32
	RootDispersion uint32
	ReferenceID    uint32
	ReferenceTime  uint64
	OriginateTime  uint64
	ReceiveTime    uint64
	TransmitTime   uint64
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: ntp: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// Encode encodes a packet to exactly 48 bytes.
func Encode(p *Packet) ([]byte, error) {
	if p == nil {
		return nil, malformed("nil packet")
	}
	if p.LeapIndicator > 3 || p.Version > 7 || p.Mode > 7 {
		return nil, malformed("LI/VN/mode out of range")
	}
	b := make([]byte, PacketSize)
	b[0] = p.LeapIndicator<<6 | p.Version<<3 | p.Mode
	b[1] = p.Stratum
	b[2] = byte(p.Poll)
	b[3] = byte(p.Precision)
	binary.BigEndian.PutUint32(b[4:], p.RootDelay)
	binary.BigEndian.PutUint32(b[8:], p.RootDispersion)
	binary.BigEndian.PutUint32(b[12:], p.ReferenceID)
	binary.BigEndian.PutUint64(b[16:], p.ReferenceTime)
	binary.BigEndian.PutUint64(b[24:], p.OriginateTime)
	binary.BigEndian.PutUint64(b[32:], p.ReceiveTime)
	binary.BigEndian.PutUint64(b[40:], p.TransmitTime)
	return b, nil
}

// Decode parses a packet; extra trailing bytes (extensions) are rejected in
// this subset rather than silently ignored.
func Decode(b []byte) (*Packet, error) {
	if len(b) != PacketSize {
		return nil, malformed("packet length %d, want %d", len(b), PacketSize)
	}
	return &Packet{
		LeapIndicator: b[0] >> 6, Version: (b[0] >> 3) & 7, Mode: b[0] & 7,
		Stratum: b[1], Poll: int8(b[2]), Precision: int8(b[3]),
		RootDelay: binary.BigEndian.Uint32(b[4:]), RootDispersion: binary.BigEndian.Uint32(b[8:]),
		ReferenceID:   binary.BigEndian.Uint32(b[12:]),
		ReferenceTime: binary.BigEndian.Uint64(b[16:]), OriginateTime: binary.BigEndian.Uint64(b[24:]),
		ReceiveTime: binary.BigEndian.Uint64(b[32:]), TransmitTime: binary.BigEndian.Uint64(b[40:]),
	}, nil
}

// TimeToNTP converts a time.Time to raw NTP timestamp format.
func TimeToNTP(t time.Time) uint64 {
	sec := uint64(t.Unix() + ntpEpochOffset)
	frac := uint64(t.Nanosecond()) * (1 << 32) / 1e9
	return sec<<32 | frac
}

// NTPToTime converts a raw NTP timestamp to time.Time (UTC). Era rollover
// (post-2036) is not resolved; seconds are taken at face value.
func NTPToTime(v uint64) time.Time {
	sec := int64(v>>32) - ntpEpochOffset
	nsec := int64(v&0xffffffff) * 1e9 / (1 << 32)
	return time.Unix(sec, nsec).UTC()
}

// ServerReply builds a stratum-2 server reply to a client request at time
// now: mode 4, originate = client's transmit, receive = transmit = now.
func ServerReply(req *Packet, now time.Time) *Packet {
	vn := req.Version
	if vn == 0 {
		vn = 4
	}
	ts := TimeToNTP(now)
	return &Packet{
		Version: vn, Mode: 4, Stratum: 2, Poll: req.Poll, Precision: -20,
		ReferenceID:   0x4c4f434c, // "LOCL"
		ReferenceTime: ts, OriginateTime: req.TransmitTime,
		ReceiveTime: ts, TransmitTime: ts,
	}
}

// ServeUDP binds addr and answers NTP client/symmetric requests in a
// goroutine until the returned conn is closed. If h is non-nil it is
// consulted with a time.query interaction; a handler error drops the
// request. Malformed datagrams are dropped (NTP servers do not reply to
// garbage).
func ServeUDP(addr string, h kernel.Handler) (*net.UDPConn, error) {
	return ServeUDPWithOptions(addr, h, nil)
}

// processDatagram maps one client datagram to reply bytes, or nil to drop.
func processDatagram(raw []byte, src string, h kernel.Handler) []byte {
	return processDatagramOpts(raw, src, h, nil)
}
