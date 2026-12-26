package bittorrent

// uTP (BEP 29) packet header codec subset: the 20-byte header plus
// the extension chain. Congestion control (LEDBAT), retransmission,
// connection state and socket I/O are not implemented — this is the
// wire format only.

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// uTP packet types (high nibble of byte 0).
const (
	UTPData  byte = 0 // ST_DATA
	UTPFin   byte = 1 // ST_FIN
	UTPState byte = 2 // ST_STATE (ACK)
	UTPReset byte = 3 // ST_RESET
	UTPSyn   byte = 4 // ST_SYN
)

// UTPVersion is the only uTP version (low nibble of byte 0).
const UTPVersion byte = 1

// UTPHeaderSize is the fixed header size before extensions/payload.
const UTPHeaderSize = 20

// UTPExtension is one header extension. On the wire each extension is
// [next extension type][length][data]; the first extension's type is
// carried in header byte 1 (0 = none).
type UTPExtension struct {
	Type byte
	Data []byte
}

// UTPPacket is one uTP packet.
type UTPPacket struct {
	Type          byte // UTPData/UTPFin/UTPState/UTPReset/UTPSyn
	ConnectionID  uint16
	TimestampUS   uint32 // sender timestamp, microseconds
	TimestampDiff uint32 // measured one-way delay difference, microseconds
	WindowSize    uint32 // receive window, bytes
	SeqNr         uint16
	AckNr         uint16
	Extensions    []UTPExtension
	Payload       []byte
}

// EncodeUTPPacket serialises p.
func EncodeUTPPacket(p *UTPPacket) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil uTP packet", kernel.ErrMalformed)
	}
	if p.Type > UTPSyn {
		return nil, fmt.Errorf("%w: uTP type %d", kernel.ErrMalformed, p.Type)
	}
	out := make([]byte, UTPHeaderSize, UTPHeaderSize+len(p.Payload))
	out[0] = p.Type<<4 | UTPVersion
	if len(p.Extensions) > 0 {
		out[1] = p.Extensions[0].Type
		if out[1] == 0 {
			return nil, fmt.Errorf("%w: uTP extension type 0 means none", kernel.ErrMalformed)
		}
	}
	binary.BigEndian.PutUint16(out[2:4], p.ConnectionID)
	binary.BigEndian.PutUint32(out[4:8], p.TimestampUS)
	binary.BigEndian.PutUint32(out[8:12], p.TimestampDiff)
	binary.BigEndian.PutUint32(out[12:16], p.WindowSize)
	binary.BigEndian.PutUint16(out[16:18], p.SeqNr)
	binary.BigEndian.PutUint16(out[18:20], p.AckNr)
	for i, ext := range p.Extensions {
		if len(ext.Data) > 255 {
			return nil, fmt.Errorf("%w: uTP extension %d data %d bytes", kernel.ErrTooLarge, ext.Type, len(ext.Data))
		}
		var next byte
		if i+1 < len(p.Extensions) {
			next = p.Extensions[i+1].Type
			if next == 0 {
				return nil, fmt.Errorf("%w: uTP extension type 0 means none", kernel.ErrMalformed)
			}
		}
		out = append(out, next, byte(len(ext.Data)))
		out = append(out, ext.Data...)
	}
	return append(out, p.Payload...), nil
}

// DecodeUTPPacket parses one uTP packet (a whole UDP datagram).
func DecodeUTPPacket(b []byte) (*UTPPacket, error) {
	if len(b) < UTPHeaderSize {
		return nil, fmt.Errorf("%w: uTP packet %d bytes, header is %d", kernel.ErrMalformed, len(b), UTPHeaderSize)
	}
	p := &UTPPacket{
		Type:          b[0] >> 4,
		ConnectionID:  binary.BigEndian.Uint16(b[2:4]),
		TimestampUS:   binary.BigEndian.Uint32(b[4:8]),
		TimestampDiff: binary.BigEndian.Uint32(b[8:12]),
		WindowSize:    binary.BigEndian.Uint32(b[12:16]),
		SeqNr:         binary.BigEndian.Uint16(b[16:18]),
		AckNr:         binary.BigEndian.Uint16(b[18:20]),
	}
	if version := b[0] & 0x0F; version != UTPVersion {
		return nil, fmt.Errorf("%w: uTP version %d", kernel.ErrMalformed, version)
	}
	if p.Type > UTPSyn {
		return nil, fmt.Errorf("%w: uTP type %d", kernel.ErrMalformed, p.Type)
	}
	extType := b[1]
	off := UTPHeaderSize
	for extType != 0 {
		if len(b) < off+2 {
			return nil, fmt.Errorf("%w: truncated uTP extension header", kernel.ErrMalformed)
		}
		next, length := b[off], int(b[off+1])
		if len(b) < off+2+length {
			return nil, fmt.Errorf("%w: truncated uTP extension data", kernel.ErrMalformed)
		}
		p.Extensions = append(p.Extensions, UTPExtension{
			Type: extType,
			Data: append([]byte(nil), b[off+2:off+2+length]...),
		})
		extType = next
		off += 2 + length
		if len(p.Extensions) > 16 {
			return nil, fmt.Errorf("%w: too many uTP extensions", kernel.ErrMalformed)
		}
	}
	if off < len(b) {
		p.Payload = append([]byte(nil), b[off:]...)
	}
	return p, nil
}
