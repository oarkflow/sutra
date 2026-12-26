package webrtc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// SCTP chunk types (RFC 4960 §3.2).
const (
	ChunkData             = 0
	ChunkInit             = 1
	ChunkInitAck          = 2
	ChunkSack             = 3
	ChunkHeartbeat        = 4
	ChunkHeartbeatAck     = 5
	ChunkAbort            = 6
	ChunkShutdown         = 7
	ChunkShutdownAck      = 8
	ChunkError            = 9
	ChunkCookieEcho       = 10
	ChunkCookieAck        = 11
	ChunkShutdownComplete = 14
)

// Data chunk flags.
const (
	DataFlagEnd       = 0x01
	DataFlagBegin     = 0x02
	DataFlagUnordered = 0x04
	DataFlagImmediate = 0x08
)

// Payload protocol identifiers for data channels (RFC 8832).
const (
	PPIDDCEP        = 50
	PPIDString      = 51
	PPIDBinary      = 53
	PPIDStringEmpty = 56
	PPIDBinaryEmpty = 57
)

// Chunk is one SCTP chunk; Value excludes header and padding.
type Chunk struct {
	Type  uint8
	Flags uint8
	Value []byte
}

// Packet is one SCTP packet (common header + chunks).
type Packet struct {
	SrcPort uint16
	DstPort uint16
	VTag    uint32
	Chunks  []Chunk
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Encode serializes the packet with CRC32c checksum (stored
// little-endian in the header, RFC 4960 §3.1).
func (p *Packet) Encode() []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:], p.SrcPort)
	binary.BigEndian.PutUint16(out[2:], p.DstPort)
	binary.BigEndian.PutUint32(out[4:], p.VTag)
	for _, c := range p.Chunks {
		length := 4 + len(c.Value)
		var hdr [4]byte
		hdr[0] = c.Type
		hdr[1] = c.Flags
		binary.BigEndian.PutUint16(hdr[2:], uint16(length))
		out = append(out, hdr[:]...)
		out = append(out, c.Value...)
		for pad := (4 - length%4) % 4; pad > 0; pad-- {
			out = append(out, 0)
		}
	}
	binary.LittleEndian.PutUint32(out[8:], crc32.Checksum(out, castagnoli))
	return out
}

// ParsePacket decodes and verifies the CRC32c checksum.
func ParsePacket(b []byte) (*Packet, error) {
	if len(b) < 12 {
		return nil, errors.New("webrtc: SCTP packet too short")
	}
	stored := binary.LittleEndian.Uint32(b[8:])
	zeroed := append([]byte{}, b...)
	for i := 8; i < 12; i++ {
		zeroed[i] = 0
	}
	if crc32.Checksum(zeroed, castagnoli) != stored {
		return nil, errors.New("webrtc: SCTP checksum mismatch")
	}
	p := &Packet{
		SrcPort: binary.BigEndian.Uint16(b[0:]),
		DstPort: binary.BigEndian.Uint16(b[2:]),
		VTag:    binary.BigEndian.Uint32(b[4:]),
	}
	rest := b[12:]
	for len(rest) >= 4 {
		length := int(binary.BigEndian.Uint16(rest[2:]))
		if length < 4 || length > len(rest) {
			return nil, fmt.Errorf("webrtc: bad SCTP chunk length %d", length)
		}
		p.Chunks = append(p.Chunks, Chunk{rest[0], rest[1],
			append([]byte{}, rest[4:length]...)})
		if padded := (length + 3) / 4 * 4; padded < len(rest) {
			rest = rest[padded:]
		} else {
			rest = nil // final chunk; padding may be omitted
		}
	}
	if len(p.Chunks) == 0 {
		return nil, errors.New("webrtc: SCTP packet with no chunks")
	}
	return p, nil
}

// InitChunk is INIT / INIT-ACK fixed part plus parameters.
type InitChunk struct {
	InitiateTag   uint32
	ARwnd         uint32
	NumOutStreams uint16
	NumInStreams  uint16
	InitialTSN    uint32
	Params        []SCTPParam
}

// SCTPParam is a TLV parameter inside INIT/INIT-ACK.
type SCTPParam struct {
	Type  uint16
	Value []byte
}

// Well-known INIT parameter types.
const (
	ParamStateCookie         = 7
	ParamSupportedAddrTypes  = 12
	ParamForwardTSNSupported = 0xC000
)

func (c *InitChunk) encode(typ uint8) Chunk {
	v := make([]byte, 16)
	binary.BigEndian.PutUint32(v[0:], c.InitiateTag)
	binary.BigEndian.PutUint32(v[4:], c.ARwnd)
	binary.BigEndian.PutUint16(v[8:], c.NumOutStreams)
	binary.BigEndian.PutUint16(v[10:], c.NumInStreams)
	binary.BigEndian.PutUint32(v[12:], c.InitialTSN)
	for _, p := range c.Params {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:], p.Type)
		binary.BigEndian.PutUint16(hdr[2:], uint16(4+len(p.Value)))
		v = append(v, hdr[:]...)
		v = append(v, p.Value...)
		for pad := (4 - (4+len(p.Value))%4) % 4; pad > 0; pad-- {
			v = append(v, 0)
		}
	}
	return Chunk{typ, 0, v}
}

// EncodeInit / EncodeInitAck build INIT and INIT-ACK chunks.
func (c *InitChunk) EncodeInit() Chunk    { return c.encode(ChunkInit) }
func (c *InitChunk) EncodeInitAck() Chunk { return c.encode(ChunkInitAck) }

// DecodeInit parses an INIT or INIT-ACK chunk.
func DecodeInit(c Chunk) (*InitChunk, error) {
	if c.Type != ChunkInit && c.Type != ChunkInitAck {
		return nil, fmt.Errorf("webrtc: chunk type %d is not INIT/INIT-ACK", c.Type)
	}
	if len(c.Value) < 16 {
		return nil, errors.New("webrtc: INIT chunk too short")
	}
	ic := &InitChunk{
		InitiateTag:   binary.BigEndian.Uint32(c.Value[0:]),
		ARwnd:         binary.BigEndian.Uint32(c.Value[4:]),
		NumOutStreams: binary.BigEndian.Uint16(c.Value[8:]),
		NumInStreams:  binary.BigEndian.Uint16(c.Value[10:]),
		InitialTSN:    binary.BigEndian.Uint32(c.Value[12:]),
	}
	rest := c.Value[16:]
	for len(rest) >= 4 {
		plen := int(binary.BigEndian.Uint16(rest[2:]))
		if plen < 4 || plen > len(rest) {
			return nil, errors.New("webrtc: bad INIT parameter length")
		}
		ic.Params = append(ic.Params, SCTPParam{
			binary.BigEndian.Uint16(rest[0:]),
			append([]byte{}, rest[4:plen]...),
		})
		if padded := (plen + 3) / 4 * 4; padded < len(rest) {
			rest = rest[padded:]
		} else {
			rest = nil
		}
	}
	return ic, nil
}

// DataChunk is a DATA chunk.
type DataChunk struct {
	TSN       uint32
	StreamID  uint16
	StreamSeq uint16
	PPID      uint32
	UserData  []byte
	Flags     uint8 // Begin/End/Unordered
}

func (d *DataChunk) Encode() Chunk {
	v := make([]byte, 12, 12+len(d.UserData))
	binary.BigEndian.PutUint32(v[0:], d.TSN)
	binary.BigEndian.PutUint16(v[4:], d.StreamID)
	binary.BigEndian.PutUint16(v[6:], d.StreamSeq)
	binary.BigEndian.PutUint32(v[8:], d.PPID)
	v = append(v, d.UserData...)
	return Chunk{ChunkData, d.Flags, v}
}

func DecodeData(c Chunk) (*DataChunk, error) {
	if c.Type != ChunkData || len(c.Value) < 12 {
		return nil, errors.New("webrtc: not a DATA chunk")
	}
	return &DataChunk{
		TSN:       binary.BigEndian.Uint32(c.Value[0:]),
		StreamID:  binary.BigEndian.Uint16(c.Value[4:]),
		StreamSeq: binary.BigEndian.Uint16(c.Value[6:]),
		PPID:      binary.BigEndian.Uint32(c.Value[8:]),
		UserData:  append([]byte{}, c.Value[12:]...),
		Flags:     c.Flags,
	}, nil
}

// SackChunk is a SACK chunk.
type SackChunk struct {
	CumulativeTSN uint32
	ARwnd         uint32
	GapBlocks     [][2]uint16 // start/end offsets from CumulativeTSN
	DuplicateTSNs []uint32
}

func (s *SackChunk) Encode() Chunk {
	v := make([]byte, 12)
	binary.BigEndian.PutUint32(v[0:], s.CumulativeTSN)
	binary.BigEndian.PutUint32(v[4:], s.ARwnd)
	binary.BigEndian.PutUint16(v[8:], uint16(len(s.GapBlocks)))
	binary.BigEndian.PutUint16(v[10:], uint16(len(s.DuplicateTSNs)))
	for _, g := range s.GapBlocks {
		var b [4]byte
		binary.BigEndian.PutUint16(b[0:], g[0])
		binary.BigEndian.PutUint16(b[2:], g[1])
		v = append(v, b[:]...)
	}
	for _, d := range s.DuplicateTSNs {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], d)
		v = append(v, b[:]...)
	}
	return Chunk{ChunkSack, 0, v}
}

func DecodeSack(c Chunk) (*SackChunk, error) {
	if c.Type != ChunkSack || len(c.Value) < 12 {
		return nil, errors.New("webrtc: not a SACK chunk")
	}
	s := &SackChunk{
		CumulativeTSN: binary.BigEndian.Uint32(c.Value[0:]),
		ARwnd:         binary.BigEndian.Uint32(c.Value[4:]),
	}
	ngap := int(binary.BigEndian.Uint16(c.Value[8:]))
	ndup := int(binary.BigEndian.Uint16(c.Value[10:]))
	if len(c.Value) < 12+4*ngap+4*ndup {
		return nil, errors.New("webrtc: SACK chunk truncated")
	}
	off := 12
	for i := 0; i < ngap; i++ {
		s.GapBlocks = append(s.GapBlocks, [2]uint16{
			binary.BigEndian.Uint16(c.Value[off:]),
			binary.BigEndian.Uint16(c.Value[off+2:]),
		})
		off += 4
	}
	for i := 0; i < ndup; i++ {
		s.DuplicateTSNs = append(s.DuplicateTSNs, binary.BigEndian.Uint32(c.Value[off:]))
		off += 4
	}
	return s, nil
}

// --- DCEP (RFC 8832) data-channel establishment ---

const (
	DCEPOpen = 0x03
	DCEPAck  = 0x02
)

// Channel types (RFC 8832 §5.1).
const (
	ChannelReliableOrdered                = 0x00
	ChannelReliableUnordered              = 0x80
	ChannelPartialReliableRexmit          = 0x01
	ChannelPartialReliableRexmitUnordered = 0x81
	ChannelPartialReliableTimed           = 0x02
	ChannelPartialReliableTimedUnordered  = 0x82
)

// DCEPOpenMessage opens a data channel; carried in DATA with PPID 50.
type DCEPOpenMessage struct {
	ChannelType      uint8
	Priority         uint16
	ReliabilityParam uint32 // retransmits or lifetime ms, per type
	Label            string
	Protocol         string
}

func (m *DCEPOpenMessage) Encode() []byte {
	out := make([]byte, 12, 12+len(m.Label)+len(m.Protocol))
	out[0] = DCEPOpen
	out[1] = m.ChannelType
	binary.BigEndian.PutUint16(out[2:], m.Priority)
	binary.BigEndian.PutUint32(out[4:], m.ReliabilityParam)
	binary.BigEndian.PutUint16(out[8:], uint16(len(m.Label)))
	binary.BigEndian.PutUint16(out[10:], uint16(len(m.Protocol)))
	out = append(out, m.Label...)
	out = append(out, m.Protocol...)
	return out
}

func DecodeDCEPOpen(b []byte) (*DCEPOpenMessage, error) {
	if len(b) < 12 || b[0] != DCEPOpen {
		return nil, errors.New("webrtc: not a DCEP open message")
	}
	labelLen := int(binary.BigEndian.Uint16(b[8:]))
	protoLen := int(binary.BigEndian.Uint16(b[10:]))
	if len(b) < 12+labelLen+protoLen {
		return nil, errors.New("webrtc: DCEP open truncated")
	}
	return &DCEPOpenMessage{
		ChannelType:      b[1],
		Priority:         binary.BigEndian.Uint16(b[2:]),
		ReliabilityParam: binary.BigEndian.Uint32(b[4:]),
		Label:            string(b[12 : 12+labelLen]),
		Protocol:         string(b[12+labelLen : 12+labelLen+protoLen]),
	}, nil
}

// DCEPAckMessage is the single-byte acknowledgement.
func DCEPAckMessage() []byte { return []byte{DCEPAck} }
