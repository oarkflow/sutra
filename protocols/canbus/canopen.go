package canbus

// CANopen (CiA 301) subset over classic CAN frames (v0.3.0):
// SDO expedited upload/download, SDO segmented transfer framing,
// PDO encode/decode with signal mapping pack/unpack, and NMT
// command/heartbeat codecs. Frame-level only (like the rest of
// this package): no bus access, no SDO timeout/retry state
// machine — segmented helpers build/parse the frame sequences,
// pacing and acknowledgements are the caller's. The object
// dictionary, SDO server against it, PDO mapping from OD and
// EMCY producer/consumer are in od.go (v0.4.0).
//
// COB-IDs (node 1-127): SDO client->server 0x600+node,
// server->client 0x580+node; TPDO1-4 0x180/0x280/0x380/0x480+node,
// RPDO1-4 0x200/0x300/0x400/0x500+node; NMT command 0x000,
// heartbeat 0x700+node. SDO index/subindex are little-endian;
// expedited data is little-endian in bytes 4-7.

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// COB-ID bases.
const (
	COBSDORequest  = 0x600
	COBSDOResponse = 0x580
	COBNMTCommand  = 0x000
	COBHeartbeat   = 0x700
)

var tpdoBase = [4]uint32{0x180, 0x280, 0x380, 0x480}
var rpdoBase = [4]uint32{0x200, 0x300, 0x400, 0x500}

func validNode(node byte, allowBroadcast bool) error {
	if node > 127 || (node == 0 && !allowBroadcast) {
		return fmt.Errorf("%w: CANopen node id %d", kernel.ErrMalformed, node)
	}
	return nil
}

func coFrame(id uint32, data []byte) *Frame {
	return &Frame{ID: id, Length: len(data), Data: append([]byte(nil), data...)}
}

// --- SDO -------------------------------------------------------------

// SDOCommand identifies an SDO frame's role.
type SDOCommand int

const (
	SDODownloadInitiate         SDOCommand = iota // client->server (expedited if Expedited)
	SDODownloadSegment                            // client->server
	SDOUploadInitiate                             // client->server request
	SDOUploadSegmentRequest                       // client->server
	SDODownloadInitiateResponse                   // server->client
	SDODownloadSegmentResponse                    // server->client
	SDOUploadInitiateResponse                     // server->client (expedited if Expedited)
	SDOUploadSegment                              // server->client
	SDOAbort                                      // either direction
)

// SDOMessage is a decoded SDO frame.
type SDOMessage struct {
	NodeID    byte
	Command   SDOCommand
	Index     uint16 // initiate frames
	SubIndex  byte
	Expedited bool
	SizeKnown bool   // initiate: total size indicated
	TotalSize uint32 // initiate with SizeKnown (segmented)
	Data      []byte // expedited payload or segment payload
	Toggle    bool   // segment frames
	Last      bool   // segment: final segment (c bit)
	AbortCode uint32 // SDOAbort
}

// Common SDO abort codes (CiA 301).
const (
	SDOAbortToggleBit     uint32 = 0x05030000
	SDOAbortTimeout       uint32 = 0x05040000
	SDOAbortCommand       uint32 = 0x05040001
	SDOAbortUnsupported   uint32 = 0x06010000
	SDOAbortObjectMissing uint32 = 0x06020000
	SDOAbortSubMissing    uint32 = 0x06090011
	SDOAbortValueRange    uint32 = 0x06090030
	SDOAbortGeneral       uint32 = 0x08000000
)

func sdoInitiateData(cmd byte, index uint16, sub byte) []byte {
	data := make([]byte, 8)
	data[0] = cmd
	binary.LittleEndian.PutUint16(data[1:3], index)
	data[3] = sub
	return data
}

// SDOExpeditedDownload builds a client->server expedited download
// (write) of 1-4 data bytes to index:sub.
func SDOExpeditedDownload(node byte, index uint16, sub byte, data []byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	if len(data) < 1 || len(data) > 4 {
		return nil, fmt.Errorf("%w: expedited SDO data %d bytes, want 1-4", kernel.ErrMalformed, len(data))
	}
	// ccs=1, n=4-len, e=1, s=1
	cmd := byte(0x23 | (4-len(data))<<2)
	frame := sdoInitiateData(cmd, index, sub)
	copy(frame[4:], data)
	return coFrame(COBSDORequest+uint32(node), frame), nil
}

// SDOExpeditedDownloadResponse builds the server acknowledgement
// (scs=3) for an expedited/segmented download initiate.
func SDOExpeditedDownloadResponse(node byte, index uint16, sub byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	return coFrame(COBSDOResponse+uint32(node), sdoInitiateData(0x60, index, sub)), nil
}

// SDOUploadRequest builds a client->server upload (read) initiate.
func SDOUploadRequest(node byte, index uint16, sub byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	return coFrame(COBSDORequest+uint32(node), sdoInitiateData(0x40, index, sub)), nil
}

// SDOExpeditedUploadResponse builds a server->client expedited
// upload response carrying 1-4 data bytes.
func SDOExpeditedUploadResponse(node byte, index uint16, sub byte, data []byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	if len(data) < 1 || len(data) > 4 {
		return nil, fmt.Errorf("%w: expedited SDO data %d bytes, want 1-4", kernel.ErrMalformed, len(data))
	}
	cmd := byte(0x43 | (4-len(data))<<2) // scs=2, n, e=1, s=1
	frame := sdoInitiateData(cmd, index, sub)
	copy(frame[4:], data)
	return coFrame(COBSDOResponse+uint32(node), frame), nil
}

// SDOSegmentedDownloadFrames builds the full client->server frame
// sequence for a segmented download: initiate (size indicated)
// followed by segments of up to 7 bytes with alternating toggle.
// The server's per-segment acknowledgements (SDOSegmentResponse)
// are not included; the caller interleaves them.
func SDOSegmentedDownloadFrames(node byte, index uint16, sub byte, data []byte) ([]*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	init := sdoInitiateData(0x21, index, sub) // ccs=1, e=0, s=1
	binary.LittleEndian.PutUint32(init[4:], uint32(len(data)))
	frames := []*Frame{coFrame(COBSDORequest+uint32(node), init)}
	toggle := false
	for off := 0; ; {
		end := off + 7
		last := false
		if end >= len(data) {
			end = len(data)
			last = true
		}
		seg, err := EncodeSDODownloadSegment(node, toggle, data[off:end], last)
		if err != nil {
			return nil, err
		}
		frames = append(frames, seg)
		if last {
			break
		}
		off = end
		toggle = !toggle
	}
	return frames, nil
}

// EncodeSDODownloadSegment builds one download segment frame (ccs=0).
func EncodeSDODownloadSegment(node byte, toggle bool, data []byte, last bool) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	if len(data) > 7 {
		return nil, fmt.Errorf("%w: SDO segment %d bytes, want <= 7", kernel.ErrMalformed, len(data))
	}
	cmd := byte((7 - len(data)) << 1) // n = unused bytes
	if toggle {
		cmd |= 0x10
	}
	if last {
		cmd |= 0x01
	}
	frame := make([]byte, 8)
	frame[0] = cmd
	copy(frame[1:], data)
	return coFrame(COBSDORequest+uint32(node), frame), nil
}

// SDOSegmentResponse builds a server download-segment ack (scs=1).
func SDOSegmentResponse(node byte, toggle bool) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	cmd := byte(0x20)
	if toggle {
		cmd |= 0x10
	}
	return coFrame(COBSDOResponse+uint32(node), []byte{cmd}), nil
}

// EncodeSDOUploadSegmentRequest builds a client upload-segment request
// (ccs=3) with the expected toggle.
func EncodeSDOUploadSegmentRequest(node byte, toggle bool) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	cmd := byte(0x60)
	if toggle {
		cmd |= 0x10
	}
	return coFrame(COBSDORequest+uint32(node), []byte{cmd}), nil
}

// SDOSegmentedUploadFrames builds the server->client sequence for a
// segmented upload: initiate response (size indicated) + segments.
func SDOSegmentedUploadFrames(node byte, index uint16, sub byte, data []byte) ([]*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	init := sdoInitiateData(0x41, index, sub) // scs=2, e=0, s=1
	binary.LittleEndian.PutUint32(init[4:], uint32(len(data)))
	frames := []*Frame{coFrame(COBSDOResponse+uint32(node), init)}
	toggle := false
	for off := 0; ; {
		end := off + 7
		last := false
		if end >= len(data) {
			end = len(data)
			last = true
		}
		chunk := data[off:end]
		cmd := byte((7 - len(chunk)) << 1)
		if toggle {
			cmd |= 0x10
		}
		if last {
			cmd |= 0x01
		}
		frame := make([]byte, 8)
		frame[0] = cmd
		copy(frame[1:], chunk)
		frames = append(frames, coFrame(COBSDOResponse+uint32(node), frame))
		if last {
			break
		}
		off = end
		toggle = !toggle
	}
	return frames, nil
}

// SDOAbortFrame builds an abort frame. fromServer selects the
// response COB-ID (0x580+node) vs request (0x600+node).
func SDOAbortFrame(node byte, fromServer bool, index uint16, sub byte, code uint32) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	base := uint32(COBSDORequest)
	if fromServer {
		base = COBSDOResponse
	}
	frame := sdoInitiateData(0x80, index, sub)
	binary.LittleEndian.PutUint32(frame[4:], code)
	return coFrame(base+uint32(node), frame), nil
}

// ParseSDO decodes an SDO frame (either direction) by COB-ID and
// command specifier.
func ParseSDO(f *Frame) (*SDOMessage, error) {
	if f == nil || f.Extended || len(f.Data) == 0 {
		return nil, fmt.Errorf("%w: not an SDO frame", kernel.ErrMalformed)
	}
	var node byte
	fromServer := false
	switch {
	case f.ID > COBSDORequest && f.ID <= COBSDORequest+127:
		node = byte(f.ID - COBSDORequest)
	case f.ID > COBSDOResponse && f.ID <= COBSDOResponse+127:
		node = byte(f.ID - COBSDOResponse)
		fromServer = true
	default:
		return nil, fmt.Errorf("%w: COB-ID %#x is not SDO", kernel.ErrMalformed, f.ID)
	}
	cmd := f.Data[0]
	m := &SDOMessage{NodeID: node}
	specifier := cmd >> 5
	if specifier == 4 { // abort, either direction
		if len(f.Data) != 8 {
			return nil, fmt.Errorf("%w: SDO abort frame %d bytes", kernel.ErrMalformed, len(f.Data))
		}
		m.Command = SDOAbort
		m.Index = binary.LittleEndian.Uint16(f.Data[1:3])
		m.SubIndex = f.Data[3]
		m.AbortCode = binary.LittleEndian.Uint32(f.Data[4:])
		return m, nil
	}
	if !fromServer {
		switch specifier {
		case 1: // download initiate
			if len(f.Data) != 8 {
				return nil, fmt.Errorf("%w: SDO initiate frame %d bytes", kernel.ErrMalformed, len(f.Data))
			}
			m.Command = SDODownloadInitiate
			m.Index = binary.LittleEndian.Uint16(f.Data[1:3])
			m.SubIndex = f.Data[3]
			m.Expedited = cmd&0x02 != 0
			m.SizeKnown = cmd&0x01 != 0
			if m.Expedited {
				n := 4 - int(cmd>>2&0x3)
				if !m.SizeKnown {
					n = 4
				}
				m.Data = append([]byte(nil), f.Data[4:4+n]...)
			} else if m.SizeKnown {
				m.TotalSize = binary.LittleEndian.Uint32(f.Data[4:])
			}
		case 0: // download segment
			m.Command = SDODownloadSegment
			m.Toggle = cmd&0x10 != 0
			m.Last = cmd&0x01 != 0
			n := 7 - int(cmd>>1&0x7)
			if len(f.Data) < 1+n {
				return nil, fmt.Errorf("%w: SDO segment truncated", kernel.ErrMalformed)
			}
			m.Data = append([]byte(nil), f.Data[1:1+n]...)
		case 2: // upload initiate request
			if len(f.Data) != 8 {
				return nil, fmt.Errorf("%w: SDO initiate frame %d bytes", kernel.ErrMalformed, len(f.Data))
			}
			m.Command = SDOUploadInitiate
			m.Index = binary.LittleEndian.Uint16(f.Data[1:3])
			m.SubIndex = f.Data[3]
		case 3: // upload segment request
			m.Command = SDOUploadSegmentRequest
			m.Toggle = cmd&0x10 != 0
		default:
			return nil, fmt.Errorf("%w: SDO client command specifier %d", kernel.ErrMalformed, specifier)
		}
		return m, nil
	}
	// Server -> client.
	switch specifier {
	case 3: // download initiate response
		if len(f.Data) != 8 {
			return nil, fmt.Errorf("%w: SDO initiate frame %d bytes", kernel.ErrMalformed, len(f.Data))
		}
		m.Command = SDODownloadInitiateResponse
		m.Index = binary.LittleEndian.Uint16(f.Data[1:3])
		m.SubIndex = f.Data[3]
	case 1: // download segment response
		m.Command = SDODownloadSegmentResponse
		m.Toggle = cmd&0x10 != 0
	case 2: // upload initiate response
		if len(f.Data) != 8 {
			return nil, fmt.Errorf("%w: SDO initiate frame %d bytes", kernel.ErrMalformed, len(f.Data))
		}
		m.Command = SDOUploadInitiateResponse
		m.Index = binary.LittleEndian.Uint16(f.Data[1:3])
		m.SubIndex = f.Data[3]
		m.Expedited = cmd&0x02 != 0
		m.SizeKnown = cmd&0x01 != 0
		if m.Expedited {
			n := 4 - int(cmd>>2&0x3)
			if !m.SizeKnown {
				n = 4
			}
			m.Data = append([]byte(nil), f.Data[4:4+n]...)
		} else if m.SizeKnown {
			m.TotalSize = binary.LittleEndian.Uint32(f.Data[4:])
		}
	case 0: // upload segment
		m.Command = SDOUploadSegment
		m.Toggle = cmd&0x10 != 0
		m.Last = cmd&0x01 != 0
		n := 7 - int(cmd>>1&0x7)
		if len(f.Data) < 1+n {
			return nil, fmt.Errorf("%w: SDO segment truncated", kernel.ErrMalformed)
		}
		m.Data = append([]byte(nil), f.Data[1:1+n]...)
	default:
		return nil, fmt.Errorf("%w: SDO server command specifier %d", kernel.ErrMalformed, specifier)
	}
	return m, nil
}

// ReassembleSDOSegments joins parsed segment messages (download or
// upload), verifying toggle alternation and the final-segment bit.
func ReassembleSDOSegments(segments []*SDOMessage) ([]byte, error) {
	var out []byte
	toggle := false
	for i, seg := range segments {
		if seg.Command != SDODownloadSegment && seg.Command != SDOUploadSegment {
			return nil, fmt.Errorf("%w: segment %d is command %d", kernel.ErrMalformed, i, seg.Command)
		}
		if seg.Toggle != toggle {
			return nil, fmt.Errorf("%w: SDO segment %d toggle %v, want %v",
				kernel.ErrMalformed, i, seg.Toggle, toggle)
		}
		out = append(out, seg.Data...)
		if seg.Last && i != len(segments)-1 {
			return nil, fmt.Errorf("%w: SDO final segment at %d of %d", kernel.ErrMalformed, i, len(segments))
		}
		toggle = !toggle
	}
	if len(segments) == 0 || !segments[len(segments)-1].Last {
		return nil, fmt.Errorf("%w: SDO segments without final segment", kernel.ErrMalformed)
	}
	return out, nil
}

// --- PDO -------------------------------------------------------------

// EncodePDO builds a PDO frame. pdo is 1-4; transmit selects TPDO
// (node->master) vs RPDO (master->node) COB-ID. Data up to 8 bytes.
func EncodePDO(node byte, pdo int, transmit bool, data []byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	if pdo < 1 || pdo > 4 {
		return nil, fmt.Errorf("%w: PDO number %d", kernel.ErrMalformed, pdo)
	}
	if len(data) > 8 {
		return nil, fmt.Errorf("%w: PDO data %d bytes, want <= 8", kernel.ErrMalformed, len(data))
	}
	base := rpdoBase[pdo-1]
	if transmit {
		base = tpdoBase[pdo-1]
	}
	return coFrame(base+uint32(node), data), nil
}

// DecodePDO identifies a PDO frame's node/number/direction.
func DecodePDO(f *Frame) (node byte, pdo int, transmit bool, data []byte, err error) {
	if f == nil || f.Extended {
		return 0, 0, false, nil, fmt.Errorf("%w: not a PDO frame", kernel.ErrMalformed)
	}
	for i := 0; i < 4; i++ {
		if f.ID > tpdoBase[i] && f.ID <= tpdoBase[i]+127 {
			return byte(f.ID - tpdoBase[i]), i + 1, true, append([]byte(nil), f.Data...), nil
		}
		if f.ID > rpdoBase[i] && f.ID <= rpdoBase[i]+127 {
			return byte(f.ID - rpdoBase[i]), i + 1, false, append([]byte(nil), f.Data...), nil
		}
	}
	return 0, 0, false, nil, fmt.Errorf("%w: COB-ID %#x is not PDO", kernel.ErrMalformed, f.ID)
}

// PDOSignal is one mapped signal in a PDO payload (bit offset/length
// within the 8-byte little-endian bit stream).
type PDOSignal struct {
	Name      string
	BitOffset int
	BitLength int // 1-64
	Value     uint64
}

// EncodePDOMapping packs signals into a length-byte PDO payload
// (little-endian bit order, as CANopen mapping entries describe).
func EncodePDOMapping(signals []PDOSignal, length int) ([]byte, error) {
	if length < 1 || length > 8 {
		return nil, fmt.Errorf("%w: PDO length %d", kernel.ErrMalformed, length)
	}
	out := make([]byte, length)
	for _, s := range signals {
		if s.BitLength < 1 || s.BitLength > 64 || s.BitOffset < 0 ||
			s.BitOffset+s.BitLength > length*8 {
			return nil, fmt.Errorf("%w: PDO signal %s at bit %d len %d",
				kernel.ErrMalformed, s.Name, s.BitOffset, s.BitLength)
		}
		for i := 0; i < s.BitLength; i++ {
			if s.Value>>i&1 != 0 {
				bit := s.BitOffset + i
				out[bit/8] |= 1 << (bit % 8)
			}
		}
	}
	return out, nil
}

// DecodePDOMapping unpacks signals (template offsets/lengths) from
// a PDO payload, returning copies with Value filled.
func DecodePDOMapping(data []byte, template []PDOSignal) ([]PDOSignal, error) {
	out := make([]PDOSignal, len(template))
	for i, s := range template {
		if s.BitLength < 1 || s.BitLength > 64 || s.BitOffset < 0 ||
			s.BitOffset+s.BitLength > len(data)*8 {
			return nil, fmt.Errorf("%w: PDO signal %s at bit %d len %d for %d-byte payload",
				kernel.ErrMalformed, s.Name, s.BitOffset, s.BitLength, len(data))
		}
		var v uint64
		for j := 0; j < s.BitLength; j++ {
			bit := s.BitOffset + j
			if data[bit/8]>>(bit%8)&1 != 0 {
				v |= 1 << j
			}
		}
		out[i] = s
		out[i].Value = v
	}
	return out, nil
}

// --- NMT -------------------------------------------------------------

// NMT commands (COB-ID 0x000, data [command, node]; node 0 = all).
const (
	NMTStart          = 1
	NMTStop           = 2
	NMTPreOperational = 128
	NMTResetNode      = 129
	NMTResetComms     = 130
)

// NMT node states (heartbeat payload byte).
const (
	NMTStateBootup         = 0
	NMTStateStopped        = 4
	NMTStateOperational    = 5
	NMTStatePreOperational = 127
)

// EncodeNMTCommand builds an NMT command frame (node 0 broadcasts).
func EncodeNMTCommand(command, node byte) (*Frame, error) {
	switch command {
	case NMTStart, NMTStop, NMTPreOperational, NMTResetNode, NMTResetComms:
	default:
		return nil, fmt.Errorf("%w: NMT command %d", kernel.ErrMalformed, command)
	}
	if err := validNode(node, true); err != nil {
		return nil, err
	}
	return coFrame(COBNMTCommand, []byte{command, node}), nil
}

// DecodeNMTCommand parses an NMT command frame.
func DecodeNMTCommand(f *Frame) (command, node byte, err error) {
	if f == nil || f.ID != COBNMTCommand || len(f.Data) != 2 {
		return 0, 0, fmt.Errorf("%w: not an NMT command frame", kernel.ErrMalformed)
	}
	return f.Data[0], f.Data[1], nil
}

// EncodeHeartbeat builds a heartbeat/boot-up frame (0x700+node).
func EncodeHeartbeat(node, state byte) (*Frame, error) {
	if err := validNode(node, false); err != nil {
		return nil, err
	}
	switch state {
	case NMTStateBootup, NMTStateStopped, NMTStateOperational, NMTStatePreOperational:
	default:
		return nil, fmt.Errorf("%w: NMT state %d", kernel.ErrMalformed, state)
	}
	return coFrame(COBHeartbeat+uint32(node), []byte{state}), nil
}

// DecodeHeartbeat parses a heartbeat frame into node + state.
func DecodeHeartbeat(f *Frame) (node, state byte, err error) {
	if f == nil || f.ID <= COBHeartbeat || f.ID > COBHeartbeat+127 || len(f.Data) != 1 {
		return 0, 0, fmt.Errorf("%w: not a heartbeat frame", kernel.ErrMalformed)
	}
	return byte(f.ID - COBHeartbeat), f.Data[0], nil
}
