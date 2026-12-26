package bacnet

// BACnet/SC (ASHRAE 135 Annex AB) BVLC-SC message codec subset: the
// binary message carried in one WebSocket binary frame — function,
// control flags, message ID, optional originating/destination VMACs,
// destination/data header options, payload — plus typed payloads for
// Connect-Request/Accept, Encapsulated-NPDU, Heartbeat, Address
// Resolution(-ACK) and BVLC-Result, and a minimal WebSocket binary
// frame codec to carry it.
//
// Hub/node state machines live in hub.go over a caller-supplied
// transport. Honest limits: no TLS/WebSocket handshake (the caller
// terminates wss and feeds BVLC-SC messages), no Advertisement payload decoding
// beyond raw bytes, proprietary header options are carried opaquely,
// and VMAC/UUID generation is left to the caller.

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// BVLC-SC function codes (Annex AB.2).
const (
	SCResult               = 0x00
	SCEncapsulatedNPDU     = 0x01
	SCAddressResolution    = 0x02
	SCAddressResolutionACK = 0x03
	SCAdvertisement        = 0x04
	SCAdvertisementSolicit = 0x05
	SCConnectRequest       = 0x06
	SCConnectAccept        = 0x07
	SCDisconnectRequest    = 0x08
	SCDisconnectACK        = 0x09
	SCHeartbeatRequest     = 0x0A
	SCHeartbeatACK         = 0x0B
	SCProprietary          = 0x0C
)

// BVLC-SC control flag bits.
const (
	SCControlOriginatingVMAC = 0x08
	SCControlDestinationVMAC = 0x04
	SCControlDestOptions     = 0x02
	SCControlDataOptions     = 0x01
)

// Header option types (Annex AB.2.3). Secure Path is the only
// standardized data option; other types (incl. proprietary) are
// carried opaquely by this subset.
const SCOptionSecurePath = 1

// VMAC is a 6-octet BACnet/SC virtual MAC address.
type VMAC [6]byte

// BroadcastVMAC is the all-ones broadcast VMAC.
var BroadcastVMAC = VMAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// IsBroadcast reports whether v is the broadcast VMAC.
func (v VMAC) IsBroadcast() bool { return v == BroadcastVMAC }

// String renders the VMAC as colon-separated hex.
func (v VMAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		v[0], v[1], v[2], v[3], v[4], v[5])
}

// ParseVMAC parses "02:00:00:00:00:07" form.
func ParseVMAC(s string) (VMAC, error) {
	var v VMAC
	var parts [6]int
	n, err := fmt.Sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x",
		&parts[0], &parts[1], &parts[2], &parts[3], &parts[4], &parts[5])
	if err != nil || n != 6 {
		return v, fmt.Errorf("bacnet: bad VMAC %q: %w", s, kernel.ErrMalformed)
	}
	for i, p := range parts {
		if p < 0 || p > 255 {
			return v, fmt.Errorf("bacnet: bad VMAC %q: %w", s, kernel.ErrMalformed)
		}
		v[i] = byte(p)
	}
	return v, nil
}

// SCHeaderOption is one BVLC-SC header option. The marker octet is:
// bit7 More Options, bit6 Must-Understand (destination options) /
// Every-Segment (data options), bit5 Header Data present, bits4-0
// option type. Header data, when present, is a u16 length + bytes.
type SCHeaderOption struct {
	Type           uint8 // 1..31
	MustUnderstand bool  // dest options; "every segment" for data options
	Data           []byte
	HasData        bool
}

// SecurePathOption returns the Secure Path data option (type 1, no
// header data), asserting the message travelled only over BACnet/SC.
func SecurePathOption() SCHeaderOption {
	return SCHeaderOption{Type: SCOptionSecurePath}
}

func encodeSCOptions(opts []SCHeaderOption) ([]byte, error) {
	var out []byte
	for i, o := range opts {
		if o.Type == 0 || o.Type > 31 {
			return nil, fmt.Errorf("bacnet: SC option type %d out of range 1..31: %w",
				o.Type, kernel.ErrMalformed)
		}
		marker := o.Type
		if i < len(opts)-1 {
			marker |= 0x80 // more options follow
		}
		if o.MustUnderstand {
			marker |= 0x40
		}
		if o.HasData {
			if len(o.Data) > 0xffff {
				return nil, fmt.Errorf("bacnet: SC option data too long: %w", kernel.ErrTooLarge)
			}
			marker |= 0x20
			out = append(out, marker)
			out = binary.BigEndian.AppendUint16(out, uint16(len(o.Data)))
			out = append(out, o.Data...)
		} else {
			out = append(out, marker)
		}
	}
	return out, nil
}

// decodeSCOptions walks one option list starting at b[0], returning
// the options and bytes consumed. The list ends at the option without
// the More-Options bit.
func decodeSCOptions(b []byte) ([]SCHeaderOption, int, error) {
	var out []SCHeaderOption
	off := 0
	for {
		if off >= len(b) {
			return nil, 0, fmt.Errorf("bacnet: truncated SC option list: %w", kernel.ErrMalformed)
		}
		marker := b[off]
		off++
		o := SCHeaderOption{
			Type:           marker & 0x1f,
			MustUnderstand: marker&0x40 != 0,
			HasData:        marker&0x20 != 0,
		}
		if o.Type == 0 {
			return nil, 0, fmt.Errorf("bacnet: SC option type 0: %w", kernel.ErrMalformed)
		}
		if o.HasData {
			if off+2 > len(b) {
				return nil, 0, fmt.Errorf("bacnet: truncated SC option length: %w", kernel.ErrMalformed)
			}
			l := int(binary.BigEndian.Uint16(b[off:]))
			off += 2
			if off+l > len(b) {
				return nil, 0, fmt.Errorf("bacnet: SC option length %d exceeds message: %w",
					l, kernel.ErrMalformed)
			}
			o.Data = append([]byte(nil), b[off:off+l]...)
			off += l
		}
		out = append(out, o)
		if marker&0x80 == 0 {
			return out, off, nil
		}
		if len(out) > 64 {
			return nil, 0, fmt.Errorf("bacnet: too many SC header options: %w", kernel.ErrMalformed)
		}
	}
}

// SCMessage is one BVLC-SC message (the payload of one WebSocket
// binary frame).
type SCMessage struct {
	Function        uint8
	MessageID       uint16
	OriginatingVMAC *VMAC // nil = absent
	DestinationVMAC *VMAC // nil = absent
	DestOptions     []SCHeaderOption
	DataOptions     []SCHeaderOption
	Payload         []byte
}

// Encode serializes the BVLC-SC message, deriving control flags from
// which optional fields are present.
func (m *SCMessage) Encode() ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("bacnet: nil SC message: %w", kernel.ErrMalformed)
	}
	var control byte
	if m.OriginatingVMAC != nil {
		control |= SCControlOriginatingVMAC
	}
	if m.DestinationVMAC != nil {
		control |= SCControlDestinationVMAC
	}
	if len(m.DestOptions) > 0 {
		control |= SCControlDestOptions
	}
	if len(m.DataOptions) > 0 {
		control |= SCControlDataOptions
	}
	out := []byte{m.Function, control, byte(m.MessageID >> 8), byte(m.MessageID)}
	if m.OriginatingVMAC != nil {
		out = append(out, m.OriginatingVMAC[:]...)
	}
	if m.DestinationVMAC != nil {
		out = append(out, m.DestinationVMAC[:]...)
	}
	if len(m.DestOptions) > 0 {
		enc, err := encodeSCOptions(m.DestOptions)
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	if len(m.DataOptions) > 0 {
		enc, err := encodeSCOptions(m.DataOptions)
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	return append(out, m.Payload...), nil
}

// DecodeSCMessage parses one BVLC-SC message.
func DecodeSCMessage(b []byte) (*SCMessage, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("bacnet: SC message too short (%d < 4): %w",
			len(b), kernel.ErrMalformed)
	}
	m := &SCMessage{
		Function:  b[0],
		MessageID: binary.BigEndian.Uint16(b[2:]),
	}
	control := b[1]
	if control&^0x0f != 0 {
		return nil, fmt.Errorf("bacnet: SC control flags %#02x has reserved bits: %w",
			control, kernel.ErrMalformed)
	}
	rest := b[4:]
	readVMAC := func() (*VMAC, error) {
		if len(rest) < 6 {
			return nil, fmt.Errorf("bacnet: truncated SC VMAC: %w", kernel.ErrMalformed)
		}
		v := VMAC(rest[:6])
		rest = rest[6:]
		return &v, nil
	}
	var err error
	if control&SCControlOriginatingVMAC != 0 {
		if m.OriginatingVMAC, err = readVMAC(); err != nil {
			return nil, err
		}
	}
	if control&SCControlDestinationVMAC != 0 {
		if m.DestinationVMAC, err = readVMAC(); err != nil {
			return nil, err
		}
	}
	if control&SCControlDestOptions != 0 {
		var n int
		if m.DestOptions, n, err = decodeSCOptions(rest); err != nil {
			return nil, err
		}
		rest = rest[n:]
	}
	if control&SCControlDataOptions != 0 {
		var n int
		if m.DataOptions, n, err = decodeSCOptions(rest); err != nil {
			return nil, err
		}
		rest = rest[n:]
	}
	m.Payload = append([]byte(nil), rest...)
	return m, nil
}

// --- Typed payloads ---

// SCConnect is the Connect-Request / Connect-Accept payload: the
// sender's VMAC and device UUID and its maximum BVLC / NPDU lengths.
type SCConnect struct {
	VMAC          VMAC
	DeviceUUID    [16]byte
	MaxBVLCLength uint16
	MaxNPDULength uint16
}

// EncodePayload encodes the 26-octet connect payload.
func (c *SCConnect) EncodePayload() []byte {
	out := append([]byte(nil), c.VMAC[:]...)
	out = append(out, c.DeviceUUID[:]...)
	out = binary.BigEndian.AppendUint16(out, c.MaxBVLCLength)
	out = binary.BigEndian.AppendUint16(out, c.MaxNPDULength)
	return out
}

// DecodeSCConnect parses a connect payload.
func DecodeSCConnect(b []byte) (*SCConnect, error) {
	if len(b) != 26 {
		return nil, fmt.Errorf("bacnet: SC connect payload %d bytes, want 26: %w",
			len(b), kernel.ErrMalformed)
	}
	c := &SCConnect{VMAC: VMAC(b[:6]),
		MaxBVLCLength: binary.BigEndian.Uint16(b[22:]),
		MaxNPDULength: binary.BigEndian.Uint16(b[24:])}
	copy(c.DeviceUUID[:], b[6:22])
	return c, nil
}

// NewSCConnectRequest builds a Connect-Request message.
func NewSCConnectRequest(messageID uint16, connect SCConnect, dest *VMAC) *SCMessage {
	orig := connect.VMAC
	return &SCMessage{Function: SCConnectRequest, MessageID: messageID,
		OriginatingVMAC: &orig, DestinationVMAC: dest,
		Payload: connect.EncodePayload()}
}

// NewSCConnectAccept builds a Connect-Accept answering a request
// (same message ID).
func NewSCConnectAccept(messageID uint16, connect SCConnect, dest *VMAC) *SCMessage {
	orig := connect.VMAC
	return &SCMessage{Function: SCConnectAccept, MessageID: messageID,
		OriginatingVMAC: &orig, DestinationVMAC: dest,
		Payload: connect.EncodePayload()}
}

// NewSCEncapsulatedNPDU wraps an NPDU (network layer + APDU bytes).
// dest may be BroadcastVMAC for broadcast; securePath adds the Secure
// Path data option.
func NewSCEncapsulatedNPDU(messageID uint16, orig, dest *VMAC, npdu []byte, securePath bool) *SCMessage {
	m := &SCMessage{Function: SCEncapsulatedNPDU, MessageID: messageID,
		OriginatingVMAC: orig, DestinationVMAC: dest,
		Payload: append([]byte(nil), npdu...)}
	if securePath {
		m.DataOptions = []SCHeaderOption{SecurePathOption()}
	}
	return m
}

// NewSCHeartbeat builds a Heartbeat-Request (ack=false) or
// Heartbeat-ACK (ack=true, echoing the request's message ID).
func NewSCHeartbeat(messageID uint16, ack bool) *SCMessage {
	fn := uint8(SCHeartbeatRequest)
	if ack {
		fn = SCHeartbeatACK
	}
	return &SCMessage{Function: fn, MessageID: messageID}
}

// NewSCAddressResolution asks the node at dest for its direct-connect
// WebSocket URI. The request has no payload; the destination VMAC
// identifies the node being resolved.
func NewSCAddressResolution(messageID uint16, orig, dest VMAC) *SCMessage {
	return &SCMessage{Function: SCAddressResolution, MessageID: messageID,
		OriginatingVMAC: &orig, DestinationVMAC: &dest}
}

// NewSCAddressResolutionACK answers with the sender's direct-connect
// URI as the payload.
func NewSCAddressResolutionACK(messageID uint16, orig, dest VMAC, uri string) *SCMessage {
	return &SCMessage{Function: SCAddressResolutionACK, MessageID: messageID,
		OriginatingVMAC: &orig, DestinationVMAC: &dest,
		Payload: []byte(uri)}
}

// AddressResolutionURI returns the URI from an Address-Resolution-ACK
// message payload.
func (m *SCMessage) AddressResolutionURI() (string, error) {
	if m.Function != SCAddressResolutionACK {
		return "", fmt.Errorf("bacnet: function %#02x is not Address-Resolution-ACK: %w",
			m.Function, kernel.ErrMalformed)
	}
	return string(m.Payload), nil
}

// SCResultPayload is the BVLC-Result payload: which function it
// answers, ACK (0) or NAK (1), and on NAK the error header marker,
// class, code and optional details.
type SCResultPayload struct {
	ForFunction uint8
	NAK         bool
	ErrorMarker byte // header marker that caused the error (NAK only)
	ErrorClass  uint16
	ErrorCode   uint16
	Details     string
}

// EncodePayload encodes the result payload.
func (r *SCResultPayload) EncodePayload() []byte {
	code := byte(0)
	if r.NAK {
		code = 1
	}
	out := []byte{r.ForFunction, code}
	if r.NAK {
		out = append(out, r.ErrorMarker)
		out = binary.BigEndian.AppendUint16(out, r.ErrorClass)
		out = binary.BigEndian.AppendUint16(out, r.ErrorCode)
		out = append(out, r.Details...)
	}
	return out
}

// DecodeSCResult parses a BVLC-Result payload.
func DecodeSCResult(b []byte) (*SCResultPayload, error) {
	if len(b) < 2 {
		return nil, fmt.Errorf("bacnet: SC result payload too short: %w", kernel.ErrMalformed)
	}
	r := &SCResultPayload{ForFunction: b[0], NAK: b[1] != 0}
	if r.NAK {
		if len(b) < 7 {
			return nil, fmt.Errorf("bacnet: SC result NAK payload too short: %w", kernel.ErrMalformed)
		}
		r.ErrorMarker = b[2]
		r.ErrorClass = binary.BigEndian.Uint16(b[3:])
		r.ErrorCode = binary.BigEndian.Uint16(b[5:])
		r.Details = string(b[7:])
	}
	return r, nil
}

// NewSCResult builds a BVLC-Result message answering forFunction.
func NewSCResult(messageID uint16, orig *VMAC, result SCResultPayload) *SCMessage {
	return &SCMessage{Function: SCResult, MessageID: messageID,
		OriginatingVMAC: orig, Payload: result.EncodePayload()}
}

// --- WebSocket binary framing (RFC 6455 subset) ---
//
// BACnet/SC carries each BVLC-SC message in one WebSocket binary
// frame. This is a frame codec only: no handshake, no fragmentation
// reassembly beyond rejecting fragmented frames, no ping/pong/close
// handling (control frames decode with their opcode for the caller).

// WebSocket opcodes.
const (
	WSOpcodeContinuation = 0x0
	WSOpcodeText         = 0x1
	WSOpcodeBinary       = 0x2
	WSOpcodeClose        = 0x8
	WSOpcodePing         = 0x9
	WSOpcodePong         = 0xA
)

// WSFrame is one WebSocket frame.
type WSFrame struct {
	Fin     bool
	Opcode  uint8
	Masked  bool
	Payload []byte // unmasked
}

// EncodeWSBinaryFrame encodes payload as one FIN binary frame. A
// non-nil maskKey (4 bytes) masks the frame, as clients must; servers
// pass nil.
func EncodeWSBinaryFrame(payload []byte, maskKey *[4]byte) []byte {
	return encodeWSFrame(WSOpcodeBinary, payload, maskKey)
}

func encodeWSFrame(opcode uint8, payload []byte, maskKey *[4]byte) []byte {
	out := []byte{0x80 | opcode}
	maskBit := byte(0)
	if maskKey != nil {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		out = append(out, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		out = append(out, maskBit|126)
		out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	default:
		out = append(out, maskBit|127)
		out = binary.BigEndian.AppendUint64(out, uint64(len(payload)))
	}
	if maskKey != nil {
		out = append(out, maskKey[:]...)
		for i, c := range payload {
			out = append(out, c^maskKey[i%4])
		}
		return out
	}
	return append(out, payload...)
}

// DecodeWSFrame parses one WebSocket frame from b, returning the
// frame and bytes consumed (so a stream reader can walk frames).
// Fragmented frames (FIN clear) are reported as-is; reassembly is the
// caller's job.
func DecodeWSFrame(b []byte) (*WSFrame, int, error) {
	if len(b) < 2 {
		return nil, 0, fmt.Errorf("bacnet: websocket frame too short: %w", kernel.ErrMalformed)
	}
	f := &WSFrame{Fin: b[0]&0x80 != 0, Opcode: b[0] & 0x0f, Masked: b[1]&0x80 != 0}
	if b[0]&0x70 != 0 {
		return nil, 0, fmt.Errorf("bacnet: websocket RSV bits set: %w", kernel.ErrMalformed)
	}
	length := uint64(b[1] & 0x7f)
	off := 2
	switch length {
	case 126:
		if len(b) < off+2 {
			return nil, 0, fmt.Errorf("bacnet: truncated websocket length: %w", kernel.ErrMalformed)
		}
		length = uint64(binary.BigEndian.Uint16(b[off:]))
		off += 2
	case 127:
		if len(b) < off+8 {
			return nil, 0, fmt.Errorf("bacnet: truncated websocket length: %w", kernel.ErrMalformed)
		}
		length = binary.BigEndian.Uint64(b[off:])
		off += 8
	}
	if length > 1<<24 {
		return nil, 0, fmt.Errorf("bacnet: websocket frame too large (%d): %w",
			length, kernel.ErrTooLarge)
	}
	var maskKey [4]byte
	if f.Masked {
		if len(b) < off+4 {
			return nil, 0, fmt.Errorf("bacnet: truncated websocket mask: %w", kernel.ErrMalformed)
		}
		copy(maskKey[:], b[off:])
		off += 4
	}
	if uint64(len(b)-off) < length {
		return nil, 0, fmt.Errorf("bacnet: truncated websocket payload: %w", kernel.ErrMalformed)
	}
	f.Payload = append([]byte(nil), b[off:off+int(length)]...)
	if f.Masked {
		for i := range f.Payload {
			f.Payload[i] ^= maskKey[i%4]
		}
	}
	return f, off + int(length), nil
}

// EncodeSCWebSocketFrame encodes an SC message as one WebSocket
// binary frame.
func EncodeSCWebSocketFrame(m *SCMessage, maskKey *[4]byte) ([]byte, error) {
	payload, err := m.Encode()
	if err != nil {
		return nil, err
	}
	return EncodeWSBinaryFrame(payload, maskKey), nil
}

// DecodeSCWebSocketFrame decodes one WebSocket binary frame carrying
// a BVLC-SC message, returning the message and bytes consumed.
func DecodeSCWebSocketFrame(b []byte) (*SCMessage, int, error) {
	frame, n, err := DecodeWSFrame(b)
	if err != nil {
		return nil, 0, err
	}
	if frame.Opcode != WSOpcodeBinary {
		return nil, 0, fmt.Errorf("bacnet: websocket opcode %d is not binary: %w",
			frame.Opcode, kernel.ErrMalformed)
	}
	if !frame.Fin {
		return nil, 0, fmt.Errorf("bacnet: fragmented SC websocket frame not in subset: %w",
			kernel.ErrMalformed)
	}
	m, err := DecodeSCMessage(frame.Payload)
	return m, n, err
}
