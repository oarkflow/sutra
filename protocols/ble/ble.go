// Package ble implements Bluetooth Low Energy ATT (Attribute Protocol)
// and SMP (Security Manager Protocol) codec subsets: error response,
// MTU exchange, GATT discovery (primary services, characteristics,
// descriptors), read, read-blob, write request/command/response,
// notification, indication and confirmation, plus SMP pairing message
// codecs (see gatt.go and smp.go).
//
// SMP pairing cryptography (AES-CMAC, c1/s1, f4/f5/f6/g2, LTK/IRK/
// CSRK derivation) is in smpcrypto.go and a GATT server attribute
// database (services/characteristics, read/write/notify/indicate,
// CCCD, discovery) is in gattserver.go.
//
// The SMP pairing state machine is in pairing.go, bonding storage
// in bonding.go, and an HCI H4 packet layer with a loopback
// controller stub in hci.go.
//
// Honest subset: no L2CAP, GAP advertising/scanning procedures, or
// radio access. Handles, UUIDs
// and values are carried verbatim (128-bit UUIDs in ATT
// little-endian wire order; see FormatUUID).
package ble

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: C; oracle: Bluetooth Core Specification, ATT (Vol 3, Part F)
protocol ble {
  version "ATT"
  bearer ble_l2cap
  security pairing
  framing pdu
  map read -> kv.get
  map write -> kv.set
  map notification -> device.telemetry
}
`

// ATT opcodes in this subset.
const (
	OpErrorResponse       byte = 0x01
	OpExchangeMTURequest  byte = 0x02
	OpExchangeMTUResponse byte = 0x03
	// GATT discovery (ATT Vol 3, Part F, 3.4.3/3.4.4).
	OpFindInformationRequest  byte = 0x04
	OpFindInformationResponse byte = 0x05
	OpFindByTypeValueRequest  byte = 0x06
	OpFindByTypeValueResponse byte = 0x07
	OpReadByTypeRequest       byte = 0x08
	OpReadByTypeResponse      byte = 0x09
	OpReadByGroupTypeRequest  byte = 0x10
	OpReadByGroupTypeResponse byte = 0x11
	OpReadRequest             byte = 0x0A
	OpReadResponse            byte = 0x0B
	OpReadBlobRequest         byte = 0x0C
	OpReadBlobResponse        byte = 0x0D
	OpWriteRequest            byte = 0x12
	OpWriteResponse           byte = 0x13
	OpWriteCommand            byte = 0x52
	OpNotification            byte = 0x1B
	OpIndication              byte = 0x1D
	OpConfirmation            byte = 0x1E
)

// Common ATT error codes.
const (
	ErrInvalidHandle       byte = 0x01
	ErrReadNotPermitted    byte = 0x02
	ErrWriteNotPermitted   byte = 0x03
	ErrInvalidPDU          byte = 0x04
	ErrRequestNotSupported byte = 0x06
	ErrInvalidOffset       byte = 0x07
	ErrAttributeNotFound   byte = 0x0A
	ErrInvalidValueLength  byte = 0x0D
	ErrUnlikely            byte = 0x0E
)

// MaxAttributeValue is the ATT maximum attribute value length.
const MaxAttributeValue = 512

// DefaultMTU is the minimum ATT MTU every device must support.
const DefaultMTU = 23

// PDU is one ATT protocol data unit. Which fields apply depends on
// Opcode: Handle (read/write/notification/indication/error), Value
// (read response, write, notification, indication), Offset (read-blob
// request), MTU (exchange), RequestOpcode+ErrorCode (error response).
type PDU struct {
	Opcode        byte
	Handle        uint16
	Offset        uint16
	MTU           uint16
	RequestOpcode byte
	ErrorCode     byte
	Value         []byte
	// Discovery fields (gatt.go): StartHandle/EndHandle bound a
	// discovery request; UUID is the requested type (2 or 16 wire
	// bytes); Format is the Find Information response format (1 =
	// 16-bit UUIDs, 2 = 128-bit); Entries carries discovery response
	// rows.
	StartHandle uint16
	EndHandle   uint16
	UUID        []byte
	Format      byte
	Entries     []DiscoveryEntry
}

// Constructors for the common PDUs.
func ReadRequest(handle uint16) *PDU { return &PDU{Opcode: OpReadRequest, Handle: handle} }
func ReadResponse(value []byte) *PDU { return &PDU{Opcode: OpReadResponse, Value: value} }
func WriteRequest(handle uint16, value []byte) *PDU {
	return &PDU{Opcode: OpWriteRequest, Handle: handle, Value: value}
}
func WriteCommand(handle uint16, value []byte) *PDU {
	return &PDU{Opcode: OpWriteCommand, Handle: handle, Value: value}
}
func WriteResponse() *PDU { return &PDU{Opcode: OpWriteResponse} }
func Notification(handle uint16, value []byte) *PDU {
	return &PDU{Opcode: OpNotification, Handle: handle, Value: value}
}
func Indication(handle uint16, value []byte) *PDU {
	return &PDU{Opcode: OpIndication, Handle: handle, Value: value}
}
func ErrorResponse(requestOpcode byte, handle uint16, code byte) *PDU {
	return &PDU{Opcode: OpErrorResponse, RequestOpcode: requestOpcode, Handle: handle, ErrorCode: code}
}

func checkValue(v []byte) error {
	if len(v) > MaxAttributeValue {
		return fmt.Errorf("%w: attribute value %d bytes exceeds %d", kernel.ErrTooLarge, len(v), MaxAttributeValue)
	}
	return nil
}

// EncodePDU serializes p. Multi-byte fields are little-endian per ATT.
func EncodePDU(p *PDU) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil PDU", kernel.ErrMalformed)
	}
	out := []byte{p.Opcode}
	switch p.Opcode {
	case OpErrorResponse:
		out = append(out, p.RequestOpcode)
		out = binary.LittleEndian.AppendUint16(out, p.Handle)
		out = append(out, p.ErrorCode)
	case OpExchangeMTURequest, OpExchangeMTUResponse:
		if p.MTU < DefaultMTU {
			return nil, fmt.Errorf("%w: MTU %d below minimum %d", kernel.ErrMalformed, p.MTU, DefaultMTU)
		}
		out = binary.LittleEndian.AppendUint16(out, p.MTU)
	case OpReadRequest:
		out = binary.LittleEndian.AppendUint16(out, p.Handle)
	case OpReadBlobRequest:
		out = binary.LittleEndian.AppendUint16(out, p.Handle)
		out = binary.LittleEndian.AppendUint16(out, p.Offset)
	case OpReadResponse, OpReadBlobResponse:
		if err := checkValue(p.Value); err != nil {
			return nil, err
		}
		out = append(out, p.Value...)
	case OpWriteRequest, OpWriteCommand, OpNotification, OpIndication:
		if err := checkValue(p.Value); err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, p.Handle)
		out = append(out, p.Value...)
	case OpFindInformationRequest:
		if err := checkRange(p); err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, p.StartHandle)
		out = binary.LittleEndian.AppendUint16(out, p.EndHandle)
	case OpFindByTypeValueRequest:
		if err := checkRange(p); err != nil {
			return nil, err
		}
		if len(p.UUID) != 2 {
			return nil, fmt.Errorf("%w: Find By Type Value UUID must be 16-bit", kernel.ErrMalformed)
		}
		if err := checkValue(p.Value); err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, p.StartHandle)
		out = binary.LittleEndian.AppendUint16(out, p.EndHandle)
		out = append(out, p.UUID...)
		out = append(out, p.Value...)
	case OpReadByTypeRequest, OpReadByGroupTypeRequest:
		if err := checkRange(p); err != nil {
			return nil, err
		}
		if len(p.UUID) != 2 && len(p.UUID) != 16 {
			return nil, fmt.Errorf("%w: discovery UUID length %d, want 2 or 16", kernel.ErrMalformed, len(p.UUID))
		}
		out = binary.LittleEndian.AppendUint16(out, p.StartHandle)
		out = binary.LittleEndian.AppendUint16(out, p.EndHandle)
		out = append(out, p.UUID...)
	case OpFindInformationResponse, OpFindByTypeValueResponse,
		OpReadByTypeResponse, OpReadByGroupTypeResponse:
		body, err := encodeDiscoveryResponse(p)
		if err != nil {
			return nil, err
		}
		out = append(out, body...)
	case OpWriteResponse, OpConfirmation:
		// opcode only
	default:
		return nil, fmt.Errorf("%w: unsupported ATT opcode %#02x", kernel.ErrMalformed, p.Opcode)
	}
	return out, nil
}

// DecodePDU parses one complete ATT PDU. Unknown opcodes and wrong
// fixed lengths are errors, never panics.
func DecodePDU(b []byte) (*PDU, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty PDU", kernel.ErrMalformed)
	}
	p := &PDU{Opcode: b[0]}
	rest := b[1:]
	fixed := func(n int) error {
		if len(rest) != n {
			return fmt.Errorf("%w: opcode %#02x wants %d parameter bytes, got %d", kernel.ErrMalformed, p.Opcode, n, len(rest))
		}
		return nil
	}
	switch p.Opcode {
	case OpErrorResponse:
		if err := fixed(4); err != nil {
			return nil, err
		}
		p.RequestOpcode = rest[0]
		p.Handle = binary.LittleEndian.Uint16(rest[1:])
		p.ErrorCode = rest[3]
	case OpExchangeMTURequest, OpExchangeMTUResponse:
		if err := fixed(2); err != nil {
			return nil, err
		}
		p.MTU = binary.LittleEndian.Uint16(rest)
		if p.MTU < DefaultMTU {
			return nil, fmt.Errorf("%w: MTU %d below minimum %d", kernel.ErrMalformed, p.MTU, DefaultMTU)
		}
	case OpReadRequest:
		if err := fixed(2); err != nil {
			return nil, err
		}
		p.Handle = binary.LittleEndian.Uint16(rest)
	case OpReadBlobRequest:
		if err := fixed(4); err != nil {
			return nil, err
		}
		p.Handle = binary.LittleEndian.Uint16(rest)
		p.Offset = binary.LittleEndian.Uint16(rest[2:])
	case OpReadResponse, OpReadBlobResponse:
		if err := checkValue(rest); err != nil {
			return nil, err
		}
		p.Value = append([]byte(nil), rest...)
	case OpWriteRequest, OpWriteCommand, OpNotification, OpIndication:
		if len(rest) < 2 {
			return nil, fmt.Errorf("%w: opcode %#02x missing handle", kernel.ErrMalformed, p.Opcode)
		}
		if err := checkValue(rest[2:]); err != nil {
			return nil, err
		}
		p.Handle = binary.LittleEndian.Uint16(rest)
		p.Value = append([]byte(nil), rest[2:]...)
	case OpFindInformationRequest:
		if err := fixed(4); err != nil {
			return nil, err
		}
		p.StartHandle = binary.LittleEndian.Uint16(rest)
		p.EndHandle = binary.LittleEndian.Uint16(rest[2:])
		if err := checkRange(p); err != nil {
			return nil, err
		}
	case OpFindByTypeValueRequest:
		if len(rest) < 6 {
			return nil, fmt.Errorf("%w: Find By Type Value request too short", kernel.ErrMalformed)
		}
		p.StartHandle = binary.LittleEndian.Uint16(rest)
		p.EndHandle = binary.LittleEndian.Uint16(rest[2:])
		if err := checkRange(p); err != nil {
			return nil, err
		}
		p.UUID = append([]byte(nil), rest[4:6]...)
		p.Value = append([]byte(nil), rest[6:]...)
	case OpReadByTypeRequest, OpReadByGroupTypeRequest:
		if len(rest) != 6 && len(rest) != 20 {
			return nil, fmt.Errorf("%w: discovery request %d parameter bytes, want 6 or 20", kernel.ErrMalformed, len(rest))
		}
		p.StartHandle = binary.LittleEndian.Uint16(rest)
		p.EndHandle = binary.LittleEndian.Uint16(rest[2:])
		if err := checkRange(p); err != nil {
			return nil, err
		}
		p.UUID = append([]byte(nil), rest[4:]...)
	case OpFindInformationResponse, OpFindByTypeValueResponse,
		OpReadByTypeResponse, OpReadByGroupTypeResponse:
		if err := decodeDiscoveryResponse(p, rest); err != nil {
			return nil, err
		}
	case OpWriteResponse, OpConfirmation:
		if err := fixed(0); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unsupported ATT opcode %#02x", kernel.ErrMalformed, p.Opcode)
	}
	return p, nil
}

// Encode is an alias for EncodePDU.
func Encode(p *PDU) ([]byte, error) { return EncodePDU(p) }

// Decode is an alias for DecodePDU.
func Decode(b []byte) (*PDU, error) { return DecodePDU(b) }
