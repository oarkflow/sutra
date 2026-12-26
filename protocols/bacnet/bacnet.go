// Package bacnet is a BACnet/IP codec subset: BVLC framing, Who-Is
// (with optional instance range) / I-Am discovery, ReadProperty request /
// complex-ACK (single float value), WriteProperty with application-tagged
// values, SubscribeCOV and COV notifications, SimpleACK/Error PDUs, and
// confirmed-request/complex-ACK segmentation headers with a reassembler
// (v2.go).
//
// BACnet/SC BVLC-SC messages + WebSocket framing live in sc.go;
// network-layer routing messages + a router table in network.go.
// Not implemented: other services (ReadPropertyMultiple, Who-Has,
// DeviceCommunicationControl, reinitialize, file/atomic, time sync...),
// actual segmented transfer state machines / window flow control beyond
// header codecs + reassembly, MS/TP or other data links, SC TLS/
// WebSocket handshake (hub/node state machines are in hub.go over a
// caller-supplied transport), constructed values
// (arrays/lists inside WriteProperty beyond one application-tagged
// scalar). BBMD/foreign-device BVLC functions are in bbmd.go.
// Subset only, no
// compliance claim.
package bacnet

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: B; oracle: bacnet-spec
protocol bacnet {
  version "ip"
  bearer udp
  security none
  framing bvlc_npdu_apdu
  map who_is -> device.discover
  map i_am -> device.discover
  map read_property -> device.read
}`

// BVLC function codes.
const (
	BVLCUnicast   = 0x0A // Original-Unicast-NPDU
	BVLCBroadcast = 0x0B // Original-Broadcast-NPDU
)

// Service choices.
const (
	ServiceIAm                        = 0x00
	ServiceConfirmedCOVNotification   = 0x01
	ServiceUnconfirmedCOVNotification = 0x02
	ServiceSubscribeCOV               = 0x05
	ServiceWhoIs                      = 0x08
	ServiceReadProperty               = 0x0C
	ServiceWriteProperty              = 0x0F
)

// Object types.
const ObjectTypeDevice = 8

// EncodeBVLC wraps an NPDU+APDU payload: 0x81, function, length u16be (total).
func EncodeBVLC(function byte, payload []byte) ([]byte, error) {
	if function > 0x0B { // Annex J functions 0x00..0x0B (bbmd.go)
		return nil, fmt.Errorf("bacnet: unsupported BVLC function 0x%02x: %w", function, kernel.ErrMalformed)
	}
	out := make([]byte, 4, 4+len(payload))
	out[0] = 0x81
	out[1] = function
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(payload)))
	return append(out, payload...), nil
}

// DecodeBVLC unwraps a BVLC frame, returning function and payload.
func DecodeBVLC(b []byte) (function byte, payload []byte, err error) {
	if len(b) < 4 || b[0] != 0x81 {
		return 0, nil, fmt.Errorf("bacnet: not a BVLC frame: %w", kernel.ErrMalformed)
	}
	if int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
		return 0, nil, fmt.Errorf("bacnet: BVLC length mismatch: %w", kernel.ErrMalformed)
	}
	return b[1], append([]byte(nil), b[4:]...), nil
}

// npdu builds a minimal NPDU: version 1, control (0x20 = expecting reply).
func npdu(expectingReply bool) []byte {
	ctrl := byte(0x00)
	if expectingReply {
		ctrl = 0x20
	}
	return []byte{0x01, ctrl}
}

func parseNPDU(b []byte) (apdu []byte, err error) {
	if len(b) < 2 || b[0] != 0x01 {
		return nil, fmt.Errorf("bacnet: bad NPDU: %w", kernel.ErrMalformed)
	}
	// Destination/source addressing (control bits 0x20 is expecting-reply;
	// 0x08 dest present, 0x04 source present) is out of subset scope.
	if b[1]&0x0C != 0 {
		return nil, fmt.Errorf("bacnet: addressed NPDU not in subset: %w", kernel.ErrMalformed)
	}
	return b[2:], nil
}

func objectID(objectType uint16, instance uint32) uint32 {
	return uint32(objectType)<<22 | (instance & 0x3FFFFF)
}

// EncodeWhoIs builds a broadcast Who-Is (no instance limits).
func EncodeWhoIs() []byte {
	payload := append(npdu(false), 0x10, ServiceWhoIs) // unconfirmed request
	out, _ := EncodeBVLC(BVLCBroadcast, payload)
	return out
}

// DecodeWhoIs reports whether b is a Who-Is frame (limits, if present, are
// returned as -1 when absent).
func DecodeWhoIs(b []byte) (low, high int, err error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return 0, 0, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return 0, 0, err
	}
	if len(apdu) < 2 || apdu[0] != 0x10 || apdu[1] != ServiceWhoIs {
		return 0, 0, fmt.Errorf("bacnet: not Who-Is: %w", kernel.ErrMalformed)
	}
	low, high = -1, -1
	rest := apdu[2:]
	// Optional context tags [0]=low, [1]=high, each 1-3 byte unsigned.
	for len(rest) > 0 {
		tag, val, n, err := decodeContextUnsigned(rest)
		if err != nil {
			return 0, 0, err
		}
		switch tag {
		case 0:
			low = int(val)
		case 1:
			high = int(val)
		default:
			return 0, 0, fmt.Errorf("bacnet: unexpected Who-Is tag %d: %w", tag, kernel.ErrMalformed)
		}
		rest = rest[n:]
	}
	return low, high, nil
}

func decodeContextUnsigned(b []byte) (tag int, val uint32, consumed int, err error) {
	if len(b) < 2 {
		return 0, 0, 0, fmt.Errorf("bacnet: truncated tagged value: %w", kernel.ErrMalformed)
	}
	tag = int(b[0] >> 4)
	if b[0]&0x08 == 0 {
		return 0, 0, 0, fmt.Errorf("bacnet: expected context tag: %w", kernel.ErrMalformed)
	}
	l := int(b[0] & 0x07)
	if l == 0 || l > 4 || len(b) < 1+l {
		return 0, 0, 0, fmt.Errorf("bacnet: bad tagged length: %w", kernel.ErrMalformed)
	}
	for i := 0; i < l; i++ {
		val = val<<8 | uint32(b[1+i])
	}
	return tag, val, 1 + l, nil
}

func encodeContextUnsigned(tag int, val uint32) []byte {
	// Minimal-length big-endian.
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], val)
	i := 0
	for i < 3 && tmp[i] == 0 {
		i++
	}
	l := 4 - i
	out := []byte{byte(tag<<4 | 0x08 | l)}
	return append(out, tmp[i:]...)
}

// IAm is a decoded I-Am announcement.
type IAm struct {
	DeviceInstance uint32
	MaxAPDU        uint16
	Segmentation   byte
	VendorID       uint16
}

// EncodeIAm builds a broadcast I-Am.
func EncodeIAm(a IAm) []byte {
	apdu := []byte{0x10, ServiceIAm}
	apdu = append(apdu, 0xC4) // application tag 12 (object id), length 4
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(ObjectTypeDevice, a.DeviceInstance))
	apdu = append(apdu, 0x22) // application tag 2 (unsigned), length 2
	apdu = binary.BigEndian.AppendUint16(apdu, a.MaxAPDU)
	apdu = append(apdu, 0x91, a.Segmentation) // application tag 9 (enumerated), length 1
	apdu = append(apdu, 0x22)
	apdu = binary.BigEndian.AppendUint16(apdu, a.VendorID)
	out, _ := EncodeBVLC(BVLCBroadcast, append(npdu(false), apdu...))
	return out
}

// DecodeIAm parses an I-Am frame.
func DecodeIAm(b []byte) (IAm, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return IAm{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return IAm{}, err
	}
	// 10 00 C4 <4> 22 <2> 91 <1> 22 <2> = 15 bytes
	if len(apdu) != 15 || apdu[0] != 0x10 || apdu[1] != ServiceIAm || apdu[2] != 0xC4 ||
		apdu[7] != 0x22 || apdu[10] != 0x91 || apdu[12] != 0x22 {
		return IAm{}, fmt.Errorf("bacnet: malformed I-Am: %w", kernel.ErrMalformed)
	}
	oid := binary.BigEndian.Uint32(apdu[3:7])
	if oid>>22 != ObjectTypeDevice {
		return IAm{}, fmt.Errorf("bacnet: I-Am object is not a device: %w", kernel.ErrMalformed)
	}
	return IAm{
		DeviceInstance: oid & 0x3FFFFF,
		MaxAPDU:        binary.BigEndian.Uint16(apdu[8:10]),
		Segmentation:   apdu[11],
		VendorID:       binary.BigEndian.Uint16(apdu[13:15]),
	}, nil
}

// ReadProperty is a ReadProperty confirmed request.
type ReadProperty struct {
	InvokeID   byte
	ObjectType uint16
	Instance   uint32
	PropertyID uint32
}

// EncodeReadProperty builds a unicast ReadProperty request.
// APDU: 0x00 confirmed, 0x05 max-APDU(1476)/no-seg, invoke, service 0x0C,
// [0] object id (4 bytes), [1] property id.
func EncodeReadProperty(r ReadProperty) []byte {
	apdu := []byte{0x00, 0x05, r.InvokeID, ServiceReadProperty, 0x0C}
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(r.ObjectType, r.Instance))
	apdu = append(apdu, encodeContextUnsigned(1, r.PropertyID)...)
	out, _ := EncodeBVLC(BVLCUnicast, append(npdu(true), apdu...))
	return out
}

// DecodeReadProperty parses a ReadProperty request frame.
func DecodeReadProperty(b []byte) (ReadProperty, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return ReadProperty{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return ReadProperty{}, err
	}
	if len(apdu) < 10 || apdu[0] != 0x00 || apdu[3] != ServiceReadProperty || apdu[4] != 0x0C {
		return ReadProperty{}, fmt.Errorf("bacnet: malformed ReadProperty: %w", kernel.ErrMalformed)
	}
	oid := binary.BigEndian.Uint32(apdu[5:9])
	tag, prop, n, err := decodeContextUnsigned(apdu[9:])
	if err != nil || tag != 1 || 9+n != len(apdu) {
		return ReadProperty{}, fmt.Errorf("bacnet: malformed ReadProperty property id: %w", kernel.ErrMalformed)
	}
	return ReadProperty{
		InvokeID:   apdu[2],
		ObjectType: uint16(oid >> 22),
		Instance:   oid & 0x3FFFFF,
		PropertyID: prop,
	}, nil
}

// EncodeReadPropertyACK builds a complex ACK carrying one REAL (float32)
// value: 0x30, invoke, service, [0] object, [1] property,
// [3] opening 0x3E, application tag 4 length 4 (0x44) float, [3] closing 0x3F.
func EncodeReadPropertyACK(r ReadProperty, value float32) []byte {
	apdu := []byte{0x30, r.InvokeID, ServiceReadProperty, 0x0C}
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(r.ObjectType, r.Instance))
	apdu = append(apdu, encodeContextUnsigned(1, r.PropertyID)...)
	apdu = append(apdu, 0x3E, 0x44)
	apdu = binary.BigEndian.AppendUint32(apdu, math.Float32bits(value))
	apdu = append(apdu, 0x3F)
	out, _ := EncodeBVLC(BVLCUnicast, append(npdu(false), apdu...))
	return out
}

// DecodeReadPropertyACK parses the ACK subset produced above.
func DecodeReadPropertyACK(b []byte) (ReadProperty, float32, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return ReadProperty{}, 0, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return ReadProperty{}, 0, err
	}
	if len(apdu) < 9 || apdu[0] != 0x30 || apdu[2] != ServiceReadProperty || apdu[3] != 0x0C {
		return ReadProperty{}, 0, fmt.Errorf("bacnet: malformed ReadProperty ACK: %w", kernel.ErrMalformed)
	}
	oid := binary.BigEndian.Uint32(apdu[4:8])
	tag, prop, n, err := decodeContextUnsigned(apdu[8:])
	if err != nil || tag != 1 {
		return ReadProperty{}, 0, fmt.Errorf("bacnet: malformed ACK property id: %w", kernel.ErrMalformed)
	}
	rest := apdu[8+n:]
	if len(rest) != 7 || rest[0] != 0x3E || rest[1] != 0x44 || rest[6] != 0x3F {
		return ReadProperty{}, 0, fmt.Errorf("bacnet: malformed ACK value: %w", kernel.ErrMalformed)
	}
	r := ReadProperty{InvokeID: apdu[1], ObjectType: uint16(oid >> 22), Instance: oid & 0x3FFFFF, PropertyID: prop}
	return r, math.Float32frombits(binary.BigEndian.Uint32(rest[2:6])), nil
}
