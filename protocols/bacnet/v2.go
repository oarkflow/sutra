package bacnet

import (
	"encoding/binary"
	"fmt"
	"math"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// ---- application-tagged values ----

// Value kinds (BACnet application tags).
const (
	ValueNull       = 0
	ValueBool       = 1
	ValueUnsigned   = 2
	ValueSigned     = 3
	ValueReal       = 4 // float32
	ValueDouble     = 5 // float64
	ValueOctetStr   = 6
	ValueCharStr    = 7 // ANSI X3.4 (encoding byte 0) only
	ValueBitStr     = 8
	ValueEnumerated = 9
	ValueObjectID   = 12
)

// Value is one application-tagged scalar. Only the field matching Kind
// is meaningful. Constructed/array values are not in this subset.
type Value struct {
	Kind       byte
	Bool       bool
	Unsigned   uint32
	Signed     int32
	Real       float32
	Double     float64
	Bytes      []byte // octet string; bit string payload (after unused-bits byte)
	UnusedBits byte   // bit string only
	String     string
	ObjectType uint16
	Instance   uint32
}

// Value constructors.
func BoolValue(v bool) Value         { return Value{Kind: ValueBool, Bool: v} }
func UnsignedValue(v uint32) Value   { return Value{Kind: ValueUnsigned, Unsigned: v} }
func SignedValue(v int32) Value      { return Value{Kind: ValueSigned, Signed: v} }
func RealValue(v float32) Value      { return Value{Kind: ValueReal, Real: v} }
func EnumeratedValue(v uint32) Value { return Value{Kind: ValueEnumerated, Unsigned: v} }
func StringValue(v string) Value     { return Value{Kind: ValueCharStr, String: v} }
func NullValue() Value               { return Value{Kind: ValueNull} }

// encodeAppValue encodes one application-tagged value. Tag byte:
// tag<<4 | class(0=application) | length (5 = extended length follows).
func encodeAppValue(v Value) ([]byte, error) {
	var payload []byte
	switch v.Kind {
	case ValueNull:
		return []byte{0x00}, nil
	case ValueBool: // value rides in the length field: 0x10 false, 0x11 true
		if v.Bool {
			return []byte{0x11}, nil
		}
		return []byte{0x10}, nil
	case ValueUnsigned, ValueEnumerated:
		payload = encodeContextUnsigned(0, v.Unsigned)[1:] // minimal big-endian bytes
	case ValueSigned:
		// Minimal two's-complement big-endian.
		for n := 1; n <= 4; n++ {
			shift := uint(32 - 8*n)
			if v.Signed == int32(uint32(v.Signed)<<shift)>>shift {
				for i := n - 1; i >= 0; i-- {
					payload = append(payload, byte(v.Signed>>(8*i)))
				}
				break
			}
		}
	case ValueReal:
		payload = binary.BigEndian.AppendUint32(nil, math.Float32bits(v.Real))
	case ValueDouble:
		payload = binary.BigEndian.AppendUint64(nil, math.Float64bits(v.Double))
	case ValueOctetStr:
		payload = v.Bytes
	case ValueCharStr:
		payload = append([]byte{0}, v.String...) // encoding 0 = ANSI X3.4
	case ValueBitStr:
		if v.UnusedBits > 7 {
			return nil, fmt.Errorf("bacnet: bit string unused bits %d > 7: %w", v.UnusedBits, kernel.ErrMalformed)
		}
		payload = append([]byte{v.UnusedBits}, v.Bytes...)
	case ValueObjectID:
		payload = binary.BigEndian.AppendUint32(nil, objectID(v.ObjectType, v.Instance))
	default:
		return nil, fmt.Errorf("bacnet: unsupported value kind %d: %w", v.Kind, kernel.ErrMalformed)
	}
	if len(payload) < 5 {
		return append([]byte{v.Kind<<4 | byte(len(payload))}, payload...), nil
	}
	if len(payload) <= 253 {
		return append([]byte{v.Kind<<4 | 5, byte(len(payload))}, payload...), nil
	}
	if len(payload) <= 65535 {
		out := []byte{v.Kind<<4 | 5, 254}
		out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
		return append(out, payload...), nil
	}
	return nil, fmt.Errorf("bacnet: value too long (%d): %w", len(payload), kernel.ErrMalformed)
}

// decodeAppValue parses one application-tagged value, returning bytes used.
func decodeAppValue(b []byte) (Value, int, error) {
	if len(b) < 1 {
		return Value{}, 0, fmt.Errorf("bacnet: truncated value: %w", kernel.ErrMalformed)
	}
	tag := b[0] >> 4
	if b[0]&0x08 != 0 {
		return Value{}, 0, fmt.Errorf("bacnet: expected application tag, got context tag %d: %w", tag, kernel.ErrMalformed)
	}
	l := int(b[0] & 0x07)
	off := 1
	if tag == ValueBool { // length field is the value
		if l > 1 {
			return Value{}, 0, fmt.Errorf("bacnet: bad boolean tag: %w", kernel.ErrMalformed)
		}
		return BoolValue(l == 1), 1, nil
	}
	if l == 5 { // extended length
		if len(b) < 2 {
			return Value{}, 0, fmt.Errorf("bacnet: truncated extended length: %w", kernel.ErrMalformed)
		}
		switch b[1] {
		case 254:
			if len(b) < 4 {
				return Value{}, 0, fmt.Errorf("bacnet: truncated extended length: %w", kernel.ErrMalformed)
			}
			l = int(binary.BigEndian.Uint16(b[2:4]))
			off = 4
		case 255:
			if len(b) < 6 {
				return Value{}, 0, fmt.Errorf("bacnet: truncated extended length: %w", kernel.ErrMalformed)
			}
			l = int(binary.BigEndian.Uint32(b[2:6]))
			off = 6
		default:
			l = int(b[1])
			off = 2
		}
	}
	if len(b) < off+l {
		return Value{}, 0, fmt.Errorf("bacnet: truncated value payload: %w", kernel.ErrMalformed)
	}
	p := b[off : off+l]
	v := Value{Kind: tag}
	switch tag {
	case ValueNull:
		if l != 0 {
			return Value{}, 0, fmt.Errorf("bacnet: null with length %d: %w", l, kernel.ErrMalformed)
		}
	case ValueUnsigned, ValueEnumerated:
		if l == 0 || l > 4 {
			return Value{}, 0, fmt.Errorf("bacnet: bad unsigned length %d: %w", l, kernel.ErrMalformed)
		}
		for _, c := range p {
			v.Unsigned = v.Unsigned<<8 | uint32(c)
		}
	case ValueSigned:
		if l == 0 || l > 4 {
			return Value{}, 0, fmt.Errorf("bacnet: bad signed length %d: %w", l, kernel.ErrMalformed)
		}
		var x int32
		for _, c := range p {
			x = x<<8 | int32(c)
		}
		v.Signed = x << (32 - 8*l) >> (32 - 8*l) // sign extend
	case ValueReal:
		if l != 4 {
			return Value{}, 0, fmt.Errorf("bacnet: real length %d != 4: %w", l, kernel.ErrMalformed)
		}
		v.Real = math.Float32frombits(binary.BigEndian.Uint32(p))
	case ValueDouble:
		if l != 8 {
			return Value{}, 0, fmt.Errorf("bacnet: double length %d != 8: %w", l, kernel.ErrMalformed)
		}
		v.Double = math.Float64frombits(binary.BigEndian.Uint64(p))
	case ValueOctetStr:
		v.Bytes = append([]byte(nil), p...)
	case ValueCharStr:
		if l < 1 || p[0] != 0 {
			return Value{}, 0, fmt.Errorf("bacnet: character string encoding not ANSI (subset): %w", kernel.ErrMalformed)
		}
		v.String = string(p[1:])
	case ValueBitStr:
		if l < 1 || p[0] > 7 {
			return Value{}, 0, fmt.Errorf("bacnet: bad bit string: %w", kernel.ErrMalformed)
		}
		v.UnusedBits = p[0]
		v.Bytes = append([]byte(nil), p[1:]...)
	case ValueObjectID:
		if l != 4 {
			return Value{}, 0, fmt.Errorf("bacnet: object id length %d != 4: %w", l, kernel.ErrMalformed)
		}
		oid := binary.BigEndian.Uint32(p)
		v.ObjectType = uint16(oid >> 22)
		v.Instance = oid & 0x3FFFFF
	default:
		return Value{}, 0, fmt.Errorf("bacnet: unsupported application tag %d: %w", tag, kernel.ErrMalformed)
	}
	return v, off + l, nil
}

// EncodeValue / DecodeValue expose the application-tag codec.
func EncodeValue(v Value) ([]byte, error) { return encodeAppValue(v) }

// DecodeValue parses exactly one application-tagged value.
func DecodeValue(b []byte) (Value, error) {
	v, n, err := decodeAppValue(b)
	if err != nil {
		return Value{}, err
	}
	if n != len(b) {
		return Value{}, fmt.Errorf("bacnet: trailing bytes after value: %w", kernel.ErrMalformed)
	}
	return v, nil
}

// ---- Who-Is with range ----

// EncodeWhoIsRange builds a broadcast Who-Is limited to device
// instances [low, high] (context tags [0] and [1]).
func EncodeWhoIsRange(low, high uint32) ([]byte, error) {
	if low > high || high > 0x3FFFFF {
		return nil, fmt.Errorf("bacnet: invalid Who-Is range %d-%d: %w", low, high, kernel.ErrMalformed)
	}
	apdu := []byte{0x10, ServiceWhoIs}
	apdu = append(apdu, encodeContextUnsigned(0, low)...)
	apdu = append(apdu, encodeContextUnsigned(1, high)...)
	return EncodeBVLC(BVLCBroadcast, append(npdu(false), apdu...))
}

// InWhoIsRange reports whether instance answers a Who-Is with the
// decoded limits (-1 = unbounded, as DecodeWhoIs returns).
func InWhoIsRange(instance uint32, low, high int) bool {
	if low >= 0 && int(instance) < low {
		return false
	}
	if high >= 0 && int(instance) > high {
		return false
	}
	return true
}

// ---- APDU headers / segmentation ----

// MaxAPDULengths maps the max-APDU code (low nibble) to bytes.
var MaxAPDULengths = map[byte]int{0: 50, 1: 128, 2: 206, 3: 480, 4: 1024, 5: 1476}

// APDUHeader is a parsed APDU header. PDUType: 0 confirmed request,
// 1 unconfirmed request, 2 simple ACK, 3 complex ACK, 4 segment ACK,
// 5 error, 6 reject, 7 abort.
type APDUHeader struct {
	PDUType         byte
	Segmented       bool // confirmed request / complex ACK: more segments follow the first
	MoreFollows     bool
	SegmentedRespOK bool // confirmed request only
	MaxSegments     byte // confirmed request: high nibble code
	MaxAPDUCode     byte // confirmed request: low nibble code
	InvokeID        byte
	SequenceNumber  byte // segmented PDUs and segment ACK
	WindowSize      byte // proposed (request/ACK) or actual (segment ACK)
	NegativeACK     bool // segment ACK
	Server          bool // segment ACK: sent by server
	Service         byte // 0xFF when the PDU has no service byte (segment ACK/reject/abort)
	HeaderLen       int
}

// EncodeConfirmedHeader builds a confirmed-request APDU header.
// Sequence/window bytes are present only when Segmented is set.
func EncodeConfirmedHeader(h APDUHeader) []byte {
	b0 := byte(0x00)
	if h.Segmented {
		b0 |= 0x08
	}
	if h.MoreFollows {
		b0 |= 0x04
	}
	if h.SegmentedRespOK {
		b0 |= 0x02
	}
	out := []byte{b0, h.MaxSegments<<4 | (h.MaxAPDUCode & 0x0F), h.InvokeID}
	if h.Segmented {
		out = append(out, h.SequenceNumber, h.WindowSize)
	}
	return append(out, h.Service)
}

// EncodeComplexACKHeader builds a complex-ACK header (segmented form
// carries sequence/window before the service byte).
func EncodeComplexACKHeader(h APDUHeader) []byte {
	b0 := byte(0x30)
	if h.Segmented {
		b0 |= 0x08
	}
	if h.MoreFollows {
		b0 |= 0x04
	}
	out := []byte{b0, h.InvokeID}
	if h.Segmented {
		out = append(out, h.SequenceNumber, h.WindowSize)
	}
	return append(out, h.Service)
}

// EncodeSegmentACK builds a segment-ACK APDU (no service byte).
func EncodeSegmentACK(invokeID, sequenceNumber, actualWindow byte, negative, server bool) []byte {
	b0 := byte(0x40)
	if negative {
		b0 |= 0x02
	}
	if server {
		b0 |= 0x01
	}
	return []byte{b0, invokeID, sequenceNumber, actualWindow}
}

// ParseAPDUHeader parses an APDU header from the start of apdu.
func ParseAPDUHeader(apdu []byte) (APDUHeader, error) {
	if len(apdu) < 1 {
		return APDUHeader{}, fmt.Errorf("bacnet: empty APDU: %w", kernel.ErrMalformed)
	}
	h := APDUHeader{PDUType: apdu[0] >> 4, Service: 0xFF}
	need := func(n int) error {
		if len(apdu) < n {
			return fmt.Errorf("bacnet: truncated APDU header: %w", kernel.ErrMalformed)
		}
		return nil
	}
	switch h.PDUType {
	case 0: // confirmed request
		h.Segmented = apdu[0]&0x08 != 0
		h.MoreFollows = apdu[0]&0x04 != 0
		h.SegmentedRespOK = apdu[0]&0x02 != 0
		n := 4
		if h.Segmented {
			n = 6
		}
		if err := need(n); err != nil {
			return h, err
		}
		h.MaxSegments = apdu[1] >> 4
		h.MaxAPDUCode = apdu[1] & 0x0F
		h.InvokeID = apdu[2]
		off := 3
		if h.Segmented {
			h.SequenceNumber, h.WindowSize = apdu[3], apdu[4]
			off = 5
		}
		h.Service = apdu[off]
		h.HeaderLen = off + 1
	case 1: // unconfirmed request
		if err := need(2); err != nil {
			return h, err
		}
		h.Service = apdu[1]
		h.HeaderLen = 2
	case 2, 5: // simple ACK, error
		if err := need(3); err != nil {
			return h, err
		}
		h.InvokeID, h.Service, h.HeaderLen = apdu[1], apdu[2], 3
	case 3: // complex ACK
		h.Segmented = apdu[0]&0x08 != 0
		h.MoreFollows = apdu[0]&0x04 != 0
		n := 3
		if h.Segmented {
			n = 5
		}
		if err := need(n); err != nil {
			return h, err
		}
		h.InvokeID = apdu[1]
		off := 2
		if h.Segmented {
			h.SequenceNumber, h.WindowSize = apdu[2], apdu[3]
			off = 4
		}
		h.Service = apdu[off]
		h.HeaderLen = off + 1
	case 4: // segment ACK
		if err := need(4); err != nil {
			return h, err
		}
		h.NegativeACK = apdu[0]&0x02 != 0
		h.Server = apdu[0]&0x01 != 0
		h.InvokeID, h.SequenceNumber, h.WindowSize = apdu[1], apdu[2], apdu[3]
		h.HeaderLen = 4
	case 6, 7: // reject, abort: invoke + reason byte
		if err := need(3); err != nil {
			return h, err
		}
		h.InvokeID, h.HeaderLen = apdu[1], 3
	default:
		return h, fmt.Errorf("bacnet: unknown APDU type %d: %w", h.PDUType, kernel.ErrMalformed)
	}
	return h, nil
}

// Reassembler collects segmented confirmed-request / complex-ACK
// payloads by invoke id. Segments may arrive out of order; duplicates
// are ignored. It bounds memory (maxSegments per invoke id) but does
// not implement window flow control or timeouts — the caller drives
// segment ACKs and expiry.
type Reassembler struct {
	mu          sync.Mutex
	maxSegments int
	pending     map[byte]map[byte][]byte
	finalSeq    map[byte]int // sequence number of the last segment, -1 unknown
}

// NewReassembler returns a reassembler accepting up to maxSegments
// (<=0 means 64) segments per invoke id.
func NewReassembler(maxSegments int) *Reassembler {
	if maxSegments <= 0 {
		maxSegments = 64
	}
	return &Reassembler{maxSegments: maxSegments,
		pending: map[byte]map[byte][]byte{}, finalSeq: map[byte]int{}}
}

// Add feeds one segment payload. When the final segment (moreFollows
// false) and all predecessors have arrived, it returns the joined
// payload and done=true, and forgets the invoke id.
func (r *Reassembler) Add(invokeID, sequenceNumber byte, moreFollows bool, payload []byte) (joined []byte, done bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	segs, ok := r.pending[invokeID]
	if !ok {
		segs = map[byte][]byte{}
		r.pending[invokeID] = segs
		r.finalSeq[invokeID] = -1
	}
	if _, dup := segs[sequenceNumber]; !dup {
		if len(segs) >= r.maxSegments {
			return nil, false, fmt.Errorf("bacnet: too many segments for invoke %d: %w", invokeID, kernel.ErrMalformed)
		}
		segs[sequenceNumber] = append([]byte(nil), payload...)
	}
	if !moreFollows {
		r.finalSeq[invokeID] = int(sequenceNumber)
	}
	final := r.finalSeq[invokeID]
	if final < 0 || len(segs) != final+1 {
		return nil, false, nil
	}
	for i := 0; i <= final; i++ {
		part, ok := segs[byte(i)]
		if !ok {
			return nil, false, nil
		}
		joined = append(joined, part...)
	}
	delete(r.pending, invokeID)
	delete(r.finalSeq, invokeID)
	return joined, true, nil
}

// ---- WriteProperty / SimpleACK / Error ----

// WriteProperty is a WriteProperty confirmed request carrying one
// application-tagged value. ArrayIndex and Priority are optional;
// Priority must be 1..16 when present (commandable objects).
type WriteProperty struct {
	InvokeID   byte
	ObjectType uint16
	Instance   uint32
	PropertyID uint32
	ArrayIndex *uint32
	Value      Value
	Priority   *byte
}

// EncodeWriteProperty builds a unicast WriteProperty request:
// [0] object, [1] property, [2] array index?, [3] opening, value,
// [3] closing, [4] priority?
func EncodeWriteProperty(w WriteProperty) ([]byte, error) {
	if w.Priority != nil && (*w.Priority < 1 || *w.Priority > 16) {
		return nil, fmt.Errorf("bacnet: priority %d out of range 1-16: %w", *w.Priority, kernel.ErrMalformed)
	}
	val, err := encodeAppValue(w.Value)
	if err != nil {
		return nil, err
	}
	apdu := []byte{0x00, 0x05, w.InvokeID, ServiceWriteProperty, 0x0C}
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(w.ObjectType, w.Instance))
	apdu = append(apdu, encodeContextUnsigned(1, w.PropertyID)...)
	if w.ArrayIndex != nil {
		apdu = append(apdu, encodeContextUnsigned(2, *w.ArrayIndex)...)
	}
	apdu = append(apdu, 0x3E)
	apdu = append(apdu, val...)
	apdu = append(apdu, 0x3F)
	if w.Priority != nil {
		apdu = append(apdu, encodeContextUnsigned(4, uint32(*w.Priority))...)
	}
	return EncodeBVLC(BVLCUnicast, append(npdu(true), apdu...))
}

// DecodeWriteProperty parses a WriteProperty request frame.
func DecodeWriteProperty(b []byte) (WriteProperty, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return WriteProperty{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return WriteProperty{}, err
	}
	hdr, err := ParseAPDUHeader(apdu)
	if err != nil || hdr.PDUType != 0 || hdr.Service != ServiceWriteProperty {
		return WriteProperty{}, fmt.Errorf("bacnet: not WriteProperty: %w", kernel.ErrMalformed)
	}
	rest := apdu[hdr.HeaderLen:]
	if len(rest) < 5 || rest[0] != 0x0C {
		return WriteProperty{}, fmt.Errorf("bacnet: malformed WriteProperty object: %w", kernel.ErrMalformed)
	}
	oid := binary.BigEndian.Uint32(rest[1:5])
	w := WriteProperty{InvokeID: hdr.InvokeID, ObjectType: uint16(oid >> 22), Instance: oid & 0x3FFFFF}
	rest = rest[5:]
	tag, prop, n, err := decodeContextUnsigned(rest)
	if err != nil || tag != 1 {
		return WriteProperty{}, fmt.Errorf("bacnet: malformed WriteProperty property: %w", kernel.ErrMalformed)
	}
	w.PropertyID = prop
	rest = rest[n:]
	if len(rest) > 0 && rest[0]>>4 == 2 && rest[0]&0x08 != 0 && rest[0]&0x07 != 6 {
		tag, idx, n, err := decodeContextUnsigned(rest)
		if err != nil || tag != 2 {
			return WriteProperty{}, fmt.Errorf("bacnet: malformed array index: %w", kernel.ErrMalformed)
		}
		w.ArrayIndex = &idx
		rest = rest[n:]
	}
	if len(rest) < 2 || rest[0] != 0x3E {
		return WriteProperty{}, fmt.Errorf("bacnet: missing [3] opening tag: %w", kernel.ErrMalformed)
	}
	val, n, err := decodeAppValue(rest[1:])
	if err != nil {
		return WriteProperty{}, err
	}
	w.Value = val
	rest = rest[1+n:]
	if len(rest) < 1 || rest[0] != 0x3F {
		return WriteProperty{}, fmt.Errorf("bacnet: missing [3] closing tag: %w", kernel.ErrMalformed)
	}
	rest = rest[1:]
	if len(rest) > 0 {
		tag, pri, n, err := decodeContextUnsigned(rest)
		if err != nil || tag != 4 || n != len(rest) || pri < 1 || pri > 16 {
			return WriteProperty{}, fmt.Errorf("bacnet: malformed priority: %w", kernel.ErrMalformed)
		}
		p := byte(pri)
		w.Priority = &p
	}
	return w, nil
}

// EncodeSimpleACK builds a SimpleACK for a confirmed service.
func EncodeSimpleACK(invokeID, service byte) []byte {
	out, _ := EncodeBVLC(BVLCUnicast, append(npdu(false), 0x20, invokeID, service))
	return out
}

// DecodeSimpleACK parses a SimpleACK frame.
func DecodeSimpleACK(b []byte) (invokeID, service byte, err error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return 0, 0, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return 0, 0, err
	}
	if len(apdu) != 3 || apdu[0] != 0x20 {
		return 0, 0, fmt.Errorf("bacnet: not SimpleACK: %w", kernel.ErrMalformed)
	}
	return apdu[1], apdu[2], nil
}

// BACnetError is an Error PDU body (error class + code enumerations).
type BACnetError struct {
	InvokeID   byte
	Service    byte
	ErrorClass uint32
	ErrorCode  uint32
}

// EncodeError builds an Error PDU frame.
func EncodeError(e BACnetError) []byte {
	apdu := []byte{0x50, e.InvokeID, e.Service}
	class, _ := encodeAppValue(EnumeratedValue(e.ErrorClass))
	code, _ := encodeAppValue(EnumeratedValue(e.ErrorCode))
	apdu = append(append(apdu, class...), code...)
	out, _ := EncodeBVLC(BVLCUnicast, append(npdu(false), apdu...))
	return out
}

// DecodeError parses an Error PDU frame.
func DecodeError(b []byte) (BACnetError, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return BACnetError{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return BACnetError{}, err
	}
	if len(apdu) < 5 || apdu[0] != 0x50 {
		return BACnetError{}, fmt.Errorf("bacnet: not Error PDU: %w", kernel.ErrMalformed)
	}
	class, n, err := decodeAppValue(apdu[3:])
	if err != nil || class.Kind != ValueEnumerated {
		return BACnetError{}, fmt.Errorf("bacnet: malformed error class: %w", kernel.ErrMalformed)
	}
	code, m, err := decodeAppValue(apdu[3+n:])
	if err != nil || code.Kind != ValueEnumerated || 3+n+m != len(apdu) {
		return BACnetError{}, fmt.Errorf("bacnet: malformed error code: %w", kernel.ErrMalformed)
	}
	return BACnetError{InvokeID: apdu[1], Service: apdu[2],
		ErrorClass: class.Unsigned, ErrorCode: code.Unsigned}, nil
}

// ---- SubscribeCOV / COV notification ----

// SubscribeCOV is a SubscribeCOV confirmed request. Leaving both
// IssueConfirmed and Lifetime nil cancels the subscription.
type SubscribeCOV struct {
	InvokeID            byte
	SubscriberProcessID uint32
	ObjectType          uint16
	Instance            uint32
	IssueConfirmed      *bool
	Lifetime            *uint32 // seconds; 0 = indefinite per spec when present
}

// EncodeSubscribeCOV builds a unicast SubscribeCOV request:
// [0] process id, [1] monitored object, [2] confirmed?, [3] lifetime?
func EncodeSubscribeCOV(s SubscribeCOV) ([]byte, error) {
	apdu := []byte{0x00, 0x05, s.InvokeID, ServiceSubscribeCOV}
	apdu = append(apdu, encodeContextUnsigned(0, s.SubscriberProcessID)...)
	apdu = append(apdu, 0x1C) // context [1], length 4
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(s.ObjectType, s.Instance))
	if s.IssueConfirmed != nil {
		v := byte(0)
		if *s.IssueConfirmed {
			v = 1
		}
		apdu = append(apdu, 0x29, v) // context [2], length 1 boolean
	}
	if s.Lifetime != nil {
		apdu = append(apdu, encodeContextUnsigned(3, *s.Lifetime)...)
	}
	return EncodeBVLC(BVLCUnicast, append(npdu(true), apdu...))
}

// DecodeSubscribeCOV parses a SubscribeCOV request frame.
func DecodeSubscribeCOV(b []byte) (SubscribeCOV, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return SubscribeCOV{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return SubscribeCOV{}, err
	}
	hdr, err := ParseAPDUHeader(apdu)
	if err != nil || hdr.PDUType != 0 || hdr.Service != ServiceSubscribeCOV {
		return SubscribeCOV{}, fmt.Errorf("bacnet: not SubscribeCOV: %w", kernel.ErrMalformed)
	}
	rest := apdu[hdr.HeaderLen:]
	tag, pid, n, err := decodeContextUnsigned(rest)
	if err != nil || tag != 0 {
		return SubscribeCOV{}, fmt.Errorf("bacnet: malformed subscriber process id: %w", kernel.ErrMalformed)
	}
	rest = rest[n:]
	if len(rest) < 5 || rest[0] != 0x1C {
		return SubscribeCOV{}, fmt.Errorf("bacnet: malformed monitored object: %w", kernel.ErrMalformed)
	}
	oid := binary.BigEndian.Uint32(rest[1:5])
	s := SubscribeCOV{InvokeID: hdr.InvokeID, SubscriberProcessID: pid,
		ObjectType: uint16(oid >> 22), Instance: oid & 0x3FFFFF}
	rest = rest[5:]
	for len(rest) > 0 {
		tag, val, n, err := decodeContextUnsigned(rest)
		if err != nil {
			return SubscribeCOV{}, err
		}
		switch tag {
		case 2:
			v := val != 0
			s.IssueConfirmed = &v
		case 3:
			s.Lifetime = &val
		default:
			return SubscribeCOV{}, fmt.Errorf("bacnet: unexpected SubscribeCOV tag %d: %w", tag, kernel.ErrMalformed)
		}
		rest = rest[n:]
	}
	return s, nil
}

// COVValue is one property value inside a COV notification.
type COVValue struct {
	PropertyID uint32
	ArrayIndex *uint32
	Value      Value
	Priority   *byte
}

// COVNotification is a (un)confirmed COV notification subset.
type COVNotification struct {
	Confirmed           bool
	InvokeID            byte // confirmed only
	SubscriberProcessID uint32
	InitiatingDevice    uint32 // device instance
	ObjectType          uint16
	Instance            uint32
	TimeRemaining       uint32 // seconds
	Values              []COVValue
}

// EncodeCOVNotification builds a COV notification frame:
// [0] process, [1] initiating device, [2] monitored object,
// [3] time remaining, [4] opening list of values [4] closing.
func EncodeCOVNotification(c COVNotification) ([]byte, error) {
	var apdu []byte
	if c.Confirmed {
		apdu = []byte{0x00, 0x05, c.InvokeID, ServiceConfirmedCOVNotification}
	} else {
		apdu = []byte{0x10, ServiceUnconfirmedCOVNotification}
	}
	apdu = append(apdu, encodeContextUnsigned(0, c.SubscriberProcessID)...)
	apdu = append(apdu, 0x1C)
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(ObjectTypeDevice, c.InitiatingDevice))
	apdu = append(apdu, 0x2C)
	apdu = binary.BigEndian.AppendUint32(apdu, objectID(c.ObjectType, c.Instance))
	apdu = append(apdu, encodeContextUnsigned(3, c.TimeRemaining)...)
	apdu = append(apdu, 0x4E) // [4] opening
	for _, v := range c.Values {
		apdu = append(apdu, encodeContextUnsigned(0, v.PropertyID)...)
		if v.ArrayIndex != nil {
			apdu = append(apdu, encodeContextUnsigned(1, *v.ArrayIndex)...)
		}
		val, err := encodeAppValue(v.Value)
		if err != nil {
			return nil, err
		}
		apdu = append(apdu, 0x2E) // [2] opening
		apdu = append(apdu, val...)
		apdu = append(apdu, 0x2F) // [2] closing
		if v.Priority != nil {
			apdu = append(apdu, encodeContextUnsigned(3, uint32(*v.Priority))...)
		}
	}
	apdu = append(apdu, 0x4F) // [4] closing
	return EncodeBVLC(BVLCUnicast, append(npdu(c.Confirmed), apdu...))
}

// DecodeCOVNotification parses a COV notification frame.
func DecodeCOVNotification(b []byte) (COVNotification, error) {
	_, payload, err := DecodeBVLC(b)
	if err != nil {
		return COVNotification{}, err
	}
	apdu, err := parseNPDU(payload)
	if err != nil {
		return COVNotification{}, err
	}
	hdr, err := ParseAPDUHeader(apdu)
	if err != nil || (hdr.Service != ServiceConfirmedCOVNotification &&
		hdr.Service != ServiceUnconfirmedCOVNotification) {
		return COVNotification{}, fmt.Errorf("bacnet: not COV notification: %w", kernel.ErrMalformed)
	}
	c := COVNotification{Confirmed: hdr.PDUType == 0, InvokeID: hdr.InvokeID}
	rest := apdu[hdr.HeaderLen:]
	tag, pid, n, err := decodeContextUnsigned(rest)
	if err != nil || tag != 0 {
		return c, fmt.Errorf("bacnet: malformed COV process id: %w", kernel.ErrMalformed)
	}
	c.SubscriberProcessID = pid
	rest = rest[n:]
	if len(rest) < 10 || rest[0] != 0x1C || rest[5] != 0x2C {
		return c, fmt.Errorf("bacnet: malformed COV object ids: %w", kernel.ErrMalformed)
	}
	c.InitiatingDevice = binary.BigEndian.Uint32(rest[1:5]) & 0x3FFFFF
	oid := binary.BigEndian.Uint32(rest[6:10])
	c.ObjectType, c.Instance = uint16(oid>>22), oid&0x3FFFFF
	rest = rest[10:]
	tag, remain, n, err := decodeContextUnsigned(rest)
	if err != nil || tag != 3 {
		return c, fmt.Errorf("bacnet: malformed COV time remaining: %w", kernel.ErrMalformed)
	}
	c.TimeRemaining = remain
	rest = rest[n:]
	if len(rest) < 2 || rest[0] != 0x4E || rest[len(rest)-1] != 0x4F {
		return c, fmt.Errorf("bacnet: malformed COV value list: %w", kernel.ErrMalformed)
	}
	rest = rest[1 : len(rest)-1]
	for len(rest) > 0 {
		var v COVValue
		tag, prop, n, err := decodeContextUnsigned(rest)
		if err != nil || tag != 0 {
			return c, fmt.Errorf("bacnet: malformed COV property id: %w", kernel.ErrMalformed)
		}
		v.PropertyID = prop
		rest = rest[n:]
		if len(rest) > 0 && rest[0]>>4 == 1 && rest[0]&0x08 != 0 && rest[0]&0x07 != 6 {
			_, idx, n, err := decodeContextUnsigned(rest)
			if err != nil {
				return c, err
			}
			v.ArrayIndex = &idx
			rest = rest[n:]
		}
		if len(rest) < 2 || rest[0] != 0x2E {
			return c, fmt.Errorf("bacnet: missing COV [2] opening: %w", kernel.ErrMalformed)
		}
		val, n, err := decodeAppValue(rest[1:])
		if err != nil {
			return c, err
		}
		v.Value = val
		rest = rest[1+n:]
		if len(rest) < 1 || rest[0] != 0x2F {
			return c, fmt.Errorf("bacnet: missing COV [2] closing: %w", kernel.ErrMalformed)
		}
		rest = rest[1:]
		if len(rest) > 0 && rest[0]>>4 == 3 && rest[0]&0x08 != 0 && rest[0]&0x07 != 6 {
			_, pri, n, err := decodeContextUnsigned(rest)
			if err != nil {
				return c, err
			}
			p := byte(pri)
			v.Priority = &p
			rest = rest[n:]
		}
		c.Values = append(c.Values, v)
	}
	return c, nil
}
