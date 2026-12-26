package opcua

import (
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// SecurityPolicyNone is the no-security policy URI (see securechannel.go for Basic256Sha256).
const SecurityPolicyNone = "http://opcfoundation.org/UA/SecurityPolicy#None"

// MessageSecurityMode values.
const (
	SecurityModeNone           = 1
	SecurityModeSign           = 2
	SecurityModeSignAndEncrypt = 3
)

// Status codes used by this subset (OPC UA Part 4).
const (
	StatusGood                      = 0x00000000
	StatusBadServiceUnsupported     = 0x800B0000
	StatusBadSecureChannelIDInvalid = 0x80220000
	StatusBadSessionIDInvalid       = 0x80250000
	StatusBadNodeIDUnknown          = 0x80340000
	StatusBadAttributeIDInvalid     = 0x80350000
	StatusBadSecurityPolicyRejected = 0x80550000
	StatusBadTypeMismatch           = 0x80740000
)

// Service type ids (ExpandedNodeId numeric ids, namespace 0).
const (
	TypeOpenSecureChannelRequest  = 446
	TypeOpenSecureChannelResponse = 449
	TypeCloseSecureChannelRequest = 452
	TypeCreateSessionRequest      = 461
	TypeCreateSessionResponse     = 464
	TypeActivateSessionRequest    = 467
	TypeActivateSessionResponse   = 470
	TypeCloseSessionRequest       = 473
	TypeCloseSessionResponse      = 476
	TypeReadRequest               = 631
	TypeReadResponse              = 634
	TypeWriteRequest              = 673
	TypeWriteResponse             = 676
	TypeServiceFault              = 397
	TypeAnonymousIdentityToken    = 321
	TypeUserNameIdentityToken     = 324
)

// AttributeValue is the Value attribute id (13), the only one served.
const AttributeValue = 13

// ---- NodeId / ExpandedNodeId ----

// NodeID kinds.
const (
	NodeNumeric    = 0
	NodeString     = 1
	NodeGUID       = 2
	NodeByteString = 3
)

// NodeID is the subset NodeId: numeric, string, GUID or byte-string id.
type NodeID struct {
	Kind      byte
	Namespace uint16
	ID        uint32   // numeric kind
	StringID  string   // string and byte-string kinds (raw bytes as string)
	GUID      [16]byte // GUID kind
}

// NumericNodeID builds a numeric NodeId.
func NumericNodeID(ns uint16, id uint32) NodeID {
	return NodeID{Kind: NodeNumeric, Namespace: ns, ID: id}
}

// StringNodeID builds a string NodeId.
func StringNodeID(ns uint16, id string) NodeID {
	return NodeID{Kind: NodeString, Namespace: ns, StringID: id}
}

func (n NodeID) key() string {
	return fmt.Sprintf("%d/%d/%d/%q/%x", n.Kind, n.Namespace, n.ID, n.StringID, n.GUID)
}

// ExpandedNodeID adds optional namespace URI / server index.
type ExpandedNodeID struct {
	NodeID
	NamespaceURI string
	ServerIndex  uint32
	HasURI       bool
	HasServer    bool
}

// ---- Variant / DataValue ----

// Variant type ids (built-in types).
const (
	VarBoolean   = 1
	VarSByte     = 2
	VarByte      = 3
	VarInt16     = 4
	VarUInt16    = 5
	VarInt32     = 6
	VarUInt32    = 7
	VarInt64     = 8
	VarUInt64    = 9
	VarFloat     = 10
	VarDouble    = 11
	VarString    = 12
	VarDateTime  = 13 // Int holds 100ns ticks since 1601-01-01
	VarGUID      = 14
	VarByteStr   = 15
	VarNodeID    = 17
	VarStatus    = 19
	VarQualified = 20
)

// Variant is a scalar or 1-D array value of one built-in type.
type Variant struct {
	Type    byte
	Bool    bool
	Int     int64
	Uint    uint64
	Float   float64
	Str     string // String; also QualifiedName name
	Bytes   []byte // ByteString; GUID in first 16 bytes
	Node    NodeID
	QualNS  uint16 // QualifiedName namespace
	IsArray bool
	Null    bool // null string/bytestring, or null array
	Array   []Variant
}

// Variant constructors for the common scalars.
func BoolVariant(v bool) Variant      { return Variant{Type: VarBoolean, Bool: v} }
func Int32Variant(v int32) Variant    { return Variant{Type: VarInt32, Int: int64(v)} }
func UInt32Variant(v uint32) Variant  { return Variant{Type: VarUInt32, Uint: uint64(v)} }
func DoubleVariant(v float64) Variant { return Variant{Type: VarDouble, Float: v} }
func StringVariant(v string) Variant  { return Variant{Type: VarString, Str: v} }

// DataValue is a Variant plus optional status/timestamps.
type DataValue struct {
	Value           *Variant
	Status          uint32
	HasStatus       bool
	SourceTimestamp int64 // DateTime ticks
	HasSourceTS     bool
	ServerTimestamp int64
	HasServerTS     bool
}

// DateTimeTicks converts a time.Time to OPC UA DateTime ticks.
func DateTimeTicks(t time.Time) int64 {
	return t.Unix()*10_000_000 + int64(t.Nanosecond())/100 + 116444736000000000
}

func nowTicks() int64 { return DateTimeTicks(time.Now().UTC()) }

// ---- binary writer/reader ----

type writer struct{ b []byte }

func (w *writer) u8(v byte)     { w.b = append(w.b, v) }
func (w *writer) u16(v uint16)  { w.b = binary.LittleEndian.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32)  { w.b = binary.LittleEndian.AppendUint32(w.b, v) }
func (w *writer) i32(v int32)   { w.u32(uint32(v)) }
func (w *writer) i64(v int64)   { w.b = binary.LittleEndian.AppendUint64(w.b, uint64(v)) }
func (w *writer) f32(v float32) { w.u32(math.Float32bits(v)) }
func (w *writer) f64(v float64) { w.i64(int64(math.Float64bits(v))) }
func (w *writer) str(s string)  { w.i32(int32(len(s))); w.b = append(w.b, s...) }
func (w *writer) bytes(b []byte) {
	if b == nil {
		w.i32(-1)
		return
	}
	w.i32(int32(len(b)))
	w.b = append(w.b, b...)
}

func (w *writer) nodeID(n NodeID) {
	switch n.Kind {
	case NodeString:
		w.u8(3)
		w.u16(n.Namespace)
		w.str(n.StringID)
	case NodeGUID:
		w.u8(4)
		w.u16(n.Namespace)
		w.b = append(w.b, n.GUID[:]...)
	case NodeByteString:
		w.u8(5)
		w.u16(n.Namespace)
		w.bytes([]byte(n.StringID))
	default: // numeric, smallest encoding
		switch {
		case n.Namespace == 0 && n.ID <= 0xFF:
			w.u8(0)
			w.u8(byte(n.ID))
		case n.Namespace <= 0xFF && n.ID <= 0xFFFF:
			w.u8(1)
			w.u8(byte(n.Namespace))
			w.u16(uint16(n.ID))
		default:
			w.u8(2)
			w.u16(n.Namespace)
			w.u32(n.ID)
		}
	}
}

func (w *writer) expandedNodeID(e ExpandedNodeID) {
	// Encoding byte shares the NodeId encoding space plus flag bits.
	var tmp writer
	tmp.nodeID(e.NodeID)
	enc := tmp.b[0]
	if e.HasURI {
		enc |= 0x80
	}
	if e.HasServer {
		enc |= 0x40
	}
	w.u8(enc)
	w.b = append(w.b, tmp.b[1:]...)
	if e.HasURI {
		w.str(e.NamespaceURI)
	}
	if e.HasServer {
		w.u32(e.ServerIndex)
	}
}

func (w *writer) variantScalar(v Variant) {
	switch v.Type {
	case VarBoolean:
		if v.Bool {
			w.u8(1)
		} else {
			w.u8(0)
		}
	case VarSByte:
		w.u8(byte(int8(v.Int)))
	case VarByte:
		w.u8(byte(v.Uint))
	case VarInt16:
		w.u16(uint16(int16(v.Int)))
	case VarUInt16:
		w.u16(uint16(v.Uint))
	case VarInt32:
		w.i32(int32(v.Int))
	case VarUInt32, VarStatus:
		w.u32(uint32(v.Uint))
	case VarInt64, VarDateTime:
		w.i64(v.Int)
	case VarUInt64:
		w.i64(int64(v.Uint))
	case VarFloat:
		w.f32(float32(v.Float))
	case VarDouble:
		w.f64(v.Float)
	case VarString:
		if v.Null {
			w.i32(-1)
		} else {
			w.str(v.Str)
		}
	case VarByteStr:
		if v.Null {
			w.i32(-1)
		} else {
			w.bytes(v.Bytes)
		}
	case VarGUID:
		var g [16]byte
		copy(g[:], v.Bytes)
		w.b = append(w.b, g[:]...)
	case VarNodeID:
		w.nodeID(v.Node)
	case VarQualified:
		w.u16(v.QualNS)
		w.str(v.Str)
	}
}

func (w *writer) variant(v Variant) {
	mask := v.Type
	if v.IsArray {
		mask |= 0x80
	}
	w.u8(mask)
	if v.IsArray {
		if v.Null {
			w.i32(-1)
			return
		}
		w.i32(int32(len(v.Array)))
		for _, el := range v.Array {
			el.Type = v.Type
			w.variantScalar(el)
		}
		return
	}
	w.variantScalar(v)
}

func (w *writer) dataValue(d DataValue) {
	var mask byte
	if d.Value != nil {
		mask |= 0x01
	}
	if d.HasStatus {
		mask |= 0x02
	}
	if d.HasSourceTS {
		mask |= 0x04
	}
	if d.HasServerTS {
		mask |= 0x08
	}
	w.u8(mask)
	if d.Value != nil {
		w.variant(*d.Value)
	}
	if d.HasStatus {
		w.u32(d.Status)
	}
	if d.HasSourceTS {
		w.i64(d.SourceTimestamp)
	}
	if d.HasServerTS {
		w.i64(d.ServerTimestamp)
	}
}

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) need(n int) bool {
	if r.err != nil {
		return false
	}
	if len(r.b)-r.off < n {
		r.err = fmt.Errorf("opcua: truncated service body: %w", kernel.ErrMalformed)
		return false
	}
	return true
}
func (r *reader) u8() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}
func (r *reader) u16() uint16 {
	if !r.need(2) {
		return 0
	}
	v := binary.LittleEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v
}
func (r *reader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}
func (r *reader) i32() int32 { return int32(r.u32()) }
func (r *reader) i64() int64 {
	if !r.need(8) {
		return 0
	}
	v := int64(binary.LittleEndian.Uint64(r.b[r.off:]))
	r.off += 8
	return v
}
func (r *reader) f64() float64 { return math.Float64frombits(uint64(r.i64())) }
func (r *reader) bytes() []byte {
	n := r.i32()
	if r.err != nil {
		return nil
	}
	if n == -1 {
		return nil
	}
	if n < 0 || n > MaxChunkSize || !r.need(int(n)) {
		if r.err == nil {
			r.err = fmt.Errorf("opcua: bad byte string length %d: %w", n, kernel.ErrMalformed)
		}
		return nil
	}
	v := append([]byte(nil), r.b[r.off:r.off+int(n)]...)
	r.off += int(n)
	return v
}
func (r *reader) str() string {
	b := r.bytes()
	if b == nil {
		return ""
	}
	return string(b)
}
func (r *reader) done() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.b) {
		return fmt.Errorf("opcua: %d trailing bytes in service body: %w", len(r.b)-r.off, kernel.ErrMalformed)
	}
	return nil
}

func (r *reader) nodeIDBody(enc byte) NodeID {
	switch enc & 0x3F {
	case 0:
		return NumericNodeID(0, uint32(r.u8()))
	case 1:
		ns := r.u8()
		return NumericNodeID(uint16(ns), uint32(r.u16()))
	case 2:
		ns := r.u16()
		return NumericNodeID(ns, r.u32())
	case 3:
		ns := r.u16()
		return NodeID{Kind: NodeString, Namespace: ns, StringID: r.str()}
	case 4:
		ns := r.u16()
		var g [16]byte
		if r.need(16) {
			copy(g[:], r.b[r.off:r.off+16])
			r.off += 16
		}
		return NodeID{Kind: NodeGUID, Namespace: ns, GUID: g}
	case 5:
		ns := r.u16()
		return NodeID{Kind: NodeByteString, Namespace: ns, StringID: string(r.bytes())}
	default:
		r.err = fmt.Errorf("opcua: unsupported NodeId encoding %d: %w", enc&0x3F, kernel.ErrMalformed)
		return NodeID{}
	}
}
func (r *reader) nodeID() NodeID { return r.nodeIDBody(r.u8()) }
func (r *reader) expandedNodeID() ExpandedNodeID {
	enc := r.u8()
	e := ExpandedNodeID{NodeID: r.nodeIDBody(enc), HasURI: enc&0x80 != 0, HasServer: enc&0x40 != 0}
	if e.HasURI {
		e.NamespaceURI = r.str()
	}
	if e.HasServer {
		e.ServerIndex = r.u32()
	}
	return e
}

func (r *reader) variantScalar(t byte) Variant {
	v := Variant{Type: t}
	switch t {
	case VarBoolean:
		v.Bool = r.u8() != 0
	case VarSByte:
		v.Int = int64(int8(r.u8()))
	case VarByte:
		v.Uint = uint64(r.u8())
	case VarInt16:
		v.Int = int64(int16(r.u16()))
	case VarUInt16:
		v.Uint = uint64(r.u16())
	case VarInt32:
		v.Int = int64(r.i32())
	case VarUInt32, VarStatus:
		v.Uint = uint64(r.u32())
	case VarInt64, VarDateTime:
		v.Int = r.i64()
	case VarUInt64:
		v.Uint = uint64(r.i64())
	case VarFloat:
		v.Float = float64(math.Float32frombits(r.u32()))
	case VarDouble:
		v.Float = r.f64()
	case VarString:
		// Peek length to distinguish null from empty.
		save := r.off
		if r.i32() == -1 {
			v.Null = true
		} else {
			r.off = save
			v.Str = r.str()
		}
	case VarByteStr:
		save := r.off
		if r.i32() == -1 {
			v.Null = true
		} else {
			r.off = save
			v.Bytes = r.bytes()
		}
	case VarGUID:
		if r.need(16) {
			v.Bytes = append([]byte(nil), r.b[r.off:r.off+16]...)
			r.off += 16
		}
	case VarNodeID:
		v.Node = r.nodeID()
	case VarQualified:
		v.QualNS = r.u16()
		v.Str = r.str()
	default:
		r.err = fmt.Errorf("opcua: unsupported Variant type %d: %w", t, kernel.ErrMalformed)
	}
	return v
}

func (r *reader) variant() Variant {
	mask := r.u8()
	if mask&0x40 != 0 {
		r.err = fmt.Errorf("opcua: variant array dimensions not in subset: %w", kernel.ErrMalformed)
		return Variant{}
	}
	t := mask & 0x3F
	if mask&0x80 == 0 {
		return r.variantScalar(t)
	}
	v := Variant{Type: t, IsArray: true}
	n := r.i32()
	if n == -1 {
		v.Null = true
		return v
	}
	if n < 0 || n > 1_000_000 {
		r.err = fmt.Errorf("opcua: bad variant array length %d: %w", n, kernel.ErrMalformed)
		return v
	}
	for i := int32(0); i < n; i++ {
		v.Array = append(v.Array, r.variantScalar(t))
	}
	return v
}

func (r *reader) dataValue() DataValue {
	mask := r.u8()
	var d DataValue
	if mask&0x01 != 0 {
		v := r.variant()
		d.Value = &v
	}
	if mask&0x02 != 0 {
		d.HasStatus = true
		d.Status = r.u32()
	}
	if mask&0x04 != 0 {
		d.HasSourceTS = true
		d.SourceTimestamp = r.i64()
	}
	if mask&0x10 != 0 { // source picoseconds, discarded
		r.u16()
	}
	if mask&0x08 != 0 {
		d.HasServerTS = true
		d.ServerTimestamp = r.i64()
	}
	if mask&0x20 != 0 {
		r.u16()
	}
	return d
}

// diagnosticInfo parses (and discards) a DiagnosticInfo.
func (r *reader) diagnosticInfo() {
	mask := r.u8()
	if mask&0x01 != 0 {
		r.i32()
	}
	if mask&0x02 != 0 {
		r.i32()
	}
	if mask&0x04 != 0 {
		r.i32()
	}
	if mask&0x08 != 0 {
		r.i32()
	}
	if mask&0x10 != 0 {
		r.str()
	}
	if mask&0x20 != 0 {
		r.u32()
	}
	if mask&0x40 != 0 {
		r.diagnosticInfo()
	}
}

func (r *reader) stringArray() []string {
	n := r.i32()
	if n <= 0 {
		return nil
	}
	if n > 100000 {
		r.err = fmt.Errorf("opcua: bad string array length %d: %w", n, kernel.ErrMalformed)
		return nil
	}
	out := make([]string, 0, n)
	for i := int32(0); i < n; i++ {
		out = append(out, r.str())
	}
	return out
}

func (w *writer) stringArray(ss []string) {
	if ss == nil {
		w.i32(-1)
		return
	}
	w.i32(int32(len(ss)))
	for _, s := range ss {
		w.str(s)
	}
}

// skipExtensionObjectBody consumes an ExtensionObject after its type id.
func (r *reader) extensionObject() (typeID ExpandedNodeID) {
	typeID = r.expandedNodeID()
	enc := r.u8()
	if enc&0x01 != 0 { // binary body
		r.bytes()
	}
	if enc&0x02 != 0 { // XML body
		r.str()
	}
	return typeID
}

func (w *writer) emptyExtensionObject() {
	w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, 0)})
	w.u8(0)
}

// ---- headers ----

// RequestHeader is the common service request header.
type RequestHeader struct {
	AuthenticationToken NodeID
	Timestamp           int64
	RequestHandle       uint32
	ReturnDiagnostics   uint32
	AuditEntryID        string
	TimeoutHint         uint32
}

func (w *writer) requestHeader(h RequestHeader) {
	w.nodeID(h.AuthenticationToken)
	w.i64(h.Timestamp)
	w.u32(h.RequestHandle)
	w.u32(h.ReturnDiagnostics)
	w.str(h.AuditEntryID)
	w.u32(h.TimeoutHint)
	w.emptyExtensionObject()
}

func (r *reader) requestHeader() RequestHeader {
	h := RequestHeader{
		AuthenticationToken: r.nodeID(),
		Timestamp:           r.i64(),
		RequestHandle:       r.u32(),
		ReturnDiagnostics:   r.u32(),
		AuditEntryID:        r.str(),
		TimeoutHint:         r.u32(),
	}
	r.extensionObject()
	return h
}

// ResponseHeader is the common service response header.
type ResponseHeader struct {
	Timestamp     int64
	RequestHandle uint32
	ServiceResult uint32
	StringTable   []string
}

func (w *writer) responseHeader(h ResponseHeader) {
	w.i64(h.Timestamp)
	w.u32(h.RequestHandle)
	w.u32(h.ServiceResult)
	w.u8(0) // DiagnosticInfo: none
	w.stringArray(h.StringTable)
	w.emptyExtensionObject()
}

func (r *reader) responseHeader() ResponseHeader {
	h := ResponseHeader{Timestamp: r.i64(), RequestHandle: r.u32(), ServiceResult: r.u32()}
	r.diagnosticInfo()
	h.StringTable = r.stringArray()
	r.extensionObject()
	return h
}

func serviceBody(typeID uint32, fill func(*writer)) []byte {
	var w writer
	w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, typeID)})
	fill(&w)
	return w.b
}

func parseServiceBody(b []byte, wantType uint32) (*reader, error) {
	r := &reader{b: b}
	tid := r.expandedNodeID()
	if r.err != nil {
		return nil, r.err
	}
	if tid.Kind != NodeNumeric || tid.Namespace != 0 || tid.ID != wantType {
		return nil, fmt.Errorf("opcua: expected service type %d, got ns=%d id=%d: %w",
			wantType, tid.Namespace, tid.ID, kernel.ErrMalformed)
	}
	return r, nil
}

// ---- secure channel framing ----

// SequenceHeader precedes every secure-channel message body.
type SequenceHeader struct {
	SequenceNumber uint32
	RequestID      uint32
}

// AsymmetricSecurityHeader precedes OPN bodies.
type AsymmetricSecurityHeader struct {
	SecurityPolicyURI             string
	SenderCertificate             []byte
	ReceiverCertificateThumbprint []byte
}

// EncodeErrorMessage builds an ERR chunk (status + reason string).
func EncodeErrorMessage(status uint32, reason string) ([]byte, error) {
	var w writer
	w.u32(status)
	w.str(reason)
	return EncodeChunk(Chunk{Type: MsgError, Final: FinalFinal, Body: w.b})
}

// DecodeErrorMessage parses an ERR chunk.
func DecodeErrorMessage(b []byte) (status uint32, reason string, err error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return 0, "", err
	}
	if c.Type != MsgError {
		return 0, "", fmt.Errorf("opcua: expected ERR, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	r := &reader{b: c.Body}
	status = r.u32()
	reason = r.str()
	return status, reason, r.done()
}

// OpenSecureChannelRequest is the OPN request subset (policy None).
type OpenSecureChannelRequest struct {
	Header                RequestHeader
	ClientProtocolVersion uint32
	RequestType           int32 // 0=Issue, 1=Renew
	SecurityMode          int32 // SecurityModeNone in this subset
	ClientNonce           []byte
	RequestedLifetime     uint32 // ms
}

// OpenSecureChannelResponse is the OPN response subset.
type OpenSecureChannelResponse struct {
	Header                ResponseHeader
	ServerProtocolVersion uint32
	ChannelID             uint32
	TokenID               uint32
	CreatedAt             int64
	RevisedLifetime       uint32
	ServerNonce           []byte
}

func openSecureChannelBody(req OpenSecureChannelRequest) []byte {
	return serviceBody(TypeOpenSecureChannelRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.u32(req.ClientProtocolVersion)
		w.i32(req.RequestType)
		w.i32(req.SecurityMode)
		w.bytes(req.ClientNonce)
		w.u32(req.RequestedLifetime)
	})
}

// EncodeOpenSecureChannelRequest builds a full OPN chunk (policy None).
func EncodeOpenSecureChannelRequest(req OpenSecureChannelRequest, seq SequenceHeader) ([]byte, error) {
	if req.SecurityMode != 0 && req.SecurityMode != SecurityModeNone {
		return nil, fmt.Errorf("opcua: security mode %d not in subset (None only): %w", req.SecurityMode, kernel.ErrMalformed)
	}
	var w writer
	w.str(SecurityPolicyNone)
	w.bytes(nil) // sender certificate
	w.bytes(nil) // receiver thumbprint
	w.u32(seq.SequenceNumber)
	w.u32(seq.RequestID)
	w.b = append(w.b, openSecureChannelBody(req)...)
	return EncodeChunk(Chunk{Type: MsgOpenSecure, Final: FinalFinal, Body: w.b})
}

// DecodeOpenSecureChannelRequest parses an OPN chunk, rejecting any
// security policy other than None.
func DecodeOpenSecureChannelRequest(b []byte) (OpenSecureChannelRequest, SequenceHeader, error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return OpenSecureChannelRequest{}, SequenceHeader{}, err
	}
	if c.Type != MsgOpenSecure {
		return OpenSecureChannelRequest{}, SequenceHeader{}, fmt.Errorf("opcua: expected OPN, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	r := &reader{b: c.Body}
	policy := r.str()
	r.bytes() // sender certificate (opaque, unvalidated)
	r.bytes() // receiver thumbprint
	if r.err != nil {
		return OpenSecureChannelRequest{}, SequenceHeader{}, r.err
	}
	if policy != SecurityPolicyNone {
		return OpenSecureChannelRequest{}, SequenceHeader{},
			fmt.Errorf("opcua: security policy %q rejected (None only), status %#x: %w", policy, StatusBadSecurityPolicyRejected, kernel.ErrMalformed)
	}
	seq := SequenceHeader{SequenceNumber: r.u32(), RequestID: r.u32()}
	sr, err := parseServiceBody(c.Body[r.off:], TypeOpenSecureChannelRequest)
	if err != nil {
		return OpenSecureChannelRequest{}, SequenceHeader{}, err
	}
	req := OpenSecureChannelRequest{Header: sr.requestHeader()}
	req.ClientProtocolVersion = sr.u32()
	req.RequestType = sr.i32()
	req.SecurityMode = sr.i32()
	req.ClientNonce = sr.bytes()
	req.RequestedLifetime = sr.u32()
	return req, seq, sr.done()
}

// EncodeOpenSecureChannelResponse builds a full OPN response chunk.
func EncodeOpenSecureChannelResponse(resp OpenSecureChannelResponse, seq SequenceHeader) ([]byte, error) {
	var w writer
	w.str(SecurityPolicyNone)
	w.bytes(nil)
	w.bytes(nil)
	w.u32(seq.SequenceNumber)
	w.u32(seq.RequestID)
	w.b = append(w.b, serviceBody(TypeOpenSecureChannelResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.u32(resp.ServerProtocolVersion)
		w.u32(resp.ChannelID)
		w.u32(resp.TokenID)
		w.i64(resp.CreatedAt)
		w.u32(resp.RevisedLifetime)
		w.bytes(resp.ServerNonce)
	})...)
	return EncodeChunk(Chunk{Type: MsgOpenSecure, Final: FinalFinal, Body: w.b})
}

// DecodeOpenSecureChannelResponse parses an OPN response chunk.
func DecodeOpenSecureChannelResponse(b []byte) (OpenSecureChannelResponse, SequenceHeader, error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return OpenSecureChannelResponse{}, SequenceHeader{}, err
	}
	if c.Type != MsgOpenSecure {
		return OpenSecureChannelResponse{}, SequenceHeader{}, fmt.Errorf("opcua: expected OPN, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	r := &reader{b: c.Body}
	policy := r.str()
	r.bytes()
	r.bytes()
	if r.err != nil {
		return OpenSecureChannelResponse{}, SequenceHeader{}, r.err
	}
	if policy != SecurityPolicyNone {
		return OpenSecureChannelResponse{}, SequenceHeader{},
			fmt.Errorf("opcua: security policy %q not in subset: %w", policy, kernel.ErrMalformed)
	}
	seq := SequenceHeader{SequenceNumber: r.u32(), RequestID: r.u32()}
	sr, err := parseServiceBody(c.Body[r.off:], TypeOpenSecureChannelResponse)
	if err != nil {
		return OpenSecureChannelResponse{}, SequenceHeader{}, err
	}
	resp := OpenSecureChannelResponse{Header: sr.responseHeader()}
	resp.ServerProtocolVersion = sr.u32()
	resp.ChannelID = sr.u32()
	resp.TokenID = sr.u32()
	resp.CreatedAt = sr.i64()
	resp.RevisedLifetime = sr.u32()
	resp.ServerNonce = sr.bytes()
	return resp, seq, sr.done()
}

// EncodeServiceMessage wraps a service body (from the Encode*Request /
// Encode*Response functions) in an MSG chunk: symmetric security header
// (token id) + sequence header + body.
func EncodeServiceMessage(tokenID uint32, seq SequenceHeader, body []byte) ([]byte, error) {
	var w writer
	w.u32(tokenID)
	w.u32(seq.SequenceNumber)
	w.u32(seq.RequestID)
	w.b = append(w.b, body...)
	return EncodeChunk(Chunk{Type: MsgMessage, Final: FinalFinal, Body: w.b})
}

// DecodeServiceMessage unwraps an MSG chunk, returning token id,
// sequence header, service type id and the full service body.
func DecodeServiceMessage(b []byte) (tokenID uint32, seq SequenceHeader, typeID uint32, body []byte, err error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return 0, seq, 0, nil, err
	}
	if c.Type != MsgMessage && c.Type != MsgCloseSecure {
		return 0, seq, 0, nil, fmt.Errorf("opcua: expected MSG, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	r := &reader{b: c.Body}
	tokenID = r.u32()
	seq = SequenceHeader{SequenceNumber: r.u32(), RequestID: r.u32()}
	if r.err != nil {
		return 0, seq, 0, nil, r.err
	}
	body = c.Body[r.off:]
	br := &reader{b: body}
	tid := br.expandedNodeID()
	if br.err != nil {
		return 0, seq, 0, nil, br.err
	}
	return tokenID, seq, tid.ID, body, nil
}

// EncodeCloseSecureChannel builds a CLO chunk.
func EncodeCloseSecureChannel(tokenID uint32, seq SequenceHeader, header RequestHeader) ([]byte, error) {
	body := serviceBody(TypeCloseSecureChannelRequest, func(w *writer) { w.requestHeader(header) })
	var w writer
	w.u32(tokenID)
	w.u32(seq.SequenceNumber)
	w.u32(seq.RequestID)
	w.b = append(w.b, body...)
	return EncodeChunk(Chunk{Type: MsgCloseSecure, Final: FinalFinal, Body: w.b})
}

// ---- CreateSession / ActivateSession ----

// ApplicationDescription is the client description in CreateSession.
type ApplicationDescription struct {
	ApplicationURI      string
	ProductURI          string
	Name                string // LocalizedText text (no locale in this subset)
	Locale              string
	ApplicationType     int32
	GatewayServerURI    string
	DiscoveryProfileURI string
	DiscoveryURLs       []string
}

func (w *writer) localizedText(locale, text string) {
	var mask byte
	if locale != "" {
		mask |= 0x01
	}
	if text != "" {
		mask |= 0x02
	}
	w.u8(mask)
	if mask&0x01 != 0 {
		w.str(locale)
	}
	if mask&0x02 != 0 {
		w.str(text)
	}
}

func (r *reader) localizedText() (locale, text string) {
	mask := r.u8()
	if mask&0x01 != 0 {
		locale = r.str()
	}
	if mask&0x02 != 0 {
		text = r.str()
	}
	return locale, text
}

func (w *writer) appDescription(a ApplicationDescription) {
	w.str(a.ApplicationURI)
	w.str(a.ProductURI)
	w.localizedText(a.Locale, a.Name)
	w.i32(a.ApplicationType)
	w.str(a.GatewayServerURI)
	w.str(a.DiscoveryProfileURI)
	w.stringArray(a.DiscoveryURLs)
}

func (r *reader) appDescription() ApplicationDescription {
	a := ApplicationDescription{ApplicationURI: r.str(), ProductURI: r.str()}
	a.Locale, a.Name = r.localizedText()
	a.ApplicationType = r.i32()
	a.GatewayServerURI = r.str()
	a.DiscoveryProfileURI = r.str()
	a.DiscoveryURLs = r.stringArray()
	return a
}

// CreateSessionRequest / Response subsets. The response carries no
// endpoint descriptions (empty array) in this subset.
type CreateSessionRequest struct {
	Header                  RequestHeader
	ClientDescription       ApplicationDescription
	ServerURI               string
	EndpointURL             string
	SessionName             string
	ClientNonce             []byte
	ClientCertificate       []byte
	RequestedSessionTimeout float64 // ms
	MaxResponseMessageSize  uint32
}

type CreateSessionResponse struct {
	Header                ResponseHeader
	SessionID             NodeID
	AuthenticationToken   NodeID
	RevisedSessionTimeout float64
	ServerNonce           []byte
	ServerCertificate     []byte
	ServerSignatureAlg    string
	ServerSignature       []byte
	MaxRequestMessageSize uint32
}

// EncodeCreateSessionRequest encodes the service body (wrap with
// EncodeServiceMessage).
func EncodeCreateSessionRequest(req CreateSessionRequest) []byte {
	return serviceBody(TypeCreateSessionRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.appDescription(req.ClientDescription)
		w.str(req.ServerURI)
		w.str(req.EndpointURL)
		w.str(req.SessionName)
		w.bytes(req.ClientNonce)
		w.bytes(req.ClientCertificate)
		w.f64(req.RequestedSessionTimeout)
		w.u32(req.MaxResponseMessageSize)
	})
}

// DecodeCreateSessionRequest parses a CreateSession service body.
func DecodeCreateSessionRequest(b []byte) (CreateSessionRequest, error) {
	r, err := parseServiceBody(b, TypeCreateSessionRequest)
	if err != nil {
		return CreateSessionRequest{}, err
	}
	req := CreateSessionRequest{Header: r.requestHeader()}
	req.ClientDescription = r.appDescription()
	req.ServerURI = r.str()
	req.EndpointURL = r.str()
	req.SessionName = r.str()
	req.ClientNonce = r.bytes()
	req.ClientCertificate = r.bytes()
	req.RequestedSessionTimeout = r.f64()
	req.MaxResponseMessageSize = r.u32()
	return req, r.done()
}

// EncodeCreateSessionResponse encodes the service body.
func EncodeCreateSessionResponse(resp CreateSessionResponse) []byte {
	return serviceBody(TypeCreateSessionResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.nodeID(resp.SessionID)
		w.nodeID(resp.AuthenticationToken)
		w.f64(resp.RevisedSessionTimeout)
		w.bytes(resp.ServerNonce)
		w.bytes(resp.ServerCertificate)
		w.i32(-1) // ServerEndpoints: none in this subset
		w.i32(-1) // ServerSoftwareCertificates: none
		w.str(resp.ServerSignatureAlg)
		w.bytes(resp.ServerSignature)
		w.u32(resp.MaxRequestMessageSize)
	})
}

// DecodeCreateSessionResponse parses a CreateSession response body.
// Non-empty endpoint/certificate arrays are rejected (subset limit).
func DecodeCreateSessionResponse(b []byte) (CreateSessionResponse, error) {
	r, err := parseServiceBody(b, TypeCreateSessionResponse)
	if err != nil {
		return CreateSessionResponse{}, err
	}
	resp := CreateSessionResponse{Header: r.responseHeader()}
	resp.SessionID = r.nodeID()
	resp.AuthenticationToken = r.nodeID()
	resp.RevisedSessionTimeout = r.f64()
	resp.ServerNonce = r.bytes()
	resp.ServerCertificate = r.bytes()
	if n := r.i32(); n > 0 {
		return CreateSessionResponse{}, fmt.Errorf("opcua: %d endpoint descriptions not in subset: %w", n, kernel.ErrMalformed)
	}
	if n := r.i32(); n > 0 {
		return CreateSessionResponse{}, fmt.Errorf("opcua: %d software certificates not in subset: %w", n, kernel.ErrMalformed)
	}
	resp.ServerSignatureAlg = r.str()
	resp.ServerSignature = r.bytes()
	resp.MaxRequestMessageSize = r.u32()
	return resp, r.done()
}

// ActivateSessionRequest subset: anonymous or username user token.
// If UserName is set, a UserNameIdentityToken is encoded (taking
// precedence over AnonymousPolicyID); Password is the password
// ByteString as sent — plaintext under policy None, or the
// RSA-encrypted form (see EncryptUserPassword in security.go) under
// a signing/encrypting policy. PasswordEncryptionAlgorithm is the
// token's encryptionAlgorithm URI ("" = no encryption).
type ActivateSessionRequest struct {
	Header                      RequestHeader
	ClientSignatureAlg          string
	ClientSignature             []byte
	LocaleIDs                   []string
	AnonymousPolicyID           string // "" encodes an empty (no-token) ExtensionObject
	UserNamePolicyID            string
	UserName                    string
	Password                    []byte
	PasswordEncryptionAlgorithm string
	UserTokenSignatureAlg       string
	UserTokenSignature          []byte
}

// ActivateSessionResponse subset.
type ActivateSessionResponse struct {
	Header      ResponseHeader
	ServerNonce []byte
	Results     []uint32
}

// EncodeActivateSessionRequest encodes the service body.
func EncodeActivateSessionRequest(req ActivateSessionRequest) []byte {
	return serviceBody(TypeActivateSessionRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.str(req.ClientSignatureAlg)
		w.bytes(req.ClientSignature)
		w.i32(-1) // ClientSoftwareCertificates: none
		w.stringArray(req.LocaleIDs)
		switch {
		case req.UserName != "":
			w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeUserNameIdentityToken)})
			w.u8(1) // binary body follows
			var body writer
			body.str(req.UserNamePolicyID)
			body.str(req.UserName)
			body.bytes(req.Password)
			body.str(req.PasswordEncryptionAlgorithm)
			w.bytes(body.b)
		case req.AnonymousPolicyID == "":
			w.emptyExtensionObject()
		default:
			w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeAnonymousIdentityToken)})
			w.u8(1) // binary body follows
			var body writer
			body.str(req.AnonymousPolicyID)
			w.bytes(body.b)
		}
		w.str(req.UserTokenSignatureAlg)
		w.bytes(req.UserTokenSignature)
	})
}

// DecodeActivateSessionRequest parses an ActivateSession body;
// anonymous and username user tokens are supported, others rejected.
func DecodeActivateSessionRequest(b []byte) (ActivateSessionRequest, error) {
	r, err := parseServiceBody(b, TypeActivateSessionRequest)
	if err != nil {
		return ActivateSessionRequest{}, err
	}
	req := ActivateSessionRequest{Header: r.requestHeader()}
	req.ClientSignatureAlg = r.str()
	req.ClientSignature = r.bytes()
	if n := r.i32(); n > 0 {
		return ActivateSessionRequest{}, fmt.Errorf("opcua: client software certificates not in subset: %w", kernel.ErrMalformed)
	}
	req.LocaleIDs = r.stringArray()
	// UserIdentityToken ExtensionObject.
	tid := r.expandedNodeID()
	enc := r.u8()
	switch {
	case tid.ID == 0 && enc == 0:
		// no token
	case tid.ID == TypeAnonymousIdentityToken && enc&0x01 != 0:
		body := r.bytes()
		br := &reader{b: body}
		req.AnonymousPolicyID = br.str()
		if err := br.done(); err != nil {
			return ActivateSessionRequest{}, err
		}
	case tid.ID == TypeUserNameIdentityToken && enc&0x01 != 0:
		body := r.bytes()
		br := &reader{b: body}
		req.UserNamePolicyID = br.str()
		req.UserName = br.str()
		req.Password = br.bytes()
		req.PasswordEncryptionAlgorithm = br.str()
		if err := br.done(); err != nil {
			return ActivateSessionRequest{}, err
		}
	default:
		return ActivateSessionRequest{}, fmt.Errorf("opcua: user identity token type %d not in subset (anonymous/username only): %w", tid.ID, kernel.ErrMalformed)
	}
	req.UserTokenSignatureAlg = r.str()
	req.UserTokenSignature = r.bytes()
	return req, r.done()
}

// EncodeActivateSessionResponse encodes the service body.
func EncodeActivateSessionResponse(resp ActivateSessionResponse) []byte {
	return serviceBody(TypeActivateSessionResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.bytes(resp.ServerNonce)
		if resp.Results == nil {
			w.i32(-1)
		} else {
			w.i32(int32(len(resp.Results)))
			for _, s := range resp.Results {
				w.u32(s)
			}
		}
		w.i32(-1) // DiagnosticInfos: none
	})
}

// DecodeActivateSessionResponse parses an ActivateSession response body.
func DecodeActivateSessionResponse(b []byte) (ActivateSessionResponse, error) {
	r, err := parseServiceBody(b, TypeActivateSessionResponse)
	if err != nil {
		return ActivateSessionResponse{}, err
	}
	resp := ActivateSessionResponse{Header: r.responseHeader()}
	resp.ServerNonce = r.bytes()
	if n := r.i32(); n > 0 {
		for i := int32(0); i < n; i++ {
			resp.Results = append(resp.Results, r.u32())
		}
	}
	if n := r.i32(); n > 0 {
		for i := int32(0); i < n; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// EncodeCloseSessionRequest / Response: header only (+ deleteSubscriptions).
func EncodeCloseSessionRequest(header RequestHeader, deleteSubscriptions bool) []byte {
	return serviceBody(TypeCloseSessionRequest, func(w *writer) {
		w.requestHeader(header)
		if deleteSubscriptions {
			w.u8(1)
		} else {
			w.u8(0)
		}
	})
}

// DecodeCloseSessionRequest parses a CloseSession body.
func DecodeCloseSessionRequest(b []byte) (RequestHeader, bool, error) {
	r, err := parseServiceBody(b, TypeCloseSessionRequest)
	if err != nil {
		return RequestHeader{}, false, err
	}
	h := r.requestHeader()
	del := r.u8() != 0
	return h, del, r.done()
}

// EncodeCloseSessionResponse encodes the service body.
func EncodeCloseSessionResponse(header ResponseHeader) []byte {
	return serviceBody(TypeCloseSessionResponse, func(w *writer) { w.responseHeader(header) })
}

// ---- Read / Write ----

// ReadValueID identifies one attribute to read.
type ReadValueID struct {
	NodeID           NodeID
	AttributeID      uint32
	IndexRange       string
	DataEncodingNS   uint16
	DataEncodingName string
}

// ReadRequest subset.
type ReadRequest struct {
	Header             RequestHeader
	MaxAge             float64
	TimestampsToReturn int32 // 0=Source,1=Server,2=Both,3=Neither
	NodesToRead        []ReadValueID
}

// ReadResponse subset.
type ReadResponse struct {
	Header  ResponseHeader
	Results []DataValue
}

// EncodeReadRequest encodes the service body.
func EncodeReadRequest(req ReadRequest) []byte {
	return serviceBody(TypeReadRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.f64(req.MaxAge)
		w.i32(req.TimestampsToReturn)
		w.i32(int32(len(req.NodesToRead)))
		for _, n := range req.NodesToRead {
			w.nodeID(n.NodeID)
			w.u32(n.AttributeID)
			w.str(n.IndexRange)
			w.u16(n.DataEncodingNS)
			w.str(n.DataEncodingName)
		}
	})
}

// DecodeReadRequest parses a Read request body.
func DecodeReadRequest(b []byte) (ReadRequest, error) {
	r, err := parseServiceBody(b, TypeReadRequest)
	if err != nil {
		return ReadRequest{}, err
	}
	req := ReadRequest{Header: r.requestHeader(), MaxAge: r.f64(), TimestampsToReturn: r.i32()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return ReadRequest{}, fmt.Errorf("opcua: bad NodesToRead count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var rv ReadValueID
		rv.NodeID = r.nodeID()
		rv.AttributeID = r.u32()
		rv.IndexRange = r.str()
		rv.DataEncodingNS = r.u16()
		rv.DataEncodingName = r.str()
		req.NodesToRead = append(req.NodesToRead, rv)
	}
	return req, r.done()
}

// EncodeReadResponse encodes the service body.
func EncodeReadResponse(resp ReadResponse) []byte {
	return serviceBody(TypeReadResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, d := range resp.Results {
			w.dataValue(d)
		}
		w.i32(-1) // DiagnosticInfos
	})
}

// DecodeReadResponse parses a Read response body.
func DecodeReadResponse(b []byte) (ReadResponse, error) {
	r, err := parseServiceBody(b, TypeReadResponse)
	if err != nil {
		return ReadResponse{}, err
	}
	resp := ReadResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return ReadResponse{}, fmt.Errorf("opcua: bad Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		resp.Results = append(resp.Results, r.dataValue())
	}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// WriteValue is one attribute write.
type WriteValue struct {
	NodeID      NodeID
	AttributeID uint32
	IndexRange  string
	Value       DataValue
}

// WriteRequest / WriteResponse subsets.
type WriteRequest struct {
	Header       RequestHeader
	NodesToWrite []WriteValue
}
type WriteResponse struct {
	Header  ResponseHeader
	Results []uint32 // per-node status codes
}

// EncodeWriteRequest encodes the service body.
func EncodeWriteRequest(req WriteRequest) []byte {
	return serviceBody(TypeWriteRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.i32(int32(len(req.NodesToWrite)))
		for _, n := range req.NodesToWrite {
			w.nodeID(n.NodeID)
			w.u32(n.AttributeID)
			w.str(n.IndexRange)
			w.dataValue(n.Value)
		}
	})
}

// DecodeWriteRequest parses a Write request body.
func DecodeWriteRequest(b []byte) (WriteRequest, error) {
	r, err := parseServiceBody(b, TypeWriteRequest)
	if err != nil {
		return WriteRequest{}, err
	}
	req := WriteRequest{Header: r.requestHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return WriteRequest{}, fmt.Errorf("opcua: bad NodesToWrite count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var wv WriteValue
		wv.NodeID = r.nodeID()
		wv.AttributeID = r.u32()
		wv.IndexRange = r.str()
		wv.Value = r.dataValue()
		req.NodesToWrite = append(req.NodesToWrite, wv)
	}
	return req, r.done()
}

// EncodeWriteResponse encodes the service body.
func EncodeWriteResponse(resp WriteResponse) []byte {
	return serviceBody(TypeWriteResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, s := range resp.Results {
			w.u32(s)
		}
		w.i32(-1)
	})
}

// DecodeWriteResponse parses a Write response body.
func DecodeWriteResponse(b []byte) (WriteResponse, error) {
	r, err := parseServiceBody(b, TypeWriteResponse)
	if err != nil {
		return WriteResponse{}, err
	}
	resp := WriteResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return WriteResponse{}, fmt.Errorf("opcua: bad Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		resp.Results = append(resp.Results, r.u32())
	}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// EncodeServiceFault builds a ServiceFault body with the given status.
func EncodeServiceFault(header ResponseHeader) []byte {
	return serviceBody(TypeServiceFault, func(w *writer) { w.responseHeader(header) })
}

// ---- in-memory secure-channel server ----

// SecureChannelServer handles HEL -> OPN (policy None) -> MSG service
// flow against an in-memory node map (Value attribute only). It is a
// codec-level test double, not a network server: feed it one chunk,
// send back the returned chunk (nil means no reply, e.g. after CLO).
type SecureChannelServer struct {
	mu        sync.Mutex
	nodes     map[string]Variant
	channelID uint32
	tokenID   uint32
	seq       uint32
	sessions  map[string]bool // auth token key -> activated
	nextSess  uint32
	// subscriptions.go state
	addr        *AddressSpace
	subs        map[uint32]*subscription
	nextSub     uint32
	nextItem    uint32
	userCheck   UserTokenChecker
	requireUser bool
	// v4 state: Basic256Sha256 channel, publish queue, historian
	secCfg           *SecureChannelSecurityConfig
	channelMode      int32 // SecurityModeNone/Sign/SignAndEncrypt; 0 = no channel
	clientKeys       SymmetricKeys
	serverKeys       SymmetricKeys
	clientCertDER    []byte
	publishLongPoll  time.Duration
	publishKeepAlive time.Duration
	publishQueue     []*publishTicket
	publishSeq       uint64
	publishNotify    chan struct{}
	historian        *Historian
}

// NewSecureChannelServer returns a server seeded with node values.
func NewSecureChannelServer(nodes map[NodeID]Variant) *SecureChannelServer {
	s := &SecureChannelServer{nodes: map[string]Variant{}, sessions: map[string]bool{}}
	for id, v := range nodes {
		s.nodes[id.key()] = v
	}
	return s
}

// SetNode sets a node's Value (setup/testing). The address space, if
// attached, is updated too so monitored items see the change.
func (s *SecureChannelServer) SetNode(id NodeID, v Variant) {
	s.mu.Lock()
	s.nodes[id.key()] = v
	if s.addr != nil {
		s.addr.setValueLocked(id, v)
	}
	s.recordHistoryLocked(id, v)
	s.signalPublishLocked()
	s.mu.Unlock()
}

func (s *SecureChannelServer) nextSeq(reqID uint32) SequenceHeader {
	s.seq++
	return SequenceHeader{SequenceNumber: s.seq, RequestID: reqID}
}

func respHeader(req RequestHeader, status uint32) ResponseHeader {
	return ResponseHeader{Timestamp: nowTicks(), RequestHandle: req.RequestHandle, ServiceResult: status}
}

// HandleChunk processes one chunk and returns the reply chunk.
// With a Basic256Sha256 security config (SetSecurityConfig), OPN
// chunks are asymmetrically protected and MSG/CLO chunks
// symmetrically protected; otherwise policy None is used. Publish
// requests block in the long-poll queue when SetPublishLongPoll
// is configured.
func (s *SecureChannelServer) HandleChunk(raw []byte) ([]byte, error) {
	c, err := DecodeChunk(raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	switch c.Type {
	case MsgHello:
		defer s.mu.Unlock()
		hello, err := DecodeHello(raw)
		if err != nil {
			return EncodeErrorMessage(StatusBadServiceUnsupported, err.Error())
		}
		ack := Hello{ProtocolVersion: 0, ReceiveBufferSize: 65536, SendBufferSize: 65536}
		if hello.ReceiveBufferSize > 0 && hello.ReceiveBufferSize < ack.SendBufferSize {
			ack.SendBufferSize = hello.ReceiveBufferSize
		}
		return EncodeAck(ack)
	case MsgOpenSecure:
		defer s.mu.Unlock()
		header, err := peekAsymmetricHeader(raw)
		if err != nil {
			return EncodeErrorMessage(StatusBadSecurityPolicyRejected, err.Error())
		}
		if header.SecurityPolicyURI == SecurityPolicyBasic256Sha256 {
			if s.secCfg == nil {
				return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
					"Basic256Sha256 not configured on this server")
			}
			return s.handleOpenSecureChannelBasic256(raw)
		}
		if header.SecurityPolicyURI != SecurityPolicyNone {
			return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
				"security policy "+header.SecurityPolicyURI+" not supported")
		}
		if s.secCfg != nil && !s.secCfg.AllowNone {
			return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
				"policy None not allowed on this server")
		}
		req, seq, err := DecodeOpenSecureChannelRequest(raw)
		if err != nil {
			return EncodeErrorMessage(StatusBadSecurityPolicyRejected, err.Error())
		}
		if req.SecurityMode != SecurityModeNone && req.SecurityMode != 0 {
			return EncodeErrorMessage(StatusBadSecurityPolicyRejected, "security mode not None")
		}
		if s.channelID == 0 {
			s.channelID = 1
		}
		s.tokenID++ // Issue and Renew both mint a fresh token in this subset
		s.channelMode = SecurityModeNone
		lifetime := req.RequestedLifetime
		if lifetime == 0 || lifetime > 3600000 {
			lifetime = 3600000
		}
		return EncodeOpenSecureChannelResponse(OpenSecureChannelResponse{
			Header: respHeader(req.Header, StatusGood), ChannelID: s.channelID,
			TokenID: s.tokenID, CreatedAt: nowTicks(), RevisedLifetime: lifetime,
			ServerNonce: []byte{},
		}, s.nextSeq(seq.RequestID))
	case MsgCloseSecure:
		defer s.mu.Unlock()
		if s.channelMode == SecurityModeSign || s.channelMode == SecurityModeSignAndEncrypt {
			if _, _, _, err := UnprotectSymmetricChunk(raw, s.clientKeys, s.channelMode); err != nil {
				return EncodeErrorMessage(StatusBadSecureChannelIDInvalid, err.Error())
			}
		}
		s.tokenID = 0
		s.channelID = 0
		s.channelMode = 0
		s.clientKeys, s.serverKeys = SymmetricKeys{}, SymmetricKeys{}
		return nil, nil
	case MsgMessage:
		return s.handleMessageChunkLocked(raw) // manages s.mu itself
	default:
		s.mu.Unlock()
		return EncodeErrorMessage(StatusBadServiceUnsupported, "unknown message type "+c.Type)
	}
}

// handleMessageChunkLocked processes an MSG chunk (plain or
// symmetrically protected). It is entered with s.mu held and
// releases it before returning; the lock is dropped while a
// long-poll Publish waits in the queue.
func (s *SecureChannelServer) handleMessageChunkLocked(raw []byte) ([]byte, error) {
	mode := s.channelMode
	var tokenID uint32
	var seq SequenceHeader
	var body []byte
	if mode == SecurityModeSign || mode == SecurityModeSignAndEncrypt {
		var err error
		tokenID, seq, body, err = UnprotectSymmetricChunk(raw, s.clientKeys, mode)
		if err != nil {
			s.mu.Unlock()
			return EncodeErrorMessage(StatusBadSecureChannelIDInvalid, err.Error())
		}
	} else {
		var err error
		tokenID, seq, _, body, err = DecodeServiceMessage(raw)
		if err != nil {
			s.mu.Unlock()
			return EncodeErrorMessage(StatusBadServiceUnsupported, err.Error())
		}
	}
	br := &reader{b: body}
	tid := br.expandedNodeID()
	if br.err != nil {
		s.mu.Unlock()
		return EncodeErrorMessage(StatusBadServiceUnsupported, br.err.Error())
	}
	typeID := tid.ID
	reply := func(serviceBody []byte) ([]byte, error) {
		// Entered with s.mu held; releases it.
		defer s.mu.Unlock()
		if mode == SecurityModeSign || mode == SecurityModeSignAndEncrypt {
			return ProtectSymmetricChunk(s.tokenID, s.nextSeq(seq.RequestID), serviceBody, s.serverKeys, mode)
		}
		return EncodeServiceMessage(s.tokenID, s.nextSeq(seq.RequestID), serviceBody)
	}
	if s.tokenID == 0 || tokenID != s.tokenID {
		return reply(EncodeServiceFault(ResponseHeader{Timestamp: nowTicks(), ServiceResult: StatusBadSecureChannelIDInvalid}))
	}
	if typeID == TypePublishRequest && s.publishLongPoll > 0 {
		req, err := DecodePublishRequest(body)
		if err != nil {
			return reply(EncodeServiceFault(ResponseHeader{Timestamp: nowTicks(), ServiceResult: StatusBadServiceUnsupported}))
		}
		timeout := s.publishLongPoll
		if req.Header.TimeoutHint > 0 {
			if hint := time.Duration(req.Header.TimeoutHint) * time.Millisecond; hint < timeout {
				timeout = hint
			}
		}
		s.mu.Unlock()
		resp := s.Publish(req, timeout)
		s.mu.Lock()
		return reply(EncodePublishResponse(resp))
	}
	serviceReply, err := s.dispatch(typeID, body)
	if err != nil {
		return reply(EncodeServiceFault(ResponseHeader{Timestamp: nowTicks(), ServiceResult: StatusBadServiceUnsupported}))
	}
	return reply(serviceReply)
}

func (s *SecureChannelServer) dispatch(typeID uint32, body []byte) ([]byte, error) {
	switch typeID {
	case TypeCreateSessionRequest:
		req, err := DecodeCreateSessionRequest(body)
		if err != nil {
			return nil, err
		}
		s.nextSess++
		sessionID := NumericNodeID(1, s.nextSess)
		token := NumericNodeID(1, 1000+s.nextSess)
		s.sessions[token.key()] = false
		timeout := req.RequestedSessionTimeout
		if timeout <= 0 {
			timeout = 60000
		}
		return EncodeCreateSessionResponse(CreateSessionResponse{
			Header: respHeader(req.Header, StatusGood), SessionID: sessionID,
			AuthenticationToken: token, RevisedSessionTimeout: timeout,
			ServerNonce: []byte{}, MaxRequestMessageSize: 1048576,
		}), nil
	case TypeActivateSessionRequest:
		req, err := DecodeActivateSessionRequest(body)
		if err != nil {
			return nil, err
		}
		key := req.Header.AuthenticationToken.key()
		if _, ok := s.sessions[key]; !ok {
			return EncodeActivateSessionResponse(ActivateSessionResponse{
				Header: respHeader(req.Header, StatusBadSessionIDInvalid)}), nil
		}
		if req.UserName != "" {
			if s.userCheck != nil && !s.userCheck(req.UserName, req.Password) {
				return EncodeActivateSessionResponse(ActivateSessionResponse{
					Header: respHeader(req.Header, StatusBadUserAccessDenied)}), nil
			}
		} else if s.requireUser {
			return EncodeActivateSessionResponse(ActivateSessionResponse{
				Header: respHeader(req.Header, StatusBadIdentityTokenRejected)}), nil
		}
		s.sessions[key] = true
		return EncodeActivateSessionResponse(ActivateSessionResponse{
			Header: respHeader(req.Header, StatusGood), ServerNonce: []byte{}}), nil
	case TypeReadRequest:
		req, err := DecodeReadRequest(body)
		if err != nil {
			return nil, err
		}
		if !s.sessions[req.Header.AuthenticationToken.key()] {
			return EncodeReadResponse(ReadResponse{
				Header: respHeader(req.Header, StatusBadSessionIDInvalid)}), nil
		}
		resp := ReadResponse{Header: respHeader(req.Header, StatusGood)}
		for _, n := range req.NodesToRead {
			v, ok := s.nodeValueLocked(n.NodeID)
			switch {
			case n.AttributeID != AttributeValue:
				resp.Results = append(resp.Results, DataValue{HasStatus: true, Status: StatusBadAttributeIDInvalid})
			case !ok:
				resp.Results = append(resp.Results, DataValue{HasStatus: true, Status: StatusBadNodeIDUnknown})
			default:
				vv := v
				resp.Results = append(resp.Results, DataValue{
					Value: &vv, HasStatus: true, Status: StatusGood,
					HasServerTS: true, ServerTimestamp: nowTicks()})
			}
		}
		return EncodeReadResponse(resp), nil
	case TypeWriteRequest:
		req, err := DecodeWriteRequest(body)
		if err != nil {
			return nil, err
		}
		if !s.sessions[req.Header.AuthenticationToken.key()] {
			return EncodeWriteResponse(WriteResponse{
				Header: respHeader(req.Header, StatusBadSessionIDInvalid)}), nil
		}
		resp := WriteResponse{Header: respHeader(req.Header, StatusGood)}
		for _, n := range req.NodesToWrite {
			switch cur, ok := s.nodes[n.NodeID.key()]; {
			case n.AttributeID != AttributeValue:
				resp.Results = append(resp.Results, StatusBadAttributeIDInvalid)
			case n.Value.Value == nil:
				resp.Results = append(resp.Results, StatusBadTypeMismatch)
			case ok && cur.Type != n.Value.Value.Type:
				resp.Results = append(resp.Results, StatusBadTypeMismatch)
			default:
				s.nodes[n.NodeID.key()] = *n.Value.Value
				if s.addr != nil {
					s.addr.setValueLocked(n.NodeID, *n.Value.Value)
				}
				s.recordHistoryLocked(n.NodeID, *n.Value.Value)
				s.signalPublishLocked()
				resp.Results = append(resp.Results, StatusGood)
			}
		}
		return EncodeWriteResponse(resp), nil
	case TypeCloseSessionRequest:
		header, _, err := DecodeCloseSessionRequest(body)
		if err != nil {
			return nil, err
		}
		delete(s.sessions, header.AuthenticationToken.key())
		return EncodeCloseSessionResponse(respHeader(header, StatusGood)), nil
	case TypeHistoryReadRequest:
		return s.dispatchHistoryRead(body)
	default:
		if reply, handled, err := s.dispatchSubscriptionServices(typeID, body); handled {
			return reply, err
		}
		return EncodeServiceFault(ResponseHeader{Timestamp: nowTicks(), ServiceResult: StatusBadServiceUnsupported}), nil
	}
}
