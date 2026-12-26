package matter

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/oarkflow/sutra/kernel"
)

// Secure Channel opcodes (protocol id 0x0000).
const (
	OpcodeMsgCounterSyncReq  = 0x00
	OpcodeMsgCounterSyncResp = 0x01
	OpcodeMRPStandaloneAck   = 0x10
	OpcodePBKDFParamRequest  = 0x20
	OpcodePBKDFParamResponse = 0x21
	OpcodePASEPake1          = 0x22
	OpcodePASEPake2          = 0x23
	OpcodePASEPake3          = 0x24
	OpcodeCASESigma1         = 0x30
	OpcodeCASESigma2         = 0x31
	OpcodeCASESigma3         = 0x32
	OpcodeCASESigma2Resume   = 0x33
	OpcodeStatusReport       = 0x40
)

// Interaction Model opcodes (protocol id 0x0001).
const (
	OpcodeIMStatusResponse    = 0x01
	OpcodeIMReadRequest       = 0x02
	OpcodeIMSubscribeRequest  = 0x03
	OpcodeIMSubscribeResponse = 0x04
	OpcodeIMReportData        = 0x05
	OpcodeIMWriteRequest      = 0x06
	OpcodeIMWriteResponse     = 0x07
	OpcodeIMInvokeRequest     = 0x08
	OpcodeIMInvokeResponse    = 0x09
	OpcodeIMTimedRequest      = 0x0A
)

// ---- Matter TLV subset ----

// TLV element types (low 5 bits of the control byte).
const (
	TLVSigned1       = 0x00
	TLVSigned2       = 0x01
	TLVSigned4       = 0x02
	TLVSigned8       = 0x03
	TLVUnsigned1     = 0x04
	TLVUnsigned2     = 0x05
	TLVUnsigned4     = 0x06
	TLVUnsigned8     = 0x07
	TLVBoolFalse     = 0x08
	TLVBoolTrue      = 0x09
	TLVFloat4        = 0x0A
	TLVFloat8        = 0x0B
	TLVUTF8_1        = 0x0C
	TLVUTF8_2        = 0x0D
	TLVUTF8_4        = 0x0E
	TLVUTF8_8        = 0x0F
	TLVOctet_1       = 0x10
	TLVOctet_2       = 0x11
	TLVOctet_4       = 0x12
	TLVOctet_8       = 0x13
	TLVNull          = 0x14
	TLVTypeStructure = 0x15
	TLVTypeArray     = 0x16
	TLVTypeList      = 0x17
	TLVEndOfCont     = 0x18
)

// TLV tag controls (high 3 bits of the control byte). This subset
// encodes anonymous and context-specific tags; decoding also accepts
// common-profile and implicit tags (stored in Tag) and fully-qualified
// tags (VendorID/ProfileID/Tag).
const (
	TagAnonymous  = 0
	TagContext    = 1
	TagCommon2    = 2
	TagCommon4    = 3
	TagImplicit2  = 4
	TagImplicit4  = 5
	TagFullyQual6 = 6
	TagFullyQual8 = 7
)

// TLV is one Matter TLV element.
type TLV struct {
	TagControl byte
	ContextTag byte   // TagContext
	Tag        uint32 // common/implicit/fully-qualified tag number
	VendorID   uint16 // fully-qualified only
	ProfileID  uint16 // fully-qualified only
	Type       byte
	Uint       uint64
	Int        int64
	Bool       bool
	Float      float64
	Str        string
	Bytes      []byte
	Children   []TLV // structure/array/list
}

func ctxTag(tag int) (byte, byte) {
	if tag < 0 {
		return TagAnonymous, 0
	}
	return TagContext, byte(tag)
}

// TLV constructors. tag < 0 means anonymous; otherwise context-specific.
func TLVStruct(tag int, children ...TLV) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVTypeStructure, Children: children}
}
func TLVList(tag int, children ...TLV) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVTypeList, Children: children}
}
func TLVArray(tag int, children ...TLV) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVTypeArray, Children: children}
}
func TLVUint(tag int, v uint64) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVUnsigned8, Uint: v}
}
func TLVInt(tag int, v int64) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVSigned8, Int: v}
}
func TLVBool(tag int, v bool) TLV {
	tc, ct := ctxTag(tag)
	t := byte(TLVBoolFalse)
	if v {
		t = TLVBoolTrue
	}
	return TLV{TagControl: tc, ContextTag: ct, Type: t, Bool: v}
}
func TLVBytes(tag int, b []byte) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVOctet_1, Bytes: b}
}
func TLVString(tag int, s string) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVUTF8_1, Str: s}
}
func TLVNullElem(tag int) TLV {
	tc, ct := ctxTag(tag)
	return TLV{TagControl: tc, ContextTag: ct, Type: TLVNull}
}

// Child returns the context-tagged child of a structure/list.
func (t TLV) Child(tag byte) (TLV, bool) {
	for _, c := range t.Children {
		if c.TagControl == TagContext && c.ContextTag == tag {
			return c, true
		}
	}
	return TLV{}, false
}

func unsignedType(v uint64) byte {
	switch {
	case v <= 0xFF:
		return TLVUnsigned1
	case v <= 0xFFFF:
		return TLVUnsigned2
	case v <= 0xFFFFFFFF:
		return TLVUnsigned4
	default:
		return TLVUnsigned8
	}
}
func signedType(v int64) byte {
	switch {
	case v >= -128 && v <= 127:
		return TLVSigned1
	case v >= -32768 && v <= 32767:
		return TLVSigned2
	case v >= -1<<31 && v <= 1<<31-1:
		return TLVSigned4
	default:
		return TLVSigned8
	}
}

// EncodeTLV serialises one element. Integer/string/octet widths are
// chosen minimally regardless of the Type width hint.
func EncodeTLV(el TLV) ([]byte, error) {
	var out []byte
	err := encodeTLV(&out, el, 0)
	return out, err
}

func encodeTLV(out *[]byte, el TLV, depth int) error {
	if depth > 32 {
		return fmt.Errorf("matter: TLV nesting too deep: %w", kernel.ErrMalformed)
	}
	typ := el.Type
	// Normalise widths.
	switch {
	case typ >= TLVUnsigned1 && typ <= TLVUnsigned8:
		typ = unsignedType(el.Uint)
	case typ >= TLVSigned1 && typ <= TLVSigned8:
		typ = signedType(el.Int)
	case typ == TLVBoolFalse || typ == TLVBoolTrue:
		typ = TLVBoolFalse
		if el.Bool {
			typ = TLVBoolTrue
		}
	case typ >= TLVUTF8_1 && typ <= TLVUTF8_8:
		typ = TLVUTF8_1 + byte(lenWidth(len(el.Str)))
	case typ >= TLVOctet_1 && typ <= TLVOctet_8:
		typ = TLVOctet_1 + byte(lenWidth(len(el.Bytes)))
	}
	*out = append(*out, el.TagControl<<5|typ)
	switch el.TagControl {
	case TagAnonymous:
	case TagContext:
		*out = append(*out, el.ContextTag)
	case TagCommon2, TagImplicit2:
		*out = binary.LittleEndian.AppendUint16(*out, uint16(el.Tag))
	case TagCommon4, TagImplicit4:
		*out = binary.LittleEndian.AppendUint32(*out, el.Tag)
	case TagFullyQual6:
		*out = binary.LittleEndian.AppendUint16(*out, el.VendorID)
		*out = binary.LittleEndian.AppendUint16(*out, el.ProfileID)
		*out = binary.LittleEndian.AppendUint16(*out, uint16(el.Tag))
	case TagFullyQual8:
		*out = binary.LittleEndian.AppendUint16(*out, el.VendorID)
		*out = binary.LittleEndian.AppendUint16(*out, el.ProfileID)
		*out = binary.LittleEndian.AppendUint32(*out, el.Tag)
	default:
		return fmt.Errorf("matter: bad TLV tag control %d: %w", el.TagControl, kernel.ErrMalformed)
	}
	putUint := func(v uint64, n int) {
		for i := 0; i < n; i++ {
			*out = append(*out, byte(v>>(8*i)))
		}
	}
	switch typ {
	case TLVUnsigned1, TLVUnsigned2, TLVUnsigned4, TLVUnsigned8:
		putUint(el.Uint, 1<<(typ-TLVUnsigned1))
	case TLVSigned1, TLVSigned2, TLVSigned4, TLVSigned8:
		putUint(uint64(el.Int), 1<<(typ-TLVSigned1))
	case TLVBoolFalse, TLVBoolTrue, TLVNull:
	case TLVFloat4:
		putUint(uint64(math.Float32bits(float32(el.Float))), 4)
	case TLVFloat8:
		putUint(math.Float64bits(el.Float), 8)
	case TLVUTF8_1, TLVUTF8_2, TLVUTF8_4, TLVUTF8_8:
		putUint(uint64(len(el.Str)), 1<<(typ-TLVUTF8_1))
		*out = append(*out, el.Str...)
	case TLVOctet_1, TLVOctet_2, TLVOctet_4, TLVOctet_8:
		putUint(uint64(len(el.Bytes)), 1<<(typ-TLVOctet_1))
		*out = append(*out, el.Bytes...)
	case TLVTypeStructure, TLVTypeArray, TLVTypeList:
		for _, c := range el.Children {
			if err := encodeTLV(out, c, depth+1); err != nil {
				return err
			}
		}
		*out = append(*out, TLVEndOfCont)
	default:
		return fmt.Errorf("matter: unsupported TLV type 0x%02x: %w", typ, kernel.ErrMalformed)
	}
	return nil
}

func lenWidth(n int) int {
	switch {
	case n <= 0xFF:
		return 0
	case n <= 0xFFFF:
		return 1
	default:
		return 2
	}
}

type tlvReader struct {
	b   []byte
	off int
}

func (r *tlvReader) take(n int) ([]byte, error) {
	if len(r.b)-r.off < n {
		return nil, fmt.Errorf("matter: truncated TLV: %w", kernel.ErrMalformed)
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, nil
}
func (r *tlvReader) uintLE(n int) (uint64, error) {
	b, err := r.take(n)
	if err != nil {
		return 0, err
	}
	var v uint64
	for i, c := range b {
		v |= uint64(c) << (8 * i)
	}
	return v, nil
}

// DecodeTLV parses exactly one element (trailing bytes are an error).
func DecodeTLV(b []byte) (TLV, error) {
	r := &tlvReader{b: b}
	el, err := r.element(0)
	if err != nil {
		return TLV{}, err
	}
	if r.off != len(b) {
		return TLV{}, fmt.Errorf("matter: trailing bytes after TLV element: %w", kernel.ErrMalformed)
	}
	return el, nil
}

func (r *tlvReader) element(depth int) (TLV, error) {
	if depth > 32 {
		return TLV{}, fmt.Errorf("matter: TLV nesting too deep: %w", kernel.ErrMalformed)
	}
	ctrl, err := r.take(1)
	if err != nil {
		return TLV{}, err
	}
	el := TLV{TagControl: ctrl[0] >> 5, Type: ctrl[0] & 0x1F}
	switch el.TagControl {
	case TagAnonymous:
	case TagContext:
		t, err := r.take(1)
		if err != nil {
			return el, err
		}
		el.ContextTag = t[0]
	case TagCommon2, TagImplicit2:
		v, err := r.uintLE(2)
		el.Tag = uint32(v)
		if err != nil {
			return el, err
		}
	case TagCommon4, TagImplicit4:
		v, err := r.uintLE(4)
		el.Tag = uint32(v)
		if err != nil {
			return el, err
		}
	case TagFullyQual6, TagFullyQual8:
		vendor, err := r.uintLE(2)
		if err != nil {
			return el, err
		}
		profile, err := r.uintLE(2)
		if err != nil {
			return el, err
		}
		el.VendorID, el.ProfileID = uint16(vendor), uint16(profile)
		n := 2
		if el.TagControl == TagFullyQual8 {
			n = 4
		}
		tag, err := r.uintLE(n)
		el.Tag = uint32(tag)
		if err != nil {
			return el, err
		}
	}
	switch {
	case el.Type >= TLVUnsigned1 && el.Type <= TLVUnsigned8:
		el.Uint, err = r.uintLE(1 << (el.Type - TLVUnsigned1))
	case el.Type >= TLVSigned1 && el.Type <= TLVSigned8:
		n := 1 << (el.Type - TLVSigned1)
		var v uint64
		v, err = r.uintLE(n)
		el.Int = int64(v<<(64-8*n)) >> (64 - 8*n)
	case el.Type == TLVBoolFalse:
		el.Bool = false
	case el.Type == TLVBoolTrue:
		el.Bool = true
	case el.Type == TLVNull:
	case el.Type == TLVFloat4:
		var v uint64
		v, err = r.uintLE(4)
		el.Float = float64(math.Float32frombits(uint32(v)))
	case el.Type == TLVFloat8:
		var v uint64
		v, err = r.uintLE(8)
		el.Float = math.Float64frombits(v)
	case el.Type >= TLVUTF8_1 && el.Type <= TLVUTF8_8:
		var n uint64
		n, err = r.uintLE(1 << (el.Type - TLVUTF8_1))
		if err == nil {
			var b []byte
			b, err = r.take(int(n))
			el.Str = string(b)
		}
	case el.Type >= TLVOctet_1 && el.Type <= TLVOctet_8:
		var n uint64
		n, err = r.uintLE(1 << (el.Type - TLVOctet_1))
		if err == nil {
			var b []byte
			b, err = r.take(int(n))
			el.Bytes = append([]byte(nil), b...)
		}
	case el.Type == TLVTypeStructure || el.Type == TLVTypeArray || el.Type == TLVTypeList:
		for {
			if r.off >= len(r.b) {
				return el, fmt.Errorf("matter: unterminated TLV container: %w", kernel.ErrMalformed)
			}
			if r.b[r.off] == TLVEndOfCont {
				r.off++
				break
			}
			child, err := r.element(depth + 1)
			if err != nil {
				return el, err
			}
			el.Children = append(el.Children, child)
		}
	default:
		return el, fmt.Errorf("matter: unsupported TLV type 0x%02x: %w", el.Type, kernel.ErrMalformed)
	}
	return el, err
}

// helpers to pull fields out of a decoded structure
func reqBytes(t TLV, tag byte, wantLen int) ([]byte, error) {
	c, ok := t.Child(tag)
	if !ok {
		return nil, fmt.Errorf("matter: missing TLV tag %d: %w", tag, kernel.ErrMalformed)
	}
	if wantLen >= 0 && len(c.Bytes) != wantLen {
		return nil, fmt.Errorf("matter: TLV tag %d length %d, want %d: %w", tag, len(c.Bytes), wantLen, kernel.ErrMalformed)
	}
	return c.Bytes, nil
}
func reqUint(t TLV, tag byte) (uint64, error) {
	c, ok := t.Child(tag)
	if !ok {
		return 0, fmt.Errorf("matter: missing TLV tag %d: %w", tag, kernel.ErrMalformed)
	}
	return c.Uint, nil
}
func checkLen(name string, b []byte, want int) error {
	if len(b) != want {
		return fmt.Errorf("matter: %s must be %d bytes, got %d: %w", name, want, len(b), kernel.ErrMalformed)
	}
	return nil
}
func decodeStruct(b []byte) (TLV, error) {
	el, err := DecodeTLV(b)
	if err != nil {
		return TLV{}, err
	}
	if el.Type != TLVTypeStructure {
		return TLV{}, fmt.Errorf("matter: expected TLV structure, got type 0x%02x: %w", el.Type, kernel.ErrMalformed)
	}
	return el, nil
}

// SessionParams is the optional MRP session-parameters structure.
type SessionParams struct {
	IdleRetransTimeout   *uint16
	ActiveRetransTimeout *uint16
	ActiveThresholdTime  *uint16
}

func (s *SessionParams) toTLV(tag int) TLV {
	var children []TLV
	if s.IdleRetransTimeout != nil {
		children = append(children, TLVUint(1, uint64(*s.IdleRetransTimeout)))
	}
	if s.ActiveRetransTimeout != nil {
		children = append(children, TLVUint(2, uint64(*s.ActiveRetransTimeout)))
	}
	if s.ActiveThresholdTime != nil {
		children = append(children, TLVUint(3, uint64(*s.ActiveThresholdTime)))
	}
	return TLVStruct(tag, children...)
}

func sessionParamsFrom(t TLV, tag byte) *SessionParams {
	c, ok := t.Child(tag)
	if !ok {
		return nil
	}
	s := &SessionParams{}
	if v, ok := c.Child(1); ok {
		x := uint16(v.Uint)
		s.IdleRetransTimeout = &x
	}
	if v, ok := c.Child(2); ok {
		x := uint16(v.Uint)
		s.ActiveRetransTimeout = &x
	}
	if v, ok := c.Child(3); ok {
		x := uint16(v.Uint)
		s.ActiveThresholdTime = &x
	}
	return s
}

// ---- PASE framing (no SPAKE2+ crypto in this subset) ----

// PBKDFParamRequest is the PASE PBKDF parameter request structure.
type PBKDFParamRequest struct {
	InitiatorRandom        []byte // 32 bytes
	InitiatorSessionID     uint16
	PasscodeID             uint16
	HasPBKDFParameters     bool
	InitiatorSessionParams *SessionParams
}

// EncodePBKDFParamRequest encodes the TLV payload (opcode
// OpcodePBKDFParamRequest on ProtocolSecureChannel).
func EncodePBKDFParamRequest(r PBKDFParamRequest) ([]byte, error) {
	if err := checkLen("initiatorRandom", r.InitiatorRandom, 32); err != nil {
		return nil, err
	}
	children := []TLV{
		TLVBytes(1, r.InitiatorRandom),
		TLVUint(2, uint64(r.InitiatorSessionID)),
		TLVUint(3, uint64(r.PasscodeID)),
		TLVBool(4, r.HasPBKDFParameters),
	}
	if r.InitiatorSessionParams != nil {
		children = append(children, r.InitiatorSessionParams.toTLV(5))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodePBKDFParamRequest parses the TLV payload.
func DecodePBKDFParamRequest(b []byte) (PBKDFParamRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return PBKDFParamRequest{}, err
	}
	var r PBKDFParamRequest
	if r.InitiatorRandom, err = reqBytes(t, 1, 32); err != nil {
		return r, err
	}
	sid, err := reqUint(t, 2)
	if err != nil {
		return r, err
	}
	r.InitiatorSessionID = uint16(sid)
	pid, err := reqUint(t, 3)
	if err != nil {
		return r, err
	}
	r.PasscodeID = uint16(pid)
	if c, ok := t.Child(4); ok {
		r.HasPBKDFParameters = c.Bool
	}
	r.InitiatorSessionParams = sessionParamsFrom(t, 5)
	return r, nil
}

// PBKDFParamResponse is the PASE PBKDF parameter response structure.
type PBKDFParamResponse struct {
	InitiatorRandom        []byte // 32, echoed
	ResponderRandom        []byte // 32
	ResponderSessionID     uint16
	Iterations             uint32
	Salt                   []byte
	ResponderSessionParams *SessionParams
}

// EncodePBKDFParamResponse encodes the TLV payload.
func EncodePBKDFParamResponse(r PBKDFParamResponse) ([]byte, error) {
	if err := checkLen("initiatorRandom", r.InitiatorRandom, 32); err != nil {
		return nil, err
	}
	if err := checkLen("responderRandom", r.ResponderRandom, 32); err != nil {
		return nil, err
	}
	children := []TLV{
		TLVBytes(1, r.InitiatorRandom),
		TLVBytes(2, r.ResponderRandom),
		TLVUint(3, uint64(r.ResponderSessionID)),
		TLVStruct(4, TLVUint(1, uint64(r.Iterations)), TLVBytes(2, r.Salt)),
	}
	if r.ResponderSessionParams != nil {
		children = append(children, r.ResponderSessionParams.toTLV(5))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodePBKDFParamResponse parses the TLV payload.
func DecodePBKDFParamResponse(b []byte) (PBKDFParamResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return PBKDFParamResponse{}, err
	}
	var r PBKDFParamResponse
	if r.InitiatorRandom, err = reqBytes(t, 1, 32); err != nil {
		return r, err
	}
	if r.ResponderRandom, err = reqBytes(t, 2, 32); err != nil {
		return r, err
	}
	sid, err := reqUint(t, 3)
	if err != nil {
		return r, err
	}
	r.ResponderSessionID = uint16(sid)
	params, ok := t.Child(4)
	if !ok {
		return r, fmt.Errorf("matter: missing pbkdfParameters: %w", kernel.ErrMalformed)
	}
	it, err := reqUint(params, 1)
	if err != nil {
		return r, err
	}
	r.Iterations = uint32(it)
	if r.Salt, err = reqBytes(params, 2, -1); err != nil {
		return r, err
	}
	r.ResponderSessionParams = sessionParamsFrom(t, 5)
	return r, nil
}

// Pake1 / Pake2 / Pake3 are the SPAKE2+ message structures; the
// SPAKE2+ computation itself is in pase.go.
type Pake1 struct{ PA []byte }     // 65-byte uncompressed P-256 point
type Pake2 struct{ PB, CB []byte } // 65-byte point, 32-byte confirmation
type Pake3 struct{ CA []byte }     // 32-byte confirmation

// EncodePake1 encodes the TLV payload.
func EncodePake1(p Pake1) ([]byte, error) {
	if err := checkLen("pA", p.PA, 65); err != nil {
		return nil, err
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(1, p.PA)))
}

// DecodePake1 parses the TLV payload.
func DecodePake1(b []byte) (Pake1, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Pake1{}, err
	}
	pa, err := reqBytes(t, 1, 65)
	return Pake1{PA: pa}, err
}

// EncodePake2 encodes the TLV payload.
func EncodePake2(p Pake2) ([]byte, error) {
	if err := checkLen("pB", p.PB, 65); err != nil {
		return nil, err
	}
	if err := checkLen("cB", p.CB, 32); err != nil {
		return nil, err
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(1, p.PB), TLVBytes(2, p.CB)))
}

// DecodePake2 parses the TLV payload.
func DecodePake2(b []byte) (Pake2, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Pake2{}, err
	}
	var p Pake2
	if p.PB, err = reqBytes(t, 1, 65); err != nil {
		return p, err
	}
	p.CB, err = reqBytes(t, 2, 32)
	return p, err
}

// EncodePake3 encodes the TLV payload.
func EncodePake3(p Pake3) ([]byte, error) {
	if err := checkLen("cA", p.CA, 32); err != nil {
		return nil, err
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(1, p.CA)))
}

// DecodePake3 parses the TLV payload.
func DecodePake3(b []byte) (Pake3, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Pake3{}, err
	}
	ca, err := reqBytes(t, 1, 32)
	return Pake3{CA: ca}, err
}

// ---- CASE framing (Sigma crypto in case.go) ----

// Sigma1 is the CASE Sigma1 structure. Encrypted/resumption fields are
// opaque byte strings.
type Sigma1 struct {
	InitiatorRandom        []byte // 32
	InitiatorSessionID     uint16
	DestinationID          []byte // 32
	InitiatorEphPubKey     []byte // 65
	InitiatorSessionParams *SessionParams
	ResumptionID           []byte // optional, 16
	InitiatorResumeMIC     []byte // optional
}

// EncodeSigma1 encodes the TLV payload.
func EncodeSigma1(s Sigma1) ([]byte, error) {
	for _, f := range []struct {
		name string
		b    []byte
		n    int
	}{{"initiatorRandom", s.InitiatorRandom, 32}, {"destinationId", s.DestinationID, 32},
		{"initiatorEphPubKey", s.InitiatorEphPubKey, 65}} {
		if err := checkLen(f.name, f.b, f.n); err != nil {
			return nil, err
		}
	}
	children := []TLV{
		TLVBytes(1, s.InitiatorRandom),
		TLVUint(2, uint64(s.InitiatorSessionID)),
		TLVBytes(3, s.DestinationID),
		TLVBytes(4, s.InitiatorEphPubKey),
	}
	if s.InitiatorSessionParams != nil {
		children = append(children, s.InitiatorSessionParams.toTLV(5))
	}
	if s.ResumptionID != nil {
		if err := checkLen("resumptionId", s.ResumptionID, 16); err != nil {
			return nil, err
		}
		children = append(children, TLVBytes(6, s.ResumptionID))
	}
	if s.InitiatorResumeMIC != nil {
		children = append(children, TLVBytes(7, s.InitiatorResumeMIC))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeSigma1 parses the TLV payload.
func DecodeSigma1(b []byte) (Sigma1, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Sigma1{}, err
	}
	var s Sigma1
	if s.InitiatorRandom, err = reqBytes(t, 1, 32); err != nil {
		return s, err
	}
	sid, err := reqUint(t, 2)
	if err != nil {
		return s, err
	}
	s.InitiatorSessionID = uint16(sid)
	if s.DestinationID, err = reqBytes(t, 3, 32); err != nil {
		return s, err
	}
	if s.InitiatorEphPubKey, err = reqBytes(t, 4, 65); err != nil {
		return s, err
	}
	s.InitiatorSessionParams = sessionParamsFrom(t, 5)
	if c, ok := t.Child(6); ok {
		if err := checkLen("resumptionId", c.Bytes, 16); err != nil {
			return s, err
		}
		s.ResumptionID = c.Bytes
	}
	if c, ok := t.Child(7); ok {
		s.InitiatorResumeMIC = c.Bytes
	}
	return s, nil
}

// Sigma2 is the CASE Sigma2 structure (encrypted2 is opaque).
type Sigma2 struct {
	ResponderRandom        []byte // 32
	ResponderSessionID     uint16
	ResponderEphPubKey     []byte // 65
	Encrypted2             []byte
	ResponderSessionParams *SessionParams
}

// EncodeSigma2 encodes the TLV payload.
func EncodeSigma2(s Sigma2) ([]byte, error) {
	if err := checkLen("responderRandom", s.ResponderRandom, 32); err != nil {
		return nil, err
	}
	if err := checkLen("responderEphPubKey", s.ResponderEphPubKey, 65); err != nil {
		return nil, err
	}
	children := []TLV{
		TLVBytes(1, s.ResponderRandom),
		TLVUint(2, uint64(s.ResponderSessionID)),
		TLVBytes(3, s.ResponderEphPubKey),
		TLVBytes(4, s.Encrypted2),
	}
	if s.ResponderSessionParams != nil {
		children = append(children, s.ResponderSessionParams.toTLV(5))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeSigma2 parses the TLV payload.
func DecodeSigma2(b []byte) (Sigma2, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Sigma2{}, err
	}
	var s Sigma2
	if s.ResponderRandom, err = reqBytes(t, 1, 32); err != nil {
		return s, err
	}
	sid, err := reqUint(t, 2)
	if err != nil {
		return s, err
	}
	s.ResponderSessionID = uint16(sid)
	if s.ResponderEphPubKey, err = reqBytes(t, 3, 65); err != nil {
		return s, err
	}
	if s.Encrypted2, err = reqBytes(t, 4, -1); err != nil {
		return s, err
	}
	s.ResponderSessionParams = sessionParamsFrom(t, 5)
	return s, nil
}

// Sigma3 is the CASE Sigma3 structure (encrypted3 is opaque).
type Sigma3 struct{ Encrypted3 []byte }

// EncodeSigma3 encodes the TLV payload.
func EncodeSigma3(s Sigma3) ([]byte, error) {
	return EncodeTLV(TLVStruct(-1, TLVBytes(1, s.Encrypted3)))
}

// DecodeSigma3 parses the TLV payload.
func DecodeSigma3(b []byte) (Sigma3, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Sigma3{}, err
	}
	enc, err := reqBytes(t, 1, -1)
	return Sigma3{Encrypted3: enc}, err
}

// StatusReport is the Secure Channel status report (not TLV):
// general code u16, protocol id u32, protocol code u16, optional data.
type StatusReport struct {
	GeneralCode  uint16
	ProtocolID   uint32
	ProtocolCode uint16
	ProtocolData []byte
}

// General status codes (subset).
const (
	GeneralSuccess         = 0
	GeneralFailure         = 1
	GeneralBadPrecondition = 2
	GeneralOutOfRange      = 3
	GeneralBadRequest      = 4
	GeneralUnsupported     = 5
	GeneralInvalidArgument = 6
	GeneralTimeout         = 7
	GeneralBusy            = 8
	GeneralSessionNotFound = 9
)

// EncodeStatusReport encodes the payload (opcode OpcodeStatusReport).
func EncodeStatusReport(s StatusReport) []byte {
	out := binary.LittleEndian.AppendUint16(nil, s.GeneralCode)
	out = binary.LittleEndian.AppendUint32(out, s.ProtocolID)
	out = binary.LittleEndian.AppendUint16(out, s.ProtocolCode)
	return append(out, s.ProtocolData...)
}

// DecodeStatusReport parses the payload.
func DecodeStatusReport(b []byte) (StatusReport, error) {
	if len(b) < 8 {
		return StatusReport{}, fmt.Errorf("matter: status report too short: %w", kernel.ErrMalformed)
	}
	return StatusReport{
		GeneralCode:  binary.LittleEndian.Uint16(b[0:2]),
		ProtocolID:   binary.LittleEndian.Uint32(b[2:6]),
		ProtocolCode: binary.LittleEndian.Uint16(b[6:8]),
		ProtocolData: append([]byte(nil), b[8:]...),
	}, nil
}

// ---- Interaction Model codecs ----
// Event filters and event reports are not modelled in this subset
// (omitted on encode, ignored on decode where the tag is known).

// AttributePath is an AttributePathIB; nil fields are wildcards.
type AttributePath struct {
	EnableTagCompression *bool
	Node                 *uint64
	Endpoint             *uint16
	Cluster              *uint32
	Attribute            *uint32
	ListIndex            *uint16
}

func (p AttributePath) toTLV() TLV {
	var children []TLV
	if p.EnableTagCompression != nil {
		children = append(children, TLVBool(0, *p.EnableTagCompression))
	}
	if p.Node != nil {
		children = append(children, TLVUint(1, *p.Node))
	}
	if p.Endpoint != nil {
		children = append(children, TLVUint(2, uint64(*p.Endpoint)))
	}
	if p.Cluster != nil {
		children = append(children, TLVUint(3, uint64(*p.Cluster)))
	}
	if p.Attribute != nil {
		children = append(children, TLVUint(4, uint64(*p.Attribute)))
	}
	if p.ListIndex != nil {
		children = append(children, TLVUint(5, uint64(*p.ListIndex)))
	}
	return TLVStruct(-1, children...)
}

func attributePathFrom(t TLV) AttributePath {
	var p AttributePath
	if c, ok := t.Child(0); ok {
		p.EnableTagCompression = &c.Bool
	}
	if c, ok := t.Child(1); ok {
		p.Node = &c.Uint
	}
	if c, ok := t.Child(2); ok {
		v := uint16(c.Uint)
		p.Endpoint = &v
	}
	if c, ok := t.Child(3); ok {
		v := uint32(c.Uint)
		p.Cluster = &v
	}
	if c, ok := t.Child(4); ok {
		v := uint32(c.Uint)
		p.Attribute = &v
	}
	if c, ok := t.Child(5); ok {
		v := uint16(c.Uint)
		p.ListIndex = &v
	}
	return p
}

// EventPath is an EventPathIB; nil fields are wildcards.
type EventPath struct {
	Node     *uint64
	Endpoint *uint16
	Cluster  *uint32
	Event    *uint32
	Urgent   *bool
}

func (p EventPath) toTLV() TLV {
	var children []TLV
	if p.Node != nil {
		children = append(children, TLVUint(1, *p.Node))
	}
	if p.Endpoint != nil {
		children = append(children, TLVUint(2, uint64(*p.Endpoint)))
	}
	if p.Cluster != nil {
		children = append(children, TLVUint(3, uint64(*p.Cluster)))
	}
	if p.Event != nil {
		children = append(children, TLVUint(4, uint64(*p.Event)))
	}
	if p.Urgent != nil {
		children = append(children, TLVBool(5, *p.Urgent))
	}
	return TLVStruct(-1, children...)
}

func eventPathFrom(t TLV) EventPath {
	var p EventPath
	if c, ok := t.Child(1); ok {
		p.Node = &c.Uint
	}
	if c, ok := t.Child(2); ok {
		v := uint16(c.Uint)
		p.Endpoint = &v
	}
	if c, ok := t.Child(3); ok {
		v := uint32(c.Uint)
		p.Cluster = &v
	}
	if c, ok := t.Child(4); ok {
		v := uint32(c.Uint)
		p.Event = &v
	}
	if c, ok := t.Child(5); ok {
		p.Urgent = &c.Bool
	}
	return p
}

// DataVersionFilter is a DataVersionFilterIB.
type DataVersionFilter struct {
	Endpoint    uint16
	Cluster     uint32
	DataVersion uint32
}

func (f DataVersionFilter) toTLV() TLV {
	return TLVStruct(-1,
		TLVUint(0, uint64(f.Endpoint)), TLVUint(1, uint64(f.Cluster)), TLVUint(2, uint64(f.DataVersion)))
}

func dataVersionFilterFrom(t TLV) DataVersionFilter {
	var f DataVersionFilter
	if c, ok := t.Child(0); ok {
		f.Endpoint = uint16(c.Uint)
	}
	if c, ok := t.Child(1); ok {
		f.Cluster = uint32(c.Uint)
	}
	if c, ok := t.Child(2); ok {
		f.DataVersion = uint32(c.Uint)
	}
	return f
}

func pathList(tag int, paths []AttributePath) TLV {
	children := make([]TLV, len(paths))
	for i, p := range paths {
		children[i] = p.toTLV()
	}
	return TLVList(tag, children...)
}
func eventPathList(tag int, paths []EventPath) TLV {
	children := make([]TLV, len(paths))
	for i, p := range paths {
		children[i] = p.toTLV()
	}
	return TLVList(tag, children...)
}
func filterList(tag int, filters []DataVersionFilter) TLV {
	children := make([]TLV, len(filters))
	for i, f := range filters {
		children[i] = f.toTLV()
	}
	return TLVList(tag, children...)
}
func pathsFrom(t TLV, tag byte) []AttributePath {
	c, ok := t.Child(tag)
	if !ok {
		return nil
	}
	out := make([]AttributePath, len(c.Children))
	for i, ch := range c.Children {
		out[i] = attributePathFrom(ch)
	}
	return out
}
func eventPathsFrom(t TLV, tag byte) []EventPath {
	c, ok := t.Child(tag)
	if !ok {
		return nil
	}
	out := make([]EventPath, len(c.Children))
	for i, ch := range c.Children {
		out[i] = eventPathFrom(ch)
	}
	return out
}
func filtersFrom(t TLV, tag byte) []DataVersionFilter {
	c, ok := t.Child(tag)
	if !ok {
		return nil
	}
	out := make([]DataVersionFilter, len(c.Children))
	for i, ch := range c.Children {
		out[i] = dataVersionFilterFrom(ch)
	}
	return out
}
func boolPtrFrom(t TLV, tag byte) *bool {
	if c, ok := t.Child(tag); ok {
		return &c.Bool
	}
	return nil
}

// AttributeData is an AttributeDataIB. Data is any TLV element; it is
// re-tagged as context tag 2 on encode.
type AttributeData struct {
	DataVersion *uint32
	Path        AttributePath
	Data        *TLV
}

func (d AttributeData) toTLV() TLV {
	var children []TLV
	if d.DataVersion != nil {
		children = append(children, TLVUint(0, uint64(*d.DataVersion)))
	}
	path := d.Path.toTLV()
	path.TagControl, path.ContextTag = TagContext, 1
	children = append(children, path)
	if d.Data != nil {
		data := *d.Data
		data.TagControl, data.ContextTag = TagContext, 2
		children = append(children, data)
	}
	return TLVStruct(-1, children...)
}

func attributeDataFrom(t TLV) AttributeData {
	var d AttributeData
	if c, ok := t.Child(0); ok {
		v := uint32(c.Uint)
		d.DataVersion = &v
	}
	if c, ok := t.Child(1); ok {
		d.Path = attributePathFrom(c)
	}
	if c, ok := t.Child(2); ok {
		d.Data = &c
	}
	return d
}

// AttributeStatus is an AttributeStatusIB.
type AttributeStatus struct {
	Path          AttributePath
	Status        byte // IM status code
	ClusterStatus *byte
}

func (s AttributeStatus) toTLV() TLV {
	path := s.Path.toTLV()
	path.TagControl, path.ContextTag = TagContext, 0
	statusChildren := []TLV{TLVUint(0, uint64(s.Status))}
	if s.ClusterStatus != nil {
		statusChildren = append(statusChildren, TLVUint(1, uint64(*s.ClusterStatus)))
	}
	return TLVStruct(-1, path, TLVStruct(1, statusChildren...))
}

func attributeStatusFrom(t TLV) AttributeStatus {
	var s AttributeStatus
	if c, ok := t.Child(0); ok {
		s.Path = attributePathFrom(c)
	}
	if c, ok := t.Child(1); ok {
		if v, ok := c.Child(0); ok {
			s.Status = byte(v.Uint)
		}
		if v, ok := c.Child(1); ok {
			b := byte(v.Uint)
			s.ClusterStatus = &b
		}
	}
	return s
}

// IMReadRequest is a ReadRequestMessage (opcode OpcodeIMReadRequest).
type IMReadRequest struct {
	AttributeRequests  []AttributePath
	EventRequests      []EventPath
	FabricFiltered     *bool
	DataVersionFilters []DataVersionFilter
}

// EncodeIMReadRequest encodes the TLV payload.
func EncodeIMReadRequest(r IMReadRequest) ([]byte, error) {
	var children []TLV
	if r.AttributeRequests != nil {
		children = append(children, pathList(0, r.AttributeRequests))
	}
	if r.EventRequests != nil {
		children = append(children, eventPathList(1, r.EventRequests))
	}
	if r.FabricFiltered != nil {
		children = append(children, TLVBool(3, *r.FabricFiltered))
	}
	if r.DataVersionFilters != nil {
		children = append(children, filterList(4, r.DataVersionFilters))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeIMReadRequest parses the TLV payload.
func DecodeIMReadRequest(b []byte) (IMReadRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMReadRequest{}, err
	}
	return IMReadRequest{
		AttributeRequests:  pathsFrom(t, 0),
		EventRequests:      eventPathsFrom(t, 1),
		FabricFiltered:     boolPtrFrom(t, 3),
		DataVersionFilters: filtersFrom(t, 4),
	}, nil
}

// IMWriteRequest is a WriteRequestMessage (opcode OpcodeIMWriteRequest).
type IMWriteRequest struct {
	SuppressResponse    *bool
	TimedRequest        *bool
	WriteRequests       []AttributeData
	MoreChunkedMessages *bool
}

// EncodeIMWriteRequest encodes the TLV payload.
func EncodeIMWriteRequest(r IMWriteRequest) ([]byte, error) {
	var children []TLV
	if r.SuppressResponse != nil {
		children = append(children, TLVBool(0, *r.SuppressResponse))
	}
	if r.TimedRequest != nil {
		children = append(children, TLVBool(1, *r.TimedRequest))
	}
	writes := make([]TLV, len(r.WriteRequests))
	for i, w := range r.WriteRequests {
		writes[i] = w.toTLV()
	}
	children = append(children, TLVList(2, writes...))
	if r.MoreChunkedMessages != nil {
		children = append(children, TLVBool(3, *r.MoreChunkedMessages))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeIMWriteRequest parses the TLV payload.
func DecodeIMWriteRequest(b []byte) (IMWriteRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMWriteRequest{}, err
	}
	r := IMWriteRequest{
		SuppressResponse:    boolPtrFrom(t, 0),
		TimedRequest:        boolPtrFrom(t, 1),
		MoreChunkedMessages: boolPtrFrom(t, 3),
	}
	if c, ok := t.Child(2); ok {
		for _, ch := range c.Children {
			r.WriteRequests = append(r.WriteRequests, attributeDataFrom(ch))
		}
	}
	return r, nil
}

// IMWriteResponse is a WriteResponseMessage (opcode OpcodeIMWriteResponse).
type IMWriteResponse struct {
	WriteResponses []AttributeStatus
}

// EncodeIMWriteResponse encodes the TLV payload.
func EncodeIMWriteResponse(r IMWriteResponse) ([]byte, error) {
	statuses := make([]TLV, len(r.WriteResponses))
	for i, s := range r.WriteResponses {
		statuses[i] = s.toTLV()
	}
	return EncodeTLV(TLVStruct(-1, TLVList(0, statuses...)))
}

// DecodeIMWriteResponse parses the TLV payload.
func DecodeIMWriteResponse(b []byte) (IMWriteResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMWriteResponse{}, err
	}
	var r IMWriteResponse
	if c, ok := t.Child(0); ok {
		for _, ch := range c.Children {
			r.WriteResponses = append(r.WriteResponses, attributeStatusFrom(ch))
		}
	}
	return r, nil
}

// IMSubscribeRequest is a SubscribeRequestMessage.
type IMSubscribeRequest struct {
	KeepSubscriptions  bool
	MinIntervalFloor   uint16 // seconds
	MaxIntervalCeiling uint16 // seconds
	AttributeRequests  []AttributePath
	EventRequests      []EventPath
	FabricFiltered     *bool
	DataVersionFilters []DataVersionFilter
}

// EncodeIMSubscribeRequest encodes the TLV payload.
func EncodeIMSubscribeRequest(r IMSubscribeRequest) ([]byte, error) {
	children := []TLV{
		TLVBool(0, r.KeepSubscriptions),
		TLVUint(1, uint64(r.MinIntervalFloor)),
		TLVUint(2, uint64(r.MaxIntervalCeiling)),
	}
	if r.AttributeRequests != nil {
		children = append(children, pathList(3, r.AttributeRequests))
	}
	if r.EventRequests != nil {
		children = append(children, eventPathList(4, r.EventRequests))
	}
	if r.FabricFiltered != nil {
		children = append(children, TLVBool(6, *r.FabricFiltered))
	}
	if r.DataVersionFilters != nil {
		children = append(children, filterList(7, r.DataVersionFilters))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeIMSubscribeRequest parses the TLV payload.
func DecodeIMSubscribeRequest(b []byte) (IMSubscribeRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMSubscribeRequest{}, err
	}
	var r IMSubscribeRequest
	if c, ok := t.Child(0); ok {
		r.KeepSubscriptions = c.Bool
	}
	if c, ok := t.Child(1); ok {
		r.MinIntervalFloor = uint16(c.Uint)
	}
	if c, ok := t.Child(2); ok {
		r.MaxIntervalCeiling = uint16(c.Uint)
	}
	r.AttributeRequests = pathsFrom(t, 3)
	r.EventRequests = eventPathsFrom(t, 4)
	r.FabricFiltered = boolPtrFrom(t, 6)
	r.DataVersionFilters = filtersFrom(t, 7)
	return r, nil
}

// IMSubscribeResponse is a SubscribeResponseMessage.
type IMSubscribeResponse struct {
	SubscriptionID uint32
	MaxInterval    uint16 // seconds
}

// EncodeIMSubscribeResponse encodes the TLV payload.
func EncodeIMSubscribeResponse(r IMSubscribeResponse) ([]byte, error) {
	return EncodeTLV(TLVStruct(-1,
		TLVUint(0, uint64(r.SubscriptionID)), TLVUint(1, uint64(r.MaxInterval))))
}

// DecodeIMSubscribeResponse parses the TLV payload.
func DecodeIMSubscribeResponse(b []byte) (IMSubscribeResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMSubscribeResponse{}, err
	}
	var r IMSubscribeResponse
	if c, ok := t.Child(0); ok {
		r.SubscriptionID = uint32(c.Uint)
	}
	if c, ok := t.Child(1); ok {
		r.MaxInterval = uint16(c.Uint)
	}
	return r, nil
}

// AttributeReport is one entry of a ReportData attribute-reports list:
// exactly one of Data / Status is set.
type AttributeReport struct {
	Data   *AttributeData
	Status *AttributeStatus
}

// IMReportData is a ReportDataMessage (opcode OpcodeIMReportData),
// used for both read responses and subscription reports.
type IMReportData struct {
	SubscriptionID      *uint32 // absent for read responses
	AttributeReports    []AttributeReport
	MoreChunkedMessages *bool
	SuppressResponse    *bool
}

// EncodeIMReportData encodes the TLV payload.
func EncodeIMReportData(r IMReportData) ([]byte, error) {
	var children []TLV
	if r.SubscriptionID != nil {
		children = append(children, TLVUint(0, uint64(*r.SubscriptionID)))
	}
	reports := make([]TLV, 0, len(r.AttributeReports))
	for _, rep := range r.AttributeReports {
		switch {
		case rep.Data != nil:
			data := rep.Data.toTLV()
			data.TagControl, data.ContextTag = TagContext, 0
			reports = append(reports, TLVStruct(-1, data))
		case rep.Status != nil:
			status := rep.Status.toTLV()
			status.TagControl, status.ContextTag = TagContext, 1
			reports = append(reports, TLVStruct(-1, status))
		default:
			return nil, fmt.Errorf("matter: empty attribute report: %w", kernel.ErrMalformed)
		}
	}
	children = append(children, TLVList(1, reports...))
	if r.MoreChunkedMessages != nil {
		children = append(children, TLVBool(3, *r.MoreChunkedMessages))
	}
	if r.SuppressResponse != nil {
		children = append(children, TLVBool(4, *r.SuppressResponse))
	}
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeIMReportData parses the TLV payload.
func DecodeIMReportData(b []byte) (IMReportData, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return IMReportData{}, err
	}
	var r IMReportData
	if c, ok := t.Child(0); ok {
		v := uint32(c.Uint)
		r.SubscriptionID = &v
	}
	if c, ok := t.Child(1); ok {
		for _, ch := range c.Children {
			var rep AttributeReport
			if data, ok := ch.Child(0); ok {
				d := attributeDataFrom(data)
				rep.Data = &d
			} else if status, ok := ch.Child(1); ok {
				s := attributeStatusFrom(status)
				rep.Status = &s
			} else {
				return r, fmt.Errorf("matter: attribute report with neither data nor status: %w", kernel.ErrMalformed)
			}
			r.AttributeReports = append(r.AttributeReports, rep)
		}
	}
	r.MoreChunkedMessages = boolPtrFrom(t, 3)
	r.SuppressResponse = boolPtrFrom(t, 4)
	return r, nil
}
