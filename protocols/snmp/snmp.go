// Package snmp is an SNMPv2c (RFC 3416) subset with its own minimal BER
// codec (no other protocol package is imported): GetRequest/GetNextRequest/
// SetRequest/GetResponse, community string, request-id, error status/index,
// varbinds with OID + integer/octet-string/null (plus Counter32/Gauge32/
// TimeTicks/Counter64 and exception values), Trap/Inform encode, and an
// SNMPv3 USM subset in v3.go (engine discovery, HMAC-SHA1/SHA-2 auth,
// AES-CFB128/192/256 priv, legacy MD5/DES, keyChange) with a VACM
// subset in vacm.go and an in-memory MIB (vacm/usm tables) in
// mib.go. Honest limits: GetBulk is answered only from the MIB
// (handler path is PDU codec only), AES-192/256 are the Blumenthal extension
// variant only, v2c community is plaintext.
package snmp

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 3416, net-snmp snmpget
protocol snmp {
  version "3416"
  bearer udp
  security community
  framing ber
  map get -> control.get
  map set -> control.set
}
`

// PDU tags (context-specific constructed).
const (
	GetRequest     = 0xa0
	GetNextRequest = 0xa1
	GetResponse    = 0xa2
	SetRequest     = 0xa3
	GetBulkRequest = 0xa5 // ErrorStatus=non-repeaters, ErrorIndex=max-repetitions
	InformRequest  = 0xa6
	TrapV2         = 0xa7 // SNMPv2-Trap-PDU
	Report         = 0xa8 // SNMPv3 Report-PDU
)

// Value tags.
const (
	TagInteger     = 0x02
	TagOctetString = 0x04
	TagNull        = 0x05
	TagOID         = 0x06
	TagSequence    = 0x30
	TagIPAddress   = 0x40
	TagCounter32   = 0x41
	TagGauge32     = 0x42
	TagTimeTicks   = 0x43
	TagCounter64   = 0x46
	// Exception values (context-specific primitive, empty content).
	TagNoSuchObject   = 0x80
	TagNoSuchInstance = 0x81
	TagEndOfMIBView   = 0x82
)

// VarBind is one OID/value pair. Value is int64, string, []byte, uint64 or
// nil (NULL); Tag records the wire tag (0 = infer from Value on encode).
type VarBind struct {
	OID   string // dotted, e.g. "1.3.6.1.2.1.1.1.0"
	Tag   byte
	Value any
}

// Message is one SNMPv2c message (Version 1 on the wire).
type Message struct {
	Version     int // 1 = v2c, 0 = v1
	Community   string
	PDUType     byte
	RequestID   int64
	ErrorStatus int64
	ErrorIndex  int64
	VarBinds    []VarBind
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: snmp: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// --- minimal BER ---

func berLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for n > 0 {
		tmp = append([]byte{byte(n)}, tmp...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(tmp))}, tmp...)
}

func berTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, berLength(len(content))...)
	return append(out, content...)
}

func berIntegerContent(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp []byte
	for x := v; ; {
		tmp = append([]byte{byte(x)}, tmp...)
		x >>= 8
		if (x == 0 && tmp[0]&0x80 == 0) || (x == -1 && tmp[0]&0x80 != 0) {
			break
		}
	}
	return tmp
}

func berUintContent(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp []byte
	for v > 0 {
		tmp = append([]byte{byte(v)}, tmp...)
		v >>= 8
	}
	if tmp[0]&0x80 != 0 {
		tmp = append([]byte{0}, tmp...)
	}
	return tmp
}

type berReader struct {
	b   []byte
	pos int
}

// readTLV returns tag and content bytes.
func (r *berReader) readTLV() (byte, []byte, error) {
	if r.pos+2 > len(r.b) {
		return 0, nil, malformed("truncated TLV header")
	}
	tag := r.b[r.pos]
	r.pos++
	lb := r.b[r.pos]
	r.pos++
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		n := int(lb & 0x7f)
		if n == 0 || n > 4 {
			return 0, nil, malformed("unsupported BER length form %#x", lb)
		}
		if r.pos+n > len(r.b) {
			return 0, nil, malformed("truncated BER length")
		}
		for i := 0; i < n; i++ {
			length = length<<8 | int(r.b[r.pos+i])
		}
		r.pos += n
	}
	if length < 0 || r.pos+length > len(r.b) {
		return 0, nil, malformed("BER length %d exceeds input", length)
	}
	content := r.b[r.pos : r.pos+length]
	r.pos += length
	return tag, content, nil
}

func parseInteger(content []byte) (int64, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, malformed("bad INTEGER length %d", len(content))
	}
	v := int64(int8(content[0]))
	for _, c := range content[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

func parseUint(content []byte) (uint64, error) {
	if len(content) == 0 || len(content) > 9 {
		return 0, malformed("bad unsigned length %d", len(content))
	}
	var v uint64
	for _, c := range content {
		v = v<<8 | uint64(c)
	}
	return v, nil
}

// EncodeOID encodes a dotted OID to BER content bytes.
func EncodeOID(oid string) ([]byte, error) {
	parts := strings.Split(oid, ".")
	if len(parts) < 2 {
		return nil, malformed("OID %q needs at least 2 arcs", oid)
	}
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, malformed("bad OID arc %q", p)
		}
		arcs[i] = n
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, malformed("bad OID prefix %d.%d", arcs[0], arcs[1])
	}
	// First subidentifier (40*arc0+arc1) is itself base-128 encoded, which
	// matters for arc0=2 with a large arc1 (e.g. 2.999).
	var out []byte
	for _, arc := range append([]uint64{arcs[0]*40 + arcs[1]}, arcs[2:]...) {
		if arc == 0 {
			out = append(out, 0)
			continue
		}
		var tmp []byte
		for arc > 0 {
			tmp = append([]byte{byte(arc & 0x7f)}, tmp...)
			arc >>= 7
		}
		for i := 0; i < len(tmp)-1; i++ {
			tmp[i] |= 0x80
		}
		out = append(out, tmp...)
	}
	return out, nil
}

// DecodeOID decodes BER OID content bytes to dotted form.
func DecodeOID(content []byte) (string, error) {
	if len(content) == 0 {
		return "", malformed("empty OID")
	}
	var subs []uint64
	var cur uint64
	inArc := false
	for _, c := range content {
		cur = cur<<7 | uint64(c&0x7f)
		inArc = true
		if c&0x80 == 0 {
			subs = append(subs, cur)
			cur, inArc = 0, false
		}
	}
	if inArc || len(subs) == 0 {
		return "", malformed("truncated OID arc")
	}
	var arcs []uint64
	switch first := subs[0]; {
	case first < 40:
		arcs = []uint64{0, first}
	case first < 80:
		arcs = []uint64{1, first - 40}
	default:
		arcs = []uint64{2, first - 80}
	}
	arcs = append(arcs, subs[1:]...)
	parts := make([]string, len(arcs))
	for i, a := range arcs {
		parts[i] = strconv.FormatUint(a, 10)
	}
	return strings.Join(parts, "."), nil
}

func encodeValue(vb VarBind) ([]byte, error) {
	tag := vb.Tag
	switch v := vb.Value.(type) {
	case nil:
		if tag != 0 {
			return berTLV(tag, nil), nil // NULL or exception value
		}
		return berTLV(TagNull, nil), nil
	case int:
		return berTLV(TagInteger, berIntegerContent(int64(v))), nil
	case int64:
		return berTLV(TagInteger, berIntegerContent(v)), nil
	case string:
		if tag == TagOID {
			content, err := EncodeOID(v)
			if err != nil {
				return nil, err
			}
			return berTLV(TagOID, content), nil
		}
		if tag == 0 {
			tag = TagOctetString
		}
		return berTLV(tag, []byte(v)), nil
	case []byte:
		if tag == 0 {
			tag = TagOctetString
		}
		return berTLV(tag, v), nil
	case uint32:
		if tag == 0 {
			tag = TagCounter32
		}
		return berTLV(tag, berUintContent(uint64(v))), nil
	case uint64:
		if tag == 0 {
			tag = TagCounter64
		}
		return berTLV(tag, berUintContent(v)), nil
	default:
		return nil, malformed("unsupported varbind value type %T", vb.Value)
	}
}

// encodePDU encodes one PDU (request-id, error fields, varbind list).
func encodePDU(pduType byte, requestID, errorStatus, errorIndex int64, vbs []VarBind) ([]byte, error) {
	var vbBytes []byte
	for _, vb := range vbs {
		oidContent, err := EncodeOID(vb.OID)
		if err != nil {
			return nil, err
		}
		val, err := encodeValue(vb)
		if err != nil {
			return nil, err
		}
		inner := append(berTLV(TagOID, oidContent), val...)
		vbBytes = append(vbBytes, berTLV(TagSequence, inner)...)
	}
	if pduType == 0 {
		pduType = GetRequest
	}
	content := berTLV(TagInteger, berIntegerContent(requestID))
	content = append(content, berTLV(TagInteger, berIntegerContent(errorStatus))...)
	content = append(content, berTLV(TagInteger, berIntegerContent(errorIndex))...)
	content = append(content, berTLV(TagSequence, vbBytes)...)
	return berTLV(pduType, content), nil
}

type pduFields struct {
	requestID, errorStatus, errorIndex int64
	varBinds                           []VarBind
}

func decodePDU(content []byte) (*pduFields, error) {
	pr := &berReader{b: content}
	f := &pduFields{}
	for _, dst := range []*int64{&f.requestID, &f.errorStatus, &f.errorIndex} {
		tag, c, err := pr.readTLV()
		if err != nil || tag != TagInteger {
			return nil, malformed("missing PDU INTEGER field")
		}
		if *dst, err = parseInteger(c); err != nil {
			return nil, err
		}
	}
	tag, vbList, err := pr.readTLV()
	if err != nil || tag != TagSequence {
		return nil, malformed("missing varbind list SEQUENCE")
	}
	vr := &berReader{b: vbList}
	for vr.pos < len(vr.b) {
		tag, vbContent, err := vr.readTLV()
		if err != nil || tag != TagSequence {
			return nil, malformed("varbind is not SEQUENCE")
		}
		br := &berReader{b: vbContent}
		tag, oidContent, err := br.readTLV()
		if err != nil || tag != TagOID {
			return nil, malformed("varbind missing OID")
		}
		oid, err := DecodeOID(oidContent)
		if err != nil {
			return nil, err
		}
		vtag, vcontent, err := br.readTLV()
		if err != nil {
			return nil, err
		}
		vb := VarBind{OID: oid, Tag: vtag}
		switch vtag {
		case TagInteger:
			v, err := parseInteger(vcontent)
			if err != nil {
				return nil, err
			}
			vb.Value = v
		case TagOctetString, TagIPAddress, TagOID:
			if vtag == TagOID {
				oidVal, err := DecodeOID(vcontent)
				if err != nil {
					return nil, err
				}
				vb.Value = oidVal
			} else {
				vb.Value = string(vcontent)
			}
		case TagNull, TagNoSuchObject, TagNoSuchInstance, TagEndOfMIBView:
			vb.Value = nil
		case TagCounter32, TagGauge32, TagTimeTicks, TagCounter64:
			v, err := parseUint(vcontent)
			if err != nil {
				return nil, err
			}
			vb.Value = v
		default:
			return nil, malformed("unsupported varbind value tag %#x", vtag)
		}
		f.varBinds = append(f.varBinds, vb)
	}
	return f, nil
}

// Encode encodes a message.
func Encode(m *Message) ([]byte, error) {
	if m == nil {
		return nil, malformed("nil message")
	}
	pdu, err := encodePDU(m.PDUType, m.RequestID, m.ErrorStatus, m.ErrorIndex, m.VarBinds)
	if err != nil {
		return nil, err
	}
	body := berTLV(TagInteger, berIntegerContent(int64(m.Version)))
	body = append(body, berTLV(TagOctetString, []byte(m.Community))...)
	body = append(body, pdu...)
	return berTLV(TagSequence, body), nil
}

// Decode parses a message.
func Decode(b []byte) (*Message, error) {
	r := &berReader{b: b}
	tag, content, err := r.readTLV()
	if err != nil {
		return nil, err
	}
	if tag != TagSequence {
		return nil, malformed("outer tag %#x is not SEQUENCE", tag)
	}
	if r.pos != len(b) {
		return nil, malformed("trailing bytes")
	}
	inner := &berReader{b: content}
	m := &Message{}
	tag, c, err := inner.readTLV()
	if err != nil || tag != TagInteger {
		return nil, malformed("missing version INTEGER")
	}
	ver, err := parseInteger(c)
	if err != nil {
		return nil, err
	}
	m.Version = int(ver)
	tag, c, err = inner.readTLV()
	if err != nil || tag != TagOctetString {
		return nil, malformed("missing community OCTET STRING")
	}
	m.Community = string(c)
	pduTag, pdu, err := inner.readTLV()
	if err != nil {
		return nil, err
	}
	switch pduTag {
	case GetRequest, GetNextRequest, GetResponse, SetRequest,
		GetBulkRequest, InformRequest, TrapV2, Report:
		m.PDUType = pduTag
	default:
		return nil, malformed("unsupported PDU tag %#x", pduTag)
	}
	f, err := decodePDU(pdu)
	if err != nil {
		return nil, err
	}
	m.RequestID, m.ErrorStatus, m.ErrorIndex, m.VarBinds =
		f.requestID, f.errorStatus, f.errorIndex, f.varBinds
	return m, nil
}

// MakeResponse builds a GetResponse for req with the given varbinds
// (nil varbinds echoes the request's, values as-is).
func MakeResponse(req *Message, vbs []VarBind) *Message {
	if vbs == nil {
		vbs = req.VarBinds
	}
	return &Message{Version: req.Version, Community: req.Community, PDUType: GetResponse,
		RequestID: req.RequestID, VarBinds: vbs}
}

// Options configures ServeUDPWithOptions.
type Options struct {
	// V3, if set, enables SNMPv3 USM handling for version-3 messages
	// (v1/v2c messages keep the community path).
	V3 *V3Engine
	// VACM, if set, is enforced on the v1/v2c path (security model
	// 1/2, security name = community, level noAuthNoPriv): denied
	// varbinds yield errorStatus noAccess (6) and the handler is not
	// called; denied traps are dropped. For v3 use V3Engine.VACM.
	VACM *VACM
}

// ServeUDP binds addr and answers Get/Set requests in a goroutine until the
// conn is closed. The handler receives control.get/control.set with
// Args = requested OIDs; Reply.Args, if present, are string values matched
// positionally to the varbinds. Nil handler echoes varbinds. Handler error
// yields error-status genErr (5).
func ServeUDP(addr string, h kernel.Handler) (*net.UDPConn, error) {
	return ServeUDPWithOptions(addr, h, nil)
}

// ServeUDPWithOptions is ServeUDP with SNMPv3 USM options.
func ServeUDPWithOptions(addr string, h kernel.Handler, opts *Options) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if out := processDatagramOpts(buf[:n], h, opts); out != nil {
				_, _ = conn.WriteToUDP(out, src)
			}
		}
	}()
	return conn, nil
}

// processDatagram maps one request datagram to GetResponse bytes, or nil.
func processDatagram(raw []byte, h kernel.Handler) []byte {
	return processDatagramOpts(raw, h, nil)
}

func processDatagramOpts(raw []byte, h kernel.Handler, opts *Options) []byte {
	if opts != nil && opts.V3 != nil && messageVersion(raw) == 3 {
		return opts.V3.processDatagram(raw, h)
	}
	req, err := Decode(raw)
	if err != nil || req.PDUType == GetResponse || req.PDUType == Report {
		return nil
	}
	resp := MakeResponse(req, nil)
	if opts != nil && opts.VACM != nil {
		model := 2
		if req.Version == 0 {
			model = 1
		}
		if denied := opts.VACM.deniedIndex(model, req.Community, LevelNoAuthNoPriv, "", req.PDUType, req.VarBinds); denied >= 0 {
			if req.PDUType == TrapV2 {
				return nil
			}
			resp.ErrorStatus = 6 // noAccess
			resp.ErrorIndex = int64(denied + 1)
			out, err := Encode(resp)
			if err != nil {
				return nil
			}
			return out
		}
	}
	if h != nil {
		op := "control.get"
		switch req.PDUType {
		case SetRequest:
			op = "control.set"
		case TrapV2:
			op = "control.trap"
		case InformRequest:
			op = "control.inform"
		}
		oids := make([]string, len(req.VarBinds))
		for i, vb := range req.VarBinds {
			oids[i] = vb.OID
		}
		reply, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "snmp", Kind: kernel.KindControl, Operation: op,
			Principal: req.Community, Args: oids,
			Metadata: map[string]string{"request_id": fmt.Sprint(req.RequestID)},
		})
		if err != nil {
			resp.ErrorStatus = 5 // genErr
		} else if reply != nil && len(reply.Args) > 0 && req.PDUType != TrapV2 {
			vbs := make([]VarBind, len(req.VarBinds))
			for i, vb := range req.VarBinds {
				vbs[i] = VarBind{OID: vb.OID, Value: nil}
				if i < len(reply.Args) {
					vbs[i].Value = reply.Args[i]
				}
			}
			resp.VarBinds = vbs
		}
	}
	if req.PDUType == TrapV2 {
		return nil // traps are unacknowledged
	}
	out, err := Encode(resp)
	if err != nil {
		return nil
	}
	return out
}

// messageVersion peeks at the version INTEGER, or -1 if unparseable.
func messageVersion(raw []byte) int {
	r := &berReader{b: raw}
	tag, content, err := r.readTLV()
	if err != nil || tag != TagSequence {
		return -1
	}
	inner := &berReader{b: content}
	tag, c, err := inner.readTLV()
	if err != nil || tag != TagInteger {
		return -1
	}
	v, err := parseInteger(c)
	if err != nil {
		return -1
	}
	return int(v)
}
