package mqtt

import (
	"encoding/binary"

	"github.com/oarkflow/sutra/kernel"
)

// MQTT 5 property identifiers used by this package.
const (
	propPayloadFormat    = 1
	propMessageExpiry    = 2
	propContentType      = 3
	propResponseTopic    = 8
	propCorrelationData  = 9
	propSubscriptionID   = 11
	propSessionExpiry    = 17
	propAssignedClientID = 18
	propServerKeepAlive  = 19
	propAuthMethod       = 21
	propAuthData         = 22
	propRequestProblem   = 23
	propWillDelay        = 24
	propRequestResponse  = 25
	propResponseInfo     = 26
	propServerReference  = 28
	propReasonString     = 31
	propReceiveMaximum   = 33
	propTopicAliasMax    = 34
	propTopicAlias       = 35
	propMaximumQoS       = 36
	propRetainAvailable  = 37
	propUserProperty     = 38
	propMaximumPacket    = 39
	propWildcardAvail    = 40
	propSubIDAvail       = 41
	propSharedSubAvail   = 42
)

type userProp struct{ key, value string }

// props is a parsed MQTT 5 property set. Pointer fields distinguish
// "absent" from a zero value where that matters.
type props struct {
	ids             []byte
	payloadFormat   *byte
	messageExpiry   *uint32
	contentType     string
	hasContentType  bool
	responseTopic   string
	hasResponse     bool
	correlation     []byte
	subscriptionIDs []uint32
	sessionExpiry   *uint32
	assignedID      string
	serverKeepAlive *uint16
	authMethod      string
	authData        []byte
	requestProblem  *byte
	willDelay       *uint32
	requestResponse *byte
	responseInfo    string
	serverReference string
	reasonString    string
	receiveMaximum  *uint16
	topicAliasMax   *uint16
	topicAlias      *uint16
	maximumQoS      *byte
	retainAvailable *byte
	user            []userProp
	maximumPacket   *uint32
	wildcardAvail   *byte
	subIDAvail      *byte
	sharedAvail     *byte
}

func (p *props) userMap() map[string]string {
	if len(p.user) == 0 {
		return nil
	}
	m := make(map[string]string, len(p.user))
	for _, u := range p.user {
		m[u.key] = u.value
	}
	return m
}

// checkAllowed rejects properties that are not valid in a given packet.
func (p *props) checkAllowed(allowed ...byte) error {
	set := make(map[byte]bool, len(allowed))
	for _, a := range allowed {
		set[a] = true
	}
	for _, id := range p.ids {
		if !set[id] {
			return kernel.ErrMalformed
		}
	}
	return nil
}

func encodeVarint(n uint32) []byte {
	var out []byte
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		out = append(out, d)
		if n == 0 {
			return out
		}
	}
}

func (r *reader) varint() uint32 {
	var v uint32
	mult := uint32(1)
	for i := 0; i < 4; i++ {
		b := r.u8()
		if r.err != nil {
			return 0
		}
		v += uint32(b&0x7F) * mult
		if b&0x80 == 0 {
			return v
		}
		mult *= 128
	}
	r.err = kernel.ErrMalformed
	return 0
}

func (r *reader) u32() uint32 {
	if r.pos+4 > len(r.b) {
		r.err = kernel.ErrMalformed
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.pos:])
	r.pos += 4
	return v
}

// parseProps reads a length-prefixed MQTT 5 property block from rd.
func parseProps(rd *reader) (*props, error) {
	p := &props{}
	length := int(rd.varint())
	if rd.err != nil || rd.pos+length > len(rd.b) {
		return nil, kernel.ErrMalformed
	}
	end := rd.pos + length
	seen := map[byte]bool{}
	for rd.pos < end {
		id := rd.varint()
		if rd.err != nil || id > 255 {
			return nil, kernel.ErrMalformed
		}
		bid := byte(id)
		if bid != propUserProperty && bid != propSubscriptionID {
			if seen[bid] {
				return nil, kernel.ErrMalformed // duplicate singleton property
			}
			seen[bid] = true
		}
		p.ids = append(p.ids, bid)
		switch bid {
		case propPayloadFormat, propRequestProblem, propRequestResponse,
			propMaximumQoS, propRetainAvailable, propWildcardAvail,
			propSubIDAvail, propSharedSubAvail:
			v := rd.u8()
			switch bid {
			case propPayloadFormat:
				p.payloadFormat = &v
			case propRequestProblem:
				p.requestProblem = &v
			case propRequestResponse:
				p.requestResponse = &v
			case propMaximumQoS:
				p.maximumQoS = &v
			case propRetainAvailable:
				p.retainAvailable = &v
			case propWildcardAvail:
				p.wildcardAvail = &v
			case propSubIDAvail:
				p.subIDAvail = &v
			case propSharedSubAvail:
				p.sharedAvail = &v
			}
		case propMessageExpiry, propSessionExpiry, propWillDelay, propMaximumPacket:
			v := rd.u32()
			switch bid {
			case propMessageExpiry:
				p.messageExpiry = &v
			case propSessionExpiry:
				p.sessionExpiry = &v
			case propWillDelay:
				p.willDelay = &v
			case propMaximumPacket:
				p.maximumPacket = &v
			}
		case propServerKeepAlive, propReceiveMaximum, propTopicAliasMax, propTopicAlias:
			v := rd.u16()
			switch bid {
			case propServerKeepAlive:
				p.serverKeepAlive = &v
			case propReceiveMaximum:
				p.receiveMaximum = &v
			case propTopicAliasMax:
				p.topicAliasMax = &v
			case propTopicAlias:
				p.topicAlias = &v
			}
		case propContentType, propResponseTopic, propAssignedClientID,
			propAuthMethod, propResponseInfo, propServerReference, propReasonString:
			s := rd.str()
			switch bid {
			case propContentType:
				p.contentType, p.hasContentType = s, true
			case propResponseTopic:
				p.responseTopic, p.hasResponse = s, true
			case propAssignedClientID:
				p.assignedID = s
			case propAuthMethod:
				p.authMethod = s
			case propResponseInfo:
				p.responseInfo = s
			case propServerReference:
				p.serverReference = s
			case propReasonString:
				p.reasonString = s
			}
		case propCorrelationData, propAuthData:
			v := rd.bytes()
			if bid == propCorrelationData {
				p.correlation = v
			} else {
				p.authData = v
			}
		case propSubscriptionID:
			p.subscriptionIDs = append(p.subscriptionIDs, rd.varint())
		case propUserProperty:
			k := rd.str()
			v := rd.str()
			p.user = append(p.user, userProp{k, v})
		default:
			return nil, kernel.ErrMalformed // unknown property identifier
		}
		if rd.err != nil {
			return nil, kernel.ErrMalformed
		}
	}
	if rd.pos != end {
		return nil, kernel.ErrMalformed
	}
	return p, nil
}

// propWriter builds an MQTT 5 property block.
type propWriter struct{ b []byte }

func (w *propWriter) byteProp(id, v byte) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	w.b = append(w.b, v)
}
func (w *propWriter) u16Prop(id byte, v uint16) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	w.b = append(w.b, byte(v>>8), byte(v))
}
func (w *propWriter) u32Prop(id byte, v uint32) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	w.b = append(w.b, tmp[:]...)
}
func (w *propWriter) strProp(id byte, s string) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	w.b = append(w.b, encodeStr(s)...)
}
func (w *propWriter) binProp(id byte, v []byte) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	w.b = append(w.b, encodeStr(string(v))...)
}
func (w *propWriter) varintProp(id byte, v uint32) {
	w.b = append(w.b, encodeVarint(uint32(id))...)
	w.b = append(w.b, encodeVarint(v)...)
}
func (w *propWriter) userProp(k, v string) {
	w.b = append(w.b, encodeVarint(propUserProperty)...)
	w.b = append(w.b, encodeStr(k)...)
	w.b = append(w.b, encodeStr(v)...)
}
func (w *propWriter) userProps(ups []userProp) {
	for _, u := range ups {
		w.userProp(u.key, u.value)
	}
}

// bytes returns the length-prefixed property block.
func (w *propWriter) bytes() []byte {
	return append(encodeVarint(uint32(len(w.b))), w.b...)
}
