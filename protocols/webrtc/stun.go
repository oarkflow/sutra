// Package webrtc implements a WebRTC subset from scratch: STUN
// (RFC 8489), an ICE agent (RFC 8445: host/srflx gathering, checks
// with role-conflict resolution, regular/aggressive nomination,
// trickle, peer-reflexive learning, RFC 7675 consent freshness),
// SDP offer/answer (RFC 8866 subset), DTLS handshake integration via
// the protocols/dtls sibling package, an SCTP association (RFC 4960:
// INIT/COOKIE handshake, DATA/SACK, fragmentation, ordered/unordered
// delivery, retransmission, stream reset) with DCEP data channels
// (RFC 8832), SRTP/SRTCP media protection (RFC 3711 AES-CM +
// HMAC-SHA1, ROC estimation, replay window; transforms via
// protocols/rtp), a PeerConnection API tying it together, and
// JSON signaling helpers (in-memory + WebSocket client).
//
// DTLS-SRTP is RFC 5764: ECDSA certificate in both roles, SDP
// fingerprint pinned against the presented certificate, use_srtp
// negotiation (SRTP_AES128_CM_HMAC_SHA1_80 only), SRTP keys from the
// RFC 5705 exporter (see dtls_srtp.go).
//
// Honest limits: browser/pion interop is still unproven — no such
// oracle has been run — notably because SCTP packets are
// length-framed over the dtls stream Conn rather than mapped
// one-per-record (RFC 8831), which a browser peer would not accept.
// No TURN, TCP/mDNS
// candidates, ICE restart, renegotiation, simulcast, SCTP congestion
// control, or partial reliability. Tests run over an in-memory
// PacketConn because the development sandbox blocks UDP loopback
// delivery; a UDP loopback test is included and skips there.
package webrtc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
)

const Definition = `protocol webrtc {
  version "1" tier "C" oracle "pion/webrtc (not run)"
  bearer udp
  security dtls_srtp_fingerprint
  framing stun { type: u16be, length: u16be, magic: 0x2112A442, transaction: bytes(12) }
  session { new -- Offer --> have_local_offer -- Answer --> stable }
  map DataChannel -> sctp.data(ppid, payload)
  compliance { message_integrity: hmac_sha1, fingerprint: crc32, ice: rfc8445_subset, unknown_fields: ignore }
}`

const stunMagic = 0x2112A442

// STUN message types.
const (
	BindingRequest    = 0x0001
	BindingIndication = 0x0011
	BindingSuccess    = 0x0101
	BindingError      = 0x0111
)

// STUN attribute types.
const (
	AttrMappedAddress    = 0x0001
	AttrUsername         = 0x0006
	AttrMessageIntegrity = 0x0008
	AttrErrorCode        = 0x0009
	AttrXORMappedAddress = 0x0020
	AttrPriority         = 0x0024
	AttrUseCandidate     = 0x0025
	AttrFingerprint      = 0x8028
	AttrICEControlled    = 0x8029
	AttrICEControlling   = 0x802A
	AttrSoftware         = 0x8022
)

// Attribute is one STUN TLV.
type Attribute struct {
	Type  uint16
	Value []byte
}

// Message is a STUN message.
type Message struct {
	Type          uint16
	TransactionID [12]byte
	Attributes    []Attribute
}

// NewBindingRequest creates a binding request with random transaction ID.
func NewBindingRequest() (*Message, error) {
	m := &Message{Type: BindingRequest}
	if _, err := rand.Read(m.TransactionID[:]); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Message) Add(typ uint16, value []byte) {
	m.Attributes = append(m.Attributes, Attribute{typ, append([]byte{}, value...)})
}
func (m *Message) AddString(typ uint16, s string) { m.Add(typ, []byte(s)) }
func (m *Message) AddUint32(typ uint16, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	m.Add(typ, b[:])
}
func (m *Message) AddUint64(typ uint16, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	m.Add(typ, b[:])
}

// Get returns the first attribute of the given type.
func (m *Message) Get(typ uint16) ([]byte, bool) {
	for _, a := range m.Attributes {
		if a.Type == typ {
			return a.Value, true
		}
	}
	return nil, false
}

func attrEncodedLen(v []byte) int { return 4 + (len(v)+3)/4*4 }

func (m *Message) encodeAttrs(attrs []Attribute, totalLen int) []byte {
	out := make([]byte, 20, 20+totalLen)
	binary.BigEndian.PutUint16(out[0:], m.Type)
	binary.BigEndian.PutUint16(out[2:], uint16(totalLen))
	binary.BigEndian.PutUint32(out[4:], stunMagic)
	copy(out[8:], m.TransactionID[:])
	for _, a := range attrs {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:], a.Type)
		binary.BigEndian.PutUint16(hdr[2:], uint16(len(a.Value)))
		out = append(out, hdr[:]...)
		out = append(out, a.Value...)
		for pad := (4 - len(a.Value)%4) % 4; pad > 0; pad-- {
			out = append(out, 0)
		}
	}
	return out
}

func (m *Message) plainAttrs() []Attribute {
	var attrs []Attribute
	for _, a := range m.Attributes {
		if a.Type != AttrMessageIntegrity && a.Type != AttrFingerprint {
			attrs = append(attrs, a)
		}
	}
	return attrs
}

// Encode serializes without MESSAGE-INTEGRITY/FINGERPRINT.
func (m *Message) Encode() []byte {
	attrs := m.plainAttrs()
	total := 0
	for _, a := range attrs {
		total += attrEncodedLen(a.Value)
	}
	return m.encodeAttrs(attrs, total)
}

// EncodeSigned serializes with MESSAGE-INTEGRITY (HMAC-SHA1 keyed by
// password, RFC 8489 short-term credentials) and FINGERPRINT (CRC32),
// in that order at the end, replacing any existing ones.
func (m *Message) EncodeSigned(password string) []byte {
	attrs := m.plainAttrs()
	total := 0
	for _, a := range attrs {
		total += attrEncodedLen(a.Value)
	}
	// Length field for integrity computation includes the MI attribute
	// (24 bytes) but not FINGERPRINT (RFC 8489 §14.5).
	partial := m.encodeAttrs(attrs, total+24)
	mac := hmac.New(sha1.New, []byte(password))
	mac.Write(partial)
	attrs = append(attrs, Attribute{AttrMessageIntegrity, mac.Sum(nil)})
	total += 24
	// Fingerprint CRC is over the message with final length (incl. FP).
	withFP := m.encodeAttrs(attrs, total+8)
	fp := crc32.ChecksumIEEE(withFP) ^ 0x5354554e
	var fpb [4]byte
	binary.BigEndian.PutUint32(fpb[:], fp)
	attrs = append(attrs, Attribute{AttrFingerprint, fpb[:]})
	return m.encodeAttrs(attrs, total+8)
}

var ErrNotSTUN = errors.New("webrtc: not a STUN message")

// IsSTUN reports whether a datagram looks like STUN (for demultiplexing
// STUN/DTLS/RTP on one socket, RFC 7983 subset).
func IsSTUN(b []byte) bool {
	return len(b) >= 20 && b[0]&0xC0 == 0 &&
		binary.BigEndian.Uint32(b[4:]) == stunMagic
}

// ParseMessage decodes a STUN message. Unknown attributes are kept.
func ParseMessage(b []byte) (*Message, error) {
	if !IsSTUN(b) {
		return nil, ErrNotSTUN
	}
	length := int(binary.BigEndian.Uint16(b[2:]))
	if length%4 != 0 || 20+length > len(b) {
		return nil, fmt.Errorf("webrtc: bad STUN length %d", length)
	}
	m := &Message{Type: binary.BigEndian.Uint16(b[0:])}
	copy(m.TransactionID[:], b[8:20])
	rest := b[20 : 20+length]
	for len(rest) >= 4 {
		typ := binary.BigEndian.Uint16(rest[0:])
		alen := int(binary.BigEndian.Uint16(rest[2:]))
		if 4+alen > len(rest) {
			return nil, fmt.Errorf("webrtc: truncated STUN attribute")
		}
		m.Attributes = append(m.Attributes, Attribute{typ, append([]byte{}, rest[4:4+alen]...)})
		rest = rest[4+(alen+3)/4*4:]
	}
	return m, nil
}

// Verify checks MESSAGE-INTEGRITY against password and FINGERPRINT if
// present, over the raw encoded message.
func Verify(raw []byte, password string) error {
	m, err := ParseMessage(raw)
	if err != nil {
		return err
	}
	// Walk raw attributes to find offsets.
	off := 20
	length := int(binary.BigEndian.Uint16(raw[2:]))
	end := 20 + length
	verifiedMI := false
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(raw[off:])
		alen := int(binary.BigEndian.Uint16(raw[off+2:]))
		switch typ {
		case AttrMessageIntegrity:
			if alen != 20 {
				return errors.New("webrtc: bad MESSAGE-INTEGRITY length")
			}
			// Recompute with length adjusted to include MI only.
			head := append([]byte{}, raw[:off]...)
			binary.BigEndian.PutUint16(head[2:], uint16(off-20+24))
			mac := hmac.New(sha1.New, []byte(password))
			mac.Write(head)
			if !hmac.Equal(mac.Sum(nil), raw[off+4:off+24]) {
				return errors.New("webrtc: MESSAGE-INTEGRITY mismatch")
			}
			verifiedMI = true
		case AttrFingerprint:
			if alen != 4 {
				return errors.New("webrtc: bad FINGERPRINT length")
			}
			want := crc32.ChecksumIEEE(raw[:off]) ^ 0x5354554e
			if binary.BigEndian.Uint32(raw[off+4:]) != want {
				return errors.New("webrtc: FINGERPRINT mismatch")
			}
		}
		off += 4 + (alen+3)/4*4
	}
	_ = m
	if password != "" && !verifiedMI {
		return errors.New("webrtc: MESSAGE-INTEGRITY missing")
	}
	return nil
}

// EncodeXORMappedAddress builds an XOR-MAPPED-ADDRESS value.
func EncodeXORMappedAddress(txn [12]byte, ip net.IP, port int) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		out := make([]byte, 8)
		out[1] = 0x01
		binary.BigEndian.PutUint16(out[2:], uint16(port)^(stunMagic>>16))
		binary.BigEndian.PutUint32(out[4:], binary.BigEndian.Uint32(ip4)^stunMagic)
		return out
	}
	ip16 := ip.To16()
	out := make([]byte, 20)
	out[1] = 0x02
	binary.BigEndian.PutUint16(out[2:], uint16(port)^(stunMagic>>16))
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:], stunMagic)
	copy(mask[4:], txn[:])
	for i := 0; i < 16; i++ {
		out[4+i] = ip16[i] ^ mask[i]
	}
	return out
}

// DecodeXORMappedAddress parses an XOR-MAPPED-ADDRESS value.
func (m *Message) XORMappedAddress() (net.IP, int, error) {
	v, ok := m.Get(AttrXORMappedAddress)
	if !ok || len(v) < 8 {
		return nil, 0, errors.New("webrtc: no XOR-MAPPED-ADDRESS")
	}
	port := int(binary.BigEndian.Uint16(v[2:]) ^ (stunMagic >> 16))
	switch v[1] {
	case 0x01:
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(v[4:])^stunMagic)
		return ip, port, nil
	case 0x02:
		if len(v) < 20 {
			return nil, 0, errors.New("webrtc: short IPv6 XOR-MAPPED-ADDRESS")
		}
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:], stunMagic)
		copy(mask[4:], m.TransactionID[:])
		ip := make(net.IP, 16)
		for i := 0; i < 16; i++ {
			ip[i] = v[4+i] ^ mask[i]
		}
		return ip, port, nil
	}
	return nil, 0, fmt.Errorf("webrtc: unknown address family %d", v[1])
}

// BuildBindingSuccess builds a success response to req carrying the
// requester's observed address, signed with password (in ICE: the
// responder's own password, same key the request used).
func BuildBindingSuccess(req *Message, observedIP net.IP, observedPort int, password string) []byte {
	resp := &Message{Type: BindingSuccess, TransactionID: req.TransactionID}
	resp.Add(AttrXORMappedAddress, EncodeXORMappedAddress(req.TransactionID, observedIP, observedPort))
	if password != "" {
		return resp.EncodeSigned(password)
	}
	return resp.Encode()
}

// BuildBindingError builds an error response (e.g. 487 Role Conflict).
func BuildBindingError(req *Message, code int, reason, password string) []byte {
	resp := &Message{Type: BindingError, TransactionID: req.TransactionID}
	v := make([]byte, 4+len(reason))
	v[2] = byte(code / 100)
	v[3] = byte(code % 100)
	copy(v[4:], reason)
	resp.Add(AttrErrorCode, v)
	if password != "" {
		return resp.EncodeSigned(password)
	}
	return resp.Encode()
}
