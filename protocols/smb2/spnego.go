package smb2

import (
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// SPNEGO (RFC 4178) token wrapping subset: parse NegTokenInit and
// NegTokenResp, extract the embedded mechanism token, and build
// NegTokenResp replies. Both NTLMSSP (OID 1.3.6.1.4.1.311.2.2.10)
// and Kerberos (kerberos.go) mechTokens are processed by the
// server. mechListMIC is parsed-positionally and ignored (not
// verified — NTLM MIC/EPA verification is in epa.go).

// Mechanism OIDs.
const (
	OIDSPNEGO    = "1.3.6.1.5.5.2"
	OIDNTLMSSP   = "1.3.6.1.4.1.311.2.2.10"
	OIDKerberos5 = "1.2.840.113554.1.2.2"
)

// SPNEGONegState values (RFC 4178 NegTokenResp negState).
const (
	SPNEGOAcceptCompleted  = 0
	SPNEGOAcceptIncomplete = 1
	SPNEGOReject           = 2
	SPNEGORequestMIC       = 3
)

// SPNEGOToken is a parsed NegTokenInit or NegTokenResp.
type SPNEGOToken struct {
	IsInit      bool     // true: NegTokenInit, false: NegTokenResp
	MechTypes   []string // NegTokenInit mechTypes OIDs
	MechOID     string   // NegTokenResp supportedMech
	NegState    int      // NegTokenResp negState, -1 if absent
	MechToken   []byte   // NegTokenInit mechToken / NegTokenResp responseToken
	HasMechList bool
}

// --- minimal DER reader (definite lengths, single-byte tags) ---

type derReader struct {
	b   []byte
	pos int
}

func (r *derReader) read() (tag byte, content []byte, err error) {
	if r.pos+2 > len(r.b) {
		return 0, nil, fmt.Errorf("%w: truncated DER", kernel.ErrMalformed)
	}
	tag = r.b[r.pos]
	r.pos++
	lb := r.b[r.pos]
	r.pos++
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		n := int(lb & 0x7f)
		if n == 0 || n > 3 || r.pos+n > len(r.b) {
			return 0, nil, fmt.Errorf("%w: bad DER length", kernel.ErrMalformed)
		}
		for i := 0; i < n; i++ {
			length = length<<8 | int(r.b[r.pos+i])
		}
		r.pos += n
	}
	if length < 0 || r.pos+length > len(r.b) {
		return 0, nil, fmt.Errorf("%w: DER length exceeds input", kernel.ErrMalformed)
	}
	content = r.b[r.pos : r.pos+length]
	r.pos += length
	return tag, content, nil
}

func decodeOID(content []byte) (string, error) {
	if len(content) == 0 {
		return "", fmt.Errorf("%w: empty OID", kernel.ErrMalformed)
	}
	oid := fmt.Sprintf("%d.%d", content[0]/40, content[0]%40)
	var arc uint64
	inArc := false
	for _, c := range content[1:] {
		arc = arc<<7 | uint64(c&0x7f)
		inArc = true
		if c&0x80 == 0 {
			oid += fmt.Sprintf(".%d", arc)
			arc, inArc = 0, false
		}
	}
	if inArc {
		return "", fmt.Errorf("%w: truncated OID arc", kernel.ErrMalformed)
	}
	return oid, nil
}

func encodeOID(oid string) ([]byte, error) {
	var arcs []uint64
	var cur uint64
	has := false
	for _, ch := range oid + "." {
		if ch == '.' {
			if !has {
				return nil, fmt.Errorf("%w: bad OID %q", kernel.ErrMalformed, oid)
			}
			arcs = append(arcs, cur)
			cur, has = 0, false
			continue
		}
		if ch < '0' || ch > '9' {
			return nil, fmt.Errorf("%w: bad OID %q", kernel.ErrMalformed, oid)
		}
		cur = cur*10 + uint64(ch-'0')
		has = true
	}
	if len(arcs) < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, fmt.Errorf("%w: bad OID %q", kernel.ErrMalformed, oid)
	}
	out := []byte{byte(arcs[0]*40 + arcs[1])}
	for _, arc := range arcs[2:] {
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

func derTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// ParseSPNEGO parses a NegTokenInit ([APPLICATION 0] with the SPNEGO
// OID) or a bare NegTokenResp ([1] SEQUENCE). It returns an error for
// anything else, including a raw NTLMSSP token.
func ParseSPNEGO(b []byte) (*SPNEGOToken, error) {
	r := &derReader{b: b}
	tag, content, err := r.read()
	if err != nil {
		return nil, err
	}
	switch tag {
	case 0x60: // [APPLICATION 0] InitialContextToken
		inner := &derReader{b: content}
		t, oidContent, err := inner.read()
		if err != nil || t != 0x06 {
			return nil, fmt.Errorf("%w: SPNEGO token missing mechanism OID", kernel.ErrMalformed)
		}
		oid, err := decodeOID(oidContent)
		if err != nil {
			return nil, err
		}
		if oid != OIDSPNEGO {
			return nil, fmt.Errorf("%w: not a SPNEGO token (OID %s)", kernel.ErrMalformed, oid)
		}
		// Next: [0] NegTokenInit SEQUENCE.
		t, seq, err := inner.read()
		if err != nil || t != 0xa0 {
			return nil, fmt.Errorf("%w: SPNEGO token missing NegTokenInit", kernel.ErrMalformed)
		}
		tok := &SPNEGOToken{IsInit: true, NegState: -1}
		if err := parseNegTokenInit(seq, tok); err != nil {
			return nil, err
		}
		return tok, nil
	case 0xa1: // [1] NegTokenResp
		tok := &SPNEGOToken{IsInit: false, NegState: -1}
		if err := parseNegTokenResp(content, tok); err != nil {
			return nil, err
		}
		return tok, nil
	}
	return nil, fmt.Errorf("%w: not a SPNEGO token (tag %#x)", kernel.ErrMalformed, tag)
}

func parseNegTokenInit(seq []byte, tok *SPNEGOToken) error {
	r := &derReader{b: seq}
	t, content, err := r.read()
	if err != nil || t != 0x30 {
		return fmt.Errorf("%w: NegTokenInit is not a SEQUENCE", kernel.ErrMalformed)
	}
	fields := &derReader{b: content}
	for fields.pos < len(fields.b) {
		t, c, err := fields.read()
		if err != nil {
			return err
		}
		switch t {
		case 0xa0: // [0] mechTypes SEQUENCE OF OID
			tok.HasMechList = true
			list := &derReader{b: c}
			lt, listContent, err := list.read()
			if err != nil || lt != 0x30 {
				return fmt.Errorf("%w: mechTypes is not a SEQUENCE", kernel.ErrMalformed)
			}
			oids := &derReader{b: listContent}
			for oids.pos < len(oids.b) {
				ot, oc, err := oids.read()
				if err != nil || ot != 0x06 {
					return fmt.Errorf("%w: mechTypes entry is not an OID", kernel.ErrMalformed)
				}
				oid, err := decodeOID(oc)
				if err != nil {
					return err
				}
				tok.MechTypes = append(tok.MechTypes, oid)
			}
		case 0xa2: // [2] mechToken OCTET STRING
			token, err := unwrapOctetString(c)
			if err != nil {
				return err
			}
			tok.MechToken = token
		case 0xa1, 0xa3: // reqFlags, mechListMIC: skipped, not verified
		default:
			return fmt.Errorf("%w: unknown NegTokenInit field %#x", kernel.ErrMalformed, t)
		}
	}
	return nil
}

func parseNegTokenResp(seq []byte, tok *SPNEGOToken) error {
	r := &derReader{b: seq}
	t, content, err := r.read()
	if err != nil || t != 0x30 {
		return fmt.Errorf("%w: NegTokenResp is not a SEQUENCE", kernel.ErrMalformed)
	}
	fields := &derReader{b: content}
	for fields.pos < len(fields.b) {
		t, c, err := fields.read()
		if err != nil {
			return err
		}
		switch t {
		case 0xa0: // [0] negState ENUMERATED
			inner := &derReader{b: c}
			et, ec, err := inner.read()
			if err != nil || et != 0x0a || len(ec) == 0 {
				return fmt.Errorf("%w: bad negState", kernel.ErrMalformed)
			}
			state := 0
			for _, x := range ec {
				state = state<<8 | int(x)
			}
			tok.NegState = state
		case 0xa1: // [1] supportedMech OID
			inner := &derReader{b: c}
			ot, oc, err := inner.read()
			if err != nil || ot != 0x06 {
				return fmt.Errorf("%w: bad supportedMech", kernel.ErrMalformed)
			}
			oid, err := decodeOID(oc)
			if err != nil {
				return err
			}
			tok.MechOID = oid
		case 0xa2: // [2] responseToken OCTET STRING
			token, err := unwrapOctetString(c)
			if err != nil {
				return err
			}
			tok.MechToken = token
		case 0xa3: // mechListMIC: skipped
		default:
			return fmt.Errorf("%w: unknown NegTokenResp field %#x", kernel.ErrMalformed, t)
		}
	}
	return nil
}

func unwrapOctetString(c []byte) ([]byte, error) {
	inner := &derReader{b: c}
	t, content, err := inner.read()
	if err != nil || t != 0x04 {
		return nil, fmt.Errorf("%w: expected OCTET STRING", kernel.ErrMalformed)
	}
	return append([]byte(nil), content...), nil
}

// BuildSPNEGONegTokenInit wraps mechToken (may be nil for a
// mechTypes-only initial token) in a NegTokenInit offering mechTypes.
func BuildSPNEGONegTokenInit(mechTypes []string, mechToken []byte) ([]byte, error) {
	var list []byte
	for _, oid := range mechTypes {
		enc, err := encodeOID(oid)
		if err != nil {
			return nil, err
		}
		list = append(list, derTLV(0x06, enc)...)
	}
	fields := derTLV(0xa0, derTLV(0x30, list))
	if mechToken != nil {
		fields = append(fields, derTLV(0xa2, derTLV(0x04, mechToken))...)
	}
	spnegoOID, _ := encodeOID(OIDSPNEGO)
	body := derTLV(0x06, spnegoOID)
	body = append(body, derTLV(0xa0, derTLV(0x30, fields))...)
	return derTLV(0x60, body), nil
}

// BuildSPNEGONegTokenResp builds a NegTokenResp with the given state,
// supported mechanism OID (may be ""), and response token (may be nil).
func BuildSPNEGONegTokenResp(negState int, mechOID string, responseToken []byte) ([]byte, error) {
	fields := derTLV(0xa0, derTLV(0x0a, []byte{byte(negState)}))
	if mechOID != "" {
		enc, err := encodeOID(mechOID)
		if err != nil {
			return nil, err
		}
		fields = append(fields, derTLV(0xa1, derTLV(0x06, enc))...)
	}
	if responseToken != nil {
		fields = append(fields, derTLV(0xa2, derTLV(0x04, responseToken))...)
	}
	return derTLV(0xa1, derTLV(0x30, fields)), nil
}

// ExtractNTLMSSP returns the NTLMSSP token carried by a security
// buffer: the buffer itself if raw, or the SPNEGO mechToken /
// responseToken if wrapped. ok is false if neither shape is present.
func ExtractNTLMSSP(securityBuffer []byte) ([]byte, bool) {
	if FindNTLMSSP(securityBuffer) == 0 {
		return securityBuffer, true
	}
	if tok, err := ParseSPNEGO(securityBuffer); err == nil && len(tok.MechToken) > 0 {
		if FindNTLMSSP(tok.MechToken) >= 0 {
			return tok.MechToken, true
		}
	}
	// Legacy fallback: embedded signature search (some clients wrap
	// non-canonically). Verification, when enabled, still applies to
	// the extracted token, so this does not weaken authentication.
	if off := FindNTLMSSP(securityBuffer); off > 0 {
		return securityBuffer[off:], true
	}
	return nil, false
}
