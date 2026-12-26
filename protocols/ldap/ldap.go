// Package ldap is an LDAP (RFC 4511) subset with its own minimal BER codec
// (no other protocol package is imported): Bind (simple + SASL PLAIN),
// Search (presence/equality/substring/>=/<=/approx/and/or/not filters),
// Add/Modify/Delete/ModifyDN/Abandon over an in-memory Directory
// (directory.go), StartTLS extended op, Unbind, and a TCP server.
// Controls, paged results, persistent search and referrals live in
// ldap_ext.go; the RFC 4515 filter-string parser/formatter and
// ModifyDN/Abandon helpers in ldap_v4.go. Honest limits:
// no compare, SASL mechanisms other than PLAIN are refused,
// no schema/ACL enforcement.
package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 4511, ldapsearch/OpenLDAP clients
protocol ldap {
  version "4511"
  bearer tcp
  security none
  framing ber
  map bind -> directory.bind
  map search -> directory.search
}
`

// Application tags.
const (
	TagBindRequest           = 0x60
	TagBindResponse          = 0x61
	TagUnbindRequest         = 0x42
	TagSearchRequest         = 0x63
	TagSearchResultEntry     = 0x64
	TagSearchResultDone      = 0x65
	TagModifyRequest         = 0x66
	TagModifyResponse        = 0x67
	TagAddRequest            = 0x68
	TagAddResponse           = 0x69
	TagDeleteRequest         = 0x4a
	TagDeleteResponse        = 0x6b
	TagExtendedRequest       = 0x77
	TagExtendedResponse      = 0x78
	TagSearchResultReference = 0x73 // [APPLICATION 19]
	TagAbandonRequest        = 0x50 // [APPLICATION 16]
	TagModifyDNRequest       = 0x6c // [APPLICATION 12]
	TagModifyDNResponse      = 0x6d // [APPLICATION 13]
)

// OIDStartTLS is the StartTLS extended operation (RFC 4511 §4.14).
const OIDStartTLS = "1.3.6.1.4.1.1466.20037"

// Modify operations.
const (
	ModifyAdd     = 0
	ModifyDelete  = 1
	ModifyReplace = 2
)

// Result codes.
const (
	ResultSuccess                      = 0
	ResultOperationsError              = 1
	ResultProtocolError                = 2
	ResultSizeLimitExceeded            = 4
	ResultReferral                     = 10
	ResultUnavailableCriticalExtension = 12
	ResultAuthMethodNotSupported       = 7
	ResultStrongAuthRequired           = 8
	ResultNoSuchAttribute              = 16
	ResultAttributeOrValueExists       = 20
	ResultNoSuchObject                 = 32
	ResultInvalidDNSyntax              = 34
	ResultInvalidCredentials           = 49
	ResultInsufficientAccess           = 50
	ResultUnwillingToPerform           = 53
	ResultNotAllowedOnNonLeaf          = 66
	ResultEntryAlreadyExists           = 68
)

// Filter tags.
const (
	FilterAnd            = 0xa0
	FilterOr             = 0xa1
	FilterNot            = 0xa2
	FilterEquality       = 0xa3
	FilterSubstrings     = 0xa4
	FilterGreaterOrEqual = 0xa5
	FilterLessOrEqual    = 0xa6
	FilterPresent        = 0x87
	FilterApprox         = 0xa8
	FilterExtensible     = 0xa9
)

// Filter is a parsed search filter node. For presence, Attribute is set;
// for equality, Attribute+Value; for and/or/not, Children.
type Filter struct {
	Tag       byte
	Attribute string
	Value     string
	Children  []*Filter
	// Substrings filter parts (any may be empty).
	Initial string
	Any     []string
	Final   string
	// Extensible-match fields (FilterExtensible): Attribute and/or
	// MatchingRule, Value, and the dnAttrs flag.
	MatchingRule string
	DNAttrs      bool
	Raw          []byte // content bytes for unsupported filter types
}

// ModifyChange is one change in a ModifyRequest.
type ModifyChange struct {
	Operation int64 // ModifyAdd / ModifyDelete / ModifyReplace
	Type      string
	Values    []string
}

// Message is one LDAPMessage.
type Message struct {
	MessageID int64
	Op        byte // application tag

	// BindRequest
	Version         int64
	Name            string // bind DN
	Password        string // simple auth; empty for anonymous/other auth choice
	SASLMechanism   string // e.g. "PLAIN"; empty for simple auth
	SASLCredentials []byte

	// BindResponse / SearchResultDone
	ResultCode int64
	MatchedDN  string
	Diagnostic string

	// SearchRequest
	BaseDN       string
	Scope        int64 // 0 base, 1 one, 2 subtree
	DerefAliases int64
	SizeLimit    int64
	TimeLimit    int64
	TypesOnly    bool
	Filter       *Filter
	Attributes   []string

	// SearchResultEntry / AddRequest (EntryDN+EntryAttrs) /
	// ModifyRequest and DeleteRequest (EntryDN is the target DN)
	EntryDN    string
	EntryAttrs map[string][]string

	// ModifyRequest
	ModifyChanges []ModifyChange

	// ModifyDNRequest (EntryDN is the entry being renamed/moved)
	NewRDN       string
	DeleteOldRDN bool
	NewSuperior  string // empty = keep current superior

	// AbandonRequest: messageID of the operation to abandon. The
	// abandon's own MessageID is distinct (RFC 4511 §4.11).
	AbandonID int64

	// ExtendedRequest/Response
	ExtendedName  string // requestName / responseName OID
	ExtendedValue []byte

	// Controls ([0] at the end of LDAPMessage), any operation.
	Controls []Control
	// ReferralURLs: SearchResultReference URLs, or the referral field
	// of an LDAPResult.
	ReferralURLs []string
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: ldap: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// --- minimal BER (own copy, per package isolation rule) ---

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

func berInt(v int64) []byte {
	if v == 0 {
		return berTLV(0x02, []byte{0})
	}
	var tmp []byte
	for x := v; ; {
		tmp = append([]byte{byte(x)}, tmp...)
		x >>= 8
		if (x == 0 && tmp[0]&0x80 == 0) || (x == -1 && tmp[0]&0x80 != 0) {
			break
		}
	}
	return berTLV(0x02, tmp)
}

func berEnum(v int64) []byte {
	b := berInt(v)
	b[0] = 0x0a
	return b
}

func berString(s string) []byte { return berTLV(0x04, []byte(s)) }

type berReader struct {
	b   []byte
	pos int
}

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

func (r *berReader) expect(want byte, what string) ([]byte, error) {
	tag, content, err := r.readTLV()
	if err != nil {
		return nil, err
	}
	if tag != want {
		return nil, malformed("%s: tag %#x, want %#x", what, tag, want)
	}
	return content, nil
}

func parseInt(content []byte) (int64, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, malformed("bad INTEGER length %d", len(content))
	}
	v := int64(int8(content[0]))
	for _, c := range content[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

// Decode parses one LDAPMessage.
func Decode(b []byte) (*Message, error) {
	r := &berReader{b: b}
	content, err := r.expect(0x30, "LDAPMessage SEQUENCE")
	if err != nil {
		return nil, err
	}
	if r.pos != len(b) {
		return nil, malformed("trailing bytes")
	}
	inner := &berReader{b: content}
	idContent, err := inner.expect(0x02, "messageID")
	if err != nil {
		return nil, err
	}
	m := &Message{}
	if m.MessageID, err = parseInt(idContent); err != nil {
		return nil, err
	}
	opTag, opContent, err := inner.readTLV()
	if err != nil {
		return nil, err
	}
	m.Op = opTag
	op := &berReader{b: opContent}
	switch opTag {
	case TagBindRequest:
		ver, err := op.expect(0x02, "bind version")
		if err != nil {
			return nil, err
		}
		if m.Version, err = parseInt(ver); err != nil {
			return nil, err
		}
		name, err := op.expect(0x04, "bind name")
		if err != nil {
			return nil, err
		}
		m.Name = string(name)
		// Authentication choice: [0] simple (0x80) or [3] SASL (0xa3).
		authTag, authContent, err := op.readTLV()
		if err != nil {
			return nil, err
		}
		switch authTag {
		case 0x80: // simple
			m.Password = string(authContent)
		case 0xa3: // SASL: SEQUENCE { mechanism, credentials OPTIONAL }
			sr := &berReader{b: authContent}
			mech, err := sr.expect(0x04, "SASL mechanism")
			if err != nil {
				return nil, err
			}
			m.SASLMechanism = string(mech)
			if sr.pos < len(sr.b) {
				creds, err := sr.expect(0x04, "SASL credentials")
				if err != nil {
					return nil, err
				}
				m.SASLCredentials = append([]byte(nil), creds...)
			}
		default:
			return nil, malformed("unsupported auth choice %#x", authTag)
		}
	case TagBindResponse, TagSearchResultDone, TagModifyResponse,
		TagAddResponse, TagDeleteResponse, TagModifyDNResponse:
		if err := parseLDAPResult(m, op); err != nil {
			return nil, err
		}
	case TagSearchRequest:
		base, err := op.expect(0x04, "baseObject")
		if err != nil {
			return nil, err
		}
		m.BaseDN = string(base)
		for _, dst := range []*int64{&m.Scope, &m.DerefAliases} {
			c, err := op.expect(0x0a, "scope/deref ENUMERATED")
			if err != nil {
				return nil, err
			}
			if *dst, err = parseInt(c); err != nil {
				return nil, err
			}
		}
		for _, dst := range []*int64{&m.SizeLimit, &m.TimeLimit} {
			c, err := op.expect(0x02, "size/time limit")
			if err != nil {
				return nil, err
			}
			if *dst, err = parseInt(c); err != nil {
				return nil, err
			}
		}
		boolContent, err := op.expect(0x01, "typesOnly BOOLEAN")
		if err != nil {
			return nil, err
		}
		m.TypesOnly = len(boolContent) > 0 && boolContent[0] != 0
		if m.Filter, err = parseFilter(op); err != nil {
			return nil, err
		}
		attrs, err := op.expect(0x30, "attributes SEQUENCE")
		if err != nil {
			return nil, err
		}
		ar := &berReader{b: attrs}
		for ar.pos < len(ar.b) {
			c, err := ar.expect(0x04, "attribute description")
			if err != nil {
				return nil, err
			}
			m.Attributes = append(m.Attributes, string(c))
		}
	case TagSearchResultEntry:
		dn, err := op.expect(0x04, "entry DN")
		if err != nil {
			return nil, err
		}
		m.EntryDN = string(dn)
		attrs, err := op.expect(0x30, "entry attributes")
		if err != nil {
			return nil, err
		}
		if m.EntryAttrs, err = parseAttributeList(attrs); err != nil {
			return nil, err
		}
	case TagModifyRequest:
		dn, err := op.expect(0x04, "modify object DN")
		if err != nil {
			return nil, err
		}
		m.EntryDN = string(dn)
		changes, err := op.expect(0x30, "modify changes SEQUENCE")
		if err != nil {
			return nil, err
		}
		cr := &berReader{b: changes}
		for cr.pos < len(cr.b) {
			changeContent, err := cr.expect(0x30, "modify change")
			if err != nil {
				return nil, err
			}
			chr := &berReader{b: changeContent}
			opContent, err := chr.expect(0x0a, "modify operation ENUMERATED")
			if err != nil {
				return nil, err
			}
			operation, err := parseInt(opContent)
			if err != nil {
				return nil, err
			}
			attrContent, err := chr.expect(0x30, "partial attribute")
			if err != nil {
				return nil, err
			}
			typ, vals, err := parsePartialAttribute(attrContent)
			if err != nil {
				return nil, err
			}
			m.ModifyChanges = append(m.ModifyChanges,
				ModifyChange{Operation: operation, Type: typ, Values: vals})
		}
	case TagAddRequest:
		dn, err := op.expect(0x04, "add entry DN")
		if err != nil {
			return nil, err
		}
		m.EntryDN = string(dn)
		attrs, err := op.expect(0x30, "add attributes")
		if err != nil {
			return nil, err
		}
		if m.EntryAttrs, err = parseAttributeList(attrs); err != nil {
			return nil, err
		}
	case TagDeleteRequest:
		// Content is the DN itself (primitive), not a SEQUENCE.
		m.EntryDN = string(opContent)
	case TagExtendedRequest:
		for op.pos < len(op.b) {
			t, c, err := op.readTLV()
			if err != nil {
				return nil, err
			}
			switch t {
			case 0x80: // [0] requestName
				m.ExtendedName = string(c)
			case 0x81: // [1] requestValue
				m.ExtendedValue = append([]byte(nil), c...)
			default:
				return nil, malformed("extended request field %#x", t)
			}
		}
	case TagExtendedResponse:
		if err := parseLDAPResult(m, op); err != nil {
			return nil, err
		}
		for op.pos < len(op.b) {
			t, c, err := op.readTLV()
			if err != nil {
				return nil, err
			}
			switch t {
			case 0x8a: // [10] responseName
				m.ExtendedName = string(c)
			case 0x8b: // [11] responseValue
				m.ExtendedValue = append([]byte(nil), c...)
			default:
				return nil, malformed("extended response field %#x", t)
			}
		}
	case TagSearchResultReference:
		// Content is a SEQUENCE OF referral URL strings.
		for op.pos < len(op.b) {
			u, err := op.expect(0x04, "referral URL")
			if err != nil {
				return nil, err
			}
			m.ReferralURLs = append(m.ReferralURLs, string(u))
		}
	case TagModifyDNRequest:
		dn, err := op.expect(0x04, "modifyDN entry DN")
		if err != nil {
			return nil, err
		}
		m.EntryDN = string(dn)
		rdn, err := op.expect(0x04, "modifyDN new RDN")
		if err != nil {
			return nil, err
		}
		m.NewRDN = string(rdn)
		del, err := op.expect(0x01, "modifyDN deleteOldRDN BOOLEAN")
		if err != nil {
			return nil, err
		}
		m.DeleteOldRDN = len(del) > 0 && del[0] != 0
		if op.pos < len(op.b) {
			sup, err := op.expect(0x80, "modifyDN newSuperior [0]")
			if err != nil {
				return nil, err
			}
			m.NewSuperior = string(sup)
		}
	case TagAbandonRequest:
		// Primitive content is the messageID to abandon (an INTEGER
		// value without its tag, RFC 4511 §4.11).
		if len(opContent) == 0 {
			return nil, malformed("abandon without messageID")
		}
		if m.AbandonID, err = parseInt(opContent); err != nil {
			return nil, err
		}
	case TagUnbindRequest:
		// No content.
	default:
		return nil, malformed("unsupported operation tag %#x", opTag)
	}
	if inner.pos < len(inner.b) {
		controlsContent, err := inner.expect(0xa0, "controls [0]")
		if err != nil {
			return nil, err
		}
		if m.Controls, err = parseControls(controlsContent); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func parseLDAPResult(m *Message, op *berReader) error {
	code, err := op.expect(0x0a, "resultCode ENUMERATED")
	if err != nil {
		return err
	}
	if m.ResultCode, err = parseInt(code); err != nil {
		return err
	}
	matched, err := op.expect(0x04, "matchedDN")
	if err != nil {
		return err
	}
	m.MatchedDN = string(matched)
	diag, err := op.expect(0x04, "diagnosticMessage")
	if err != nil {
		return err
	}
	m.Diagnostic = string(diag)
	// Optional [3] referral SEQUENCE OF URLs. Other trailing fields
	// (BindResponse [7] serverSaslCreds, ExtendedResponse [10]/[11])
	// are left for the caller.
	for op.pos < len(op.b) {
		save := op.pos
		tag, content, err := op.readTLV()
		if err != nil {
			return err
		}
		if tag != 0xa3 {
			op.pos = save
			break
		}
		rr := &berReader{b: content}
		for rr.pos < len(rr.b) {
			u, err := rr.expect(0x04, "referral URL")
			if err != nil {
				return err
			}
			m.ReferralURLs = append(m.ReferralURLs, string(u))
		}
	}
	return nil
}

// parsePartialAttribute parses SEQUENCE { type, SET OF value }.
func parsePartialAttribute(content []byte) (string, []string, error) {
	par := &berReader{b: content}
	name, err := par.expect(0x04, "attribute type")
	if err != nil {
		return "", nil, err
	}
	vals, err := par.expect(0x31, "attribute values SET")
	if err != nil {
		return "", nil, err
	}
	vr := &berReader{b: vals}
	var out []string
	for vr.pos < len(vr.b) {
		v, err := vr.expect(0x04, "attribute value")
		if err != nil {
			return "", nil, err
		}
		out = append(out, string(v))
	}
	return string(name), out, nil
}

func parseAttributeList(content []byte) (map[string][]string, error) {
	attrs := map[string][]string{}
	ar := &berReader{b: content}
	for ar.pos < len(ar.b) {
		attrContent, err := ar.expect(0x30, "partial attribute")
		if err != nil {
			return nil, err
		}
		name, vals, err := parsePartialAttribute(attrContent)
		if err != nil {
			return nil, err
		}
		attrs[name] = append(attrs[name], vals...)
	}
	return attrs, nil
}

func parseFilter(r *berReader) (*Filter, error) {
	tag, content, err := r.readTLV()
	if err != nil {
		return nil, err
	}
	f := &Filter{Tag: tag}
	switch tag {
	case FilterPresent:
		f.Attribute = string(content)
	case FilterEquality, 0xa5, 0xa6, 0xa8: // equality / >= / <= / approx
		inner := &berReader{b: content}
		attr, err := inner.expect(0x04, "filter attribute")
		if err != nil {
			return nil, err
		}
		val, err := inner.expect(0x04, "filter value")
		if err != nil {
			return nil, err
		}
		f.Attribute, f.Value = string(attr), string(val)
	case FilterSubstrings:
		inner := &berReader{b: content}
		attr, err := inner.expect(0x04, "substrings attribute")
		if err != nil {
			return nil, err
		}
		f.Attribute = string(attr)
		seq, err := inner.expect(0x30, "substrings SEQUENCE")
		if err != nil {
			return nil, err
		}
		sr := &berReader{b: seq}
		for sr.pos < len(sr.b) {
			t, c, err := sr.readTLV()
			if err != nil {
				return nil, err
			}
			switch t {
			case 0x80:
				f.Initial = string(c)
			case 0x81:
				f.Any = append(f.Any, string(c))
			case 0x82:
				f.Final = string(c)
			default:
				return nil, malformed("substring component %#x", t)
			}
		}
	case FilterAnd, FilterOr:
		inner := &berReader{b: content}
		for inner.pos < len(inner.b) {
			child, err := parseFilter(inner)
			if err != nil {
				return nil, err
			}
			f.Children = append(f.Children, child)
		}
	case FilterNot:
		inner := &berReader{b: content}
		child, err := parseFilter(inner)
		if err != nil {
			return nil, err
		}
		f.Children = []*Filter{child}
	case FilterExtensible:
		inner := &berReader{b: content}
		for inner.pos < len(inner.b) {
			t, c, err := inner.readTLV()
			if err != nil {
				return nil, err
			}
			switch t {
			case 0x81: // [1] matchingRule
				f.MatchingRule = string(c)
			case 0x82: // [2] type (attribute)
				f.Attribute = string(c)
			case 0x83: // [3] matchValue
				f.Value = string(c)
			case 0x84: // [4] dnAttrs BOOLEAN
				f.DNAttrs = len(c) > 0 && c[0] != 0
			default:
				return nil, malformed("extensible filter field %#x", t)
			}
		}
	default:
		f.Raw = append([]byte(nil), content...) // e.g. substrings: raw only
	}
	return f, nil
}

func wrapMessage(id int64, opTag byte, opContent []byte) []byte {
	body := append(berInt(id), berTLV(opTag, opContent)...)
	return berTLV(0x30, body)
}

func ldapResultContent(code int64, matchedDN, diagnostic string) []byte {
	out := berEnum(code)
	out = append(out, berString(matchedDN)...)
	out = append(out, berString(diagnostic)...)
	return out
}

// EncodeBindResponse encodes a BindResponse LDAPMessage.
func EncodeBindResponse(id, resultCode int64, diagnostic string) []byte {
	return wrapMessage(id, TagBindResponse, ldapResultContent(resultCode, "", diagnostic))
}

// EncodeSearchResultDone encodes a SearchResultDone LDAPMessage.
func EncodeSearchResultDone(id, resultCode int64, diagnostic string) []byte {
	return wrapMessage(id, TagSearchResultDone, ldapResultContent(resultCode, "", diagnostic))
}

// EncodeSearchResultEntry encodes one SearchResultEntry.
func EncodeSearchResultEntry(id int64, dn string, attrs map[string][]string) []byte {
	return wrapMessage(id, TagSearchResultEntry, searchResultEntryContent(dn, attrs))
}

func searchResultEntryContent(dn string, attrs map[string][]string) []byte {
	names := make([]string, 0, len(attrs))
	for n := range attrs {
		names = append(names, n)
	}
	sort.Strings(names)
	var attrList []byte
	for _, name := range names {
		var vals []byte
		for _, v := range attrs[name] {
			vals = append(vals, berString(v)...)
		}
		partial := append(berString(name), berTLV(0x31, vals)...)
		attrList = append(attrList, berTLV(0x30, partial)...)
	}
	return append(berString(dn), berTLV(0x30, attrList)...)
}

// EncodeBindRequest encodes a simple-auth BindRequest (client helper).
func EncodeBindRequest(id int64, dn, password string) []byte {
	content := berInt(3)
	content = append(content, berString(dn)...)
	content = append(content, berTLV(0x80, []byte(password))...)
	return wrapMessage(id, TagBindRequest, content)
}

// EncodeSearchRequest encodes a SearchRequest with a presence filter
// (attr != "") or equality filter (attr and value set), subtree scope.
func EncodeSearchRequest(id int64, baseDN string, scope int64, filter *Filter, attrs []string) ([]byte, error) {
	content, err := searchRequestContent(baseDN, scope, filter, attrs)
	if err != nil {
		return nil, err
	}
	return wrapMessage(id, TagSearchRequest, content), nil
}

func searchRequestContent(baseDN string, scope int64, filter *Filter, attrs []string) ([]byte, error) {
	filterBytes, err := encodeFilter(filter)
	if err != nil {
		return nil, err
	}
	content := berString(baseDN)
	content = append(content, berEnum(scope)...)
	content = append(content, berEnum(0)...) // derefAliases: never
	content = append(content, berInt(0)...)  // sizeLimit
	content = append(content, berInt(0)...)  // timeLimit
	content = append(content, berTLV(0x01, []byte{0})...)
	content = append(content, filterBytes...)
	var attrList []byte
	for _, a := range attrs {
		attrList = append(attrList, berString(a)...)
	}
	content = append(content, berTLV(0x30, attrList)...)
	return content, nil
}

func encodeFilter(f *Filter) ([]byte, error) {
	if f == nil {
		return berTLV(FilterPresent, []byte("objectClass")), nil
	}
	switch f.Tag {
	case FilterPresent:
		return berTLV(FilterPresent, []byte(f.Attribute)), nil
	case FilterEquality, FilterGreaterOrEqual, FilterLessOrEqual, FilterApprox:
		inner := append(berString(f.Attribute), berString(f.Value)...)
		return berTLV(f.Tag, inner), nil
	case FilterSubstrings:
		var comps []byte
		if f.Initial != "" {
			comps = append(comps, berTLV(0x80, []byte(f.Initial))...)
		}
		for _, any := range f.Any {
			comps = append(comps, berTLV(0x81, []byte(any))...)
		}
		if f.Final != "" {
			comps = append(comps, berTLV(0x82, []byte(f.Final))...)
		}
		inner := append(berString(f.Attribute), berTLV(0x30, comps)...)
		return berTLV(FilterSubstrings, inner), nil
	case FilterExtensible:
		var inner []byte
		if f.MatchingRule != "" {
			inner = append(inner, berTLV(0x81, []byte(f.MatchingRule))...)
		}
		if f.Attribute != "" {
			inner = append(inner, berTLV(0x82, []byte(f.Attribute))...)
		}
		inner = append(inner, berTLV(0x83, []byte(f.Value))...)
		if f.DNAttrs {
			inner = append(inner, berTLV(0x84, []byte{0xff})...)
		}
		return berTLV(FilterExtensible, inner), nil
	case FilterAnd, FilterOr, FilterNot:
		var inner []byte
		for _, child := range f.Children {
			b, err := encodeFilter(child)
			if err != nil {
				return nil, err
			}
			inner = append(inner, b...)
		}
		return berTLV(f.Tag, inner), nil
	default:
		return nil, malformed("cannot encode filter tag %#x", f.Tag)
	}
}

// EncodeResultResponse encodes a generic LDAPResult response (Modify/Add/
// Delete/Bind/SearchDone tags).
func EncodeResultResponse(id int64, opTag byte, resultCode int64, diagnostic string) []byte {
	return wrapMessage(id, opTag, ldapResultContent(resultCode, "", diagnostic))
}

// EncodeExtendedResponse encodes an ExtendedResponse, optionally with
// responseName OID.
func EncodeExtendedResponse(id, resultCode int64, diagnostic, responseName string) []byte {
	content := ldapResultContent(resultCode, "", diagnostic)
	if responseName != "" {
		content = append(content, berTLV(0x8a, []byte(responseName))...)
	}
	return wrapMessage(id, TagExtendedResponse, content)
}

// EncodeExtendedRequest encodes an ExtendedRequest (e.g. StartTLS).
func EncodeExtendedRequest(id int64, name string, value []byte) []byte {
	content := berTLV(0x80, []byte(name))
	if value != nil {
		content = append(content, berTLV(0x81, value)...)
	}
	return wrapMessage(id, TagExtendedRequest, content)
}

// EncodeStartTLSRequest encodes a StartTLS extended request.
func EncodeStartTLSRequest(id int64) []byte {
	return EncodeExtendedRequest(id, OIDStartTLS, nil)
}

// EncodeSASLPlainBindRequest encodes a SASL PLAIN bind (RFC 4616:
// authzid NUL authcid NUL password; authzid may be empty).
func EncodeSASLPlainBindRequest(id int64, authzid, authcid, password string) []byte {
	creds := authzid + "\x00" + authcid + "\x00" + password
	sasl := append(berString("PLAIN"), berString(creds)...)
	content := berInt(3)
	content = append(content, berString("")...)
	content = append(content, berTLV(0xa3, sasl)...)
	return wrapMessage(id, TagBindRequest, content)
}

func encodePartialAttribute(name string, values []string) []byte {
	var vals []byte
	for _, v := range values {
		vals = append(vals, berString(v)...)
	}
	partial := append(berString(name), berTLV(0x31, vals)...)
	return berTLV(0x30, partial)
}

// EncodeAddRequest encodes an AddRequest (client helper).
func EncodeAddRequest(id int64, dn string, attrs map[string][]string) []byte {
	names := make([]string, 0, len(attrs))
	for n := range attrs {
		names = append(names, n)
	}
	sort.Strings(names)
	var list []byte
	for _, n := range names {
		list = append(list, encodePartialAttribute(n, attrs[n])...)
	}
	content := append(berString(dn), berTLV(0x30, list)...)
	return wrapMessage(id, TagAddRequest, content)
}

// EncodeModifyRequest encodes a ModifyRequest (client helper).
func EncodeModifyRequest(id int64, dn string, changes []ModifyChange) []byte {
	var list []byte
	for _, ch := range changes {
		change := append(berEnum(ch.Operation), encodePartialAttribute(ch.Type, ch.Values)...)
		list = append(list, berTLV(0x30, change)...)
	}
	content := append(berString(dn), berTLV(0x30, list)...)
	return wrapMessage(id, TagModifyRequest, content)
}

// EncodeDeleteRequest encodes a DeleteRequest (client helper). The DN is
// the primitive content of the application tag.
func EncodeDeleteRequest(id int64, dn string) []byte {
	return wrapMessage(id, TagDeleteRequest, []byte(dn))
}

// ParseSASLPlain splits PLAIN credentials into authzid, authcid, password.
func ParseSASLPlain(creds []byte) (authzid, authcid, password string, err error) {
	parts := strings.Split(string(creds), "\x00")
	if len(parts) != 3 {
		return "", "", "", malformed("SASL PLAIN credentials must have 3 NUL-separated fields")
	}
	return parts[0], parts[1], parts[2], nil
}

// readMessage reads one BER-framed LDAPMessage from a stream.
func readMessage(r *bufio.Reader) ([]byte, error) {
	head, err := r.Peek(2)
	if err != nil {
		return nil, err
	}
	if head[0] != 0x30 {
		return nil, malformed("message does not start with SEQUENCE")
	}
	headerLen, total := 2, 0
	if head[1]&0x80 == 0 {
		total = 2 + int(head[1])
	} else {
		n := int(head[1] & 0x7f)
		if n == 0 || n > 4 {
			return nil, malformed("unsupported BER length form")
		}
		longHead, err := r.Peek(2 + n)
		if err != nil {
			return nil, err
		}
		length := 0
		for _, c := range longHead[2:] {
			length = length<<8 | int(c)
		}
		headerLen = 2 + n
		total = headerLen + length
	}
	if total > 1<<20 {
		return nil, malformed("message too large (%d)", total)
	}
	buf := make([]byte, total)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Serve binds addr (TCP) and serves LDAP in a goroutine until the listener
// is closed. Bind maps to directory.bind (Principal = DN or SASL authcid,
// Body = password); handler error -> invalidCredentials (49), nil handler
// -> success. Search maps to directory.search (Target = base DN, Args =
// requested attributes); if the reply has Args[0] it is used as an entry
// DN with attribute cn = reply.Body, followed by SearchResultDone. With
// Options.Directory set (ServeWithOptions), Search/Add/Modify/Delete are
// served from the directory instead. Unbind closes.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, nil)
}

func serveConn(c net.Conn, h kernel.Handler, opts *Options) {
	defer c.Close()
	r := bufio.NewReader(c)
	tlsActive := false
	for {
		raw, err := readMessage(r)
		if err != nil {
			return
		}
		msg, err := Decode(raw)
		if err != nil {
			return
		}
		if msg.Op == TagUnbindRequest {
			return
		}
		if msg.Op == TagAbandonRequest {
			// No response is ever sent for Abandon (RFC 4511
			// §4.11). Operations here are synchronous, so there
			// is nothing in flight to cancel except a persistent
			// search, which ends on any further message; the
			// abandon is simply acknowledged by silence and the
			// connection stays usable.
			continue
		}
		// StartTLS is handled before the RequireTLS gate.
		if msg.Op == TagExtendedRequest && msg.ExtendedName == OIDStartTLS {
			if tlsActive {
				if _, err := c.Write(EncodeExtendedResponse(msg.MessageID,
					ResultOperationsError, "TLS already active", OIDStartTLS)); err != nil {
					return
				}
				continue
			}
			if opts == nil || opts.TLSConfig == nil {
				if _, err := c.Write(EncodeExtendedResponse(msg.MessageID,
					ResultUnwillingToPerform, "StartTLS not configured", OIDStartTLS)); err != nil {
					return
				}
				continue
			}
			if r.Buffered() > 0 {
				return // plaintext pipelined past StartTLS: refuse
			}
			if _, err := c.Write(EncodeExtendedResponse(msg.MessageID,
				ResultSuccess, "", OIDStartTLS)); err != nil {
				return
			}
			tlsConn := tls.Server(c, opts.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			c = tlsConn
			r = bufio.NewReader(c)
			tlsActive = true
			continue
		}
		if opts != nil && opts.RequireTLS && !tlsActive {
			tag := responseTagFor(msg.Op)
			if tag == 0 {
				return
			}
			if _, err := c.Write(EncodeResultResponse(msg.MessageID, tag,
				ResultStrongAuthRequired, "StartTLS required")); err != nil {
				return
			}
			continue
		}
		if msg.Op != TagSearchRequest {
			refused := false
			for _, ctl := range msg.Controls {
				if ctl.Critical {
					tag := responseTagFor(msg.Op)
					if tag == 0 {
						return
					}
					if _, err := c.Write(EncodeResultResponse(msg.MessageID, tag,
						ResultUnavailableCriticalExtension,
						"unsupported critical control "+ctl.Type)); err != nil {
						return
					}
					refused = true
					break
				}
			}
			if refused {
				continue
			}
		}
		switch msg.Op {
		case TagBindRequest:
			code := handleBind(msg, h, opts)
			if _, err := c.Write(EncodeBindResponse(msg.MessageID, code, "")); err != nil {
				return
			}
		case TagSearchRequest:
			if !handleSearchConn(c, r, msg, h, opts) {
				return
			}
		case TagAddRequest, TagModifyRequest, TagDeleteRequest, TagModifyDNRequest:
			code := handleWrite(msg, h, opts)
			if _, err := c.Write(EncodeResultResponse(msg.MessageID,
				responseTagFor(msg.Op), code, "")); err != nil {
				return
			}
		case TagExtendedRequest:
			if _, err := c.Write(EncodeExtendedResponse(msg.MessageID,
				ResultUnwillingToPerform, "unsupported extended operation",
				msg.ExtendedName)); err != nil {
				return
			}
		default:
			return
		}
	}
}

func responseTagFor(op byte) byte {
	switch op {
	case TagBindRequest:
		return TagBindResponse
	case TagSearchRequest:
		return TagSearchResultDone
	case TagModifyRequest:
		return TagModifyResponse
	case TagAddRequest:
		return TagAddResponse
	case TagDeleteRequest:
		return TagDeleteResponse
	case TagModifyDNRequest:
		return TagModifyDNResponse
	case TagExtendedRequest:
		return TagExtendedResponse
	}
	return 0
}

// handleBind checks Users (if set) and the handler (if set) for simple
// and SASL PLAIN binds.
func handleBind(msg *Message, h kernel.Handler, opts *Options) int64 {
	principal, password := msg.Name, msg.Password
	mechanism := "simple"
	if msg.SASLMechanism != "" {
		if !strings.EqualFold(msg.SASLMechanism, "PLAIN") {
			return ResultAuthMethodNotSupported
		}
		mechanism = "PLAIN"
		_, authcid, pw, err := ParseSASLPlain(msg.SASLCredentials)
		if err != nil {
			return ResultInvalidCredentials
		}
		principal, password = authcid, pw
	}
	if opts != nil && opts.Users != nil {
		want, ok := opts.Users[principal]
		if !ok || want != password {
			return ResultInvalidCredentials
		}
	}
	if h != nil {
		_, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "ldap", Kind: kernel.KindSession, Operation: "directory.bind",
			Principal: principal, Body: []byte(password),
			Metadata: map[string]string{"auth_mechanism": mechanism},
		})
		if err != nil {
			return ResultInvalidCredentials
		}
	}
	return ResultSuccess
}

// handleWrite applies Add/Modify/Delete to the directory, or maps them
// to the handler (directory.add/modify/delete, Target = DN).
func handleWrite(msg *Message, h kernel.Handler, opts *Options) int64 {
	if opts != nil && opts.Directory != nil {
		switch msg.Op {
		case TagAddRequest:
			return opts.Directory.Add(msg.EntryDN, msg.EntryAttrs)
		case TagModifyRequest:
			return opts.Directory.Modify(msg.EntryDN, msg.ModifyChanges)
		case TagDeleteRequest:
			return opts.Directory.Delete(msg.EntryDN)
		case TagModifyDNRequest:
			return opts.Directory.ModifyDN(msg.EntryDN, msg.NewRDN,
				msg.DeleteOldRDN, msg.NewSuperior)
		}
	}
	if h == nil {
		return ResultUnwillingToPerform
	}
	op := map[byte]string{
		TagAddRequest: "directory.add", TagModifyRequest: "directory.modify",
		TagDeleteRequest: "directory.delete", TagModifyDNRequest: "directory.modifydn",
	}[msg.Op]
	if _, err := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "ldap", Kind: kernel.KindRequestReply, Operation: op,
		Target: msg.EntryDN,
	}); err != nil {
		return ResultOperationsError
	}
	return ResultSuccess
}
