package ldap

// RFC 4515 search-filter strings (parser to the existing Filter AST
// and formatter back), Abandon (RFC 4511 §4.11) and ModifyDN
// (RFC 4511 §4.9) encoders plus Directory.ModifyDN.
//
// Honest limits: extensible-match filters parse/encode/format but
// evaluate as equality on the named attribute (matching rules and
// dnAttrs are not interpreted); attribute descriptions with options
// (cn;lang-en) are kept verbatim as the attribute name; ModifyDN
// supports a single-valued RDN (multi-valued RDNs with '+' are
// rejected), and the server is synchronous so Abandon has no
// in-flight operation to cancel beyond ending a persistent search
// (AbandonTracker is provided for callers running operations
// asynchronously).

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// --- RFC 4515 filter strings ---

// ParseFilterString parses an RFC 4515 filter string such as
// "(&(objectClass=person)(|(cn=Alice)(cn=Bob*)))" into a Filter.
// Values may use \xx hex escapes. A bare "attr=*" is a presence
// filter; unescaped '*' inside a value makes it a substrings filter.
func ParseFilterString(s string) (*Filter, error) {
	p := &filterParser{s: strings.TrimSpace(s)}
	f, err := p.parseFilter()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, malformed("trailing characters in filter %q", s)
	}
	return f, nil
}

type filterParser struct {
	s   string
	pos int
}

func (p *filterParser) parseFilter() (*Filter, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, malformed("filter must start with '(' at %d", p.pos)
	}
	p.pos++
	if p.pos >= len(p.s) {
		return nil, malformed("unterminated filter")
	}
	switch p.s[p.pos] {
	case '&', '|':
		tag := byte(FilterAnd)
		if p.s[p.pos] == '|' {
			tag = FilterOr
		}
		p.pos++
		f := &Filter{Tag: tag}
		for p.pos < len(p.s) && p.s[p.pos] == '(' {
			child, err := p.parseFilter()
			if err != nil {
				return nil, err
			}
			f.Children = append(f.Children, child)
		}
		if len(f.Children) == 0 {
			return nil, malformed("empty filter list")
		}
		if err := p.expectClose(); err != nil {
			return nil, err
		}
		return f, nil
	case '!':
		p.pos++
		child, err := p.parseFilter()
		if err != nil {
			return nil, err
		}
		if err := p.expectClose(); err != nil {
			return nil, err
		}
		return &Filter{Tag: FilterNot, Children: []*Filter{child}}, nil
	default:
		return p.parseItem()
	}
}

func (p *filterParser) expectClose() error {
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return malformed("filter missing ')' at %d", p.pos)
	}
	p.pos++
	return nil
}

// parseItem parses "attr op value)" or an extensible match
// "attr[:dn][:matchingrule]:=value)" / "[:dn]:matchingrule:=value)".
func (p *filterParser) parseItem() (*Filter, error) {
	start := p.pos
	// Scan the left-hand side up to the operator.
	for p.pos < len(p.s) && !strings.ContainsRune("=<>~)", rune(p.s[p.pos])) {
		p.pos++
	}
	lhs := p.s[start:p.pos]
	if p.pos >= len(p.s) {
		return nil, malformed("unterminated filter item")
	}
	// Operator: =, >=, <=, ~=, := (extensible, lhs ends with ':').
	op := ""
	if strings.HasSuffix(lhs, ":") && p.s[p.pos] == '=' {
		op = ":="
		lhs = strings.TrimSuffix(lhs, ":")
		p.pos++
	} else if p.s[p.pos] == '=' {
		op = "="
		p.pos++
	} else if p.pos+1 < len(p.s) && p.s[p.pos+1] == '=' &&
		(p.s[p.pos] == '>' || p.s[p.pos] == '<' || p.s[p.pos] == '~') {
		op = p.s[p.pos : p.pos+2]
		p.pos += 2
	} else {
		return nil, malformed("bad filter operator at %d", p.pos)
	}
	rawValue, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	if err := p.expectClose(); err != nil {
		return nil, err
	}
	value, stars, err := unescapeFilterValue(rawValue)
	if err != nil {
		return nil, err
	}
	if op == ":=" {
		f := &Filter{Tag: FilterExtensible, Value: value}
		parts := strings.Split(lhs, ":")
		// forms: attr | attr:dn | attr:rule | attr:dn:rule |
		// :dn:rule | :rule
		idx := 0
		if parts[0] != "" {
			f.Attribute = parts[0]
			idx = 1
		} else {
			idx = 1 // leading empty before ':'
		}
		for ; idx < len(parts); idx++ {
			if strings.EqualFold(parts[idx], "dn") {
				f.DNAttrs = true
			} else if parts[idx] != "" {
				f.MatchingRule = parts[idx]
			}
		}
		if f.Attribute == "" && f.MatchingRule == "" {
			return nil, malformed("extensible filter without attribute or matching rule")
		}
		return f, nil
	}
	attr := strings.TrimSpace(lhs)
	if attr == "" || strings.ContainsAny(attr, "():") {
		return nil, malformed("bad filter attribute %q", lhs)
	}
	switch op {
	case ">=":
		return &Filter{Tag: FilterGreaterOrEqual, Attribute: attr, Value: value}, nil
	case "<=":
		return &Filter{Tag: FilterLessOrEqual, Attribute: attr, Value: value}, nil
	case "~=":
		return &Filter{Tag: FilterApprox, Attribute: attr, Value: value}, nil
	}
	// Equality / presence / substrings, split on unescaped '*'.
	if len(stars) == 0 {
		return &Filter{Tag: FilterEquality, Attribute: attr, Value: value}, nil
	}
	segments := splitOnStars(value, stars)
	if len(segments) == 2 && segments[0] == "" && segments[1] == "" {
		return &Filter{Tag: FilterPresent, Attribute: attr}, nil
	}
	f := &Filter{Tag: FilterSubstrings, Attribute: attr}
	f.Initial = segments[0]
	f.Final = segments[len(segments)-1]
	for _, seg := range segments[1 : len(segments)-1] {
		if seg != "" {
			f.Any = append(f.Any, seg)
		}
	}
	return f, nil
}

// parseValue reads up to the closing ')' (escapes kept raw).
func (p *filterParser) parseValue() (string, error) {
	start := p.pos
	for p.pos < len(p.s) {
		switch p.s[p.pos] {
		case ')':
			return p.s[start:p.pos], nil
		case '(':
			return "", malformed("unescaped '(' in filter value")
		case '\\':
			p.pos++ // skip escaped char (validated later)
			if p.pos >= len(p.s) {
				return "", malformed("dangling escape in filter value")
			}
		}
		p.pos++
	}
	return "", malformed("unterminated filter value")
}

// unescapeFilterValue decodes \xx escapes and reports the positions
// (in the decoded string) of unescaped '*' characters.
func unescapeFilterValue(raw string) (string, []int, error) {
	var sb strings.Builder
	var stars []int
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			if i+2 >= len(raw) {
				return "", nil, malformed("bad escape in filter value %q", raw)
			}
			n, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			if err != nil {
				return "", nil, malformed("bad escape \\%s in filter value", raw[i+1:i+3])
			}
			sb.WriteByte(byte(n))
			i += 2
		case '*':
			stars = append(stars, sb.Len())
			sb.WriteByte('*')
		default:
			sb.WriteByte(raw[i])
		}
	}
	return sb.String(), stars, nil
}

func splitOnStars(value string, stars []int) []string {
	var out []string
	prev := 0
	for _, at := range stars {
		out = append(out, value[prev:at])
		prev = at + 1
	}
	return append(out, value[prev:])
}

// escapeFilterValue escapes the RFC 4515 special characters.
func escapeFilterValue(v string) string {
	var sb strings.Builder
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '*', '(', ')', '\\', 0:
			fmt.Fprintf(&sb, "\\%02x", v[i])
		default:
			sb.WriteByte(v[i])
		}
	}
	return sb.String()
}

// String renders the filter in RFC 4515 string form. A nil filter
// renders as the presence filter "(objectClass=*)", matching the
// wire encoder's default.
func (f *Filter) String() string {
	if f == nil {
		return "(objectClass=*)"
	}
	switch f.Tag {
	case FilterAnd, FilterOr:
		op := "&"
		if f.Tag == FilterOr {
			op = "|"
		}
		var sb strings.Builder
		sb.WriteString("(" + op)
		for _, c := range f.Children {
			sb.WriteString(c.String())
		}
		sb.WriteString(")")
		return sb.String()
	case FilterNot:
		if len(f.Children) == 1 {
			return "(!" + f.Children[0].String() + ")"
		}
		return "(!(objectClass=*))"
	case FilterPresent:
		return "(" + f.Attribute + "=*)"
	case FilterEquality:
		return "(" + f.Attribute + "=" + escapeFilterValue(f.Value) + ")"
	case FilterGreaterOrEqual:
		return "(" + f.Attribute + ">=" + escapeFilterValue(f.Value) + ")"
	case FilterLessOrEqual:
		return "(" + f.Attribute + "<=" + escapeFilterValue(f.Value) + ")"
	case FilterApprox:
		return "(" + f.Attribute + "~=" + escapeFilterValue(f.Value) + ")"
	case FilterSubstrings:
		var sb strings.Builder
		sb.WriteString("(" + f.Attribute + "=")
		sb.WriteString(escapeFilterValue(f.Initial))
		sb.WriteString("*")
		for _, any := range f.Any {
			sb.WriteString(escapeFilterValue(any))
			sb.WriteString("*")
		}
		sb.WriteString(escapeFilterValue(f.Final))
		sb.WriteString(")")
		return sb.String()
	case FilterExtensible:
		var sb strings.Builder
		sb.WriteString("(" + f.Attribute)
		if f.DNAttrs {
			sb.WriteString(":dn")
		}
		if f.MatchingRule != "" {
			sb.WriteString(":" + f.MatchingRule)
		}
		sb.WriteString(":=" + escapeFilterValue(f.Value) + ")")
		return sb.String()
	default:
		return "(objectClass=*)"
	}
}

// --- Abandon (RFC 4511 §4.11) ---

// EncodeAbandonRequest encodes an AbandonRequest: messageID is the
// abandon's own ID, abandonID the operation to abandon. No response
// is ever returned for it.
func EncodeAbandonRequest(id, abandonID int64) []byte {
	// Content is the INTEGER value bytes of abandonID (primitive
	// [APPLICATION 16], no inner tag): strip tag and length from
	// the BER INTEGER encoding.
	intBytes := berInt(abandonID)
	hdr := 2
	if intBytes[1]&0x80 != 0 {
		hdr += int(intBytes[1] & 0x7f)
	}
	return wrapMessage(id, TagAbandonRequest, intBytes[hdr:])
}

// AbandonTracker tracks in-flight operation IDs for asynchronous
// callers: Register an ID with a cancel func when an operation
// starts, Abandon cancels it (unknown IDs are ignored, per RFC).
// Safe for concurrent use.
type AbandonTracker struct {
	mu      sync.Mutex
	cancels map[int64]func()
}

// Register records an in-flight operation. The returned done func
// unregisters it (call when the operation completes normally).
func (t *AbandonTracker) Register(id int64, cancel func()) (done func()) {
	t.mu.Lock()
	if t.cancels == nil {
		t.cancels = map[int64]func(){}
	}
	t.cancels[id] = cancel
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		delete(t.cancels, id)
		t.mu.Unlock()
	}
}

// Abandon cancels the operation with the given ID if in flight and
// reports whether one was found.
func (t *AbandonTracker) Abandon(id int64) bool {
	t.mu.Lock()
	cancel, ok := t.cancels[id]
	delete(t.cancels, id)
	t.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
	return ok
}

// InFlight returns the number of registered operations.
func (t *AbandonTracker) InFlight() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.cancels)
}

// --- ModifyDN (RFC 4511 §4.9) ---

// EncodeModifyDNRequest encodes a ModifyDNRequest. newSuperior may
// be empty to keep the current superior.
func EncodeModifyDNRequest(id int64, dn, newRDN string, deleteOldRDN bool, newSuperior string) []byte {
	content := berString(dn)
	content = append(content, berString(newRDN)...)
	if deleteOldRDN {
		content = append(content, berTLV(0x01, []byte{0xff})...)
	} else {
		content = append(content, berTLV(0x01, []byte{0x00})...)
	}
	if newSuperior != "" {
		content = append(content, berTLV(0x80, []byte(newSuperior))...)
	}
	return wrapMessage(id, TagModifyDNRequest, content)
}

// ModifyDN renames and/or moves an entry (and its whole subtree):
// the entry at dn gets newRDN (e.g. "cn=Alice2") under newSuperior
// (empty = current parent). The RDN attribute value is updated;
// with deleteOldRDN the old RDN value is removed from the entry,
// otherwise it is kept as an additional value. Returns an LDAP
// result code.
func (d *Directory) ModifyDN(dn, newRDN string, deleteOldRDN bool, newSuperior string) int64 {
	rdnAttr, rdnValue, ok := strings.Cut(strings.TrimSpace(newRDN), "=")
	rdnAttr, rdnValue = strings.TrimSpace(rdnAttr), strings.TrimSpace(rdnValue)
	if !ok || rdnAttr == "" || rdnValue == "" ||
		strings.Contains(newRDN, "+") {
		return ResultInvalidDNSyntax
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	oldKey := normalizeDN(dn)
	entry, exists := d.entries[oldKey]
	if !exists {
		return ResultNoSuchObject
	}
	parent := parentDN(oldKey)
	if strings.TrimSpace(newSuperior) != "" {
		parent = normalizeDN(newSuperior)
		if _, ok := d.entries[parent]; !ok {
			return ResultNoSuchObject
		}
	}
	newDN := newRDN
	if parent != "" {
		// Preserve the superior's stored DN spelling.
		newDN = newRDN + "," + d.entries[parent].DN
	}
	newKey := normalizeDN(newDN)
	if newKey != oldKey {
		if _, clash := d.entries[newKey]; clash {
			return ResultEntryAlreadyExists
		}
		// Moving an entry under itself is not allowed.
		if isDescendant(parent, oldKey) && parent != "" {
			return ResultUnwillingToPerform
		}
	}
	// Collect the subtree and re-key it.
	type move struct {
		oldKey, newKey, newDN string
		entry                 *Entry
	}
	var moves []move
	for key, e := range d.entries {
		if key != oldKey && !isDescendant(key, oldKey) {
			continue
		}
		// Descendant keys end with ","+oldKey; rel is the part above.
		rel := strings.TrimSuffix(strings.TrimSuffix(key, oldKey), ",")
		nk, ndn := newKey, newDN
		if rel != "" {
			nk = rel + "," + newKey
			// Stored DNs keep their spelling; swap the trailing
			// old-entry DN portion for the new one when it lines up.
			if strings.HasSuffix(strings.ToLower(e.DN), strings.ToLower(entry.DN)) {
				ndn = e.DN[:len(e.DN)-len(entry.DN)] + newDN
			} else {
				ndn = rel + "," + newDN
			}
		}
		moves = append(moves, move{key, nk, ndn, e})
	}
	for _, mv := range moves {
		delete(d.entries, mv.oldKey)
	}
	for _, mv := range moves {
		mv.entry.DN = mv.newDN
		d.entries[mv.newKey] = mv.entry
	}
	// Update the RDN attribute on the moved entry itself.
	oldRDN := splitDN(oldKey)[0]
	oldAttr, oldValue, _ := strings.Cut(oldRDN, "=")
	if key, present := entry.attrKey(rdnAttr); present {
		found := false
		for _, v := range entry.Attrs[key] {
			if strings.EqualFold(v, rdnValue) {
				found = true
			}
		}
		if !found {
			entry.Attrs[key] = append(entry.Attrs[key], rdnValue)
		}
	} else {
		entry.Attrs[rdnAttr] = []string{rdnValue}
	}
	if deleteOldRDN && oldAttr != "" &&
		!(strings.EqualFold(oldAttr, rdnAttr) && strings.EqualFold(oldValue, rdnValue)) {
		if key, present := entry.attrKey(oldAttr); present {
			var kept []string
			for _, v := range entry.Attrs[key] {
				if !strings.EqualFold(v, oldValue) {
					kept = append(kept, v)
				}
			}
			if len(kept) == 0 {
				delete(entry.Attrs, key)
			} else {
				entry.Attrs[key] = kept
			}
		}
	}
	d.emitLocked(ChangeEvent{Type: ChangeModDN, DN: entry.DN,
		PreviousDN: dn, Entry: entry.clone()})
	return ResultSuccess
}
