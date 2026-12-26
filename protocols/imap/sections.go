package imap

import (
	"fmt"
	"strconv"
	"strings"
)

// FETCH BODY[section] extraction (RFC 3501 section 6.4.5) and the
// FETCH item-list parser it needs. Supported sections: the whole
// message BODY[], HEADER, HEADER.FIELDS / HEADER.FIELDS.NOT with a
// header list, TEXT, numeric part paths (BODY[1], BODY[2.1]) into
// multipart and message/rfc822 parts, part HEADER/TEXT/
// HEADER.FIELDS for encapsulated messages, part MIME headers
// (BODY[1.MIME]), BODY.PEEK variants of all of these, and partial
// fetches BODY[section]<offset.length>. A section naming a part
// that does not exist returns NIL, per RFC 3501; a syntactically
// invalid section is a BAD FETCH.

// fetchItem is one parsed FETCH data item. name is the normalized
// (upper-case) item as it should appear in the response; for body
// sections section/partial carry the parsed form and peek records
// BODY.PEEK / RFC822.HEADER (which must not set \Seen).
type fetchItem struct {
	name    string // response name, e.g. FLAGS, BODY[1.MIME]<0.10>
	section string // body section spec inside [], "" for whole message
	isBody  bool   // BODY[...] / RFC822* literal item
	peek    bool
	partial bool
	off     int
	length  int
}

// setsSeen reports whether fetching this item implicitly sets \Seen.
func (it fetchItem) setsSeen() bool { return it.isBody && !it.peek }

// parseFetchItems parses a FETCH item list: a macro (ALL/FAST/FULL),
// a single item, or a parenthesized list. Macros expand in place and
// duplicate items collapse to their first occurrence. Unknown items
// are an error (the caller replies BAD) rather than being silently
// dropped, so clients do not mistake a missing item for an empty one.
func parseFetchItems(raw string) ([]fetchItem, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("FETCH requires a data item list")
	}
	if strings.HasPrefix(raw, "(") {
		end := matchingParen(raw, 0)
		if end < 0 || strings.TrimSpace(raw[end+1:]) != "" {
			return nil, fmt.Errorf("malformed FETCH item list")
		}
		raw = strings.TrimSpace(raw[1:end])
		if raw == "" {
			return nil, fmt.Errorf("empty FETCH item list")
		}
	}
	toks := splitFetchItems(raw)
	var items []fetchItem
	seen := map[string]bool{}
	add := func(it fetchItem) {
		if !seen[it.name] {
			seen[it.name] = true
			items = append(items, it)
		}
	}
	for _, tok := range toks {
		up := strings.ToUpper(tok)
		switch up {
		case "ALL": // FLAGS INTERNALDATE RFC822.SIZE ENVELOPE
			for _, n := range []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"} {
				add(fetchItem{name: n})
			}
		case "FAST": // FLAGS INTERNALDATE RFC822.SIZE
			for _, n := range []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE"} {
				add(fetchItem{name: n})
			}
		case "FULL": // FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODY
			for _, n := range []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"} {
				add(fetchItem{name: n})
			}
		case "UID", "FLAGS", "INTERNALDATE", "ENVELOPE", "RFC822.SIZE",
			"BODY", "BODYSTRUCTURE", "MODSEQ":
			add(fetchItem{name: up})
		case "RFC822":
			add(fetchItem{name: "RFC822", isBody: true})
		case "RFC822.HEADER": // equivalent to BODY.PEEK[HEADER]
			add(fetchItem{name: "BODY[HEADER]", section: "HEADER", isBody: true, peek: true})
		case "RFC822.TEXT": // equivalent to BODY[TEXT]
			add(fetchItem{name: "BODY[TEXT]", section: "TEXT", isBody: true})
		default:
			it, err := parseBodySectionItem(up)
			if err != nil {
				return nil, err
			}
			add(it)
		}
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("empty FETCH item list")
	}
	return items, nil
}

// matchingParen returns the index of the ')' matching the '(' at i,
// respecting quoted strings, or -1.
func matchingParen(s string, i int) int {
	depth := 0
	inQuote := false
	for ; i < len(s); i++ {
		switch {
		case inQuote:
			if s[i] == '\\' {
				i++
			} else if s[i] == '"' {
				inQuote = false
			}
		case s[i] == '"':
			inQuote = true
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitFetchItems splits on top-level spaces, keeping parenthesized
// header lists (HEADER.FIELDS (FROM TO)), bracketed sections, and
// partial ranges intact.
func splitFetchItems(s string) []string {
	var out []string
	depth := 0 // () and [] nesting
	start := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case ' ', '\t':
			if depth == 0 && start >= 0 {
				out = append(out, s[start:i])
				start = -1
				continue
			}
		}
		if start < 0 && s[i] != ' ' && s[i] != '\t' {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// parseBodySectionItem parses BODY[section], BODY.PEEK[section], and
// either with a trailing <offset.length> partial range. The input is
// already upper-cased; header field names are case-insensitive, so
// normalizing them is safe.
func parseBodySectionItem(up string) (fetchItem, error) {
	it := fetchItem{isBody: true}
	rest := up
	switch {
	case strings.HasPrefix(rest, "BODY.PEEK["):
		it.peek = true
		rest = rest[len("BODY.PEEK["):]
	case strings.HasPrefix(rest, "BODY["):
		rest = rest[len("BODY["):]
	default:
		return it, fmt.Errorf("unsupported FETCH item %q", up)
	}
	close := strings.Index(rest, "]")
	if close < 0 {
		return it, fmt.Errorf("unterminated BODY section")
	}
	it.section = rest[:close]
	tail := rest[close+1:]
	if tail != "" {
		if len(tail) < 2 || tail[0] != '<' || tail[len(tail)-1] != '>' {
			return it, fmt.Errorf("malformed partial range %q", tail)
		}
		offS, lenS, ok := strings.Cut(tail[1:len(tail)-1], ".")
		if !ok {
			return it, fmt.Errorf("partial range must be <offset.length>")
		}
		off, err1 := strconv.Atoi(offS)
		length, err2 := strconv.Atoi(lenS)
		if err1 != nil || err2 != nil || off < 0 || length < 1 {
			return it, fmt.Errorf("invalid partial range %q", tail)
		}
		it.partial, it.off, it.length = true, off, length
	}
	if err := validateSection(it.section); err != nil {
		return it, err
	}
	// Response name: BODY[...] even for BODY.PEEK, with the partial
	// range echoed as requested (RFC 3501).
	it.name = "BODY[" + it.section + "]"
	if it.partial {
		it.name += fmt.Sprintf("<%d.%d>", it.off, it.length)
	}
	return it, nil
}

// sectionParts is a validated section spec: a numeric part path plus
// an optional text selector (HEADER, TEXT, MIME, HEADER.FIELDS,
// HEADER.FIELDS.NOT) and, for the FIELDS forms, the header list.
type sectionParts struct {
	path   []int
	text   string // "", HEADER, TEXT, MIME, HEADER.FIELDS, HEADER.FIELDS.NOT
	fields []string
}

// parseSectionSpec validates and splits a section spec (the text
// inside BODY[...]).
func parseSectionSpec(spec string) (sectionParts, error) {
	var sp sectionParts
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return sp, nil // whole message
	}
	// HEADER.FIELDS[.NOT] carries a parenthesized header list, which
	// may contain spaces; detach it before splitting on dots.
	if i := strings.Index(spec, "("); i >= 0 {
		if !strings.HasSuffix(spec, ")") {
			return sp, fmt.Errorf("malformed header list in section %q", spec)
		}
		sp.fields = strings.Fields(spec[i+1 : len(spec)-1])
		if len(sp.fields) == 0 {
			return sp, fmt.Errorf("empty header list in section %q", spec)
		}
		for _, f := range sp.fields {
			if !validHeaderName(f) {
				return sp, fmt.Errorf("invalid header name %q", f)
			}
		}
		spec = strings.TrimSpace(spec[:i])
	}
	toks := strings.Split(spec, ".")
	i := 0
	for i < len(toks) {
		n, err := strconv.Atoi(toks[i])
		if err != nil {
			break
		}
		if n < 1 {
			return sp, fmt.Errorf("part numbers start at 1 in section %q", spec)
		}
		sp.path = append(sp.path, n)
		i++
	}
	rest := strings.Join(toks[i:], ".")
	switch rest {
	case "":
		if sp.fields != nil {
			return sp, fmt.Errorf("header list without HEADER.FIELDS in section %q", spec)
		}
	case "HEADER", "TEXT":
		// Message text: valid at top level (no path) or after a
		// part path naming an encapsulated message.
		if sp.fields != nil {
			return sp, fmt.Errorf("header list without HEADER.FIELDS in section %q", spec)
		}
		sp.text = rest
	case "MIME":
		if len(sp.path) == 0 {
			return sp, fmt.Errorf("MIME section requires a part number")
		}
		if sp.fields != nil {
			return sp, fmt.Errorf("header list without HEADER.FIELDS in section %q", spec)
		}
		sp.text = rest
	case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
		if sp.fields == nil {
			return sp, fmt.Errorf("%s requires a header list", rest)
		}
		sp.text = rest
	default:
		return sp, fmt.Errorf("invalid BODY section %q", spec)
	}
	return sp, nil
}

func validateSection(spec string) error {
	_, err := parseSectionSpec(spec)
	return err
}

func validHeaderName(f string) bool {
	for i := 0; i < len(f); i++ {
		c := f[i]
		if c <= ' ' || c >= 0x7f || strings.ContainsRune(`()<>[]:;@\,."`, rune(c)) {
			return false
		}
	}
	return f != ""
}

// mimeNode is one message or body part: its header block, body, and
// (for multipart) its sub-parts as raw strings.
type mimeNode struct {
	head   string // header block without the terminating blank line
	body   string
	parts  []string // raw sub-parts, multipart only
	multi  bool
	rfc822 bool // Content-Type: message/rfc822
}

func parseMIME(raw string) mimeNode {
	head, body := splitHeadBody(raw)
	n := mimeNode{head: head, body: body}
	fields := parseHeaders(head)
	ctype, params := parseParams(headerGet(fields, "Content-Type"))
	typ, subtype, found := strings.Cut(strings.ToLower(ctype), "/")
	if found && typ == "multipart" {
		if parts := splitMultipart(body, paramValue(params, "boundary")); len(parts) > 0 {
			n.multi, n.parts = true, parts
		}
	}
	n.rfc822 = found && typ == "message" && subtype == "rfc822"
	return n
}

// extractSection returns the octets for a BODY[section] spec against
// a raw message. ok=false means the named part does not exist (the
// FETCH response carries NIL for it). The spec must already have
// been validated by parseFetchItems.
func extractSection(raw, spec string) (string, bool) {
	sp, err := parseSectionSpec(spec)
	if err != nil {
		return "", false
	}
	if len(sp.path) == 0 {
		switch sp.text {
		case "":
			return raw, true
		case "HEADER":
			return headerBlock(raw), true
		case "TEXT":
			return bodyText(raw), true
		case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
			head, _ := splitHeadBody(raw)
			return selectHeaderFields(head, sp.fields, sp.text == "HEADER.FIELDS.NOT"), true
		}
		return "", false
	}
	return extractPart(parseMIME(raw), sp)
}

// extractPart walks a numeric part path. node is a message (top
// level or encapsulated) or a multipart part descended into.
func extractPart(node mimeNode, sp sectionParts) (string, bool) {
	n := sp.path[0]
	last := len(sp.path) == 1
	if !node.multi {
		// Single-part message: part 1 is its body, and its MIME
		// headers are the message headers.
		if n != 1 {
			return "", false
		}
		if last {
			switch sp.text {
			case "":
				return node.body, true
			case "MIME":
				return node.head + "\r\n\r\n", true
			}
			return "", false // HEADER/TEXT need an encapsulated message
		}
		return "", false // a leaf part has no sub-parts
	}
	if n > len(node.parts) {
		return "", false
	}
	sub := parseMIME(node.parts[n-1])
	if last {
		switch sp.text {
		case "":
			// The part body: for message/rfc822 that is the whole
			// encapsulated message; for multipart, the raw body
			// including its boundary delimiters.
			return sub.body, true
		case "MIME":
			return sub.head + "\r\n\r\n", true
		case "HEADER", "TEXT", "HEADER.FIELDS", "HEADER.FIELDS.NOT":
			if !sub.rfc822 {
				return "", false
			}
			// Re-dispatch against the encapsulated message.
			return extractSection(sub.body, sectionSpecText(sp))
		}
		return "", false
	}
	// More path elements: descend into a multipart part, or into
	// the message encapsulated by a message/rfc822 part.
	rest := sectionParts{path: sp.path[1:], text: sp.text, fields: sp.fields}
	switch {
	case sub.multi:
		return extractPart(sub, rest)
	case sub.rfc822:
		return extractPart(parseMIME(sub.body), rest)
	default:
		return "", false
	}
}

// sectionSpecText renders just the text selector of sp as a
// top-level section spec (for encapsulated-message dispatch).
func sectionSpecText(sp sectionParts) string {
	if sp.fields != nil {
		return sp.text + " (" + strings.Join(sp.fields, " ") + ")"
	}
	return sp.text
}

// selectHeaderFields returns the header fields named in fields (or,
// with not=true, all fields except those), preserving the order and
// continuation lines as stored, terminated by a blank line. Field
// name matching is case-insensitive. No match yields just the blank
// line, as RFC 3501 requires the terminating CRLF.
func selectHeaderFields(head string, fields []string, not bool) string {
	want := map[string]bool{}
	for _, f := range fields {
		want[strings.ToUpper(f)] = true
	}
	// Group raw lines into fields (a field plus its continuations).
	type rawField struct {
		name  string
		lines []string
	}
	var grouped []rawField
	for _, l := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		if l == "" {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && len(grouped) > 0 {
			grouped[len(grouped)-1].lines = append(grouped[len(grouped)-1].lines, l)
			continue
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		grouped = append(grouped, rawField{name: strings.TrimSpace(name), lines: []string{l}})
	}
	var b strings.Builder
	for _, f := range grouped {
		if want[strings.ToUpper(f.name)] != not {
			for _, l := range f.lines {
				b.WriteString(l)
				b.WriteString("\r\n")
			}
		}
	}
	b.WriteString("\r\n")
	return b.String()
}

// applyPartial applies a <offset.length> partial range; an offset
// past the end yields the empty string.
func applyPartial(s string, it fetchItem) string {
	if !it.partial {
		return s
	}
	if it.off >= len(s) {
		return ""
	}
	end := it.off + it.length
	if end > len(s) {
		end = len(s)
	}
	return s[it.off:end]
}
