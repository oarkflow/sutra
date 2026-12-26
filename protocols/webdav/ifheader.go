package webdav

import (
	"net/url"
	"strings"
)

// If header grammar (RFC 4918 §10.4), subset implemented in full:
//
//	If: 1*(tagged-list / untagged-list)
//	tagged-list:   "<" resource-URI ">" 1*list
//	untagged-list: 1*list
//	list: "(" 1*condition ")"
//	condition: ["Not"] ("<" lock-token ">" / "[" entity-tag "]")
//
// Semantics: lists applicable to the request resource (untagged lists,
// plus tagged lists naming it) are OR-ed; conditions inside one list are
// AND-ed; "Not" negates a condition. A lock-token condition is true when
// the token names a lock covering the resource; an entity-tag condition
// is true when it matches the resource's current ETag. Tagged lists for
// other resources do not gate this request (they matter for COPY/MOVE
// destinations, evaluated separately there via the same parser).

type ifCondition struct {
	not    bool
	token  string // lock token, when isEtag is false
	etag   string // entity tag, when isEtag is true
	isEtag bool
}

type ifList struct {
	tag   string // "" = untagged (applies to the request URI)
	conds []ifCondition
}

func parseIf(h string) []ifList {
	var lists []ifList
	i := 0
	tag := ""
	for i < len(h) {
		switch h[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '<':
			// Tagged list resource URI (outside parentheses).
			end := strings.IndexByte(h[i:], '>')
			if end < 0 {
				return lists
			}
			tag = h[i+1 : i+end]
			i += end + 1
		case '(':
			end := strings.IndexByte(h[i:], ')')
			if end < 0 {
				return lists
			}
			lists = append(lists, ifList{tag: tag, conds: parseIfConds(h[i+1 : i+end])})
			i += end + 1
			// A following "(" without a new tag is another list for
			// the same tagged resource; keep tag until a new one.
		default:
			i++
		}
	}
	return lists
}

func parseIfConds(s string) []ifCondition {
	var conds []ifCondition
	i := 0
	not := false
	for i < len(s) {
		switch {
		case s[i] == ' ' || s[i] == '\t':
			i++
		case strings.HasPrefix(strings.ToLower(s[i:]), "not") &&
			(i+3 >= len(s) || s[i+3] == ' ' || s[i+3] == '\t' || s[i+3] == '<' || s[i+3] == '['):
			not = true
			i += 3
		case s[i] == '<':
			end := strings.IndexByte(s[i:], '>')
			if end < 0 {
				return conds
			}
			conds = append(conds, ifCondition{not: not, token: s[i+1 : i+end]})
			not = false
			i += end + 1
		case s[i] == '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return conds
			}
			conds = append(conds, ifCondition{not: not, etag: strings.TrimSpace(s[i+1 : i+end]), isEtag: true})
			not = false
			i += end + 1
		default:
			i++
		}
	}
	return conds
}

// tagPath extracts the path from a tagged-list URI (full URL or bare path).
func tagPath(tag string) string {
	if u, err := url.Parse(tag); err == nil && u.Path != "" {
		return clean(u.Path)
	}
	return clean(tag)
}

// applicableLists returns the lists governing resource p: untagged lists
// and tagged lists naming p.
func applicableLists(lists []ifList, p string) []ifList {
	var out []ifList
	for _, l := range lists {
		if l.tag == "" || tagPath(l.tag) == p {
			out = append(out, l)
		}
	}
	return out
}

// evalIf evaluates the If header for resource p. tokenOK reports whether
// a lock token names a lock covering p; etag is p's current ETag (""
// when none). No header (or no applicable list) evaluates true.
func evalIf(header, p string, tokenOK func(string) bool, etag string) bool {
	if strings.TrimSpace(header) == "" {
		return true
	}
	lists := applicableLists(parseIf(header), p)
	if len(lists) == 0 {
		return true
	}
	for _, l := range lists {
		ok := true
		for _, c := range l.conds {
			var v bool
			if c.isEtag {
				v = etag != "" && etagMatch(c.etag, etag)
			} else {
				v = tokenOK(c.token)
			}
			if c.not {
				v = !v
			}
			if !v {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func etagMatch(a, b string) bool {
	norm := func(s string) string {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "W/"))
	}
	return norm(a) == norm(b)
}

// submittedTokens returns the positive lock tokens named in lists
// applicable to p (tokens under "Not" do not count as submitted).
func submittedTokens(header, p string) map[string]bool {
	out := map[string]bool{}
	for _, l := range applicableLists(parseIf(header), p) {
		for _, c := range l.conds {
			if !c.isEtag && !c.not {
				out[c.token] = true
			}
		}
	}
	return out
}
