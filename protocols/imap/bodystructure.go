package imap

import (
	"fmt"
	"strconv"
	"strings"
)

// MIME parsing subset for BODYSTRUCTURE: header unfolding,
// Content-Type/-Transfer-Encoding/-Disposition/-ID/-Description/
// -Language/-Location/-MD5, and recursive multipart boundary
// splitting. RFC 2231 parameter continuations and encoded-words are
// not decoded; parameter values are reported as stored.

type headerField struct {
	name  string
	value string
}

// parseHeaders parses a header block, unfolding continuation lines.
func parseHeaders(head string) []headerField {
	var out []headerField
	for _, l := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		if l == "" {
			continue
		}
		if (l[0] == ' ' || l[0] == '\t') && len(out) > 0 {
			out[len(out)-1].value += " " + strings.TrimSpace(l)
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		out = append(out, headerField{name: strings.TrimSpace(k), value: strings.TrimSpace(v)})
	}
	return out
}

func headerGet(fields []headerField, name string) string {
	for _, f := range fields {
		if strings.EqualFold(f.name, name) {
			return f.value
		}
	}
	return ""
}

// splitHeadBody splits a raw message/part into header block and body.
func splitHeadBody(raw string) (head, body string) {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, ""
}

// parseParams parses "value; a=b; c=\"d e\"" into the main value and
// ordered parameter pairs (names lower-cased).
func parseParams(v string) (string, [][2]string) {
	parts := splitSemicolons(v)
	if len(parts) == 0 {
		return "", nil
	}
	main := strings.TrimSpace(parts[0])
	var params [][2]string
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(val[1 : len(val)-1])
		}
		params = append(params, [2]string{strings.ToLower(strings.TrimSpace(k)), val})
	}
	return main, params
}

func splitSemicolons(v string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\\' && inQuote && i+1 < len(v) {
			cur.WriteByte(c)
			cur.WriteByte(v[i+1])
			i++
			continue
		}
		if c == '"' {
			inQuote = !inQuote
		}
		if c == ';' && !inQuote {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	return parts
}

func paramValue(params [][2]string, name string) string {
	for _, p := range params {
		if p[0] == name {
			return p[1]
		}
	}
	return ""
}

func imapQuote(s string) string {
	if s == "" {
		return "NIL"
	}
	return strconv.Quote(s)
}

func paramsList(params [][2]string) string {
	if len(params) == 0 {
		return "NIL"
	}
	var parts []string
	for _, p := range params {
		parts = append(parts, strconv.Quote(p[0])+" "+strconv.Quote(p[1]))
	}
	return "(" + strings.Join(parts, " ") + ")"
}

// disposition renders Content-Disposition as ("attachment"
// ("filename" "x")) / ("inline" NIL) / NIL.
func disposition(fields []headerField) string {
	v := headerGet(fields, "Content-Disposition")
	if v == "" {
		return "NIL"
	}
	main, params := parseParams(v)
	return fmt.Sprintf("(%s %s)", strconv.Quote(strings.ToLower(main)), paramsList(params))
}

func countLines(body string) int {
	if body == "" {
		return 0
	}
	n := strings.Count(body, "\n")
	if !strings.HasSuffix(body, "\n") {
		n++
	}
	return n
}

// bodyStructure renders the BODY (extended=false) or BODYSTRUCTURE
// (extended=true, with MD5/disposition/language/location) structure
// of a raw RFC 822 message.
func bodyStructure(raw string, extended bool) string {
	head, body := splitHeadBody(raw)
	return partStructure(parseHeaders(head), body, extended)
}

func partStructure(fields []headerField, body string, extended bool) string {
	ctype, params := parseParams(headerGet(fields, "Content-Type"))
	typ, subtype, found := strings.Cut(strings.ToLower(ctype), "/")
	if !found || typ == "" || subtype == "" {
		typ, subtype = "text", "plain"
		params = nil
	}
	encoding := strings.ToLower(headerGet(fields, "Content-Transfer-Encoding"))
	if encoding == "" {
		encoding = "7bit"
	}

	if typ == "multipart" {
		boundary := paramValue(params, "boundary")
		if parts := splitMultipart(body, boundary); len(parts) > 0 {
			var rendered []string
			for _, part := range parts {
				ph, pb := splitHeadBody(part)
				rendered = append(rendered, partStructure(parseHeaders(ph), pb, extended))
			}
			out := "(" + strings.Join(rendered, "") + " " + strconv.Quote(subtype) +
				" " + paramsList(params)
			if extended {
				out += " " + disposition(fields) + " " +
					imapQuote(headerGet(fields, "Content-Language")) + " " +
					imapQuote(headerGet(fields, "Content-Location"))
			}
			return out + ")"
		}
		// No usable boundary: fall through and describe the raw
		// body as a single part rather than emitting invalid syntax.
		typ, subtype = "text", "plain"
		params = nil
	}

	if typ == "text" && paramValue(params, "charset") == "" {
		params = append([][2]string{{"charset", "us-ascii"}}, params...)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "(%s %s %s %s %s %s %d",
		strconv.Quote(typ), strconv.Quote(subtype), paramsList(params),
		imapQuote(headerGet(fields, "Content-ID")),
		imapQuote(headerGet(fields, "Content-Description")),
		strconv.Quote(encoding), len(body))
	switch {
	case typ == "text":
		fmt.Fprintf(&b, " %d", countLines(body))
	case typ == "message" && subtype == "rfc822":
		innerHead, _ := splitHeadBody(body)
		inner := parseHeaders(innerHead)
		fmt.Fprintf(&b, " (%s %s ((NIL NIL %s NIL)) NIL NIL NIL NIL NIL NIL NIL) %s %d",
			imapQuote(headerGet(inner, "Date")),
			imapQuote(headerGet(inner, "Subject")),
			imapQuote(headerGet(inner, "From")),
			bodyStructure(body, extended), countLines(body))
	}
	if extended {
		fmt.Fprintf(&b, " %s %s %s %s",
			imapQuote(headerGet(fields, "Content-MD5")),
			disposition(fields),
			imapQuote(headerGet(fields, "Content-Language")),
			imapQuote(headerGet(fields, "Content-Location")))
	}
	b.WriteString(")")
	return b.String()
}

// splitMultipart splits a multipart body on its boundary delimiter
// lines, dropping preamble and epilogue. Each returned part excludes
// the CRLF that precedes the next delimiter.
func splitMultipart(body, boundary string) []string {
	if boundary == "" {
		return nil
	}
	delim := "--" + boundary
	var parts []string
	var cur []string
	inPart := false
	for _, line := range strings.SplitAfter(body, "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		trimmed = strings.TrimRight(trimmed, " \t") // transport padding
		if trimmed == delim || trimmed == delim+"--" {
			if inPart {
				parts = append(parts, trimPartEnding(strings.Join(cur, "")))
			}
			cur = nil
			inPart = trimmed == delim
			if !inPart {
				break // closing delimiter; rest is epilogue
			}
			continue
		}
		if inPart {
			cur = append(cur, line)
		}
	}
	return parts
}

func trimPartEnding(part string) string {
	part = strings.TrimSuffix(part, "\r\n")
	part = strings.TrimSuffix(part, "\n")
	return part
}
