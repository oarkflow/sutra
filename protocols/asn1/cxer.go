package asn1

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Canonical XER (CXER, X.693) subset on top of basic XER (xer.go).
// Canonical rules enforced by EncodeCXER / DecodeCXER here:
//
//   - No XML declaration, comments, processing instructions, or
//     DOCTYPE; exactly one root element and nothing around it.
//   - No whitespace between elements, inside tags, or around
//     attribute '='; exactly one space before each attribute.
//   - Attributes sorted lexicographically by name, values in double
//     quotes; duplicate attribute names rejected. Attribute values
//     escape &, <, " and tab/LF/CR as &#9;/&#10;/&#13; (no literal
//     whitespace normalization surprises).
//   - Empty elements use the <name/> form (NULL, empty SEQUENCE,
//     BOOLEAN/ENUMERATED identifier elements).
//   - INTEGER is canonical decimal (no sign-plus, no leading
//     zeros, no surrounding whitespace); OCTET STRING is contiguous
//     uppercase hex; REAL is INF/-INF/NaN or the shortest decimal
//     that round-trips the float64 (subset choice — full CXER REAL
//     mantissa/exponent normalization is not claimed).
//   - Character data escapes only &, <, > and CR (as &#13;);
//     quotes/apostrophes stay literal.
//
// DecodeCXER enforces canonicity by decoding against the template
// and requiring the input to byte-equal the canonical re-encoding,
// so any whitespace/attribute/escaping deviation is rejected.
// CanonicalizeCXER accepts non-canonical (but decodable, attributes
// allowed) input and emits the canonical form.
//
// Honest subset: same type coverage as basic XER plus REAL and
// attributes; no namespaces, no OPTIONAL/DEFAULT presence handling.

func formatXERReal(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "INF"
	case math.IsInf(f, -1):
		return "-INF"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func parseXERReal(s string) (float64, error) {
	switch s {
	case "INF":
		return math.Inf(1), nil
	case "-INF":
		return math.Inf(-1), nil
	case "NaN":
		return math.NaN(), nil
	}
	if s == "" || strings.ContainsAny(s, "xXpP_") {
		return 0, fmt.Errorf("%w: XER REAL %q", kernel.ErrMalformed, s)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, fmt.Errorf("%w: XER REAL %q", kernel.ErrMalformed, s)
	}
	return f, nil
}

// encodeXERAttributes renders ` name="value"` pairs. With sortAttrs
// (CXER) they are sorted by name; duplicates are always rejected.
func encodeXERAttributes(attrs []XERAttribute, sortAttrs bool) (string, error) {
	if len(attrs) == 0 {
		return "", nil
	}
	attrs = append([]XERAttribute(nil), attrs...)
	if sortAttrs {
		sort.Slice(attrs, func(i, j int) bool { return attrs[i].Name < attrs[j].Name })
	}
	seen := map[string]bool{}
	var b strings.Builder
	for _, a := range attrs {
		if !validXERName(a.Name) {
			return "", fmt.Errorf("%w: XER attribute name %q", kernel.ErrMalformed, a.Name)
		}
		if seen[a.Name] {
			return "", fmt.Errorf("%w: XER duplicate attribute %q", kernel.ErrMalformed, a.Name)
		}
		seen[a.Name] = true
		b.WriteByte(' ')
		b.WriteString(a.Name)
		b.WriteString(`="`)
		if err := escapeCXERAttr(&b, a.Value); err != nil {
			return "", err
		}
		b.WriteByte('"')
	}
	return b.String(), nil
}

func validXMLChar(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || (r >= 0x20 && r != 0xfffe && r != 0xffff)
}

func escapeCXERText(b *strings.Builder, s string) error {
	for _, r := range s {
		if !validXMLChar(r) {
			return fmt.Errorf("%w: XER character %#x not valid in XML", kernel.ErrMalformed, r)
		}
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r':
			b.WriteString("&#13;")
		default:
			b.WriteRune(r)
		}
	}
	return nil
}

func escapeCXERAttr(b *strings.Builder, s string) error {
	for _, r := range s {
		if !validXMLChar(r) {
			return fmt.Errorf("%w: XER character %#x not valid in XML", kernel.ErrMalformed, r)
		}
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#9;")
		case '\n':
			b.WriteString("&#10;")
		case '\r':
			b.WriteString("&#13;")
		default:
			b.WriteRune(r)
		}
	}
	return nil
}

// EncodeCXER encodes v in canonical XER form (see file header).
func EncodeCXER(v *XERValue) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeCXER(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeCXER(buf *bytes.Buffer, v *XERValue, depth int) error {
	if v == nil {
		return fmt.Errorf("%w: CXER nil value", kernel.ErrMalformed)
	}
	if depth > DefaultMaxDepth {
		return fmt.Errorf("%w: CXER nesting deeper than %d", kernel.ErrTooLarge, DefaultMaxDepth)
	}
	if !validXERName(v.Name) {
		return fmt.Errorf("%w: CXER element name %q", kernel.ErrMalformed, v.Name)
	}
	attrs, err := encodeXERAttributes(v.Attributes, true)
	if err != nil {
		return err
	}
	open := "<" + v.Name + attrs + ">"
	empty := "<" + v.Name + attrs + "/>"
	closeTag := "</" + v.Name + ">"
	switch v.Kind {
	case XERInteger:
		if v.Int == nil {
			return fmt.Errorf("%w: CXER INTEGER %s has no value", kernel.ErrMalformed, v.Name)
		}
		buf.WriteString(open + v.Int.String() + closeTag)
	case XERBoolean:
		if v.Bool {
			buf.WriteString(open + "<true/>" + closeTag)
		} else {
			buf.WriteString(open + "<false/>" + closeTag)
		}
	case XEROctetString:
		buf.WriteString(open + strings.ToUpper(hex.EncodeToString(v.Bytes)) + closeTag)
	case XERNull:
		buf.WriteString(empty)
	case XEREnumerated:
		if !validXERName(v.String) {
			return fmt.Errorf("%w: CXER ENUMERATED identifier %q", kernel.ErrMalformed, v.String)
		}
		buf.WriteString(open + "<" + v.String + "/>" + closeTag)
	case XERReal:
		buf.WriteString(open + formatXERReal(v.Float) + closeTag)
	case XERString:
		var b strings.Builder
		if err := escapeCXERText(&b, v.String); err != nil {
			return err
		}
		buf.WriteString(open + b.String() + closeTag)
	case XERSequence:
		if len(v.Children) == 0 {
			buf.WriteString(empty)
			return nil
		}
		buf.WriteString(open)
		for _, c := range v.Children {
			if err := encodeCXER(buf, c, depth+1); err != nil {
				return err
			}
		}
		buf.WriteString(closeTag)
	case XERChoice:
		if len(v.Children) != 1 {
			return fmt.Errorf("%w: CXER CHOICE %s must hold exactly one alternative, has %d",
				kernel.ErrMalformed, v.Name, len(v.Children))
		}
		buf.WriteString(open)
		if err := encodeCXER(buf, v.Children[0], depth+1); err != nil {
			return err
		}
		buf.WriteString(closeTag)
	default:
		return fmt.Errorf("%w: CXER kind %d", kernel.ErrMalformed, v.Kind)
	}
	return nil
}

// DecodeCXER decodes canonical XER against template, rejecting any
// non-canonical input (whitespace, attribute order/quoting,
// escaping, empty-element form, …). Attributes are returned on the
// decoded values.
func DecodeCXER(data []byte, template *XERValue) (*XERValue, error) {
	v, err := decodeXERWithAttrs(data, template)
	if err != nil {
		return nil, err
	}
	canon, err := EncodeCXER(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, data) {
		return nil, fmt.Errorf("%w: not canonical XER (canonical form is %s)",
			kernel.ErrMalformed, canon)
	}
	return v, nil
}

// CanonicalizeCXER decodes XER (attributes allowed, whitespace and
// other basic-XER freedoms tolerated) and re-encodes it canonically.
func CanonicalizeCXER(data []byte, template *XERValue) ([]byte, error) {
	v, err := decodeXERWithAttrs(data, template)
	if err != nil {
		return nil, err
	}
	return EncodeCXER(v)
}

func decodeXERWithAttrs(data []byte, template *XERValue) (*XERValue, error) {
	if template == nil {
		return nil, fmt.Errorf("%w: CXER nil template", kernel.ErrMalformed)
	}
	root, err := parseXERDocumentMode(data, true)
	if err != nil {
		return nil, err
	}
	return decodeXERNode(root, template, 0)
}
