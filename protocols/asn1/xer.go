package asn1

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Basic XER (X.693) subset: INTEGER, BOOLEAN, OCTET STRING, NULL,
// ENUMERATED (by identifier), UTF8String/IA5String/PrintableString
// (as XERString), SEQUENCE, and CHOICE, all with named types/fields
// as element names.
//
// Encoding follows basic XER: INTEGER as decimal text, BOOLEAN as
// the empty element <true/> or <false/>, OCTET STRING as contiguous
// uppercase hexadecimal, ENUMERATED as the empty element named by
// the identifier, SEQUENCE as child elements in field order, CHOICE
// as a single child element named by the chosen alternative.
//
// Decoding is schema-driven: the template XERValue supplies the
// expected name/kind and, for SEQUENCE, the fields in order; for
// CHOICE, the alternatives. Honest subset: every SEQUENCE field is
// required and in order (no OPTIONAL/DEFAULT presence handling, no
// extensibility), no BIT STRING/OID/time types, no ANY. Attributes
// can be encoded (XERValue.Attributes) but basic-XER decoding still
// rejects them; canonical XER (CXER, cxer.go) accepts and
// canonicalizes them. REAL is XERReal. Whitespace
// between elements and inside INTEGER/OCTET STRING text is ignored
// on decode, as basic XER permits; comments are skipped, DOCTYPE
// directives are rejected. Element names must be valid XML names
// (letters, '_', digits/'-'/'.' after the first character; ':' is
// rejected — no namespaces in this subset).

// XERKind is the ASN.1 type kind of an XERValue.
type XERKind int

const (
	XERInteger XERKind = iota
	XERBoolean
	XEROctetString
	XERNull
	XEREnumerated
	XERString // UTF8String / IA5String / PrintableString text
	XERSequence
	XERChoice
	XERReal
)

// XERAttribute is one XML attribute (CXER, cxer.go). Names follow
// the same rule as element names (no namespaces in this subset).
type XERAttribute struct {
	Name  string
	Value string
}

// XERValue is one named XER value, and also the decode template:
// for XERSequence Children are the fields (values or templates);
// for XERChoice Children holds the single chosen alternative in a
// value, or all alternatives in a template.
type XERValue struct {
	Name   string
	Kind   XERKind
	Int    *big.Int // XERInteger
	Bool   bool     // XERBoolean
	Bytes  []byte   // XEROctetString
	String string   // XEREnumerated identifier, XERString text
	Float  float64  // XERReal
	// Attributes are encoded on the element (sorted by EncodeCXER,
	// in given order by EncodeXER; decoded by DecodeCXER only).
	Attributes []XERAttribute
	Children   []*XERValue // XERSequence fields; XERChoice alternative(s)
}

// Constructors for values (and, with zero payloads, templates).

// XERInt builds an INTEGER value.
func XERInt(name string, v int64) *XERValue {
	return &XERValue{Name: name, Kind: XERInteger, Int: big.NewInt(v)}
}

// XERBigInt builds an INTEGER value from a big.Int.
func XERBigInt(name string, v *big.Int) *XERValue {
	return &XERValue{Name: name, Kind: XERInteger, Int: v}
}

// XERBool builds a BOOLEAN value.
func XERBool(name string, v bool) *XERValue {
	return &XERValue{Name: name, Kind: XERBoolean, Bool: v}
}

// XEROctets builds an OCTET STRING value.
func XEROctets(name string, b []byte) *XERValue {
	return &XERValue{Name: name, Kind: XEROctetString, Bytes: b}
}

// XEREnum builds an ENUMERATED value by identifier.
func XEREnum(name, identifier string) *XERValue {
	return &XERValue{Name: name, Kind: XEREnumerated, String: identifier}
}

// XERText builds a character-string value.
func XERText(name, s string) *XERValue {
	return &XERValue{Name: name, Kind: XERString, String: s}
}

// XERRealValue builds a REAL value.
func XERRealValue(name string, f float64) *XERValue {
	return &XERValue{Name: name, Kind: XERReal, Float: f}
}

// XERSeq builds a SEQUENCE value (or template) from its fields.
func XERSeq(name string, fields ...*XERValue) *XERValue {
	return &XERValue{Name: name, Kind: XERSequence, Children: fields}
}

// XERChoiceValue builds a CHOICE value holding one alternative.
func XERChoiceValue(name string, alt *XERValue) *XERValue {
	return &XERValue{Name: name, Kind: XERChoice, Children: []*XERValue{alt}}
}

// XERChoiceTemplate builds a CHOICE decode template from alternatives.
func XERChoiceTemplate(name string, alts ...*XERValue) *XERValue {
	return &XERValue{Name: name, Kind: XERChoice, Children: alts}
}

func validXERName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r >= 0x80:
		case i > 0 && ((r >= '0' && r <= '9') || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}

// EncodeXER encodes v as basic XER (compact, no XML declaration —
// basic XER values are elements, the declaration belongs to a
// containing document).
func EncodeXER(v *XERValue) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeXER(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeXER(buf *bytes.Buffer, v *XERValue, depth int) error {
	if v == nil {
		return fmt.Errorf("%w: XER nil value", kernel.ErrMalformed)
	}
	if depth > DefaultMaxDepth {
		return fmt.Errorf("%w: XER nesting deeper than %d", kernel.ErrTooLarge, DefaultMaxDepth)
	}
	if !validXERName(v.Name) {
		return fmt.Errorf("%w: XER element name %q", kernel.ErrMalformed, v.Name)
	}
	attrs, err := encodeXERAttributes(v.Attributes, false)
	if err != nil {
		return err
	}
	open := "<" + v.Name + attrs + ">"
	empty := "<" + v.Name + attrs + "/>"
	closeTag := "</" + v.Name + ">"
	switch v.Kind {
	case XERInteger:
		if v.Int == nil {
			return fmt.Errorf("%w: XER INTEGER %s has no value", kernel.ErrMalformed, v.Name)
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
			return fmt.Errorf("%w: XER ENUMERATED identifier %q", kernel.ErrMalformed, v.String)
		}
		buf.WriteString(open + "<" + v.String + "/>" + closeTag)
	case XERReal:
		buf.WriteString(open + formatXERReal(v.Float) + closeTag)
	case XERString:
		buf.WriteString(open)
		if err := xml.EscapeText(buf, []byte(v.String)); err != nil {
			return err
		}
		buf.WriteString(closeTag)
	case XERSequence:
		if len(v.Children) == 0 {
			buf.WriteString(empty)
			return nil
		}
		buf.WriteString(open)
		for _, c := range v.Children {
			if err := encodeXER(buf, c, depth+1); err != nil {
				return err
			}
		}
		buf.WriteString(closeTag)
	case XERChoice:
		if len(v.Children) != 1 {
			return fmt.Errorf("%w: XER CHOICE %s must hold exactly one alternative, has %d",
				kernel.ErrMalformed, v.Name, len(v.Children))
		}
		buf.WriteString(open)
		if err := encodeXER(buf, v.Children[0], depth+1); err != nil {
			return err
		}
		buf.WriteString(closeTag)
	default:
		return fmt.Errorf("%w: XER kind %d", kernel.ErrMalformed, v.Kind)
	}
	return nil
}

// xerNode is a generic parsed XML element (name, text, children).
type xerNode struct {
	name     string
	attrs    []XERAttribute
	text     strings.Builder
	children []*xerNode
}

// parseXERDocument parses exactly one root element.
func parseXERDocument(data []byte) (*xerNode, error) {
	return parseXERDocumentMode(data, false)
}

func parseXERDocumentMode(data []byte, allowAttrs bool) (*xerNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	var stack []*xerNode
	var root *xerNode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: XER XML: %v", kernel.ErrMalformed, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space != "" {
				return nil, fmt.Errorf("%w: XER namespaces unsupported (%s)", kernel.ErrMalformed, t.Name.Local)
			}
			if len(t.Attr) > 0 && !allowAttrs {
				return nil, fmt.Errorf("%w: XER attributes unsupported (<%s %s=...>)",
					kernel.ErrMalformed, t.Name.Local, t.Attr[0].Name.Local)
			}
			var attrs []XERAttribute
			for _, a := range t.Attr {
				if a.Name.Space != "" {
					return nil, fmt.Errorf("%w: XER attribute namespaces unsupported (%s)",
						kernel.ErrMalformed, a.Name.Local)
				}
				attrs = append(attrs, XERAttribute{Name: a.Name.Local, Value: a.Value})
			}
			if len(stack) > DefaultMaxDepth {
				return nil, fmt.Errorf("%w: XER nesting deeper than %d", kernel.ErrTooLarge, DefaultMaxDepth)
			}
			node := &xerNode{name: t.Name.Local, attrs: attrs}
			if len(stack) == 0 {
				if root != nil {
					return nil, fmt.Errorf("%w: XER multiple root elements", kernel.ErrMalformed)
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, node)
			}
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("%w: XER unbalanced </%s>", kernel.ErrMalformed, t.Name.Local)
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(t)) != "" {
					return nil, fmt.Errorf("%w: XER text outside root element", kernel.ErrMalformed)
				}
			} else {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.Comment:
			// Skipped.
		case xml.ProcInst:
			// XML declaration / processing instructions skipped.
		case xml.Directive:
			return nil, fmt.Errorf("%w: XER DOCTYPE/directives unsupported", kernel.ErrMalformed)
		}
	}
	if len(stack) != 0 || root == nil {
		return nil, fmt.Errorf("%w: XER no complete root element", kernel.ErrMalformed)
	}
	return root, nil
}

// DecodeXER decodes basic XER data against template (see file
// header). The returned value mirrors the template's structure.
func DecodeXER(data []byte, template *XERValue) (*XERValue, error) {
	if template == nil {
		return nil, fmt.Errorf("%w: XER nil template", kernel.ErrMalformed)
	}
	root, err := parseXERDocument(data)
	if err != nil {
		return nil, err
	}
	return decodeXERNode(root, template, 0)
}

func decodeXERNode(node *xerNode, tmpl *XERValue, depth int) (*XERValue, error) {
	if depth > DefaultMaxDepth {
		return nil, fmt.Errorf("%w: XER nesting deeper than %d", kernel.ErrTooLarge, DefaultMaxDepth)
	}
	if node.name != tmpl.Name {
		return nil, fmt.Errorf("%w: XER element <%s>, want <%s>", kernel.ErrMalformed, node.name, tmpl.Name)
	}
	out := &XERValue{Name: tmpl.Name, Kind: tmpl.Kind, Attributes: node.attrs}
	text := node.text.String()
	noChildren := func() error {
		if len(node.children) > 0 {
			return fmt.Errorf("%w: XER <%s> must not contain elements", kernel.ErrMalformed, node.name)
		}
		return nil
	}
	blankText := func() error {
		if strings.TrimSpace(text) != "" {
			return fmt.Errorf("%w: XER <%s> must not contain text", kernel.ErrMalformed, node.name)
		}
		return nil
	}
	switch tmpl.Kind {
	case XERInteger:
		if err := noChildren(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(text)
		v, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return nil, fmt.Errorf("%w: XER INTEGER %q", kernel.ErrMalformed, s)
		}
		out.Int = v
	case XERBoolean:
		if err := blankText(); err != nil {
			return nil, err
		}
		if len(node.children) != 1 || len(node.children[0].children) != 0 ||
			strings.TrimSpace(node.children[0].text.String()) != "" {
			return nil, fmt.Errorf("%w: XER BOOLEAN <%s> must contain <true/> or <false/>", kernel.ErrMalformed, node.name)
		}
		switch node.children[0].name {
		case "true":
			out.Bool = true
		case "false":
			out.Bool = false
		default:
			return nil, fmt.Errorf("%w: XER BOOLEAN <%s> contains <%s>", kernel.ErrMalformed, node.name, node.children[0].name)
		}
	case XEROctetString:
		if err := noChildren(); err != nil {
			return nil, err
		}
		s := strings.Join(strings.Fields(text), "")
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%w: XER OCTET STRING hex: %v", kernel.ErrMalformed, err)
		}
		out.Bytes = b
	case XERNull:
		if err := noChildren(); err != nil {
			return nil, err
		}
		if err := blankText(); err != nil {
			return nil, err
		}
	case XEREnumerated:
		if err := blankText(); err != nil {
			return nil, err
		}
		if len(node.children) != 1 || len(node.children[0].children) != 0 ||
			strings.TrimSpace(node.children[0].text.String()) != "" {
			return nil, fmt.Errorf("%w: XER ENUMERATED <%s> must contain one identifier element", kernel.ErrMalformed, node.name)
		}
		out.String = node.children[0].name
	case XERReal:
		if err := noChildren(); err != nil {
			return nil, err
		}
		f, err := parseXERReal(strings.TrimSpace(text))
		if err != nil {
			return nil, err
		}
		out.Float = f
	case XERString:
		if err := noChildren(); err != nil {
			return nil, err
		}
		out.String = text
	case XERSequence:
		if err := blankText(); err != nil {
			return nil, err
		}
		if len(node.children) != len(tmpl.Children) {
			return nil, fmt.Errorf("%w: XER SEQUENCE <%s> has %d fields, template has %d (all fields required in this subset)",
				kernel.ErrMalformed, node.name, len(node.children), len(tmpl.Children))
		}
		for i, fieldTmpl := range tmpl.Children {
			child, err := decodeXERNode(node.children[i], fieldTmpl, depth+1)
			if err != nil {
				return nil, err
			}
			out.Children = append(out.Children, child)
		}
	case XERChoice:
		if err := blankText(); err != nil {
			return nil, err
		}
		if len(node.children) != 1 {
			return nil, fmt.Errorf("%w: XER CHOICE <%s> must contain exactly one alternative", kernel.ErrMalformed, node.name)
		}
		alt := node.children[0]
		for _, altTmpl := range tmpl.Children {
			if altTmpl.Name == alt.name {
				child, err := decodeXERNode(alt, altTmpl, depth+1)
				if err != nil {
					return nil, err
				}
				out.Children = []*XERValue{child}
				return out, nil
			}
		}
		return nil, fmt.Errorf("%w: XER CHOICE <%s> alternative <%s> not in template", kernel.ErrMalformed, node.name, alt.name)
	default:
		return nil, fmt.Errorf("%w: XER kind %d", kernel.ErrMalformed, tmpl.Kind)
	}
	return out, nil
}
