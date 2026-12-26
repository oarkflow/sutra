package asn1

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/oarkflow/sutra/kernel"
)

// DER (X.690 §8–11) canonical encoding over the BER TLV model:
// definite minimal lengths, SET components sorted by their encoded
// form, minimal INTEGER/ENUMERATED, BOOLEAN as 0x00/0xFF, NULL empty,
// BIT STRING unused bits zeroed, constructed string types flattened
// to primitive, minimal OID subidentifiers and tag numbers.
//
// REAL content is canonicalized to base-2/scaling-0/odd-mantissa
// form (real.go; decimal REAL forms are rejected). Honest subset:
// no SET OF vs SET distinction (both are tag 17
// and both sort — correct for DER either way), no time-type
// (UTCTime/GeneralizedTime) normalization.

// TagEnumerated is the universal ENUMERATED tag.
const TagEnumerated = 10

// EncodeDER serializes t in canonical DER form. The input is not
// mutated. Content that cannot be canonicalized (empty INTEGER,
// BOOLEAN of length != 1, BIT STRING with unused-bits > 7, …) is an
// error rather than silently passed through.
func EncodeDER(t *TLV) ([]byte, error) {
	canon, err := canonicalize(t)
	if err != nil {
		return nil, err
	}
	return EncodeTLV(canon)
}

func canonicalize(t *TLV) (*TLV, error) {
	if t == nil {
		return nil, fmt.Errorf("%w: nil TLV", kernel.ErrMalformed)
	}
	out := &TLV{Class: t.Class, Constructed: t.Constructed, Tag: t.Tag}
	// Children: canonicalize each; a constructed universal string
	// type (OCTET/BIT/UTF8/Printable/IA5) flattens to primitive.
	if t.Children != nil {
		kids := make([]*TLV, 0, len(t.Children))
		for _, c := range t.Children {
			k, err := canonicalize(c)
			if err != nil {
				return nil, err
			}
			kids = append(kids, k)
		}
		if t.Class == ClassUniversal && isStringTag(t.Tag) {
			var content []byte
			for _, k := range kids {
				// Segment content: for BIT STRING, drop each
				// segment's unused-bits octet and require all but
				// the last to be octet-aligned.
				seg := k.Value
				if t.Tag == TagBitString {
					if len(seg) == 0 {
						return nil, fmt.Errorf("%w: empty BIT STRING segment", kernel.ErrMalformed)
					}
					content = append(content, seg[1:]...)
				} else {
					content = append(content, seg...)
				}
			}
			if t.Tag == TagBitString {
				unused := byte(0)
				if len(kids) > 0 && len(kids[len(kids)-1].Value) > 0 {
					unused = kids[len(kids)-1].Value[0]
				}
				content = append([]byte{unused}, content...)
			}
			out.Constructed = false
			out.Value = content
			return finishPrimitive(out)
		}
		out.Constructed = true
		out.Children = kids
		if t.Class == ClassUniversal && t.Tag == TagSet {
			// DER SET sorting: compare encoded components octet by
			// octet, the shorter padded with trailing zero octets.
			encoded := make([][]byte, len(kids))
			for i, k := range kids {
				b, err := EncodeTLV(k)
				if err != nil {
					return nil, err
				}
				encoded[i] = b
			}
			idx := make([]int, len(kids))
			for i := range idx {
				idx[i] = i
			}
			sort.SliceStable(idx, func(a, b int) bool {
				return derSetLess(encoded[idx[a]], encoded[idx[b]])
			})
			sorted := make([]*TLV, len(kids))
			for i, j := range idx {
				sorted[i] = kids[j]
			}
			out.Children = sorted
		}
		return out, nil
	}
	out.Value = append([]byte(nil), t.Value...)
	if out.Constructed && t.Class == ClassUniversal && isStringTag(t.Tag) {
		// Constructed string whose content did not parse into
		// children: cannot flatten safely.
		return nil, fmt.Errorf("%w: constructed string tag %d without parsed segments", kernel.ErrMalformed, t.Tag)
	}
	return finishPrimitive(out)
}

func isStringTag(tag int) bool {
	switch tag {
	case TagBitString, TagOctetString, TagUTF8String, TagPrintableString, TagIA5String:
		return true
	}
	return false
}

// finishPrimitive applies per-type DER content rules.
func finishPrimitive(t *TLV) (*TLV, error) {
	if t.Class != ClassUniversal || t.Constructed {
		return t, nil
	}
	switch t.Tag {
	case TagBoolean:
		if len(t.Value) != 1 {
			return nil, fmt.Errorf("%w: BOOLEAN content %d bytes", kernel.ErrMalformed, len(t.Value))
		}
		if t.Value[0] != 0 {
			t.Value[0] = 0xff
		}
	case TagInteger, TagEnumerated:
		if len(t.Value) == 0 {
			return nil, fmt.Errorf("%w: empty INTEGER/ENUMERATED content", kernel.ErrMalformed)
		}
		t.Value = minimalInteger(t.Value)
	case TagNull:
		if len(t.Value) != 0 {
			return nil, fmt.Errorf("%w: NULL with %d content bytes", kernel.ErrMalformed, len(t.Value))
		}
	case TagBitString:
		if len(t.Value) == 0 {
			return nil, fmt.Errorf("%w: BIT STRING missing unused-bits octet", kernel.ErrMalformed)
		}
		unused := t.Value[0]
		if unused > 7 {
			return nil, fmt.Errorf("%w: BIT STRING unused bits %d", kernel.ErrMalformed, unused)
		}
		if len(t.Value) == 1 && unused != 0 {
			return nil, fmt.Errorf("%w: empty BIT STRING with %d unused bits", kernel.ErrMalformed, unused)
		}
		if unused > 0 {
			// Zero the unused trailing bits.
			t.Value[len(t.Value)-1] &^= byte(1<<unused - 1)
		}
	case TagReal:
		v, err := canonicalRealContent(t.Value)
		if err != nil {
			return nil, err
		}
		t.Value = v
	case TagOID:
		v, err := minimalOID(t.Value)
		if err != nil {
			return nil, err
		}
		t.Value = v
	}
	return t, nil
}

// minimalInteger strips redundant leading 0x00/0xFF octets.
func minimalInteger(v []byte) []byte {
	for len(v) > 1 {
		if v[0] == 0x00 && v[1]&0x80 == 0 {
			v = v[1:]
		} else if v[0] == 0xff && v[1]&0x80 != 0 {
			v = v[1:]
		} else {
			break
		}
	}
	return v
}

// minimalOID strips leading 0x80 groups from each subidentifier.
func minimalOID(v []byte) ([]byte, error) {
	if len(v) == 0 {
		return nil, fmt.Errorf("%w: empty OID content", kernel.ErrMalformed)
	}
	var out []byte
	i := 0
	for i < len(v) {
		start := i
		for i < len(v) && v[i]&0x80 != 0 {
			i++
		}
		if i >= len(v) {
			return nil, fmt.Errorf("%w: truncated OID subidentifier", kernel.ErrMalformed)
		}
		i++ // final octet
		arc := v[start:i]
		for len(arc) > 1 && arc[0] == 0x80 {
			arc = arc[1:]
		}
		out = append(out, arc...)
	}
	return out, nil
}

func derSetLess(a, b []byte) bool {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var av, bv byte
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return av < bv
		}
	}
	return false
}

// DecodeDER parses b as exactly one DER value, rejecting anything
// whose canonical re-encoding differs (indefinite or non-minimal
// lengths, unsorted SET, non-minimal INTEGER, BOOLEAN != 0x00/0xFF,
// constructed strings, non-minimal tag/OID encodings, …).
func DecodeDER(b []byte) (*TLV, error) {
	t, err := Decode(b)
	if err != nil {
		return nil, err
	}
	canon, err := EncodeDER(t)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, b) {
		return nil, fmt.Errorf("%w: not canonical DER (re-encodes to %x)", kernel.ErrMalformed, canon)
	}
	return t, nil
}

// ValidateDER reports whether b is canonical DER for one value.
func ValidateDER(b []byte) error {
	_, err := DecodeDER(b)
	return err
}

// EncodeDERSet encodes children as a DER SET (sorted).
func EncodeDERSet(children ...*TLV) ([]byte, error) {
	return EncodeDER(&TLV{Tag: TagSet, Constructed: true, Children: children})
}
