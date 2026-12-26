package asn1

import (
	"bytes"
	"math/big"
	"strings"
	"testing"
)

func TestAPERAlignmentRules(t *testing.T) {
	// BOOLEAN (1 bit) then INTEGER(0..255) (8 bits, unaligned range
	// ≤256): true, 0xAB -> bits 1 10101011 -> 0xD5 0x80.
	w := NewAPERWriter()
	if err := w.WriteBool(true); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteConstrainedInt(0xab, 0, 255); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0xd5, 0x80}) {
		t.Fatalf("bool+int8 = %x, want d580", got)
	}

	// BOOLEAN then INTEGER(0..1000): range 1001 >256, so aligned
	// two octets: 0x80 (bool+pad), 0x01 0xF4 for 500.
	w = NewAPERWriter()
	_ = w.WriteBool(true)
	if err := w.WriteConstrainedInt(500, 0, 1000); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x80, 0x01, 0xf4}) {
		t.Fatalf("bool+int1000 = %x, want 8001f4", got)
	}
	r := NewAPERReader(w.Bytes())
	if b, err := r.ReadBool(); err != nil || !b {
		t.Fatalf("read bool %v %v", b, err)
	}
	if v, err := r.ReadConstrainedInt(0, 1000); err != nil || v != 500 {
		t.Fatalf("read int %d %v", v, err)
	}

	// Non-zero padding is rejected.
	r = NewAPERReader([]byte{0xff, 0x01, 0xf4})
	_, _ = r.ReadBool()
	if _, err := r.ReadConstrainedInt(0, 1000); err == nil {
		t.Fatal("non-zero APER padding accepted")
	}

	// Range > 65536: aligned octet-count prefix. Bool false, then
	// INTEGER(0..100000) = 70000 = 0x011170 (3 octets).
	w = NewAPERWriter()
	_ = w.WriteBool(false)
	if err := w.WriteConstrainedInt(70000, 0, 100000); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x00, 0x03, 0x01, 0x11, 0x70}) {
		t.Fatalf("big constrained = %x, want 0003011170", got)
	}
	r = NewAPERReader(w.Bytes())
	_, _ = r.ReadBool()
	if v, err := r.ReadConstrainedInt(0, 100000); err != nil || v != 70000 {
		t.Fatalf("read big constrained %d %v", v, err)
	}

	// Out-of-range offset on the wire is an error.
	r = NewAPERReader([]byte{0xff})
	if _, err := r.ReadConstrainedInt(0, 200); err == nil {
		t.Fatal("offset 255 in 0..200 accepted")
	}
}

func TestAPEROctetStringAndLengthDeterminants(t *testing.T) {
	// Fixed SIZE(2): unaligned. Bool true + "AB" -> 1 01000001
	// 01000010 -> bits: 10100000 10100001 0 -> a0 a1 00.
	w := NewAPERWriter()
	_ = w.WriteBool(true)
	if err := w.WriteOctetString([]byte("AB"), 2, 2); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0xa0, 0xa1, 0x00}) {
		t.Fatalf("fixed2 = %x, want a0a100", got)
	}
	r := NewAPERReader(w.Bytes())
	_, _ = r.ReadBool()
	if b, err := r.ReadOctetString(2, 2); err != nil || string(b) != "AB" {
		t.Fatalf("read fixed2 %q %v", b, err)
	}

	// Fixed SIZE(4): aligned. Bool true -> 0x80, then bytes.
	w = NewAPERWriter()
	_ = w.WriteBool(true)
	_ = w.WriteOctetString([]byte("WXYZ"), 4, 4)
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x80, 'W', 'X', 'Y', 'Z'}) {
		t.Fatalf("fixed4 = %x", got)
	}

	// Constrained SIZE(0..10): length in 4 bits, contents aligned
	// (max > 2). Length 3 -> 0011 then pad -> 0x30, then "abc".
	w = NewAPERWriter()
	_ = w.WriteOctetString([]byte("abc"), 0, 10)
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x30, 'a', 'b', 'c'}) {
		t.Fatalf("constrained = %x, want 30 616263", got)
	}
	r = NewAPERReader(w.Bytes())
	if b, err := r.ReadOctetString(0, 10); err != nil || string(b) != "abc" {
		t.Fatalf("read constrained %q %v", b, err)
	}

	// Unconstrained: general length determinant forms.
	for _, tc := range []struct {
		n    int
		head []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x80, 0x80}},
		{16383, []byte{0xbf, 0xff}},
	} {
		w = NewAPERWriter()
		data := bytes.Repeat([]byte{0x5a}, tc.n)
		if err := w.WriteOctetString(data, 0, -1); err != nil {
			t.Fatal(err)
		}
		enc := w.Bytes()
		if !bytes.HasPrefix(enc, tc.head) || len(enc) != len(tc.head)+tc.n {
			t.Fatalf("n=%d head %x len %d", tc.n, enc[:min(len(enc), 4)], len(enc))
		}
		r = NewAPERReader(enc)
		got, err := r.ReadOctetString(0, -1)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("n=%d round trip err=%v equal=%v", tc.n, err, bytes.Equal(got, data))
		}
	}

	// Fragmentation above 16383: 20000 bytes = 0xC1, 16384 bytes,
	// determinant 3616 = 0x8E20, remaining bytes.
	data := make([]byte, 20000)
	for i := range data {
		data[i] = byte(i)
	}
	w = NewAPERWriter()
	if err := w.WriteOctetString(data, 0, -1); err != nil {
		t.Fatal(err)
	}
	enc := w.Bytes()
	if enc[0] != 0xc1 {
		t.Fatalf("fragment determinant %x, want c1", enc[0])
	}
	if !bytes.Equal(enc[1+16384:1+16384+2], []byte{0x8e, 0x20}) {
		t.Fatalf("second determinant %x, want 8e20", enc[1+16384:1+16384+2])
	}
	r = NewAPERReader(enc)
	got, err := r.ReadOctetString(0, -1)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("fragmented round trip err=%v equal=%v", err, bytes.Equal(got, data))
	}
}

func TestAPERBitIA5AndIntegers(t *testing.T) {
	// BIT STRING SIZE(0..32), 5 bits 10110: length 5 in 6 bits
	// (000101), align (max > 16) -> 00010100 = 0x14, then 10110000.
	w := NewAPERWriter()
	if err := w.WriteBitString([]byte{0xb0}, 5, 0, 32); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x14, 0xb0}) {
		t.Fatalf("bitstring = %x, want 14b0", got)
	}
	r := NewAPERReader(w.Bytes())
	b, n, err := r.ReadBitString(0, 32)
	if err != nil || n != 5 || !bytes.Equal(b, []byte{0xb0}) {
		t.Fatalf("read bitstring %x %d %v", b, n, err)
	}

	// IA5String SIZE(2) fixed, unaligned 7-bit chars: 'A'=0x41,
	// 'B'=0x42 -> 1000001 1000010 -> 10000011 00001000 = 0x83 0x08.
	w = NewAPERWriter()
	if err := w.WriteIA5String("AB", 2, 2); err != nil {
		t.Fatal(err)
	}
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x83, 0x08}) {
		t.Fatalf("ia5 = %x, want 8308", got)
	}
	r = NewAPERReader(w.Bytes())
	if s, err := r.ReadIA5String(2, 2); err != nil || s != "AB" {
		t.Fatalf("read ia5 %q %v", s, err)
	}
	if err := NewAPERWriter().WriteIA5String("héllo", 0, 10); err == nil {
		t.Fatal("non-IA5 character accepted")
	}

	// Semi-constrained and unconstrained integers.
	w = NewAPERWriter()
	_ = w.WriteBool(true) // force alignment padding
	if err := w.WriteSemiConstrainedInt(300, 10); err != nil {
		t.Fatal(err)
	}
	// 0x80 pad, count 2, offset 290 = 0x0122.
	if got := w.Bytes(); !bytes.Equal(got, []byte{0x80, 0x02, 0x01, 0x22}) {
		t.Fatalf("semi = %x, want 80020122", got)
	}
	r = NewAPERReader(w.Bytes())
	_, _ = r.ReadBool()
	if v, err := r.ReadSemiConstrainedInt(10); err != nil || v != 300 {
		t.Fatalf("read semi %d %v", v, err)
	}

	for _, v := range []int64{0, 127, 128, -1, -129, 1 << 40} {
		w = NewAPERWriter()
		if err := w.WriteUnconstrainedInt(big.NewInt(v)); err != nil {
			t.Fatal(err)
		}
		r = NewAPERReader(w.Bytes())
		got, err := r.ReadUnconstrainedInt()
		if err != nil || got.Int64() != v {
			t.Fatalf("unconstrained %d -> %v %v", v, got, err)
		}
	}

	// Enumerated + UTF8String round trip in a composed sequence:
	// preamble bool, enum(4 values), utf8 SIZE(0..20).
	w = NewAPERWriter()
	_ = w.WriteBool(true)
	_ = w.WriteEnumerated(2, 4)
	_ = w.WriteUTF8String("hé", 0, 20)
	r = NewAPERReader(w.Bytes())
	if b, _ := r.ReadBool(); !b {
		t.Fatal("preamble")
	}
	if idx, err := r.ReadEnumerated(4); err != nil || idx != 2 {
		t.Fatalf("enum %d %v", idx, err)
	}
	if s, err := r.ReadUTF8String(0, 20); err != nil || s != "hé" {
		t.Fatalf("utf8 %q %v", s, err)
	}
}

func TestXERRoundTrip(t *testing.T) {
	// Person ::= SEQUENCE { name UTF8String, age INTEGER,
	//   active BOOLEAN, key OCTET STRING, role ENUMERATED,
	//   contact CHOICE { email UTF8String, phone IA5String } }
	person := XERSeq("Person",
		XERText("name", "Sujit <&>"),
		XERInt("age", 42),
		XERBool("active", true),
		XEROctets("key", []byte{0xde, 0xad, 0xbe, 0xef}),
		XEREnum("role", "admin"),
		XERChoiceValue("contact", XERText("email", "a@b.example")),
	)
	enc, err := EncodeXER(person)
	if err != nil {
		t.Fatal(err)
	}
	want := "<Person><name>Sujit &lt;&amp;&gt;</name><age>42</age>" +
		"<active><true/></active><key>DEADBEEF</key>" +
		"<role><admin/></role><contact><email>a@b.example</email></contact></Person>"
	if string(enc) != want {
		t.Fatalf("xer =\n%s\nwant\n%s", enc, want)
	}

	tmpl := XERSeq("Person",
		&XERValue{Name: "name", Kind: XERString},
		&XERValue{Name: "age", Kind: XERInteger},
		&XERValue{Name: "active", Kind: XERBoolean},
		&XERValue{Name: "key", Kind: XEROctetString},
		&XERValue{Name: "role", Kind: XEREnumerated},
		XERChoiceTemplate("contact",
			&XERValue{Name: "email", Kind: XERString},
			&XERValue{Name: "phone", Kind: XERString}),
	)
	// Decode with whitespace, lowercase spaced hex, phone choice.
	doc := []byte(`<Person>
  <name>X</name> <age> -7 </age> <active><false/></active>
  <key>de ad be ef</key> <role><guest/></role>
  <contact><phone>123</phone></contact>
</Person>`)
	got, err := DecodeXER(doc, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	if got.Children[0].String != "X" || got.Children[1].Int.Int64() != -7 ||
		got.Children[2].Bool || !bytes.Equal(got.Children[3].Bytes, []byte{0xde, 0xad, 0xbe, 0xef}) ||
		got.Children[4].String != "guest" ||
		got.Children[5].Children[0].Name != "phone" ||
		got.Children[5].Children[0].String != "123" {
		t.Fatalf("decoded %+v", got.Children)
	}

	// Round trip the encoded form.
	got, err = DecodeXER(enc, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	if got.Children[0].String != "Sujit <&>" || got.Children[1].Int.Int64() != 42 ||
		!got.Children[2].Bool || got.Children[5].Children[0].String != "a@b.example" {
		t.Fatalf("round trip %+v", got.Children)
	}
}

func TestXERErrors(t *testing.T) {
	intTmpl := &XERValue{Name: "n", Kind: XERInteger}
	for _, doc := range []string{
		"<n>abc</n>", "<m>1</m>", "<n>1</n><n>2</n>", "text<n>1</n>",
		"<n a=\"1\">1</n>", "<!DOCTYPE n><n>1</n>", "<n><x/></n>", "",
	} {
		if _, err := DecodeXER([]byte(doc), intTmpl); err == nil {
			t.Errorf("DecodeXER(%q) accepted", doc)
		}
	}
	boolTmpl := &XERValue{Name: "b", Kind: XERBoolean}
	if _, err := DecodeXER([]byte("<b>true</b>"), boolTmpl); err == nil {
		t.Error("BOOLEAN as text accepted (basic XER needs <true/>)")
	}
	if _, err := DecodeXER([]byte("<b><yes/></b>"), boolTmpl); err == nil {
		t.Error("BOOLEAN <yes/> accepted")
	}
	choiceTmpl := XERChoiceTemplate("c", &XERValue{Name: "a", Kind: XERInteger})
	if _, err := DecodeXER([]byte("<c><zzz>1</zzz></c>"), choiceTmpl); err == nil {
		t.Error("unknown CHOICE alternative accepted")
	}
	seqTmpl := XERSeq("s", &XERValue{Name: "a", Kind: XERInteger},
		&XERValue{Name: "b", Kind: XERInteger})
	if _, err := DecodeXER([]byte("<s><a>1</a></s>"), seqTmpl); err == nil {
		t.Error("missing SEQUENCE field accepted")
	}
	if _, err := EncodeXER(&XERValue{Name: "1bad", Kind: XERInteger, Int: big.NewInt(1)}); err == nil {
		t.Error("invalid element name encoded")
	}
	if _, err := EncodeXER(XERChoiceValue("c", nil)); err == nil {
		t.Error("CHOICE with nil alternative encoded")
	}
	// NULL and empty SEQUENCE encode as empty elements.
	enc, err := EncodeXER(XERSeq("empty"))
	if err != nil || string(enc) != "<empty/>" {
		t.Fatalf("empty seq %s %v", enc, err)
	}
	if !strings.Contains(string(enc), "empty") {
		t.Fatal(enc)
	}
}
