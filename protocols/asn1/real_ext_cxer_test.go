package asn1

import (
	"bytes"
	"math"
	"math/big"
	"testing"
)

func TestRealContentVectors(t *testing.T) {
	// X.690 examples / hand-derived canonical forms.
	cases := []struct {
		f    float64
		want []byte
	}{
		{0, []byte{}},
		{math.Copysign(0, -1), []byte{0x43}},
		{math.Inf(1), []byte{0x40}},
		{math.Inf(-1), []byte{0x41}},
		{math.NaN(), []byte{0x42}},
		{1, []byte{0x80, 0x00, 0x01}},        // 1 × 2^0
		{-1, []byte{0xc0, 0x00, 0x01}},       // sign bit
		{2, []byte{0x80, 0x01, 0x01}},        // 1 × 2^1 (odd mantissa)
		{0.5, []byte{0x80, 0xff, 0x01}},      // 1 × 2^-1
		{3, []byte{0x80, 0x00, 0x03}},        // 3 × 2^0
		{1.5, []byte{0x80, 0xff, 0x03}},      // 3 × 2^-1
		{-0.15625, []byte{0xc0, 0xfb, 0x05}}, // -5 × 2^-5
	}
	for _, c := range cases {
		got := EncodeRealContent(c.f)
		if !bytes.Equal(got, c.want) {
			t.Errorf("EncodeRealContent(%v) = %x, want %x", c.f, got, c.want)
		}
		back, err := DecodeRealContent(c.want)
		if err != nil {
			t.Errorf("DecodeRealContent(%x): %v", c.want, err)
			continue
		}
		if math.IsNaN(c.f) {
			if !math.IsNaN(back) {
				t.Errorf("NaN round trip = %v", back)
			}
		} else if back != c.f || math.Signbit(back) != math.Signbit(c.f) {
			t.Errorf("round trip %v -> %x -> %v", c.f, c.want, back)
		}
	}
	for _, f := range []float64{math.Pi, -math.E, 1e300, 1e-300, 123456789.125} {
		back, err := DecodeRealContent(EncodeRealContent(f))
		if err != nil || back != f {
			t.Errorf("round trip %v -> %v (%v)", f, back, err)
		}
	}
	// Non-canonical but valid: base 8, scaling, even mantissa.
	// 0x94 = binary, base8 (01), scaling 1 (01), 1-octet exponent;
	// exp 1, mantissa 2 => 2 × 8^1 × 2^1 = 32.
	if f, err := DecodeRealContent([]byte{0x94, 0x01, 0x02}); err != nil || f != 32 {
		t.Errorf("base8 REAL = %v %v, want 32", f, err)
	}
	// Exact value form.
	v, err := DecodeRealValue([]byte{0x80, 0x02, 0x03})
	if err != nil || v.Mantissa.Cmp(big.NewInt(3)) != 0 || v.Exponent != 2 {
		t.Errorf("DecodeRealValue = %+v %v", v, err)
	}
	for _, bad := range [][]byte{
		{0x01, '1'},     // decimal NR1: unsupported subset
		{0x80},          // no exponent/mantissa
		{0x80, 0x00},    // no mantissa
		{0x80, 0x00, 0}, // zero mantissa
		{0x40, 0x00},    // INF with extra
		{0xb0, 0x00, 1}, // reserved base
		{0x83, 0x00, 1}, // exponent length 0
	} {
		if _, err := DecodeRealContent(bad); err == nil {
			t.Errorf("DecodeRealContent(%x) accepted", bad)
		}
	}
	// DER canonicalizes REAL and rejects non-canonical DER.
	der, err := EncodeDER(&TLV{Tag: TagReal, Value: []byte{0x80, 0x00, 0x02}}) // 2, even mantissa
	if err != nil || !bytes.Equal(der, []byte{0x09, 0x03, 0x80, 0x01, 0x01}) {
		t.Errorf("EncodeDER REAL = %x %v", der, err)
	}
	if err := ValidateDER([]byte{0x09, 0x03, 0x80, 0x00, 0x02}); err == nil {
		t.Error("non-canonical REAL accepted as DER")
	}
	if err := ValidateDER([]byte{0x09, 0x03, 0x80, 0x01, 0x01}); err != nil {
		t.Errorf("canonical REAL rejected as DER: %v", err)
	}
}

func TestAPERExtensibilitySequenceChoiceEnum(t *testing.T) {
	// SEQUENCE { a INTEGER(0..10), ..., b UTF8String OPTIONAL,
	//            c BOOLEAN OPTIONAL } with b present, c absent,
	// plus a root field between extension bit and additions.
	w := NewAPERWriter()
	// Root-only first: extension bit 0, root value, done.
	if err := w.WriteSequenceExtensionBit(false); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteConstrainedInt(7, 0, 10); err != nil {
		t.Fatal(err)
	}
	r := NewAPERReader(w.Bytes())
	ext, err := r.ReadSequenceExtensionBit()
	if err != nil || ext {
		t.Fatalf("ext bit %v %v", ext, err)
	}
	if v, err := r.ReadConstrainedInt(0, 10); err != nil || v != 7 {
		t.Fatalf("root %d %v", v, err)
	}

	// With additions: bit 1, root field, bitmap [1,0,1], open types.
	sub := NewAPERWriter()
	if err := sub.WriteUTF8String("hi", 0, 10); err != nil {
		t.Fatal(err)
	}
	sub2 := NewAPERWriter()
	if err := sub2.WriteBool(true); err != nil {
		t.Fatal(err)
	}
	w = NewAPERWriter()
	_ = w.WriteSequenceExtensionBit(true)
	_ = w.WriteConstrainedInt(3, 0, 10) // root field
	if err := w.WriteSequenceExtensionAdditions(
		[]bool{true, false, true, false}, // trailing absent trimmed
		[][]byte{sub.Bytes(), nil, sub2.Bytes(), nil}); err != nil {
		t.Fatal(err)
	}
	r = NewAPERReader(w.Bytes())
	if ext, err = r.ReadSequenceExtensionBit(); err != nil || !ext {
		t.Fatalf("ext bit %v %v", ext, err)
	}
	if v, err := r.ReadConstrainedInt(0, 10); err != nil || v != 3 {
		t.Fatalf("root %d %v", v, err)
	}
	adds, err := r.ReadSequenceExtensionAdditions()
	if err != nil {
		t.Fatal(err)
	}
	if len(adds) != 3 || adds[1] != nil {
		t.Fatalf("adds %x", adds)
	}
	if s, err := NewAPERReader(adds[0]).ReadUTF8String(0, 10); err != nil || s != "hi" {
		t.Fatalf("addition b %q %v", s, err)
	}
	if b, err := NewAPERReader(adds[2]).ReadBool(); err != nil || !b {
		t.Fatalf("addition d %v %v", b, err)
	}
	if err := w.WriteSequenceExtensionAdditions([]bool{false}, [][]byte{nil}); err == nil {
		t.Error("all-absent additions accepted")
	}

	// Extensible ENUMERATED: root and extension (incl. >63 index).
	for _, idx := range []int{0, 2, 3, 66, 200} {
		w = NewAPERWriter()
		if err := w.WriteExtensibleEnumerated(idx, 3); err != nil {
			t.Fatal(err)
		}
		got, err := NewAPERReader(w.Bytes()).ReadExtensibleEnumerated(3)
		if err != nil || got != idx {
			t.Errorf("enum idx %d -> %d %v", idx, got, err)
		}
	}
	// Normally small boundary.
	for _, v := range []int64{0, 63, 64, 100000} {
		w = NewAPERWriter()
		_ = w.WriteNormallySmallInt(v)
		got, err := NewAPERReader(w.Bytes()).ReadNormallySmallInt()
		if err != nil || got != v {
			t.Errorf("nsnnwn %d -> %d %v", v, got, err)
		}
	}
	for _, n := range []int{1, 64, 65, 1000} {
		w = NewAPERWriter()
		_ = w.WriteNormallySmallLength(n)
		got, err := NewAPERReader(w.Bytes()).ReadNormallySmallLength()
		if err != nil || got != n {
			t.Errorf("ns length %d -> %d %v", n, got, err)
		}
	}

	// CHOICE root (inline) vs extension (open type).
	w = NewAPERWriter()
	isExt, err := w.WriteExtensibleChoiceIndex(1, 2)
	if err != nil || isExt {
		t.Fatalf("choice root %v %v", isExt, err)
	}
	_ = w.WriteConstrainedInt(9, 0, 15)
	r = NewAPERReader(w.Bytes())
	idx, isExt, err := r.ReadExtensibleChoiceIndex(2)
	if err != nil || idx != 1 || isExt {
		t.Fatalf("choice read %d %v %v", idx, isExt, err)
	}
	if v, _ := r.ReadConstrainedInt(0, 15); v != 9 {
		t.Fatalf("choice root value %d", v)
	}
	w = NewAPERWriter()
	isExt, err = w.WriteExtensibleChoiceIndex(5, 2)
	if err != nil || !isExt {
		t.Fatalf("choice ext %v %v", isExt, err)
	}
	_ = w.WriteOpenType([]byte{0xde, 0xad})
	r = NewAPERReader(w.Bytes())
	idx, isExt, err = r.ReadExtensibleChoiceIndex(2)
	if err != nil || idx != 5 || !isExt {
		t.Fatalf("choice ext read %d %v %v", idx, isExt, err)
	}
	if b, err := r.ReadOpenType(); err != nil || !bytes.Equal(b, []byte{0xde, 0xad}) {
		t.Fatalf("choice open type %x %v", b, err)
	}

	// APER REAL round trip incl. specials.
	for _, f := range []float64{0, 1.5, -2.25, math.Inf(1), 1e100} {
		w = NewAPERWriter()
		_ = w.WriteBool(true) // force unaligned start; REAL aligns
		_ = w.WriteReal(f)
		r = NewAPERReader(w.Bytes())
		_, _ = r.ReadBool()
		got, err := r.ReadReal()
		if err != nil || got != f {
			t.Errorf("APER REAL %v -> %v %v", f, got, err)
		}
	}
}

func TestCXERCanonical(t *testing.T) {
	v := XERSeq("Person",
		XERText("name", "A<&>\"'"),
		XERInt("age", 42),
		XERRealValue("score", 1.5),
	)
	v.Attributes = []XERAttribute{{Name: "zeta", Value: "1"}, {Name: "alpha", Value: "x\t\"y\""}}
	enc, err := EncodeCXER(v)
	if err != nil {
		t.Fatal(err)
	}
	want := `<Person alpha="x&#9;&quot;y&quot;" zeta="1"><name>A&lt;&amp;&gt;"'</name>` +
		`<age>42</age><score>1.5</score></Person>`
	if string(enc) != want {
		t.Fatalf("CXER =\n%s\nwant\n%s", enc, want)
	}
	tmpl := XERSeq("Person",
		&XERValue{Name: "name", Kind: XERString},
		&XERValue{Name: "age", Kind: XERInteger},
		&XERValue{Name: "score", Kind: XERReal},
	)
	got, err := DecodeCXER(enc, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Attributes) != 2 || got.Attributes[0].Name != "alpha" ||
		got.Attributes[0].Value != "x\t\"y\"" || got.Children[2].Float != 1.5 {
		t.Fatalf("decoded %+v attrs %+v", got.Children, got.Attributes)
	}
	// Non-canonical forms rejected by DecodeCXER, fixed by
	// CanonicalizeCXER.
	for _, doc := range []string{
		`<Person zeta="1" alpha="x&#9;&quot;y&quot;"><name>A&lt;&amp;&gt;"'</name><age>42</age><score>1.5</score></Person>`,        // attr order
		"<Person alpha=\"x&#9;&quot;y&quot;\" zeta=\"1\">\n<name>A&lt;&amp;&gt;\"'</name><age>42</age><score>1.5</score></Person>", // whitespace
		`<Person alpha='x&#9;&quot;y&quot;' zeta="1"><name>A&lt;&amp;&gt;"'</name><age>042</age><score>1.5</score></Person>`,       // quotes + leading zero
		`<!--c-->` + want,
	} {
		if _, err := DecodeCXER([]byte(doc), tmpl); err == nil {
			t.Errorf("DecodeCXER accepted non-canonical %q", doc)
		}
		canon, err := CanonicalizeCXER([]byte(doc), tmpl)
		if err != nil || string(canon) != want {
			t.Errorf("CanonicalizeCXER(%q) = %s %v", doc, canon, err)
		}
	}
	// Empty-element canonical form + duplicate attribute rejection.
	nullTmpl := &XERValue{Name: "n", Kind: XERNull}
	if _, err := DecodeCXER([]byte("<n></n>"), nullTmpl); err == nil {
		t.Error("CXER accepted <n></n> for NULL")
	}
	if _, err := DecodeCXER([]byte(`<n a="1" a="2"/>`), nullTmpl); err == nil {
		t.Error("CXER accepted duplicate attributes")
	}
	// Basic XER still rejects attributes (existing behaviour).
	if _, err := DecodeXER([]byte(`<n a="1"/>`), nullTmpl); err == nil {
		t.Error("basic XER accepted attributes")
	}
}
