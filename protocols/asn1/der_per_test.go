package asn1

import (
	"bytes"
	"testing"
)

func mustTLV(t *testing.T, b []byte) *TLV {
	t.Helper()
	tlv, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return tlv
}

func TestDERCanonicalization(t *testing.T) {
	// Non-minimal INTEGER 0x00 0x7f -> 0x7f; negative redundant 0xff.
	der, err := EncodeDER(&TLV{Tag: TagInteger, Value: []byte{0x00, 0x00, 0x7f}})
	if err != nil || !bytes.Equal(der, []byte{0x02, 0x01, 0x7f}) {
		t.Errorf("int der %x %v", der, err)
	}
	der, _ = EncodeDER(&TLV{Tag: TagInteger, Value: []byte{0xff, 0xff, 0x80}})
	if !bytes.Equal(der, []byte{0x02, 0x01, 0x80}) {
		t.Errorf("neg int der %x", der)
	}
	// Needed leading zero is kept (128).
	der, _ = EncodeDER(&TLV{Tag: TagInteger, Value: []byte{0x00, 0x80}})
	if !bytes.Equal(der, []byte{0x02, 0x02, 0x00, 0x80}) {
		t.Errorf("128 der %x", der)
	}
	// BOOLEAN any nonzero -> 0xFF.
	der, _ = EncodeDER(&TLV{Tag: TagBoolean, Value: []byte{0x01}})
	if !bytes.Equal(der, []byte{0x01, 0x01, 0xff}) {
		t.Errorf("bool der %x", der)
	}
	// BIT STRING unused bits zeroed: 3 unused, 0xff -> 0xf8.
	der, _ = EncodeDER(&TLV{Tag: TagBitString, Value: []byte{0x03, 0xff}})
	if !bytes.Equal(der, []byte{0x03, 0x02, 0x03, 0xf8}) {
		t.Errorf("bitstring der %x", der)
	}
	// Constructed OCTET STRING flattens to primitive.
	der, err = EncodeDER(mustTLV(t, []byte{0x24, 0x08, 0x04, 0x02, 'h', 'i', 0x04, 0x02, '!', '!'}))
	if err != nil || !bytes.Equal(der, []byte{0x04, 0x04, 'h', 'i', '!', '!'}) {
		t.Errorf("constructed octet der %x %v", der, err)
	}
	// Errors, not pass-through.
	for _, bad := range []*TLV{
		{Tag: TagInteger},
		{Tag: TagBoolean, Value: []byte{1, 2}},
		{Tag: TagNull, Value: []byte{0}},
		{Tag: TagBitString, Value: []byte{8, 0xff}},
		{Tag: TagOID, Value: []byte{0x86}}, // truncated arc
	} {
		if _, err := EncodeDER(bad); err == nil {
			t.Errorf("EncodeDER(%+v) succeeded", bad)
		}
	}
}

func TestDERSetSorting(t *testing.T) {
	// SET { INTEGER 2, INTEGER 1, BOOLEAN true } sorts by encoding:
	// 01 01 FF < 02 01 01 < 02 01 02.
	der, err := EncodeDERSet(
		&TLV{Tag: TagInteger, Value: []byte{2}},
		&TLV{Tag: TagInteger, Value: []byte{1}},
		&TLV{Tag: TagBoolean, Value: []byte{0xff}},
	)
	want := []byte{0x31, 0x09, 0x01, 0x01, 0xff, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
	if err != nil || !bytes.Equal(der, want) {
		t.Fatalf("set der %x want %x (%v)", der, want, err)
	}
	// Input order not mutated.
	kids := []*TLV{{Tag: TagInteger, Value: []byte{2}}, {Tag: TagInteger, Value: []byte{1}}}
	if _, err := EncodeDERSet(kids...); err != nil {
		t.Fatal(err)
	}
	if kids[0].Value[0] != 2 {
		t.Error("EncodeDER mutated input order")
	}
	// Nested SET inside SEQUENCE canonicalizes recursively.
	seq, err := EncodeDER(&TLV{Tag: TagSequence, Constructed: true, Children: []*TLV{
		{Tag: TagSet, Constructed: true, Children: []*TLV{
			{Tag: TagUTF8String, Value: []byte("b")},
			{Tag: TagUTF8String, Value: []byte("a")},
		}},
	}})
	want = []byte{0x30, 0x08, 0x31, 0x06, 0x0c, 0x01, 'a', 0x0c, 0x01, 'b'}
	if err != nil || !bytes.Equal(seq, want) {
		t.Errorf("nested set %x want %x (%v)", seq, want, err)
	}
	// SEQUENCE order is preserved (not sorted).
	seq, _ = EncodeDER(&TLV{Tag: TagSequence, Constructed: true, Children: []*TLV{
		{Tag: TagInteger, Value: []byte{2}},
		{Tag: TagInteger, Value: []byte{1}},
	}})
	if !bytes.Equal(seq, []byte{0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}) {
		t.Errorf("sequence reordered: %x", seq)
	}
}

func TestDecodeDERRejectsNonCanonical(t *testing.T) {
	good := [][]byte{
		{0x02, 0x01, 0x7f},
		{0x01, 0x01, 0xff},
		{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02},
		{0x30, 0x03, 0x02, 0x01, 0x05},
		EncodeInteger(-129),
	}
	for _, b := range good {
		if err := ValidateDER(b); err != nil {
			t.Errorf("ValidateDER(%x): %v", b, err)
		}
	}
	bad := [][]byte{
		{0x02, 0x02, 0x00, 0x7f},                         // non-minimal integer
		{0x01, 0x01, 0x01},                               // boolean not 0xFF
		{0x02, 0x81, 0x01, 0x7f},                         // long-form length for 1
		{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00},       // indefinite length
		{0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01}, // unsorted SET
		{0x24, 0x03, 0x04, 0x01, 'x'},                    // constructed octet string
		{0x03, 0x02, 0x03, 0xff},                         // unused bits not zero
		{0x1f, 0x80, 0x1f, 0x00},                         // non-minimal tag number
		{0x06, 0x02, 0x80, 0x2a},                         // non-minimal OID arc
		{0x05, 0x01, 0x00},                               // NULL with content
	}
	for _, b := range bad {
		if err := ValidateDER(b); err == nil {
			t.Errorf("ValidateDER(%x) succeeded", b)
		}
		// …while plain BER Decode still accepts most of them.
	}
}

func TestPERConstrainedIntAndBool(t *testing.T) {
	// bool(1) + int 0..15 (4 bits) =5, enumerated of 4 (2 bits) =2:
	// bits 1 0101 10 -> 0xAA + padding 0... first byte 10101100=0xAC.
	w := NewPERWriter()
	if err := w.WriteBool(true); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteConstrainedInt(5, 0, 15); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteEnumerated(2, 4); err != nil {
		t.Fatal(err)
	}
	if w.BitLen() != 7 || !bytes.Equal(w.Bytes(), []byte{0xac}) {
		t.Fatalf("per bits %x len %d", w.Bytes(), w.BitLen())
	}
	r := NewPERReader(w.Bytes())
	if b, err := r.ReadBool(); err != nil || !b {
		t.Errorf("bool %v %v", b, err)
	}
	if v, err := r.ReadConstrainedInt(0, 15); err != nil || v != 5 {
		t.Errorf("int %d %v", v, err)
	}
	if v, err := r.ReadEnumerated(4); err != nil || v != 2 {
		t.Errorf("enum %d %v", v, err)
	}

	// Range 1 costs zero bits; negative min offsets.
	w = NewPERWriter()
	_ = w.WriteConstrainedInt(7, 7, 7)
	_ = w.WriteConstrainedInt(-3, -10, 10) // range 21 -> 5 bits, offset 7
	if w.BitLen() != 5 {
		t.Fatalf("bitlen %d", w.BitLen())
	}
	r = NewPERReader(w.Bytes())
	if v, _ := r.ReadConstrainedInt(7, 7); v != 7 {
		t.Errorf("singleton %d", v)
	}
	if v, err := r.ReadConstrainedInt(-10, 10); err != nil || v != -3 {
		t.Errorf("offset int %d %v", v, err)
	}

	// Range 256 -> 8 bits; range 257..65536 -> 16 bits (X.691).
	w = NewPERWriter()
	_ = w.WriteConstrainedInt(255, 0, 255)
	_ = w.WriteConstrainedInt(1000, 0, 1000)
	if w.BitLen() != 24 || !bytes.Equal(w.Bytes(), []byte{0xff, 0x03, 0xe8}) {
		t.Fatalf("wide ints %x len %d", w.Bytes(), w.BitLen())
	}
	r = NewPERReader(w.Bytes())
	if v, _ := r.ReadConstrainedInt(0, 255); v != 255 {
		t.Errorf("255 -> %d", v)
	}
	if v, err := r.ReadConstrainedInt(0, 1000); err != nil || v != 1000 {
		t.Errorf("1000 -> %d %v", v, err)
	}

	// Out-of-range encode, out-of-range encoded offset, truncation.
	if err := NewPERWriter().WriteConstrainedInt(16, 0, 15); err == nil {
		t.Error("out-of-range value written")
	}
	if _, err := NewPERReader([]byte{0xf0}).ReadConstrainedInt(0, 10); err == nil {
		t.Error("offset 15 accepted for 0..10")
	}
	if _, err := NewPERReader([]byte{0x00}).ReadConstrainedInt(0, 65535); err == nil {
		t.Error("truncated 16-bit int read")
	}
	if err := NewPERWriter().WriteConstrainedInt(0, 0, 100000); err == nil {
		t.Error("oversize range written")
	}
}

func TestPEROctetString(t *testing.T) {
	// Fixed SIZE(3): no length determinant.
	w := NewPERWriter()
	if err := w.WriteOctetString([]byte{1, 2, 3}, 3, 3); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), []byte{1, 2, 3}) {
		t.Errorf("fixed %x", w.Bytes())
	}
	// SIZE(0..15): 4-bit length then bytes, unaligned.
	w = NewPERWriter()
	_ = w.WriteBool(false)
	if err := w.WriteOctetString([]byte{0xab}, 0, 15); err != nil {
		t.Fatal(err)
	}
	// bits: 0 | 0001 | 10101011 -> 00001101 01011000 = 0x0d 0x58
	if !bytes.Equal(w.Bytes(), []byte{0x0d, 0x58}) {
		t.Fatalf("constrained octet %x", w.Bytes())
	}
	r := NewPERReader(w.Bytes())
	if b, _ := r.ReadBool(); b {
		t.Error("bool true")
	}
	if got, err := r.ReadOctetString(0, 15); err != nil || !bytes.Equal(got, []byte{0xab}) {
		t.Errorf("read %x %v", got, err)
	}
	// Unconstrained: general length determinant.
	for _, data := range [][]byte{{}, []byte("hi"), bytes.Repeat([]byte{0x5a}, 200)} {
		w = NewPERWriter()
		if err := w.WriteOctetString(data, 0, -1); err != nil {
			t.Fatal(err)
		}
		got, err := NewPERReader(w.Bytes()).ReadOctetString(0, -1)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("unconstrained len %d -> %x %v", len(data), got, err)
		}
	}
	// 200-byte length determinant is two-octet form 0x80C8.
	w = NewPERWriter()
	_ = w.WriteOctetString(bytes.Repeat([]byte{0}, 200), 0, -1)
	if w.Bytes()[0] != 0x80 || w.Bytes()[1] != 0xc8 {
		t.Errorf("length determinant %x", w.Bytes()[:2])
	}
	if err := NewPERWriter().WriteOctetString([]byte{1}, 2, 4); err == nil {
		t.Error("undersize octet string written")
	}
	if _, err := NewPERReader([]byte{0xc0, 0x00}).ReadOctetString(0, -1); err == nil {
		t.Error("fragmented length accepted")
	}
	// Mixed sequence round-trip.
	w = NewPERWriter()
	_ = w.WriteEnumerated(1, 3)
	_ = w.WriteOctetString([]byte("PER"), 0, 10)
	_ = w.WriteBool(true)
	_ = w.WriteConstrainedInt(-1, -5, 5)
	r = NewPERReader(w.Bytes())
	if v, err := r.ReadEnumerated(3); err != nil || v != 1 {
		t.Errorf("enum %d %v", v, err)
	}
	if got, err := r.ReadOctetString(0, 10); err != nil || string(got) != "PER" {
		t.Errorf("octets %q %v", got, err)
	}
	if b, err := r.ReadBool(); err != nil || !b {
		t.Errorf("bool %v %v", b, err)
	}
	if v, err := r.ReadConstrainedInt(-5, 5); err != nil || v != -1 {
		t.Errorf("int %d %v", v, err)
	}
}
