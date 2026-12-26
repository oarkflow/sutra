package iso8583

import (
	"bytes"
	"strings"
	"testing"
)

func TestSecondaryBitmapAndLLLVAR(t *testing.T) {
	m := Message{MTI: "0800", Fields: map[int]string{
		7:   "1225230000",
		11:  "000123",
		48:  "PRIVATE-DATA-123",      // LLLVAR
		70:  "301",                   // network mgmt code (secondary)
		90:  strings.Repeat("0", 42), // original data elements
		100: "12345678901",           // receiving institution LLVAR
		127: "RESERVED-PRIVATE",      // LLLVAR secondary
	}}
	raw, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// Primary bitmap bit1 set (secondary present) -> first hex digit 8+.
	if s[4] < '8' {
		t.Fatalf("primary bitmap %s lacks secondary bit", s[4:20])
	}
	// LLLVAR field 48 carries a 3-digit length prefix.
	if !strings.Contains(s, "016PRIVATE-DATA-123") {
		t.Fatalf("LLLVAR encoding missing in %s", s)
	}
	back, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range m.Fields {
		if back.Fields[n] != v {
			t.Fatalf("field %d = %q want %q", n, back.Fields[n], v)
		}
	}
	// Field 128 alone forces secondary bitmap; tertiary bit rejected.
	macOnly := Message{MTI: "0200", Fields: map[int]string{128: "0123456789ABCDEF"}}
	raw, err = Encode(macOnly)
	if err != nil {
		t.Fatal(err)
	}
	if back, err = Decode(raw); err != nil || back.Fields[128] != "0123456789ABCDEF" {
		t.Fatalf("128 round trip = %+v err=%v", back, err)
	}
	tertiary := "0200" + "8000000000000000" + "8000000000000000"
	if _, err := Decode([]byte(tertiary)); err == nil {
		t.Fatal("tertiary bitmap accepted")
	}
	// LLLVAR over max / bad length prefix.
	if _, err := Encode(Message{MTI: "0200", Fields: map[int]string{48: strings.Repeat("A", 1000)}}); err == nil {
		t.Fatal("oversize LLLVAR encoded")
	}
}

func TestMACPlaceholderHandling(t *testing.T) {
	primary := Message{MTI: "0200", Fields: map[int]string{11: "000123"}}
	if primary.MACField() != 64 {
		t.Fatalf("MACField = %d want 64", primary.MACField())
	}
	withMAC := primary.WithMACPlaceholder()
	if !withMAC.HasMACPlaceholder() || withMAC.Fields[64] != MACPlaceholder {
		t.Fatalf("placeholder = %+v", withMAC.Fields)
	}
	if _, present := primary.Fields[64]; present {
		t.Fatal("WithMACPlaceholder mutated the original")
	}
	raw, err := Encode(withMAC)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(raw)
	if err != nil || !back.HasMACPlaceholder() {
		t.Fatalf("decoded placeholder = %+v err=%v", back, err)
	}
	if stripped := back.StripMAC(); len(stripped.Fields) != 1 {
		t.Fatalf("StripMAC = %+v", stripped.Fields)
	}
	// Secondary fields move the MAC to 128.
	secondary := Message{MTI: "0800", Fields: map[int]string{70: "301"}}
	if secondary.MACField() != 128 || secondary.WithMACPlaceholder().Fields[128] != MACPlaceholder {
		t.Fatal("secondary MAC field not 128")
	}
	// Non-hex MAC rejected.
	if _, err := Encode(Message{MTI: "0200", Fields: map[int]string{64: "ZZZZZZZZZZZZZZZZ"}}); err == nil {
		t.Fatal("non-hex MAC encoded")
	}
}

func TestBCDEncoding(t *testing.T) {
	m := Message{MTI: "0200", Fields: map[int]string{
		2:  "411111111111111", // 15-digit PAN (odd -> pad nibble)
		3:  "000000",
		4:  "000000010000",
		11: "000123",
		41: "TERM0001", // alpha stays ASCII
		49: "840",      // odd fixed numeric
		64: "0123456789ABCDEF",
	}}
	raw, err := EncodeWith(m, EncodingBCD)
	if err != nil {
		t.Fatal(err)
	}
	// MTI BCD 02 00, then 8-byte binary bitmap.
	if raw[0] != 0x02 || raw[1] != 0x00 {
		t.Fatalf("BCD MTI = % x", raw[:2])
	}
	// Bitmap bits 2,3,4,11,41,49,64.
	wantBitmap := []byte{0x70, 0x20, 0x00, 0x00, 0x00, 0x80, 0x80, 0x01}
	if !bytes.Equal(raw[2:10], wantBitmap) {
		t.Fatalf("BCD bitmap = % x want % x", raw[2:10], wantBitmap)
	}
	// Field 2: LLVAR length BCD 0x15, then packed PAN with pad nibble.
	if raw[10] != 0x15 || raw[11] != 0x04 || raw[12] != 0x11 {
		t.Fatalf("BCD PAN head = % x", raw[10:14])
	}
	// MAC is 8 raw bytes at the end.
	if !bytes.Equal(raw[len(raw)-8:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}) {
		t.Fatalf("BCD MAC tail = % x", raw[len(raw)-8:])
	}
	back, err := DecodeWith(raw, EncodingBCD)
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range m.Fields {
		if back.Fields[n] != v {
			t.Fatalf("BCD field %d = %q want %q", n, back.Fields[n], v)
		}
	}
	// BCD with secondary bitmap + LLLVAR.
	m2 := Message{MTI: "0800", Fields: map[int]string{
		11: "000001", 48: "HELLO", 70: "301", 128: MACPlaceholder,
	}}
	raw2, err := EncodeWith(m2, EncodingBCD)
	if err != nil {
		t.Fatal(err)
	}
	if raw2[2]&0x80 == 0 {
		t.Fatal("BCD primary bitmap lacks secondary bit")
	}
	back2, err := DecodeWith(raw2, EncodingBCD)
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range m2.Fields {
		if back2.Fields[n] != v {
			t.Fatalf("BCD2 field %d = %q want %q", n, back2.Fields[n], v)
		}
	}
	// Corrupt BCD nibble (0xAB in a numeric field) and truncation.
	bad := append([]byte(nil), raw...)
	bad[12] = 0xAB
	if _, err := DecodeWith(bad, EncodingBCD); err == nil {
		t.Fatal("non-BCD nibble accepted")
	}
	if _, err := DecodeWith(raw[:len(raw)-1], EncodingBCD); err == nil {
		t.Fatal("truncated BCD accepted")
	}
	if _, err := EncodeWith(m, Encoding(99)); err == nil {
		t.Fatal("unknown encoding accepted")
	}
	// ASCII and BCD of the same message differ but decode to the same fields.
	asciiRaw, _ := Encode(m)
	asciiBack, err := Decode(asciiRaw)
	if err != nil || asciiBack.Fields[2] != m.Fields[2] || asciiBack.Fields[64] != m.Fields[64] {
		t.Fatalf("ASCII cross-check = %+v err=%v", asciiBack, err)
	}
}
