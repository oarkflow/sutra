package iso8583

import (
	"bytes"
	"crypto/des"
	"encoding/hex"
	"strings"
	"testing"
)

var macKey, _ = hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")

func TestRetailMACStructure(t *testing.T) {
	data := []byte("7654321 Now is the time for all ")
	mac, err := RetailMAC(macKey, data, PaddingMethod1)
	if err != nil || len(mac) != 8 {
		t.Fatalf("mac = %x %v", mac, err)
	}
	// Independent recomputation with raw DES CBC + final transform.
	k1, _ := des.NewCipher(macKey[:8])
	k2, _ := des.NewCipher(macKey[8:])
	var block [8]byte
	for i := 0; i < len(data); i += 8 {
		for j := range block {
			block[j] ^= data[i+j]
		}
		k1.Encrypt(block[:], block[:])
	}
	k2.Decrypt(block[:], block[:])
	k1.Encrypt(block[:], block[:])
	if !bytes.Equal(mac, block[:]) {
		t.Fatalf("mac %x != manual %x", mac, block)
	}
	// K1==K2 collapses the final transform: equals plain CBC-MAC.
	sameKey := append(append([]byte{}, macKey[:8]...), macKey[:8]...)
	mac2, _ := RetailMAC(sameKey, data, PaddingMethod1)
	var b2 [8]byte
	for i := 0; i < len(data); i += 8 {
		for j := range b2 {
			b2[j] ^= data[i+j]
		}
		k1.Encrypt(b2[:], b2[:])
	}
	if !bytes.Equal(mac2, b2[:]) {
		t.Fatalf("K1==K2 mac %x != CBC-MAC %x", mac2, b2)
	}
	// Padding methods differ on aligned and unaligned data; method 2
	// on "abc" equals method 1 on "abc\x80" (same padded block).
	a, _ := RetailMAC(macKey, []byte("abc"), PaddingMethod2)
	b, _ := RetailMAC(macKey, []byte("abc\x80"), PaddingMethod1)
	if !bytes.Equal(a, b) {
		t.Fatalf("padding equivalence: %x vs %x", a, b)
	}
	c, _ := RetailMAC(macKey, data, PaddingMethod2)
	if bytes.Equal(mac, c) {
		t.Fatal("method1/2 same on aligned data")
	}
	if _, err := RetailMAC(macKey[:8], data, PaddingMethod1); err == nil {
		t.Fatal("8-byte key accepted")
	}
	if _, err := RetailMAC(macKey, data, PaddingMethod(3)); err == nil {
		t.Fatal("padding method 3 accepted")
	}
	empty, err := RetailMAC(macKey, nil, PaddingMethod2)
	if err != nil || len(empty) != 8 {
		t.Fatalf("empty data mac = %x %v", empty, err)
	}
}

func TestMessageMACApplyVerify(t *testing.T) {
	for _, enc := range []Encoding{EncodingASCII, EncodingBCD} {
		m := Message{MTI: "0200", Fields: map[int]string{
			2: "4111111111111111", 3: "000000", 4: "000000010000",
			11: "000001", 41: "TERM0001",
		}}
		signed, err := ApplyMAC(m, enc, macKey, PaddingMethod2)
		if err != nil {
			t.Fatal(err)
		}
		if signed.Fields[64] == "" || signed.Fields[64] == MACPlaceholder {
			t.Fatalf("enc %d: MAC field = %q", enc, signed.Fields[64])
		}
		// Round-trip through the wire, then verify.
		wire, err := EncodeWith(signed, enc)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeWith(wire, enc)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := VerifyMAC(back, enc, macKey, PaddingMethod2)
		if err != nil || !ok {
			t.Fatalf("enc %d verify = %v %v (field64 %q)", enc, ok, err, back.Fields[64])
		}
		// Tamper amount -> verify fails (not error).
		back.Fields[4] = "000000099999"
		ok, err = VerifyMAC(back, enc, macKey, PaddingMethod2)
		if err != nil || ok {
			t.Fatalf("enc %d tampered verify = %v %v", enc, ok, err)
		}
	}
	// Secondary-bitmap message MACs into field 128.
	m := Message{MTI: "0200", Fields: map[int]string{3: "000000", 70: "001"}}
	signed, err := ApplyMAC(m, EncodingASCII, macKey, PaddingMethod1)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Fields[128] == "" || signed.Fields[64] != "" {
		t.Fatalf("secondary MAC fields = %v", signed.Fields)
	}
	if ok, err := VerifyMAC(signed, EncodingASCII, macKey, PaddingMethod1); !ok || err != nil {
		t.Fatalf("verify128 = %v %v", ok, err)
	}
	if _, err := VerifyMAC(m, EncodingASCII, macKey, PaddingMethod1); err == nil {
		t.Fatal("verify without MAC field accepted")
	}
}

func TestEMVField55TLV(t *testing.T) {
	// Typical field 55: 9F02 amount, 5F2A currency, 95 TVR, 9F37 UN,
	// 82 AIP, 9F36 ATC, 9F26 cryptogram, 9F27 CID, 9A date, 9C type.
	f55 := "9F0206000000001000" + "5F2A020840" + "95050000000000" +
		"9F3704DEADBEEF" + "82025800" + "9F3602002A" +
		"9F26081122334455667788" + "9F270180" + "9A03261225" + "9C0100"
	m := Message{MTI: "0200", Fields: map[int]string{55: f55}}
	tlvs, err := ParseField55(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(tlvs) != 10 {
		t.Fatalf("tlvs = %d", len(tlvs))
	}
	amt, ok := FindTLV(tlvs, "9F02")
	if !ok || amt.Name() != "Amount, Authorised" ||
		!bytes.Equal(amt.Value, []byte{0, 0, 0, 0, 0x10, 0x00}) {
		t.Fatalf("9F02 = %+v", amt)
	}
	if got := SortedTagHexes(tlvs); got[0] != "5F2A" {
		t.Fatalf("sorted tags = %v", got)
	}
	rebuilt, err := BuildField55(tlvs)
	if err != nil || rebuilt != f55 {
		t.Fatalf("rebuilt = %s %v", rebuilt, err)
	}
	// Constructed template with children + long-form length.
	inner, _ := MakeTLV("50", []byte("VISA"))
	innerBytes, _ := BuildEMVTLV([]TLV{inner})
	tmpl, _ := MakeTLV("70", innerBytes)
	big, _ := MakeTLV("9F10", bytes.Repeat([]byte{0xAB}, 200))
	wire, err := BuildEMVTLV([]TLV{tmpl, big})
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseEMVTLV(wire)
	if err != nil || len(back) != 2 {
		t.Fatalf("parse back = %v %v", back, err)
	}
	kids, err := back[0].Children()
	if err != nil || len(kids) != 1 || string(kids[0].Value) != "VISA" {
		t.Fatalf("children = %+v %v", kids, err)
	}
	if len(back[1].Value) != 200 {
		t.Fatalf("long-form value = %d", len(back[1].Value))
	}
	// Malformed: truncated value, indefinite length, truncated tag.
	for _, bad := range []string{"9F02060000", "9F0280", "9F", "8205FF"} {
		raw, _ := hex.DecodeString(bad)
		if _, err := ParseEMVTLV(raw); err == nil {
			t.Fatalf("bad TLV %s accepted", bad)
		}
	}
	if !strings.Contains(EMVTagNames["9F26"], "Cryptogram") {
		t.Fatal("tag name table broken")
	}
}
