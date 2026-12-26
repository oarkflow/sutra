package asn1

import (
	"bytes"
	"math/big"
	"testing"
)

func TestIntegerRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 65535, -1, -128, -129, -256, 1 << 40, -(1 << 40)} {
		b := EncodeInteger(v)
		tlv, err := Decode(b)
		if err != nil {
			t.Fatalf("decode %d (%x): %v", v, b, err)
		}
		got, err := DecodeInteger(tlv)
		if err != nil || got != v {
			t.Errorf("integer %d -> %x -> %d (%v)", v, b, got, err)
		}
	}
	// Exact DER bytes: 128 needs a leading zero; -128 is one byte.
	if b := EncodeInteger(128); !bytes.Equal(b, []byte{0x02, 0x02, 0x00, 0x80}) {
		t.Errorf("128 encoded %x", b)
	}
	if b := EncodeInteger(-128); !bytes.Equal(b, []byte{0x02, 0x01, 0x80}) {
		t.Errorf("-128 encoded %x", b)
	}
	big1, _ := new(big.Int).SetString("123456789012345678901234567890", 10)
	tlv, err := Decode(EncodeBigInteger(big1))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeBigInteger(tlv)
	if err != nil || got.Cmp(big1) != 0 {
		t.Errorf("bigint %v (%v)", got, err)
	}
}

func TestOIDRoundTrip(t *testing.T) {
	for _, oid := range []string{"1.2.840.113549.1.1.1", "2.5.4.3", "0.9.2342.19200300.100.1.25", "2.999.1"} {
		b, err := EncodeOID(oid)
		if err != nil {
			t.Fatalf("encode %s: %v", oid, err)
		}
		tlv, err := Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeOID(tlv)
		if err != nil || got != oid {
			t.Errorf("OID %s -> %x -> %s (%v)", oid, b, got, err)
		}
	}
	// rsaEncryption OID exact bytes.
	b, _ := EncodeOID("1.2.840.113549.1.1.1")
	want := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
	if !bytes.Equal(b, want) {
		t.Errorf("OID wire %x want %x", b, want)
	}
	for _, bad := range []string{"", "1", "3.1", "1.40", "1.-1", "a.b"} {
		if _, err := EncodeOID(bad); err == nil {
			t.Errorf("EncodeOID(%q) succeeded", bad)
		}
	}
}

func TestSequenceLongLengthAndConstructed(t *testing.T) {
	long := bytes.Repeat([]byte{0xab}, 300) // forces long-form length
	seq, err := EncodeSequence(
		&TLV{Tag: TagInteger, Value: []byte{42}},
		&TLV{Tag: TagOctetString, Value: long},
		&TLV{Class: ClassContext, Constructed: true, Tag: 0, Children: []*TLV{
			{Tag: TagUTF8String, Value: []byte("hi")},
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	tlv, err := Decode(seq)
	if err != nil {
		t.Fatal(err)
	}
	if tlv.Tag != TagSequence || !tlv.Constructed || len(tlv.Children) != 3 {
		t.Fatalf("sequence %+v children %d", tlv, len(tlv.Children))
	}
	if !bytes.Equal(tlv.Children[1].Value, long) {
		t.Error("long octet string corrupted")
	}
	ctx := tlv.Children[2]
	if ctx.Class != ClassContext || len(ctx.Children) != 1 || string(ctx.Children[0].Value) != "hi" {
		t.Errorf("context child %+v", ctx)
	}
	// Re-encode round-trips byte-identically (definite minimal lengths).
	again, err := EncodeTLV(tlv)
	if err != nil || !bytes.Equal(again, seq) {
		t.Errorf("re-encode differs: %v", err)
	}
}

func TestHighTagAndIndefiniteLength(t *testing.T) {
	b, err := EncodeTLV(&TLV{Class: ClassPrivate, Tag: 100, Value: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	tlv, err := Decode(b)
	if err != nil || tlv.Tag != 100 || tlv.Class != ClassPrivate {
		t.Fatalf("high tag %+v %v", tlv, err)
	}
	// SEQUENCE indefinite: 30 80 02 01 05 00 00
	tlv, err = Decode([]byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	if len(tlv.Children) != 1 {
		t.Fatalf("indefinite children %d", len(tlv.Children))
	}
	if v, err := DecodeInteger(tlv.Children[0]); err != nil || v != 5 {
		t.Errorf("child integer %d %v", v, err)
	}
}

func TestMalformed(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{0x02},                         // no length
		{0x02, 0x02, 0x01},             // truncated content
		{0x02, 0x82, 0x01},             // truncated long length
		{0x04, 0x80, 0x01, 0x00, 0x00}, // indefinite on primitive
		{0x30, 0x80, 0x02, 0x01, 0x05}, // indefinite without EOC
		{0x1f, 0x81},                   // truncated high tag
		{0x02, 0x85, 1, 2, 3, 4, 5},    // length in 5 octets
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) succeeded, want error", b)
		}
	}
	if _, err := Decode(append(EncodeInteger(1), 0x00)); err == nil {
		t.Error("trailing bytes accepted by Decode")
	}
	// DecodeTLV returns rest instead.
	_, rest, err := DecodeTLV(append(EncodeInteger(1), EncodeNull()...))
	if err != nil || len(rest) != 2 {
		t.Errorf("rest %x %v", rest, err)
	}
	all, err := DecodeAll(append(EncodeBoolean(true), EncodeNull()...))
	if err != nil || len(all) != 2 {
		t.Errorf("DecodeAll %v %v", all, err)
	}
}
