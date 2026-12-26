package rtp

import (
	"bytes"
	"reflect"
	"testing"
)

func TestPacketRoundTrip(t *testing.T) {
	p := &Packet{Version: 2, Marker: true, PayloadType: 96, SequenceNumber: 0x1234,
		Timestamp: 0xdeadbeef, SSRC: 0x01020304, CSRC: []uint32{5, 6},
		Extension: true, ExtensionProfile: 0xbede, ExtensionData: []byte{1, 2, 3, 4},
		Payload: []byte("hello"), Padding: true, PaddingBytes: 3}
	enc, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if enc[0] != 0xb2 { // v2, padding, extension, CC=2
		t.Errorf("b0 = %08b", enc[0])
	}
	if enc[1] != 0xe0 { // marker + PT96
		t.Errorf("b1 = %08b", enc[1])
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dec, p) {
		t.Errorf("round-trip:\n got %+v\nwant %+v", dec, p)
	}
	// Minimal packet.
	enc, _ = Encode(&Packet{PayloadType: 0, Payload: []byte{0xff}})
	dec, err = Decode(enc)
	if err != nil || dec.Version != 2 || !bytes.Equal(dec.Payload, []byte{0xff}) {
		t.Errorf("minimal: %+v %v", dec, err)
	}
}

func TestRTCP(t *testing.T) {
	block := ReportBlock{SSRC: 9, FractionLost: 12, CumulativeLost: -3, HighestSeq: 100,
		Jitter: 7, LastSR: 8, DelaySinceLastSR: 9}
	sr := &SenderReport{SSRC: 1, NTPTimestamp: 0x1122334455667788, RTPTimestamp: 42,
		PacketCount: 10, OctetCount: 1000, Reports: []ReportBlock{block}}
	enc, err := EncodeSenderReport(sr)
	if err != nil {
		t.Fatal(err)
	}
	h, total, err := DecodeRTCPHeader(enc)
	if err != nil || total != len(enc) || h.PacketType != 200 || h.Count != 1 || h.Length != 12 {
		t.Errorf("header %+v total %d err %v", h, total, err)
	}
	dec, err := DecodeSenderReport(enc)
	if err != nil || !reflect.DeepEqual(dec, sr) {
		t.Errorf("SR round-trip %+v %v", dec, err)
	}
	rr := &ReceiverReport{SSRC: 2, Reports: []ReportBlock{block, block}}
	enc, _ = EncodeReceiverReport(rr)
	decRR, err := DecodeReceiverReport(enc)
	if err != nil || !reflect.DeepEqual(decRR, rr) {
		t.Errorf("RR round-trip %+v %v", decRR, err)
	}
}

func TestMalformed(t *testing.T) {
	for _, b := range [][]byte{
		{}, {0x80, 0}, make([]byte, 11),
		{0x8f, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},       // CC=15 truncated
		{0x90, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},       // ext truncated
		{0xa0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x09}, // pad count > payload
		{0xa0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},       // padding, no payload
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) should error", b)
		}
	}
	if _, err := Encode(&Packet{CSRC: make([]uint32, 16)}); err == nil {
		t.Error("16 CSRCs should error")
	}
	if _, err := Encode(&Packet{PayloadType: 200}); err == nil {
		t.Error("PT>127 should error")
	}
	if _, _, err := DecodeRTCPHeader([]byte{0x80, 200, 0, 100}); err == nil {
		t.Error("oversized RTCP length should error")
	}
	if _, err := DecodeSenderReport([]byte{0x80, 201, 0, 1, 0, 0, 0, 0}); err == nil {
		t.Error("RR as SR should error")
	}
}
