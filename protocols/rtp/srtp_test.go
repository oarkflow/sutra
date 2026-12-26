package rtp

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 3711 Appendix B.3 key-derivation test vectors.
func TestSRTPKeyDerivationVector(t *testing.T) {
	masterKey := mustHex(t, "E1F97A0D3E018BE0D64FA32C06DE4139")
	masterSalt := mustHex(t, "0EC675AD498AFEEBB6960B3AABE6")
	enc, auth, salt, err := DeriveSessionKeys(masterKey, masterSalt)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "C61E7A93744F39EE10734AFE3FF7A087"); !bytes.Equal(enc, want) {
		t.Errorf("session key %X want %X", enc, want)
	}
	if want := mustHex(t, "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"); !bytes.Equal(auth, want) {
		t.Errorf("session auth key %X want %X", auth, want)
	}
	if want := mustHex(t, "30CBBC08863D8C85D49DB34A9AE1"); !bytes.Equal(salt, want) {
		t.Errorf("session salt %X want %X", salt, want)
	}
	if _, _, _, err := DeriveSessionKeys(masterKey, masterSalt[:13]); err == nil {
		t.Error("short salt should error")
	}
}

func TestSRTPProtectUnprotect(t *testing.T) {
	ctx, err := NewSRTPContext(mustHex(t, "E1F97A0D3E018BE0D64FA32C06DE4139"),
		mustHex(t, "0EC675AD498AFEEBB6960B3AABE6"), 0)
	if err != nil {
		t.Fatal(err)
	}
	pkt, _ := Encode(&Packet{Marker: true, PayloadType: 96, SequenceNumber: 0x1234,
		Timestamp: 42, SSRC: 0x01020304, CSRC: []uint32{7},
		Extension: true, ExtensionProfile: 0xbede, ExtensionData: []byte{1, 2, 3, 4},
		Payload: []byte("hello srtp payload, longer than one block!!")})
	orig := append([]byte(nil), pkt...)
	prot, err := ctx.Protect(pkt, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkt, orig) {
		t.Error("Protect mutated input")
	}
	if len(prot) != len(pkt)+10 {
		t.Errorf("protected len %d want %d", len(prot), len(pkt)+10)
	}
	// Header stays clear, payload is encrypted.
	hdr := 12 + 4 + 8
	if !bytes.Equal(prot[:hdr], pkt[:hdr]) {
		t.Error("header modified")
	}
	if bytes.Equal(prot[hdr:len(pkt)], pkt[hdr:]) {
		t.Error("payload not encrypted")
	}
	back, err := ctx.Unprotect(prot, 3)
	if err != nil || !bytes.Equal(back, pkt) {
		t.Errorf("unprotect round-trip %v equal=%v", err, bytes.Equal(back, pkt))
	}
	// Wrong ROC and tampered tag/ciphertext must fail authentication.
	if _, err := ctx.Unprotect(prot, 4); err == nil {
		t.Error("wrong ROC should fail")
	}
	tampered := append([]byte(nil), prot...)
	tampered[hdr] ^= 1
	if _, err := ctx.Unprotect(tampered, 3); err == nil {
		t.Error("tampered ciphertext should fail")
	}
	// Deterministic: same packet+ROC protects identically (documented:
	// caller must not reuse ROC/SEQ under one context).
	again, _ := ctx.Protect(pkt, 3)
	if !bytes.Equal(again, prot) {
		t.Error("protect not deterministic")
	}
	// 32-bit tag profile.
	ctx32, _ := NewSRTPContext(make([]byte, 16), make([]byte, 14), 4)
	p32, err := ctx32.Protect(pkt, 0)
	if err != nil || len(p32) != len(pkt)+4 {
		t.Errorf("tag32 len %d err %v", len(p32), err)
	}
	if back, err := ctx32.Unprotect(p32, 0); err != nil || !bytes.Equal(back, pkt) {
		t.Errorf("tag32 round-trip %v", err)
	}
	if _, err := NewSRTPContext(make([]byte, 16), make([]byte, 14), 3); err == nil {
		t.Error("tag len 3 should error")
	}
	if _, err := ctx.Protect([]byte{0x80}, 0); err == nil {
		t.Error("short packet should error")
	}
}

func TestRTCPByeSDES(t *testing.T) {
	bye := &Bye{Sources: []uint32{1, 2}, Reason: "leaving now"}
	enc, err := EncodeBye(bye)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc)%4 != 0 || enc[1] != RTCPBye || enc[0]&0x1f != 2 {
		t.Errorf("bye header % x len %d", enc[:4], len(enc))
	}
	dec, err := DecodeBye(enc)
	if err != nil || !reflect.DeepEqual(dec, bye) {
		t.Errorf("bye round-trip %+v %v", dec, err)
	}
	enc, _ = EncodeBye(&Bye{Sources: []uint32{9}})
	if dec, err = DecodeBye(enc); err != nil || dec.Reason != "" || dec.Sources[0] != 9 {
		t.Errorf("bye no-reason %+v %v", dec, err)
	}
	if _, err := EncodeBye(&Bye{}); err == nil {
		t.Error("empty BYE should error")
	}

	sd := &SourceDesc{Chunks: []SDESChunk{
		{SSRC: 1, Items: []SDESItem{{SDESCNAME, "alice@example.com"}, {SDESNAME, "Alice"}}},
		{SSRC: 2, Items: []SDESItem{{SDESTOOL, "sutra"}}},
		{SSRC: 3}, // empty chunk: SSRC + END + padding
	}}
	enc, err = EncodeSourceDesc(sd)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc)%4 != 0 || enc[1] != RTCPSourceDesc || enc[0]&0x1f != 3 {
		t.Errorf("sdes header % x len %d", enc[:4], len(enc))
	}
	decSD, err := DecodeSourceDesc(enc)
	if err != nil {
		t.Fatal(err)
	}
	// Empty chunk decodes with nil Items.
	sd.Chunks[2].Items = nil
	if !reflect.DeepEqual(decSD, sd) {
		t.Errorf("sdes round-trip\n got %+v\nwant %+v", decSD, sd)
	}
	if _, err := EncodeSourceDesc(&SourceDesc{Chunks: []SDESChunk{
		{SSRC: 1, Items: []SDESItem{{Type: 0, Text: "x"}}}}}); err == nil {
		t.Error("SDES type 0 should error")
	}
	if _, err := DecodeBye(enc); err == nil {
		t.Error("SDES as BYE should error")
	}

	// Compound packet: RR + SDES + BYE splits into three.
	rr, _ := EncodeReceiverReport(&ReceiverReport{SSRC: 1})
	byeEnc, _ := EncodeBye(bye)
	compound := append(append(append([]byte{}, rr...), enc...), byeEnc...)
	parts, err := SplitRTCP(compound)
	if err != nil || len(parts) != 3 || parts[0][1] != 201 || parts[1][1] != 202 || parts[2][1] != 203 {
		t.Errorf("split %d parts err %v", len(parts), err)
	}
	if _, err := SplitRTCP(compound[:len(compound)-2]); err == nil {
		t.Error("truncated compound should error")
	}
}
