package rtp

import (
	"bytes"
	"testing"
)

func kdrPacket(seq uint16) []byte {
	pkt, _ := Encode(&Packet{PayloadType: 96, SequenceNumber: seq,
		Timestamp: uint32(seq) * 160, SSRC: 0x01020304,
		Payload: []byte("kdr rekeying payload bytes here")})
	return pkt
}

func TestSRTPKDRRekeyingBothSides(t *testing.T) {
	masterKey := mustHex(t, "E1F97A0D3E018BE0D64FA32C06DE4139")
	masterSalt := mustHex(t, "0EC675AD498AFEEBB6960B3AABE6")
	const kdr = 4 // re-derive every 4 packets
	sender, err := NewSRTPContextWithKDR(masterKey, masterSalt, 0, kdr)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := NewSRTPContextWithKDR(masterKey, masterSalt, 0, kdr)
	if err != nil {
		t.Fatal(err)
	}
	if sender.KDR() != kdr {
		t.Fatalf("KDR %d", sender.KDR())
	}
	// Protect 12 packets crossing epochs 0,1,2; deliver out of
	// order across a boundary (epoch-1 packet after epoch-2 ones).
	var protected [][]byte
	for seq := uint16(0); seq < 12; seq++ {
		prot, err := sender.Protect(kdrPacket(seq), 0)
		if err != nil {
			t.Fatal(err)
		}
		protected = append(protected, prot)
	}
	order := []int{0, 1, 2, 3, 8, 9, 10, 11, 4, 5, 6, 7}
	for _, i := range order {
		plain, err := receiver.Unprotect(protected[i], 0)
		if err != nil {
			t.Fatalf("unprotect seq %d: %v", i, err)
		}
		if !bytes.Equal(plain, kdrPacket(uint16(i))) {
			t.Fatalf("seq %d plaintext mismatch", i)
		}
	}
	// Epoch keys actually differ: a kdr=0 receiver verifies epoch 0
	// but rejects epoch >= 1 packets.
	plain0, err := NewSRTPContext(masterKey, masterSalt, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain0.Unprotect(protected[0], 0); err != nil {
		t.Fatalf("epoch 0 should verify without kdr: %v", err)
	}
	if _, err := plain0.Unprotect(protected[4], 0); err == nil {
		t.Fatal("epoch 1 packet verified with epoch-0 keys")
	}
	// And a mismatched kdr receiver rejects after the boundary.
	other, _ := NewSRTPContextWithKDR(masterKey, masterSalt, 0, 8)
	if _, err := other.Unprotect(protected[8], 0); err == nil {
		t.Fatal("mismatched-kdr receiver accepted epoch packet")
	}
	// Derivation: same epoch -> same keys, next epoch -> different.
	encA, _, _, _ := DeriveSessionKeysAtIndex(masterKey, masterSalt, kdr, 4)
	encB, _, _, _ := DeriveSessionKeysAtIndex(masterKey, masterSalt, kdr, 7)
	encC, _, _, _ := DeriveSessionKeysAtIndex(masterKey, masterSalt, kdr, 8)
	enc0, _, _, _ := DeriveSessionKeys(masterKey, masterSalt)
	if !bytes.Equal(encA, encB) || bytes.Equal(encA, encC) || bytes.Equal(encA, enc0) {
		t.Fatal("epoch key derivation wrong")
	}
	// ROC participates in the index: seq 0 at ROC 1 is index 65536.
	prot, err := sender.Protect(kdrPacket(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Unprotect(prot, 1); err != nil {
		t.Fatalf("ROC epoch unprotect: %v", err)
	}
}

func TestSRTCPKDRAndSenderReceiverHelpers(t *testing.T) {
	masterKey := mustHex(t, "E1F97A0D3E018BE0D64FA32C06DE4139")
	masterSalt := mustHex(t, "0EC675AD498AFEEBB6960B3AABE6")
	sender, _ := NewSRTPContextWithKDR(masterKey, masterSalt, 0, 2)
	receiver, _ := NewSRTPContextWithKDR(masterKey, masterSalt, 0, 2)

	// SRTCP rekeys by SRTCP index too.
	rtcp := []byte{0x80, 200, 0, 6, 0x01, 0x02, 0x03, 0x04,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for index := uint32(0); index < 6; index++ {
		prot, err := sender.ProtectSRTCP(rtcp, index, true)
		if err != nil {
			t.Fatal(err)
		}
		plain, gotIndex, encrypted, err := receiver.UnprotectSRTCP(prot)
		if err != nil || gotIndex != index || !encrypted ||
			!bytes.Equal(plain, rtcp) {
			t.Fatalf("srtcp index %d: err=%v got=%d enc=%v equal=%v",
				index, err, gotIndex, encrypted, bytes.Equal(plain, rtcp))
		}
	}

	// Sender/receiver helpers carry kdr contexts transparently
	// across sequence epochs (kdr=2, seqs 0..5).
	s := NewSRTPSender(sender, 0)
	r := NewSRTPReceiver(receiver, 0)
	for seq := uint16(0); seq < 6; seq++ {
		prot, err := s.Protect(kdrPacket(seq))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := r.Unprotect(prot)
		if err != nil || !bytes.Equal(plain, kdrPacket(seq)) {
			t.Fatalf("helper seq %d err=%v", seq, err)
		}
	}

	// MKI ring with per-key kdr.
	ring, err := NewSRTPKeyRing([]MKIKey{{
		MKI: []byte{1, 2}, MasterKey: masterKey, MasterSalt: masterSalt, KDR: 2,
	}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint16(0); seq < 5; seq++ {
		prot, err := ring.Protect(kdrPacket(seq), 0, []byte{1, 2})
		if err != nil {
			t.Fatal(err)
		}
		plain, mki, err := ring.Unprotect(prot, 0)
		if err != nil || !bytes.Equal(plain, kdrPacket(seq)) ||
			!bytes.Equal(mki, []byte{1, 2}) {
			t.Fatalf("ring seq %d err=%v mki=%v", seq, err, mki)
		}
	}
}
