package rtp

import (
	"bytes"
	"errors"
	"testing"
)

func extCtx(t *testing.T, keyByte byte) *SRTPContext {
	t.Helper()
	key := bytes.Repeat([]byte{keyByte}, 16)
	salt := bytes.Repeat([]byte{keyByte + 1}, 14)
	ctx, err := NewSRTPContext(key, salt, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func extPkt(seq uint16) []byte {
	b, _ := Encode(&Packet{PayloadType: 96, SequenceNumber: seq,
		Timestamp: uint32(seq) * 160, SSRC: 0x01020304,
		Payload: []byte("payload-data")})
	return b
}

func TestMKIKeyRingSelectionAndRotation(t *testing.T) {
	ring, err := NewSRTPKeyRing([]MKIKey{
		{MKI: []byte{0x01}, MasterKey: bytes.Repeat([]byte{1}, 16),
			MasterSalt: bytes.Repeat([]byte{2}, 14)},
		{MKI: []byte{0x02}, MasterKey: bytes.Repeat([]byte{3}, 16),
			MasterSalt: bytes.Repeat([]byte{4}, 14)},
	}, 4) // HMAC_SHA1_32 tag
	if err != nil {
		t.Fatal(err)
	}
	pkt := extPkt(100)
	for _, mki := range [][]byte{{0x01}, {0x02}} {
		prot, err := ring.Protect(pkt, 0, mki)
		if err != nil {
			t.Fatal(err)
		}
		if len(prot) != len(pkt)+1+4 {
			t.Fatalf("len %d want %d", len(prot), len(pkt)+5)
		}
		plain, gotMKI, err := ring.Unprotect(prot, 0)
		if err != nil || !bytes.Equal(plain, pkt) || !bytes.Equal(gotMKI, mki) {
			t.Fatalf("mki %x: plain ok=%v gotMKI=%x err=%v",
				mki, bytes.Equal(plain, pkt), gotMKI, err)
		}
		// Tampering with the MKI breaks authentication / key selection.
		bad := append([]byte(nil), prot...)
		bad[len(bad)-5] = 0x7f
		if _, _, err := ring.Unprotect(bad, 0); err == nil {
			t.Fatal("tampered MKI accepted")
		}
	}
	// Unknown MKI on send, non-uniform MKI length, removal.
	if _, err := ring.Protect(pkt, 0, []byte{0x09}); err == nil {
		t.Fatal("unknown MKI protect accepted")
	}
	if err := ring.AddKey(MKIKey{MKI: []byte{1, 2},
		MasterKey:  bytes.Repeat([]byte{5}, 16),
		MasterSalt: bytes.Repeat([]byte{6}, 14)}); err == nil {
		t.Fatal("non-uniform MKI length accepted")
	}
	prot, _ := ring.Protect(pkt, 0, []byte{0x01})
	if !ring.RemoveKey([]byte{0x01}) || ring.RemoveKey([]byte{0x01}) {
		t.Fatal("RemoveKey reporting wrong")
	}
	if _, _, err := ring.Unprotect(prot, 0); err == nil {
		t.Fatal("removed-MKI packet accepted")
	}
	// Direct context MKI round trip.
	ctx := extCtx(t, 9)
	p2, err := ctx.ProtectWithMKI(pkt, 7, []byte("key-42"))
	if err != nil {
		t.Fatal(err)
	}
	plain, mki, err := ctx.UnprotectWithMKI(p2, 7, 6)
	if err != nil || !bytes.Equal(plain, pkt) || string(mki) != "key-42" {
		t.Fatalf("direct MKI: %q err=%v", mki, err)
	}
	if _, _, err := ctx.UnprotectWithMKI(p2, 8, 6); err == nil {
		t.Fatal("wrong ROC accepted")
	}
}

func TestReplayWindow(t *testing.T) {
	w := &ReplayWindow{}
	for _, idx := range []uint64{100, 102, 101, 103} { // reorder within window
		if err := w.CheckAndMark(idx); err != nil {
			t.Fatalf("index %d: %v", idx, err)
		}
	}
	if err := w.CheckAndMark(101); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate: %v", err)
	}
	// Jump ahead: 103+64 makes 103 too old, 104 is the oldest acceptable
	// only if unseen... highest=167, window covers 104..167.
	if err := w.CheckAndMark(167); err != nil {
		t.Fatal(err)
	}
	if w.Check(103) {
		t.Fatal("too-old index 103 accepted")
	}
	if !w.Check(104) || w.Check(167) {
		t.Fatal("window edge wrong")
	}
	if err := w.CheckAndMark(104); err != nil {
		t.Fatal(err)
	}
	// Huge jump resets the bitmap.
	if err := w.CheckAndMark(100000); err != nil {
		t.Fatal(err)
	}
	if w.Check(99936) { // exactly 64 behind
		t.Fatal("64-behind accepted")
	}
	if !w.Check(99937) {
		t.Fatal("63-behind rejected")
	}
	if hi, ok := w.Highest(); !ok || hi != 100000 {
		t.Fatalf("highest %d %v", hi, ok)
	}
}

func TestROCEstimationWrapAndOldPacket(t *testing.T) {
	e := NewROCEstimator(0)
	steps := []struct {
		seq uint16
		roc uint32
	}{
		{65530, 0}, {65535, 0}, {0, 1}, {5, 1},
		{65534, 0},     // late packet from previous cycle
		{6, 1}, {3, 1}, // out of order within cycle
	}
	for _, s := range steps {
		roc, index := e.Estimate(s.seq)
		if roc != s.roc || index != uint64(s.roc)<<16|uint64(s.seq) {
			t.Fatalf("seq %d: roc %d index %d, want roc %d", s.seq, roc, index, s.roc)
		}
	}
	if e.ROC() != 1 {
		t.Fatalf("ROC %d want 1", e.ROC())
	}
	// Peek must not mutate.
	e2 := NewROCEstimator(3)
	if roc, _ := e2.Peek(10); roc != 3 {
		t.Fatal("peek roc")
	}
	if roc, _ := e2.Estimate(10); roc != 3 || e2.ROC() != 3 {
		t.Fatal("estimate after peek")
	}
}

func TestSenderReceiverWrapReplayAndAuthOrder(t *testing.T) {
	ctx := extCtx(t, 0x11)
	sender := NewSRTPSender(ctx, 0)
	recv := NewSRTPReceiver(ctx, 0)
	var wire [][]byte
	for _, seq := range []uint16{65534, 65535, 0, 1, 2} {
		prot, err := sender.Protect(extPkt(seq))
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, prot)
		plain, err := recv.Unprotect(prot)
		if err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		if got, _ := Decode(plain); got.SequenceNumber != seq {
			t.Fatalf("seq mismatch %d != %d", got.SequenceNumber, seq)
		}
	}
	// Replay of an in-window packet and of a pre-wrap packet.
	if _, err := recv.Unprotect(wire[4]); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay seq2: %v", err)
	}
	if _, err := recv.Unprotect(wire[0]); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay seq65534: %v", err)
	}
	// A forged packet must not burn its replay slot: corrupt seq 3,
	// then the genuine seq 3 still passes.
	prot3, _ := sender.Protect(extPkt(3))
	forged := append([]byte(nil), prot3...)
	forged[13] ^= 0xff
	if _, err := recv.Unprotect(forged); err == nil {
		t.Fatal("forged packet accepted")
	}
	if _, err := recv.Unprotect(prot3); err != nil {
		t.Fatalf("genuine packet after forgery: %v", err)
	}
}

func TestSRTCPProtectUnprotectReports(t *testing.T) {
	ctx := extCtx(t, 0x21)
	sr, err := EncodeSenderReport(&SenderReport{SSRC: 0x01020304,
		NTPTimestamp: 0x1122334455667788, RTPTimestamp: 99,
		PacketCount: 10, OctetCount: 1000,
		Reports: []ReportBlock{{SSRC: 5, FractionLost: 3, CumulativeLost: -2,
			HighestSeq: 1234, Jitter: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := EncodeReceiverReport(&ReceiverReport{SSRC: 0x01020304,
		Reports: []ReportBlock{{SSRC: 6, HighestSeq: 77}}})
	compound := append(append([]byte(nil), sr...), rr...)

	for _, tc := range []struct {
		name    string
		pkt     []byte
		encrypt bool
	}{
		{"SR encrypted", sr, true},
		{"RR clear-but-authenticated", rr, false},
		{"compound encrypted", compound, true},
	} {
		prot, err := ctx.ProtectSRTCP(tc.pkt, 0x12345, tc.encrypt)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(prot) != len(tc.pkt)+4+10 {
			t.Fatalf("%s: len %d", tc.name, len(prot))
		}
		// E bit + index word sits before the tag.
		word := prot[len(tc.pkt):]
		wantE := byte(0)
		if tc.encrypt {
			wantE = 0x80
		}
		if word[0]&0x80 != wantE || word[1] != 0x01 || word[2] != 0x23 || word[3] != 0x45 {
			t.Fatalf("%s: E/index word % x", tc.name, word[:4])
		}
		if tc.encrypt && bytes.Equal(prot[8:len(tc.pkt)], tc.pkt[8:]) {
			t.Fatalf("%s: payload not encrypted", tc.name)
		}
		if !tc.encrypt && !bytes.Equal(prot[:len(tc.pkt)], tc.pkt) {
			t.Fatalf("%s: clear payload altered", tc.name)
		}
		plain, index, enc, err := ctx.UnprotectSRTCP(prot)
		if err != nil || index != 0x12345 || enc != tc.encrypt ||
			!bytes.Equal(plain, tc.pkt) {
			t.Fatalf("%s: index=%d enc=%v equal=%v err=%v",
				tc.name, index, enc, bytes.Equal(plain, tc.pkt), err)
		}
		// Flipping the E bit breaks the tag.
		bad := append([]byte(nil), prot...)
		bad[len(tc.pkt)] ^= 0x80
		if _, _, _, err := ctx.UnprotectSRTCP(bad); err == nil {
			t.Fatalf("%s: E-bit tamper accepted", tc.name)
		}
	}
	// Decoded SR survives the round trip semantically.
	prot, _ := ctx.ProtectSRTCP(sr, 1, true)
	plain, _, _, _ := ctx.UnprotectSRTCP(prot)
	dec, err := DecodeSenderReport(plain)
	if err != nil || dec.PacketCount != 10 || dec.Reports[0].CumulativeLost != -2 {
		t.Fatalf("decoded SR %+v err=%v", dec, err)
	}
	// MKI variant + index bound.
	prot, err = ctx.ProtectSRTCPWithMKI(rr, 2, true, []byte{0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	plain, index, enc, mki, err := ctx.UnprotectSRTCPWithMKI(prot, 2)
	if err != nil || !bytes.Equal(plain, rr) || index != 2 || !enc ||
		!bytes.Equal(mki, []byte{0xaa, 0xbb}) {
		t.Fatalf("SRTCP MKI: index=%d enc=%v mki=%x err=%v", index, enc, mki, err)
	}
	if _, err := ctx.ProtectSRTCP(rr, MaxSRTCPIndex+1, true); err == nil {
		t.Fatal("oversized SRTCP index accepted")
	}
}

func TestSRTCPSenderReceiverReplay(t *testing.T) {
	ctx := extCtx(t, 0x31)
	rr, _ := EncodeReceiverReport(&ReceiverReport{SSRC: 1})
	sender := NewSRTCPSender(ctx, 500, true)
	recv := NewSRTCPReceiver(ctx)
	var first []byte
	for i := 0; i < 3; i++ {
		prot, err := sender.Protect(rr)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = prot
		}
		plain, index, _, err := recv.Unprotect(prot)
		if err != nil || index != uint32(500+i) || !bytes.Equal(plain, rr) {
			t.Fatalf("i=%d index=%d err=%v", i, index, err)
		}
	}
	if _, _, _, err := recv.Unprotect(first); !errors.Is(err, ErrReplay) {
		t.Fatalf("SRTCP replay: %v", err)
	}
	// Index exhaustion refuses rather than wrapping.
	exhausted := NewSRTCPSender(ctx, MaxSRTCPIndex, true)
	if _, err := exhausted.Protect(rr); err != nil {
		t.Fatal(err)
	}
	if _, err := exhausted.Protect(rr); err == nil {
		t.Fatal("index wrap allowed")
	}
}
