package quic

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"testing"
	"time"
)

func TestChaChaAEADVector(t *testing.T) {
	// RFC 8439 §A.5 AEAD test vector.
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	aead, err := newChaChaAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := aead.Seal(nil, nonce, pt, aad)
	wantPrefix, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6")
	if !bytes.HasPrefix(ct, wantPrefix) {
		t.Fatalf("chacha ct prefix %x", ct[:len(wantPrefix)])
	}
	wantTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")
	if !bytes.HasSuffix(ct, wantTag) {
		t.Fatalf("chacha tag %x", ct[len(ct)-16:])
	}
	back, err := aead.Open(nil, nonce, ct, aad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("open: %v", err)
	}
}

func TestChaChaPacketProtection(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	keys, err := keysFromSecret(tls.TLS_CHACHA20_POLY1305_SHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := protectPacket(keys, false, 0, dcid, nil, nil, 42, []byte{0x01, 0x01, 0x01, 0x01})
	_, pn, payload, _, err := unprotectPacket(keys, pkt, connIDLen, 0, false)
	if err != nil || pn != 42 || len(payload) == 0 {
		t.Fatalf("unprotect pn=%d payload=%x err=%v", pn, payload, err)
	}
	pkt[len(pkt)-1] ^= 1
	if _, _, _, _, err := unprotectPacket(keys, pkt, connIDLen, 0, false); err == nil {
		t.Fatal("tampered chacha packet accepted")
	}
	// Key update keeps working.
	nk, err := keys.next()
	if err != nil {
		t.Fatal(err)
	}
	pkt = protectPacketPhase(nk, false, 0, dcid, nil, nil, 43, []byte{0x01}, true)
	if _, _, _, _, phase, err := unprotectPacketPhase(nk, pkt, connIDLen, 42, true); err != nil || !phase {
		t.Fatalf("key update chacha: phase=%v err=%v", phase, err)
	}
}

func TestBBR(t *testing.T) {
	cc := newCongestionController()
	cc.bbr = &bbrState{}
	now := time.Now()
	for i := 0; i < 60; i++ {
		cc.onPacketSent(1200, true)
		cc.onPacketAcked(1200, now.Add(-10*time.Millisecond))
		now = now.Add(10 * time.Millisecond)
		// simulate ack clock
		cc.bbr.lastAckTime = now.Add(-10 * time.Millisecond)
	}
	if cc.cwnd < 4*maxDatagramSize || cc.pacingRate <= 0 {
		t.Fatalf("bbr cwnd=%d rate=%f", cc.cwnd, cc.pacingRate)
	}
	before := cc.cwnd
	cc.onPacketLost(1200, now, now)
	if cc.cwnd != before {
		t.Fatal("BBR halved cwnd on loss")
	}
}

func TestStatelessReset(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	cid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	tok := StatelessResetToken(key, cid)
	pkt := buildStatelessReset(tok, 40)
	if len(pkt) != 40 || pkt[0]&0xc0 != 0x40 {
		t.Fatalf("reset pkt %x", pkt)
	}
	if !isStatelessReset(pkt, [][]byte{tok}) {
		t.Fatal("reset not detected")
	}
	if isStatelessReset(pkt, [][]byte{StatelessResetToken(key, []byte{8, 7, 6, 5, 4, 3, 2, 1})}) {
		t.Fatal("wrong token detected as reset")
	}
}

func TestQUICV2InitialAndHeader(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	ck1, _, err := initialKeysV(dcid, quicVersion1)
	if err != nil {
		t.Fatal(err)
	}
	ck2, _, err := initialKeysV(dcid, Version2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ck1.iv, ck2.iv) {
		t.Fatal("v2 initial keys equal v1")
	}
	pkt := protectPacket(ck2, true, pktInitial, dcid, []byte{9, 9, 9, 9}, nil, 3, []byte{0x06, 0x00, 0x00})
	h, pn, _, _, err := unprotectPacket(ck2, pkt, connIDLen, 0, false)
	if err != nil || h.version != Version2 || h.typ != pktInitial || pn != 3 {
		t.Fatalf("v2 header: %+v pn=%d err=%v", h, pn, err)
	}
}
