package webrtc

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/protocols/rtp"
)

// pcPairTimeout is pcPair with a short connect timeout, for tests
// where one side is expected to fail the DTLS handshake and the
// other side may wait out a handshake/SCTP timeout.
func pcPairTimeout(t *testing.T, timeout time.Duration) (*PeerConnection, *PeerConnection) {
	t.Helper()
	connA, connB, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(c *MemPacketConn) PeerConnectionConfig {
		return PeerConnectionConfig{
			PacketConn: c, CheckInterval: 50 * time.Millisecond,
			CheckAttempts: 40, ConsentInterval: -1,
			ConnectTimeout: timeout,
		}
	}
	a, err := NewPeerConnection(cfg(connA))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPeerConnection(cfg(connB))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// negotiateMutated runs offer/answer through SDP text, letting the
// test rewrite the parsed offer/answer sessions before delivery
// (e.g. setup role or a tampered fingerprint). It does not wait for
// connection; callers assert on WaitConnected themselves.
func negotiateMutated(t *testing.T, a, b *PeerConnection,
	mutateOffer, mutateAnswer func(*Session)) (offer, answer *Description) {
	t.Helper()
	offer, err := a.CreateOffer()
	if err != nil {
		t.Fatal(err)
	}
	offerSess, err := ParseSDP(offer.SDP.String())
	if err != nil {
		t.Fatal(err)
	}
	if mutateOffer != nil {
		mutateOffer(offerSess)
	}
	offer = &Description{Type: "offer", SDP: offerSess}
	if err := a.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	// Deliver a separately parsed copy, like real signaling.
	wireOffer, err := ParseSDP(offerSess.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetRemoteDescription(&Description{Type: "offer", SDP: wireOffer}); err != nil {
		t.Fatal(err)
	}
	answer, err = b.CreateAnswer()
	if err != nil {
		t.Fatal(err)
	}
	answerSess, err := ParseSDP(answer.SDP.String())
	if err != nil {
		t.Fatal(err)
	}
	if mutateAnswer != nil {
		mutateAnswer(answerSess)
	}
	answer = &Description{Type: "answer", SDP: answerSess}
	if err := b.SetLocalDescription(answer); err != nil {
		t.Fatal(err)
	}
	wireAnswer, err := ParseSDP(answerSess.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetRemoteDescription(&Description{Type: "answer", SDP: wireAnswer}); err != nil {
		t.Fatal(err)
	}
	return offer, answer
}

func waitConnected(t *testing.T, pcs ...*PeerConnection) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i, pc := range pcs {
		if err := pc.WaitConnected(ctx); err != nil {
			t.Fatalf("pc %d connect: %v (ice %s)", i, err, pc.ICEAgent().State())
		}
	}
}

// TestDTLSSRTPKeysRolesAndMedia is the RFC 5764 end-to-end check:
// actpass offer / active answer, certificates presented and pinned
// to the SDP fingerprints, use_srtp profile 0x0001 negotiated, SRTP
// keys equal to the DTLS exporter output, different per direction,
// and datachannel + RTP flowing both ways under those keys.
func TestDTLSSRTPKeysRolesAndMedia(t *testing.T) {
	a, b := pcPair(t)
	trackA := a.AddTrack("audio", 111)
	trackB := b.AddTrack("audio", 111)
	rtpAtB := make(chan *rtp.Packet, 4)
	rtpAtA := make(chan *rtp.Packet, 4)
	b.cfg.OnTrack = func(rt *RemoteTrack) {
		rt.OnRTP = func(p *rtp.Packet) { rtpAtB <- p }
	}
	a.cfg.OnTrack = func(rt *RemoteTrack) {
		rt.OnRTP = func(p *rtp.Packet) { rtpAtA <- p }
	}
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("chat", nil)
	if err != nil {
		t.Fatal(err)
	}

	offer, answer := negotiateMutated(t, a, b, nil, nil)
	// SDP carries each peer's real certificate fingerprint and the
	// actpass -> active setup resolution.
	if got := remoteSetup(offer.SDP); got != "actpass" {
		t.Fatalf("offer setup %q, want actpass", got)
	}
	if got := remoteSetup(answer.SDP); got != "active" {
		t.Fatalf("answer setup %q, want active", got)
	}
	if fp, ok, err := remoteFingerprint(offer.SDP); err != nil || !ok || fp != a.LocalFingerprint() {
		t.Fatalf("offer fingerprint %v ok=%v err=%v, want %v", fp, ok, err, a.LocalFingerprint())
	}
	if fp, ok, err := remoteFingerprint(answer.SDP); err != nil || !ok || fp != b.LocalFingerprint() {
		t.Fatalf("answer fingerprint %v ok=%v err=%v, want %v", fp, ok, err, b.LocalFingerprint())
	}
	if !strings.Contains(offer.SDP.String(), "a=fingerprint:sha-256 "+a.LocalFingerprint().Value) {
		t.Fatal("offer SDP text missing local fingerprint")
	}

	waitConnected(t, a, b)
	waitOpen(t, dc)

	// Roles: answerer is DTLS client, offerer DTLS server.
	if a.DTLSClientRole() || !b.DTLSClientRole() {
		t.Fatalf("dtls roles a-client=%v b-client=%v", a.DTLSClientRole(), b.DTLSClientRole())
	}
	// Offerer (DTLS server) takes odd SCTP stream IDs (RFC 8832).
	if dc.ID() != 1 {
		t.Fatalf("offerer channel id %d, want 1 (odd, DTLS server)", dc.ID())
	}
	for _, pc := range []*PeerConnection{a, b} {
		profile, ok := pc.SelectedSRTPProfile()
		if !ok || profile != SRTPProfileAES128CMHMACSHA180 {
			t.Fatalf("selected SRTP profile %#04x ok=%v", profile, ok)
		}
	}
	// Presented certificates are the fingerprinted ones.
	if got := CertFingerprint(a.dtlsConn.PeerCertificates()[0].Raw); got != b.LocalFingerprint() {
		t.Fatalf("A saw peer cert %v, want B fingerprint %v", got, b.LocalFingerprint())
	}
	if got := CertFingerprint(b.dtlsConn.PeerCertificates()[0].Raw); got != a.LocalFingerprint() {
		t.Fatalf("B saw peer cert %v, want A fingerprint %v", got, a.LocalFingerprint())
	}

	// Keys: mirrored between peers, different per direction.
	a.mu.Lock()
	aSend, aRecv := a.srtpSendKeys, a.srtpRecvKeys
	a.mu.Unlock()
	b.mu.Lock()
	bSend, bRecv := b.srtpSendKeys, b.srtpRecvKeys
	b.mu.Unlock()
	if !bytes.Equal(aSend.MasterKey, bRecv.MasterKey) || !bytes.Equal(aSend.MasterSalt, bRecv.MasterSalt) {
		t.Fatal("A send keys != B receive keys")
	}
	if !bytes.Equal(bSend.MasterKey, aRecv.MasterKey) || !bytes.Equal(bSend.MasterSalt, aRecv.MasterSalt) {
		t.Fatal("B send keys != A receive keys")
	}
	if bytes.Equal(aSend.MasterKey, aRecv.MasterKey) || bytes.Equal(aSend.MasterSalt, aRecv.MasterSalt) {
		t.Fatal("SRTP keys identical per direction")
	}
	if len(aSend.MasterKey) != 16 || len(aSend.MasterSalt) != 14 {
		t.Fatalf("key/salt lengths %d/%d", len(aSend.MasterKey), len(aSend.MasterSalt))
	}
	// Keys match the RFC 5705 exporter on both conns, split per
	// RFC 5764 §4.2 (client key, server key, client salt, server
	// salt); B is client so B-send is the client half, A-send the
	// server half. The dtls SRTPKeyingMaterial helper must agree.
	for _, pc := range []*PeerConnection{a, b} {
		km, err := pc.dtlsConn.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 60)
		if err != nil {
			t.Fatal(err)
		}
		client, server, err := srtpKeysFromExporter(km)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(client.MasterKey, bSend.MasterKey) ||
			!bytes.Equal(client.MasterSalt, bSend.MasterSalt) ||
			!bytes.Equal(server.MasterKey, aSend.MasterKey) ||
			!bytes.Equal(server.MasterSalt, aSend.MasterSalt) {
			t.Fatal("SRTP keys do not match DTLS exporter output")
		}
		ck, sk, cs, ss, err := pc.dtlsConn.SRTPKeyingMaterial()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ck, client.MasterKey) || !bytes.Equal(sk, server.MasterKey) ||
			!bytes.Equal(cs, client.MasterSalt) || !bytes.Equal(ss, server.MasterSalt) {
			t.Fatal("SRTPKeyingMaterial helper disagrees with exporter split")
		}
	}

	// Data channel + RTP both directions under the derived keys.
	var remote *DataChannel
	select {
	case remote = <-remoteCh:
	case <-time.After(5 * time.Second):
		t.Fatal("OnDataChannel never fired")
	}
	msgs := make(chan string, 1)
	remote.OnMessage = func(data []byte, isString bool) { msgs <- string(data) }
	if err := dc.SendText("dtls-srtp"); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-msgs:
		if m != "dtls-srtp" {
			t.Fatalf("datachannel got %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("datachannel message not delivered")
	}
	if err := trackA.SendRTP(&rtp.Packet{PayloadType: 111, SequenceNumber: 7,
		SSRC: trackA.SSRC, Payload: []byte("a-to-b")}); err != nil {
		t.Fatal(err)
	}
	if err := trackB.SendRTP(&rtp.Packet{PayloadType: 111, SequenceNumber: 9,
		SSRC: trackB.SSRC, Payload: []byte("b-to-a")}); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-rtpAtB:
		if string(p.Payload) != "a-to-b" {
			t.Fatalf("RTP at B %q", p.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RTP A->B not delivered")
	}
	select {
	case p := <-rtpAtA:
		if string(p.Payload) != "b-to-a" {
			t.Fatalf("RTP at A %q", p.Payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RTP B->A not delivered")
	}
}

// TestDTLSSetupActiveOfferPassiveAnswer forces the opposite role
// pairing: offer a=setup:active, answer must be passive, offerer is
// DTLS client (even SCTP streams) and keys still mirror.
func TestDTLSSetupActiveOfferPassiveAnswer(t *testing.T) {
	a, b := pcPair(t)
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, answer := negotiateMutated(t, a, b, func(s *Session) {
		for _, m := range s.Media {
			m.Setup = "active"
		}
	}, nil)
	if got := remoteSetup(answer.SDP); got != "passive" {
		t.Fatalf("answer setup %q, want passive", got)
	}
	waitConnected(t, a, b)
	waitOpen(t, dc)
	if !a.DTLSClientRole() || b.DTLSClientRole() {
		t.Fatalf("dtls roles a-client=%v b-client=%v", a.DTLSClientRole(), b.DTLSClientRole())
	}
	if dc.ID() != 0 {
		t.Fatalf("DTLS-client channel id %d, want 0 (even)", dc.ID())
	}
	select {
	case remote := <-remoteCh:
		if remote.ID() != 0 {
			t.Fatalf("remote channel id %d", remote.ID())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnDataChannel never fired")
	}
	a.mu.Lock()
	aSend := a.srtpSendKeys
	a.mu.Unlock()
	b.mu.Lock()
	bRecv := b.srtpRecvKeys
	b.mu.Unlock()
	if !bytes.Equal(aSend.MasterKey, bRecv.MasterKey) {
		t.Fatal("keys do not mirror in flipped roles")
	}
}

// TestFingerprintMismatchRejected tampers with the signaled
// fingerprint in each direction: the DTLS client must abort during
// the handshake (VerifyPeerCertificate pin) and the DTLS server
// must reject immediately after it (PeerCertificates pin), before
// any SCTP/media.
func TestFingerprintMismatchRejected(t *testing.T) {
	_, otherFP, err := GenerateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	tamper := func(s *Session) {
		for _, m := range s.Media {
			fp := otherFP
			m.Fingerprint = &fp
		}
	}

	t.Run("answer fingerprint (server-side pin)", func(t *testing.T) {
		a, b := pcPairTimeout(t, 2*time.Second)
		if _, err := a.CreateDataChannel("chat", nil); err != nil {
			t.Fatal(err)
		}
		negotiateMutated(t, a, b, nil, tamper)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := a.WaitConnected(ctx)
		if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("A connect err %v, want fingerprint mismatch", err)
		}
		if a.ConnectionState() != "failed" {
			t.Fatalf("A state %s", a.ConnectionState())
		}
		// B's handshake itself was fine (A's fingerprint was real)
		// but A hung up before SCTP, so B must not connect either.
		if err := b.WaitConnected(ctx); err == nil {
			t.Fatal("B connected despite A rejecting its fingerprint")
		}
	})

	t.Run("offer fingerprint (client-side pin)", func(t *testing.T) {
		a, b := pcPairTimeout(t, 2*time.Second)
		if _, err := a.CreateDataChannel("chat", nil); err != nil {
			t.Fatal(err)
		}
		negotiateMutated(t, a, b, tamper, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := b.WaitConnected(ctx)
		if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("B connect err %v, want fingerprint mismatch", err)
		}
		if b.ConnectionState() != "failed" {
			t.Fatalf("B state %s", b.ConnectionState())
		}
		if err := a.WaitConnected(ctx); err == nil {
			t.Fatal("A connected despite B rejecting its fingerprint")
		}
	})

	t.Run("missing fingerprint", func(t *testing.T) {
		a, b := pcPairTimeout(t, 2*time.Second)
		negotiateMutated(t, a, b, nil, func(s *Session) {
			for _, m := range s.Media {
				m.Fingerprint = nil
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := a.WaitConnected(ctx)
		if err == nil || !strings.Contains(err.Error(), "no DTLS fingerprint") {
			t.Fatalf("A connect err %v, want missing fingerprint", err)
		}
		_ = b.WaitConnected(ctx) // must not hang the cleanup
	})
}

func TestSetupNegotiation(t *testing.T) {
	for offer, want := range map[string]string{
		"actpass": "active", "passive": "active", "active": "passive", "": "active",
	} {
		got, err := answerSetup(offer)
		if err != nil || got != want {
			t.Fatalf("answerSetup(%q) = %q, %v; want %q", offer, got, err, want)
		}
	}
	if _, err := answerSetup("holdconn"); err == nil {
		t.Fatal("answerSetup(holdconn) accepted")
	}
	cases := []struct {
		local, remote string
		offerer       bool
		client        bool
		wantErr       bool
	}{
		{"actpass", "active", true, false, false},
		{"actpass", "passive", true, true, false},
		{"active", "passive", false, true, false},
		{"passive", "active", false, false, false},
		{"active", "actpass", true, true, false},
		{"passive", "actpass", true, false, false},
		{"actpass", "actpass", true, false, true},
		{"active", "active", true, false, true},
		{"passive", "passive", false, false, true},
		{"holdconn", "active", true, false, true},
		{"actpass", "holdconn", true, false, true},
		{"", "", true, false, false},
		{"", "", false, true, false},
	}
	for _, c := range cases {
		got, err := dtlsClientRole(c.local, c.remote, c.offerer)
		if c.wantErr && err == nil {
			t.Fatalf("dtlsClientRole(%q,%q) accepted", c.local, c.remote)
		}
		if !c.wantErr && (err != nil || got != c.client) {
			t.Fatalf("dtlsClientRole(%q,%q,%v) = %v, %v; want client=%v",
				c.local, c.remote, c.offerer, got, err, c.client)
		}
	}
}

func TestExporterKeySplit(t *testing.T) {
	km := make([]byte, 60)
	for i := range km {
		km[i] = byte(i)
	}
	client, server, err := srtpKeysFromExporter(km)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(client.MasterKey, km[0:16]) ||
		!bytes.Equal(server.MasterKey, km[16:32]) ||
		!bytes.Equal(client.MasterSalt, km[32:46]) ||
		!bytes.Equal(server.MasterSalt, km[46:60]) {
		t.Fatal("exporter split offsets wrong")
	}
	if _, _, err := srtpKeysFromExporter(km[:59]); err == nil {
		t.Fatal("short exporter output accepted")
	}
}

func TestRemoteFingerprintExtraction(t *testing.T) {
	fp1 := Fingerprint{"sha-256", "AA:BB"}
	fp2 := Fingerprint{"sha-256", "CC:DD"}
	s := &Session{Media: []*Media{{Fingerprint: &fp1}, {Fingerprint: &fp1}}}
	if got, ok, err := remoteFingerprint(s); err != nil || !ok || got != fp1 {
		t.Fatalf("got %v ok=%v err=%v", got, ok, err)
	}
	s.Media[1].Fingerprint = &fp2
	if _, _, err := remoteFingerprint(s); err == nil {
		t.Fatal("conflicting fingerprints accepted")
	}
	if _, ok, err := remoteFingerprint(&Session{}); err != nil || ok {
		t.Fatalf("empty session ok=%v err=%v", ok, err)
	}
	s = &Session{Fingerprint: &fp2}
	if got, ok, err := remoteFingerprint(s); err != nil || !ok || got != fp2 {
		t.Fatalf("session-level got %v ok=%v err=%v", got, ok, err)
	}
}

func TestConfiguredCertificate(t *testing.T) {
	cert, fp, err := GenerateCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if CertFingerprint(cert.Certificate[0]) != fp {
		t.Fatal("generated fingerprint does not match leaf")
	}
	conn, _, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := NewPeerConnection(PeerConnectionConfig{PacketConn: conn, Certificate: &cert})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if pc.LocalFingerprint() != fp {
		t.Fatalf("local fingerprint %v, want configured %v", pc.LocalFingerprint(), fp)
	}
	offer, err := pc.CreateOffer()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(offer.SDP.String(), "a=fingerprint:sha-256 "+fp.Value) {
		t.Fatal("offer does not carry configured certificate fingerprint")
	}
}
