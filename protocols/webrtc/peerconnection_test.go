package webrtc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/rtp"
	"github.com/oarkflow/sutra/protocols/websocket"
)

func pcPair(t *testing.T) (*PeerConnection, *PeerConnection) {
	t.Helper()
	connA, connB, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(c *MemPacketConn) PeerConnectionConfig {
		return PeerConnectionConfig{
			PacketConn: c, CheckInterval: 50 * time.Millisecond,
			CheckAttempts: 40, ConsentInterval: -1,
			ConnectTimeout: 10 * time.Second,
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

// negotiate runs offer/answer directly (no signaler).
func negotiate(t *testing.T, a, b *PeerConnection) {
	t.Helper()
	offer, err := a.CreateOffer()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	// Round-trip through SDP text like real signaling would.
	sess, err := ParseSDP(offer.SDP.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetRemoteDescription(&Description{Type: "offer", SDP: sess}); err != nil {
		t.Fatal(err)
	}
	answer, err := b.CreateAnswer()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetLocalDescription(answer); err != nil {
		t.Fatal(err)
	}
	sess2, err := ParseSDP(answer.SDP.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetRemoteDescription(&Description{Type: "answer", SDP: sess2}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		t.Fatalf("A connect: %v (ice %s)", err, a.ICEAgent().State())
	}
	if err := b.WaitConnected(ctx); err != nil {
		t.Fatalf("B connect: %v (ice %s)", err, b.ICEAgent().State())
	}
}

func waitOpen(t *testing.T, dc *DataChannel) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if dc.ReadyState() == "open" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("channel %q state %s", dc.Label, dc.ReadyState())
}

func TestPeerConnectionDataChannelLoopback(t *testing.T) {
	a, b := pcPair(t)
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	negotiate(t, a, b)
	waitOpen(t, dc)
	// Offerer is DTLS server (actpass offer, active answer), so it
	// takes odd SCTP stream IDs (RFC 8832).
	if dc.ID() != 1 {
		t.Fatalf("offerer channel id %d, want 1 (odd, DTLS server)", dc.ID())
	}
	var remote *DataChannel
	select {
	case remote = <-remoteCh:
	case <-time.After(5 * time.Second):
		t.Fatal("OnDataChannel never fired")
	}
	if remote.Label != "chat" || remote.ID() != 1 {
		t.Fatalf("remote channel %q id %d", remote.Label, remote.ID())
	}
	msgs := make(chan string, 4)
	remote.OnMessage = func(data []byte, isString bool) {
		msgs <- fmt.Sprintf("%s:%v", data, isString)
	}
	back := make(chan []byte, 4)
	dc.OnMessage = func(data []byte, isString bool) { back <- data }

	if err := dc.SendText("hello webrtc"); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-msgs:
		if m != "hello webrtc:true" {
			t.Fatalf("got %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("datachannel message not delivered")
	}
	big := bytes.Repeat([]byte("x"), 60000) // fragmentation over DTLS/SCTP
	if err := remote.Send(big); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-back:
		if !bytes.Equal(m, big) {
			t.Fatalf("big message corrupted %d bytes", len(m))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("big datachannel message not delivered")
	}
	if a.ConnectionState() != "connected" || b.ConnectionState() != "connected" {
		t.Fatalf("states %s %s", a.ConnectionState(), b.ConnectionState())
	}
}

func TestPeerConnectionMediaLoopback(t *testing.T) {
	a, b := pcPair(t)
	trackA := a.AddTrack("audio", 111)
	_ = b.AddTrack("audio", 111)
	rtpCh := make(chan *rtp.Packet, 16)
	rtcpCh := make(chan []byte, 4)
	b.cfg.OnTrack = func(rt *RemoteTrack) {
		rt.OnRTP = func(p *rtp.Packet) { rtpCh <- p }
		rt.OnRTCP = func(raw []byte) { rtcpCh <- raw }
	}
	if _, err := a.CreateDataChannel("data", nil); err != nil {
		t.Fatal(err)
	}
	negotiate(t, a, b)

	for i := 0; i < 5; i++ {
		pkt := &rtp.Packet{
			PayloadType: 111, SequenceNumber: uint16(1000 + i),
			Timestamp: uint32(i * 960), SSRC: trackA.SSRC,
			Payload: []byte(fmt.Sprintf("opus-frame-%d", i)),
		}
		if err := trackA.SendRTP(pkt); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		select {
		case p := <-rtpCh:
			if string(p.Payload) != fmt.Sprintf("opus-frame-%d", i) ||
				p.SequenceNumber != uint16(1000+i) || p.SSRC != trackA.SSRC {
				t.Fatalf("rtp %d: %+v payload %q", i, p, p.Payload)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("RTP packet %d not delivered", i)
		}
	}
	// RTCP sender report over SRTCP.
	sr, err := rtp.EncodeSenderReport(&rtp.SenderReport{
		SSRC: trackA.SSRC, NTPTimestamp: 0x123456789abcdef0,
		RTPTimestamp: 3840, PacketCount: 5, OctetCount: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := trackA.SendRTCP(sr); err != nil {
		t.Fatal(err)
	}
	select {
	case raw := <-rtcpCh:
		got, err := rtp.DecodeSenderReport(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got.SSRC != trackA.SSRC || got.PacketCount != 5 {
			t.Fatalf("sr %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RTCP not delivered")
	}
}

func TestSRTPSessionReplayAndROC(t *testing.T) {
	secret := SharedSecretFromICEPasswords("offerer-pwd-1234567890", "answerer-pwd-123456789")
	clientKeys, serverKeys := DeriveMediaKeys(secret)
	sender, err := NewSRTPSession(clientKeys, serverKeys)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := NewSRTPSession(serverKeys, clientKeys)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(seq uint16) []byte {
		raw, _ := rtp.Encode(&rtp.Packet{PayloadType: 111,
			SequenceNumber: seq, SSRC: 42, Payload: []byte("payload")})
		return raw
	}
	// Cross the sequence wrap: ROC must advance on both sides.
	for _, seq := range []uint16{65534, 65535, 0, 1, 2} {
		protected, err := sender.ProtectRTP(mk(seq))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(protected, []byte("payload")) {
			t.Fatal("payload not encrypted")
		}
		plain, err := receiver.UnprotectRTP(protected)
		if err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		if !bytes.Equal(plain, mk(seq)) {
			t.Fatalf("seq %d round-trip mismatch", seq)
		}
		if seq == 1 {
			// Replay of the same packet must be rejected.
			if _, err := receiver.UnprotectRTP(protected); err == nil ||
				!strings.Contains(err.Error(), "replay") {
				t.Fatalf("replay accepted: %v", err)
			}
			// Tampered packet must be rejected.
			bad := append([]byte(nil), protected...)
			bad[14] ^= 1
			if _, err := receiver.UnprotectRTP(bad); err == nil {
				t.Fatal("tampered SRTP accepted")
			}
		}
	}
	// SRTCP round-trip + tamper.
	sr, _ := rtp.EncodeSenderReport(&rtp.SenderReport{SSRC: 42, PacketCount: 9})
	protected, err := sender.ProtectRTCP(sr)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := receiver.UnprotectRTCP(protected)
	if err != nil || !bytes.Equal(plain, sr) {
		t.Fatalf("srtcp round-trip %v", err)
	}
	bad := append([]byte(nil), protected...)
	bad[10] ^= 1
	if _, err := receiver.UnprotectRTCP(bad); err == nil {
		t.Fatal("tampered SRTCP accepted")
	}
}

func TestSignalingMemPair(t *testing.T) {
	a, b := pcPair(t)
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("sig", nil)
	if err != nil {
		t.Fatal(err)
	}
	sigA, sigB := NewMemSignalerPair()
	defer sigA.Close()
	defer sigB.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = SignalPump(a, sigA, true, nil) }()
	go func() { defer wg.Done(); _ = SignalPump(b, sigB, false, nil) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		t.Fatalf("A: %v", err)
	}
	if err := b.WaitConnected(ctx); err != nil {
		t.Fatalf("B: %v", err)
	}
	waitOpen(t, dc)
	select {
	case remote := <-remoteCh:
		if remote.Label != "sig" {
			t.Fatalf("label %q", remote.Label)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no remote channel via signaling")
	}
	sigA.Close()
	sigB.Close()
	wg.Wait()
}

// TestSignalingWebSocket runs offer/answer over a real websocket
// connection: the server side handler owns the answerer
// PeerConnection and replies to each signaling message
// (request/response shape imposed by protocols/websocket's handler
// API; a production signaling server would route between two
// clients instead).
func TestSignalingWebSocket(t *testing.T) {
	a, b := pcPair(t)
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		var msg SignalMessage
		if err := json.Unmarshal(in.Body, &msg); err != nil {
			return nil, err
		}
		reply := func(m SignalMessage) (*kernel.Reply, error) {
			raw, _ := json.Marshal(m)
			return &kernel.Reply{Body: raw}, nil
		}
		switch msg.Type {
		case "offer":
			sess, err := ParseSDP(msg.SDP)
			if err != nil {
				return nil, err
			}
			if err := b.SetRemoteDescription(&Description{Type: "offer", SDP: sess}); err != nil {
				return nil, err
			}
			answer, err := b.CreateAnswer()
			if err != nil {
				return nil, err
			}
			if err := b.SetLocalDescription(answer); err != nil {
				return nil, err
			}
			return reply(SignalMessage{Type: "answer", SDP: answer.SDP.String()})
		case "candidate":
			_ = b.AddICECandidateString(msg.Candidate)
			// Reply with one of B's candidates (trickle back).
			cands := b.ICEAgent().LocalCandidates()
			if len(cands) > 0 {
				return reply(SignalMessage{Type: "candidate", Candidate: cands[0].String()})
			}
			return reply(SignalMessage{Type: "candidate"})
		}
		return reply(SignalMessage{Type: "candidate"})
	})
	ln, err := websocket.Serve("127.0.0.1:0", handler)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sig, err := DialWebSocketSignaler(ln.Addr().String(), "/signal")
	if err != nil {
		t.Fatal(err)
	}
	defer sig.Close()
	go func() { _ = SignalPump(a, sig, true, nil) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		t.Fatalf("A via websocket signaling: %v", err)
	}
	if err := b.WaitConnected(ctx); err != nil {
		t.Fatalf("B via websocket signaling: %v", err)
	}
	waitOpen(t, dc)
	select {
	case <-remoteCh:
	case <-time.After(5 * time.Second):
		t.Fatal("no remote channel via websocket signaling")
	}
}

// TestPeerConnectionUDPLoopback exercises the real UDP socket path
// (host candidates from 127.0.0.1). The development sandbox blocks
// UDP loopback delivery entirely (verified with a raw ping/pong), so
// the test skips when ICE cannot connect; on a normal host it is a
// strict end-to-end check.
func TestPeerConnectionUDPLoopback(t *testing.T) {
	mk := func() *PeerConnection {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("UDP socket unavailable: %v", err)
		}
		pc, err := NewPeerConnection(PeerConnectionConfig{
			PacketConn: conn, CheckInterval: 100 * time.Millisecond,
			CheckAttempts: 20, ConsentInterval: -1,
			ConnectTimeout: 4 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		return pc
	}
	a, b := mk(), mk()
	defer a.Close()
	defer b.Close()
	remoteCh := make(chan *DataChannel, 1)
	b.cfg.OnDataChannel = func(dc *DataChannel) { remoteCh <- dc }
	dc, err := a.CreateDataChannel("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := a.CreateOffer()
	if err != nil {
		t.Fatal(err)
	}
	_ = a.SetLocalDescription(offer)
	_ = b.SetRemoteDescription(offer)
	answer, err := b.CreateAnswer()
	if err != nil {
		t.Fatal(err)
	}
	_ = b.SetLocalDescription(answer)
	_ = a.SetRemoteDescription(answer)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		t.Skipf("UDP loopback blocked in this sandbox: %v", err)
	}
	if err := b.WaitConnected(ctx); err != nil {
		t.Fatalf("B: %v", err)
	}
	waitOpen(t, dc)
	select {
	case remote := <-remoteCh:
		msgs := make(chan string, 1)
		remote.OnMessage = func(data []byte, isString bool) { msgs <- string(data) }
		if err := dc.SendText("over udp"); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-msgs:
			if m != "over udp" {
				t.Fatalf("got %q", m)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("UDP datachannel message not delivered")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no remote channel over UDP")
	}
}
