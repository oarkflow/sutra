// Two WebRTC PeerConnections exchanging datachannel messages. The
// transport is the package's in-memory MemPacketConn pair, so the
// example runs anywhere (no UDP sockets); pass a real UDP
// net.PacketConn (or leave PeerConnectionConfig.PacketConn nil) to
// run the same flow over UDP. Signaling is direct offer/answer
// exchange through SDP text, as a signaling channel would carry it.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/oarkflow/sutra/protocols/webrtc"
)

func main() {
	connA, connB, err := webrtc.NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		log.Fatal(err)
	}
	cfg := func(c *webrtc.MemPacketConn, onDC func(*webrtc.DataChannel)) webrtc.PeerConnectionConfig {
		return webrtc.PeerConnectionConfig{
			PacketConn:      c,
			CheckInterval:   50 * time.Millisecond,
			CheckAttempts:   40,
			ConsentInterval: -1,
			ConnectTimeout:  10 * time.Second,
			OnDataChannel:   onDC,
		}
	}
	remoteCh := make(chan *webrtc.DataChannel, 1)
	a, err := webrtc.NewPeerConnection(cfg(connA, nil))
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	b, err := webrtc.NewPeerConnection(cfg(connB, func(dc *webrtc.DataChannel) { remoteCh <- dc }))
	if err != nil {
		log.Fatal(err)
	}
	defer b.Close()

	dc, err := a.CreateDataChannel("chat", nil)
	if err != nil {
		log.Fatal(err)
	}

	// Offer/answer, round-tripped through SDP text like real signaling.
	offer, err := a.CreateOffer()
	if err != nil {
		log.Fatal(err)
	}
	if err := a.SetLocalDescription(offer); err != nil {
		log.Fatal(err)
	}
	offerSDP, err := webrtc.ParseSDP(offer.SDP.String())
	if err != nil {
		log.Fatal(err)
	}
	if err := b.SetRemoteDescription(&webrtc.Description{Type: "offer", SDP: offerSDP}); err != nil {
		log.Fatal(err)
	}
	answer, err := b.CreateAnswer()
	if err != nil {
		log.Fatal(err)
	}
	if err := b.SetLocalDescription(answer); err != nil {
		log.Fatal(err)
	}
	answerSDP, err := webrtc.ParseSDP(answer.SDP.String())
	if err != nil {
		log.Fatal(err)
	}
	if err := a.SetRemoteDescription(&webrtc.Description{Type: "answer", SDP: answerSDP}); err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		log.Fatalf("A connect: %v (ice %s)", err, a.ICEAgent().State())
	}
	if err := b.WaitConnected(ctx); err != nil {
		log.Fatalf("B connect: %v (ice %s)", err, b.ICEAgent().State())
	}
	fmt.Printf("connected: A=%s B=%s\n", a.ConnectionState(), b.ConnectionState())

	// Wait for the channel to open on A and arrive on B.
	deadline := time.Now().Add(5 * time.Second)
	for dc.ReadyState() != "open" {
		if time.Now().After(deadline) {
			log.Fatalf("channel state %s, want open", dc.ReadyState())
		}
		time.Sleep(10 * time.Millisecond)
	}
	var remote *webrtc.DataChannel
	select {
	case remote = <-remoteCh:
	case <-time.After(5 * time.Second):
		log.Fatal("OnDataChannel never fired on B")
	}
	fmt.Printf("datachannel %q open (stream id %d on both sides)\n", dc.Label, dc.ID())

	msgs := make(chan string, 4)
	remote.OnMessage = func(data []byte, isString bool) {
		msgs <- fmt.Sprintf("%s (string=%v)", data, isString)
	}
	back := make(chan string, 4)
	dc.OnMessage = func(data []byte, isString bool) { back <- string(data) }

	if err := dc.SendText("namaste from A"); err != nil {
		log.Fatal(err)
	}
	select {
	case m := <-msgs:
		fmt.Printf("B received: %s\n", m)
		if m != "namaste from A (string=true)" {
			log.Fatalf("unexpected message %q", m)
		}
	case <-time.After(5 * time.Second):
		log.Fatal("datachannel message A->B not delivered")
	}

	if err := remote.SendText("namaste back from B"); err != nil {
		log.Fatal(err)
	}
	select {
	case m := <-back:
		fmt.Printf("A received: %s\n", m)
		if m != "namaste back from B" {
			log.Fatalf("unexpected reply %q", m)
		}
	case <-time.After(5 * time.Second):
		log.Fatal("datachannel message B->A not delivered")
	}
	fmt.Println("OK webrtc_datachannel")
}
