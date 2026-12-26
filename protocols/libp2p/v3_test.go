package libp2p

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8439 vectors: Poly1305 one-time auth (§2.5.2) and the
// ChaCha20-Poly1305 AEAD ciphertext prefix (§2.8.2), plus AEAD
// round-trip/tamper on that plaintext/AAD.
func TestChaCha20Poly1305RFC8439Vector(t *testing.T) {
	polyKey := mustHex(t, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
	tag := poly1305Tag(polyKey, []byte("Cryptographic Forum Research Group"))
	if hex.EncodeToString(tag[:]) != "a8061dc1305136c6c22b8baf0c0127a9" {
		t.Fatalf("poly1305 tag %x", tag)
	}
	key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustHex(t, "070000004041424344454647")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	aad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
	ct, err := ChaCha20Poly1305Seal(key, nonce, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	// First ciphertext block from RFC 8439 §2.8.2.
	if !bytes.HasPrefix(ct, mustHex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6")) {
		t.Fatalf("AEAD ciphertext prefix mismatch: %x", ct[:32])
	}
	pt, err := ChaCha20Poly1305Open(key, nonce, ct, aad)
	if err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("open: %v %q", err, pt)
	}
	ct[0] ^= 1
	if _, err := ChaCha20Poly1305Open(key, nonce, ct, aad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestNoiseXXFullExchangeAndTransport(t *testing.T) {
	initiator, err := NewNoiseInitiator(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewNoiseResponder(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	payloadI := EncodeNoiseHandshakePayload(&NoiseHandshakePayload{IdentityKey: []byte("id-i"), IdentitySig: []byte("sig-i")})
	payloadR := EncodeNoiseHandshakePayload(&NoiseHandshakePayload{IdentityKey: []byte("id-r"), IdentitySig: []byte("sig-r")})
	var verifiedI, verifiedR bool
	initiator.VerifyPayload = func(remoteStatic, payload []byte) error {
		verifiedI = bytes.Equal(remoteStatic, responder.StaticPublicKey())
		if !bytes.Equal(payload, payloadR) {
			t.Errorf("initiator got wrong responder payload")
		}
		return nil
	}
	responder.VerifyPayload = func(remoteStatic, payload []byte) error {
		verifiedR = bytes.Equal(remoteStatic, initiator.StaticPublicKey())
		if !bytes.Equal(payload, payloadI) {
			t.Errorf("responder got wrong initiator payload")
		}
		return nil
	}
	msg1, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(msg1); err != nil {
		t.Fatal(err)
	}
	msg2, err := responder.WriteMessage(payloadR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initiator.ReadMessage(msg2); err != nil {
		t.Fatal(err)
	}
	msg3, err := initiator.WriteMessage(payloadI)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(msg3); err != nil {
		t.Fatal(err)
	}
	if !initiator.Complete() || !responder.Complete() || !verifiedI || !verifiedR {
		t.Fatalf("incomplete: %v %v verified %v %v", initiator.Complete(), responder.Complete(), verifiedI, verifiedR)
	}
	it, rt := initiator.Transport(), responder.Transport()
	if !bytes.Equal(it.HandshakeHash(), rt.HandshakeHash()) {
		t.Fatal("handshake hash mismatch")
	}
	for i := 0; i < 3; i++ {
		ct, err := it.Encrypt([]byte("hello noise"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := rt.Decrypt(ct)
		if err != nil || string(pt) != "hello noise" {
			t.Fatalf("transport i->r: %v %q", err, pt)
		}
		ct, err = rt.Encrypt([]byte("reply"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err = it.Decrypt(ct)
		if err != nil || string(pt) != "reply" {
			t.Fatalf("transport r->i: %v %q", err, pt)
		}
	}
	// Tamper and replay both fail.
	ct, _ := it.Encrypt([]byte("secret"))
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0x80
	if _, err := rt.Decrypt(bad); err == nil {
		t.Fatal("tampered transport message accepted")
	}
	if _, err := rt.Decrypt(ct); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Decrypt(ct); err == nil {
		t.Fatal("replayed transport message accepted")
	}
}

func TestNoiseXXTamperedHandshakeFails(t *testing.T) {
	initiator, _ := NewNoiseInitiator(nil, nil)
	responder, _ := NewNoiseResponder(nil, nil)
	msg1, _ := initiator.WriteMessage(nil)
	if _, err := responder.ReadMessage(msg1); err != nil {
		t.Fatal(err)
	}
	msg2, _ := responder.WriteMessage([]byte("payload"))
	msg2[len(msg2)-1] ^= 1 // corrupt payload tag
	if _, err := initiator.ReadMessage(msg2); err == nil {
		t.Fatal("tampered msg2 accepted")
	}
}

func TestNoiseConnOverPipe(t *testing.T) {
	c1, c2 := net.Pipe()
	type result struct {
		nc      *NoiseConn
		payload []byte
		err     error
	}
	resCh := make(chan result, 1)
	go func() {
		nc, p, err := HandshakeNoiseConn(c2, false, nil, []byte("resp-payload"), nil)
		resCh <- result{nc, p, err}
	}()
	nc, peerPayload, err := HandshakeNoiseConn(c1, true, nil, []byte("init-payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	if string(peerPayload) != "resp-payload" || string(res.payload) != "init-payload" {
		t.Fatalf("payloads %q %q", peerPayload, res.payload)
	}
	go func() { _, _ = nc.Write([]byte("streaming over noise")) }()
	buf := make([]byte, 64)
	n, err := res.nc.Read(buf)
	if err != nil || string(buf[:n]) != "streaming over noise" {
		t.Fatalf("read: %v %q", err, buf[:n])
	}
	nc.Close()
	res.nc.Close()
}

func yamuxPair(t *testing.T, cfg YamuxConfig) (*YamuxSession, *YamuxSession) {
	t.Helper()
	c1, c2 := net.Pipe()
	client := NewYamuxSession(c1, true, cfg)
	server := NewYamuxSession(c2, false, cfg)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestYamuxSessionStreamsFlowControl(t *testing.T) {
	// Small window forces window updates for a larger transfer.
	client, server := yamuxPair(t, YamuxConfig{InitialWindow: YamuxInitialWindow + 4096, MaxFramePayload: 16384})
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan *YamuxStream, 1)
	go func() {
		s, err := server.AcceptStream()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- s
	}()
	data := bytes.Repeat([]byte("yamux-flow-control!"), 60000) // ~1.1MB >> window
	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write(data)
		writeDone <- err
	}()
	srv := <-accepted
	got, err := io.ReadAll(io.LimitReader(srv, int64(len(data))))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("flow-controlled transfer: err=%v got %d want %d equal=%v", err, len(got), len(data), bytes.Equal(got, data))
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	// Reply direction + FIN/EOF.
	go func() {
		_, _ = srv.Write([]byte("pong"))
		_ = srv.CloseWrite()
	}()
	reply, err := io.ReadAll(st)
	if err != nil || string(reply) != "pong" {
		t.Fatalf("reply: %v %q", err, reply)
	}
}

func TestYamuxSessionPingGoAwayReset(t *testing.T) {
	client, server := yamuxPair(t, YamuxConfig{})
	rtt, err := client.Ping()
	if err != nil || rtt < 0 {
		t.Fatalf("ping: %v %v", rtt, err)
	}
	if _, err := server.Ping(); err != nil {
		t.Fatalf("server ping: %v", err)
	}
	// Reset: server resets accepted stream, client read fails.
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Reset(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err = st.Read(buf)
		if err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("read after reset did not fail")
		}
	}
	if err != ErrYamuxReset {
		t.Fatalf("read after reset err = %v", err)
	}
	// GoAway from server blocks new client streams.
	if err := server.GoAway(YamuxGoAwayNormal); err != nil {
		t.Fatal(err)
	}
	// Give the goaway frame a moment to be processed: ping round-trip
	// guarantees ordering on the same connection.
	if _, err := client.Ping(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenStream(); err == nil {
		t.Fatal("OpenStream after goaway succeeded")
	}
}

func TestPingAndIdentifyPush(t *testing.T) {
	c1, c2 := net.Pipe()
	go func() { _ = HandlePing(c2) }()
	if _, err := PingStream(c1, bytes.Repeat([]byte{0xAB}, PingPayloadSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := PingStream(c1, nil); err != nil {
		t.Fatal(err)
	}
	c1.Close()
	c2.Close()
	if _, err := EncodePing([]byte("short")); err == nil {
		t.Fatal("short ping payload accepted")
	}

	p1, p2 := net.Pipe()
	id := &Identify{ProtocolVersion: "/ipfs/0.1.0", AgentVersion: "sutra/test", Protocols: []string{IdentifyPushProtocolID, PingProtocolID}}
	got := make(chan *Identify, 1)
	go func() {
		_ = HandleIdentifyPush(p2, func(g *Identify) error { got <- g; return nil })
	}()
	if err := SendIdentifyPush(p1, id); err != nil {
		t.Fatal(err)
	}
	select {
	case g := <-got:
		if g.AgentVersion != id.AgentVersion || len(g.Protocols) != 2 {
			t.Fatalf("pushed identify: %+v", g)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("identify push not received")
	}
	p1.Close()
	p2.Close()
}
