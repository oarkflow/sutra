package libp2p

import (
	"bytes"
	"strings"
	"testing"
)

func TestNoiseFramingAndXXLayout(t *testing.T) {
	if len(NoiseProtocolName) != 32 {
		t.Fatalf("protocol name %d bytes", len(NoiseProtocolName))
	}
	eph := bytes.Repeat([]byte{0xAA}, 32)
	encStatic := bytes.Repeat([]byte{0xBB}, 48)
	encPayload := bytes.Repeat([]byte{0xCC}, 16) // empty plaintext + tag

	// Stage 1: e only (empty payload).
	m1 := &NoiseXXMessage{Stage: 1, Ephemeral: eph}
	body, err := m1.Encode()
	if err != nil || len(body) != 32 {
		t.Fatalf("stage1 = %d bytes, %v", len(body), err)
	}
	framed, err := FrameNoiseMessage(body)
	if err != nil || framed[0] != 0 || framed[1] != 32 {
		t.Fatalf("framing = % x, %v", framed[:2], err)
	}
	read, err := ReadNoiseMessage(bytes.NewReader(framed))
	if err != nil || !bytes.Equal(read, body) {
		t.Fatalf("read framed = %x, %v", read, err)
	}
	back, err := ParseNoiseXXMessage(1, body)
	if err != nil || !bytes.Equal(back.Ephemeral, eph) || len(back.Payload) != 0 {
		t.Fatalf("stage1 parsed = %+v, %v", back, err)
	}
	// Stage 2: e || enc(s) || enc(payload) = 32+48+16 = 96 minimum.
	m2 := &NoiseXXMessage{Stage: 2, Ephemeral: eph, EncryptedStatic: encStatic, EncryptedPayload: encPayload}
	body, err = m2.Encode()
	if err != nil || len(body) != 96 {
		t.Fatalf("stage2 = %d bytes, %v", len(body), err)
	}
	back, err = ParseNoiseXXMessage(2, body)
	if err != nil || !bytes.Equal(back.EncryptedStatic, encStatic) ||
		!bytes.Equal(back.EncryptedPayload, encPayload) {
		t.Fatalf("stage2 parsed = %+v, %v", back, err)
	}
	// Stage 3: enc(s) || enc(payload) = 64 minimum.
	m3 := &NoiseXXMessage{Stage: 3, EncryptedStatic: encStatic, EncryptedPayload: append(encPayload, 1, 2, 3)}
	body, err = m3.Encode()
	if err != nil || len(body) != 67 {
		t.Fatalf("stage3 = %d bytes, %v", len(body), err)
	}
	back, err = ParseNoiseXXMessage(3, body)
	if err != nil || len(back.EncryptedPayload) != 19 {
		t.Fatalf("stage3 parsed = %+v, %v", back, err)
	}
	// Malformed.
	if _, err := ParseNoiseXXMessage(2, make([]byte, 95)); err == nil {
		t.Error("short stage2 accepted")
	}
	if _, err := ParseNoiseXXMessage(4, body); err == nil {
		t.Error("stage 4 accepted")
	}
	if _, err := (&NoiseXXMessage{Stage: 3, EncryptedStatic: encStatic[:47], EncryptedPayload: encPayload}).Encode(); err == nil {
		t.Error("47-byte encrypted static encoded")
	}
	if _, err := FrameNoiseMessage(make([]byte, MaxNoiseMessage+1)); err == nil {
		t.Error("oversize noise message framed")
	}
	// Handshake payload protobuf: field1 key, field2 sig.
	p := &NoiseHandshakePayload{IdentityKey: []byte{1, 2, 3}, IdentitySig: []byte{4, 5}}
	raw := EncodeNoiseHandshakePayload(p)
	if !bytes.Equal(raw, []byte{0x0A, 3, 1, 2, 3, 0x12, 2, 4, 5}) {
		t.Fatalf("payload proto = % x", raw)
	}
	pback, err := DecodeNoiseHandshakePayload(raw)
	if err != nil || !bytes.Equal(pback.IdentityKey, p.IdentityKey) ||
		!bytes.Equal(pback.IdentitySig, p.IdentitySig) {
		t.Fatalf("payload decoded = %+v, %v", pback, err)
	}
	if _, err := DecodeNoiseHandshakePayload([]byte{0x0A, 1, 9}); err == nil {
		t.Error("payload without signature accepted")
	}
}

func TestYamuxFrameCodec(t *testing.T) {
	f := &YamuxFrame{Type: YamuxData, Flags: YamuxFlagSYN, StreamID: 1, Payload: []byte("hello")}
	raw, err := EncodeYamuxFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 5}
	if !bytes.Equal(raw[:12], want) || string(raw[12:]) != "hello" {
		t.Fatalf("yamux frame = % x", raw)
	}
	back, err := DecodeYamuxFrame(raw)
	if err != nil || back.StreamID != 1 || back.Flags != YamuxFlagSYN || string(back.Payload) != "hello" {
		t.Fatalf("decoded = %+v, %v", back, err)
	}
	// Streamed read of two frames back to back.
	var buf bytes.Buffer
	WriteYamuxFrame(&buf, f)
	WriteYamuxFrame(&buf, &YamuxFrame{Type: YamuxPing, Flags: YamuxFlagSYN, Length: 42})
	one, err := ReadYamuxFrame(&buf)
	if err != nil || string(one.Payload) != "hello" {
		t.Fatalf("read1 = %+v, %v", one, err)
	}
	two, err := ReadYamuxFrame(&buf)
	if err != nil || two.Type != YamuxPing || two.Length != 42 {
		t.Fatalf("read2 = %+v, %v", two, err)
	}
	// Window update / goaway.
	wu, _ := EncodeYamuxFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagACK, StreamID: 3, Length: 1024})
	back, err = DecodeYamuxFrame(wu)
	if err != nil || back.Length != 1024 || back.Flags != YamuxFlagACK {
		t.Fatalf("window update = %+v, %v", back, err)
	}
	for _, bad := range [][]byte{
		{1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, // version 1
		{0, 9, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}, // type 9
		{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 5, 'x'},
	} {
		if _, err := DecodeYamuxFrame(bad); err == nil {
			t.Errorf("DecodeYamuxFrame(% x) succeeded", bad)
		}
	}
}

func TestYamuxTracker(t *testing.T) {
	server := NewYamuxTracker(false) // server: opens even, peer odd
	// Peer opens stream 1 with SYN+data.
	st, err := server.ApplyInbound(&YamuxFrame{Type: YamuxData, Flags: YamuxFlagSYN, StreamID: 1, Payload: []byte("hi")})
	if err != nil || st != YamuxOpen {
		t.Fatalf("syn = %s, %v", st, err)
	}
	// Duplicate SYN and wrong parity rejected.
	if _, err := server.ApplyInbound(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagSYN, StreamID: 1}); err == nil {
		t.Error("duplicate SYN accepted")
	}
	if _, err := server.ApplyInbound(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagSYN, StreamID: 2}); err == nil {
		t.Error("wrong-parity SYN accepted")
	}
	// Unknown stream data rejected.
	if _, err := server.ApplyInbound(&YamuxFrame{Type: YamuxData, StreamID: 99, Payload: []byte("x")}); err == nil {
		t.Error("data on unknown stream accepted")
	}
	// Window update grows send window; consume accounting.
	before := server.SendWindow(1)
	if _, err := server.ApplyInbound(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagACK, StreamID: 1, Length: 1000}); err != nil {
		t.Fatal(err)
	}
	if server.SendWindow(1) != before+1000 {
		t.Fatalf("send window = %d", server.SendWindow(1))
	}
	if err := server.ConsumeSendWindow(1, 500); err != nil {
		t.Fatal(err)
	}
	if err := server.ConsumeSendWindow(1, int(server.SendWindow(1))+1); err == nil {
		t.Error("send beyond window accepted")
	}
	// Peer FIN -> half-closed-remote; more data rejected; our FIN closes.
	st, err = server.ApplyInbound(&YamuxFrame{Type: YamuxData, Flags: YamuxFlagFIN, StreamID: 1})
	if err != nil || st != YamuxHalfClosedRemote {
		t.Fatalf("fin = %s, %v", st, err)
	}
	if _, err := server.ApplyInbound(&YamuxFrame{Type: YamuxData, StreamID: 1, Payload: []byte("late")}); err == nil {
		t.Error("data after FIN accepted")
	}
	if err := server.MarkLocalFIN(1); err != nil {
		t.Fatal(err)
	}
	if server.State(1) != YamuxClosed {
		t.Fatalf("state = %s", server.State(1))
	}
	// Local open parity + RST + goaway.
	client := NewYamuxTracker(true)
	id1, _ := client.OpenStream()
	id2, _ := client.OpenStream()
	if id1 != 1 || id2 != 3 {
		t.Fatalf("client ids = %d, %d", id1, id2)
	}
	st, err = client.ApplyInbound(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagRST, StreamID: id1})
	if err != nil || st != YamuxReset {
		t.Fatalf("rst = %s, %v", st, err)
	}
	if _, err := client.ApplyInbound(&YamuxFrame{Type: YamuxGoAway, Length: YamuxGoAwayNormal}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenStream(); err == nil {
		t.Error("open after goaway accepted")
	}
	// Receive-window overflow.
	tr := NewYamuxTracker(false)
	tr.ApplyInbound(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagSYN, StreamID: 1})
	big := &YamuxFrame{Type: YamuxData, StreamID: 1, Payload: make([]byte, YamuxInitialWindow+1)}
	if _, err := tr.ApplyInbound(big); err == nil {
		t.Error("data beyond receive window accepted")
	}
}

func TestIdentifyCodec(t *testing.T) {
	id := &Identify{
		ProtocolVersion: "ipfs/0.1.0",
		AgentVersion:    "sutra/0.2.0",
		PublicKey:       []byte{8, 1, 18, 3, 1, 2, 3},
		ListenAddrs:     [][]byte{{4, 127, 0, 0, 1, 6, 0x1A, 0xE1}},
		ObservedAddr:    []byte{4, 10, 0, 0, 9, 6, 0x1A, 0xE1},
		Protocols:       []string{IdentifyProtocolID, "/ipfs/ping/1.0.0", YamuxProtocolID},
	}
	raw, err := EncodeIdentify(id)
	if err != nil {
		t.Fatal(err)
	}
	// Field 1 string: tag 0x0A, len 10, "ipfs/0.1.0".
	if raw[0] != 0x0A || raw[1] != 10 || string(raw[2:12]) != "ipfs/0.1.0" {
		t.Fatalf("identify head = % x", raw[:12])
	}
	back, err := DecodeIdentify(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.ProtocolVersion != id.ProtocolVersion || back.AgentVersion != id.AgentVersion ||
		!bytes.Equal(back.PublicKey, id.PublicKey) || len(back.ListenAddrs) != 1 ||
		!bytes.Equal(back.ObservedAddr, id.ObservedAddr) ||
		strings.Join(back.Protocols, ",") != strings.Join(id.Protocols, ",") {
		t.Fatalf("decoded identify = %+v", back)
	}
	// Delimited stream framing round trip.
	var buf bytes.Buffer
	if err := WriteIdentify(&buf, id); err != nil {
		t.Fatal(err)
	}
	back, err = ReadIdentify(&buf)
	if err != nil || back.AgentVersion != "sutra/0.2.0" {
		t.Fatalf("delimited = %+v, %v", back, err)
	}
	// Unknown fields survive a round trip.
	withUnknown := append(append([]byte(nil), raw...), 0x48, 0x2A) // field 9 varint 42
	back, err = DecodeIdentify(withUnknown)
	if err != nil || len(back.Unknown) != 1 {
		t.Fatalf("unknown field = %+v, %v", back, err)
	}
	re, _ := EncodeIdentify(back)
	if !bytes.HasSuffix(re, []byte{0x48, 0x2A}) {
		t.Fatalf("re-encoded unknown missing: % x", re[len(re)-4:])
	}
	// Truncated length-delimited field rejected.
	if _, err := DecodeIdentify([]byte{0x0A, 10, 'x'}); err == nil {
		t.Error("truncated identify accepted")
	}
}
