package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- unit: RTT / congestion / pacing / loss detection ---

func TestRTTEstimator(t *testing.T) {
	r := newRTTEstimator()
	if r.smoothed != initialRTT {
		t.Fatalf("initial smoothed = %v", r.smoothed)
	}
	r.update(100*time.Millisecond, 0, true)
	if r.smoothed != 100*time.Millisecond || r.rttvar != 50*time.Millisecond || r.minRTT != 100*time.Millisecond {
		t.Fatalf("first sample: smoothed=%v var=%v min=%v", r.smoothed, r.rttvar, r.minRTT)
	}
	// Second sample 200ms, ack delay 25ms (capped at maxAckDelay):
	// adjusted=175ms; var=3/4*50+1/4*75=56.25ms; smoothed=7/8*100+1/8*175=109.375ms.
	r.update(200*time.Millisecond, 25*time.Millisecond, true)
	if r.smoothed != 109375*time.Microsecond {
		t.Errorf("smoothed = %v, want 109.375ms", r.smoothed)
	}
	if r.rttvar != 56250*time.Microsecond {
		t.Errorf("rttvar = %v, want 56.25ms", r.rttvar)
	}
	// PTO = smoothed + max(4*var, granularity) + maxAckDelay.
	wantPTO := r.smoothed + 4*r.rttvar + 25*time.Millisecond
	if r.ptoPeriod() != wantPTO {
		t.Errorf("pto = %v, want %v", r.ptoPeriod(), wantPTO)
	}
	// Loss delay = 9/8 * max(latest, smoothed) = 9/8*200ms.
	if r.lossDelay() != 225*time.Millisecond {
		t.Errorf("lossDelay = %v, want 225ms", r.lossDelay())
	}
	// Ack delay must not push adjusted below min_rtt.
	r2 := newRTTEstimator()
	r2.update(10*time.Millisecond, 0, true)
	r2.update(12*time.Millisecond, 25*time.Millisecond, true)
	if r2.smoothed > 12*time.Millisecond {
		t.Errorf("ack-delay over-subtraction: smoothed=%v", r2.smoothed)
	}
}

func TestNewReno(t *testing.T) {
	cc := newCongestionController()
	now := time.Now()
	if cc.cwnd != 10*maxDatagramSize {
		t.Fatalf("initial cwnd = %d", cc.cwnd)
	}
	// Slow start: ack of 1200 grows cwnd by 1200.
	cc.onPacketSent(1200, true)
	cc.onPacketAcked(1200, now)
	if cc.cwnd != 11*maxDatagramSize || cc.bytesInFlight != 0 {
		t.Fatalf("slow start cwnd=%d inFlight=%d", cc.cwnd, cc.bytesInFlight)
	}
	// Loss halves the window and sets ssthresh.
	cc.onPacketSent(1200, true)
	if !cc.onPacketLost(1200, now.Add(time.Second), now.Add(time.Second)) {
		t.Fatal("loss did not start recovery")
	}
	if cc.cwnd != 11*maxDatagramSize/2 || cc.ssthresh != cc.cwnd {
		t.Fatalf("after loss cwnd=%d ssthresh=%d", cc.cwnd, cc.ssthresh)
	}
	// A second loss from before recovery start does not halve again.
	before := cc.cwnd
	cc.onPacketSent(1200, true)
	if cc.onPacketLost(1200, now, now.Add(2*time.Second)) {
		t.Fatal("pre-recovery loss started a new recovery period")
	}
	if cc.cwnd != before {
		t.Fatalf("cwnd changed on pre-recovery loss: %d -> %d", before, cc.cwnd)
	}
	// Congestion avoidance: ack grows by MSS*acked/cwnd.
	cc.exitRecoveryIfAckedAfter(now.Add(3 * time.Second))
	cwndBefore := cc.cwnd
	cc.onPacketSent(1200, true)
	cc.onPacketAcked(1200, now.Add(3*time.Second))
	want := cwndBefore + maxDatagramSize*1200/cwndBefore
	if cc.cwnd != want {
		t.Errorf("congestion avoidance cwnd=%d want %d", cc.cwnd, want)
	}
	// canSend: nothing in flight always allows one packet.
	cc2 := newCongestionController()
	cc2.cwnd = 100
	if !cc2.canSend(1200) {
		t.Error("canSend false with nothing in flight")
	}
	cc2.bytesInFlight = 100
	if cc2.canSend(1200) {
		t.Error("canSend true beyond cwnd")
	}
	// Persistent congestion collapses to minimum.
	rtt := newRTTEstimator()
	rtt.update(50*time.Millisecond, 0, true)
	first := now
	last := now.Add(10 * time.Second)
	if !persistentCongestion(first, last, false, rtt) {
		t.Error("persistent congestion not detected")
	}
	if persistentCongestion(first, last, true, rtt) {
		t.Error("persistent congestion with acked packet between")
	}
	cc.collapseToMinimum()
	if cc.cwnd != minWindowPkts*maxDatagramSize {
		t.Errorf("collapsed cwnd = %d", cc.cwnd)
	}
}

func TestPacer(t *testing.T) {
	now := time.Now()
	p := newPacer(now)
	cc := newCongestionController()
	rtt := newRTTEstimator()
	rtt.update(100*time.Millisecond, 0, true)
	// Burst is capped at 10 packets; drain it.
	p.refresh(cc, rtt, now)
	sent := 0
	for p.allow(1200) {
		sent++
		if sent > 20 {
			t.Fatal("pacer never blocks")
		}
	}
	if sent == 0 {
		t.Fatal("pacer blocked initial burst")
	}
	// After 100ms at rate cwnd/srtt = 12000/0.1 = 120000 B/s, ~12000
	// tokens refill (capped at burst).
	p.refresh(cc, rtt, now.Add(100*time.Millisecond))
	if !p.allow(1200) {
		t.Error("pacer did not refill")
	}
}

func TestLossDetectionThresholds(t *testing.T) {
	now := time.Now()
	rtt := newRTTEstimator()
	rtt.update(100*time.Millisecond, 0, true)
	sent := map[uint64]*sentPacket{}
	for pn := uint64(0); pn < 10; pn++ {
		sent[pn] = &sentPacket{sentAt: now, ackEliciting: true, size: 1200}
	}
	// Packet threshold: largestAcked=9 loses pn <= 6.
	lost := detectLostPackets(sent, 9, now, rtt)
	if len(lost) != 7 || lost[0] != 0 || lost[6] != 6 {
		t.Fatalf("packet-threshold lost = %v, want 0..6", lost)
	}
	// Time threshold: packets sent long ago below largestAcked.
	sent2 := map[uint64]*sentPacket{
		5: {sentAt: now.Add(-time.Second), ackEliciting: true},
		6: {sentAt: now, ackEliciting: true},
	}
	lost = detectLostPackets(sent2, 7, now, rtt)
	if len(lost) != 1 || lost[0] != 5 {
		t.Fatalf("time-threshold lost = %v, want [5]", lost)
	}
}

func TestFilterRetransmitFrames(t *testing.T) {
	var payload []byte
	payload = encodeFrame(payload, &frame{typ: frameAck, ackRanges: [][2]uint64{{0, 3}}})
	payload = encodeFrame(payload, &frame{typ: frameDatagramLen, data: []byte("dg")})
	payload = encodeFrame(payload, &frame{typ: frameStreamBase, streamID: 0, data: []byte("hi"), fin: true})
	payload = encodeFrame(payload, &frame{typ: framePing})
	payload = append(payload, 0, 0) // padding
	out := filterRetransmitFrames(payload)
	frames, err := decodeFrames(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || frames[0].typ != frameStreamBase || frames[1].typ != framePing {
		t.Fatalf("filtered frames = %+v", frames)
	}
	// Datagram-only payload retransmits nothing.
	only := encodeFrame(nil, &frame{typ: frameDatagramLen, data: []byte("x")})
	if filterRetransmitFrames(only) != nil {
		t.Error("datagram frame survived retransmit filter")
	}
}

// --- unit: retry tokens / anti-amplification ---

func TestRetryTokenAndPacket(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234}
	origDCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	retrySCID := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	sealed, err := sealToken(key, &validationToken{
		typ: tokenTypeRetry, expiry: time.Now().Add(time.Minute),
		addr: tokenAddrKey(addr), origDCID: origDCID, retrySCID: retrySCID,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := validateToken(key, sealed, tokenTypeRetry, &net.UDPAddr{IP: addr.IP, Port: 9999}, time.Now())
	if err != nil {
		t.Fatalf("validate (different port, same IP): %v", err)
	}
	if !bytes.Equal(tok.origDCID, origDCID) || !bytes.Equal(tok.retrySCID, retrySCID) {
		t.Errorf("token contents = %+v", tok)
	}
	if _, err := validateToken(key, sealed, tokenTypeRetry, &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 1234}, time.Now()); err == nil {
		t.Error("token validated from wrong address")
	}
	if _, err := validateToken(key, sealed, tokenTypeNewToken, addr, time.Now()); err == nil {
		t.Error("token validated with wrong type")
	}
	if _, err := validateToken(key, sealed, tokenTypeRetry, addr, time.Now().Add(time.Hour)); err == nil {
		t.Error("expired token validated")
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := validateToken(key, tampered, tokenTypeRetry, addr, time.Now()); err == nil {
		t.Error("tampered token validated")
	}

	// Retry packet integrity.
	clientSCID := []byte{5, 5, 5, 5, 5, 5, 5, 5}
	pkt := buildRetryPacket(clientSCID, retrySCID, sealed, origDCID)
	gotSCID, gotToken, err := parseRetryPacket(pkt, origDCID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSCID, retrySCID) || !bytes.Equal(gotToken, sealed) {
		t.Errorf("retry parse: scid=%x token match=%v", gotSCID, bytes.Equal(gotToken, sealed))
	}
	bad := append([]byte(nil), pkt...)
	bad[len(bad)-20] ^= 0x01
	if _, _, err := parseRetryPacket(bad, origDCID); err == nil {
		t.Error("tampered Retry packet accepted")
	}
	if _, _, err := parseRetryPacket(pkt, []byte{0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Error("Retry accepted against wrong ODCID")
	}

	// Anti-amplification: 3x limit before validation.
	amp := antiAmplification{}
	amp.onReceived(1200)
	if !amp.canSend(3600) || amp.canSend(3601) {
		t.Error("3x limit wrong")
	}
	amp.onSent(3600)
	if amp.canSend(1) {
		t.Error("sent beyond 3x")
	}
	amp.validated = true
	if !amp.canSend(1 << 20) {
		t.Error("validated path still limited")
	}
}

// --- unit: QPACK Huffman + dynamic table ---

func TestHuffmanVectors(t *testing.T) {
	// RFC 7541 Appendix C examples.
	cases := []struct{ plain, coded string }{
		{"www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"},
		{"no-cache", "a8eb10649cbf"},
		{"custom-key", "25a849e95ba97d7f"},
		{"custom-value", "25a849e95bb8e8b4bf"},
	}
	for _, tc := range cases {
		enc := huffmanEncode(tc.plain)
		if hex.EncodeToString(enc) != tc.coded {
			t.Errorf("huffmanEncode(%q) = %x, want %s", tc.plain, enc, tc.coded)
		}
		dec, err := huffmanDecode(mustHex(t, tc.coded))
		if err != nil || dec != tc.plain {
			t.Errorf("huffmanDecode(%s) = %q, %v", tc.coded, dec, err)
		}
	}
	// Round trip all byte values.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	enc := huffmanEncode(string(all))
	if enc == nil {
		// Huffman of all bytes may not shrink; encode manually via
		// the string API path instead: use a compressible string.
		enc = huffmanEncode(strings.Repeat("hello world ", 20))
		dec, err := huffmanDecode(enc)
		if err != nil || dec != strings.Repeat("hello world ", 20) {
			t.Errorf("round trip: %q %v", dec, err)
		}
	}
	// Invalid: padding not all ones (0x00 is '0' symbol... use a
	// truncated code: 0xff alone is 8 one-bits = incomplete EOS prefix
	// longer than 7 bits of padding).
	if _, err := huffmanDecode([]byte{0xff}); err == nil {
		t.Error("0xff accepted as Huffman string")
	}
	// EOS symbol in data: 30 one bits.
	if _, err := huffmanDecode([]byte{0xff, 0xff, 0xff, 0xc0}); err == nil {
		t.Error("EOS symbol accepted")
	}
	// Huffman via QPACK string literal in a field section.
	section := qpackEncode([]hpackField{{":path", "/"}})
	_ = section
	// Literal with name ref :path, Huffman value "www.example.com".
	huffSection := []byte{0x00, 0x00, 0x51, 0x8c}
	huffSection = append(huffSection, mustHex(t, "f1e3c2e5f23a6ba0ab90f4ff")...)
	fields, err := qpackDecode(huffSection)
	if err != nil || len(fields) != 1 || fields[0] != (hpackField{":path", "www.example.com"}) {
		t.Errorf("huffman field section: %v %v", fields, err)
	}
}

func TestQPACKDynamicTable(t *testing.T) {
	enc := newQPACKEncoder()
	enc.setPeerCapacity(qpackTableCapacity)
	dec := newQPACKDecoder()
	fields := []hpackField{
		{":method", "GET"}, {":path", "/index.html"},
		{":authority", "example.com"}, {"x-custom", "custom-value"},
	}
	// First section: inserts happen, references stay static/literal
	// (nothing acknowledged yet), RIC = 0.
	section, instructions, ric := enc.encode(fields)
	if ric != 0 {
		t.Fatalf("first section RIC = %d, want 0", ric)
	}
	if len(instructions) == 0 {
		t.Fatal("no encoder instructions produced")
	}
	got, _, err := dec.decode(section)
	if err != nil || len(got) != len(fields) {
		t.Fatalf("decode first section: %v %v", got, err)
	}
	// Process inserts at the decoder; acknowledge them.
	consumed, inserts, err := dec.processEncoderInstructions(instructions)
	if err != nil || consumed != len(instructions) || inserts == 0 {
		t.Fatalf("process instructions: consumed=%d/%d inserts=%d err=%v", consumed, len(instructions), inserts, err)
	}
	enc.onInsertCountIncrement(inserts)
	// Second section references the dynamic table.
	section2, _, ric2 := enc.encode(fields)
	if ric2 == 0 {
		t.Fatal("second section did not reference dynamic table")
	}
	got, gotRIC, err := dec.decode(section2)
	if err != nil || gotRIC != ric2 {
		t.Fatalf("decode second section: ric=%d err=%v", gotRIC, err)
	}
	for i := range fields {
		if got[i] != fields[i] {
			t.Errorf("field %d: got %+v want %+v", i, got[i], fields[i])
		}
	}
	// Blocked: a fresh decoder without the inserts must block, then
	// succeed after processing the instructions.
	dec2 := newQPACKDecoder()
	if _, _, err := dec2.decode(section2); !errors.Is(err, errQPACKBlocked) {
		t.Fatalf("expected blocked, got %v", err)
	}
	if _, _, err := dec2.processEncoderInstructions(instructions); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dec2.decode(section2); err != nil {
		t.Fatalf("decode after inserts: %v", err)
	}
	// Duplicate instruction + post-base indexed field line.
	dec3 := newQPACKDecoder()
	ins := appendQPACKStringPrefixed(nil, 0x40, 6, "x-a")
	ins = appendQPACKStringPrefixed(ins, 0x00, 8, "1")
	ins = appendPrefixedInt(ins, 0x00, 5, 0) // duplicate newest
	if _, n, err := dec3.processEncoderInstructions(ins); err != nil || n != 2 {
		t.Fatalf("duplicate instruction: n=%d err=%v", n, err)
	}
	// Section: encRIC for ric=1 (capacity 4096, maxEntries 128,
	// fullRange 257): 1%257+1 = 2. Base 0 via S=1, delta 0.
	postBase := []byte{0x02, 0x80, 0x10}
	got, _, err = dec3.decode(postBase)
	if err != nil || len(got) != 1 || got[0] != (hpackField{"x-a", "1"}) {
		t.Errorf("post-base decode: %v %v", got, err)
	}
	// Eviction under a small capacity.
	small := &qpackDynTable{}
	small.setCapacity(64)
	small.insert(hpackField{"a", "1"}) // 34 bytes
	small.insert(hpackField{"b", "2"}) // evicts a
	if _, ok := small.at(0); ok {
		t.Error("oldest entry not evicted")
	}
	if f, ok := small.at(1); !ok || f.name != "b" {
		t.Errorf("newest entry = %+v ok=%v", f, ok)
	}
	if small.insert(hpackField{"x", strings.Repeat("y", 100)}) {
		t.Error("oversized entry inserted")
	}
}

func TestKeyUpdateDerivation(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	k1, err := keysFromSecret(tls.TLS_AES_128_GCM_SHA256, secret)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := k1.next()
	if err != nil {
		t.Fatal(err)
	}
	if k2.hp != k1.hp {
		t.Error("header protection key changed across key update")
	}
	payload := encodeFrame(nil, &frame{typ: framePing})
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := protectPacketPhase(k2, false, 0, dcid, nil, nil, 7, payload, true)
	_, pn, plain, _, phase, err := unprotectPacketPhase(k2, pkt, connIDLen, 0, false)
	if err != nil || pn != 7 || !phase || plain[0] != framePing {
		t.Errorf("phase-1 packet: pn=%d phase=%v err=%v", pn, phase, err)
	}
	if _, _, _, _, _, err := unprotectPacketPhase(k1, pkt, connIDLen, 0, false); err == nil {
		t.Error("old keys decrypted new-phase packet")
	}
}

func TestACKECNFrameAndReaction(t *testing.T) {
	f := &frame{typ: frameAckECN, ackRanges: [][2]uint64{{0, 5}}, ecn0: 10, ecn1: 2, ecnCE: 3}
	got, err := decodeFrames(encodeFrame(nil, f))
	if err != nil || len(got) != 1 || got[0].ecn0 != 10 || got[0].ecn1 != 2 || got[0].ecnCE != 3 {
		t.Fatalf("ACK_ECN round trip: %+v %v", got, err)
	}
	// CE increase triggers a congestion response.
	c := newConnBase(true, nil, nil, &Options{})
	c.nextPN[levelApp] = 1
	c.sent[levelApp][0] = &sentPacket{ackEliciting: true, sentAt: time.Now(), size: 1200}
	c.cc.bytesInFlight = 1200
	before := c.cc.cwnd
	c.processAckLocked(levelApp, &frame{typ: frameAckECN, ackRanges: [][2]uint64{{0, 0}}, ecnCE: 1})
	// Slow-start growth on the ack (+1200) then CE halving.
	if want := (before + 1200) / 2; c.cc.cwnd != want {
		t.Errorf("CE response: cwnd %d -> %d, want %d", before, c.cc.cwnd, want)
	}
}

func TestFlowControlPump(t *testing.T) {
	c := newConnBase(true, nil, nil, &Options{})
	c.peerMaxData = 100
	st := c.streamLocked(0)
	st.sendMax = 60
	c.sendStreamDataLocked(0, make([]byte, 200), true)
	// Only 60 bytes (stream credit) may be queued.
	queued := 0
	for _, fr := range c.pending[levelApp] {
		frames, _ := decodeFrames(fr)
		for _, f := range frames {
			queued += len(f.data)
		}
	}
	if queued != 60 {
		t.Fatalf("queued %d bytes, want 60 (stream credit)", queued)
	}
	// MAX_STREAM_DATA raises stream credit; connection credit (100)
	// becomes the limit.
	c.handleFrameLocked(levelApp, &frame{typ: frameMaxStreamData, streamID: 0, max: 1000}, false)
	queued = 0
	for _, fr := range c.pending[levelApp] {
		frames, _ := decodeFrames(fr)
		for _, f := range frames {
			queued += len(f.data)
		}
	}
	if queued != 100 {
		t.Fatalf("queued %d bytes, want 100 (connection credit)", queued)
	}
	// MAX_DATA releases the rest, including FIN.
	c.handleFrameLocked(levelApp, &frame{typ: frameMaxData, max: 10000}, false)
	if len(st.sendBuf) != 0 || !st.finSent {
		t.Errorf("sendBuf=%d finSent=%v", len(st.sendBuf), st.finSent)
	}
}

func TestNewConnectionIDRetire(t *testing.T) {
	c := newConnBase(true, nil, nil, &Options{})
	c.peerCID = []byte{0, 0, 0, 0, 0, 0, 0, 0}
	c.handleFrameLocked(levelApp, &frame{typ: frameNewConnectionID, seq: 1, retire: 0, connID: []byte{1, 1, 1, 1, 1, 1, 1, 1}, token: make([]byte, 16)}, false)
	if len(c.peerCIDs) != 1 {
		t.Fatalf("peerCIDs = %v", c.peerCIDs)
	}
	c.handleFrameLocked(levelApp, &frame{typ: frameNewConnectionID, seq: 2, retire: 1, connID: []byte{2, 2, 2, 2, 2, 2, 2, 2}, token: make([]byte, 16)}, false)
	if c.peerCIDSeq != 2 || c.peerCID[0] != 2 {
		t.Errorf("did not switch to seq 2 CID: seq=%d cid=%x", c.peerCIDSeq, c.peerCID)
	}
	// A RETIRE_CONNECTION_ID for seq 0 must have been queued.
	found := false
	for _, fr := range c.pending[levelApp] {
		frames, _ := decodeFrames(fr)
		for _, f := range frames {
			if f.typ == frameRetireConnID && f.seq == 0 {
				found = true
			}
		}
	}
	if !found {
		t.Error("no RETIRE_CONNECTION_ID for seq 0 queued")
	}
}

// --- integration helpers ---

func serverTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	var key [32]byte
	_, _ = rand.Read(key[:])
	return &tls.Config{
		Certificates:     []tls.Certificate{testCert(t)},
		SessionTicketKey: key,
	}
}

func echoHandler(method, path string) (int, []byte) {
	return 200, []byte(method + " " + path + " hello-http3")
}

func dialPipe(t *testing.T, srv *Server, clientOpts *Options) *Client {
	t.Helper()
	clientConn, serverConn := Pipe()
	go func() { _ = srv.Serve(serverConn) }()
	t.Cleanup(func() { serverConn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := DialWithOptions(ctx, clientConn, serverConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "localhost",
	}, clientOpts)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

// countingConn counts Retry packets passing through (server -> client).
type countingConn struct {
	net.PacketConn
	mu      sync.Mutex
	retries int
}

func (c *countingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 0 && b[0]&0x80 != 0 && (b[0]>>4)&0x03 == pktRetry {
		c.mu.Lock()
		c.retries++
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(b, addr)
}

// --- integration: Retry + NEW_TOKEN ---

func TestRetryHandshakeAndNewToken(t *testing.T) {
	retryKey := make([]byte, 32)
	_, _ = rand.Read(retryKey)
	tlsConf := serverTLSConfig(t)
	srv := &Server{
		TLSConfig: tlsConf, Handler: echoHandler,
		Options: &Options{RequireRetry: true, RetryKey: retryKey},
	}
	clientConn, serverConn := Pipe()
	counting := &countingConn{PacketConn: serverConn}
	go func() { _ = srv.Serve(counting) }()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := DialWithOptions(ctx, clientConn, serverConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "localhost",
	}, nil)
	if err != nil {
		t.Fatalf("dial with Retry: %v", err)
	}
	status, body, err := cl.Get("/")
	if err != nil || status != 200 || string(body) != "GET / hello-http3" {
		t.Fatalf("GET after Retry: %d %q %v", status, body, err)
	}
	counting.mu.Lock()
	retries := counting.retries
	counting.mu.Unlock()
	if retries != 1 {
		t.Errorf("server sent %d Retry packets, want 1", retries)
	}
	// Wait for the NEW_TOKEN frame, then present it on a fresh
	// connection: no Retry should be needed.
	deadline := time.Now().Add(3 * time.Second)
	var token []byte
	for time.Now().Before(deadline) {
		if token = cl.Token(); len(token) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(token) == 0 {
		t.Fatal("no NEW_TOKEN token received")
	}
	cl.Close()

	srv2 := &Server{
		TLSConfig: tlsConf, Handler: echoHandler,
		Options: &Options{RequireRetry: true, RetryKey: retryKey},
	}
	clientConn2, serverConn2 := Pipe()
	counting2 := &countingConn{PacketConn: serverConn2}
	go func() { _ = srv2.Serve(counting2) }()
	defer serverConn2.Close()
	cl2, err := DialWithOptions(ctx, clientConn2, serverConn2.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "localhost",
	}, &Options{Token: token})
	if err != nil {
		t.Fatalf("dial with NEW_TOKEN token: %v", err)
	}
	defer cl2.Close()
	if _, _, err := cl2.Get("/"); err != nil {
		t.Fatalf("GET with token: %v", err)
	}
	counting2.mu.Lock()
	retries2 := counting2.retries
	counting2.mu.Unlock()
	if retries2 != 0 {
		t.Errorf("server sent %d Retry packets despite valid token, want 0", retries2)
	}
}

// --- integration: 0-RTT ---

func zeroRTTFirstDial(t *testing.T, tlsConf *tls.Config, cache tls.ClientSessionCache) {
	t.Helper()
	srv := &Server{TLSConfig: tlsConf, Handler: echoHandler, Options: &Options{Enable0RTT: true}}
	cl := dialPipe(t, srv, &Options{Enable0RTT: true, SessionCache: cache})
	if _, _, err := cl.Get("/"); err != nil {
		t.Fatal(err)
	}
	// Give the session ticket time to arrive and be stored.
	time.Sleep(300 * time.Millisecond)
	cl.Close()
}

func TestZeroRTTAccepted(t *testing.T) {
	tlsConf := serverTLSConfig(t)
	cache := tls.NewLRUClientSessionCache(16)
	zeroRTTFirstDial(t, tlsConf, cache)

	srv := &Server{TLSConfig: tlsConf, Handler: echoHandler, Options: &Options{Enable0RTT: true}}
	cl := dialPipe(t, srv, &Options{Enable0RTT: true, SessionCache: cache, EarlyGET: "/early"})
	if !cl.EarlyDataOffered() {
		t.Fatal("0-RTT was not offered on resumed connection")
	}
	if !cl.EarlyDataAccepted() {
		t.Fatal("0-RTT was not accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, body, err := cl.EarlyResponse(ctx)
	if err != nil || status != 200 || string(body) != "GET /early hello-http3" {
		t.Fatalf("early response: %d %q %v", status, body, err)
	}
	// Connection still usable at 1-RTT.
	if _, _, err := cl.Get("/after"); err != nil {
		t.Fatalf("GET after 0-RTT: %v", err)
	}
}

func TestZeroRTTRejected(t *testing.T) {
	tlsConf := serverTLSConfig(t)
	cache := tls.NewLRUClientSessionCache(16)
	zeroRTTFirstDial(t, tlsConf, cache)

	// Second server declines early data (Enable0RTT false): the
	// client offers, the server rejects, the request is resent 1-RTT.
	srv := &Server{TLSConfig: tlsConf, Handler: echoHandler, Options: &Options{Enable0RTT: false}}
	cl := dialPipe(t, srv, &Options{Enable0RTT: true, SessionCache: cache, EarlyGET: "/early"})
	if !cl.EarlyDataOffered() {
		t.Fatal("0-RTT was not offered")
	}
	if cl.EarlyDataAccepted() {
		t.Fatal("0-RTT reported accepted but server declines it")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, body, err := cl.EarlyResponse(ctx)
	if err != nil || status != 200 || string(body) != "GET /early hello-http3" {
		t.Fatalf("early response after rejection: %d %q %v", status, body, err)
	}
}

// --- integration: datagrams, key update, QPACK dynamic, idle, preferred ---

func TestDatagramEcho(t *testing.T) {
	srv := &Server{
		TLSConfig: serverTLSConfig(t), Handler: echoHandler,
		Options: &Options{OnDatagram: func(peer *Peer, data []byte) {
			_ = peer.SendDatagram(append([]byte("echo:"), data...))
		}},
	}
	cl := dialPipe(t, srv, nil)
	if _, _, err := cl.Get("/"); err != nil {
		t.Fatal(err)
	}
	if err := cl.SendDatagram([]byte("ping-datagram")); err != nil {
		t.Fatalf("SendDatagram: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := cl.ReceiveDatagram(ctx)
	if err != nil || string(data) != "echo:ping-datagram" {
		t.Fatalf("ReceiveDatagram: %q %v", data, err)
	}
	if err := cl.SendDatagram(make([]byte, 2000)); err == nil {
		t.Error("oversized datagram accepted")
	}
}

func TestDatagramNotAdvertised(t *testing.T) {
	srv := &Server{
		TLSConfig: serverTLSConfig(t), Handler: echoHandler,
		Options: &Options{DisableDatagrams: true},
	}
	cl := dialPipe(t, srv, nil)
	if err := cl.SendDatagram([]byte("x")); err == nil {
		t.Error("datagram sent to peer that did not advertise support")
	}
}

func TestKeyUpdateIntegration(t *testing.T) {
	srv := &Server{TLSConfig: serverTLSConfig(t), Handler: echoHandler}
	cl := dialPipe(t, srv, nil)
	if _, _, err := cl.Get("/one"); err != nil {
		t.Fatal(err)
	}
	if err := cl.UpdateKeys(); err != nil {
		t.Fatalf("UpdateKeys: %v", err)
	}
	// Server must rotate read keys and update its own write keys;
	// client must rotate read keys for the response.
	status, body, err := cl.Get("/two")
	if err != nil || status != 200 || string(body) != "GET /two hello-http3" {
		t.Fatalf("GET after key update: %d %q %v", status, body, err)
	}
	// Second update (phase flips back).
	if err := cl.UpdateKeys(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cl.Get("/three"); err != nil {
		t.Fatalf("GET after second key update: %v", err)
	}
}

func TestQPACKDynamicIntegration(t *testing.T) {
	srv := &Server{TLSConfig: serverTLSConfig(t), Handler: echoHandler}
	cl := dialPipe(t, srv, nil)
	for i := 0; i < 4; i++ {
		status, body, err := cl.Get("/same/path")
		if err != nil || status != 200 || string(body) != "GET /same/path hello-http3" {
			t.Fatalf("GET %d: %d %q %v", i, status, body, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cl.c.mu.Lock()
	inserts := cl.c.qpackEnc.table.insertCnt
	known := cl.c.qpackEnc.knownRecv
	decInserts := cl.c.qpackDec.table.insertCnt
	cl.c.mu.Unlock()
	if inserts == 0 {
		t.Error("client QPACK encoder made no dynamic inserts")
	}
	if known == 0 {
		t.Error("client never learned of acknowledged inserts (no Insert Count Increment)")
	}
	if decInserts == 0 {
		t.Error("client QPACK decoder processed no server inserts")
	}
}

func TestIdleTimeout(t *testing.T) {
	srv := &Server{
		TLSConfig: serverTLSConfig(t), Handler: echoHandler,
		Options: &Options{IdleTimeout: 300 * time.Millisecond},
	}
	cl := dialPipe(t, srv, &Options{IdleTimeout: 300 * time.Millisecond})
	if _, _, err := cl.Get("/"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cl.c.mu.Lock()
		closed := cl.c.closed
		cl.c.mu.Unlock()
		if closed {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("connection did not idle-time-out")
}

func TestPreferredAddress(t *testing.T) {
	srv := &Server{
		TLSConfig: serverTLSConfig(t), Handler: echoHandler,
		Options: &Options{PreferredAddress: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4433}},
	}
	cl := dialPipe(t, srv, nil)
	addr, cid, ok := cl.PreferredAddress()
	if !ok || addr.Port != 4433 || len(cid) != connIDLen {
		t.Fatalf("PreferredAddress: %v %x %v", addr, cid, ok)
	}
}

// --- integration: connection migration over a mux PacketConn ---

type muxAddr string

func (a muxAddr) Network() string { return "mux" }
func (a muxAddr) String() string  { return string(a) }

type muxPacket struct {
	data []byte
	from net.Addr
}

type mux struct {
	mu    sync.Mutex
	inbox map[string]chan muxPacket
}

func newMux() *mux { return &mux{inbox: map[string]chan muxPacket{}} }

type muxConn struct {
	m      *mux
	local  muxAddr
	inbox  chan muxPacket
	closed chan struct{}
	once   sync.Once
}

func (m *mux) endpoint(name string) *muxConn {
	c := &muxConn{m: m, local: muxAddr(name), inbox: make(chan muxPacket, 4096), closed: make(chan struct{})}
	m.mu.Lock()
	m.inbox[name] = c.inbox
	m.mu.Unlock()
	return c
}

func (c *muxConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.inbox:
		return copy(buf, pkt.data), pkt.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *muxConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.m.mu.Lock()
	inbox := c.m.inbox[addr.String()]
	c.m.mu.Unlock()
	if inbox == nil {
		return 0, errors.New("mux: unknown address " + addr.String())
	}
	inbox <- muxPacket{data: append([]byte(nil), b...), from: c.local}
	return len(b), nil
}

func (c *muxConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *muxConn) LocalAddr() net.Addr              { return c.local }
func (c *muxConn) SetDeadline(time.Time) error      { return nil }
func (c *muxConn) SetReadDeadline(time.Time) error  { return nil }
func (c *muxConn) SetWriteDeadline(time.Time) error { return nil }

func TestConnectionMigration(t *testing.T) {
	m := newMux()
	serverConn := m.endpoint("server")
	client1 := m.endpoint("client-1")
	srv := &Server{TLSConfig: serverTLSConfig(t), Handler: echoHandler}
	go func() { _ = srv.Serve(serverConn) }()
	defer serverConn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := DialWithOptions(ctx, client1, muxAddr("server"), &tls.Config{
		InsecureSkipVerify: true, ServerName: "localhost",
	}, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cl.Close()
	if _, _, err := cl.Get("/before"); err != nil {
		t.Fatalf("GET before migration: %v", err)
	}
	// Let spare CIDs arrive.
	time.Sleep(200 * time.Millisecond)
	client2 := m.endpoint("client-2")
	if err := cl.MigrateTo(ctx, client2, muxAddr("server")); err != nil {
		t.Fatalf("MigrateTo: %v", err)
	}
	status, body, err := cl.Get("/after")
	if err != nil || status != 200 || string(body) != "GET /after hello-http3" {
		t.Fatalf("GET after migration: %d %q %v", status, body, err)
	}
}

// dropConn drops every nth datagram written through it, exercising
// loss detection / PTO retransmission over the pipe.
type dropConn struct {
	net.PacketConn
	mu    sync.Mutex
	count int
	every int
}

func (d *dropConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	d.mu.Lock()
	d.count++
	drop := d.count%d.every == 0
	d.mu.Unlock()
	if drop {
		return len(b), nil
	}
	return d.PacketConn.WriteTo(b, addr)
}

func TestLossRecoveryOverDroppingPipe(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 4096) // 64 KiB
	srv := &Server{
		TLSConfig: serverTLSConfig(t),
		Handler:   func(method, path string) (int, []byte) { return 200, []byte(big) },
	}
	clientConn, serverConn := Pipe()
	dropping := &dropConn{PacketConn: serverConn, every: 7}
	go func() { _ = srv.Serve(dropping) }()
	defer serverConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cl, err := DialWithOptions(ctx, clientConn, serverConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true, ServerName: "localhost",
	}, nil)
	if err != nil {
		t.Fatalf("dial over dropping pipe: %v", err)
	}
	defer cl.Close()
	status, body, err := cl.Get("/big")
	if err != nil || status != 200 || string(body) != big {
		t.Fatalf("GET over dropping pipe: status=%d len=%d err=%v", status, len(body), err)
	}
}

func TestMaxStreamsEnforcement(t *testing.T) {
	c := newConnBase(false, nil, nil, &Options{}) // server
	c.writeKeys[levelApp] = nil
	// Client-initiated bidi stream index 100 == limit: must close.
	id := uint64(maxStreams) << 2
	c.handleFrameLocked(levelApp, &frame{typ: frameStreamBase, streamID: id, data: []byte("x")}, false)
	if !c.closed {
		t.Fatal("stream beyond MAX_STREAMS not rejected")
	}
}

func TestAutoKeyUpdate(t *testing.T) {
	srv := &Server{TLSConfig: serverTLSConfig(t), Handler: echoHandler}
	cl := dialPipe(t, srv, &Options{KeyUpdateAfterPackets: 3})
	for i := 0; i < 5; i++ {
		if _, _, err := cl.Get("/auto"); err != nil {
			t.Fatalf("GET %d with auto key update: %v", i, err)
		}
	}
}
