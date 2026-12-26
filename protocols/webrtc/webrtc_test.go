package webrtc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSTUNVector(t *testing.T) {
	// Username/password/priority/tie-breaker from the RFC 5769 sample
	// request; expected bytes cross-checked with an independent Python
	// hmac/crc32 computation (MI length excludes FINGERPRINT, RFC 8489).
	m := &Message{Type: BindingRequest}
	copy(m.TransactionID[:], mustHex(t, "b7e7a701bc34d686fa87dfae"))
	m.AddString(AttrUsername, "evtj:h6vY")
	m.AddUint64(AttrICEControlled, 0x932ff9b151263b36)
	m.AddUint32(AttrPriority, 0x6e0001ff)
	m.Add(AttrUseCandidate, nil)
	raw := m.EncodeSigned("VOkJxbRl1RmTxUk/WvJxBt")
	want := "000100482112a442b7e7a701bc34d686fa87dfae000600096576746a3a68367659" +
		"00000080290008932ff9b151263b36002400046e0001ff00250000" +
		"00080014b737357d84ba7b5519b74d169e1219ee0907250e" +
		"802800047dbe3e9b"
	if hex.EncodeToString(raw) != want {
		t.Fatalf("stun encode %x", raw)
	}
	if err := Verify(raw, "VOkJxbRl1RmTxUk/WvJxBt"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(raw, "wrong"); err == nil {
		t.Fatal("wrong password verified")
	}
	parsed, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if user, _ := parsed.Get(AttrUsername); string(user) != "evtj:h6vY" {
		t.Fatalf("username %q", user)
	}
	tampered := append([]byte{}, raw...)
	tampered[30] ^= 1
	if err := Verify(tampered, "VOkJxbRl1RmTxUk/WvJxBt"); err == nil {
		t.Fatal("tampered STUN verified")
	}
	if !IsSTUN(raw) || IsSTUN([]byte{0x80, 0x00}) {
		t.Fatal("IsSTUN wrong")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestICECheckFlow(t *testing.T) {
	local := Credentials{"localU", "local-password-123456"}
	remote := Credentials{"remoteU", "remote-password-12345"}
	raw, req, err := BuildConnectivityCheck(local, remote,
		ComputePriority("host", 65535, 1), true, 0x1234, true)
	if err != nil {
		t.Fatal(err)
	}
	// responder validates with its own (= remote's) credentials
	ufrag, prio, use, err := ValidateConnectivityCheckRequest(raw, remote)
	if err != nil {
		t.Fatal(err)
	}
	if ufrag != "localU" || !use || prio != ComputePriority("host", 65535, 1) {
		t.Fatalf("check fields %q %d %v", ufrag, prio, use)
	}
	// wrong local creds reject
	if _, _, _, err := ValidateConnectivityCheckRequest(raw, local); err == nil {
		t.Fatal("check accepted with wrong password")
	}
	// response with observed address
	respRaw := BuildBindingSuccess(req, net.ParseIP("192.0.2.1"), 32853, remote.Pwd)
	ip, port, err := ValidateBindingResponse(respRaw, req, remote)
	if err != nil {
		t.Fatal(err)
	}
	if ip.String() != "192.0.2.1" || port != 32853 {
		t.Fatalf("mapped %s:%d", ip, port)
	}
	// IPv6 xor-mapped round trip
	resp6 := BuildBindingSuccess(req, net.ParseIP("2001:db8::1"), 9999, remote.Pwd)
	ip, port, err = ValidateBindingResponse(resp6, req, remote)
	if err != nil || ip.String() != "2001:db8::1" || port != 9999 {
		t.Fatalf("mapped6 %s:%d %v", ip, port, err)
	}
	// error response parses
	errRaw := BuildBindingError(req, 487, "Role Conflict", remote.Pwd)
	em, err := ParseMessage(errRaw)
	if err != nil || em.Type != BindingError {
		t.Fatalf("error resp %v %+v", err, em)
	}
	if err := Verify(errRaw, remote.Pwd); err != nil {
		t.Fatal(err)
	}
}

func TestCandidateParseFormat(t *testing.T) {
	cases := []string{
		"candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host generation 0",
		"candidate:2 1 udp 1686052607 203.0.113.9 60000 typ srflx raddr 192.168.1.5 rport 54321 generation 0",
		"candidate:3 1 tcp 1518280447 192.168.1.5 9 typ host tcptype active generation 0",
		"candidate:4 1 udp 41885439 198.51.100.7 3478 typ relay raddr 203.0.113.9 rport 60000 generation 0",
	}
	for _, s := range cases {
		c, err := ParseCandidate(s)
		if err != nil {
			t.Fatal(err)
		}
		if c.String() != s {
			t.Fatalf("round trip:\n got %s\nwant %s", c.String(), s)
		}
	}
	if _, err := ParseCandidate("candidate:broken"); err == nil {
		t.Fatal("broken candidate parsed")
	}
	// priority formula: host, localPref 65535, component 1
	if got := ComputePriority("host", 65535, 1); got != 126<<24|65535<<8|255 {
		t.Fatalf("priority %d", got)
	}
	// pair priority ordering: higher min wins; controlling tie bit
	if PairPriority(100, 50) <= PairPriority(50, 100) {
		t.Fatal("pair priority tie-break wrong")
	}
	if PairPriority(1000, 10) <= PairPriority(100, 100) {
		// min dominates: 10 vs 100 -> actually second should win
	} else {
		t.Fatal("pair priority min-dominance wrong")
	}
	creds, err := GenerateCredentials()
	if err != nil || len(creds.Ufrag) < 4 || len(creds.Pwd) < 22 {
		t.Fatalf("creds %+v %v", creds, err)
	}
}

const sampleOffer = "v=0\r\n" +
	"o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n" +
	"s=-\r\n" +
	"t=0 0\r\n" +
	"a=group:BUNDLE 0 1\r\n" +
	"a=extmap-allow-mixed\r\n" +
	"m=audio 9 UDP/TLS/RTP/SAVPF 111 63\r\n" +
	"c=IN IP4 0.0.0.0\r\n" +
	"a=rtcp:9 IN IP4 0.0.0.0\r\n" +
	"a=ice-ufrag:abcd\r\n" +
	"a=ice-pwd:abcdefghijklmnopqrstuv\r\n" +
	"a=ice-options:trickle\r\n" +
	"a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n" +
	"a=setup:actpass\r\n" +
	"a=mid:0\r\n" +
	"a=sendrecv\r\n" +
	"a=rtpmap:111 opus/48000/2\r\n" +
	"a=fmtp:111 minptime=10;useinbandfec=1\r\n" +
	"a=rtpmap:63 red/48000/2\r\n" +
	"a=candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host generation 0\r\n" +
	"a=end-of-candidates\r\n" +
	"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" +
	"c=IN IP4 0.0.0.0\r\n" +
	"a=ice-ufrag:abcd\r\n" +
	"a=ice-pwd:abcdefghijklmnopqrstuv\r\n" +
	"a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n" +
	"a=setup:actpass\r\n" +
	"a=mid:1\r\n" +
	"a=sctp-port:5000\r\n" +
	"a=max-message-size:262144\r\n"

func TestSDPRoundTrip(t *testing.T) {
	s, err := ParseSDP(sampleOffer)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Media) != 2 || s.Media[0].Type != "audio" || s.Media[1].Type != "application" {
		t.Fatalf("media %+v", s.Media)
	}
	audio := s.Media[0]
	if audio.ICEUfrag != "abcd" || audio.Setup != "actpass" || audio.Mid != "0" ||
		audio.RTPMap["111"] != "opus/48000/2" || len(audio.Candidates) != 1 ||
		!audio.EndOfCandidates || audio.Fingerprint == nil {
		t.Fatalf("audio parsed wrong: %+v", audio)
	}
	app := s.Media[1]
	if app.SCTPPort != 5000 || app.MaxMessageSize != 262144 {
		t.Fatalf("app parsed wrong: %+v", app)
	}
	out := s.String()
	s2, err := ParseSDP(out)
	if err != nil {
		t.Fatal(err)
	}
	if s2.String() != out {
		t.Fatalf("SDP not stable:\n%s\n---\n%s", out, s2.String())
	}
	for _, want := range []string{"m=audio 9 UDP/TLS/RTP/SAVPF 111 63",
		"a=candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host",
		"a=sctp-port:5000", "a=group:BUNDLE 0 1", "a=rtpmap:111 opus/48000/2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("SDP output missing %q\n%s", want, out)
		}
	}
	// datachannel offer builder
	creds, _ := GenerateCredentials()
	offer := NewDataChannelOffer(creds, Fingerprint{"sha-256", "AA:BB"}, nil)
	parsed, err := ParseSDP(offer.SDP.String())
	if err != nil || parsed.Media[0].ICEUfrag != creds.Ufrag {
		t.Fatalf("built offer %+v %v", parsed, err)
	}
}

func TestFingerprint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "webrtc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	fp := CertFingerprint(der)
	if fp.Algorithm != "sha-256" || len(strings.Split(fp.Value, ":")) != 32 {
		t.Fatalf("fp %+v", fp)
	}
	if err := VerifyFingerprint(der, fp); err != nil {
		t.Fatal(err)
	}
	bad := Fingerprint{"sha-256", strings.Repeat("00:", 31) + "00"}
	if err := VerifyFingerprint(der, bad); err == nil {
		t.Fatal("bad fingerprint verified")
	}
}

func TestSCTPCodec(t *testing.T) {
	init := &InitChunk{InitiateTag: 0x11223344, ARwnd: 131072,
		NumOutStreams: 1024, NumInStreams: 1024, InitialTSN: 1000,
		Params: []SCTPParam{{ParamForwardTSNSupported, nil}}}
	pkt := &Packet{SrcPort: 5000, DstPort: 5000, VTag: 0,
		Chunks: []Chunk{init.EncodeInit()}}
	raw := pkt.Encode()
	parsed, err := ParsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	gotInit, err := DecodeInit(parsed.Chunks[0])
	if err != nil || gotInit.InitiateTag != 0x11223344 || gotInit.InitialTSN != 1000 ||
		len(gotInit.Params) != 1 || gotInit.Params[0].Type != ParamForwardTSNSupported {
		t.Fatalf("init %+v %v", gotInit, err)
	}
	// DATA + SACK bundle, odd-length user data (padding)
	data := &DataChunk{TSN: 1001, StreamID: 1, StreamSeq: 0, PPID: PPIDString,
		UserData: []byte("hello"), Flags: DataFlagBegin | DataFlagEnd}
	sack := &SackChunk{CumulativeTSN: 1001, ARwnd: 131072,
		GapBlocks: [][2]uint16{{2, 3}}, DuplicateTSNs: []uint32{999}}
	pkt2 := &Packet{SrcPort: 5000, DstPort: 5000, VTag: 0x11223344,
		Chunks: []Chunk{data.Encode(), sack.Encode()}}
	parsed2, err := ParsePacket(pkt2.Encode())
	if err != nil {
		t.Fatal(err)
	}
	gotData, err := DecodeData(parsed2.Chunks[0])
	if err != nil || string(gotData.UserData) != "hello" || gotData.PPID != PPIDString {
		t.Fatalf("data %+v %v", gotData, err)
	}
	gotSack, err := DecodeSack(parsed2.Chunks[1])
	if err != nil || gotSack.CumulativeTSN != 1001 || len(gotSack.GapBlocks) != 1 ||
		gotSack.DuplicateTSNs[0] != 999 {
		t.Fatalf("sack %+v %v", gotSack, err)
	}
	// checksum tamper
	raw2 := pkt2.Encode()
	raw2[20] ^= 1
	if _, err := ParsePacket(raw2); err == nil {
		t.Fatal("tampered SCTP accepted")
	}
	// INIT-ACK with state cookie param
	ack := &InitChunk{InitiateTag: 0x55667788, ARwnd: 131072, NumOutStreams: 1024,
		NumInStreams: 1024, InitialTSN: 2000,
		Params: []SCTPParam{{ParamStateCookie, []byte("cookie-data-123")}}}
	p3, err := ParsePacket((&Packet{5000, 5000, 0x11223344, []Chunk{ack.EncodeInitAck()}}).Encode())
	if err != nil {
		t.Fatal(err)
	}
	gotAck, err := DecodeInit(p3.Chunks[0])
	if err != nil || !bytes.Equal(gotAck.Params[0].Value, []byte("cookie-data-123")) {
		t.Fatalf("init-ack %+v %v", gotAck, err)
	}
}

func TestDCEP(t *testing.T) {
	open := &DCEPOpenMessage{ChannelType: ChannelReliableOrdered, Priority: 256,
		Label: "chat", Protocol: "json"}
	raw := open.Encode()
	if raw[0] != DCEPOpen || len(raw) != 12+4+4 {
		t.Fatalf("dcep raw %x", raw)
	}
	got, err := DecodeDCEPOpen(raw)
	if err != nil || got.Label != "chat" || got.Protocol != "json" || got.Priority != 256 {
		t.Fatalf("dcep %+v %v", got, err)
	}
	if !bytes.Equal(DCEPAckMessage(), []byte{0x02}) {
		t.Fatal("dcep ack")
	}
	if _, err := DecodeDCEPOpen([]byte{0x03, 0x00}); err == nil {
		t.Fatal("truncated DCEP accepted")
	}
}
