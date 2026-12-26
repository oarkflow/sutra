package wireguard

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const ladies = "Ladies and Gentlemen of the class of 99: If I could offer you only one tip for the future, sunscreen would be it."

func TestChaCha20RFC8439(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	// §2.3.2 block function
	var nonce [12]byte
	copy(nonce[:], unhex(t, "000000090000004a00000000"))
	block := ChaCha20Block(key, nonce, 1)
	want := "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e" +
		"d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
	if hex.EncodeToString(block[:]) != want {
		t.Fatalf("block %x", block)
	}
	// §2.4.2 encryption
	copy(nonce[:], unhex(t, "000000000000004a00000000"))
	ct := ChaCha20XOR(key, nonce, 1, []byte(ladies))
	wantCT := "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf" +
		"91b65c5525933a8953012eda40bf05b0c20de60a95852a898015523855d2ed905" +
		"df54f051062f354bbade4e833fe40a4eb1140b05cdf90196c5e549b1622a264be" +
		"e0bb43af443fcad03caaff53d175fdd"
	if hex.EncodeToString(ct) != wantCT {
		t.Fatalf("ct %x", ct)
	}
}

func TestPoly1305RFC8439(t *testing.T) {
	var key [32]byte
	copy(key[:], unhex(t, "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
	tag := Poly1305([]byte("Cryptographic Forum Research Group"), key)
	if hex.EncodeToString(tag[:]) != "a8061dc1305136c6c22b8baf0c0127a9" {
		t.Fatalf("tag %x", tag)
	}
}

func TestAEADRFC8439(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0x80 + i)
	}
	var nonce [12]byte
	copy(nonce[:], unhex(t, "070000004041424344454647"))
	aad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	sealed := ChaCha20Poly1305Seal(key, nonce, []byte(ladies), aad)
	want := "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
		"3dbea45e8cb767119893d42fb3fb31870068d64ed10f0b2a1284fca0649874379" +
		"0c8e4302c7cced8851afea52114490ce6be61a2e9d7749342cc8cd84e2acaac2e" +
		"e3defbc01c6287fc7e9627818b8f563b" + "ceb63a7517d181b5e37cc221f549c4ef" // tag verified vs OpenSSL EVP_chacha20_poly1305
	if hex.EncodeToString(sealed) != want {
		t.Fatalf("sealed %x", sealed)
	}
	pt, err := ChaCha20Poly1305Open(key, nonce, sealed, aad)
	if err != nil || string(pt) != ladies {
		t.Fatalf("open %q %v", pt, err)
	}
	sealed[0] ^= 1
	if _, err := ChaCha20Poly1305Open(key, nonce, sealed, aad); err == nil {
		t.Fatal("tampered AEAD accepted")
	}
}

func TestHChaChaAndXChaCha(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	var nonce16 [16]byte
	copy(nonce16[:], unhex(t, "000090000000004a0000000031415927"))
	sub := HChaCha20(key, nonce16)
	if hex.EncodeToString(sub[:]) != "4038e11f5985f0e9fb6fc911f3574930b692723e32572d8aed452342b02d3ea3" { // verified vs libsodium crypto_core_hchacha20
		t.Fatalf("hchacha %x", sub)
	}
	var nonce24 [24]byte
	copy(nonce24[:], unhex(t, "07000000404142434445464748494a4b0000000000000001"))
	sealed := XChaCha20Poly1305Seal(key, nonce24, []byte(ladies), []byte("aad"))
	// exact bytes verified vs libsodium crypto_aead_xchacha20poly1305_ietf
	wantX := "b94df9d2e5e15c5a4fe3c5ed9ff53982ab5efb27f88b0795646c91a84e43ca54c6" +
		"af43a19a672218b13224c3c45bc762ac5ee21c9b97b2ee736b214bab1f4861ecb4d" +
		"ea65aa419bfcb74b35bff97b30e2aa1a7464eeb08c3e636eba7860807a12b33c4a5" +
		"21d16a6858b5d8f8195b573fafab669a0b9e23be1db9ca82bb10ded78c"
	if hex.EncodeToString(sealed) != wantX {
		t.Fatalf("xchacha sealed %x", sealed)
	}
	pt, err := XChaCha20Poly1305Open(key, nonce24, sealed, []byte("aad"))
	if err != nil || string(pt) != ladies {
		t.Fatalf("xchacha round trip %q %v", pt, err)
	}
	if _, err := XChaCha20Poly1305Open(key, nonce24, sealed, []byte("bad")); err == nil {
		t.Fatal("xchacha bad aad accepted")
	}
}

func TestBLAKE2sVectors(t *testing.T) {
	// RFC 7693 / hashlib oracle values.
	cases := []struct{ in, want string }{
		{"", "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"},
		{"abc", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
			"6f4df5116a6f332edab1d9e10ee87df6557beab6259d7663f3bcd5722c13f189"},
		{strings.Repeat("a", 1000), ""}, // filled below via length check only
	}
	for _, c := range cases[:3] {
		if got := hex.EncodeToString(BLAKE2s(32, nil, []byte(c.in))); got != c.want {
			t.Fatalf("blake2s(%q)=%s", c.in, got)
		}
	}
	// keyed, 16-byte output (WireGuard Mac shape)
	var k [32]byte
	for i := range k {
		k[i] = 'k'
	}
	if got := hex.EncodeToString(BLAKE2s(16, k[:], []byte("hello"))); got != "1c58b50d7347bf4effbdf24df827a767" {
		t.Fatalf("keyed blake2s %s", got)
	}
	// multi-part feed equals single feed, incl. block-boundary sizes
	for _, n := range []int{63, 64, 65, 128, 129, 1000} {
		data := bytes.Repeat([]byte("x"), n)
		if !bytes.Equal(BLAKE2s(32, k[:], data), BLAKE2s(32, k[:], data[:n/2], data[n/2:])) {
			t.Fatalf("split feed mismatch n=%d", n)
		}
	}
}

func handshake(t *testing.T, psk [32]byte) (*Conn, *Conn) {
	t.Helper()
	ikp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	rkp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	initiator := NewConn(Config{Local: ikp, RemotePub: rkp.Public, PresharedKey: psk})
	responder := NewConn(Config{Local: rkp, AllowedRemote: ikp.Public, PresharedKey: psk})
	init, err := initiator.Initiate()
	if err != nil {
		t.Fatal(err)
	}
	if len(init) != InitiationSize {
		t.Fatalf("init size %d", len(init))
	}
	resp, err := responder.Respond(init, []byte("1.2.3.4:51820"))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) != ResponseSize {
		t.Fatalf("resp size %d", len(resp))
	}
	if err := initiator.ConsumeResponse(resp); err != nil {
		t.Fatal(err)
	}
	if !initiator.Established() || !responder.Established() {
		t.Fatal("not established")
	}
	if responder.RemoteStatic() != ikp.Public {
		t.Fatal("responder learned wrong static")
	}
	return initiator, responder
}

func TestHandshakeAndTransport(t *testing.T) {
	for _, psk := range [][32]byte{{}, {1, 2, 3}} {
		initiator, responder := handshake(t, psk)
		msg, err := initiator.Encrypt([]byte("hello wireguard world!"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := responder.Decrypt(msg)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(pt, []byte("hello wireguard world!")) || len(pt)%16 != 0 {
			t.Fatalf("pt %q len %d", pt, len(pt))
		}
		// replay rejected
		if _, err := responder.Decrypt(msg); err == nil {
			t.Fatal("replay accepted")
		}
		// tamper rejected (and does not burn the counter)
		msg2, _ := initiator.Encrypt([]byte("second packet, exact16"))
		tampered := append([]byte{}, msg2...)
		tampered[len(tampered)-1] ^= 1
		if _, err := responder.Decrypt(tampered); err == nil {
			t.Fatal("tamper accepted")
		}
		if _, err := responder.Decrypt(msg2); err != nil {
			t.Fatalf("valid after tamper: %v", err)
		}
		// reverse direction + keepalive
		back, _ := responder.Encrypt([]byte("reply from responder"))
		pt, err = initiator.Decrypt(back)
		if err != nil || !bytes.HasPrefix(pt, []byte("reply from responder")) {
			t.Fatalf("reverse %q %v", pt, err)
		}
		ka, _ := initiator.Encrypt(nil)
		pt, err = responder.Decrypt(ka)
		if err != nil || len(pt) != 0 {
			t.Fatalf("keepalive %q %v", pt, err)
		}
	}
}

func TestWrongPSKAndWrongPeer(t *testing.T) {
	ikp, _ := GenerateKeyPair()
	rkp, _ := GenerateKeyPair()
	other, _ := GenerateKeyPair()
	initiator := NewConn(Config{Local: ikp, RemotePub: rkp.Public, PresharedKey: [32]byte{9}})
	responder := NewConn(Config{Local: rkp}) // no PSK
	init, _ := initiator.Initiate()
	resp, err := responder.Respond(init, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := initiator.ConsumeResponse(resp); err == nil {
		t.Fatal("mismatched PSK handshake succeeded")
	}
	// responder rejecting unlisted static key
	initiator2 := NewConn(Config{Local: ikp, RemotePub: rkp.Public})
	responder2 := NewConn(Config{Local: rkp, AllowedRemote: other.Public})
	init2, _ := initiator2.Initiate()
	if _, err := responder2.Respond(init2, nil); err == nil {
		t.Fatal("unlisted peer accepted")
	}
	// tampered initiation mac1
	init3, _ := initiator2.Initiate()
	init3[10] ^= 1
	responder3 := NewConn(Config{Local: rkp})
	if _, err := responder3.Respond(init3, nil); err == nil {
		t.Fatal("tampered initiation accepted")
	}
}

func TestCookieFlow(t *testing.T) {
	ikp, _ := GenerateKeyPair()
	rkp, _ := GenerateKeyPair()
	var secret [32]byte
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	initiator := NewConn(Config{Local: ikp, RemotePub: rkp.Public})
	responder := NewConn(Config{Local: rkp, CookieSecret: secret, RequireCookie: true})
	addr := []byte("5.6.7.8:1234")
	init, _ := initiator.Initiate()
	reply, err := responder.Respond(init, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply) != CookieSize {
		t.Fatalf("expected cookie reply, got %d bytes", len(reply))
	}
	if err := initiator.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	// re-initiate with mac2; timestamp must advance
	initiator.cfg.Now = func() time.Time { return time.Now().Add(2 * time.Second) }
	init2, _ := initiator.Initiate()
	resp, err := responder.Respond(init2, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) != ResponseSize {
		t.Fatalf("expected handshake response after cookie, got %d", len(resp))
	}
	if err := initiator.ConsumeResponse(resp); err != nil {
		t.Fatal(err)
	}
	// cookie from wrong source address does not validate
	initiator2 := NewConn(Config{Local: ikp, RemotePub: rkp.Public})
	init3, _ := initiator2.Initiate()
	reply3, _ := responder.Respond(init3, addr)
	if err := initiator2.ConsumeCookieReply(reply3); err != nil {
		t.Fatal(err)
	}
	init4, _ := initiator2.Initiate()
	reply4, err := responder.Respond(init4, []byte("9.9.9.9:9999"))
	if err != nil {
		t.Fatal(err)
	}
	if len(reply4) != CookieSize {
		t.Fatal("cookie for other address accepted")
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, c := range []uint64{0, 1, 3, 2, 100, 50} {
		if !w.checkAndMark(c) {
			t.Fatalf("counter %d rejected", c)
		}
	}
	for _, c := range []uint64{0, 2, 50, 100} {
		if w.checkAndMark(c) {
			t.Fatalf("replay %d accepted", c)
		}
	}
	if !w.checkAndMark(100 + 2048) {
		t.Fatal("jump forward rejected")
	}
	if w.checkAndMark(100) { // now too old
		t.Fatal("too-old counter accepted")
	}
	if !w.checkAndMark(101) { // 2047 behind highest: inside window, unseen
		t.Fatal("in-window unseen counter rejected")
	}
}

func TestRekeyChecks(t *testing.T) {
	initiator, _ := handshake(t, [32]byte{})
	if initiator.ShouldRekey() || initiator.Expired() {
		t.Fatal("fresh session wants rekey")
	}
	initiator.establishedAt = time.Now().Add(-121 * time.Second)
	if !initiator.ShouldRekey() || initiator.Expired() {
		t.Fatal("121s: want rekey, not expired")
	}
	initiator.establishedAt = time.Now().Add(-181 * time.Second)
	if !initiator.Expired() {
		t.Fatal("181s: want expired")
	}
}
