package coap

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func oscorePair(t *testing.T) (client, server *OSCOREContext) {
	t.Helper()
	secret := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte("salt-salt")
	var err error
	client, err = NewOSCOREContext(secret, salt, []byte{1}, []byte{2}, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	server, err = NewOSCOREContext(secret, salt, []byte{2}, []byte{1}, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func TestAESCCMVector(t *testing.T) {
	// Vector generated with OpenSSL EVP_aes_128_ccm (independent
	// implementation): key 00..0f, nonce 00..0c, tag 8.
	key := make([]byte, 16)
	nonce := make([]byte, 13)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(i)
	}
	pt := []byte{1, 0xb4, 't', 'e', 'm', 'p', 0xff, '2', '1', '.', '5'}
	ct, err := aesCCMSeal(key, nonce, pt, []byte("Encrypt0-test"), 8)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ct); got != "1780c0ed3e7905b06bb90648f1c51db684781b" {
		t.Fatalf("ccm ct %s", got)
	}
	back, err := aesCCMOpen(key, nonce, ct, []byte("Encrypt0-test"), 8)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("ccm open %v %q", err, back)
	}
	ct[0] ^= 1
	if _, err := aesCCMOpen(key, nonce, ct, []byte("Encrypt0-test"), 8); err == nil {
		t.Fatal("tampered CCM accepted")
	}
}

func TestHKDFVector(t *testing.T) {
	// RFC 5869 test case 1 (SHA-256).
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	okm := hkdfSHA256(ikm, salt, info, 42)
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if hex.EncodeToString(okm) != want {
		t.Fatalf("hkdf %x", okm)
	}
}

func TestOSCOREContextDerivation(t *testing.T) {
	client, server := oscorePair(t)
	if !bytes.Equal(client.senderKey, server.recipientKey) ||
		!bytes.Equal(client.recipientKey, server.senderKey) ||
		!bytes.Equal(client.commonIV, server.commonIV) {
		t.Fatal("mirror contexts derived different keys/IV")
	}
	if bytes.Equal(client.senderKey, client.recipientKey) {
		t.Fatal("sender and recipient keys identical")
	}
	if _, err := NewOSCOREContext(nil, nil, []byte{1}, []byte{2}, nil); err == nil {
		t.Fatal("empty master secret accepted")
	}
	if _, err := NewOSCOREContext([]byte("s"), nil, []byte{1}, []byte{1}, nil); err == nil {
		t.Fatal("identical IDs accepted")
	}
}

func TestOSCOREProtectUnprotectRoundTrip(t *testing.T) {
	client, server := oscorePair(t)
	req, piv, err := client.ProtectRequestDatagram(typeCON, 42, []byte{9, 9},
		CodePUT, "/temp", "unit=c", []byte("21.5"))
	if err != nil {
		t.Fatal(err)
	}
	outer := mustParse(t, req)
	if outer.code != CodePOST || outer.oscore == nil {
		t.Fatalf("outer code %d oscore %v", outer.code, outer.oscore)
	}
	if bytes.Contains(req, []byte("temp")) || bytes.Contains(req, []byte("21.5")) {
		t.Fatal("plaintext path/payload visible in OSCORE request")
	}
	inner, gotPIV, err := server.UnprotectRequestDatagram(req)
	if err != nil || gotPIV != piv {
		t.Fatalf("unprotect %v piv %d/%d", err, gotPIV, piv)
	}
	im := mustParse(t, inner)
	if im.code != CodePUT || im.path != "/temp" || im.query != "unit=c" ||
		string(im.payload) != "21.5" || im.mid != 42 {
		t.Fatalf("inner %+v payload %q", im, im.payload)
	}
	// Response bound to request PIV.
	respInner := buildMsg(typeACK, CodeChanged, 42, []byte{9, 9},
		[]option{{optETag, []byte{1, 2, 3}}}, []byte("ok"))
	protected, err := server.ProtectResponseDatagram(respInner, piv)
	if err != nil {
		t.Fatal(err)
	}
	om := mustParse(t, protected)
	if om.code != CodeChanged || om.oscore == nil || len(om.oscore) != 0 {
		t.Fatalf("outer response code %d oscore %v", om.code, om.oscore)
	}
	back, err := client.UnprotectResponseDatagram(protected, piv)
	if err != nil {
		t.Fatal(err)
	}
	bm := mustParse(t, back)
	if bm.code != CodeChanged || string(bm.payload) != "ok" || len(bm.etags) != 1 {
		t.Fatalf("response inner %+v %q", bm, bm.payload)
	}
	// Wrong PIV must fail AEAD.
	if _, err := client.UnprotectResponseDatagram(protected, piv+1); err == nil {
		t.Fatal("response unprotected with wrong PIV")
	}
}

func TestOSCOREReplayWindow(t *testing.T) {
	client, server := oscorePair(t)
	var reqs [][]byte
	for i := 0; i < 3; i++ {
		req, _, err := client.ProtectRequestDatagram(typeNON, uint16(i), []byte{1},
			CodeGET, "/temp", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		reqs = append(reqs, req)
	}
	// Out of order within the window is fine.
	for _, i := range []int{2, 0, 1} {
		if _, _, err := server.UnprotectRequestDatagram(reqs[i]); err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
	}
	// Exact replay is rejected.
	if _, _, err := server.UnprotectRequestDatagram(reqs[1]); err == nil ||
		!strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay accepted: %v", err)
	}
	// Jump far ahead, then an old PIV is too old.
	for i := 0; i < 70; i++ {
		req, _, _ := client.ProtectRequestDatagram(typeNON, uint16(100+i), []byte{1},
			CodeGET, "/temp", "", nil)
		if i == 69 {
			if _, _, err := server.UnprotectRequestDatagram(req); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, err := server.UnprotectRequestDatagram(reqs[0]); err == nil {
		t.Fatal("too-old PIV accepted")
	}
}

func TestOSCOREServerIntegration(t *testing.T) {
	client, serverCtx := oscorePair(t)
	kv := &kvStore{store: map[string][]byte{"/temp": []byte("21.5")}}
	s := newTestServer(kv.handler(), Options{OSCORE: serverCtx, RequireOSCORE: true})

	// Plain request rejected 4.01.
	m := oneResp(t, s, buildRequest(CodeGET, 1, []byte{1}, "/temp", nil))
	if m.code != CodeUnauthorized {
		t.Fatalf("plain code %d want 4.01", m.code)
	}
	// Protected GET round-trips through the handler.
	req, piv, err := client.ProtectRequestDatagram(typeCON, 2, []byte{7},
		CodeGET, "/temp", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	all := s.processAll(req, testAddr)
	if len(all) != 1 {
		t.Fatalf("responses %d", len(all))
	}
	if bytes.Contains(all[0], []byte("21.5")) {
		t.Fatal("response payload in plaintext")
	}
	inner, err := client.UnprotectResponseDatagram(all[0], piv)
	if err != nil {
		t.Fatal(err)
	}
	im := mustParse(t, inner)
	if im.code != CodeContent || string(im.payload) != "21.5" {
		t.Fatalf("inner response %d %q", im.code, im.payload)
	}
	// Replay of the same datagram (bypassing dedup) gets 4.01.
	m = oneResp(t, s, req)
	if m.code != CodeUnauthorized {
		t.Fatalf("replay code %d want 4.01", m.code)
	}
	// Tampered ciphertext gets 4.01.
	req2, _, _ := client.ProtectRequestDatagram(typeCON, 3, []byte{7},
		CodeGET, "/temp", "", nil)
	req2[len(req2)-1] ^= 0xFF
	m = oneResp(t, s, req2)
	if m.code != CodeUnauthorized {
		t.Fatalf("tampered code %d want 4.01", m.code)
	}
}
