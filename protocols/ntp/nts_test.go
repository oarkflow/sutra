package ntp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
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

func TestCMACAndAESSIVVectors(t *testing.T) {
	// RFC 4493 AES-CMAC examples.
	key := mustHex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	for msg, want := range map[string]string{
		"":                                 "bb1d6929e95937287fa37d129b756746",
		"6bc1bee22e409f96e93d7e117393172a": "070a16b46b4d4144f79bdd9dd04a287c",
		"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411": "dfa66747de9ae63030ca32611497c827",
	} {
		got, err := cmacAES(key, mustHex(t, msg))
		if err != nil || hex.EncodeToString(got) != want {
			t.Errorf("CMAC(%s) = %x %v, want %s", msg, got, err, want)
		}
	}
	// AES-128-SIV cross-checked against OpenSSL 3.0 AES-128-SIV
	// (key 00..1f, one AD string).
	sivKey := make([]byte, 32)
	for i := range sivKey {
		sivKey[i] = byte(i)
	}
	ad := [][]byte{mustHex(t, "00112233445566778899aabbccddeeff")}
	pt := mustHex(t, "112233445566778899aabbccddeeff")
	ct, err := AESSIVEncrypt(sivKey, ad, pt)
	if err != nil {
		t.Fatal(err)
	}
	want := "a00900a6a5f37cb51754d668052723b1ef59741aa56561d54376508c2d1e91"
	if hex.EncodeToString(ct) != want {
		t.Fatalf("AES-SIV = %x, want %s (OpenSSL)", ct, want)
	}
	back, err := AESSIVDecrypt(sivKey, ad, ct)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("SIV decrypt %x %v", back, err)
	}
	// Determinism, AD sensitivity, tamper, empty/short plaintext.
	ct2, _ := AESSIVEncrypt(sivKey, ad, pt)
	if !bytes.Equal(ct, ct2) {
		t.Fatal("SIV not deterministic")
	}
	if _, err := AESSIVDecrypt(sivKey, [][]byte{[]byte("other")}, ct); err == nil {
		t.Fatal("SIV wrong AD accepted")
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 1
	if _, err := AESSIVDecrypt(sivKey, ad, tampered); err == nil {
		t.Fatal("SIV tamper accepted")
	}
	for _, p := range [][]byte{{}, {1}, make([]byte, 100)} {
		c, err := AESSIVEncrypt(sivKey, nil, p)
		if err != nil {
			t.Fatal(err)
		}
		d, err := AESSIVDecrypt(sivKey, nil, c)
		if err != nil || !bytes.Equal(d, p) {
			t.Fatalf("SIV round trip len %d: %v", len(p), err)
		}
	}
	if _, err := AESSIVEncrypt([]byte{1, 2, 3}, nil, pt); err == nil {
		t.Fatal("bad SIV key length accepted")
	}
}

func TestNTSCookieAndAuthenticator(t *testing.T) {
	master := bytes.Repeat([]byte{0x11}, 32)
	keys := NTSCookieKeys{
		AEAD:   NTSAEADAESSIVCMAC256,
		C2SKey: bytes.Repeat([]byte{0x22}, 32),
		S2CKey: bytes.Repeat([]byte{0x33}, 32),
	}
	cookie, err := MintNTSCookie(master, keys)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseNTSCookie(master, cookie)
	if err != nil || parsed.AEAD != keys.AEAD ||
		!bytes.Equal(parsed.C2SKey, keys.C2SKey) || !bytes.Equal(parsed.S2CKey, keys.S2CKey) {
		t.Fatalf("cookie round trip %+v %v", parsed, err)
	}
	if _, err := ParseNTSCookie(bytes.Repeat([]byte{0x99}, 32), cookie); err == nil {
		t.Fatal("cookie parsed under wrong master key")
	}

	reqPkt := &Packet{Version: 4, Mode: ModeClient, TransmitTime: TimeToNTP(time.Now())}
	raw, uniqueID, err := BuildNTSRequest(reqPkt, cookie, keys.C2SKey, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyNTSRequest(raw, master)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Placeholders != 3 || !bytes.Equal(verified.UniqueID, uniqueID) {
		t.Fatalf("verified %+v", verified)
	}
	// Tampered header (AD) and tampered authenticator both fail.
	for _, idx := range []int{1, len(raw) - 1} {
		bad := append([]byte(nil), raw...)
		bad[idx] ^= 1
		if _, err := VerifyNTSRequest(bad, master); err == nil {
			t.Fatalf("tamper at %d accepted", idx)
		}
	}
	// Response with fresh cookies.
	newCookies := [][]byte{cookie, cookie, cookie}
	replyPkt := ServerReply(reqPkt, time.Now())
	respRaw, err := BuildNTSResponse(replyPkt, uniqueID, keys.S2CKey, newCookies)
	if err != nil {
		t.Fatal(err)
	}
	pkt, gotCookies, err := VerifyNTSResponse(respRaw, keys.S2CKey, uniqueID)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.Mode != ModeServer || len(gotCookies) != 3 {
		t.Fatalf("response mode %d cookies %d", pkt.Mode, len(gotCookies))
	}
	// A returned cookie (possibly field-padded) works for the
	// next request.
	raw2, _, err := BuildNTSRequest(reqPkt, gotCookies[0], keys.C2SKey, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyNTSRequest(raw2, master); err != nil {
		t.Fatalf("recycled cookie request: %v", err)
	}
	if _, _, err := VerifyNTSResponse(respRaw, keys.S2CKey, []byte("wrong-unique-id-123456")); err == nil {
		t.Fatal("wrong unique ID echo accepted")
	}
	if _, _, err := VerifyNTSResponse(respRaw, keys.C2SKey, uniqueID); err == nil {
		t.Fatal("response verified under C2S key")
	}
}

func testTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestNTSKEOverTLSAndAuthenticatedUDP(t *testing.T) {
	cert := testTLSCert(t)
	master := bytes.Repeat([]byte{0x44}, 32)
	ke, err := ServeNTSKE("127.0.0.1:0", NTSKEServerOptions{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		MasterKey: master,
		Cookies:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ke.Close()

	// Client trusts the self-signed cert via InsecureSkipVerify
	// (test only; production supplies roots).
	result, err := DialNTSKE(ke.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}, nil) //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	if result.AEAD != NTSAEADAESSIVCMAC256 || len(result.Cookies) != 4 ||
		len(result.C2SKey) != 32 || len(result.S2CKey) != 32 ||
		bytes.Equal(result.C2SKey, result.S2CKey) {
		t.Fatalf("NTS-KE result %+v", result)
	}
	// Cookies carry exactly the exported keys.
	parsed, err := ParseNTSCookie(master, result.Cookies[0])
	if err != nil || !bytes.Equal(parsed.C2SKey, result.C2SKey) ||
		!bytes.Equal(parsed.S2CKey, result.S2CKey) {
		t.Fatalf("cookie keys vs exporter: %+v %v", parsed, err)
	}

	// Authenticated NTP exchange. UDP loopback replies are
	// blocked in the build sandbox (see ntp_test.go), so the
	// datagram path ServeUDP uses is driven directly; the bind
	// itself is checked.
	conn, err := ServeUDPWithOptions("127.0.0.1:0", nil, &Options{NTSMasterKey: master})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	reqPkt := &Packet{Version: 4, Mode: ModeClient, TransmitTime: TimeToNTP(time.Now())}
	raw, uniqueID, err := BuildNTSRequest(reqPkt, result.Cookies[0], result.C2SKey, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := processDatagramOpts(raw, "127.0.0.1:12345", nil, &Options{NTSMasterKey: master})
	if resp == nil {
		t.Fatal("authenticated request dropped by server path")
	}
	pkt, fresh, err := VerifyNTSResponse(resp, result.S2CKey, uniqueID)
	if err != nil {
		t.Fatal(err)
	}
	if pkt.Mode != ModeServer || pkt.OriginateTime != reqPkt.TransmitTime || len(fresh) != 2 {
		t.Fatalf("UDP NTS reply mode %d fresh %d", pkt.Mode, len(fresh))
	}

	// Without a master key the same request is dropped (existing
	// behaviour preserved): processDatagram returns nil.
	if out := processDatagram(raw, "test", nil); out != nil {
		t.Fatalf("authenticated request answered without master key: %x", out)
	}
	// Forged authenticator dropped even with master key.
	forged := append([]byte(nil), raw...)
	forged[len(forged)-1] ^= 1
	if out := processDatagramOpts(forged, "test", nil, &Options{NTSMasterKey: master}); out != nil {
		t.Fatal("forged NTS request answered")
	}
}
