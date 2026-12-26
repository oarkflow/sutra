package matter

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPBKDF2AndHKDFVectors(t *testing.T) {
	// RFC 8018 / well-known PBKDF2-HMAC-SHA256 vectors.
	dk, err := PBKDF2SHA256([]byte("password"), []byte("salt"), 1, 32)
	if err != nil || hex.EncodeToString(dk) != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("PBKDF2 c=1: %x %v", dk, err)
	}
	dk, err = PBKDF2SHA256([]byte("password"), []byte("salt"), 4096, 32)
	if err != nil || hex.EncodeToString(dk) != "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a" {
		t.Fatalf("PBKDF2 c=4096: %x %v", dk, err)
	}
	// RFC 5869 test case 1.
	okm, err := HKDFSHA256(bytes.Repeat([]byte{0x0b}, 22),
		mhex(t, "000102030405060708090a0b0c"), mhex(t, "f0f1f2f3f4f5f6f7f8f9"), 42)
	if err != nil || hex.EncodeToString(okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Fatalf("HKDF case1: %x %v", okm, err)
	}
}

// RFC 3610 packet vector #1.
func TestAESCCMRFC3610Vector(t *testing.T) {
	key := mhex(t, "404142434445464748494a4b4c4d4e4f")
	nonce := mhex(t, "10111213141516")
	aad := mhex(t, "0001020304050607")
	plaintext := mhex(t, "20212223")
	ct, err := AESCCMSeal(key, nonce, plaintext, aad, 4)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ct) != "7162015b4dac255d" {
		t.Fatalf("AES-CCM vector: %x", ct)
	}
	pt, err := AESCCMOpen(key, nonce, ct, aad, 4)
	if err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("AES-CCM open: %x %v", pt, err)
	}
	ct[0] ^= 1
	if _, err := AESCCMOpen(key, nonce, ct, aad, 4); err == nil {
		t.Fatal("tampered AES-CCM accepted")
	}
	// Matter shape: 13-byte nonce, 16-byte tag, no AAD.
	ct, err = AESCCMSeal(make([]byte, 16), []byte("NCASE_Sigma2N"), []byte("tbe-data-plaintext"), nil, 16)
	if err != nil {
		t.Fatal(err)
	}
	pt, err = AESCCMOpen(make([]byte, 16), []byte("NCASE_Sigma2N"), ct, nil, 16)
	if err != nil || string(pt) != "tbe-data-plaintext" {
		t.Fatalf("AES-CCM matter shape: %q %v", pt, err)
	}
}

func TestPASEFullExchangeAndWrongPasscode(t *testing.T) {
	salt := []byte("0123456789abcdef0123456789abcdef")
	context := PASEContext([]byte("pbkdf-req"), []byte("pbkdf-resp"))
	verifier, err := NewPasscodeVerifier(20202021, salt, 1000)
	if err != nil {
		t.Fatal(err)
	}
	prover, err := NewPASEProver(20202021, salt, 1000, context, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := NewPASEVerifier(verifier, context, nil)
	if err != nil {
		t.Fatal(err)
	}
	pake1, err := prover.Start()
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through wire codecs.
	wire1, err := EncodePake1(pake1)
	if err != nil {
		t.Fatal(err)
	}
	pake1, err = DecodePake1(wire1)
	if err != nil {
		t.Fatal(err)
	}
	pake2, err := dev.ProcessPake1(pake1)
	if err != nil {
		t.Fatal(err)
	}
	wire2, err := EncodePake2(pake2)
	if err != nil {
		t.Fatal(err)
	}
	pake2, err = DecodePake2(wire2)
	if err != nil {
		t.Fatal(err)
	}
	pake3, err := prover.ProcessPake2(pake2)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.ProcessPake3(pake3); err != nil {
		t.Fatal(err)
	}
	if len(prover.SharedSecret()) != 16 || !bytes.Equal(prover.SharedSecret(), dev.SharedSecret()) {
		t.Fatalf("Ke mismatch: %x vs %x", prover.SharedSecret(), dev.SharedSecret())
	}

	// Wrong passcode: prover must reject cB.
	badProver, err := NewPASEProver(11111111, salt, 1000, context, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev2, err := NewPASEVerifier(verifier, context, nil)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := badProver.Start()
	if err != nil {
		t.Fatal(err)
	}
	p2, err := dev2.ProcessPake1(p1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badProver.ProcessPake2(p2); err == nil {
		t.Fatal("wrong passcode accepted at cB check")
	}
	// Iteration bounds enforced.
	if _, _, err := DerivePasscodeW0W1(12345678, salt, 10); err == nil {
		t.Fatal("out-of-range iterations accepted")
	}
}

func makeTestNOC(t *testing.T, nodeID, fabricID uint64) (noc []byte, priv []byte) {
	t.Helper()
	priv, pub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	pathLen := uint64(0)
	cert := &OperationalCertificate{
		SerialNumber: []byte{0x01, 0x02, 0x03},
		Issuer:       []DNAttribute{{Type: DNAttrFabricID, Uint: fabricID}},
		NotBefore:    0,
		NotAfter:     0xFFFFFFFF,
		Subject: []DNAttribute{
			{Type: DNAttrNodeID, Uint: nodeID},
			{Type: DNAttrFabricID, Uint: fabricID},
		},
		PublicKey: pub,
		Extensions: &CertExtensions{
			HasBasicConstraints: true, IsCA: false, PathLen: &pathLen,
			SubjectKeyID: []byte{0xAA, 0xBB},
		},
		Signature: bytes.Repeat([]byte{0x5A}, 64),
	}
	noc, err = EncodeOperationalCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeOperationalCertificate(noc)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.NodeID() != nodeID || decoded.FabricID() != fabricID || !bytes.Equal(decoded.PublicKey, pub) {
		t.Fatalf("NOC round trip: %+v", decoded)
	}
	return noc, priv
}

func TestCASESigmaExchange(t *testing.T) {
	ipk := bytes.Repeat([]byte{0x42}, 16)
	initNOC, initKey := makeTestNOC(t, 0x1111, 0xFAB1)
	respNOC, respKey := makeTestNOC(t, 0x2222, 0xFAB1)
	_, rootPub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := NewCASEInitiator(CASEConfig{
		IPK: ipk, NOC: initNOC, OperationalKey: initKey, SessionID: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewCASEResponder(CASEConfig{
		IPK: ipk, NOC: respNOC, OperationalKey: respKey, SessionID: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, sigma1Wire, err := initiator.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	_, sigma2Wire, err := responder.ProcessSigma1(sigma1Wire)
	if err != nil {
		t.Fatal(err)
	}
	_, sigma3Wire, initKeys, err := initiator.ProcessSigma2(sigma2Wire)
	if err != nil {
		t.Fatal(err)
	}
	respKeys, err := responder.ProcessSigma3(sigma3Wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initKeys.I2RKey, respKeys.I2RKey) ||
		!bytes.Equal(initKeys.R2IKey, respKeys.R2IKey) ||
		!bytes.Equal(initKeys.AttestationChallenge, respKeys.AttestationChallenge) {
		t.Fatalf("CASE session keys mismatch:\n%+v\n%+v", initKeys, respKeys)
	}
	if len(initKeys.ResumptionID) != 16 {
		t.Fatalf("resumption id %x", initKeys.ResumptionID)
	}
	if !bytes.Equal(initiator.PeerNOC(), respNOC) || !bytes.Equal(responder.PeerNOC(), initNOC) {
		t.Fatal("peer NOC mismatch")
	}

	// Wrong IPK on responder: initiator cannot decrypt TBEData2.
	badResponder, err := NewCASEResponder(CASEConfig{
		IPK: bytes.Repeat([]byte{0x99}, 16), NOC: respNOC, OperationalKey: respKey, SessionID: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	initiator2, err := NewCASEInitiator(CASEConfig{
		IPK: ipk, NOC: initNOC, OperationalKey: initKey, SessionID: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, s1, err := initiator2.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	_, s2, err := badResponder.ProcessSigma1(s1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := initiator2.ProcessSigma2(s2); err == nil {
		t.Fatal("Sigma2 with wrong IPK accepted")
	}
}

func TestOperationalCredentialsCodecs(t *testing.T) {
	noc, _ := makeTestNOC(t, 0x3333, 0xFAB1)
	add := AddNOCRequest{
		NOCValue: noc, IPKValue: bytes.Repeat([]byte{0x42}, 16),
		CaseAdminSubject: 0x1111, AdminVendorID: 0xFFF1,
	}
	wire, err := EncodeAddNOCRequest(add)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAddNOCRequest(wire)
	if err != nil || !bytes.Equal(decoded.NOCValue, noc) || decoded.AdminVendorID != 0xFFF1 {
		t.Fatalf("AddNOC round trip: %+v %v", decoded, err)
	}
	nonce := bytes.Repeat([]byte{0x07}, 32)
	forUpdate := true
	csrWire, err := EncodeCSRRequest(CSRRequest{CSRNonce: nonce, IsForUpdateNOC: &forUpdate})
	if err != nil {
		t.Fatal(err)
	}
	csrReq, err := DecodeCSRRequest(csrWire)
	if err != nil || !bytes.Equal(csrReq.CSRNonce, nonce) || csrReq.IsForUpdateNOC == nil || !*csrReq.IsForUpdateNOC {
		t.Fatalf("CSRRequest round trip: %+v %v", csrReq, err)
	}
	elems, err := EncodeNOCSRElements(NOCSRElements{CSR: []byte("fake-pkcs10-der"), CSRNonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	respWire, err := EncodeCSRResponse(CSRResponse{
		NOCSRElements: elems, AttestationSignature: bytes.Repeat([]byte{0x11}, 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := DecodeCSRResponse(respWire)
	if err != nil {
		t.Fatal(err)
	}
	decodedElems, err := DecodeNOCSRElements(resp.NOCSRElements)
	if err != nil || string(decodedElems.CSR) != "fake-pkcs10-der" {
		t.Fatalf("NOCSRElements round trip: %+v %v", decodedElems, err)
	}
	fabricIndex := byte(1)
	nocRespWire, err := EncodeNOCResponse(NOCResponse{StatusCode: NOCStatusOK, FabricIndex: &fabricIndex})
	if err != nil {
		t.Fatal(err)
	}
	nocResp, err := DecodeNOCResponse(nocRespWire)
	if err != nil || nocResp.StatusCode != NOCStatusOK || nocResp.FabricIndex == nil || *nocResp.FabricIndex != 1 {
		t.Fatalf("NOCResponse round trip: %+v %v", nocResp, err)
	}
}
