package matter

import (
	"bytes"
	"testing"
	"time"
)

func dnName(name string) []DNAttribute {
	return []DNAttribute{{Type: DNAttrCommonName, Str: name, IsStr: true}}
}

// makeMatterCA creates a self-signed CA cert + key.
func makeMatterCA(t *testing.T, name string) (*OperationalCertificate, []byte, []byte) {
	t.Helper()
	priv, pub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := MatterEpochSeconds(time.Now())
	pathLen := uint64(1)
	cert, err := MakeCertificate(dnName(name), dnName(name), pub, []byte{1},
		now-3600, now+10*365*24*3600, CAExtensions(&pathLen), priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv, pub
}

func makeMatterLeaf(t *testing.T, subject []DNAttribute, issuer *OperationalCertificate, issuerKey []byte) (*OperationalCertificate, []byte, []byte) {
	t.Helper()
	priv, pub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := MatterEpochSeconds(time.Now())
	cert, err := MakeCertificate(subject, issuer.Subject, pub, []byte{2},
		now-3600, now+365*24*3600, LeafExtensions(), issuerKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv, pub
}

func TestCertificateChainAndAttestation(t *testing.T) {
	paa, paaKey, _ := makeMatterCA(t, "PAA")
	// PAI is a CA under the PAA; DAC is a leaf under the PAI.
	paiPriv, paiPub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := MatterEpochSeconds(time.Now())
	pathLen := uint64(0)
	pai, err := MakeCertificate(dnName("PAI"), paa.Subject, paiPub, []byte{3},
		now-3600, now+365*24*3600, CAExtensions(&pathLen), paaKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	dac, dacKey, _ := makeMatterLeaf(t, dnName("DAC"), pai, paiPriv)

	if err := ValidateAttestationChain(dac, pai, paa, CertValidationOptions{}); err != nil {
		t.Fatalf("valid attestation chain rejected: %v", err)
	}
	// Wrong root.
	otherPAA, _, _ := makeMatterCA(t, "OtherPAA")
	if err := ValidateAttestationChain(dac, pai, otherPAA, CertValidationOptions{}); err == nil {
		t.Fatal("chain to wrong PAA accepted")
	}
	// Tampered DAC signature.
	tampered := *dac
	tampered.Signature = append([]byte(nil), dac.Signature...)
	tampered.Signature[0] ^= 0xFF
	if err := ValidateAttestationChain(&tampered, pai, paa, CertValidationOptions{}); err == nil {
		t.Fatal("tampered DAC accepted")
	}
	// Expired DAC.
	expiredDAC, _, _ := makeMatterLeaf(t, dnName("DAC2"), pai, paiPriv)
	expiredDAC.NotAfter = now - 10
	if err := SignCertificate(expiredDAC, paiPriv, nil); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAttestationChain(expiredDAC, pai, paa, CertValidationOptions{}); err == nil {
		t.Fatal("expired DAC accepted")
	}
	if err := ValidateAttestationChain(expiredDAC, pai, paa, CertValidationOptions{AllowExpired: true}); err != nil {
		t.Fatalf("AllowExpired rejected: %v", err)
	}

	// Attestation challenge signing.
	challenge := bytes.Repeat([]byte{0x77}, 16)
	elements, err := EncodeAttestationElements(AttestationElements{
		Nonce: bytes.Repeat([]byte{0x01}, 32), Timestamp: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignAttestation(dacKey, elements, challenge, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestation(dac, elements, challenge, sig); err != nil {
		t.Fatalf("attestation verify: %v", err)
	}
	if err := VerifyAttestation(dac, elements, bytes.Repeat([]byte{0x78}, 16), sig); err == nil {
		t.Fatal("attestation with wrong challenge accepted")
	}
	decoded, err := DecodeAttestationElements(elements)
	if err != nil || decoded.Timestamp != now {
		t.Fatalf("elements round-trip %+v err=%v", decoded, err)
	}

	// Operational chain: NOC under root, node/fabric ids checked.
	root, rootKey, _ := makeMatterCA(t, "FabricRoot")
	noc, _, _ := makeMatterLeaf(t, []DNAttribute{
		{Type: DNAttrNodeID, Uint: 0x1234}, {Type: DNAttrFabricID, Uint: 0xFAB1},
	}, root, rootKey)
	if err := ValidateOperationalChain(noc, nil, root, CertValidationOptions{}); err != nil {
		t.Fatalf("operational chain rejected: %v", err)
	}
	noIDs, _, _ := makeMatterLeaf(t, dnName("NoIDs"), root, rootKey)
	if err := ValidateOperationalChain(noIDs, nil, root, CertValidationOptions{}); err == nil {
		t.Fatal("NOC without node/fabric ids accepted")
	}
}

func TestSecureSessionEncryptionAndReplay(t *testing.T) {
	keys := &CASESessionKeys{
		I2RKey: bytes.Repeat([]byte{0x01}, 16),
		R2IKey: bytes.Repeat([]byte{0x02}, 16),
	}
	initiator, err := NewSecureSession(keys, true, 0x1111, 2)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewSecureSession(keys, false, 0x2222, 1)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := initiator.EncryptMessage(Message{
		ProtocolID: ProtocolInteraction, Opcode: 0x08, Initiator: true,
		ExchangeID: 7, Payload: []byte("hello matter"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("hello matter")) {
		t.Fatal("plaintext visible in encrypted message")
	}
	msg, err := responder.DecryptMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if string(msg.Payload) != "hello matter" || msg.Opcode != 0x08 ||
		msg.ExchangeID != 7 || msg.SourceNodeID != 0x1111 || msg.MessageCounter != 1 {
		t.Fatalf("decrypted %+v", msg)
	}
	// Replay must be rejected.
	if _, err := responder.DecryptMessage(wire); err == nil {
		t.Fatal("replayed message accepted")
	}
	// Tampering must be rejected.
	wire2, err := initiator.EncryptMessage(Message{ProtocolID: ProtocolInteraction, Payload: []byte("second")})
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), wire2...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := responder.DecryptMessage(tampered); err == nil {
		t.Fatal("tampered message accepted")
	}
	// The untampered second message still decrypts (window not
	// poisoned by the forgery).
	if _, err := responder.DecryptMessage(wire2); err != nil {
		t.Fatalf("second message after tamper attempt: %v", err)
	}
	// Reverse direction.
	reply, err := responder.EncryptMessage(Message{ProtocolID: ProtocolInteraction, Payload: []byte("reply")})
	if err != nil {
		t.Fatal(err)
	}
	msg, err = initiator.DecryptMessage(reply)
	if err != nil || string(msg.Payload) != "reply" {
		t.Fatalf("reply %+v err=%v", msg, err)
	}
	// Replay window unit behaviour.
	var window MessageCounterWindow
	for _, c := range []uint32{10, 11, 13, 12} {
		if !window.CheckAndMark(c) {
			t.Fatalf("counter %d rejected", c)
		}
	}
	if window.CheckAndMark(11) {
		t.Fatal("duplicate counter accepted")
	}
	if !window.CheckAndMark(1000) {
		t.Fatal("counter jump rejected")
	}
	if window.CheckAndMark(900) {
		t.Fatal("too-old counter accepted")
	}
}

func runCASE(t *testing.T) (initKeys, respKeys *CASESessionKeys, ipk, rootPub []byte) {
	t.Helper()
	ipk = bytes.Repeat([]byte{0x42}, 16)
	initNOC, initKey := makeTestNOC(t, 0x1111, 0xFAB1)
	respNOC, respKey := makeTestNOC(t, 0x2222, 0xFAB1)
	_, rootPub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := NewCASEInitiator(CASEConfig{IPK: ipk, NOC: initNOC, OperationalKey: initKey, SessionID: 1})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewCASEResponder(CASEConfig{IPK: ipk, NOC: respNOC, OperationalKey: respKey, SessionID: 2})
	if err != nil {
		t.Fatal(err)
	}
	_, s1, err := initiator.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	_, s2, err := responder.ProcessSigma1(s1)
	if err != nil {
		t.Fatal(err)
	}
	_, s3, initKeys, err := initiator.ProcessSigma2(s2)
	if err != nil {
		t.Fatal(err)
	}
	respKeys, err = responder.ProcessSigma3(s3)
	if err != nil {
		t.Fatal(err)
	}
	return initKeys, respKeys, ipk, rootPub
}

func TestCASEResumption(t *testing.T) {
	initKeys, respKeys, ipk, rootPub := runCASE(t)
	if !bytes.Equal(initKeys.ResumptionID, respKeys.ResumptionID) ||
		!bytes.Equal(initKeys.ResumptionSharedSecret, respKeys.ResumptionSharedSecret) {
		t.Fatal("resumption state mismatch between sides")
	}
	initState, err := ResumptionStateFromKeys(initKeys, ipk)
	if err != nil {
		t.Fatal(err)
	}
	respState, err := ResumptionStateFromKeys(respKeys, ipk)
	if err != nil {
		t.Fatal(err)
	}
	resumeInit, err := NewResumeInitiator(initState, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, sigma1Wire, err := resumeInit.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	responder := &ResumeResponder{
		SessionID: 6,
		Lookup: func(id []byte) (*ResumptionState, error) {
			if bytes.Equal(id, respState.ResumptionID) {
				return respState, nil
			}
			return nil, nil
		},
	}
	sigma2Wire, respResumeKeys, err := responder.ProcessSigma1Resume(sigma1Wire)
	if err != nil {
		t.Fatal(err)
	}
	initResumeKeys, err := resumeInit.ProcessSigma2Resume(sigma2Wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(initResumeKeys.I2RKey, respResumeKeys.I2RKey) ||
		!bytes.Equal(initResumeKeys.R2IKey, respResumeKeys.R2IKey) {
		t.Fatal("resumed session keys mismatch")
	}
	if bytes.Equal(initResumeKeys.I2RKey, initKeys.I2RKey) {
		t.Fatal("resumed keys identical to original session keys")
	}
	// Resumption state rotated.
	if bytes.Equal(initResumeKeys.ResumptionID, initKeys.ResumptionID) ||
		bytes.Equal(initResumeKeys.ResumptionSharedSecret, initKeys.ResumptionSharedSecret) {
		t.Fatal("resumption state did not rotate")
	}
	if !bytes.Equal(initResumeKeys.ResumptionID, respResumeKeys.ResumptionID) ||
		!bytes.Equal(initResumeKeys.ResumptionSharedSecret, respResumeKeys.ResumptionSharedSecret) {
		t.Fatal("rotated resumption state mismatch")
	}
	// Sessions from resumed keys actually encrypt/decrypt.
	a, err := NewSecureSession(initResumeKeys, true, 0x1111, 6)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecureSession(respResumeKeys, false, 0x2222, 5)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := a.EncryptMessage(Message{ProtocolID: ProtocolInteraction, Payload: []byte("resumed")})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := b.DecryptMessage(wire)
	if err != nil || string(msg.Payload) != "resumed" {
		t.Fatalf("resumed session msg %+v err=%v", msg, err)
	}
	// Wrong shared secret: MIC verification fails.
	badState := *initState
	badState.SharedSecret = bytes.Repeat([]byte{0x99}, 32)
	badInit, err := NewResumeInitiator(&badState, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, badWire, err := badInit.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := responder.ProcessSigma1Resume(badWire); err == nil {
		t.Fatal("resume with wrong shared secret accepted")
	}
	// Unknown resumption id.
	unknownState := *initState
	unknownState.ResumptionID = bytes.Repeat([]byte{0x55}, 16)
	unknownInit, err := NewResumeInitiator(&unknownState, 5, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, unknownWire, err := unknownInit.Start(func(random []byte) ([]byte, error) {
		return DestinationID(ipk, random, rootPub, 0xFAB1, 0x2222)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := responder.ProcessSigma1Resume(unknownWire); err == nil {
		t.Fatal("resume with unknown id accepted")
	}
}

func commissioningFixtures(t *testing.T) (CommissionerConfig, DeviceConfig) {
	t.Helper()
	paa, paaKey, _ := makeMatterCA(t, "PAA")
	paiPriv, paiPub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := MatterEpochSeconds(time.Now())
	pathLen := uint64(0)
	pai, err := MakeCertificate(dnName("PAI"), paa.Subject, paiPub, []byte{3},
		now-3600, now+365*24*3600, CAExtensions(&pathLen), paaKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	dac, dacKey, _ := makeMatterLeaf(t, dnName("DAC"), pai, paiPriv)
	root, rootKey, _ := makeMatterCA(t, "FabricRoot")
	commissioner := CommissionerConfig{
		Passcode: 20202021, PAARoot: paa,
		FabricRoot: root, FabricRootKey: rootKey,
		FabricID: 0xFAB1, DeviceNodeID: 0x2222, AdminNodeID: 0x1111,
		IPK: bytes.Repeat([]byte{0x42}, 16), AdminVendorID: 0xFFF1,
	}
	device := DeviceConfig{
		Passcode: 20202021, Salt: bytes.Repeat([]byte{0x0A}, 16), Iterations: 1000,
		DAC: dac, DACKey: dacKey, PAI: pai,
	}
	return commissioner, device
}

func TestCommissioningFlow(t *testing.T) {
	commissionerCfg, deviceCfg := commissioningFixtures(t)
	commissioner, err := NewCommissioner(commissionerCfg)
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewCommissioningDevice(deviceCfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := RunCommissioning(commissioner, device)
	if err != nil {
		t.Fatalf("commissioning failed: %v (commissioner %s, device %s)",
			err, commissioner.State(), device.State())
	}
	if commissioner.State() != CommissioningComplete || device.State() != CommissioningComplete {
		t.Fatalf("states %s / %s", commissioner.State(), device.State())
	}
	if result.DeviceNodeID != 0x2222 || len(result.DeviceNOC) == 0 {
		t.Fatalf("result %+v", result)
	}
	noc, err := DecodeOperationalCertificate(result.DeviceNOC)
	if err != nil || noc.NodeID() != 0x2222 || noc.FabricID() != 0xFAB1 {
		t.Fatalf("device NOC %+v err=%v", noc, err)
	}
	if err := ValidateOperationalChain(noc, nil, commissionerCfg.FabricRoot, CertValidationOptions{}); err != nil {
		t.Fatalf("installed NOC does not validate: %v", err)
	}
	// CASE sessions on both sides interoperate after commissioning.
	wire, err := commissioner.CASESession().EncryptMessage(Message{
		ProtocolID: ProtocolInteraction, Opcode: 0x08, Payload: []byte("post-commissioning"),
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := device.CASESession().DecryptMessage(wire)
	if err != nil || string(msg.Payload) != "post-commissioning" {
		t.Fatalf("post-commissioning msg %+v err=%v", msg, err)
	}
	if !bytes.Equal(commissioner.CASEKeys().I2RKey, device.CASEKeys().I2RKey) {
		t.Fatal("CASE keys mismatch after commissioning")
	}
}

func TestCommissioningWrongPasscodeAndUntrustedDAC(t *testing.T) {
	commissionerCfg, deviceCfg := commissioningFixtures(t)
	commissionerCfg.Passcode = 11111111
	commissioner, err := NewCommissioner(commissionerCfg)
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewCommissioningDevice(deviceCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCommissioning(commissioner, device); err == nil {
		t.Fatal("commissioning with wrong passcode succeeded")
	}

	// Device whose DAC chains to a different PAA.
	commissionerCfg, deviceCfg = commissioningFixtures(t)
	otherPAA, otherKey, _ := makeMatterCA(t, "OtherPAA")
	paiPriv, paiPub, err := GenerateP256KeyPair(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := MatterEpochSeconds(time.Now())
	pathLen := uint64(0)
	otherPAI, err := MakeCertificate(dnName("PAI"), otherPAA.Subject, paiPub, []byte{3},
		now-3600, now+365*24*3600, CAExtensions(&pathLen), otherKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherDAC, otherDACKey, _ := makeMatterLeaf(t, dnName("DAC"), otherPAI, paiPriv)
	deviceCfg.DAC, deviceCfg.DACKey, deviceCfg.PAI = otherDAC, otherDACKey, otherPAI
	commissioner, err = NewCommissioner(commissionerCfg)
	if err != nil {
		t.Fatal(err)
	}
	device, err = NewCommissioningDevice(deviceCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCommissioning(commissioner, device); err == nil {
		t.Fatal("commissioning with untrusted DAC succeeded")
	}
	if commissioner.State() != CommissioningFailed {
		t.Fatalf("commissioner state %s, want failed", commissioner.State())
	}
}
