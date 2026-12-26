package ble

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func pairingPair(t *testing.T, initCfg, respCfg PairingConfig) (*PairingSession, *PairingSession) {
	t.Helper()
	initCfg.Initiator = true
	initiator, err := NewPairingSession(initCfg)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewPairingSession(respCfg)
	if err != nil {
		t.Fatal(err)
	}
	return initiator, responder
}

var (
	addrA = [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01}
	addrB = [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02}
)

func basePairingCfgs(authReq byte) (PairingConfig, PairingConfig) {
	dist := byte(KeyDistEncKey | KeyDistIDKey | KeyDistSignKey)
	init := PairingConfig{
		IOCapability: IOCapNoInputNoOutput, AuthReq: authReq,
		Address: addrA, PeerAddress: addrB,
		InitiatorKeyDist: dist, ResponderKeyDist: dist,
	}
	resp := PairingConfig{
		IOCapability: IOCapNoInputNoOutput, AuthReq: authReq,
		Address: addrB, PeerAddress: addrA,
		InitiatorKeyDist: dist, ResponderKeyDist: dist,
	}
	return init, resp
}

func TestPairingLegacyJustWorksBonding(t *testing.T) {
	store := NewMemoryBondingStore()
	initCfg, respCfg := basePairingCfgs(AuthBonding)
	initCfg.Store = store
	initiator, responder := pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err != nil {
		t.Fatal(err)
	}
	if initiator.Model() != AssociationJustWorks {
		t.Fatalf("model %s", initiator.Model())
	}
	ir, rr := initiator.Result(), responder.Result()
	if ir == nil || rr == nil || len(ir.STK) != 16 || !bytes.Equal(ir.STK, rr.STK) {
		t.Fatalf("STK mismatch %+v %+v", ir, rr)
	}
	// Phase 3: initiator received responder's LTK/IRK/CSRK and
	// identity; responder received initiator's.
	if len(ir.PeerLTK) != 16 || len(ir.PeerIRK) != 16 || len(ir.PeerCSRK) != 16 ||
		ir.PeerIdentity != addrB {
		t.Fatalf("initiator peer keys %+v", ir)
	}
	if len(rr.PeerLTK) != 16 || rr.PeerIdentity != addrA {
		t.Fatalf("responder peer keys %+v", rr)
	}
	if !bytes.Equal(ir.PeerLTK, rr.OwnLTK) || !bytes.Equal(rr.PeerLTK, ir.OwnLTK) {
		t.Fatal("distributed LTKs do not match owners")
	}
	// Bond persisted for the responder identity.
	bond, ok, err := store.Load(0, addrB)
	if err != nil || !ok {
		t.Fatalf("bond load ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(bond.LTK, ir.PeerLTK) || !bytes.Equal(bond.IRK, ir.PeerIRK) {
		t.Fatalf("stored bond %+v", bond)
	}
}

func TestPairingLegacyPasskeyEntry(t *testing.T) {
	initCfg, respCfg := basePairingCfgs(AuthBonding | AuthMITM)
	initCfg.IOCapability = IOCapKeyboardOnly
	respCfg.IOCapability = IOCapDisplayOnly
	passkey := uint32(123456)
	respCfg.Passkey = &passkey // displayed; RunPairing wires it to initiator
	initiator, responder := pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err != nil {
		t.Fatal(err)
	}
	if initiator.Model() != AssociationPasskeyEntry || !initiator.Result().Authenticated {
		t.Fatalf("model %s authenticated %v", initiator.Model(), initiator.Result().Authenticated)
	}
	if !bytes.Equal(initiator.Result().STK, responder.Result().STK) {
		t.Fatal("STK mismatch")
	}
	if displayed, ok := responder.DisplayedPasskey(); !ok || displayed != passkey {
		t.Fatalf("displayed passkey %d ok=%v", displayed, ok)
	}

	// Wrong passkey on the keyboard side fails confirm verification.
	initCfg, respCfg = basePairingCfgs(AuthBonding | AuthMITM)
	initCfg.IOCapability = IOCapKeyboardOnly
	respCfg.IOCapability = IOCapDisplayOnly
	wrong := uint32(654321)
	initCfg.Passkey = &wrong
	respCfg.Passkey = &passkey
	initiator, responder = pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err == nil {
		t.Fatal("pairing with wrong passkey succeeded")
	}
	if responder.Failed() == nil && initiator.Failed() == nil {
		t.Fatal("neither side recorded failure")
	}
}

func TestPairingSecureConnectionsJustWorks(t *testing.T) {
	initCfg, respCfg := basePairingCfgs(AuthBonding | AuthSecureConnection)
	initiator, responder := pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err != nil {
		t.Fatal(err)
	}
	ir, rr := initiator.Result(), responder.Result()
	if !ir.SecureConnections || len(ir.LTK) != 16 || !bytes.Equal(ir.LTK, rr.LTK) ||
		!bytes.Equal(ir.MacKey, rr.MacKey) {
		t.Fatalf("SC result %+v %+v", ir, rr)
	}
	// SC LTK is derived, not distributed: peer LTK fields empty,
	// IRK/CSRK still distributed.
	if ir.PeerLTK != nil || len(ir.PeerIRK) != 16 || len(ir.PeerCSRK) != 16 {
		t.Fatalf("SC distribution %+v", ir)
	}
}

func TestPairingSecureConnectionsNumericComparison(t *testing.T) {
	initCfg, respCfg := basePairingCfgs(AuthBonding | AuthMITM | AuthSecureConnection)
	initCfg.IOCapability = IOCapDisplayYesNo
	respCfg.IOCapability = IOCapDisplayYesNo
	var initValue, respValue uint32
	initCfg.ConfirmNumeric = func(v uint32) bool { initValue = v; return true }
	respCfg.ConfirmNumeric = func(v uint32) bool { respValue = v; return true }
	initiator, responder := pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err != nil {
		t.Fatal(err)
	}
	if initiator.Model() != AssociationNumericComparison {
		t.Fatalf("model %s", initiator.Model())
	}
	if initValue != respValue {
		t.Fatalf("numeric values differ: %06d vs %06d", initValue, respValue)
	}
	if !bytes.Equal(initiator.Result().LTK, responder.Result().LTK) {
		t.Fatal("LTK mismatch")
	}

	// User rejection aborts.
	initCfg, respCfg = basePairingCfgs(AuthBonding | AuthMITM | AuthSecureConnection)
	initCfg.IOCapability = IOCapDisplayYesNo
	respCfg.IOCapability = IOCapKeyboardDisplay
	initCfg.ConfirmNumeric = func(v uint32) bool { return false }
	respCfg.ConfirmNumeric = func(v uint32) bool { return true }
	initiator, responder = pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err == nil {
		t.Fatal("numeric comparison rejection did not abort pairing")
	}
}

func TestPairingSecureConnectionsPasskeyEntry(t *testing.T) {
	initCfg, respCfg := basePairingCfgs(AuthBonding | AuthMITM | AuthSecureConnection)
	initCfg.IOCapability = IOCapKeyboardOnly
	respCfg.IOCapability = IOCapDisplayOnly
	// No passkey configured: RunPairing generates and wires it.
	initiator, responder := pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err != nil {
		t.Fatal(err)
	}
	if initiator.Model() != AssociationPasskeyEntry {
		t.Fatalf("model %s", initiator.Model())
	}
	if !bytes.Equal(initiator.Result().LTK, responder.Result().LTK) {
		t.Fatal("LTK mismatch")
	}
	if _, ok := responder.DisplayedPasskey(); !ok {
		t.Fatal("responder did not expose displayed passkey")
	}

	// Mismatched passkeys fail during the bit rounds / DHKey check.
	initCfg, respCfg = basePairingCfgs(AuthBonding | AuthMITM | AuthSecureConnection)
	initCfg.IOCapability = IOCapKeyboardOnly
	respCfg.IOCapability = IOCapDisplayOnly
	a, b := uint32(111111), uint32(222222)
	initCfg.Passkey = &a
	respCfg.Passkey = &b
	initiator, responder = pairingPair(t, initCfg, respCfg)
	if err := RunPairing(initiator, responder); err == nil {
		t.Fatal("SC passkey mismatch pairing succeeded")
	}
}

func TestSelectAssociationModel(t *testing.T) {
	cases := []struct {
		init, resp byte
		mitm, sc   bool
		want       AssociationModel
	}{
		{IOCapNoInputNoOutput, IOCapKeyboardDisplay, true, true, AssociationJustWorks},
		{IOCapDisplayYesNo, IOCapDisplayYesNo, true, true, AssociationNumericComparison},
		{IOCapDisplayYesNo, IOCapDisplayYesNo, true, false, AssociationJustWorks},
		{IOCapKeyboardOnly, IOCapDisplayOnly, true, true, AssociationPasskeyEntry},
		{IOCapKeyboardDisplay, IOCapKeyboardOnly, true, true, AssociationPasskeyEntry},
		{IOCapDisplayYesNo, IOCapKeyboardDisplay, false, true, AssociationJustWorks},
	}
	for _, c := range cases {
		if got := SelectAssociationModel(c.init, c.resp, c.mitm, c.sc); got != c.want {
			t.Errorf("SelectAssociationModel(%d,%d,mitm=%v,sc=%v)=%s want %s",
				c.init, c.resp, c.mitm, c.sc, got, c.want)
		}
	}
}

func TestBondingStoresAndRPA(t *testing.T) {
	bond := Bond{
		PeerAddressType: 1, PeerAddress: addrB,
		LTK:  bytes.Repeat([]byte{0x01}, 16),
		IRK:  bytes.Repeat([]byte{0x02}, 16),
		CSRK: bytes.Repeat([]byte{0x03}, 16),
		EDIV: 0x1234, Rand: bytes.Repeat([]byte{0x04}, 8),
		KeySize: 16, Authenticated: true, SecureConnections: true,
	}
	stores := map[string]BondingStore{
		"memory": NewMemoryBondingStore(),
		"file":   NewFileBondingStore(filepath.Join(t.TempDir(), "bonds.json")),
	}
	for name, store := range stores {
		if err := store.Save(bond); err != nil {
			t.Fatalf("%s save: %v", name, err)
		}
		loaded, ok, err := store.Load(1, addrB)
		if err != nil || !ok || !bytes.Equal(loaded.LTK, bond.LTK) ||
			!bytes.Equal(loaded.IRK, bond.IRK) || loaded.EDIV != 0x1234 ||
			loaded.CreatedAt.IsZero() {
			t.Fatalf("%s load %+v ok=%v err=%v", name, loaded, ok, err)
		}
		// RPA resolution against the stored IRK.
		rpa, err := GenerateResolvablePrivateAddress(bond.IRK, []byte{0x12, 0x34, 0x56})
		if err != nil {
			t.Fatal(err)
		}
		if !IsResolvablePrivateAddress(rpa) {
			t.Fatalf("%s generated RPA %x not resolvable form", name, rpa)
		}
		resolved, ok, err := ResolveResolvablePrivateAddress(store, rpa)
		if err != nil || !ok || resolved.PeerAddress != addrB {
			t.Fatalf("%s RPA resolve %+v ok=%v err=%v", name, resolved, ok, err)
		}
		// A random RPA does not resolve.
		other, err := GenerateResolvablePrivateAddress(bytes.Repeat([]byte{0x09}, 16), []byte{0x12, 0x34, 0x56})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := ResolveResolvablePrivateAddress(store, other); err != nil || ok {
			t.Fatalf("%s foreign RPA resolved ok=%v err=%v", name, ok, err)
		}
		if err := store.Delete(1, addrB); err != nil {
			t.Fatalf("%s delete: %v", name, err)
		}
		if _, ok, _ := store.Load(1, addrB); ok {
			t.Fatalf("%s bond still present after delete", name)
		}
	}
	// File store persists across instances.
	path := filepath.Join(t.TempDir(), "bonds.json")
	if err := NewFileBondingStore(path).Save(bond); err != nil {
		t.Fatal(err)
	}
	loaded, ok, err := NewFileBondingStore(path).Load(1, addrB)
	if err != nil || !ok || !bytes.Equal(loaded.CSRK, bond.CSRK) {
		t.Fatalf("file persistence %+v ok=%v err=%v", loaded, ok, err)
	}
}

func TestHCICommandEventCodecs(t *testing.T) {
	advParams := LEAdvertisingParameters{
		IntervalMin: 0x00A0, IntervalMax: 0x00A0, Type: 0,
		PeerAddress: ReverseAddress(addrB), ChannelMap: 0x07,
	}
	decoded, err := DecodeLEAdvertisingParameters(EncodeLEAdvertisingParameters(advParams))
	if err != nil || decoded != advParams {
		t.Fatalf("adv params %+v err=%v", decoded, err)
	}
	connParams := LECreateConnectionParams{
		ScanInterval: 0x0060, ScanWindow: 0x0030, PeerAddressType: 1,
		PeerAddress: ReverseAddress(addrB), ConnIntervalMin: 0x0018,
		ConnIntervalMax: 0x0028, SupervisionTimeout: 0x01F4,
	}
	decodedConn, err := DecodeLECreateConnectionParams(EncodeLECreateConnectionParams(connParams))
	if err != nil || decodedConn != connParams {
		t.Fatalf("conn params %+v err=%v", decodedConn, err)
	}
	scanParams := LEScanParameters{Type: 1, Interval: 0x0060, Window: 0x0030}
	decodedScan, err := DecodeLEScanParameters(EncodeLEScanParameters(scanParams))
	if err != nil || decodedScan != scanParams {
		t.Fatalf("scan params %+v err=%v", decodedScan, err)
	}
	encParams := LEStartEncryptionParams{Handle: 0x0040, EDIV: 0x1234}
	copy(encParams.LTK[:], bytes.Repeat([]byte{0x0B}, 16))
	decodedEnc, err := DecodeLEStartEncryptionParams(EncodeLEStartEncryptionParams(encParams))
	if err != nil || decodedEnc != encParams {
		t.Fatalf("enc params %+v err=%v", decodedEnc, err)
	}
	advData, err := LEAdvertisingDataParams([]byte{0x02, 0x01, 0x06})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseLEAdvertisingDataParams(advData)
	if err != nil || !bytes.Equal(parsed, []byte{0x02, 0x01, 0x06}) {
		t.Fatalf("adv data %x err=%v", parsed, err)
	}
	// H4 framing round-trips.
	cmd, err := EncodeHCICommand(HCICommand{Opcode: HCILESetAdvertiseEnable, Params: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	decodedCmd, err := DecodeHCICommand(cmd)
	if err != nil || decodedCmd.Opcode != HCILESetAdvertiseEnable || decodedCmd.Params[0] != 1 {
		t.Fatalf("command %+v err=%v", decodedCmd, err)
	}
	acl, err := EncodeHCIACL(HCIACLData{Handle: 0x0040, PBFlag: 2, Data: []byte("att")})
	if err != nil {
		t.Fatal(err)
	}
	decodedACL, err := DecodeHCIACL(acl)
	if err != nil || decodedACL.Handle != 0x0040 || decodedACL.PBFlag != 2 ||
		string(decodedACL.Data) != "att" {
		t.Fatalf("acl %+v err=%v", decodedACL, err)
	}
	if _, err := DecodeHCIPacket([]byte{0x09, 0x00}); err == nil {
		t.Fatal("bad packet type accepted")
	}
}

func TestHCILoopbackController(t *testing.T) {
	ctrl := NewLoopbackController(ReverseAddress(addrA))
	send := func(opcode uint16, params []byte) [][]byte {
		t.Helper()
		raw, err := EncodeHCICommand(HCICommand{Opcode: opcode, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ctrl.HandlePacket(raw)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	completeStatus := func(resp [][]byte) byte {
		t.Helper()
		ev, err := DecodeHCIEvent(resp[0])
		if err != nil {
			t.Fatal(err)
		}
		cc, err := ParseCommandComplete(ev)
		if err != nil || len(cc.ReturnParams) == 0 {
			t.Fatalf("command complete %+v err=%v", cc, err)
		}
		return cc.ReturnParams[0]
	}

	if status := completeStatus(send(HCIReset, nil)); status != HCIStatusSuccess {
		t.Fatalf("reset status %d", status)
	}
	resp := send(HCIReadBDAddr, nil)
	ev, _ := DecodeHCIEvent(resp[0])
	cc, _ := ParseCommandComplete(ev)
	wantAddr := ReverseAddress(addrA)
	if !bytes.Equal(cc.ReturnParams[1:], wantAddr[:]) {
		t.Fatalf("bd addr %x", cc.ReturnParams)
	}
	// Advertising flow.
	advParams := EncodeLEAdvertisingParameters(LEAdvertisingParameters{
		IntervalMin: 0x00A0, IntervalMax: 0x00A0, ChannelMap: 0x07})
	if status := completeStatus(send(HCILESetAdvertisingParameters, advParams)); status != HCIStatusSuccess {
		t.Fatalf("adv params status %d", status)
	}
	advData, _ := LEAdvertisingDataParams([]byte{0x02, 0x01, 0x06})
	_ = send(HCILESetAdvertisingData, advData)
	_ = send(HCILESetAdvertiseEnable, []byte{1})
	if !ctrl.Advertising() {
		t.Fatal("controller not advertising")
	}
	_ = send(HCILESetAdvertiseEnable, []byte{0})
	if ctrl.Advertising() {
		t.Fatal("controller still advertising")
	}
	// Create connection: command status + LE connection complete.
	connParams := EncodeLECreateConnectionParams(LECreateConnectionParams{
		ScanInterval: 0x0060, ScanWindow: 0x0030, PeerAddressType: 0,
		PeerAddress: ReverseAddress(addrB), ConnIntervalMin: 0x0018,
		ConnIntervalMax: 0x0028, SupervisionTimeout: 0x01F4,
	})
	resp = send(HCILECreateConnection, connParams)
	if len(resp) != 2 {
		t.Fatalf("create connection responses %d", len(resp))
	}
	ev, err := DecodeHCIEvent(resp[1])
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ParseLEConnectionComplete(ev)
	if err != nil || conn.Status != HCIStatusSuccess || conn.PeerAddress != ReverseAddress(addrB) {
		t.Fatalf("connection complete %+v err=%v", conn, err)
	}
	// ACL echo on the connection handle; dropped on unknown handle.
	aclRaw, _ := EncodeHCIACL(HCIACLData{Handle: conn.Handle, PBFlag: 2, Data: []byte("ping")})
	echo, err := ctrl.HandlePacket(aclRaw)
	if err != nil || len(echo) != 1 || !bytes.Equal(echo[0], aclRaw) {
		t.Fatalf("acl echo %x err=%v", echo, err)
	}
	aclRaw, _ = EncodeHCIACL(HCIACLData{Handle: 0x0ABC, PBFlag: 2, Data: []byte("ping")})
	echo, err = ctrl.HandlePacket(aclRaw)
	if err != nil || len(echo) != 0 {
		t.Fatalf("acl unknown handle echo %x err=%v", echo, err)
	}
	// Start encryption, then disconnect.
	encParams := LEStartEncryptionParams{Handle: conn.Handle}
	resp = send(HCILEStartEncryption, EncodeLEStartEncryptionParams(encParams))
	if len(resp) != 2 {
		t.Fatalf("start encryption responses %d", len(resp))
	}
	ev, _ = DecodeHCIEvent(resp[1])
	if ev.Code != HCIEventEncryptionChange {
		t.Fatalf("encryption event code %#x", ev.Code)
	}
	resp = send(HCIDisconnect, []byte{byte(conn.Handle), byte(conn.Handle >> 8), HCIStatusRemoteUserTerminated})
	if len(resp) != 2 {
		t.Fatalf("disconnect responses %d", len(resp))
	}
	ev, _ = DecodeHCIEvent(resp[1])
	if ev.Code != HCIEventDisconnectionComplete {
		t.Fatalf("disconnection event code %#x", ev.Code)
	}
	// Unknown opcode.
	if status := completeStatus(send(0x3FFF, nil)); status != HCIStatusUnknownCommand {
		t.Fatalf("unknown opcode status %d", status)
	}
}

func TestHCILoopbackServeOverPipe(t *testing.T) {
	ctrl := NewLoopbackController(ReverseAddress(addrA))
	host, device := net.Pipe()
	go func() { _ = ctrl.Serve(device) }()
	defer host.Close()
	_ = host.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := EncodeHCICommand(HCICommand{Opcode: HCIReset})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.Write(raw); err != nil {
		t.Fatal(err)
	}
	pkt, err := ReadHCIPacket(host)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := DecodeHCIEvent(append([]byte{pkt.Type}, pkt.Payload...))
	if err != nil {
		t.Fatal(err)
	}
	cc, err := ParseCommandComplete(ev)
	if err != nil || cc.Opcode != HCIReset || cc.ReturnParams[0] != HCIStatusSuccess {
		t.Fatalf("serve reset %+v err=%v", cc, err)
	}
}
