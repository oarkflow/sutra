package ble

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func bhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 4493 AES-CMAC examples.
func TestAESCMACRFC4493(t *testing.T) {
	key := bhex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	cases := []struct{ msg, want string }{
		{"", "bb1d6929e95937287fa37d129b756746"},
		{"6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" + "30c81c46a35ce411", "dfa66747de9ae63030ca32611497c827"},
		{"6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" + "30c81c46a35ce411e5fbc1191a0a52ef" + "f69f2445df4f9b17ad2b417be66c3710", "51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for i, c := range cases {
		got, err := AESCMAC(key, bhex(t, c.msg))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Errorf("case %d: got %x want %s", i, got, c.want)
		}
	}
}

func TestSMPLegacyPairingCrypto(t *testing.T) {
	tk, err := TemporaryKeyFromPasskey(123456)
	if err != nil {
		t.Fatal(err)
	}
	if tk[15] != 0x40 || tk[14] != 0xe2 || tk[13] != 0x01 {
		t.Fatalf("TK from passkey: %x", tk)
	}
	preq := []byte{0x01, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07}
	pres := []byte{0x02, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07}
	ia := bhex(t, "aabbccddeeff")
	ra := bhex(t, "112233445566")
	mrand := bhex(t, "00112233445566778899aabbccddeeff")
	srand := bhex(t, "ffeeddccbbaa99887766554433221100")
	confirm, err := ConfirmC1(tk, mrand, preq, pres, 0, ia, 1, ra)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyConfirmC1(confirm, tk, mrand, preq, pres, 0, ia, 1, ra)
	if err != nil || !ok {
		t.Fatalf("verify c1: %v %v", ok, err)
	}
	// Wrong random / swapped addresses must not verify.
	if ok, _ := VerifyConfirmC1(confirm, tk, srand, preq, pres, 0, ia, 1, ra); ok {
		t.Fatal("c1 verified with wrong random")
	}
	if ok, _ := VerifyConfirmC1(confirm, tk, mrand, preq, pres, 1, ra, 0, ia); ok {
		t.Fatal("c1 verified with swapped addresses")
	}
	stk1, err := DeriveSTK(tk, srand, mrand)
	if err != nil {
		t.Fatal(err)
	}
	stk2, err := DeriveSTK(tk, srand, mrand)
	if err != nil || !bytes.Equal(stk1, stk2) || len(stk1) != 16 {
		t.Fatalf("STK derivation not deterministic: %x %x %v", stk1, stk2, err)
	}
	// s1 ignores the most significant 64 bits of each random.
	mrand2 := append([]byte(nil), mrand...)
	mrand2[0] ^= 0xff
	stk3, _ := DeriveSTK(tk, srand, mrand2)
	if !bytes.Equal(stk1, stk3) {
		t.Fatal("s1 should ignore MSB half of randoms")
	}
}

func TestSMPKeyDerivations(t *testing.T) {
	er := bhex(t, "00112233445566778899aabbccddeeff")
	irk, err := DeriveIRKFromER(er)
	if err != nil {
		t.Fatal(err)
	}
	csrk, err := DeriveCSRKFromER(er)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(irk, csrk) {
		t.Fatal("IRK == CSRK")
	}
	hash, err := RandomAddressHashAH(irk, []byte{0x12, 0x34, 0x56})
	if err != nil || len(hash) != 3 {
		t.Fatalf("ah: %x %v", hash, err)
	}
	ltk, err := DeriveLTKFromERK(er, 0x1234)
	if err != nil || len(ltk) != 16 {
		t.Fatalf("LTK d1: %x %v", ltk, err)
	}
	// f4/f5/f6/g2 smoke + determinism + input sensitivity.
	u := bytes.Repeat([]byte{0x11}, 32)
	v := bytes.Repeat([]byte{0x22}, 32)
	x := bytes.Repeat([]byte{0x33}, 16)
	y := bytes.Repeat([]byte{0x44}, 16)
	f4a, err := ConfirmF4(u, v, x, 0)
	if err != nil {
		t.Fatal(err)
	}
	f4b, _ := ConfirmF4(u, v, x, 1)
	if bytes.Equal(f4a, f4b) {
		t.Fatal("f4 insensitive to Z")
	}
	dhkey := bytes.Repeat([]byte{0x55}, 32)
	a1 := []byte{0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	a2 := []byte{1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	macKey, ltkSC, err := DeriveKeysF5(dhkey, x, y, a1, a2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(macKey, ltkSC) {
		t.Fatal("f5 MacKey == LTK")
	}
	check, err := DHKeyCheckF6(macKey, x, y, make([]byte, 16), []byte{0x01, 0x00, 0x03}, a1, a2)
	if err != nil || len(check) != 16 {
		t.Fatalf("f6: %x %v", check, err)
	}
	g2, err := NumericComparisonG2(u, v, x, y)
	if err != nil {
		t.Fatal(err)
	}
	if g2%1000000 > 999999 {
		t.Fatal("g2 display value out of range")
	}
	ctLTK, err := LTKFromLinkKey(er)
	if err != nil {
		t.Fatal(err)
	}
	ctLK, err := LinkKeyFromLTK(er)
	if err != nil || bytes.Equal(ctLTK, ctLK) {
		t.Fatalf("h6 cross-transport: %x %x %v", ctLTK, ctLK, err)
	}
}

func TestGATTServerDiscoveryAndIO(t *testing.T) {
	srv := NewGATTServer()
	svcUUID, _ := ParseUUID("180f") // Battery Service
	svc, err := srv.AddService(svcUUID, true)
	if err != nil {
		t.Fatal(err)
	}
	levelUUID, _ := ParseUUID("2a19")
	level, err := srv.AddCharacteristic(CharacteristicDef{
		UUID: levelUUID, Properties: PropRead | PropNotify, Value: []byte{87},
	})
	if err != nil {
		t.Fatal(err)
	}
	customUUID, _ := ParseUUID("12345678-1234-5678-1234-56789abcdef0")
	var written []byte
	custom, err := srv.AddCharacteristic(CharacteristicDef{
		UUID: customUUID, Properties: PropRead | PropWrite | PropWriteWithoutResp | PropIndicate,
		Value:   []byte("hello"),
		OnWrite: func(v []byte) error { written = append([]byte(nil), v...); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	roundTrip := func(req *PDU) *PDU {
		t.Helper()
		raw, err := EncodePDU(req)
		if err != nil {
			t.Fatal(err)
		}
		respRaw, err := srv.HandleRequest(raw)
		if err != nil {
			t.Fatal(err)
		}
		if respRaw == nil {
			return nil
		}
		resp, err := DecodePDU(respRaw)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// MTU exchange.
	resp := roundTrip(ExchangeMTURequest(247))
	if resp.Opcode != OpExchangeMTUResponse || srv.MTU() != 247 {
		t.Fatalf("MTU exchange: %+v mtu=%d", resp, srv.MTU())
	}
	// Primary service discovery.
	resp = roundTrip(DiscoverPrimaryServicesRequest(0x0001, 0xffff))
	services, err := ParsePrimaryServices(resp)
	if err != nil || len(services) != 1 || services[0].Handle != svc {
		t.Fatalf("services: %+v %v", services, err)
	}
	// Find by type value (battery service).
	resp = roundTrip(FindByTypeValueRequest(0x0001, 0xffff, UUIDPrimaryService, svcUUID))
	if len(resp.Entries) != 1 || resp.Entries[0].Handle != svc {
		t.Fatalf("find by type value: %+v", resp.Entries)
	}
	// Characteristic discovery (entries of differing UUID length
	// split across responses; resume from the next handle).
	var chars []Characteristic
	for start := services[0].Handle; start <= services[0].EndHandle; {
		resp = roundTrip(DiscoverCharacteristicsRequest(start, services[0].EndHandle))
		if resp.Opcode == OpErrorResponse {
			break
		}
		batch, err := ParseCharacteristics(resp)
		if err != nil || len(batch) == 0 {
			t.Fatalf("characteristics batch: %+v %v", batch, err)
		}
		chars = append(chars, batch...)
		start = batch[len(batch)-1].Handle + 1
	}
	if len(chars) != 2 {
		t.Fatalf("characteristics: %+v", chars)
	}
	if chars[0].ValueHandle != level || chars[1].ValueHandle != custom {
		t.Fatalf("characteristic value handles: %+v", chars)
	}
	// Descriptor discovery includes CCCDs (0x2902).
	var descs []Descriptor
	for start := uint16(0x0001); ; {
		resp = roundTrip(DiscoverDescriptorsRequest(start, 0xffff))
		if resp.Opcode == OpErrorResponse {
			break
		}
		batch, err := ParseDescriptors(resp)
		if err != nil || len(batch) == 0 {
			t.Fatalf("descriptors batch: %+v %v", batch, err)
		}
		descs = append(descs, batch...)
		start = batch[len(batch)-1].Handle + 1
	}
	cccdCount := 0
	var levelCCCD uint16
	for _, d := range descs {
		if bytes.Equal(d.UUID, UUID16(UUIDCCCD)) {
			cccdCount++
			if levelCCCD == 0 {
				levelCCCD = d.Handle
			}
		}
	}
	if cccdCount != 2 {
		t.Fatalf("CCCD count %d, descriptors %+v", cccdCount, descs)
	}
	// Read battery level; write to read-only characteristic fails.
	resp = roundTrip(ReadRequest(level))
	if resp.Opcode != OpReadResponse || !bytes.Equal(resp.Value, []byte{87}) {
		t.Fatalf("read level: %+v", resp)
	}
	resp = roundTrip(WriteRequest(level, []byte{50}))
	if resp.Opcode != OpErrorResponse || resp.ErrorCode != ErrWriteNotPermitted {
		t.Fatalf("write read-only: %+v", resp)
	}
	// Notify before CCCD enable: nothing. After enable: PDU.
	if n, err := srv.Notify(level); err != nil || n != nil {
		t.Fatalf("notify before CCCD: %x %v", n, err)
	}
	resp = roundTrip(WriteRequest(levelCCCD, []byte{0x01, 0x00}))
	if resp.Opcode != OpWriteResponse || srv.CCCDValue(level) != CCCDNotify {
		t.Fatalf("CCCD write: %+v bits=%d", resp, srv.CCCDValue(level))
	}
	if err := srv.SetValue(level, []byte{86}); err != nil {
		t.Fatal(err)
	}
	raw, err := srv.Notify(level)
	if err != nil || raw == nil {
		t.Fatalf("notify: %x %v", raw, err)
	}
	npdu, err := DecodePDU(raw)
	if err != nil || npdu.Opcode != OpNotification || npdu.Handle != level || !bytes.Equal(npdu.Value, []byte{86}) {
		t.Fatalf("notification PDU: %+v %v", npdu, err)
	}
	// Write + read back custom; indicate flow with confirmation.
	resp = roundTrip(WriteRequest(custom, []byte("world")))
	if resp.Opcode != OpWriteResponse || string(written) != "world" {
		t.Fatalf("write custom: %+v written=%q", resp, written)
	}
	resp = roundTrip(ReadRequest(custom))
	if string(resp.Value) != "world" {
		t.Fatalf("read custom: %q", resp.Value)
	}
	// Enable indications on custom (CCCD is the second 0x2902).
	var customCCCD uint16
	for _, d := range descs {
		if bytes.Equal(d.UUID, UUID16(UUIDCCCD)) && d.Handle != levelCCCD {
			customCCCD = d.Handle
		}
	}
	roundTrip(WriteRequest(customCCCD, []byte{0x02, 0x00}))
	ind, err := srv.Indicate(custom)
	if err != nil || ind == nil {
		t.Fatalf("indicate: %x %v", ind, err)
	}
	if again, _ := srv.Indicate(custom); again != nil {
		t.Fatal("second indication before confirmation should be withheld")
	}
	confirmRaw, _ := EncodePDU(&PDU{Opcode: OpConfirmation})
	if respRaw, err := srv.HandleRequest(confirmRaw); err != nil || respRaw != nil {
		t.Fatalf("confirmation handling: %x %v", respRaw, err)
	}
	if ind, err := srv.Indicate(custom); err != nil || ind == nil {
		t.Fatalf("indicate after confirmation: %x %v", ind, err)
	}
	// Unknown handle and read-by-type.
	resp = roundTrip(ReadRequest(0x00ff))
	if resp.Opcode != OpErrorResponse || resp.ErrorCode != ErrInvalidHandle {
		t.Fatalf("read unknown: %+v", resp)
	}
	resp = roundTrip(&PDU{Opcode: OpReadByTypeRequest, StartHandle: 1, EndHandle: 0xffff, UUID: levelUUID})
	if len(resp.Entries) != 1 || resp.Entries[0].Handle != level {
		t.Fatalf("read by type: %+v", resp.Entries)
	}
	// Database helpers.
	if got := srv.FindByUUID(levelUUID); len(got) != 1 || got[0] != level {
		t.Fatalf("FindByUUID: %v", got)
	}
	if got := srv.Services(); len(got) != 1 {
		t.Fatalf("Services: %+v", got)
	}
}
