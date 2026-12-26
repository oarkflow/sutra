package ble

import (
	"bytes"
	"testing"
)

func TestMTUNegotiation(t *testing.T) {
	if m, err := NegotiatedMTU(247, 185); err != nil || m != 185 {
		t.Errorf("negotiated %d %v", m, err)
	}
	if m, _ := NegotiatedMTU(1000, 1000); m != MaxMTU {
		t.Errorf("cap %d", m)
	}
	if _, err := NegotiatedMTU(22, 247); err == nil {
		t.Error("below-minimum MTU accepted")
	}
	if MaxValuePayload(23) != 20 || MaxValuePayload(247) != 244 || MaxValuePayload(10) != 0 {
		t.Error("payload sizes wrong")
	}
	b, err := EncodePDU(ExchangeMTURequest(247))
	if err != nil || !bytes.Equal(b, []byte{0x02, 0xf7, 0x00}) {
		t.Errorf("mtu wire %x %v", b, err)
	}
}

func TestDiscoveryRequestsWire(t *testing.T) {
	// Read By Group Type 0x0001..0xffff, UUID 0x2800 (LE: 00 28).
	b, err := EncodePDU(DiscoverPrimaryServicesRequest(0x0001, 0xffff))
	if err != nil || !bytes.Equal(b, []byte{0x10, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28}) {
		t.Fatalf("primary services req %x %v", b, err)
	}
	p, err := DecodePDU(b)
	if err != nil || p.StartHandle != 1 || p.EndHandle != 0xffff || FormatUUID(p.UUID) != "0x2800" {
		t.Fatalf("decoded %+v %v", p, err)
	}
	// Characteristics: 0x08 range, 0x2803.
	b, _ = EncodePDU(DiscoverCharacteristicsRequest(0x000a, 0x000f))
	if !bytes.Equal(b, []byte{0x08, 0x0a, 0x00, 0x0f, 0x00, 0x03, 0x28}) {
		t.Errorf("char req %x", b)
	}
	// Descriptors: Find Information.
	b, _ = EncodePDU(DiscoverDescriptorsRequest(0x0010, 0x0012))
	if !bytes.Equal(b, []byte{0x04, 0x10, 0x00, 0x12, 0x00}) {
		t.Errorf("desc req %x", b)
	}
	// Find By Type Value: primary service with UUID 0x180d (heart rate).
	b, _ = EncodePDU(FindByTypeValueRequest(1, 0xffff, UUIDPrimaryService, UUID16(0x180d)))
	if !bytes.Equal(b, []byte{0x06, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28, 0x0d, 0x18}) {
		t.Errorf("find-by-type-value %x", b)
	}
	p, err = DecodePDU(b)
	if err != nil || FormatUUID(p.Value) != "0x180d" {
		t.Errorf("fbtv decode %+v %v", p, err)
	}
	// 128-bit UUID request round-trip + canonical formatting.
	uuid, err := ParseUUID("0000180d-0000-1000-8000-00805f9b34fb")
	if err != nil {
		t.Fatal(err)
	}
	if FormatUUID(uuid) != "0000180d-0000-1000-8000-00805f9b34fb" {
		t.Errorf("uuid format %s", FormatUUID(uuid))
	}
	b, err = EncodePDU(&PDU{Opcode: OpReadByTypeRequest, StartHandle: 1, EndHandle: 9, UUID: uuid})
	if err != nil || len(b) != 21 {
		t.Fatalf("128-bit req %x %v", b, err)
	}
	p, err = DecodePDU(b)
	if err != nil || !bytes.Equal(p.UUID, uuid) {
		t.Errorf("128-bit decode %+v %v", p, err)
	}
	// Invalid ranges / UUID lengths.
	for _, bad := range []*PDU{
		DiscoverPrimaryServicesRequest(0, 9),
		DiscoverPrimaryServicesRequest(9, 8),
		{Opcode: OpReadByTypeRequest, StartHandle: 1, EndHandle: 9, UUID: []byte{1, 2, 3}},
		{Opcode: OpFindByTypeValueRequest, StartHandle: 1, EndHandle: 9, UUID: uuid},
	} {
		if _, err := EncodePDU(bad); err == nil {
			t.Errorf("EncodePDU(%+v) succeeded", bad)
		}
	}
}

func TestDiscoveryResponses(t *testing.T) {
	// Primary services: entry len 6; svc 0x0001..0x0009 UUID 0x1800,
	// svc 0x000a..0x000f UUID 0x180d.
	wire := []byte{0x11, 0x06, 0x01, 0x00, 0x09, 0x00, 0x00, 0x18, 0x0a, 0x00, 0x0f, 0x00, 0x0d, 0x18}
	p, err := DecodePDU(wire)
	if err != nil {
		t.Fatal(err)
	}
	svcs, err := ParsePrimaryServices(p)
	if err != nil || len(svcs) != 2 || svcs[1].Handle != 0x000a || svcs[1].EndHandle != 0x000f ||
		FormatUUID(svcs[1].UUID) != "0x180d" {
		t.Fatalf("services %+v %v", svcs, err)
	}
	if again, err := EncodePDU(p); err != nil || !bytes.Equal(again, wire) {
		t.Errorf("re-encode %x %v", again, err)
	}

	// Characteristics: entry len 7 (handle + props + value handle + uuid16).
	// decl 0x000b, props read|notify, value handle 0x000c, UUID 0x2a37.
	wire = []byte{0x09, 0x07, 0x0b, 0x00, PropRead | PropNotify, 0x0c, 0x00, 0x37, 0x2a}
	p, err = DecodePDU(wire)
	if err != nil {
		t.Fatal(err)
	}
	chars, err := ParseCharacteristics(p)
	if err != nil || len(chars) != 1 || chars[0].ValueHandle != 0x000c ||
		chars[0].Properties != PropRead|PropNotify || FormatUUID(chars[0].UUID) != "0x2a37" {
		t.Fatalf("chars %+v %v", chars, err)
	}
	if again, _ := EncodePDU(p); !bytes.Equal(again, wire) {
		t.Errorf("char re-encode %x", again)
	}

	// Descriptors: Find Information format 1, CCCD 0x2902 at 0x000d.
	wire = []byte{0x05, 0x01, 0x0d, 0x00, 0x02, 0x29}
	p, err = DecodePDU(wire)
	if err != nil {
		t.Fatal(err)
	}
	descs, err := ParseDescriptors(p)
	if err != nil || len(descs) != 1 || FormatUUID(descs[0].UUID) != "0x2902" {
		t.Fatalf("descs %+v %v", descs, err)
	}
	if again, _ := EncodePDU(p); !bytes.Equal(again, wire) {
		t.Errorf("desc re-encode %x", again)
	}
	// Format 2 (128-bit descriptor UUID) built via encode.
	uuid, _ := ParseUUID("12345678-1234-5678-1234-56789abcdef0")
	p2 := &PDU{Opcode: OpFindInformationResponse, Entries: []DiscoveryEntry{{Handle: 0x20, UUID: uuid}}}
	b, err := EncodePDU(p2)
	if err != nil || b[1] != 2 || len(b) != 20 {
		t.Fatalf("format2 %x %v", b, err)
	}
	back, err := DecodePDU(b)
	if err != nil || FormatUUID(back.Entries[0].UUID) != "12345678-1234-5678-1234-56789abcdef0" {
		t.Errorf("format2 decode %+v %v", back, err)
	}

	// Find By Type Value response: handle/end pairs.
	wire = []byte{0x07, 0x0a, 0x00, 0x0f, 0x00}
	p, err = DecodePDU(wire)
	if err != nil || len(p.Entries) != 1 || p.Entries[0].EndHandle != 0x000f {
		t.Fatalf("fbtv resp %+v %v", p, err)
	}

	// Malformed discovery PDUs.
	for _, bad := range [][]byte{
		{0x11, 0x06, 0x01, 0x00},                   // truncated entry
		{0x11, 0x00},                               // zero entry length
		{0x11, 0x03, 0x01, 0x00, 0x09},             // entry shorter than header
		{0x05, 0x03, 0x01, 0x00, 0x02, 0x29},       // bad format
		{0x05, 0x01, 0x01, 0x00, 0x02},             // truncated descriptor
		{0x07, 0x01, 0x00, 0x02},                   // truncated pair
		{0x10, 0x09, 0x00, 0x08, 0x00, 0x00, 0x28}, // start > end
		{0x08, 0x01, 0x00, 0x09, 0x00, 0x01},       // UUID 1 byte
		{0x04, 0x01, 0x00},                         // find info short
	} {
		if _, err := DecodePDU(bad); err == nil {
			t.Errorf("DecodePDU(%x) succeeded", bad)
		}
	}
	// Mixed-length values cannot encode (spec: one entry length).
	if _, err := EncodePDU(&PDU{Opcode: OpReadByTypeResponse, Entries: []DiscoveryEntry{
		{Handle: 1, Value: []byte{1}}, {Handle: 2, Value: []byte{1, 2}},
	}}); err == nil {
		t.Error("mixed value lengths encoded")
	}
	if _, err := EncodePDU(&PDU{Opcode: OpReadByGroupTypeResponse}); err == nil {
		t.Error("empty discovery response encoded")
	}
}

func TestSMPCodec(t *testing.T) {
	// Pairing Request: NoInputNoOutput, no OOB, bonding+SC, 16-byte
	// key, distribute enc+id both ways.
	req := PairingRequest(IOCapNoInputNoOutput, 0, AuthBonding|AuthSecureConnection, 16,
		KeyDistEncKey|KeyDistIDKey, KeyDistEncKey|KeyDistIDKey)
	b, err := EncodeSMP(req)
	if err != nil || !bytes.Equal(b, []byte{0x01, 0x03, 0x00, 0x09, 0x10, 0x03, 0x03}) {
		t.Fatalf("pairing req %x %v", b, err)
	}
	got, err := DecodeSMP(b)
	if err != nil || got.AuthReq != AuthBonding|AuthSecureConnection || got.MaxEncryptionKeySize != 16 {
		t.Fatalf("pairing decode %+v %v", got, err)
	}
	msgs := []*SMPMessage{
		{Code: SMPCodePairingResponse, IOCapability: IOCapKeyboardDisplay, AuthReq: AuthBonding | AuthMITM, MaxEncryptionKeySize: 16, InitiatorKeyDist: 7, ResponderKeyDist: 7},
		{Code: SMPCodePairingConfirm, Value: bytes.Repeat([]byte{0xab}, 16)},
		{Code: SMPCodePairingRandom, Value: bytes.Repeat([]byte{0x01}, 16)},
		{Code: SMPCodePairingFailed, Reason: FailConfirmValue},
		{Code: SMPCodeEncryptionInformation, Value: bytes.Repeat([]byte{0x02}, 16)},
		{Code: SMPCodeMasterIdentification, EDIV: 0x1234, Rand: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{Code: SMPCodeIdentityInformation, Value: bytes.Repeat([]byte{0x03}, 16)},
		{Code: SMPCodeIdentityAddressInfo, AddressType: 1, Address: []byte{6, 5, 4, 3, 2, 1}},
		{Code: SMPCodeSigningInformation, Value: bytes.Repeat([]byte{0x04}, 16)},
		{Code: SMPCodeSecurityRequest, AuthReq: AuthBonding | AuthMITM},
		{Code: SMPCodePairingPublicKey, Value: bytes.Repeat([]byte{0x05}, 64)},
		{Code: SMPCodePairingDHKeyCheck, Value: bytes.Repeat([]byte{0x06}, 16)},
		{Code: SMPCodePairingKeypressNotify, KeypressType: KeypressDigitEntered},
	}
	for _, m := range msgs {
		enc, err := EncodeSMP(m)
		if err != nil {
			t.Fatalf("encode code %#02x: %v", m.Code, err)
		}
		dec, err := DecodeSMP(enc)
		if err != nil {
			t.Fatalf("decode code %#02x: %v", m.Code, err)
		}
		enc2, _ := EncodeSMP(dec)
		if !bytes.Equal(enc, enc2) {
			t.Errorf("code %#02x round trip %x -> %x", m.Code, enc, enc2)
		}
	}
	// EDIV little-endian on the wire.
	enc, _ := EncodeSMP(&SMPMessage{Code: SMPCodeMasterIdentification, EDIV: 0x1234, Rand: make([]byte, 8)})
	if enc[1] != 0x34 || enc[2] != 0x12 {
		t.Errorf("EDIV wire %x", enc)
	}
	for _, bad := range [][]byte{
		nil,
		{0x01, 0x03, 0x00}, // pairing req short
		{0x01, 0x09, 0x00, 0x01, 0x10, 0x03, 0x03}, // bad IO cap
		{0x01, 0x03, 0x00, 0x01, 0x06, 0x03, 0x03}, // key size 6
		{0x03, 0x01, 0x02},                         // confirm short
		{0x05, 0x00},                               // reason 0
		{0x05, 0x7f},                               // reason out of range
		{0x0c, 0x01},                               // public key short
		{0x09, 0x02, 1, 2, 3, 4, 5, 6},             // address type 2
		{0x7f, 0x00},                               // unknown code
	} {
		if _, err := DecodeSMP(bad); err == nil {
			t.Errorf("DecodeSMP(%x) succeeded", bad)
		}
	}
	if _, err := EncodeSMP(&SMPMessage{Code: SMPCodePairingConfirm, Value: []byte{1}}); err == nil {
		t.Error("short confirm encoded")
	}
}
