package bacnet

import (
	"bytes"
	"testing"
)

func TestWhoIsIAmWire(t *testing.T) {
	who := EncodeWhoIs()
	// BVLC broadcast, len 8, NPDU 01 00, unconfirmed 0x10, Who-Is 0x08.
	if want := []byte{0x81, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08}; !bytes.Equal(who, want) {
		t.Fatalf("Who-Is = % x, want % x", who, want)
	}
	low, high, err := DecodeWhoIs(who)
	if err != nil || low != -1 || high != -1 {
		t.Fatalf("DecodeWhoIs = %d %d %v", low, high, err)
	}

	iam := EncodeIAm(IAm{DeviceInstance: 1234, MaxAPDU: 1476, Segmentation: 3, VendorID: 42})
	back, err := DecodeIAm(iam)
	if err != nil || back.DeviceInstance != 1234 || back.MaxAPDU != 1476 || back.VendorID != 42 || back.Segmentation != 3 {
		t.Fatalf("DecodeIAm = %+v, %v", back, err)
	}
	if _, err := DecodeIAm(who); err == nil {
		t.Fatal("Who-Is accepted as I-Am")
	}
}

func TestReadPropertyWire(t *testing.T) {
	req := ReadProperty{InvokeID: 7, ObjectType: 2, Instance: 1, PropertyID: 85} // analog-input 1, present-value
	raw := EncodeReadProperty(req)
	// BVLC unicast, NPDU expecting reply, confirmed APDU, service 0x0C,
	// [0] object id (type2<<22|1 = 0x00800001), [1] property 85 (0x19 0x55).
	wantTail := []byte{0x01, 0x20, 0x00, 0x05, 0x07, 0x0C, 0x0C, 0x00, 0x80, 0x00, 0x01, 0x19, 0x55}
	if !bytes.Equal(raw[4:], wantTail) {
		t.Fatalf("ReadProperty payload = % x, want % x", raw[4:], wantTail)
	}
	back, err := DecodeReadProperty(raw)
	if err != nil || back != req {
		t.Fatalf("DecodeReadProperty = %+v, %v", back, err)
	}

	ack := EncodeReadPropertyACK(req, 21.5)
	backReq, val, err := DecodeReadPropertyACK(ack)
	if err != nil || backReq != req || val != 21.5 {
		t.Fatalf("ACK = %+v %v %v", backReq, val, err)
	}

	for _, bad := range [][]byte{{}, {0x81}, {0x82, 0x0B, 0, 4}, raw[:len(raw)-1]} {
		if _, err := DecodeReadProperty(bad); err == nil {
			t.Fatalf("malformed frame % x accepted", bad)
		}
	}
}
