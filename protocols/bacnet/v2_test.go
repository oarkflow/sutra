package bacnet

import (
	"bytes"
	"testing"
)

func TestWhoIsRange(t *testing.T) {
	raw, err := EncodeWhoIsRange(100, 200)
	if err != nil {
		t.Fatal(err)
	}
	low, high, err := DecodeWhoIs(raw)
	if err != nil || low != 100 || high != 200 {
		t.Fatalf("DecodeWhoIs range = %d %d %v", low, high, err)
	}
	if !InWhoIsRange(150, low, high) || InWhoIsRange(99, low, high) || !InWhoIsRange(9999, -1, -1) {
		t.Fatal("InWhoIsRange wrong")
	}
	if _, err := EncodeWhoIsRange(200, 100); err == nil {
		t.Fatal("inverted range encoded")
	}
}

func TestValueCodec(t *testing.T) {
	for _, v := range []Value{
		NullValue(), BoolValue(true), BoolValue(false), UnsignedValue(0),
		UnsignedValue(70000), SignedValue(-5), SignedValue(-70000),
		RealValue(21.5), {Kind: ValueDouble, Double: -1.25},
		StringValue("hello"), EnumeratedValue(3),
		{Kind: ValueOctetStr, Bytes: []byte{1, 2, 3, 4, 5, 6}},
		{Kind: ValueObjectID, ObjectType: 2, Instance: 7},
	} {
		raw, err := EncodeValue(v)
		if err != nil {
			t.Fatalf("encode %+v: %v", v, err)
		}
		back, err := DecodeValue(raw)
		if err != nil {
			t.Fatalf("decode % x: %v", raw, err)
		}
		if back.Kind != v.Kind || back.Bool != v.Bool || back.Unsigned != v.Unsigned ||
			back.Signed != v.Signed || back.Real != v.Real || back.Double != v.Double ||
			back.String != v.String || back.ObjectType != v.ObjectType || back.Instance != v.Instance ||
			!bytes.Equal(back.Bytes, v.Bytes) {
			t.Fatalf("round trip %+v -> % x -> %+v", v, raw, back)
		}
	}
	// Boolean rides in the length field.
	if raw, _ := EncodeValue(BoolValue(true)); !bytes.Equal(raw, []byte{0x11}) {
		t.Fatalf("bool wire = % x", raw)
	}
	// Real 21.5: tag 0x44 + IEEE754 BE.
	if raw, _ := EncodeValue(RealValue(21.5)); !bytes.Equal(raw, []byte{0x44, 0x41, 0xAC, 0x00, 0x00}) {
		t.Fatalf("real wire = % x", raw)
	}
	if _, err := DecodeValue([]byte{0x44, 0x01}); err == nil {
		t.Fatal("truncated real accepted")
	}
}

func TestWritePropertyWire(t *testing.T) {
	pri := byte(8)
	w := WriteProperty{InvokeID: 9, ObjectType: 1, Instance: 3, PropertyID: 85,
		Value: RealValue(22.0), Priority: &pri} // analog-output 3 present-value @ pri 8
	raw, err := EncodeWriteProperty(w)
	if err != nil {
		t.Fatal(err)
	}
	// APDU after BVLC(4)+NPDU(2): 00 05 09 0F 0C <oid> 19 55 3E 44 <float> 3F 49 08
	apdu := raw[6:]
	if apdu[0] != 0x00 || apdu[3] != ServiceWriteProperty || apdu[4] != 0x0C {
		t.Fatalf("write APDU head = % x", apdu)
	}
	if !bytes.Contains(apdu, []byte{0x3E, 0x44}) || apdu[len(apdu)-3] != 0x3F {
		t.Fatalf("write APDU value framing = % x", apdu)
	}
	back, err := DecodeWriteProperty(raw)
	if err != nil || back.InvokeID != 9 || back.ObjectType != 1 || back.Instance != 3 ||
		back.PropertyID != 85 || back.Value.Real != 22.0 || back.Priority == nil || *back.Priority != 8 {
		t.Fatalf("DecodeWriteProperty = %+v err=%v", back, err)
	}
	bad := byte(17)
	w.Priority = &bad
	if _, err := EncodeWriteProperty(w); err == nil {
		t.Fatal("priority 17 encoded")
	}
	// SimpleACK + Error round trips.
	inv, svc, err := DecodeSimpleACK(EncodeSimpleACK(9, ServiceWriteProperty))
	if err != nil || inv != 9 || svc != ServiceWriteProperty {
		t.Fatalf("simple ack = %d %d %v", inv, svc, err)
	}
	be, err := DecodeError(EncodeError(BACnetError{InvokeID: 9, Service: ServiceWriteProperty, ErrorClass: 2, ErrorCode: 31}))
	if err != nil || be.ErrorClass != 2 || be.ErrorCode != 31 {
		t.Fatalf("error pdu = %+v err=%v", be, err)
	}
}

func TestSubscribeCOVAndNotification(t *testing.T) {
	confirmed := true
	lifetime := uint32(300)
	sub := SubscribeCOV{InvokeID: 4, SubscriberProcessID: 77, ObjectType: 2, Instance: 1,
		IssueConfirmed: &confirmed, Lifetime: &lifetime}
	raw, err := EncodeSubscribeCOV(sub)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeSubscribeCOV(raw)
	if err != nil || back.SubscriberProcessID != 77 || back.ObjectType != 2 ||
		back.IssueConfirmed == nil || !*back.IssueConfirmed ||
		back.Lifetime == nil || *back.Lifetime != 300 {
		t.Fatalf("DecodeSubscribeCOV = %+v err=%v", back, err)
	}
	// Cancellation: no [2]/[3].
	cancel, _ := EncodeSubscribeCOV(SubscribeCOV{InvokeID: 5, SubscriberProcessID: 77, ObjectType: 2, Instance: 1})
	back, err = DecodeSubscribeCOV(cancel)
	if err != nil || back.IssueConfirmed != nil || back.Lifetime != nil {
		t.Fatalf("cancel decode = %+v err=%v", back, err)
	}

	notif := COVNotification{Confirmed: true, InvokeID: 6, SubscriberProcessID: 77,
		InitiatingDevice: 1234, ObjectType: 2, Instance: 1, TimeRemaining: 299,
		Values: []COVValue{
			{PropertyID: 85, Value: RealValue(21.5)},
			{PropertyID: 111, Value: BoolValue(true)},
		}}
	raw, err = EncodeCOVNotification(notif)
	if err != nil {
		t.Fatal(err)
	}
	backN, err := DecodeCOVNotification(raw)
	if err != nil || !backN.Confirmed || backN.InvokeID != 6 || backN.InitiatingDevice != 1234 ||
		backN.TimeRemaining != 299 || len(backN.Values) != 2 ||
		backN.Values[0].Value.Real != 21.5 || !backN.Values[1].Value.Bool {
		t.Fatalf("DecodeCOVNotification = %+v err=%v", backN, err)
	}
	// Unconfirmed variant.
	notif.Confirmed = false
	raw, _ = EncodeCOVNotification(notif)
	backN, err = DecodeCOVNotification(raw)
	if err != nil || backN.Confirmed || len(backN.Values) != 2 {
		t.Fatalf("unconfirmed COV = %+v err=%v", backN, err)
	}
}

func TestSegmentationHeadersAndReassembly(t *testing.T) {
	h := APDUHeader{Segmented: true, MoreFollows: true, SegmentedRespOK: true,
		MaxSegments: 4, MaxAPDUCode: 5, InvokeID: 12, SequenceNumber: 2, WindowSize: 4,
		Service: ServiceWriteProperty}
	raw := EncodeConfirmedHeader(h)
	// 0x00|seg|more|segresp = 0x0E, maxseg/apdu 0x45, invoke, seq, window, service.
	if want := []byte{0x0E, 0x45, 12, 2, 4, ServiceWriteProperty}; !bytes.Equal(raw, want) {
		t.Fatalf("confirmed header = % x want % x", raw, want)
	}
	back, err := ParseAPDUHeader(raw)
	if err != nil || !back.Segmented || !back.MoreFollows || !back.SegmentedRespOK ||
		back.SequenceNumber != 2 || back.WindowSize != 4 || back.Service != ServiceWriteProperty ||
		back.HeaderLen != 6 || MaxAPDULengths[back.MaxAPDUCode] != 1476 {
		t.Fatalf("ParseAPDUHeader = %+v err=%v", back, err)
	}
	ack := EncodeComplexACKHeader(APDUHeader{Segmented: true, InvokeID: 12, SequenceNumber: 0, WindowSize: 4, Service: ServiceReadProperty})
	if want := []byte{0x38, 12, 0, 4, ServiceReadProperty}; !bytes.Equal(ack, want) {
		t.Fatalf("complex ack header = % x", ack)
	}
	segAck := EncodeSegmentACK(12, 2, 4, false, true)
	back, err = ParseAPDUHeader(segAck)
	if err != nil || back.PDUType != 4 || !back.Server || back.NegativeACK || back.SequenceNumber != 2 {
		t.Fatalf("segment ack parse = %+v err=%v", back, err)
	}
	// Reassembly: out of order + duplicate.
	r := NewReassembler(8)
	if _, done, err := r.Add(12, 1, true, []byte("world")); err != nil || done {
		t.Fatalf("add seg1 done=%v err=%v", done, err)
	}
	if _, done, _ := r.Add(12, 2, false, []byte("!")); done {
		t.Fatal("done before seg0")
	}
	if _, done, _ := r.Add(12, 1, true, []byte("world")); done {
		t.Fatal("duplicate completed reassembly")
	}
	joined, done, err := r.Add(12, 0, true, []byte("hello "))
	if err != nil || !done || string(joined) != "hello world!" {
		t.Fatalf("reassembled = %q done=%v err=%v", joined, done, err)
	}
	if _, err := ParseAPDUHeader([]byte{0x00, 0x05}); err == nil {
		t.Fatal("truncated header accepted")
	}
}
