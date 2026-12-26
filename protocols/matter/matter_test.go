package matter

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMessageRoundTrip(t *testing.T) {
	m := Message{
		HasSource: true, SessionID: 0x1234, SecurityFlags: 0,
		MessageCounter: 99, SourceNodeID: 0x1122334455667788,
		DestType: DestNode, DestNodeID: 0x99AABBCCDDEEFF00,
		Opcode: 0x08, ExchangeID: 7, ProtocolID: ProtocolInteraction,
		Initiator: true, Payload: []byte{0x15, 0x36},
	}
	raw, err := EncodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	// flags: version0 | S(0x04) | DSIZ node(2) = 0x06; session LE; counter LE.
	if raw[0] != 0x06 || binary.LittleEndian.Uint16(raw[1:3]) != 0x1234 ||
		binary.LittleEndian.Uint32(raw[4:8]) != 99 {
		t.Fatalf("header bytes = % x", raw[:8])
	}
	back, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.SessionID != m.SessionID || back.SourceNodeID != m.SourceNodeID ||
		back.DestNodeID != m.DestNodeID || back.Opcode != m.Opcode ||
		back.ExchangeID != m.ExchangeID || back.ProtocolID != m.ProtocolID ||
		!back.Initiator || !bytes.Equal(back.Payload, m.Payload) {
		t.Fatalf("round trip = %+v", back)
	}

	// Group destination + vendor id.
	g := Message{DestType: DestGroup, DestGroupID: 0xBEEF, HasVendorID: true,
		VendorID: 0xFFF1, ProtocolID: ProtocolSecureChannel, Opcode: 0x20}
	raw, err = EncodeMessage(g)
	if err != nil {
		t.Fatal(err)
	}
	back, err = DecodeMessage(raw)
	if err != nil || back.DestGroupID != 0xBEEF || back.VendorID != 0xFFF1 || !back.HasVendorID {
		t.Fatalf("group round trip = %+v, %v", back, err)
	}
}

func TestMessageMalformed(t *testing.T) {
	for _, bad := range [][]byte{{}, {0x00, 1, 2}, make([]byte, 13)} {
		if _, err := DecodeMessage(bad); err == nil {
			t.Fatalf("short message % x accepted", bad)
		}
	}
	// DSIZ=3 is reserved/invalid.
	bad := make([]byte, 20)
	bad[0] = 0x03
	if _, err := DecodeMessage(bad); err == nil {
		t.Fatal("invalid DSIZ accepted")
	}
	// Truncated source node id.
	raw, _ := EncodeMessage(Message{HasSource: true})
	if _, err := DecodeMessage(raw[:10]); err == nil {
		t.Fatal("truncated message accepted")
	}
	if _, err := EncodeMessage(Message{Version: 16}); err == nil {
		t.Fatal("oversize version encoded")
	}
}
