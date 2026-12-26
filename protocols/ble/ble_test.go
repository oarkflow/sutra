package ble

import (
	"bytes"
	"testing"
)

func TestRoundTrips(t *testing.T) {
	pdus := []*PDU{
		ReadRequest(0x002a),
		ReadResponse([]byte{0x64}),
		{Opcode: OpReadBlobRequest, Handle: 0x002a, Offset: 20},
		{Opcode: OpReadBlobResponse, Value: []byte("rest")},
		WriteRequest(0x002b, []byte{1, 0}),
		WriteCommand(0x002b, []byte{2}),
		WriteResponse(),
		Notification(0x002c, []byte{0x10, 0x20}),
		Indication(0x002c, []byte{0x30}),
		{Opcode: OpConfirmation},
		{Opcode: OpExchangeMTURequest, MTU: 247},
		{Opcode: OpExchangeMTUResponse, MTU: 185},
		ErrorResponse(OpReadRequest, 0x002a, ErrReadNotPermitted),
	}
	for _, p := range pdus {
		b, err := EncodePDU(p)
		if err != nil {
			t.Fatalf("encode %+v: %v", p, err)
		}
		got, err := DecodePDU(b)
		if err != nil {
			t.Fatalf("decode %+v: %v", p, err)
		}
		if got.Opcode != p.Opcode || got.Handle != p.Handle || got.Offset != p.Offset ||
			got.MTU != p.MTU || got.RequestOpcode != p.RequestOpcode ||
			got.ErrorCode != p.ErrorCode || !bytes.Equal(got.Value, p.Value) {
			t.Errorf("round trip %+v -> %+v", p, got)
		}
	}
	// Exact wire: read request handle 0x002a little-endian.
	b, _ := EncodePDU(ReadRequest(0x002a))
	if !bytes.Equal(b, []byte{0x0a, 0x2a, 0x00}) {
		t.Errorf("read wire %x", b)
	}
	// Notification: 0x1b handle value.
	b, _ = EncodePDU(Notification(0x000f, []byte{0xaa}))
	if !bytes.Equal(b, []byte{0x1b, 0x0f, 0x00, 0xaa}) {
		t.Errorf("notification wire %x", b)
	}
}

func TestMalformed(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{0x0a},                   // read missing handle
		{0x0a, 0x01},             // read short handle
		{0x0a, 0x01, 0x00, 0x00}, // read extra byte
		{0x12, 0x01},             // write missing handle byte
		{0x13, 0x00},             // write response with param
		{0x02, 0x10, 0x00},       // MTU 16 below minimum
		{0x01, 0x0a, 0x01},       // error response short
		{0x99, 0x00},             // unknown opcode
	} {
		if _, err := DecodePDU(b); err == nil {
			t.Errorf("DecodePDU(%x) succeeded, want error", b)
		}
	}
	if _, err := EncodePDU(&PDU{Opcode: 0x99}); err == nil {
		t.Error("encode unknown opcode succeeded")
	}
	if _, err := EncodePDU(WriteRequest(1, make([]byte, MaxAttributeValue+1))); err == nil {
		t.Error("oversize value encoded")
	}
	if _, err := EncodePDU(&PDU{Opcode: OpExchangeMTURequest, MTU: 10}); err == nil {
		t.Error("tiny MTU encoded")
	}
}
