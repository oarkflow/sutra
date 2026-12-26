package bacnet

import (
	"bytes"
	"testing"
)

func TestSCMessageCodecAndOptions(t *testing.T) {
	orig := VMAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	dest := VMAC{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	m := NewSCEncapsulatedNPDU(0x1234, &orig, &dest,
		[]byte{0x01, 0x00, 0x10, 0x08}, true)
	m.DestOptions = []SCHeaderOption{
		{Type: 31, MustUnderstand: true, HasData: true, Data: []byte{0xaa, 0xbb}},
		{Type: 5},
	}
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// function, control (orig|dest|dest-opts|data-opts = 0x0f), id
	if raw[0] != SCEncapsulatedNPDU || raw[1] != 0x0f ||
		raw[2] != 0x12 || raw[3] != 0x34 {
		t.Fatalf("header % x", raw[:4])
	}
	got, err := DecodeSCMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if *got.OriginatingVMAC != orig || *got.DestinationVMAC != dest ||
		!bytes.Equal(got.Payload, []byte{0x01, 0x00, 0x10, 0x08}) {
		t.Fatalf("decoded %+v", got)
	}
	if len(got.DestOptions) != 2 || got.DestOptions[0].Type != 31 ||
		!got.DestOptions[0].MustUnderstand ||
		!bytes.Equal(got.DestOptions[0].Data, []byte{0xaa, 0xbb}) ||
		got.DestOptions[1].Type != 5 || got.DestOptions[1].HasData {
		t.Fatalf("dest options %+v", got.DestOptions)
	}
	if len(got.DataOptions) != 1 || got.DataOptions[0].Type != SCOptionSecurePath {
		t.Fatalf("data options %+v", got.DataOptions)
	}
	// Minimal message: heartbeat, no VMACs/options.
	hb, err := NewSCHeartbeat(7, false).Encode()
	if err != nil || !bytes.Equal(hb, []byte{SCHeartbeatRequest, 0x00, 0x00, 0x07}) {
		t.Fatalf("heartbeat % x err=%v", hb, err)
	}
	ack, _ := NewSCHeartbeat(7, true).Encode()
	if ack[0] != SCHeartbeatACK {
		t.Fatal("heartbeat ack function")
	}
	// Malformed: reserved control bits, truncated VMAC, option overrun.
	if _, err := DecodeSCMessage([]byte{0x01, 0x80, 0, 1}); err == nil {
		t.Fatal("reserved control bits accepted")
	}
	if _, err := DecodeSCMessage([]byte{0x01, 0x08, 0, 1, 0x02}); err == nil {
		t.Fatal("truncated VMAC accepted")
	}
	// dest options flag, marker with data flag, length 0x0100 overrun
	if _, err := DecodeSCMessage([]byte{0x01, 0x02, 0, 1, 0x3f, 0x01, 0x00}); err == nil {
		t.Fatal("option length overrun accepted")
	}
	if v, err := ParseVMAC("02:00:00:00:00:07"); err != nil ||
		v.String() != "02:00:00:00:00:07" {
		t.Fatalf("vmac %v err=%v", v, err)
	}
	if !BroadcastVMAC.IsBroadcast() {
		t.Fatal("broadcast VMAC")
	}
}

func TestSCConnectAddressResolutionAndResult(t *testing.T) {
	connect := SCConnect{
		VMAC:          VMAC{0x02, 1, 2, 3, 4, 5},
		MaxBVLCLength: 1600, MaxNPDULength: 1497,
	}
	copy(connect.DeviceUUID[:], []byte("0123456789abcdef"))
	hub := VMAC{0x02, 9, 9, 9, 9, 9}
	req := NewSCConnectRequest(0x00aa, connect, &hub)
	raw, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSCMessage(raw)
	if err != nil || got.Function != SCConnectRequest {
		t.Fatalf("connect req %+v err=%v", got, err)
	}
	parsed, err := DecodeSCConnect(got.Payload)
	if err != nil || *parsed != connect {
		t.Fatalf("connect payload %+v err=%v", parsed, err)
	}
	accept := NewSCConnectAccept(0x00aa, SCConnect{VMAC: hub,
		MaxBVLCLength: 1600, MaxNPDULength: 1497}, &connect.VMAC)
	if accept.Function != SCConnectAccept || accept.MessageID != 0x00aa {
		t.Fatal("connect accept shape")
	}
	if _, err := DecodeSCConnect([]byte{1, 2, 3}); err == nil {
		t.Fatal("short connect payload accepted")
	}

	// Address resolution round trip.
	ar := NewSCAddressResolution(3, connect.VMAC, hub)
	if len(ar.Payload) != 0 || *ar.DestinationVMAC != hub {
		t.Fatal("address resolution shape")
	}
	arACK := NewSCAddressResolutionACK(3, hub, connect.VMAC,
		"wss://node.example/bacnet-sc")
	raw, _ = arACK.Encode()
	got, _ = DecodeSCMessage(raw)
	uri, err := got.AddressResolutionURI()
	if err != nil || uri != "wss://node.example/bacnet-sc" {
		t.Fatalf("uri %q err=%v", uri, err)
	}

	// BVLC-Result ACK and NAK.
	ackMsg := NewSCResult(9, &hub, SCResultPayload{ForFunction: SCConnectRequest})
	got, _ = DecodeSCMessage(mustEncode(t, ackMsg))
	res, err := DecodeSCResult(got.Payload)
	if err != nil || res.NAK || res.ForFunction != SCConnectRequest {
		t.Fatalf("result ack %+v err=%v", res, err)
	}
	nakMsg := NewSCResult(9, &hub, SCResultPayload{
		ForFunction: SCEncapsulatedNPDU, NAK: true, ErrorMarker: 0x3f,
		ErrorClass: 7, ErrorCode: 273, Details: "bad option"})
	got, _ = DecodeSCMessage(mustEncode(t, nakMsg))
	res, err = DecodeSCResult(got.Payload)
	if err != nil || !res.NAK || res.ErrorClass != 7 || res.ErrorCode != 273 ||
		res.Details != "bad option" {
		t.Fatalf("result nak %+v err=%v", res, err)
	}
}

func mustEncode(t *testing.T, m *SCMessage) []byte {
	t.Helper()
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSCWebSocketFraming(t *testing.T) {
	orig := VMAC{0x02, 0, 0, 0, 0, 1}
	m := NewSCEncapsulatedNPDU(0x2222, &orig, &BroadcastVMAC,
		[]byte{0x01, 0x00, 0x10, 0x08}, false)
	// Server frame (unmasked) and client frame (masked).
	for _, mask := range []*[4]byte{nil, {0x11, 0x22, 0x33, 0x44}} {
		frame, err := EncodeSCWebSocketFrame(m, mask)
		if err != nil {
			t.Fatal(err)
		}
		if frame[0] != 0x82 {
			t.Fatalf("frame byte0 %#x", frame[0])
		}
		if mask != nil && frame[1]&0x80 == 0 {
			t.Fatal("client frame not masked")
		}
		got, n, err := DecodeSCWebSocketFrame(frame)
		if err != nil || n != len(frame) || got.MessageID != 0x2222 ||
			!got.DestinationVMAC.IsBroadcast() {
			t.Fatalf("ws round trip %+v n=%d err=%v", got, n, err)
		}
	}
	// Extended payload lengths (126 / 127 forms).
	for _, size := range []int{200, 70000} {
		payload := bytes.Repeat([]byte{0x5a}, size)
		frame := EncodeWSBinaryFrame(payload, nil)
		decoded, n, err := DecodeWSFrame(frame)
		if err != nil || n != len(frame) || !bytes.Equal(decoded.Payload, payload) {
			t.Fatalf("size %d: n=%d err=%v", size, n, err)
		}
	}
	// Two frames back to back walk by consumed count.
	f1 := EncodeWSBinaryFrame([]byte{1}, nil)
	f2 := EncodeWSBinaryFrame([]byte{2, 3}, nil)
	_, n, err := DecodeWSFrame(append(f1, f2...))
	if err != nil || n != len(f1) {
		t.Fatalf("walk n=%d err=%v", n, err)
	}
	// Text frame and fragmented frame rejected for SC.
	if _, _, err := DecodeSCWebSocketFrame(
		encodeWSFrame(WSOpcodeText, []byte("hi"), nil)); err == nil {
		t.Fatal("text frame accepted as SC")
	}
	frag := EncodeWSBinaryFrame([]byte{0x01, 0, 0, 1}, nil)
	frag[0] &^= 0x80
	if _, _, err := DecodeSCWebSocketFrame(frag); err == nil {
		t.Fatal("fragmented frame accepted")
	}
	if _, _, err := DecodeWSFrame([]byte{0x82, 0x05, 0x01}); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

func TestNetworkLayerMessages(t *testing.T) {
	// Who-Is-Router with and without a network.
	for _, m := range []*NetworkMessage{
		{Type: NetWhoIsRouter},
		{Type: NetWhoIsRouter, Network: 42, HasNetwork: true},
		{Type: NetIAmRouter, Networks: []uint16{1, 2, 300}},
		{Type: NetRejectMessage, RejectReason: RejectNoRouterToNetwork,
			RejectNetwork: 77},
		{Type: NetInitializeRouting, Ports: []RoutingTableEntry{
			{Network: 1, PortID: 0, PortInfo: []byte("eth0")},
			{Network: 2, PortID: 1},
		}},
		{Type: NetInitializeRouting}, // query: zero ports
	} {
		raw, err := EncodeNetworkMessage(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeNetworkMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		raw2, err := EncodeNetworkMessage(got)
		if err != nil || !bytes.Equal(raw, raw2) {
			t.Fatalf("round trip type %d: % x vs % x err=%v", m.Type, raw, raw2, err)
		}
	}
	// Addressed NPDU wrap/unwrap.
	hdr := &NPDUHeader{
		HasDestination: true, DestinationNet: 42,
		DestinationMAC: []byte{0x02, 0, 0, 0, 0, 7},
		HasSource:      true, SourceNet: 1, SourceMAC: []byte{0x02, 0, 0, 0, 0, 1},
		HopCount: 255, Priority: 1,
	}
	npdu, err := WrapNetworkMessage(hdr,
		&NetworkMessage{Type: NetWhoIsRouter, Network: 42, HasNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	if npdu[0] != 0x01 || npdu[1]&0x80 == 0 || npdu[1]&0x20 == 0 || npdu[1]&0x08 == 0 {
		t.Fatalf("npdu control %#02x", npdu[1])
	}
	gotHdr, gotMsg, err := UnwrapNetworkMessage(npdu)
	if err != nil || gotHdr.DestinationNet != 42 || gotHdr.SourceNet != 1 ||
		gotHdr.HopCount != 255 || gotHdr.Priority != 1 ||
		gotMsg.Type != NetWhoIsRouter || gotMsg.Network != 42 {
		t.Fatalf("unwrap hdr=%+v msg=%+v err=%v", gotHdr, gotMsg, err)
	}
	// APDU NPDU is not a network message.
	if _, _, err := UnwrapNetworkMessage([]byte{0x01, 0x00, 0x10, 0x08}); err == nil {
		t.Fatal("APDU accepted as network message")
	}
	// Malformed bodies.
	if _, err := DecodeNetworkMessage([]byte{NetIAmRouter, 0x01}); err == nil {
		t.Fatal("odd I-Am-Router accepted")
	}
	if _, err := DecodeNetworkMessage([]byte{NetRejectMessage, 1, 2}); err == nil {
		t.Fatal("short reject accepted")
	}
	if _, err := DecodeNetworkMessage([]byte{NetInitializeRouting, 1, 0, 1}); err == nil {
		t.Fatal("truncated routing port accepted")
	}
}

func TestRouterTable(t *testing.T) {
	table := NewRouterTable()
	table.AddDirect(1, 0)
	routerMAC := []byte{0x02, 0, 0, 0, 0, 0x99}
	// Learn from I-Am-Router; direct network not overwritten.
	reply := table.HandleNetworkMessage(
		&NetworkMessage{Type: NetIAmRouter, Networks: []uint16{1, 42, 43}},
		routerMAC)
	if reply != nil {
		t.Fatal("I-Am-Router should not be answered")
	}
	if r, ok := table.Lookup(1); !ok || !r.Direct {
		t.Fatalf("direct route overwritten %+v", r)
	}
	if r, ok := table.Lookup(42); !ok || !bytes.Equal(r.NextHop, routerMAC) {
		t.Fatalf("learned route %+v", r)
	}
	// Who-Is-Router: known, unknown, general.
	reply = table.HandleNetworkMessage(
		&NetworkMessage{Type: NetWhoIsRouter, Network: 42, HasNetwork: true}, nil)
	if reply == nil || reply.Type != NetIAmRouter ||
		len(reply.Networks) != 1 || reply.Networks[0] != 42 {
		t.Fatalf("who-is answer %+v", reply)
	}
	if reply := table.HandleNetworkMessage(
		&NetworkMessage{Type: NetWhoIsRouter, Network: 99, HasNetwork: true},
		nil); reply != nil {
		t.Fatal("answered unknown network")
	}
	reply = table.HandleNetworkMessage(&NetworkMessage{Type: NetWhoIsRouter}, nil)
	if reply == nil || len(reply.Networks) != 3 {
		t.Fatalf("general who-is answer %+v", reply)
	}
	// Initialize-Routing-Table query -> Ack with snapshot; install -> Ack.
	reply = table.HandleNetworkMessage(
		&NetworkMessage{Type: NetInitializeRouting}, nil)
	if reply == nil || reply.Type != NetInitializeRoutingAck ||
		len(reply.Ports) != 3 {
		t.Fatalf("irt query ack %+v", reply)
	}
	reply = table.HandleNetworkMessage(&NetworkMessage{
		Type:  NetInitializeRouting,
		Ports: []RoutingTableEntry{{Network: 7, PortID: 2, PortInfo: []byte("mstp")}},
	}, nil)
	if reply == nil || len(reply.Ports) != 4 {
		t.Fatalf("irt install ack %+v", reply)
	}
	if r, ok := table.Lookup(7); !ok || r.PortID != 2 || string(r.PortInfo) != "mstp" {
		t.Fatalf("installed route %+v", r)
	}
	// Reject from the next hop drops the learned route; reject from
	// someone else does not.
	table.HandleNetworkMessage(&NetworkMessage{Type: NetRejectMessage,
		RejectReason: RejectNoRouterToNetwork, RejectNetwork: 43},
		[]byte{0x02, 0, 0, 0, 0, 0x55})
	if _, ok := table.Lookup(43); !ok {
		t.Fatal("route dropped by unrelated reject")
	}
	table.HandleNetworkMessage(&NetworkMessage{Type: NetRejectMessage,
		RejectReason: RejectNoRouterToNetwork, RejectNetwork: 43}, routerMAC)
	if _, ok := table.Lookup(43); ok {
		t.Fatal("rejected route retained")
	}
}
