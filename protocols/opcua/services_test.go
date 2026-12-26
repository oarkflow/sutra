package opcua

import (
	"bytes"
	"testing"
)

func TestOpenSecureChannelNone(t *testing.T) {
	req := OpenSecureChannelRequest{
		Header:       RequestHeader{RequestHandle: 42, Timestamp: nowTicks()},
		SecurityMode: SecurityModeNone, ClientNonce: []byte{}, RequestedLifetime: 600000,
	}
	raw, err := EncodeOpenSecureChannelRequest(req, SequenceHeader{SequenceNumber: 1, RequestID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw[:3]) != "OPN" || !bytes.Contains(raw, []byte(SecurityPolicyNone)) {
		t.Fatalf("OPN chunk = % x", raw)
	}
	back, seq, err := DecodeOpenSecureChannelRequest(raw)
	if err != nil || back.Header.RequestHandle != 42 || back.RequestedLifetime != 600000 || seq.RequestID != 7 {
		t.Fatalf("decode OPN = %+v seq=%+v err=%v", back, seq, err)
	}
	// Non-None policy must be rejected.
	bad := bytes.Replace(raw, []byte("SecurityPolicy#None"), []byte("SecurityPolicy#Basic256Sha256"), 1)
	// fix chunk size
	bad[4] = byte(len(bad))
	if _, _, err := DecodeOpenSecureChannelRequest(bad); err == nil {
		t.Fatal("non-None policy accepted")
	}
	if _, err := EncodeOpenSecureChannelRequest(
		OpenSecureChannelRequest{SecurityMode: SecurityModeSignAndEncrypt}, SequenceHeader{}); err == nil {
		t.Fatal("SignAndEncrypt encoded in None-only subset")
	}
}

func TestVariantNodeIDCodecs(t *testing.T) {
	// NodeId smallest encodings: ns0 id 85 -> 00 55; ns2 id 1001 -> 01 02 e903.
	var w writer
	w.nodeID(NumericNodeID(0, 85))
	w.nodeID(NumericNodeID(2, 1001))
	w.nodeID(StringNodeID(2, "Temp"))
	if want := []byte{0x00, 85, 0x01, 2, 0xE9, 0x03}; !bytes.Equal(w.b[:6], want) {
		t.Fatalf("nodeid wire = % x want % x", w.b[:6], want)
	}
	r := &reader{b: w.b}
	if r.nodeID() != NumericNodeID(0, 85) || r.nodeID() != NumericNodeID(2, 1001) ||
		r.nodeID() != StringNodeID(2, "Temp") || r.done() != nil {
		t.Fatalf("nodeid round trip err=%v", r.err)
	}
	// Variant array + null string + DataValue.
	arr := Variant{Type: VarInt32, IsArray: true, Array: []Variant{Int32Variant(1), Int32Variant(-2)}}
	var w2 writer
	w2.variant(arr)
	w2.variant(Variant{Type: VarString, Null: true})
	dv := DataValue{Value: &Variant{Type: VarDouble, Float: 21.5}, HasStatus: true, Status: StatusGood}
	w2.dataValue(dv)
	r2 := &reader{b: w2.b}
	gotArr := r2.variant()
	if !gotArr.IsArray || len(gotArr.Array) != 2 || gotArr.Array[1].Int != -2 {
		t.Fatalf("array variant = %+v", gotArr)
	}
	if got := r2.variant(); !got.Null || got.Type != VarString {
		t.Fatalf("null string variant = %+v", got)
	}
	gotDV := r2.dataValue()
	if gotDV.Value == nil || gotDV.Value.Float != 21.5 || !gotDV.HasStatus || r2.done() != nil {
		t.Fatalf("datavalue = %+v err=%v", gotDV, r2.err)
	}
}

func TestSecureChannelSessionFlow(t *testing.T) {
	temp := NumericNodeID(2, 1001)
	srv := NewSecureChannelServer(map[NodeID]Variant{temp: DoubleVariant(21.5)})

	hello, _ := EncodeHello(Hello{ReceiveBufferSize: 65536, SendBufferSize: 65536,
		EndpointURL: "opc.tcp://localhost:4840"})
	ack, err := srv.HandleChunk(hello)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAck(ack); err != nil {
		t.Fatalf("ACK: %v", err)
	}
	opn, _ := EncodeOpenSecureChannelRequest(OpenSecureChannelRequest{
		Header: RequestHeader{RequestHandle: 1}, SecurityMode: SecurityModeNone,
		RequestedLifetime: 600000}, SequenceHeader{SequenceNumber: 1, RequestID: 1})
	opnResp, err := srv.HandleChunk(opn)
	if err != nil {
		t.Fatal(err)
	}
	osc, seq, err := DecodeOpenSecureChannelResponse(opnResp)
	if err != nil || osc.TokenID == 0 || osc.ChannelID == 0 || seq.RequestID != 1 {
		t.Fatalf("OPN resp = %+v seq=%+v err=%v", osc, seq, err)
	}
	token := osc.TokenID
	send := func(body []byte, reqID uint32) (uint32, []byte) {
		t.Helper()
		raw, err := EncodeServiceMessage(token, SequenceHeader{SequenceNumber: reqID, RequestID: reqID}, body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.HandleChunk(raw)
		if err != nil {
			t.Fatal(err)
		}
		gotToken, gotSeq, typeID, respBody, err := DecodeServiceMessage(resp)
		if err != nil || gotToken != token || gotSeq.RequestID != reqID {
			t.Fatalf("MSG resp token=%d seq=%+v err=%v", gotToken, gotSeq, err)
		}
		return typeID, respBody
	}

	// CreateSession.
	typeID, body := send(EncodeCreateSessionRequest(CreateSessionRequest{
		Header:            RequestHeader{RequestHandle: 2},
		ClientDescription: ApplicationDescription{ApplicationURI: "urn:sutra:test", Name: "Sutra Test"},
		SessionName:       "test", RequestedSessionTimeout: 60000,
	}), 2)
	if typeID != TypeCreateSessionResponse {
		t.Fatalf("create session type = %d", typeID)
	}
	cs, err := DecodeCreateSessionResponse(body)
	if err != nil || cs.Header.RequestHandle != 2 || cs.AuthenticationToken.ID == 0 {
		t.Fatalf("create session = %+v err=%v", cs, err)
	}
	auth := cs.AuthenticationToken

	// Read before ActivateSession -> BadSessionIdInvalid.
	_, body = send(EncodeReadRequest(ReadRequest{
		Header:      RequestHeader{AuthenticationToken: auth, RequestHandle: 3},
		NodesToRead: []ReadValueID{{NodeID: temp, AttributeID: AttributeValue}},
	}), 3)
	rr, err := DecodeReadResponse(body)
	if err != nil || rr.Header.ServiceResult != StatusBadSessionIDInvalid {
		t.Fatalf("pre-activate read = %+v err=%v", rr.Header, err)
	}

	// Activate with anonymous token.
	_, body = send(EncodeActivateSessionRequest(ActivateSessionRequest{
		Header:            RequestHeader{AuthenticationToken: auth, RequestHandle: 4},
		AnonymousPolicyID: "Anonymous", LocaleIDs: []string{"en"},
	}), 4)
	act, err := DecodeActivateSessionResponse(body)
	if err != nil || act.Header.ServiceResult != StatusGood {
		t.Fatalf("activate = %+v err=%v", act.Header, err)
	}

	// Read known + unknown + bad attribute.
	_, body = send(EncodeReadRequest(ReadRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 5},
		NodesToRead: []ReadValueID{
			{NodeID: temp, AttributeID: AttributeValue},
			{NodeID: NumericNodeID(2, 9999), AttributeID: AttributeValue},
			{NodeID: temp, AttributeID: 4},
		},
	}), 5)
	rr, err = DecodeReadResponse(body)
	if err != nil || len(rr.Results) != 3 {
		t.Fatalf("read = %+v err=%v", rr, err)
	}
	if rr.Results[0].Value == nil || rr.Results[0].Value.Float != 21.5 {
		t.Fatalf("read value = %+v", rr.Results[0])
	}
	if rr.Results[1].Status != StatusBadNodeIDUnknown || rr.Results[2].Status != StatusBadAttributeIDInvalid {
		t.Fatalf("read statuses = %#x %#x", rr.Results[1].Status, rr.Results[2].Status)
	}

	// Write then read back; type mismatch rejected per-node.
	newVal := DoubleVariant(23.25)
	_, body = send(EncodeWriteRequest(WriteRequest{
		Header: RequestHeader{AuthenticationToken: auth, RequestHandle: 6},
		NodesToWrite: []WriteValue{
			{NodeID: temp, AttributeID: AttributeValue, Value: DataValue{Value: &newVal}},
			{NodeID: temp, AttributeID: AttributeValue, Value: DataValue{Value: &Variant{Type: VarString, Str: "hot"}}},
		},
	}), 6)
	wr, err := DecodeWriteResponse(body)
	if err != nil || len(wr.Results) != 2 || wr.Results[0] != StatusGood || wr.Results[1] != StatusBadTypeMismatch {
		t.Fatalf("write = %+v err=%v", wr, err)
	}
	_, body = send(EncodeReadRequest(ReadRequest{
		Header:      RequestHeader{AuthenticationToken: auth},
		NodesToRead: []ReadValueID{{NodeID: temp, AttributeID: AttributeValue}},
	}), 7)
	rr, _ = DecodeReadResponse(body)
	if rr.Results[0].Value.Float != 23.25 {
		t.Fatalf("read after write = %+v", rr.Results[0].Value)
	}

	// Wrong token id -> ServiceFault BadSecureChannelIdInvalid.
	raw, _ := EncodeServiceMessage(9999, SequenceHeader{RequestID: 8},
		EncodeReadRequest(ReadRequest{Header: RequestHeader{AuthenticationToken: auth}}))
	resp, err := srv.HandleChunk(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, _, typeID, _, err = DecodeServiceMessage(resp)
	if err != nil || typeID != TypeServiceFault {
		t.Fatalf("wrong-token reply type=%d err=%v", typeID, err)
	}

	// Close session + close channel.
	typeID, _ = send(EncodeCloseSessionRequest(RequestHeader{AuthenticationToken: auth}, true), 9)
	if typeID != TypeCloseSessionResponse {
		t.Fatalf("close session type = %d", typeID)
	}
	clo, _ := EncodeCloseSecureChannel(token, SequenceHeader{RequestID: 10}, RequestHeader{})
	if reply, err := srv.HandleChunk(clo); err != nil || reply != nil {
		t.Fatalf("CLO reply = % x err=%v", reply, err)
	}
}

func TestServiceCodecRoundTrips(t *testing.T) {
	cs := CreateSessionRequest{
		Header:            RequestHeader{RequestHandle: 9},
		ClientDescription: ApplicationDescription{ApplicationURI: "urn:x", Name: "X", DiscoveryURLs: []string{"opc.tcp://h:4840"}},
		EndpointURL:       "opc.tcp://h:4840", SessionName: "s", ClientNonce: []byte{1, 2, 3},
		RequestedSessionTimeout: 30000, MaxResponseMessageSize: 65536,
	}
	back, err := DecodeCreateSessionRequest(EncodeCreateSessionRequest(cs))
	if err != nil || back.SessionName != "s" || back.ClientDescription.Name != "X" ||
		!bytes.Equal(back.ClientNonce, []byte{1, 2, 3}) || back.RequestedSessionTimeout != 30000 {
		t.Fatalf("create session round trip = %+v err=%v", back, err)
	}
	act := ActivateSessionRequest{Header: RequestHeader{AuthenticationToken: NumericNodeID(1, 1001)},
		AnonymousPolicyID: "Anonymous", LocaleIDs: []string{"en", "ne"}}
	backAct, err := DecodeActivateSessionRequest(EncodeActivateSessionRequest(act))
	if err != nil || backAct.AnonymousPolicyID != "Anonymous" || len(backAct.LocaleIDs) != 2 {
		t.Fatalf("activate round trip = %+v err=%v", backAct, err)
	}
	if _, err := DecodeReadRequest(EncodeWriteRequest(WriteRequest{})); err == nil {
		t.Fatal("write body accepted as read")
	}
	// ERR chunk.
	raw, _ := EncodeErrorMessage(StatusBadSecurityPolicyRejected, "nope")
	status, reason, err := DecodeErrorMessage(raw)
	if err != nil || status != StatusBadSecurityPolicyRejected || reason != "nope" {
		t.Fatalf("ERR = %#x %q %v", status, reason, err)
	}
}
