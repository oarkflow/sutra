package matter

import (
	"bytes"
	"testing"
)

func bytes32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
func bytes65(b byte) []byte {
	out := bytes.Repeat([]byte{b}, 65)
	out[0] = 0x04 // uncompressed point marker
	return out
}

func TestTLVCodec(t *testing.T) {
	// Anonymous structure {1: uint 0x1234, 2: "hi", 3: true}:
	// 15 | 25 01 3412 | 2C 02 02 'hi' | 29 03 | 18
	el := TLVStruct(-1, TLVUint(1, 0x1234), TLVString(2, "hi"), TLVBool(3, true))
	raw, err := EncodeTLV(el)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x15, 0x25, 0x01, 0x34, 0x12, 0x2C, 0x02, 0x02, 'h', 'i', 0x29, 0x03, 0x18}
	if !bytes.Equal(raw, want) {
		t.Fatalf("TLV wire = % x want % x", raw, want)
	}
	back, err := DecodeTLV(raw)
	if err != nil || len(back.Children) != 3 {
		t.Fatalf("DecodeTLV = %+v err=%v", back, err)
	}
	if c, ok := back.Child(1); !ok || c.Uint != 0x1234 {
		t.Fatalf("child1 = %+v", c)
	}
	if c, ok := back.Child(2); !ok || c.Str != "hi" {
		t.Fatalf("child2 = %+v", c)
	}
	// Signed minimal width, null, nested list, long octet string.
	el = TLVList(-1, TLVInt(-1, -5), TLVNullElem(-1), TLVBytes(-1, bytes.Repeat([]byte{7}, 300)))
	raw, err = EncodeTLV(el)
	if err != nil {
		t.Fatal(err)
	}
	back, err = DecodeTLV(raw)
	if err != nil || back.Children[0].Int != -5 || back.Children[1].Type != TLVNull ||
		len(back.Children[2].Bytes) != 300 {
		t.Fatalf("list round trip = %+v err=%v", back.Children, err)
	}
	for _, bad := range [][]byte{{}, {0x15, 0x24}, {0x15, 0x18, 0x00}, {0x1F}} {
		if _, err := DecodeTLV(bad); err == nil {
			t.Fatalf("malformed TLV % x accepted", bad)
		}
	}
}

func TestPASEFraming(t *testing.T) {
	idle := uint16(500)
	req := PBKDFParamRequest{InitiatorRandom: bytes32(1), InitiatorSessionID: 0x1234,
		PasscodeID: 0, HasPBKDFParameters: true,
		InitiatorSessionParams: &SessionParams{IdleRetransTimeout: &idle}}
	raw, err := EncodePBKDFParamRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePBKDFParamRequest(raw)
	if err != nil || !bytes.Equal(back.InitiatorRandom, bytes32(1)) ||
		back.InitiatorSessionID != 0x1234 || !back.HasPBKDFParameters ||
		back.InitiatorSessionParams == nil || *back.InitiatorSessionParams.IdleRetransTimeout != 500 {
		t.Fatalf("PBKDFParamRequest = %+v err=%v", back, err)
	}
	resp := PBKDFParamResponse{InitiatorRandom: bytes32(1), ResponderRandom: bytes32(2),
		ResponderSessionID: 0x5678, Iterations: 1000, Salt: bytes.Repeat([]byte{9}, 16)}
	raw, err = EncodePBKDFParamResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	backResp, err := DecodePBKDFParamResponse(raw)
	if err != nil || backResp.Iterations != 1000 || len(backResp.Salt) != 16 ||
		backResp.ResponderSessionID != 0x5678 {
		t.Fatalf("PBKDFParamResponse = %+v err=%v", backResp, err)
	}
	// Pake1/2/3.
	raw, err = EncodePake1(Pake1{PA: bytes65(3)})
	if err != nil {
		t.Fatal(err)
	}
	if p1, err := DecodePake1(raw); err != nil || len(p1.PA) != 65 {
		t.Fatalf("Pake1 = %v err=%v", len(p1.PA), err)
	}
	raw, _ = EncodePake2(Pake2{PB: bytes65(4), CB: bytes32(5)})
	if p2, err := DecodePake2(raw); err != nil || len(p2.PB) != 65 || len(p2.CB) != 32 {
		t.Fatalf("Pake2 err=%v", err)
	}
	raw, _ = EncodePake3(Pake3{CA: bytes32(6)})
	if p3, err := DecodePake3(raw); err != nil || len(p3.CA) != 32 {
		t.Fatalf("Pake3 err=%v", err)
	}
	if _, err := EncodePake1(Pake1{PA: []byte{1, 2}}); err == nil {
		t.Fatal("short pA encoded")
	}
	if _, err := DecodePBKDFParamRequest(raw); err == nil {
		t.Fatal("Pake3 accepted as PBKDFParamRequest")
	}
}

func TestCASEFramingAndStatusReport(t *testing.T) {
	s1 := Sigma1{InitiatorRandom: bytes32(1), InitiatorSessionID: 7,
		DestinationID: bytes32(2), InitiatorEphPubKey: bytes65(3),
		ResumptionID: bytes.Repeat([]byte{4}, 16), InitiatorResumeMIC: bytes.Repeat([]byte{5}, 16)}
	raw, err := EncodeSigma1(s1)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeSigma1(raw)
	if err != nil || back.InitiatorSessionID != 7 || len(back.ResumptionID) != 16 ||
		!bytes.Equal(back.DestinationID, bytes32(2)) {
		t.Fatalf("Sigma1 = %+v err=%v", back, err)
	}
	raw, _ = EncodeSigma2(Sigma2{ResponderRandom: bytes32(6), ResponderSessionID: 8,
		ResponderEphPubKey: bytes65(7), Encrypted2: []byte{1, 2, 3, 4}})
	back2, err := DecodeSigma2(raw)
	if err != nil || back2.ResponderSessionID != 8 || len(back2.Encrypted2) != 4 {
		t.Fatalf("Sigma2 = %+v err=%v", back2, err)
	}
	raw, _ = EncodeSigma3(Sigma3{Encrypted3: []byte{9, 9}})
	back3, err := DecodeSigma3(raw)
	if err != nil || !bytes.Equal(back3.Encrypted3, []byte{9, 9}) {
		t.Fatalf("Sigma3 = %+v err=%v", back3, err)
	}
	// StatusReport wire: general u16, protocol u32, code u16 (LE).
	sr := EncodeStatusReport(StatusReport{GeneralCode: GeneralSuccess, ProtocolID: ProtocolSecureChannel, ProtocolCode: 0})
	if want := []byte{0, 0, 0, 0, 0, 0, 0, 0}; !bytes.Equal(sr, want) {
		t.Fatalf("status report = % x", sr)
	}
	dec, err := DecodeStatusReport(EncodeStatusReport(StatusReport{
		GeneralCode: GeneralFailure, ProtocolID: 0, ProtocolCode: 2, ProtocolData: []byte{1}}))
	if err != nil || dec.GeneralCode != GeneralFailure || dec.ProtocolCode != 2 || len(dec.ProtocolData) != 1 {
		t.Fatalf("status report decode = %+v err=%v", dec, err)
	}
	// Framing inside a message header: Sigma1 on secure-channel protocol.
	payload, _ := EncodeSigma1(s1)
	msg, err := EncodeMessage(Message{SessionID: 0, Opcode: OpcodeCASESigma1,
		ExchangeID: 3, ProtocolID: ProtocolSecureChannel, Initiator: true, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	decMsg, err := DecodeMessage(msg)
	if err != nil || decMsg.Opcode != OpcodeCASESigma1 || !bytes.Equal(decMsg.Payload, payload) {
		t.Fatalf("sigma1 message = %+v err=%v", decMsg, err)
	}
}

func TestInteractionModelCodecs(t *testing.T) {
	ep, cluster, attr := uint16(1), uint32(0x0006), uint32(0x0000) // OnOff cluster, OnOff attr
	ff := true
	read := IMReadRequest{
		AttributeRequests:  []AttributePath{{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}},
		FabricFiltered:     &ff,
		DataVersionFilters: []DataVersionFilter{{Endpoint: 1, Cluster: 6, DataVersion: 42}},
	}
	raw, err := EncodeIMReadRequest(read)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeIMReadRequest(raw)
	if err != nil || len(back.AttributeRequests) != 1 ||
		*back.AttributeRequests[0].Cluster != 6 || back.FabricFiltered == nil || !*back.FabricFiltered ||
		len(back.DataVersionFilters) != 1 || back.DataVersionFilters[0].DataVersion != 42 {
		t.Fatalf("IM read = %+v err=%v", back, err)
	}
	// Write on/off = true.
	data := TLVBool(-1, true)
	write := IMWriteRequest{WriteRequests: []AttributeData{{
		Path: AttributePath{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}, Data: &data}}}
	raw, err = EncodeIMWriteRequest(write)
	if err != nil {
		t.Fatal(err)
	}
	backW, err := DecodeIMWriteRequest(raw)
	if err != nil || len(backW.WriteRequests) != 1 || backW.WriteRequests[0].Data == nil ||
		!backW.WriteRequests[0].Data.Bool || *backW.WriteRequests[0].Path.Endpoint != 1 {
		t.Fatalf("IM write = %+v err=%v", backW, err)
	}
	// Write response with status.
	raw, _ = EncodeIMWriteResponse(IMWriteResponse{WriteResponses: []AttributeStatus{{
		Path: AttributePath{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}, Status: 0}}})
	backWR, err := DecodeIMWriteResponse(raw)
	if err != nil || len(backWR.WriteResponses) != 1 || backWR.WriteResponses[0].Status != 0 {
		t.Fatalf("IM write resp = %+v err=%v", backWR, err)
	}
	// Subscribe + response.
	sub := IMSubscribeRequest{KeepSubscriptions: true, MinIntervalFloor: 0, MaxIntervalCeiling: 60,
		AttributeRequests: []AttributePath{{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}}}
	raw, _ = EncodeIMSubscribeRequest(sub)
	backS, err := DecodeIMSubscribeRequest(raw)
	if err != nil || !backS.KeepSubscriptions || backS.MaxIntervalCeiling != 60 ||
		len(backS.AttributeRequests) != 1 {
		t.Fatalf("IM subscribe = %+v err=%v", backS, err)
	}
	raw, _ = EncodeIMSubscribeResponse(IMSubscribeResponse{SubscriptionID: 99, MaxInterval: 60})
	backSR, err := DecodeIMSubscribeResponse(raw)
	if err != nil || backSR.SubscriptionID != 99 || backSR.MaxInterval != 60 {
		t.Fatalf("IM subscribe resp = %+v err=%v", backSR, err)
	}
	// ReportData with one data report and one status report.
	subID := uint32(99)
	dv := uint32(43)
	report := IMReportData{SubscriptionID: &subID, AttributeReports: []AttributeReport{
		{Data: &AttributeData{DataVersion: &dv,
			Path: AttributePath{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}, Data: &data}},
		{Status: &AttributeStatus{
			Path: AttributePath{Endpoint: &ep, Cluster: &cluster, Attribute: &attr}, Status: 0x86}},
	}}
	raw, err = EncodeIMReportData(report)
	if err != nil {
		t.Fatal(err)
	}
	backR, err := DecodeIMReportData(raw)
	if err != nil || backR.SubscriptionID == nil || *backR.SubscriptionID != 99 ||
		len(backR.AttributeReports) != 2 ||
		backR.AttributeReports[0].Data == nil || !backR.AttributeReports[0].Data.Data.Bool ||
		*backR.AttributeReports[0].Data.DataVersion != 43 ||
		backR.AttributeReports[1].Status == nil || backR.AttributeReports[1].Status.Status != 0x86 {
		t.Fatalf("IM report = %+v err=%v", backR, err)
	}
}
