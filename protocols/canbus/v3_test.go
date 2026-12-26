package canbus

import (
	"bytes"
	"testing"
)

func TestSDOExpedited(t *testing.T) {
	// Write 0x12345678 (LE bytes) to 0x6040:00 (controlword-ish).
	f, err := SDOExpeditedDownload(5, 0x6040, 0, []byte{0x78, 0x56, 0x34, 0x12})
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != 0x605 || f.Data[0] != 0x23 ||
		!bytes.Equal(f.Data[1:4], []byte{0x40, 0x60, 0x00}) {
		t.Fatalf("expedited download = id %#x data % x", f.ID, f.Data)
	}
	m, err := ParseSDO(f)
	if err != nil || m.Command != SDODownloadInitiate || !m.Expedited ||
		m.NodeID != 5 || m.Index != 0x6040 ||
		!bytes.Equal(m.Data, []byte{0x78, 0x56, 0x34, 0x12}) {
		t.Fatalf("parsed = %+v %v", m, err)
	}
	// 1-byte write: command byte 0x2F.
	f, _ = SDOExpeditedDownload(5, 0x6040, 0, []byte{0x0F})
	if f.Data[0] != 0x2F {
		t.Fatalf("1-byte cmd = %#x", f.Data[0])
	}
	m, _ = ParseSDO(f)
	if len(m.Data) != 1 || m.Data[0] != 0x0F {
		t.Fatalf("1-byte data = % x", m.Data)
	}
	// Response + upload flow.
	resp, _ := SDOExpeditedDownloadResponse(5, 0x6040, 0)
	if resp.ID != 0x585 || resp.Data[0] != 0x60 {
		t.Fatalf("download resp = %#x % x", resp.ID, resp.Data)
	}
	m, _ = ParseSDO(resp)
	if m.Command != SDODownloadInitiateResponse || m.Index != 0x6040 {
		t.Fatalf("parsed resp = %+v", m)
	}
	req, _ := SDOUploadRequest(5, 0x6041, 0)
	if req.Data[0] != 0x40 {
		t.Fatalf("upload req cmd = %#x", req.Data[0])
	}
	up, _ := SDOExpeditedUploadResponse(5, 0x6041, 0, []byte{0x37, 0x02})
	if up.Data[0] != 0x4B { // scs=2, n=2, e=1, s=1
		t.Fatalf("upload resp cmd = %#x", up.Data[0])
	}
	m, _ = ParseSDO(up)
	if m.Command != SDOUploadInitiateResponse || !bytes.Equal(m.Data, []byte{0x37, 0x02}) {
		t.Fatalf("parsed upload = %+v", m)
	}
	// Abort.
	ab, _ := SDOAbortFrame(5, true, 0x6040, 0, SDOAbortObjectMissing)
	m, err = ParseSDO(ab)
	if err != nil || m.Command != SDOAbort || m.AbortCode != 0x06020000 {
		t.Fatalf("abort = %+v %v", m, err)
	}
	// Errors.
	if _, err := SDOExpeditedDownload(0, 0x6040, 0, []byte{1}); err == nil {
		t.Fatal("node 0 accepted")
	}
	if _, err := SDOExpeditedDownload(5, 0x6040, 0, []byte{1, 2, 3, 4, 5}); err == nil {
		t.Fatal("5-byte expedited accepted")
	}
	if _, err := ParseSDO(&Frame{ID: 0x123, Data: []byte{0x23}}); err == nil {
		t.Fatal("non-SDO COB-ID parsed as SDO")
	}
}

func TestSDOSegmented(t *testing.T) {
	data := []byte("0123456789ABCDEFGHIJ") // 20 bytes -> 3 segments
	frames, err := SDOSegmentedDownloadFrames(7, 0x2000, 1, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 4 { // initiate + 7+7+6
		t.Fatalf("frames = %d", len(frames))
	}
	init, err := ParseSDO(frames[0])
	if err != nil || init.Command != SDODownloadInitiate || init.Expedited ||
		!init.SizeKnown || init.TotalSize != 20 || init.Index != 0x2000 || init.SubIndex != 1 {
		t.Fatalf("initiate = %+v %v", init, err)
	}
	var segs []*SDOMessage
	for _, f := range frames[1:] {
		m, err := ParseSDO(f)
		if err != nil {
			t.Fatal(err)
		}
		segs = append(segs, m)
	}
	if segs[0].Toggle || !segs[1].Toggle || segs[2].Toggle || !segs[2].Last {
		t.Fatalf("toggles = %v %v %v last %v",
			segs[0].Toggle, segs[1].Toggle, segs[2].Toggle, segs[2].Last)
	}
	got, err := ReassembleSDOSegments(segs)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("reassembled = %q %v", got, err)
	}
	// Segment ack + upload segment request codecs.
	ack, _ := SDOSegmentResponse(7, true)
	m, _ := ParseSDO(ack)
	if m.Command != SDODownloadSegmentResponse || !m.Toggle {
		t.Fatalf("seg ack = %+v", m)
	}
	sreq, _ := EncodeSDOUploadSegmentRequest(7, false)
	m, _ = ParseSDO(sreq)
	if m.Command != SDOUploadSegmentRequest || m.Toggle {
		t.Fatalf("upload seg req = %+v", m)
	}
	// Segmented upload sequence.
	upFrames, err := SDOSegmentedUploadFrames(7, 0x2000, 1, data)
	if err != nil {
		t.Fatal(err)
	}
	uinit, _ := ParseSDO(upFrames[0])
	if uinit.Command != SDOUploadInitiateResponse || uinit.TotalSize != 20 {
		t.Fatalf("upload initiate = %+v", uinit)
	}
	segs = nil
	for _, f := range upFrames[1:] {
		m, err := ParseSDO(f)
		if err != nil || m.Command != SDOUploadSegment {
			t.Fatalf("upload segment = %+v %v", m, err)
		}
		segs = append(segs, m)
	}
	got, err = ReassembleSDOSegments(segs)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("upload reassembled = %q %v", got, err)
	}
	// Toggle error detected.
	segs[1].Toggle = false
	if _, err := ReassembleSDOSegments(segs); err == nil {
		t.Fatal("bad toggle accepted")
	}
}

func TestPDOAndMapping(t *testing.T) {
	f, err := EncodePDO(5, 1, true, []byte{0x37, 0x02, 0x00, 0x00})
	if err != nil || f.ID != 0x185 {
		t.Fatalf("TPDO1 = %#x %v", f.ID, err)
	}
	node, pdo, tx, data, err := DecodePDO(f)
	if err != nil || node != 5 || pdo != 1 || !tx || len(data) != 4 {
		t.Fatalf("decode TPDO = %d %d %v %v %v", node, pdo, tx, data, err)
	}
	f, _ = EncodePDO(5, 2, false, []byte{0x0F, 0x00})
	if f.ID != 0x305 {
		t.Fatalf("RPDO2 = %#x", f.ID)
	}
	node, pdo, tx, _, err = DecodePDO(f)
	if err != nil || node != 5 || pdo != 2 || tx {
		t.Fatalf("decode RPDO = %d %d %v %v", node, pdo, tx, err)
	}
	if _, err := EncodePDO(5, 5, true, nil); err == nil {
		t.Fatal("PDO5 accepted")
	}
	if _, _, _, _, err := DecodePDO(&Frame{ID: 0x605, Data: []byte{1}}); err == nil {
		t.Fatal("SDO frame decoded as PDO")
	}
	// Mapping: statusword u16 @0, actual velocity i32 @16, mode i8 @48.
	signals := []PDOSignal{
		{Name: "statusword", BitOffset: 0, BitLength: 16, Value: 0x0237},
		{Name: "velocity", BitOffset: 16, BitLength: 32, Value: 0xFFFFFF9C}, // -100
		{Name: "mode", BitOffset: 48, BitLength: 8, Value: 3},
	}
	payload, err := EncodePDOMapping(signals, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, []byte{0x37, 0x02, 0x9C, 0xFF, 0xFF, 0xFF, 0x03}) {
		t.Fatalf("mapping payload = % x", payload)
	}
	back, err := DecodePDOMapping(payload, []PDOSignal{
		{Name: "statusword", BitOffset: 0, BitLength: 16},
		{Name: "velocity", BitOffset: 16, BitLength: 32},
		{Name: "mode", BitOffset: 48, BitLength: 8},
	})
	if err != nil || back[0].Value != 0x0237 || back[1].Value != 0xFFFFFF9C || back[2].Value != 3 {
		t.Fatalf("mapping back = %+v %v", back, err)
	}
	// Bit-level signal crossing a byte boundary.
	payload, _ = EncodePDOMapping([]PDOSignal{{Name: "x", BitOffset: 4, BitLength: 8, Value: 0xAB}}, 2)
	back, _ = DecodePDOMapping(payload, []PDOSignal{{Name: "x", BitOffset: 4, BitLength: 8}})
	if back[0].Value != 0xAB {
		t.Fatalf("cross-byte signal = %#x", back[0].Value)
	}
	if _, err := EncodePDOMapping([]PDOSignal{{BitOffset: 60, BitLength: 8}}, 8); err == nil {
		t.Fatal("overflowing signal accepted")
	}
}

func TestNMTAndHeartbeat(t *testing.T) {
	f, err := EncodeNMTCommand(NMTStart, 0) // broadcast start
	if err != nil || f.ID != 0 || !bytes.Equal(f.Data, []byte{1, 0}) {
		t.Fatalf("NMT start = %#x % x %v", f.ID, f.Data, err)
	}
	cmd, node, err := DecodeNMTCommand(f)
	if err != nil || cmd != NMTStart || node != 0 {
		t.Fatalf("decode NMT = %d %d %v", cmd, node, err)
	}
	f, _ = EncodeNMTCommand(NMTResetNode, 5)
	if !bytes.Equal(f.Data, []byte{129, 5}) {
		t.Fatalf("NMT reset = % x", f.Data)
	}
	if _, err := EncodeNMTCommand(99, 5); err == nil {
		t.Fatal("NMT command 99 accepted")
	}
	hb, err := EncodeHeartbeat(5, NMTStateOperational)
	if err != nil || hb.ID != 0x705 || !bytes.Equal(hb.Data, []byte{5}) {
		t.Fatalf("heartbeat = %#x % x %v", hb.ID, hb.Data, err)
	}
	node, state, err := DecodeHeartbeat(hb)
	if err != nil || node != 5 || state != NMTStateOperational {
		t.Fatalf("decode heartbeat = %d %d %v", node, state, err)
	}
	boot, _ := EncodeHeartbeat(5, NMTStateBootup)
	if boot.Data[0] != 0 {
		t.Fatal("bootup state wrong")
	}
	if _, err := EncodeHeartbeat(5, 99); err == nil {
		t.Fatal("heartbeat state 99 accepted")
	}
	if _, _, err := DecodeHeartbeat(&Frame{ID: 0x185, Data: []byte{5}}); err == nil {
		t.Fatal("TPDO decoded as heartbeat")
	}
	// Frames survive the SocketCAN codec too.
	wire, err := EncodeFrame(hb)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeFrame(wire)
	if err != nil || back.ID != 0x705 {
		t.Fatalf("socketcan round trip = %+v %v", back, err)
	}
}
