package canbus

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestObjectDictionaryAndSDOServer(t *testing.T) {
	od := NewObjectDictionary()
	if err := od.AddStandardObjects(0x00020192, "SutraDrive", 0x1234, 0x5678, 1, 42); err != nil {
		t.Fatal(err)
	}
	if err := od.AddUint16(0x2000, 0, "Target speed", ODReadWrite, 100); err != nil {
		t.Fatal(err)
	}
	if err := od.AddString(0x2001, 0, "Label", ODReadWrite, "hello-canopen-world"); err != nil {
		t.Fatal(err)
	}
	srv := NewSDOServer(5, od)

	// Expedited upload of identity vendor ID.
	req, _ := SDOUploadRequest(5, 0x1018, 1)
	resps, err := srv.Handle(req)
	if err != nil || len(resps) != 1 {
		t.Fatalf("upload %v %v", resps, err)
	}
	msg, err := ParseSDO(resps[0])
	if err != nil || msg.Command != SDOUploadInitiateResponse ||
		binary.LittleEndian.Uint32(msg.Data) != 0x1234 {
		t.Fatalf("vendor id response %+v %v", msg, err)
	}
	// Expedited download then read back.
	dl, _ := SDOExpeditedDownload(5, 0x2000, 0, []byte{0x2C, 0x01}) // 300
	resps, err = srv.Handle(dl)
	if err != nil || len(resps) != 1 {
		t.Fatalf("download %v %v", resps, err)
	}
	if v, err := od.ReadUint16(0x2000, 0); err != nil || v != 300 {
		t.Fatalf("target speed %d %v", v, err)
	}
	// Write to const object aborts read-only; missing object/sub abort.
	dl, _ = SDOExpeditedDownload(5, 0x1000, 0, []byte{1, 2, 3, 4})
	resps, _ = srv.Handle(dl)
	msg, _ = ParseSDO(resps[0])
	if msg.Command != SDOAbort || msg.AbortCode != SDOAbortReadOnly {
		t.Fatalf("const write abort %+v", msg)
	}
	req, _ = SDOUploadRequest(5, 0x9999, 0)
	resps, _ = srv.Handle(req)
	msg, _ = ParseSDO(resps[0])
	if msg.AbortCode != SDOAbortObjectMissing {
		t.Fatalf("missing object abort %+v", msg)
	}
	req, _ = SDOUploadRequest(5, 0x1018, 9)
	resps, _ = srv.Handle(req)
	msg, _ = ParseSDO(resps[0])
	if msg.AbortCode != SDOAbortSubMissing {
		t.Fatalf("missing sub abort %+v", msg)
	}
	// Wrong node rejected.
	req, _ = SDOUploadRequest(6, 0x1000, 0)
	if _, err := srv.Handle(req); err == nil {
		t.Fatal("wrong-node SDO accepted")
	}

	// Segmented upload of the long string.
	req, _ = SDOUploadRequest(5, 0x2001, 0)
	resps, err = srv.Handle(req)
	if err != nil || len(resps) != 1 {
		t.Fatalf("segmented upload init %v %v", resps, err)
	}
	msg, _ = ParseSDO(resps[0])
	if msg.Expedited || msg.TotalSize != uint32(len("hello-canopen-world")) {
		t.Fatalf("segmented init %+v", msg)
	}
	var segments []*SDOMessage
	toggle := false
	for {
		segReq, _ := EncodeSDOUploadSegmentRequest(5, toggle)
		resps, err = srv.Handle(segReq)
		if err != nil || len(resps) != 1 {
			t.Fatalf("segment %v %v", resps, err)
		}
		seg, err := ParseSDO(resps[0])
		if err != nil {
			t.Fatal(err)
		}
		segments = append(segments, seg)
		if seg.Last {
			break
		}
		toggle = !toggle
	}
	data, err := ReassembleSDOSegments(segments)
	if err != nil || string(data) != "hello-canopen-world" {
		t.Fatalf("segmented upload %q %v", data, err)
	}

	// Segmented download of a new label.
	frames, err := SDOSegmentedDownloadFrames(5, 0x2001, 0, []byte("a-brand-new-label-value"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		resps, err = srv.Handle(f)
		if err != nil || len(resps) != 1 {
			t.Fatalf("segmented download %v %v", resps, err)
		}
		ack, _ := ParseSDO(resps[0])
		if ack.Command == SDOAbort {
			t.Fatalf("segmented download aborted 0x%08X", ack.AbortCode)
		}
	}
	if raw, err := od.Read(0x2001, 0); err != nil || string(raw) != "a-brand-new-label-value" {
		t.Fatalf("label after segmented download %q %v", raw, err)
	}
}

func TestPDOMappingFromOD(t *testing.T) {
	od := NewObjectDictionary()
	od.AddUint16(0x2000, 0, "Speed", ODReadWrite, 0x1234)
	od.AddUint8(0x2001, 0, "Flags", ODReadWrite, 0xA5)
	od.AddUint16(0x2002, 0, "Torque", ODReadWrite, 0)
	// TPDO1: speed (16b) + flags (8b); RPDO1: torque (16b).
	if err := od.SetPDOMapping(true, 1, []PDOMappingEntry{
		{Index: 0x2000, SubIndex: 0, BitLength: 16},
		{Index: 0x2001, SubIndex: 0, BitLength: 8},
	}); err != nil {
		t.Fatal(err)
	}
	if err := od.SetPDOMapping(false, 1, []PDOMappingEntry{
		{Index: 0x2002, SubIndex: 0, BitLength: 16},
	}); err != nil {
		t.Fatal(err)
	}
	// Mapping objects are in the OD and readable via SDO semantics.
	mapping, err := od.PDOMapping(true, 1)
	if err != nil || len(mapping) != 2 || mapping[0].Uint32() != 0x20000010 {
		t.Fatalf("mapping %+v %v", mapping, err)
	}
	frame, err := od.EncodePDOFromOD(5, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	node, pdo, transmit, data, err := DecodePDO(frame)
	if err != nil || node != 5 || pdo != 1 || !transmit ||
		len(data) != 3 || data[0] != 0x34 || data[1] != 0x12 || data[2] != 0xA5 {
		t.Fatalf("tpdo node=%d pdo=%d tx=%v data=%x err=%v", node, pdo, transmit, data, err)
	}
	// RPDO unpack into OD.
	rpdo, err := EncodePDO(5, 1, false, []byte{0x78, 0x56})
	if err != nil {
		t.Fatal(err)
	}
	if err := od.DecodePDOToOD(rpdo); err != nil {
		t.Fatal(err)
	}
	if v, _ := od.ReadUint16(0x2002, 0); v != 0x5678 {
		t.Fatalf("torque after RPDO 0x%04X", v)
	}
	if err := od.SetPDOMapping(true, 1, []PDOMappingEntry{{Index: 0x2000, BitLength: 65}}); err == nil {
		t.Fatal("oversize mapping accepted")
	}
}

func TestEMCYProducerConsumer(t *testing.T) {
	od := NewObjectDictionary()
	od.AddStandardObjects(1, "Dev", 1, 2, 3, 4)
	prod := &EMCYProducer{Node: 5, OD: od, InhibitTime: 100 * time.Millisecond}
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	frame, err := prod.RaiseAt(EMCYTemperature, ErrRegGeneric|ErrRegTemperature, [5]byte{1, 2, 3, 4, 5}, now)
	if err != nil || frame == nil || frame.ID != COBEMCY+5 {
		t.Fatalf("raise %v %v", frame, err)
	}
	// Inhibited raise suppressed.
	frame2, err := prod.RaiseAt(EMCYVoltage, ErrRegVoltage, [5]byte{}, now.Add(10*time.Millisecond))
	if err != nil || frame2 != nil {
		t.Fatalf("inhibited raise %v %v", frame2, err)
	}
	// Error register in OD updated.
	if raw, _ := od.Read(0x1001, 0); len(raw) != 1 || raw[0] != ErrRegGeneric|ErrRegTemperature {
		t.Fatalf("error register %x", raw)
	}
	consumer := NewEMCYConsumer()
	var seen []uint16
	consumer.OnEMCY = func(m *EMCYMessage) { seen = append(seen, m.ErrorCode) }
	msg, err := consumer.Handle(frame)
	if err != nil || msg.ErrorCode != EMCYTemperature || msg.Manufacturer[4] != 5 {
		t.Fatalf("consume %+v %v", msg, err)
	}
	if active, ok := consumer.Active(5); !ok || active.ErrorCode != EMCYTemperature {
		t.Fatal("consumer active wrong")
	}
	// Clear -> reset EMCY clears consumer + OD register.
	clearFrame, err := prod.Clear()
	if err != nil || clearFrame == nil {
		t.Fatalf("clear %v %v", clearFrame, err)
	}
	if _, err := consumer.Handle(clearFrame); err != nil {
		t.Fatal(err)
	}
	if _, ok := consumer.Active(5); ok {
		t.Fatal("consumer still active after reset")
	}
	if raw, _ := od.Read(0x1001, 0); raw[0] != 0 {
		t.Fatal("error register not cleared")
	}
	if len(seen) != 2 || seen[1] != EMCYNoError || len(consumer.History()) != 2 {
		t.Fatalf("consumer history %v", seen)
	}
	if _, err := DecodeEMCY(&Frame{ID: 0x700 + 5, Data: make([]byte, 8)}); err == nil {
		t.Fatal("heartbeat decoded as EMCY")
	}
}
