package dicom

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestExplicitVRDatasetWire(t *testing.T) {
	ds := &Dataset{}
	ds.Set(StringElement(TagPatientName, "PN", "Doe^John"))        // 8 bytes
	ds.Set(StringElement(TagPatientID, "LO", "12345"))             // 5 -> padded space
	ds.Set(StringElement(TagSOPClassUID, "UI", SOPCTImageStorage)) // 25 -> padded NUL
	ds.Set(Element{Tag: TagPixelData, VR: "OB", Value: []byte{1, 2, 3}})
	raw, err := EncodeDataset(ds)
	if err != nil {
		t.Fatal(err)
	}
	// First element (0008,0016) UI: tag LE, "UI", length 26 (25+NUL pad).
	if !bytes.Equal(raw[:8], []byte{0x08, 0x00, 0x16, 0x00, 'U', 'I', 26, 0}) {
		t.Fatalf("UI header = % x", raw[:8])
	}
	if raw[8+25] != 0 {
		t.Fatalf("UI pad byte = %q, want NUL", raw[8+25])
	}
	// PatientName element exact bytes somewhere in stream.
	wantPN := append([]byte{0x10, 0x00, 0x10, 0x00, 'P', 'N', 8, 0}, []byte("Doe^John")...)
	if !bytes.Contains(raw, wantPN) {
		t.Fatalf("PN element missing in % x", raw)
	}
	// OB is a long VR: reserved u16 + u32 length (3 -> 4 padded).
	wantOB := []byte{0xE0, 0x7F, 0x10, 0x00, 'O', 'B', 0, 0, 4, 0, 0, 0, 1, 2, 3, 0}
	if !bytes.HasSuffix(raw, wantOB) {
		t.Fatalf("OB element = % x", raw[len(raw)-len(wantOB):])
	}
	back, err := DecodeDataset(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.GetString(TagPatientName) != "Doe^John" || back.GetString(TagPatientID) != "12345" ||
		back.GetString(TagSOPClassUID) != SOPCTImageStorage {
		t.Fatalf("decoded = %+v", back.Elements)
	}
	if e, ok := back.Get(TagPixelData); !ok || !bytes.Equal(e.Value, []byte{1, 2, 3, 0}) {
		t.Fatalf("pixel data = % x", e.Value)
	}
	// Malformed: unknown VR, truncated value, undefined length.
	for _, bad := range [][]byte{
		{0x10, 0x00, 0x10, 0x00, 'Z', 'Z', 0, 0},
		{0x10, 0x00, 0x10, 0x00, 'P', 'N', 8, 0, 'D', 'o'},
		{0xE0, 0x7F, 0x10, 0x00, 'O', 'B', 0, 0, 0xFF, 0xFF, 0xFF, 0xFF},
		{0x10, 0x00, 0x10},
	} {
		if _, err := DecodeDataset(bad); err == nil {
			t.Errorf("DecodeDataset(% x) succeeded", bad)
		}
	}
	if _, err := EncodeDataset(&Dataset{Elements: []Element{{Tag: TagPatientName, VR: "ZZ"}}}); err == nil {
		t.Error("unknown VR encoded")
	}
}

func TestSequenceItems(t *testing.T) {
	item := &Dataset{}
	item.Set(StringElement(TagModality, "CS", "CT"))
	seq, err := EncodeSequence([]*Dataset{item, item})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seq[:4], []byte{0xFE, 0xFF, 0x00, 0xE0}) {
		t.Fatalf("item tag = % x", seq[:4])
	}
	items, err := DecodeSequence(seq)
	if err != nil || len(items) != 2 || items[0].GetString(TagModality) != "CT" {
		t.Fatalf("items = %v, %v", items, err)
	}
}

func TestCEchoCommandWire(t *testing.T) {
	req := NewCEchoRequest(7)
	cmd, data, err := EncodeDIMSE(req)
	if err != nil || data != nil {
		t.Fatalf("encode echo = %v data %x", err, data)
	}
	// (0000,0000) UL group length covering the rest.
	if !bytes.Equal(cmd[:8], []byte{0, 0, 0, 0, 4, 0, 0, 0}) {
		t.Fatalf("group length header = % x", cmd[:8])
	}
	if int(binary.LittleEndian.Uint32(cmd[8:12])) != len(cmd)-12 {
		t.Fatalf("group length %d != %d", binary.LittleEndian.Uint32(cmd[8:12]), len(cmd)-12)
	}
	// Implicit VR: (0000,0100) length 2 value 0x0030, no VR letters.
	want := []byte{0x00, 0x00, 0x00, 0x01, 2, 0, 0, 0, 0x30, 0x00}
	if !bytes.Contains(cmd, want) {
		t.Fatalf("command field element missing in % x", cmd)
	}
	back, err := DecodeDIMSE(cmd, nil)
	if err != nil || back.CommandField != CommandCEchoRQ || back.MessageID != 7 ||
		back.SOPClassUID != SOPVerification || back.DataSet != nil {
		t.Fatalf("decoded echo = %+v, %v", back, err)
	}
	rsp := NewCEchoResponse(req, StatusSuccess)
	cmd, _, err = EncodeDIMSE(rsp)
	if err != nil {
		t.Fatal(err)
	}
	back, err = DecodeDIMSE(cmd, nil)
	if err != nil || !back.IsResponse() || back.MessageIDBeingRespondedTo != 7 ||
		!back.HasStatus || back.Status != StatusSuccess {
		t.Fatalf("decoded echo rsp = %+v, %v", back, err)
	}
	// C-ECHO with a data set is rejected both ways.
	bad := NewCEchoRequest(1)
	bad.DataSet = &Dataset{}
	if _, _, err := EncodeDIMSE(bad); err == nil {
		t.Error("C-ECHO with dataset encoded")
	}
}

func TestCStoreAndCFindOverPData(t *testing.T) {
	ds := &Dataset{}
	ds.Set(StringElement(TagSOPClassUID, "UI", SOPCTImageStorage))
	ds.Set(StringElement(TagSOPInstanceUID, "UI", "1.2.3.4.5"))
	ds.Set(StringElement(TagPatientName, "PN", "Doe^Jane"))
	ds.Set(Element{Tag: TagPixelData, VR: "OB", Value: bytes.Repeat([]byte{0xAB}, 100)})
	req := NewCStoreRequest(42, SOPCTImageStorage, "1.2.3.4.5", ds)
	// Fragment at 16 bytes to exercise PDV reassembly.
	pdu, err := EncodeDIMSEPDU(1, req, 16)
	if err != nil {
		t.Fatal(err)
	}
	if pdu[0] != PDUPDataTF {
		t.Fatalf("PDU type = 0x%02x", pdu[0])
	}
	pdvs, err := DecodePDataTF(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if len(pdvs) < 4 || !pdvs[0].Command || pdvs[0].ContextID != 1 {
		t.Fatalf("pdvs = %+v", pdvs)
	}
	// Control byte on wire: first PDV length u32be, ctx, control.
	// Command fragment, not last (fragmented) -> control 0x01.
	if pdu[6+4+1] != 0x01 {
		t.Fatalf("first PDV control = 0x%02x", pdu[11])
	}
	back, err := ReassembleDIMSE(pdvs)
	if err != nil {
		t.Fatal(err)
	}
	if back.CommandField != CommandCStoreRQ || back.MessageID != 42 ||
		back.SOPInstanceUID != "1.2.3.4.5" || back.DataSet == nil ||
		back.DataSet.GetString(TagPatientName) != "Doe^Jane" {
		t.Fatalf("c-store decoded = %+v", back)
	}
	if e, _ := back.DataSet.Get(TagPixelData); len(e.Value) != 100 {
		t.Fatalf("pixel data len = %d", len(e.Value))
	}

	// C-FIND request + pending/success responses.
	ident := &Dataset{}
	ident.Set(StringElement(TagPatientName, "PN", "Doe*"))
	ident.Set(StringElement(TagPatientID, "LO", ""))
	find := NewCFindRequest(9, SOPPatientRootFind, ident)
	pdu, err = EncodeDIMSEPDU(3, find, 0)
	if err != nil {
		t.Fatal(err)
	}
	pdvs, _ = DecodePDataTF(pdu)
	if len(pdvs) != 2 || !pdvs[0].Last || pdvs[1].Command || !pdvs[1].Last {
		t.Fatalf("find pdvs = %+v", pdvs)
	}
	back, err = ReassembleDIMSE(pdvs)
	if err != nil || back.CommandField != CommandCFindRQ ||
		back.DataSet.GetString(TagPatientName) != "Doe*" {
		t.Fatalf("c-find decoded = %+v, %v", back, err)
	}
	pending := NewCFindResponse(find, StatusPending, ident)
	cmd, data, err := EncodeDIMSE(pending)
	if err != nil {
		t.Fatal(err)
	}
	back, err = DecodeDIMSE(cmd, data)
	if err != nil || back.Status != StatusPending || back.DataSet == nil {
		t.Fatalf("pending rsp = %+v, %v", back, err)
	}
	done := NewCFindResponse(find, StatusSuccess, nil)
	cmd, data, _ = EncodeDIMSE(done)
	back, err = DecodeDIMSE(cmd, data)
	if err != nil || back.Status != StatusSuccess || back.DataSet != nil {
		t.Fatalf("final rsp = %+v, %v", back, err)
	}
	// Reassembly rejects data-before-command and truncation.
	if _, err := ReassembleDIMSE([]PDV{{ContextID: 1, Command: false, Last: true, Fragment: []byte{1}}}); err == nil {
		t.Error("data-first PDVs reassembled")
	}
	if _, err := ReassembleDIMSE(pdvs[:1]); err == nil {
		t.Error("command-only C-FIND (missing identifier) reassembled")
	}
	if _, err := DecodePDataTF(EncodePDU(PDUReleaseRQ, nil)); err == nil {
		t.Error("non-P-DATA PDU decoded as P-DATA")
	}
}
