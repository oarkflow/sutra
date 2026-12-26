package dicom

import (
	"bytes"
	"testing"
)

func queryIdentifier() *Dataset {
	ds := &Dataset{}
	ds.Set(StringElement(Tag{0x0008, 0x0052}, "CS", "STUDY")) // QueryRetrieveLevel
	ds.Set(StringElement(TagPatientID, "LO", "12345"))
	ds.Set(StringElement(TagStudyInstance, "UI", "1.2.3.4"))
	return ds
}

func TestCMoveAndCGetRoundTrip(t *testing.T) {
	req := NewCMoveRequest(7, SOPStudyRootMove, "DEST_AE", queryIdentifier())
	pdu, err := EncodeDIMSEPDU(1, req, 16) // fragmented
	if err != nil {
		t.Fatal(err)
	}
	pdvs, err := DecodePDataTF(pdu)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ReassembleDIMSE(pdvs)
	if err != nil {
		t.Fatal(err)
	}
	if back.CommandField != CommandCMoveRQ || back.MessageID != 7 ||
		back.MoveDestination != "DEST_AE" || back.SOPClassUID != SOPStudyRootMove ||
		back.DataSet.GetString(TagPatientID) != "12345" {
		t.Fatalf("C-MOVE-RQ = %+v ds=%v", back, back.DataSet)
	}
	// Pending response with sub-operation counts, then final.
	pending := NewCMoveResponse(req, StatusPending, &SubOperationCounts{
		Remaining: Uint16Ptr(3), Completed: Uint16Ptr(1),
		Failed: Uint16Ptr(0), Warning: Uint16Ptr(0)}, nil)
	cmd, data, err := EncodeDIMSE(pending)
	if err != nil || data != nil {
		t.Fatalf("pending encode = %v data %v", err, data)
	}
	rsp, err := DecodeDIMSE(cmd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rsp.CommandField != CommandCMoveRSP || rsp.MessageIDBeingRespondedTo != 7 ||
		rsp.Status != StatusPending || rsp.SubOperations == nil ||
		*rsp.SubOperations.Remaining != 3 || *rsp.SubOperations.Completed != 1 {
		t.Fatalf("C-MOVE pending = %+v counts %+v", rsp, rsp.SubOperations)
	}
	final := NewCMoveResponse(req, StatusSubopsCompleteWithFailures, &SubOperationCounts{
		Completed: Uint16Ptr(3), Failed: Uint16Ptr(1), Warning: Uint16Ptr(0)}, nil)
	cmd, _, _ = EncodeDIMSE(final)
	rsp, err = DecodeDIMSE(cmd, nil)
	if err != nil || rsp.SubOperations.Remaining != nil ||
		*rsp.SubOperations.Failed != 1 || rsp.Status != 0xB000 {
		t.Fatalf("C-MOVE final = %+v %v", rsp, err)
	}
	// C-GET request/response.
	greq := NewCGetRequest(9, SOPPatientRootGet, queryIdentifier())
	cmd, data, err = EncodeDIMSE(greq)
	if err != nil {
		t.Fatal(err)
	}
	gback, err := DecodeDIMSE(cmd, data)
	if err != nil || gback.CommandField != CommandCGetRQ || gback.MoveDestination != "" {
		t.Fatalf("C-GET-RQ = %+v %v", gback, err)
	}
	grsp := NewCGetResponse(greq, StatusSuccess, &SubOperationCounts{
		Completed: Uint16Ptr(2), Failed: Uint16Ptr(0), Warning: Uint16Ptr(0)}, nil)
	cmd, _, _ = EncodeDIMSE(grsp)
	gback, err = DecodeDIMSE(cmd, nil)
	if err != nil || gback.CommandField != CommandCGetRSP ||
		*gback.SubOperations.Completed != 2 {
		t.Fatalf("C-GET-RSP = %+v %v", gback, err)
	}
	// Validation: C-MOVE without destination / identifier rejected.
	if _, _, err := EncodeDIMSE(NewCMoveRequest(1, SOPStudyRootMove, "", queryIdentifier())); err == nil {
		t.Fatal("C-MOVE without destination accepted")
	}
	if _, _, err := EncodeDIMSE(NewCGetRequest(1, SOPPatientRootGet, nil)); err == nil {
		t.Fatal("C-GET without identifier accepted")
	}
	if StatusMoveDestinationUnknown != 0xA801 {
		t.Fatal("status constant wrong")
	}
}

func TestImplicitVRDataset(t *testing.T) {
	ds := &Dataset{}
	ds.Set(StringElement(TagPatientName, "PN", "DOE^JOHN")) // 8 chars, even
	ds.Set(StringElement(TagPatientID, "LO", "12345"))      // odd -> space pad
	ds.Set(StringElement(TagSOPInstanceUID, "UI", "1.2.3")) // odd -> NUL pad
	ds.Set(Uint16Element(Tag{0x0028, 0x0010}, 512))         // Rows
	ds.Set(Element{Tag: Tag{0x0019, 0x1010}, VR: "UN", Value: []byte{1, 2, 3}})
	wire, err := EncodeDatasetImplicit(ds)
	if err != nil {
		t.Fatal(err)
	}
	// No VR letters: first element (sorted) is (0008,0018) len 6.
	if !bytes.Equal(wire[:8], []byte{0x08, 0x00, 0x18, 0x00, 6, 0, 0, 0}) {
		t.Fatalf("implicit header = % x", wire[:8])
	}
	back, err := DecodeDatasetImplicit(wire)
	if err != nil {
		t.Fatal(err)
	}
	if back.GetString(TagPatientName) != "DOE^JOHN" ||
		back.GetString(TagPatientID) != "12345" ||
		back.GetString(TagSOPInstanceUID) != "1.2.3" {
		t.Fatalf("implicit round trip = %+v", back.Elements)
	}
	if e, _ := back.Get(TagPatientName); e.VR != "PN" {
		t.Fatalf("dictionary VR = %q", e.VR)
	}
	if e, _ := back.Get(Tag{0x0028, 0x0010}); e.VR != "US" {
		t.Fatalf("rows VR = %q", e.VR)
	}
	if e, _ := back.Get(Tag{0x0019, 0x1010}); e.VR != "UN" || len(e.Value) != 4 {
		t.Fatalf("unknown tag = %+v", e)
	}
	// Re-encode is byte-identical.
	wire2, _ := EncodeDatasetImplicit(back)
	if !bytes.Equal(wire, wire2) {
		t.Fatal("implicit re-encode differs")
	}
	// Custom dictionary.
	custom, err := DecodeDatasetImplicitWithDictionary(wire,
		map[Tag]string{{0x0019, 0x1010}: "OB"})
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := custom.Get(Tag{0x0019, 0x1010}); e.VR != "OB" {
		t.Fatalf("custom VR = %q", e.VR)
	}
	if e, _ := custom.Get(TagPatientName); e.VR != "UN" {
		t.Fatalf("custom dict missing tag VR = %q", e.VR)
	}
	// Malformed: undefined length, truncated.
	bad := []byte{0x10, 0x00, 0x10, 0x00, 0xFF, 0xFF, 0xFF, 0xFF}
	if _, err := DecodeDatasetImplicit(bad); err == nil {
		t.Fatal("undefined length accepted")
	}
	if _, err := DecodeDatasetImplicit(wire[:len(wire)-2]); err == nil {
		t.Fatal("truncated implicit accepted")
	}
	// Implicit sequence items.
	item := &Dataset{}
	item.Set(StringElement(TagModality, "CS", "CT"))
	sq, err := EncodeSequenceImplicit([]*Dataset{item, item})
	if err != nil {
		t.Fatal(err)
	}
	items, err := DecodeSequenceImplicit(sq, DefaultVRDictionary)
	if err != nil || len(items) != 2 || items[0].GetString(TagModality) != "CT" {
		t.Fatalf("implicit sequence = %v %v", items, err)
	}
}
