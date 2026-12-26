package dicom

import "testing"

func testInstance(patientID, studyUID, sopUID string) StoredInstance {
	ds := &Dataset{}
	ds.Set(StringElement(TagPatientID, "LO", patientID))
	ds.Set(StringElement(TagStudyInstance, "UI", studyUID))
	ds.Set(StringElement(TagSOPClassUID, "UI", SOPCTImageStorage))
	ds.Set(StringElement(TagSOPInstanceUID, "UI", sopUID))
	ds.Set(StringElement(TagModality, "CS", "CT"))
	return StoredInstance{SOPClassUID: SOPCTImageStorage, SOPInstanceUID: sopUID, DataSet: ds}
}

func TestCMoveDrivingSubOperations(t *testing.T) {
	src := NewArchive()
	src.Add(testInstance("P1", "1.2.3", "1.2.3.1"))
	src.Add(testInstance("P1", "1.2.3", "1.2.3.2"))
	src.Add(testInstance("P1", "1.2.3", "1.2.3.3"))
	src.Add(testInstance("P2", "1.2.4", "1.2.4.1")) // other patient: no match

	reg := NewAERegistry()
	dest := &AENode{Title: "DEST-AE", Archive: NewArchive(),
		FailStore: map[string]uint16{"1.2.3.2": 0xC000}} // one store fails
	reg.Register(dest)

	identifier := &Dataset{}
	identifier.Set(StringElement(TagQueryRetrieveLevel, "CS", "STUDY"))
	identifier.Set(StringElement(TagPatientID, "LO", "P1"))
	identifier.Set(StringElement(TagStudyInstance, "UI", "1.2.3"))
	req := NewCMoveRequest(7, SOPStudyRootMove, "DEST-AE", identifier)

	exec := &MoveExecutor{Archive: src, Registry: reg, CallingAE: "PACS-AE"}
	var pending []*DIMSEMessage
	final, err := exec.ExecuteCMove(req, func(m *DIMSEMessage) { pending = append(pending, m) })
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != StatusSubopsCompleteWithFailures {
		t.Fatalf("final status 0x%04X", final.Status)
	}
	c := final.SubOperations
	if *c.Remaining != 0 || *c.Completed != 2 || *c.Failed != 1 || *c.Warning != 0 {
		t.Fatalf("counts %+v", c)
	}
	if len(pending) != 2 || pending[0].Status != StatusPending ||
		*pending[0].SubOperations.Remaining != 2 ||
		*pending[1].SubOperations.Remaining != 1 {
		t.Fatalf("pending %+v", pending)
	}
	// Destination actually received the two successful instances
	// over an opened association.
	if dest.Associations() != 1 {
		t.Fatalf("associations %d", dest.Associations())
	}
	got := dest.Archive.Instances()
	if len(got) != 2 || !dest.Archive.Has("1.2.3.1") || !dest.Archive.Has("1.2.3.3") {
		t.Fatalf("dest instances %+v", got)
	}
	if got[0].DataSet.GetString(TagPatientID) != "P1" {
		t.Fatal("stored dataset lost elements")
	}

	// All-success move and unknown destination.
	dest2 := &AENode{Title: "DEST2", Archive: NewArchive()}
	reg.Register(dest2)
	req2 := NewCMoveRequest(8, SOPStudyRootMove, "DEST2", identifier)
	final2, err := exec.ExecuteCMove(req2, nil)
	if err != nil || final2.Status != StatusSuccess || *final2.SubOperations.Completed != 3 {
		t.Fatalf("all-success move %+v %v", final2, err)
	}
	req3 := NewCMoveRequest(9, SOPStudyRootMove, "NOPE-AE", identifier)
	final3, err := exec.ExecuteCMove(req3, nil)
	if err != nil || final3.Status != StatusMoveDestinationUnknown {
		t.Fatalf("unknown dest %+v %v", final3, err)
	}
}

func TestStorageCommitmentPushModel(t *testing.T) {
	reg := NewAERegistry()
	scpArchive := NewArchive()
	scpArchive.Add(testInstance("P1", "1.2.3", "1.2.3.1"))
	scpArchive.Add(testInstance("P1", "1.2.3", "1.2.3.2"))
	reg.Register(&AENode{Title: "PACS-AE", Archive: scpArchive})

	receiver := &CommitmentReceiver{}
	reg.Register(&AENode{Title: "MODALITY-AE", Handler: receiver.Handler})

	refs := []SOPReference{
		{SOPCTImageStorage, "1.2.3.1"},
		{SOPCTImageStorage, "1.2.3.2"},
		{SOPCTImageStorage, "1.2.3.99"}, // not held -> failure
	}
	rsp, err := RequestStorageCommitment(reg, "MODALITY-AE", "PACS-AE", "1.2.3.777", refs)
	if err != nil {
		t.Fatal(err)
	}
	if rsp.CommandField != CommandNActionRSP || rsp.Status != StatusSuccess {
		t.Fatalf("N-ACTION-RSP %+v", rsp)
	}
	// Push model: report arrived at the modality AE on a separate
	// association, event type 2 with 2 committed + 1 failed.
	if len(receiver.Reports) != 1 {
		t.Fatalf("reports %d", len(receiver.Reports))
	}
	rep := receiver.Reports[0]
	if rep.TransactionUID != "1.2.3.777" || rep.EventTypeID != 2 ||
		len(rep.Committed) != 2 || len(rep.Failed) != 1 ||
		rep.Failed[0].SOPInstanceUID != "1.2.3.99" ||
		rep.Failed[0].FailureReason != CommitmentFailureNoSuchObject {
		t.Fatalf("report %+v", rep)
	}

	// All-committed -> event type 1, no failed sequence.
	rsp, err = RequestStorageCommitment(reg, "MODALITY-AE", "PACS-AE", "1.2.3.778", refs[:2])
	if err != nil || rsp.Status != StatusSuccess {
		t.Fatalf("second commitment %+v %v", rsp, err)
	}
	if len(receiver.Reports) != 2 || receiver.Reports[1].EventTypeID != 1 ||
		len(receiver.Reports[1].Failed) != 0 {
		t.Fatalf("second report %+v", receiver.Reports)
	}
}

func TestNActionWireRoundTrip(t *testing.T) {
	req, err := NewStorageCommitmentRequest(5, "1.2.3.777",
		[]SOPReference{{SOPCTImageStorage, "1.2.3.1"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := roundTripDIMSE(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.CommandField != CommandNActionRQ || !got.UseRequestedSOP ||
		got.SOPClassUID != SOPStorageCommitmentPush ||
		got.SOPInstanceUID != SOPStorageCommitmentInstance ||
		got.ActionTypeID == nil || *got.ActionTypeID != 1 {
		t.Fatalf("round trip %+v", got)
	}
	parsed, err := ParseCommitmentRequest(got.DataSet)
	if err != nil || parsed.TransactionUID != "1.2.3.777" ||
		len(parsed.Referenced) != 1 || parsed.Referenced[0].SOPInstanceUID != "1.2.3.1" {
		t.Fatalf("parsed %+v %v", parsed, err)
	}
}
