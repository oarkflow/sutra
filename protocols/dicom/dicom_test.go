package dicom

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAssociateRoundTrip(t *testing.T) {
	rq := Associate{
		Type: PDUAssociateRQ, CalledAE: "PACS", CallingAE: "SUTRA",
		Items: []Item{
			ApplicationContextItem("1.2.840.10008.3.1.1.1"),
			PresentationContextItem(1, "1.2.840.10008.5.1.4.1.1.2", "1.2.840.10008.1.2.1"),
			UserInfoItem(16384),
		},
	}
	raw, err := EncodeAssociate(rq)
	if err != nil {
		t.Fatal(err)
	}
	// PDU header: type 0x01, reserved 0, length = rest.
	if raw[0] != 0x01 || raw[1] != 0 || int(binary.BigEndian.Uint32(raw[2:6])) != len(raw)-6 {
		t.Fatalf("header = % x", raw[:6])
	}
	// Called AE space-padded to 16 at body offset 4 (wire offset 10).
	if got := string(raw[10:26]); got != "PACS            " {
		t.Fatalf("called AE on wire = %q", got)
	}
	back, err := DecodeAssociate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.CalledAE != "PACS" || back.CallingAE != "SUTRA" || back.ProtocolVersion != 1 ||
		len(back.Items) != 3 || back.Items[0].Type != ItemApplicationContext ||
		string(back.Items[0].Data) != "1.2.840.10008.3.1.1.1" ||
		back.Items[1].Type != ItemPresentationContext || back.Items[1].Data[0] != 1 ||
		back.Items[2].Type != ItemUserInformation {
		t.Fatalf("decoded = %+v", back)
	}

	// AC variant.
	ac := rq
	ac.Type = PDUAssociateAC
	rawAC, err := EncodeAssociate(ac)
	if err != nil || rawAC[0] != 0x02 {
		t.Fatalf("AC = % x, %v", rawAC[:1], err)
	}
	if back, err := DecodeAssociate(rawAC); err != nil || back.Type != PDUAssociateAC {
		t.Fatalf("DecodeAssociate AC = %+v, %v", back, err)
	}
}

func TestPDUAndMalformed(t *testing.T) {
	raw := EncodePDU(PDUReleaseRQ, nil)
	if want := []byte{0x05, 0, 0, 0, 0, 0}; !bytes.Equal(raw, want) {
		t.Fatalf("release RQ = % x", raw)
	}
	typ, body, err := DecodePDU(raw)
	if err != nil || typ != PDUReleaseRQ || len(body) != 0 {
		t.Fatalf("DecodePDU = %d % x %v", typ, body, err)
	}
	for _, bad := range [][]byte{{}, {0x01, 0, 0}, {0x01, 0, 0, 0, 0, 5, 1}} {
		if _, _, err := DecodePDU(bad); err == nil {
			t.Fatalf("malformed PDU % x accepted", bad)
		}
		if _, err := DecodeAssociate(bad); err == nil {
			t.Fatalf("malformed associate % x accepted", bad)
		}
	}
	if _, err := EncodeAssociate(Associate{Type: PDUAssociateRQ, CalledAE: "THIS-AE-TITLE-IS-TOO-LONG"}); err == nil {
		t.Fatal("oversize AE title encoded")
	}
	if _, err := EncodeAssociate(Associate{Type: PDUPDataTF}); err == nil {
		t.Fatal("non-associate type encoded as associate")
	}
	// Truncated item inside an otherwise valid associate.
	good, _ := EncodeAssociate(Associate{Type: PDUAssociateRQ, CalledAE: "A", CallingAE: "B",
		Items: []Item{ApplicationContextItem("1.2.3")}})
	if _, err := DecodeAssociate(good[:len(good)-2]); err == nil {
		t.Fatal("truncated associate accepted")
	}
}
