package hl7

import (
	"encoding/json"
	"strings"
	"testing"
)

const adtA01 = "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||ADT^A01|MSG200|P|2.5\r" +
	"EVN|A01|20261225225000\r" +
	"PID|1||12345^^^HOSP^MR~678^^^HOSP^SS||DOE^JOHN^Q||19800115|M|||1 Main St^^Springfield^IL^62701^USA||555-1212\r" +
	"PV1|1|I|WARD4^412^1||||999^SMITH^JANE||||||||||||V98765|||||||||||||||||||||||||20261225225000\r"

const oruR01 = "MSH|^~\\&|LAB|SENDFAC|RECVAPP|RECVFAC|20261225230000||ORU^R01|MSG201|P|2.5\r" +
	"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M\r" +
	"OBR|1||ORD1|24331-1^Lipid panel^LN|||20261225220000\r" +
	"OBX|1|NM|2093-3^Cholesterol^LN||5.2|mmol/L|0-5.0|H|||F|||20261225221500\r" +
	"OBX|2|ST|NOTE^Note^L||fasting sample||||||F\r" +
	"OBX|3|CWE|59408-5^Oxygen saturation interp^LN||N^Normal^L||||||P\r"

func TestADTToFHIR(t *testing.T) {
	m, err := Parse(adtA01)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Entry) != 2 {
		t.Fatalf("entries = %d", len(bundle.Entry))
	}
	patient := bundle.Entry[0].Resource.(*FHIRPatient)
	if patient.ID != "12345" || patient.BirthDate != "1980-01-15" || patient.Gender != "male" {
		t.Fatalf("patient = %+v", patient)
	}
	if len(patient.Identifier) != 2 ||
		patient.Identifier[0].System != "urn:hl7v2:assigning-authority:HOSP" ||
		patient.Identifier[1].Value != "678" {
		t.Fatalf("identifiers = %+v", patient.Identifier)
	}
	if patient.Name[0].Family != "DOE" || patient.Name[0].Given[0] != "JOHN" {
		t.Fatalf("name = %+v", patient.Name)
	}
	if patient.Address[0].City != "Springfield" || patient.Telecom[0].Value != "555-1212" {
		t.Fatalf("address/telecom = %+v %+v", patient.Address, patient.Telecom)
	}
	enc := bundle.Entry[1].Resource.(*FHIREncounter)
	if enc.Status != "in-progress" || enc.Class.Code != "IMP" || enc.ID != "V98765" {
		t.Fatalf("encounter = %+v", enc)
	}
	if enc.Subject.Reference != "Patient/12345" ||
		enc.Period.Start != "2026-12-25T22:50:00Z" ||
		enc.Location[0].Location.Display != "WARD4 / 412 / 1" ||
		enc.Participant[0].Individual.Display != "JANE SMITH" {
		t.Fatalf("encounter detail = %+v", enc)
	}
	js, err := ToFHIRJSON(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(js, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["resourceType"] != "Bundle" || !strings.Contains(string(js), `"Encounter"`) {
		t.Fatalf("json = %s", js)
	}
}

func TestORUToFHIR(t *testing.T) {
	m, err := Parse(oruR01)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Entry) != 5 { // patient + 3 observations + diagnostic report (v0.4.0)
		t.Fatalf("entries = %d", len(bundle.Entry))
	}
	obs := bundle.Entry[1].Resource.(*FHIRObservation)
	if obs.Status != "final" || obs.Code.Coding[0].System != "http://loinc.org" ||
		obs.Code.Coding[0].Code != "2093-3" {
		t.Fatalf("obs1 = %+v", obs)
	}
	if obs.ValueQuantity == nil || obs.ValueQuantity.Value != 5.2 ||
		obs.ValueQuantity.Unit != "mmol/L" {
		t.Fatalf("obs1 value = %+v", obs.ValueQuantity)
	}
	if obs.ReferenceRange[0].Text != "0-5.0" ||
		obs.Interpretation[0].Coding[0].Code != "H" ||
		obs.EffectiveDateTime != "2026-12-25T22:15:00Z" ||
		obs.Subject.Reference != "Patient/12345" {
		t.Fatalf("obs1 detail = %+v", obs)
	}
	note := bundle.Entry[2].Resource.(*FHIRObservation)
	if note.ValueString == nil || *note.ValueString != "fasting sample" ||
		note.EffectiveDateTime != "2026-12-25T22:00:00Z" { // OBR-7 fallback
		t.Fatalf("note = %+v", note)
	}
	cwe := bundle.Entry[3].Resource.(*FHIRObservation)
	if cwe.Status != "preliminary" || cwe.ValueCodeable == nil ||
		cwe.ValueCodeable.Coding[0].Code != "N" {
		t.Fatalf("cwe = %+v", cwe)
	}
}

func TestFHIRUnsupportedAndMissing(t *testing.T) {
	m, _ := Parse("MSH|^~\\&|A|B|C|D|20261225||ADT^A04|X|P|2.5\rPID|1||1^^^H^MR||DOE^JOHN\r")
	if _, err := ToFHIR(m); err == nil {
		t.Fatal("ADT^A04 accepted by subset")
	}
	m2, _ := Parse("MSH|^~\\&|A|B|C|D|20261225||ADT^A01|X|P|2.5\rPV1|1|I\r")
	if _, err := ToFHIR(m2); err == nil {
		t.Fatal("ADT A01 without PID accepted")
	}
	if got := hl7DateTime("20261225225000+0545"); got != "2026-12-25T22:50:00+05:45" {
		t.Fatalf("offset DTM = %s", got)
	}
}
