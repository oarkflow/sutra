package hl7

import (
	"strings"
	"testing"
)

// seg builds a segment with the given 1-based fields set.
func seg(name string, fields map[int]string) string {
	max := 0
	for n := range fields {
		if n > max {
			max = n
		}
	}
	parts := make([]string, max+1)
	parts[0] = name
	for n, v := range fields {
		parts[n] = v
	}
	return strings.Join(parts, "|")
}

const msh = "MSH|^~\\&|SEND|FAC|RECV|RFAC|20261226080000||"

func TestORMToFHIRServiceAndMedication(t *testing.T) {
	raw := msh + "ORM^O01|MSG300|P|2.5\r" +
		"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M\r" +
		seg("ORC", map[int]string{1: "NW", 2: "PLACER1", 3: "FILLER1",
			7: "1^^^20261226090000^^STAT", 9: "20261226083000", 12: "999^SMITH^JANE"}) + "\r" +
		seg("OBR", map[int]string{1: "1", 2: "PLACER1", 3: "FILLER1",
			4: "24331-1^Lipid panel^LN", 7: "20261226090000", 31: "E78.5^Hyperlipidemia^I10"}) + "\r" +
		seg("ORC", map[int]string{1: "NW", 2: "PLACER2", 9: "20261226083100", 12: "999^SMITH^JANE"}) + "\r" +
		seg("RXO", map[int]string{1: "1049502^Metformin 500 MG^RXN", 2: "1", 4: "TAB^tablet", 6: "with food"}) + "\r"
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Entry) != 3 { // patient + service + medication
		t.Fatalf("entries %d", len(bundle.Entry))
	}
	sr := bundle.Entry[1].Resource.(*FHIRServiceRequest)
	if sr.Status != "active" || sr.Intent != "order" || sr.Priority != "stat" ||
		sr.Code.Coding[0].Code != "24331-1" || sr.Code.Coding[0].System != "http://loinc.org" ||
		sr.Subject.Reference != "Patient/12345" ||
		sr.OccurrenceDateTime != "2026-12-26T09:00:00Z" ||
		sr.AuthoredOn != "2026-12-26T08:30:00Z" ||
		sr.Requester.Display != "JANE SMITH" ||
		sr.Identifier[0].Value != "PLACER1" || sr.Identifier[1].Value != "FILLER1" ||
		sr.ReasonCode[0].Coding[0].Code != "E78.5" {
		t.Fatalf("service request %+v", sr)
	}
	mr := bundle.Entry[2].Resource.(*FHIRMedicationRequest)
	if mr.Medication.Coding[0].Code != "1049502" ||
		len(mr.DosageInstruction) != 1 ||
		!strings.Contains(mr.DosageInstruction[0].Text, "1 TAB") ||
		!strings.Contains(mr.DosageInstruction[0].Text, "with food") {
		t.Fatalf("medication request %+v", mr)
	}
	// Cancelled order -> revoked.
	rawCA := strings.Replace(raw, "ORC|NW|PLACER1", "ORC|CA|PLACER1", 1)
	m2, _ := Parse(rawCA)
	b2, err := ToFHIR(m2)
	if err != nil {
		t.Fatal(err)
	}
	if b2.Entry[1].Resource.(*FHIRServiceRequest).Status != "revoked" {
		t.Fatal("CA order not revoked")
	}
}

func TestORUDiagnosticReportGroups(t *testing.T) {
	raw := msh + "ORU^R01|MSG301|P|2.5\r" +
		"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M\r" +
		seg("OBR", map[int]string{1: "1", 2: "PL1", 3: "FI1", 4: "24331-1^Lipid panel^LN",
			7: "20261226070000", 22: "20261226080000", 25: "F"}) + "\r" +
		"OBX|1|NM|2093-3^Cholesterol^LN||5.2|mmol/L|0-5.0|H|||F\r" +
		"OBX|2|NM|2571-8^Triglycerides^LN||1.1|mmol/L|||||F\r" +
		"NTE|1||Lipids mildly elevated\r" +
		seg("OBR", map[int]string{1: "2", 3: "FI2", 4: "4548-4^HbA1c^LN",
			7: "20261226071000", 25: "P"}) + "\r" +
		"OBX|1|NM|4548-4^HbA1c^LN||5.9|%|||||P\r"
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	// patient + 3 observations + 2 reports
	if len(bundle.Entry) != 6 {
		t.Fatalf("entries %d", len(bundle.Entry))
	}
	r1 := bundle.Entry[4].Resource.(*FHIRDiagnosticReport)
	if r1.Status != "final" || r1.Code.Coding[0].Code != "24331-1" ||
		r1.Issued != "2026-12-26T08:00:00Z" || len(r1.Result) != 2 ||
		r1.Result[0].Reference != "Observation/obs-1" ||
		r1.Result[1].Reference != "Observation/obs-2" ||
		r1.Conclusion != "Lipids mildly elevated" ||
		r1.Identifier[1].Value != "FI1" {
		t.Fatalf("report1 %+v", r1)
	}
	r2 := bundle.Entry[5].Resource.(*FHIRDiagnosticReport)
	if r2.Status != "preliminary" || len(r2.Result) != 1 ||
		r2.Result[0].Reference != "Observation/obs-3" {
		t.Fatalf("report2 %+v", r2)
	}
}

func TestADTA03DischargeAndA08Update(t *testing.T) {
	pv1 := seg("PV1", map[int]string{1: "1", 2: "I", 3: "WARD4^412^1",
		19: "V98765", 44: "20261220225000", 45: "20261226100000"})
	raw := msh + "ADT^A03|MSG302|P|2.5\r" +
		"EVN|A03|20261226100000\r" +
		"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M\r" + pv1 + "\r"
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	enc := bundle.Entry[1].Resource.(*FHIREncounter)
	if enc.Status != "finished" || enc.Period.Start != "2026-12-20T22:50:00Z" ||
		enc.Period.End != "2026-12-26T10:00:00Z" {
		t.Fatalf("A03 encounter %+v period %+v", enc, enc.Period)
	}
	// A08 without PV1: patient update only.
	raw8 := msh + "ADT^A08|MSG303|P|2.5\r" +
		"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M|||2 New St^^Springfield^IL^62701^USA\r"
	m8, _ := Parse(raw8)
	b8, err := ToFHIR(m8)
	if err != nil {
		t.Fatal(err)
	}
	if len(b8.Entry) != 1 || b8.Entry[0].Resource.(*FHIRPatient).Address[0].Line[0] != "2 New St" {
		t.Fatalf("A08 bundle %+v", b8.Entry)
	}
}

func TestSIUAppointment(t *testing.T) {
	raw := msh + "SIU^S12|MSG304|P|2.5\r" +
		seg("SCH", map[int]string{1: "APPT1", 2: "FAPPT1",
			6: "CHECKUP^Annual checkup", 7: "Z00.0^General exam^I10",
			8: "ROUTINE^Routine", 9: "30", 10: "MIN",
			11: "1^^^20261227090000^20261227093000", 25: "Booked"}) + "\r" +
		"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800115|M\r" +
		seg("AIS", map[int]string{1: "1", 3: "CONSULT^Consultation^L"}) + "\r" +
		seg("AIL", map[int]string{1: "1", 3: "CLINIC^Room2"}) + "\r" +
		seg("AIP", map[int]string{1: "1", 3: "999^SMITH^JANE"}) + "\r"
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ToFHIR(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Entry) != 2 {
		t.Fatalf("entries %d", len(bundle.Entry))
	}
	appt := bundle.Entry[1].Resource.(*FHIRAppointment)
	if appt.Status != "booked" || appt.Start != "2026-12-27T09:00:00Z" ||
		appt.End != "2026-12-27T09:30:00Z" || appt.MinutesDuration != 30 ||
		appt.ServiceType[0].Coding[0].Code != "CONSULT" ||
		appt.ReasonCode[0].Coding[0].Code != "Z00.0" ||
		len(appt.Participant) != 3 ||
		appt.Participant[0].Actor.Reference != "Patient/12345" ||
		appt.Participant[2].Actor.Display != "JANE SMITH" {
		t.Fatalf("appointment %+v", appt)
	}
	// S15 cancellation without filler status -> cancelled.
	raw15 := strings.Replace(raw, "SIU^S12", "SIU^S15", 1)
	raw15 = strings.Replace(raw15, "|Booked", "|", 1)
	m15, _ := Parse(raw15)
	b15, err := ToFHIR(m15)
	if err != nil {
		t.Fatal(err)
	}
	if got := b15.Entry[1].Resource.(*FHIRAppointment).Status; got != "cancelled" {
		t.Fatalf("S15 status %s", got)
	}
}
