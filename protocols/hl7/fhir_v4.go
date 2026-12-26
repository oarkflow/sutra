package hl7

// v0.4.0 FHIR mapping additions (same documented-subset spirit as
// fhir.go; not the full HL7 v2-to-FHIR IG, no profiles/terminology
// translation beyond the small tables here):
//
//	ORM^O01  -> Bundle{Patient?, ServiceRequest per ORC/OBR order,
//	            MedicationRequest instead when RXO/RXE present}
//	ORU^R01  -> as before, plus one DiagnosticReport per OBR group
//	            referencing that group's Observations
//	ADT^A03  -> Bundle{Patient, Encounter(status=finished,
//	            period.end = PV1-45 else EVN-2)}
//	ADT^A08  -> Bundle{Patient (updated), Encounter if PV1 present}
//	SIU^S12/S13/S14/S15 (and other SIU triggers with SCH)
//	         -> Bundle{Patient?, Appointment}
//
// Mapping notes:
//   - Order status from ORC-1: NW/XO/SC active, CA/DC revoked,
//     HD on-hold, CM completed, else active; intent "order".
//   - ServiceRequest.code OBR-4, occurrence OBR-7, authoredOn ORC-9,
//     requester ORC-12, identifiers ORC-2 (placer) / ORC-3 (filler),
//     reasonCode OBR-31, priority ORC-7.1 (STAT/ASAP/R -> stat/asap/
//     routine).
//   - MedicationRequest.medication RXO-1 or RXE-2 (CE), dosage text
//     assembled from give amount/units (RXO-2/RXO-4, RXE-3/RXE-5)
//     and provider instructions RXO-6/RXE-6 when present.
//   - DiagnosticReport.code OBR-4, status OBR-25 (F final, P
//     preliminary, C corrected, X cancelled, R registered),
//     effective OBR-7, issued OBR-22, identifiers OBR-2/OBR-3,
//     result = the group's Observation references, conclusion =
//     first following NTE-3 when present.
//   - Appointment: identifier SCH-1/SCH-2, reason SCH-7, type SCH-8,
//     start/end SCH-11.4/SCH-11.5 (TQ), status SCH-25 filler status
//     (Booked booked, Pending pending, Cancelled cancelled,
//     Complete fulfilled, Arrived arrived, Noshow noshow, else
//     booked for S12 / cancelled for S15), serviceType AIS-3,
//     participants: Patient, AIL-3 location, AIP-3 personnel.

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// FHIRServiceRequest is the mapped ServiceRequest subset.
type FHIRServiceRequest struct {
	ResourceType       string                `json:"resourceType"`
	ID                 string                `json:"id,omitempty"`
	Identifier         []FHIRIdentifier      `json:"identifier,omitempty"`
	Status             string                `json:"status"`
	Intent             string                `json:"intent"`
	Priority           string                `json:"priority,omitempty"`
	Code               FHIRCodeableConcept   `json:"code"`
	Subject            *FHIRReference        `json:"subject,omitempty"`
	OccurrenceDateTime string                `json:"occurrenceDateTime,omitempty"`
	AuthoredOn         string                `json:"authoredOn,omitempty"`
	Requester          *FHIRReference        `json:"requester,omitempty"`
	ReasonCode         []FHIRCodeableConcept `json:"reasonCode,omitempty"`
}

// FHIRMedicationRequest is the mapped MedicationRequest subset.
type FHIRMedicationRequest struct {
	ResourceType      string                `json:"resourceType"`
	ID                string                `json:"id,omitempty"`
	Identifier        []FHIRIdentifier      `json:"identifier,omitempty"`
	Status            string                `json:"status"`
	Intent            string                `json:"intent"`
	Priority          string                `json:"priority,omitempty"`
	Medication        FHIRCodeableConcept   `json:"medicationCodeableConcept"`
	Subject           *FHIRReference        `json:"subject,omitempty"`
	AuthoredOn        string                `json:"authoredOn,omitempty"`
	Requester         *FHIRReference        `json:"requester,omitempty"`
	ReasonCode        []FHIRCodeableConcept `json:"reasonCode,omitempty"`
	DosageInstruction []FHIRDosage          `json:"dosageInstruction,omitempty"`
}

// FHIRDosage is MedicationRequest.dosageInstruction (text form).
type FHIRDosage struct {
	Text string `json:"text,omitempty"`
}

// FHIRDiagnosticReport is the mapped DiagnosticReport subset.
type FHIRDiagnosticReport struct {
	ResourceType      string              `json:"resourceType"`
	ID                string              `json:"id,omitempty"`
	Identifier        []FHIRIdentifier    `json:"identifier,omitempty"`
	Status            string              `json:"status"`
	Code              FHIRCodeableConcept `json:"code"`
	Subject           *FHIRReference      `json:"subject,omitempty"`
	EffectiveDateTime string              `json:"effectiveDateTime,omitempty"`
	Issued            string              `json:"issued,omitempty"`
	Result            []FHIRReference     `json:"result,omitempty"`
	Conclusion        string              `json:"conclusion,omitempty"`
}

// FHIRAppointment is the mapped Appointment subset.
type FHIRAppointment struct {
	ResourceType    string                       `json:"resourceType"`
	ID              string                       `json:"id,omitempty"`
	Identifier      []FHIRIdentifier             `json:"identifier,omitempty"`
	Status          string                       `json:"status"`
	ServiceType     []FHIRCodeableConcept        `json:"serviceType,omitempty"`
	AppointmentType *FHIRCodeableConcept         `json:"appointmentType,omitempty"`
	ReasonCode      []FHIRCodeableConcept        `json:"reasonCode,omitempty"`
	Description     string                       `json:"description,omitempty"`
	Start           string                       `json:"start,omitempty"`
	End             string                       `json:"end,omitempty"`
	MinutesDuration int                          `json:"minutesDuration,omitempty"`
	Participant     []FHIRAppointmentParticipant `json:"participant,omitempty"`
}

// FHIRAppointmentParticipant is Appointment.participant.
type FHIRAppointmentParticipant struct {
	Actor  FHIRReference `json:"actor"`
	Status string        `json:"status"`
}

func codeableFromCE(ce string) FHIRCodeableConcept {
	rep := Repetitions(ce)[0]
	return FHIRCodeableConcept{
		Coding: []FHIRCoding{{
			System: codeSystem(comp(rep, 3)), Code: comp(rep, 1), Display: comp(rep, 2),
		}},
		Text: comp(rep, 2),
	}
}

func subjectRef(patient *FHIRPatient) *FHIRReference {
	if patient != nil && patient.ID != "" {
		return &FHIRReference{Reference: "Patient/" + patient.ID}
	}
	return nil
}

func personRef(xcn string) *FHIRReference {
	if xcn == "" {
		return nil
	}
	rep := Repetitions(xcn)[0]
	display := strings.TrimSpace(comp(rep, 3) + " " + comp(rep, 2))
	if display == "" {
		display = comp(rep, 1)
	}
	return &FHIRReference{Display: display}
}

var orderStatus = map[string]string{
	"NW": "active", "XO": "active", "SC": "active", "RE": "active",
	"CA": "revoked", "DC": "revoked", "HD": "on-hold", "CM": "completed",
}

func orderPriority(tq string) string {
	switch strings.ToUpper(comp(Repetitions(tq)[0], 6)) {
	case "STAT", "S":
		return "stat"
	case "ASAP", "A":
		return "asap"
	case "R", "ROUTINE":
		return "routine"
	}
	return ""
}

// orderGroup is one ORC-led group of segments.
type orderGroup struct {
	orc Segment
	obr *Segment
	med *Segment // RXO or RXE
}

func orderGroups(m *Message) []orderGroup {
	var groups []orderGroup
	for _, seg := range m.Segments {
		switch seg.Name {
		case "ORC":
			groups = append(groups, orderGroup{orc: seg})
		case "OBR", "RXO", "RXE":
			if len(groups) == 0 {
				groups = append(groups, orderGroup{})
			}
			g := &groups[len(groups)-1]
			s := seg
			if seg.Name == "OBR" {
				g.obr = &s
			} else {
				g.med = &s
			}
		}
	}
	return groups
}

func orderIdentifiers(orc Segment) []FHIRIdentifier {
	var out []FHIRIdentifier
	if v := comp(segmentField(orc, 2), 1); v != "" {
		out = append(out, FHIRIdentifier{System: "urn:hl7v2:placer-order", Value: v})
	}
	if v := comp(segmentField(orc, 3), 1); v != "" {
		out = append(out, FHIRIdentifier{System: "urn:hl7v2:filler-order", Value: v})
	}
	return out
}

// OrdersFromORM maps ORM orders to ServiceRequest/MedicationRequest
// resources (returned as bundle-ready values).
func OrdersFromORM(m *Message, patient *FHIRPatient) ([]any, error) {
	groups := orderGroups(m)
	if len(groups) == 0 {
		return nil, fmt.Errorf("hl7: no ORC order groups for FHIR orders: %w", kernel.ErrMalformed)
	}
	var out []any
	for i, g := range groups {
		status := orderStatus[strings.ToUpper(segmentField(g.orc, 1))]
		if status == "" {
			status = "active"
		}
		authored := hl7DateTime(segmentField(g.orc, 9))
		requester := personRef(segmentField(g.orc, 12))
		priority := orderPriority(segmentField(g.orc, 7))
		var reason []FHIRCodeableConcept
		if g.obr != nil && segmentField(*g.obr, 31) != "" {
			reason = append(reason, codeableFromCE(segmentField(*g.obr, 31)))
		}
		if g.med != nil {
			mr := &FHIRMedicationRequest{
				ResourceType: "MedicationRequest",
				ID:           fmt.Sprintf("medreq-%d", i+1),
				Identifier:   orderIdentifiers(g.orc),
				Status:       status, Intent: "order", Priority: priority,
				Subject: subjectRef(patient), AuthoredOn: authored,
				Requester: requester, ReasonCode: reason,
			}
			// RXO: 1 give code, 2 amount min, 4 units, 6 instructions.
			// RXE: 2 give code, 3 amount, 5 units, 6 instructions.
			codeField, amtField, unitField := 1, 2, 4
			if g.med.Name == "RXE" {
				codeField, amtField, unitField = 2, 3, 5
			}
			mr.Medication = codeableFromCE(segmentField(*g.med, codeField))
			dosage := strings.TrimSpace(strings.Join([]string{
				comp(segmentField(*g.med, amtField), 1),
				comp(segmentField(*g.med, unitField), 1),
				segmentField(*g.med, 6),
			}, " "))
			if dosage != "" {
				mr.DosageInstruction = append(mr.DosageInstruction, FHIRDosage{Text: dosage})
			}
			out = append(out, mr)
			continue
		}
		sr := &FHIRServiceRequest{
			ResourceType: "ServiceRequest",
			ID:           fmt.Sprintf("servreq-%d", i+1),
			Identifier:   orderIdentifiers(g.orc),
			Status:       status, Intent: "order", Priority: priority,
			Subject: subjectRef(patient), AuthoredOn: authored,
			Requester: requester, ReasonCode: reason,
		}
		if g.obr != nil {
			sr.Code = codeableFromCE(segmentField(*g.obr, 4))
			sr.OccurrenceDateTime = hl7DateTime(segmentField(*g.obr, 7))
		}
		out = append(out, sr)
	}
	return out, nil
}

var reportStatus = map[string]string{
	"F": "final", "P": "preliminary", "C": "corrected",
	"X": "cancelled", "R": "registered", "S": "preliminary",
}

// DiagnosticReportsFromORU maps each OBR group to a DiagnosticReport
// referencing that group's Observations (ids as assigned by
// ObservationsFromORU, in message order).
func DiagnosticReportsFromORU(m *Message, patient *FHIRPatient, observations []*FHIRObservation) ([]*FHIRDiagnosticReport, error) {
	var reports []*FHIRDiagnosticReport
	obsIdx := 0
	var cur *FHIRDiagnosticReport
	for _, seg := range m.Segments {
		switch seg.Name {
		case "OBR":
			cur = &FHIRDiagnosticReport{
				ResourceType:      "DiagnosticReport",
				ID:                fmt.Sprintf("report-%d", len(reports)+1),
				Status:            reportStatus[strings.ToUpper(segmentField(seg, 25))],
				Code:              codeableFromCE(segmentField(seg, 4)),
				Subject:           subjectRef(patient),
				EffectiveDateTime: hl7DateTime(segmentField(seg, 7)),
				Issued:            hl7DateTime(segmentField(seg, 22)),
			}
			if cur.Status == "" {
				cur.Status = "unknown"
			}
			if v := comp(segmentField(seg, 2), 1); v != "" {
				cur.Identifier = append(cur.Identifier, FHIRIdentifier{System: "urn:hl7v2:placer-order", Value: v})
			}
			if v := comp(segmentField(seg, 3), 1); v != "" {
				cur.Identifier = append(cur.Identifier, FHIRIdentifier{System: "urn:hl7v2:filler-order", Value: v})
			}
			reports = append(reports, cur)
		case "OBX":
			if cur != nil && obsIdx < len(observations) {
				cur.Result = append(cur.Result, FHIRReference{
					Reference: "Observation/" + observations[obsIdx].ID,
				})
			}
			obsIdx++
		case "NTE":
			if cur != nil && cur.Conclusion == "" && segmentField(seg, 3) != "" {
				cur.Conclusion = segmentField(seg, 3)
			}
		}
	}
	if len(reports) == 0 {
		return nil, fmt.Errorf("hl7: no OBR segments for FHIR DiagnosticReport: %w", kernel.ErrMalformed)
	}
	return reports, nil
}

var appointmentStatus = map[string]string{
	"BOOKED": "booked", "PENDING": "pending", "CANCELLED": "cancelled",
	"CANCELED": "cancelled", "COMPLETE": "fulfilled", "ARRIVED": "arrived",
	"NOSHOW": "noshow", "CHECKED IN": "checked-in", "WAITLIST": "waitlist",
}

// AppointmentFromSIU maps SCH (+AIS/AIL/AIP) to a FHIR Appointment.
func AppointmentFromSIU(m *Message, patient *FHIRPatient) (*FHIRAppointment, error) {
	schs := m.SegmentsNamed("SCH")
	if len(schs) == 0 {
		return nil, fmt.Errorf("hl7: no SCH segment for FHIR Appointment: %w", kernel.ErrMalformed)
	}
	sch := schs[0]
	get := func(f int) string { return segmentField(sch, f) }
	appt := &FHIRAppointment{ResourceType: "Appointment", ID: "appt-1"}
	if v := comp(get(1), 1); v != "" {
		appt.ID = fhirID(v)
		appt.Identifier = append(appt.Identifier, FHIRIdentifier{System: "urn:hl7v2:placer-appointment", Value: v})
	}
	if v := comp(get(2), 1); v != "" {
		appt.Identifier = append(appt.Identifier, FHIRIdentifier{System: "urn:hl7v2:filler-appointment", Value: v})
	}
	appt.Status = appointmentStatus[strings.ToUpper(strings.TrimSpace(get(25)))]
	if appt.Status == "" {
		if strings.HasSuffix(m.MessageType(), "^S15") {
			appt.Status = "cancelled"
		} else {
			appt.Status = "booked"
		}
	}
	if get(7) != "" {
		appt.ReasonCode = append(appt.ReasonCode, codeableFromCE(get(7)))
	}
	if get(8) != "" {
		cc := codeableFromCE(get(8))
		appt.AppointmentType = &cc
	}
	appt.Description = comp(get(6), 2)
	// SCH-11 timing quantity: comp 4 start, comp 5 end.
	tq := Repetitions(get(11))[0]
	appt.Start = hl7DateTime(comp(tq, 4))
	appt.End = hl7DateTime(comp(tq, 5))
	if d, err := strconv.Atoi(strings.TrimSpace(get(9))); err == nil {
		appt.MinutesDuration = d
	}
	for _, ais := range m.SegmentsNamed("AIS") {
		if segmentField(ais, 3) != "" {
			appt.ServiceType = append(appt.ServiceType, codeableFromCE(segmentField(ais, 3)))
		}
	}
	if patient != nil && patient.ID != "" {
		appt.Participant = append(appt.Participant, FHIRAppointmentParticipant{
			Actor: FHIRReference{Reference: "Patient/" + patient.ID}, Status: "accepted",
		})
	}
	for _, ail := range m.SegmentsNamed("AIL") {
		if loc := segmentField(ail, 3); loc != "" {
			parts := []string{}
			for _, n := range []int{1, 2, 3} {
				if v := comp(loc, n); v != "" {
					parts = append(parts, v)
				}
			}
			appt.Participant = append(appt.Participant, FHIRAppointmentParticipant{
				Actor: FHIRReference{Display: strings.Join(parts, " / ")}, Status: "accepted",
			})
		}
	}
	for _, aip := range m.SegmentsNamed("AIP") {
		if ref := personRef(segmentField(aip, 3)); ref != nil {
			appt.Participant = append(appt.Participant, FHIRAppointmentParticipant{
				Actor: *ref, Status: "accepted",
			})
		}
	}
	return appt, nil
}

// toFHIRExtended handles the v0.4.0 message types inside ToFHIR.
// handled=false means the caller should report unsupported.
func toFHIRExtended(m *Message, kind, trigger string, add func(string, any)) (bool, error) {
	patientOpt := func() (*FHIRPatient, error) {
		if len(m.SegmentsNamed("PID")) == 0 {
			return nil, nil
		}
		p, err := PatientFromPID(m)
		if err != nil {
			return nil, err
		}
		add("Patient/"+p.ID, p)
		return p, nil
	}
	switch {
	case kind == "ADT" && (trigger == "A03" || trigger == "A08"):
		patient, err := PatientFromPID(m)
		if err != nil {
			return true, err
		}
		add("Patient/"+patient.ID, patient)
		if len(m.SegmentsNamed("PV1")) > 0 {
			enc, err := EncounterFromPV1(m, patient)
			if err != nil {
				return true, err
			}
			if trigger == "A03" {
				enc.Status = "finished"
				end := hl7DateTime(m.Get("PV1", 45))
				if end == "" {
					end = hl7DateTime(m.Get("EVN", 2))
				}
				if end != "" {
					if enc.Period == nil {
						enc.Period = &FHIRPeriod{}
					}
					enc.Period.End = end
				}
			} else if enc.Period != nil && enc.Period.End != "" {
				enc.Status = "finished"
			}
			add("Encounter/"+enc.ID, enc)
		}
		return true, nil
	case kind == "ORM":
		patient, err := patientOpt()
		if err != nil {
			return true, err
		}
		orders, err := OrdersFromORM(m, patient)
		if err != nil {
			return true, err
		}
		for _, o := range orders {
			switch r := o.(type) {
			case *FHIRServiceRequest:
				add("ServiceRequest/"+r.ID, r)
			case *FHIRMedicationRequest:
				add("MedicationRequest/"+r.ID, r)
			}
		}
		return true, nil
	case kind == "SIU":
		patient, err := patientOpt()
		if err != nil {
			return true, err
		}
		appt, err := AppointmentFromSIU(m, patient)
		if err != nil {
			return true, err
		}
		add("Appointment/"+appt.ID, appt)
		return true, nil
	}
	return false, nil
}
