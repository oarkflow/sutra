package hl7

// HL7 v2 -> FHIR JSON mapping subset (v0.3.0).
//
// Supported: ADT^A01 (admit) -> Bundle{Patient, Encounter} and
// ORU^R01 (results) -> Bundle{Patient (if PID present),
// Observation per OBX, DiagnosticReport per OBR}; ORM^O01,
// ADT^A03/A08 and SIU scheduling are in fhir_v4.go (v0.4.0).
// This is a documented field mapping, not a
// FHIR validator and not the full HL7 v2-to-FHIR IG: no profiles,
// no terminology translation beyond the small system table below,
// no references beyond Patient/<id> and Encounter/<visit>.
//
// Mapping (component = ^-separated, repetition = ~-separated):
//
//	Patient.id            PID-3.1 of first repetition (sanitised)
//	Patient.identifier[]  PID-3 repetitions: value=.1,
//	                      system=urn:hl7v2:assigning-authority:<.4>
//	                      (or urn:hl7v2:identifier-type:<.5>),
//	                      type coding code=.5
//	Patient.name[]        PID-5: family=.1 given=[.2,.3]
//	Patient.birthDate     PID-7 (YYYYMMDD -> YYYY-MM-DD)
//	Patient.gender        PID-8: M/F/O/U -> male/female/other/unknown
//	Patient.address[]     PID-11: line=[.1], city=.3 state=.4
//	                      postalCode=.5 country=.6
//	Patient.telecom[]     PID-13 (phone), PID-14 (work phone)
//	Encounter.status      "in-progress" (A01 admit)
//	Encounter.class       PV1-2: I->IMP inpatient, O->AMB ambulatory,
//	                      E->EMER emergency (v3 ActCode), else PV1-2 raw
//	Encounter.identifier  PV1-19.1 (visit number)
//	Encounter.period      PV1-44 admit / PV1-45 discharge DTM
//	Encounter.location    PV1-3 (.1^.2^.3 as display text)
//	Encounter.participant PV1-7 attending (.1 id, .2^.3 name display)
//	Observation.status    OBX-11: F final, P preliminary, C corrected,
//	                      X cancelled, else unknown
//	Observation.code      OBX-3: coding code=.1 display=.2 system from
//	                      .3 (LN -> http://loinc.org, else urn:hl7v2:<.3>)
//	Observation.value[x]  OBX-2 NM -> valueQuantity (unit OBX-6.1),
//	                      CWE/CE -> valueCodeableConcept (OBX-5 comps),
//	                      else valueString (OBX-5)
//	Observation.referenceRange  OBX-7 as text
//	Observation.interpretation  OBX-8 flag code
//	Observation.effectiveDateTime OBX-14, else OBR-7
//	Observation.subject   Patient/<id>
//
// HL7 DTM values are converted to RFC 3339 assuming UTC when no
// offset is present (documented assumption; offsets +HHMM honoured).

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// FHIRBundle is a FHIR Bundle resource (type "collection").
type FHIRBundle struct {
	ResourceType string            `json:"resourceType"`
	Type         string            `json:"type"`
	Entry        []FHIRBundleEntry `json:"entry"`
}

// FHIRBundleEntry is one Bundle.entry.
type FHIRBundleEntry struct {
	FullURL  string `json:"fullUrl"`
	Resource any    `json:"resource"`
}

// FHIRCoding is a FHIR Coding.
type FHIRCoding struct {
	System  string `json:"system,omitempty"`
	Code    string `json:"code,omitempty"`
	Display string `json:"display,omitempty"`
}

// FHIRCodeableConcept is a FHIR CodeableConcept.
type FHIRCodeableConcept struct {
	Coding []FHIRCoding `json:"coding,omitempty"`
	Text   string       `json:"text,omitempty"`
}

// FHIRIdentifier is a FHIR Identifier.
type FHIRIdentifier struct {
	System string               `json:"system,omitempty"`
	Value  string               `json:"value"`
	Type   *FHIRCodeableConcept `json:"type,omitempty"`
}

// FHIRReference is a FHIR Reference.
type FHIRReference struct {
	Reference string `json:"reference,omitempty"`
	Display   string `json:"display,omitempty"`
}

// FHIRPatient is the mapped Patient subset.
type FHIRPatient struct {
	ResourceType string           `json:"resourceType"`
	ID           string           `json:"id,omitempty"`
	Identifier   []FHIRIdentifier `json:"identifier,omitempty"`
	Name         []FHIRHumanName  `json:"name,omitempty"`
	BirthDate    string           `json:"birthDate,omitempty"`
	Gender       string           `json:"gender,omitempty"`
	Address      []FHIRAddress    `json:"address,omitempty"`
	Telecom      []FHIRContact    `json:"telecom,omitempty"`
}

// FHIRHumanName is a FHIR HumanName.
type FHIRHumanName struct {
	Family string   `json:"family,omitempty"`
	Given  []string `json:"given,omitempty"`
}

// FHIRAddress is a FHIR Address.
type FHIRAddress struct {
	Line       []string `json:"line,omitempty"`
	City       string   `json:"city,omitempty"`
	State      string   `json:"state,omitempty"`
	PostalCode string   `json:"postalCode,omitempty"`
	Country    string   `json:"country,omitempty"`
}

// FHIRContact is a FHIR ContactPoint.
type FHIRContact struct {
	System string `json:"system"`
	Value  string `json:"value"`
	Use    string `json:"use,omitempty"`
}

// FHIREncounter is the mapped Encounter subset.
type FHIREncounter struct {
	ResourceType string                     `json:"resourceType"`
	ID           string                     `json:"id,omitempty"`
	Status       string                     `json:"status"`
	Class        FHIRCoding                 `json:"class"`
	Identifier   []FHIRIdentifier           `json:"identifier,omitempty"`
	Subject      *FHIRReference             `json:"subject,omitempty"`
	Period       *FHIRPeriod                `json:"period,omitempty"`
	Location     []FHIREncounterLocation    `json:"location,omitempty"`
	Participant  []FHIREncounterParticipant `json:"participant,omitempty"`
}

// FHIRPeriod is a FHIR Period.
type FHIRPeriod struct {
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
}

// FHIREncounterLocation is Encounter.location.
type FHIREncounterLocation struct {
	Location FHIRReference `json:"location"`
}

// FHIREncounterParticipant is Encounter.participant.
type FHIREncounterParticipant struct {
	Individual FHIRReference `json:"individual"`
}

// FHIRObservation is the mapped Observation subset.
type FHIRObservation struct {
	ResourceType      string                `json:"resourceType"`
	ID                string                `json:"id,omitempty"`
	Status            string                `json:"status"`
	Code              FHIRCodeableConcept   `json:"code"`
	Subject           *FHIRReference        `json:"subject,omitempty"`
	EffectiveDateTime string                `json:"effectiveDateTime,omitempty"`
	ValueQuantity     *FHIRQuantity         `json:"valueQuantity,omitempty"`
	ValueString       *string               `json:"valueString,omitempty"`
	ValueCodeable     *FHIRCodeableConcept  `json:"valueCodeableConcept,omitempty"`
	ReferenceRange    []FHIRRefRange        `json:"referenceRange,omitempty"`
	Interpretation    []FHIRCodeableConcept `json:"interpretation,omitempty"`
}

// FHIRQuantity is a FHIR Quantity.
type FHIRQuantity struct {
	Value float64 `json:"value"`
	Unit  string  `json:"unit,omitempty"`
}

// FHIRRefRange is Observation.referenceRange (text form).
type FHIRRefRange struct {
	Text string `json:"text"`
}

func comp(rep string, n int) string { // 1-based component
	parts := strings.Split(rep, "^")
	if n >= 1 && n <= len(parts) {
		return parts[n-1]
	}
	return ""
}

// fhirID sanitises a value into a FHIR id ([A-Za-z0-9-.]{1,64}).
func fhirID(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

// hl7Date converts YYYYMMDD to YYYY-MM-DD ("" if unparseable).
func hl7Date(s string) string {
	if len(s) < 8 {
		return ""
	}
	return s[0:4] + "-" + s[4:6] + "-" + s[6:8]
}

// hl7DateTime converts an HL7 DTM to RFC 3339 (UTC assumed when no
// offset; "" if unparseable/too short).
func hl7DateTime(s string) string {
	if len(s) < 8 {
		return ""
	}
	date := hl7Date(s)
	offset := "Z"
	if i := strings.IndexAny(s[8:], "+-"); i >= 0 {
		off := s[8+i:]
		if len(off) == 5 {
			offset = off[:3] + ":" + off[3:]
		}
	}
	digits := s[8:]
	if i := strings.IndexAny(digits, "+-."); i >= 0 {
		digits = digits[:i]
	}
	hh, mm, ss := "00", "00", "00"
	if len(digits) >= 2 {
		hh = digits[0:2]
	}
	if len(digits) >= 4 {
		mm = digits[2:4]
	}
	if len(digits) >= 6 {
		ss = digits[4:6]
	}
	return fmt.Sprintf("%sT%s:%s:%s%s", date, hh, mm, ss, offset)
}

var genderMap = map[string]string{"M": "male", "F": "female", "O": "other", "U": "unknown"}

// PatientFromPID maps the PID segment to a FHIR Patient.
func PatientFromPID(m *Message) (*FHIRPatient, error) {
	if len(m.SegmentsNamed("PID")) == 0 {
		return nil, fmt.Errorf("hl7: no PID segment for FHIR Patient: %w", kernel.ErrMalformed)
	}
	p := &FHIRPatient{ResourceType: "Patient"}
	for _, rep := range m.GetRepetitions("PID", 3) {
		id := comp(rep, 1)
		if id == "" {
			continue
		}
		if p.ID == "" {
			p.ID = fhirID(id)
		}
		ident := FHIRIdentifier{Value: id}
		switch {
		case comp(rep, 4) != "":
			ident.System = "urn:hl7v2:assigning-authority:" + comp(rep, 4)
		case comp(rep, 5) != "":
			ident.System = "urn:hl7v2:identifier-type:" + comp(rep, 5)
		}
		if t := comp(rep, 5); t != "" {
			ident.Type = &FHIRCodeableConcept{Coding: []FHIRCoding{{Code: t}}}
		}
		p.Identifier = append(p.Identifier, ident)
	}
	if name := m.Get("PID", 5); name != "" {
		rep := Repetitions(name)[0]
		hn := FHIRHumanName{Family: comp(rep, 1)}
		for _, n := range []int{2, 3} {
			if g := comp(rep, n); g != "" {
				hn.Given = append(hn.Given, g)
			}
		}
		p.Name = append(p.Name, hn)
	}
	p.BirthDate = hl7Date(m.Get("PID", 7))
	p.Gender = genderMap[strings.ToUpper(m.Get("PID", 8))]
	if addr := m.Get("PID", 11); addr != "" {
		rep := Repetitions(addr)[0]
		a := FHIRAddress{City: comp(rep, 3), State: comp(rep, 4),
			PostalCode: comp(rep, 5), Country: comp(rep, 6)}
		if line := comp(rep, 1); line != "" {
			a.Line = []string{line}
		}
		if line2 := comp(rep, 2); line2 != "" {
			a.Line = append(a.Line, line2)
		}
		p.Address = append(p.Address, a)
	}
	if tel := m.Get("PID", 13); tel != "" {
		p.Telecom = append(p.Telecom, FHIRContact{System: "phone", Value: comp(Repetitions(tel)[0], 1), Use: "home"})
	}
	if tel := m.Get("PID", 14); tel != "" {
		p.Telecom = append(p.Telecom, FHIRContact{System: "phone", Value: comp(Repetitions(tel)[0], 1), Use: "work"})
	}
	return p, nil
}

var encounterClass = map[string]FHIRCoding{
	"I": {System: "http://terminology.hl7.org/CodeSystem/v3-ActCode", Code: "IMP", Display: "inpatient encounter"},
	"O": {System: "http://terminology.hl7.org/CodeSystem/v3-ActCode", Code: "AMB", Display: "ambulatory"},
	"E": {System: "http://terminology.hl7.org/CodeSystem/v3-ActCode", Code: "EMER", Display: "emergency"},
}

// EncounterFromPV1 maps PV1 (ADT A01) to a FHIR Encounter.
func EncounterFromPV1(m *Message, patient *FHIRPatient) (*FHIREncounter, error) {
	if len(m.SegmentsNamed("PV1")) == 0 {
		return nil, fmt.Errorf("hl7: no PV1 segment for FHIR Encounter: %w", kernel.ErrMalformed)
	}
	e := &FHIREncounter{ResourceType: "Encounter", Status: "in-progress"}
	if c, ok := encounterClass[strings.ToUpper(m.Get("PV1", 2))]; ok {
		e.Class = c
	} else {
		e.Class = FHIRCoding{Code: m.Get("PV1", 2)}
	}
	if visit := comp(m.Get("PV1", 19), 1); visit != "" {
		e.ID = fhirID(visit)
		e.Identifier = append(e.Identifier, FHIRIdentifier{
			System: "urn:hl7v2:visit-number", Value: visit})
	}
	if patient != nil && patient.ID != "" {
		e.Subject = &FHIRReference{Reference: "Patient/" + patient.ID}
	}
	start, end := hl7DateTime(m.Get("PV1", 44)), hl7DateTime(m.Get("PV1", 45))
	if start != "" || end != "" {
		e.Period = &FHIRPeriod{Start: start, End: end}
	}
	if loc := m.Get("PV1", 3); loc != "" {
		parts := []string{}
		for _, n := range []int{1, 2, 3} {
			if v := comp(loc, n); v != "" {
				parts = append(parts, v)
			}
		}
		e.Location = append(e.Location, FHIREncounterLocation{
			Location: FHIRReference{Display: strings.Join(parts, " / ")}})
	}
	if att := m.Get("PV1", 7); att != "" {
		rep := Repetitions(att)[0]
		display := strings.TrimSpace(comp(rep, 3) + " " + comp(rep, 2))
		e.Participant = append(e.Participant, FHIREncounterParticipant{
			Individual: FHIRReference{Display: display}})
	}
	return e, nil
}

var obsStatus = map[string]string{
	"F": "final", "P": "preliminary", "C": "corrected",
	"X": "cancelled", "R": "registered", "S": "preliminary",
}

func codeSystem(name string) string {
	switch strings.ToUpper(name) {
	case "LN":
		return "http://loinc.org"
	case "":
		return ""
	default:
		return "urn:hl7v2:" + name
	}
}

// ObservationsFromORU maps each OBX to a FHIR Observation.
func ObservationsFromORU(m *Message, patient *FHIRPatient) ([]*FHIRObservation, error) {
	obxs := m.SegmentsNamed("OBX")
	if len(obxs) == 0 {
		return nil, fmt.Errorf("hl7: no OBX segments for FHIR Observations: %w", kernel.ErrMalformed)
	}
	obrTime := hl7DateTime(m.Get("OBR", 7))
	var out []*FHIRObservation
	for i, seg := range obxs {
		get := func(field int) string { return segmentField(seg, field) }
		o := &FHIRObservation{
			ResourceType: "Observation",
			ID:           fmt.Sprintf("obs-%d", i+1),
			Status:       obsStatus[strings.ToUpper(get(11))],
		}
		if o.Status == "" {
			o.Status = "unknown"
		}
		code := get(3)
		o.Code = FHIRCodeableConcept{
			Coding: []FHIRCoding{{
				System: codeSystem(comp(code, 3)), Code: comp(code, 1), Display: comp(code, 2)}},
			Text: comp(code, 2),
		}
		if patient != nil && patient.ID != "" {
			o.Subject = &FHIRReference{Reference: "Patient/" + patient.ID}
		}
		o.EffectiveDateTime = hl7DateTime(get(14))
		if o.EffectiveDateTime == "" {
			o.EffectiveDateTime = obrTime
		}
		value := get(5)
		switch strings.ToUpper(get(2)) {
		case "NM":
			if f, err := strconv.ParseFloat(strings.TrimSpace(comp(value, 1)), 64); err == nil {
				o.ValueQuantity = &FHIRQuantity{Value: f, Unit: comp(get(6), 1)}
			} else {
				v := value
				o.ValueString = &v
			}
		case "CWE", "CE":
			o.ValueCodeable = &FHIRCodeableConcept{
				Coding: []FHIRCoding{{
					System: codeSystem(comp(value, 3)), Code: comp(value, 1), Display: comp(value, 2)}},
				Text: comp(value, 2),
			}
		default: // ST, TX, and anything else as string
			v := value
			o.ValueString = &v
		}
		if rr := get(7); rr != "" {
			o.ReferenceRange = append(o.ReferenceRange, FHIRRefRange{Text: rr})
		}
		if flag := get(8); flag != "" {
			o.Interpretation = append(o.Interpretation, FHIRCodeableConcept{
				Coding: []FHIRCoding{{
					System: "http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation",
					Code:   comp(flag, 1)}}})
		}
		out = append(out, o)
	}
	return out, nil
}

// ToFHIR maps a supported HL7 v2 message (ADT^A01/A03/A08, ORU^R01,
// ORM^O01, SIU scheduling; see fhir_v4.go) to a
// FHIR Bundle per the mapping documented at the top of this file.
func ToFHIR(m *Message) (*FHIRBundle, error) {
	parts := strings.Split(m.MessageType(), "^")
	kind, trigger := parts[0], ""
	if len(parts) > 1 {
		trigger = parts[1]
	}
	bundle := &FHIRBundle{ResourceType: "Bundle", Type: "collection"}
	add := func(fullURL string, res any) {
		bundle.Entry = append(bundle.Entry, FHIRBundleEntry{FullURL: fullURL, Resource: res})
	}
	switch {
	case kind == "ADT" && trigger == "A01":
		patient, err := PatientFromPID(m)
		if err != nil {
			return nil, err
		}
		add("Patient/"+patient.ID, patient)
		enc, err := EncounterFromPV1(m, patient)
		if err != nil {
			return nil, err
		}
		add("Encounter/"+enc.ID, enc)
	case kind == "ORU":
		var patient *FHIRPatient
		if len(m.SegmentsNamed("PID")) > 0 {
			var err error
			if patient, err = PatientFromPID(m); err != nil {
				return nil, err
			}
			add("Patient/"+patient.ID, patient)
		}
		obs, err := ObservationsFromORU(m, patient)
		if err != nil {
			return nil, err
		}
		for _, o := range obs {
			add("Observation/"+o.ID, o)
		}
		// v0.4.0: one DiagnosticReport per OBR group, appended after
		// the Observations it references.
		if reports, err := DiagnosticReportsFromORU(m, patient, obs); err == nil {
			for _, r := range reports {
				add("DiagnosticReport/"+r.ID, r)
			}
		}
	default:
		if handled, err := toFHIRExtended(m, kind, trigger, add); handled {
			if err != nil {
				return nil, err
			}
			return bundle, nil
		}
		return nil, fmt.Errorf("hl7: FHIR mapping subset does not support %s: %w",
			m.MessageType(), kernel.ErrMalformed)
	}
	return bundle, nil
}

// ToFHIRJSON is ToFHIR marshalled as indented JSON.
func ToFHIRJSON(m *Message) ([]byte, error) {
	bundle, err := ToFHIR(m)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(bundle, "", "  ")
}
