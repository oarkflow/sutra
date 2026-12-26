package dicom

// DIMSE subset: Explicit VR Little Endian dataset elements
// (transfer syntax 1.2.840.10008.1.2.1) and the C-ECHO / C-STORE /
// C-FIND command sets carried in P-DATA-TF PDVs.
//
// Wire facts honoured here:
//   - Data set elements: tag (group u16le, element u16le), VR (2 ASCII
//     letters), length (u16le, or reserved u16 + u32le for the long
//     VRs OB/OW/OF/SQ/UC/UR/UT/UN), value padded to even length
//     (space for text VRs, NUL for UI, zero otherwise).
//   - The DIMSE command set is always Implicit VR Little Endian
//     (PS3.7): tag, u32le length, value — no VR letters — and starts
//     with (0000,0000) Command Group Length.
//   - P-DATA-TF body is a sequence of PDV items: length u32be
//     (counting context-id + control + fragment), presentation
//     context id, message control header (bit 0: 1=command, 0=data;
//     bit 1: last fragment), fragment bytes.
//
// C-GET/C-MOVE command sets with sub-operation counts are in this
// file; Implicit VR Little Endian data sets are in implicit.go.
// Not implemented: undefined-length elements/sequences (rejected),
// pixel-data encapsulation, N-* services, association negotiation
// state machine, TLS. Sequence (SQ)
// values are carried as item bytes; EncodeSequence/DecodeSequence
// handle defined-length items only.

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Tag is a DICOM data element tag.
type Tag struct {
	Group uint16
	Elem  uint16
}

// String renders "(0010,0010)".
func (t Tag) String() string { return fmt.Sprintf("(%04X,%04X)", t.Group, t.Elem) }

// Common tags used by this subset.
var (
	TagCommandGroupLength        = Tag{0x0000, 0x0000}
	TagAffectedSOPClassUID       = Tag{0x0000, 0x0002}
	TagRequestedSOPClassUID      = Tag{0x0000, 0x0003}
	TagCommandField              = Tag{0x0000, 0x0100}
	TagMessageID                 = Tag{0x0000, 0x0110}
	TagMessageIDBeingRespondedTo = Tag{0x0000, 0x0120}
	TagPriority                  = Tag{0x0000, 0x0700}
	TagDataSetType               = Tag{0x0000, 0x0800}
	TagStatus                    = Tag{0x0000, 0x0900}
	TagAffectedSOPInstanceUID    = Tag{0x0000, 0x1000}
	TagRequestedSOPInstanceUID   = Tag{0x0000, 0x1001}
	TagMoveDestination           = Tag{0x0000, 0x0600} // AE, C-MOVE-RQ
	TagNumberOfRemainingSubops   = Tag{0x0000, 0x1020} // US, C-GET/C-MOVE-RSP
	TagNumberOfCompletedSubops   = Tag{0x0000, 0x1021}
	TagNumberOfFailedSubops      = Tag{0x0000, 0x1022}
	TagNumberOfWarningSubops     = Tag{0x0000, 0x1023}
	TagEventTypeID               = Tag{0x0000, 0x1002} // US, N-EVENT-REPORT-RQ
	TagActionTypeID              = Tag{0x0000, 0x1008} // US, N-ACTION-RQ

	TagSOPClassUID    = Tag{0x0008, 0x0016}
	TagSOPInstanceUID = Tag{0x0008, 0x0018}
	TagModality       = Tag{0x0008, 0x0060}
	TagPatientName    = Tag{0x0010, 0x0010}
	TagPatientID      = Tag{0x0010, 0x0020}
	TagStudyInstance  = Tag{0x0020, 0x000D}
	TagSeriesInstance = Tag{0x0020, 0x000E}
	TagPixelData      = Tag{0x7FE0, 0x0010}
)

// Well-known SOP Class UIDs.
const (
	SOPVerification        = "1.2.840.10008.1.1"
	SOPCTImageStorage      = "1.2.840.10008.5.1.4.1.1.2"
	SOPPatientRootFind     = "1.2.840.10008.5.1.4.1.2.1.1"
	SOPPatientRootMove     = "1.2.840.10008.5.1.4.1.2.1.2"
	SOPPatientRootGet      = "1.2.840.10008.5.1.4.1.2.1.3"
	SOPStudyRootFind       = "1.2.840.10008.5.1.4.1.2.2.1"
	SOPStudyRootMove       = "1.2.840.10008.5.1.4.1.2.2.2"
	SOPStudyRootGet        = "1.2.840.10008.5.1.4.1.2.2.3"
	TransferSyntaxExplicit = "1.2.840.10008.1.2.1" // Explicit VR LE
	TransferSyntaxImplicit = "1.2.840.10008.1.2"   // Implicit VR LE
)

// DIMSE command fields (0000,0100).
const (
	CommandCStoreRQ  uint16 = 0x0001
	CommandCStoreRSP uint16 = 0x8001
	CommandCFindRQ   uint16 = 0x0020
	CommandCFindRSP  uint16 = 0x8020
	CommandCGetRQ    uint16 = 0x0010
	CommandCGetRSP   uint16 = 0x8010
	CommandCMoveRQ   uint16 = 0x0021
	CommandCMoveRSP  uint16 = 0x8021
	CommandCEchoRQ   uint16 = 0x0030
	CommandCEchoRSP  uint16 = 0x8030
	// Normalized services (storage commitment subset, v0.4.0).
	CommandNEventReportRQ  uint16 = 0x0100
	CommandNEventReportRSP uint16 = 0x8100
	CommandNActionRQ       uint16 = 0x0130
	CommandNActionRSP      uint16 = 0x8130
)

// DIMSE status values (0000,0900), subset.
const (
	StatusSuccess uint16 = 0x0000
	StatusPending uint16 = 0xFF00
	// StatusCancel is returned for a cancelled C-FIND.
	StatusCancel uint16 = 0xFE00
	// StatusFailure is a generic processing failure (C-STORE 0xC000
	// range is service-specific; this is the C-ECHO/C-FIND failure).
	StatusFailure uint16 = 0xA700
	// C-GET/C-MOVE statuses (PS3.4 Annex C): refused out of
	// resources, warning = sub-operations complete with failures.
	StatusRefusedOutOfResourcesMatches uint16 = 0xA701 // unable to calculate number of matches
	StatusRefusedOutOfResourcesSubops  uint16 = 0xA702 // unable to perform sub-operations
	StatusMoveDestinationUnknown       uint16 = 0xA801 // C-MOVE only
	StatusSubopsCompleteWithFailures   uint16 = 0xB000 // warning
)

// DataSetType values (0000,0800): 0x0101 means no data set follows.
const (
	DataSetPresent uint16 = 0x0000
	DataSetAbsent  uint16 = 0x0101
)

// Element is one explicit-VR data element. Value is the raw value
// bytes without padding.
type Element struct {
	Tag   Tag
	VR    string // two letters, e.g. "PN", "UI", "US", "OB"
	Value []byte
}

// StringElement builds a text element.
func StringElement(tag Tag, vr, v string) Element {
	return Element{Tag: tag, VR: vr, Value: []byte(v)}
}

// Uint16Element builds a US element.
func Uint16Element(tag Tag, v uint16) Element {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, v)
	return Element{Tag: tag, VR: "US", Value: b}
}

// Uint32Element builds a UL element.
func Uint32Element(tag Tag, v uint32) Element {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return Element{Tag: tag, VR: "UL", Value: b}
}

// String returns the value as text with DICOM padding (trailing
// space/NUL) trimmed.
func (e Element) String() string {
	return strings.TrimRight(string(e.Value), " \x00")
}

// Uint16 reads a 2-byte little-endian value.
func (e Element) Uint16() (uint16, bool) {
	if len(e.Value) != 2 {
		return 0, false
	}
	return binary.LittleEndian.Uint16(e.Value), true
}

// Uint32 reads a 4-byte little-endian value.
func (e Element) Uint32() (uint32, bool) {
	if len(e.Value) != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(e.Value), true
}

var longVRs = map[string]bool{
	"OB": true, "OW": true, "OF": true, "SQ": true,
	"UC": true, "UR": true, "UT": true, "UN": true,
}

var knownVRs = map[string]bool{
	"AE": true, "AS": true, "AT": true, "CS": true, "DA": true,
	"DS": true, "DT": true, "FL": true, "FD": true, "IS": true,
	"LO": true, "LT": true, "OB": true, "OD": true, "OF": true,
	"OL": true, "OV": true, "OW": true, "PN": true, "SH": true,
	"SL": true, "SQ": true, "SS": true, "ST": true, "SV": true,
	"TM": true, "UC": true, "UI": true, "UL": true, "UN": true,
	"UR": true, "US": true, "UT": true, "UV": true,
}

func padByte(vr string) byte {
	switch vr {
	case "UI":
		return 0
	case "AE", "AS", "CS", "DA", "DS", "DT", "IS", "LO", "LT", "PN",
		"SH", "ST", "TM", "UC", "UR", "UT":
		return ' '
	default:
		return 0
	}
}

// Dataset is an ordered list of elements.
type Dataset struct {
	Elements []Element
}

// Get returns the first element with tag.
func (d *Dataset) Get(tag Tag) (Element, bool) {
	if d == nil {
		return Element{}, false
	}
	for _, e := range d.Elements {
		if e.Tag == tag {
			return e, true
		}
	}
	return Element{}, false
}

// GetString returns the trimmed text value of tag, or "".
func (d *Dataset) GetString(tag Tag) string {
	if e, ok := d.Get(tag); ok {
		return e.String()
	}
	return ""
}

// Set replaces or appends an element, keeping elements sorted by tag
// (DICOM requires ascending tag order within a data set).
func (d *Dataset) Set(e Element) {
	for i, cur := range d.Elements {
		if cur.Tag == e.Tag {
			d.Elements[i] = e
			return
		}
	}
	d.Elements = append(d.Elements, e)
	sort.SliceStable(d.Elements, func(i, j int) bool {
		if d.Elements[i].Tag.Group != d.Elements[j].Tag.Group {
			return d.Elements[i].Tag.Group < d.Elements[j].Tag.Group
		}
		return d.Elements[i].Tag.Elem < d.Elements[j].Tag.Elem
	})
}

// EncodeDataset serialises elements as Explicit VR Little Endian.
// Elements are emitted in the order given (use Dataset.Set to keep
// ascending tag order); odd-length values are padded per VR.
func EncodeDataset(d *Dataset) ([]byte, error) {
	if d == nil {
		return nil, nil
	}
	var out []byte
	for _, e := range d.Elements {
		if !knownVRs[e.VR] {
			return nil, fmt.Errorf("dicom: unknown VR %q for %s: %w", e.VR, e.Tag, kernel.ErrMalformed)
		}
		out = binary.LittleEndian.AppendUint16(out, e.Tag.Group)
		out = binary.LittleEndian.AppendUint16(out, e.Tag.Elem)
		out = append(out, e.VR...)
		padded := len(e.Value)
		if padded%2 == 1 {
			padded++
		}
		if longVRs[e.VR] {
			out = append(out, 0, 0)
			out = binary.LittleEndian.AppendUint32(out, uint32(padded))
		} else {
			if padded > 0xFFFF {
				return nil, fmt.Errorf("dicom: element %s VR %s value %d bytes exceeds u16 length: %w",
					e.Tag, e.VR, len(e.Value), kernel.ErrTooLarge)
			}
			out = binary.LittleEndian.AppendUint16(out, uint16(padded))
		}
		out = append(out, e.Value...)
		if padded != len(e.Value) {
			out = append(out, padByte(e.VR))
		}
	}
	return out, nil
}

// DecodeDataset parses Explicit VR Little Endian elements until b is
// exhausted. Undefined length (0xFFFFFFFF) is rejected. Values keep
// their wire padding; Element.String trims it.
func DecodeDataset(b []byte) (*Dataset, error) {
	d := &Dataset{}
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("dicom: truncated element header (%d bytes left): %w", len(b), kernel.ErrMalformed)
		}
		tag := Tag{binary.LittleEndian.Uint16(b[0:2]), binary.LittleEndian.Uint16(b[2:4])}
		vr := string(b[4:6])
		if !knownVRs[vr] {
			return nil, fmt.Errorf("dicom: unknown VR %q at %s: %w", vr, tag, kernel.ErrMalformed)
		}
		var length int
		hdr := 8
		if longVRs[vr] {
			if len(b) < 12 {
				return nil, fmt.Errorf("dicom: truncated long-VR header at %s: %w", tag, kernel.ErrMalformed)
			}
			n := binary.LittleEndian.Uint32(b[8:12])
			if n == 0xFFFFFFFF {
				return nil, fmt.Errorf("dicom: undefined length at %s not supported: %w", tag, kernel.ErrMalformed)
			}
			length, hdr = int(n), 12
		} else {
			length = int(binary.LittleEndian.Uint16(b[6:8]))
		}
		if len(b) < hdr+length {
			return nil, fmt.Errorf("dicom: truncated value at %s (want %d, have %d): %w",
				tag, length, len(b)-hdr, kernel.ErrMalformed)
		}
		value := append([]byte(nil), b[hdr:hdr+length]...)
		// Values keep wire padding; Element.String trims it.
		d.Elements = append(d.Elements, Element{Tag: tag, VR: vr, Value: value})
		b = b[hdr+length:]
	}
	return d, nil
}

// EncodeSequence builds an SQ value from defined-length items:
// (FFFE,E000) length u32le, item dataset bytes, per item.
func EncodeSequence(items []*Dataset) ([]byte, error) {
	var out []byte
	for _, item := range items {
		body, err := EncodeDataset(item)
		if err != nil {
			return nil, err
		}
		out = binary.LittleEndian.AppendUint16(out, 0xFFFE)
		out = binary.LittleEndian.AppendUint16(out, 0xE000)
		out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
		out = append(out, body...)
	}
	return out, nil
}

// DecodeSequence parses defined-length SQ items.
func DecodeSequence(b []byte) ([]*Dataset, error) {
	var items []*Dataset
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("dicom: truncated sequence item header: %w", kernel.ErrMalformed)
		}
		group := binary.LittleEndian.Uint16(b[0:2])
		elem := binary.LittleEndian.Uint16(b[2:4])
		n := binary.LittleEndian.Uint32(b[4:8])
		if group != 0xFFFE || elem != 0xE000 {
			return nil, fmt.Errorf("dicom: expected item tag (FFFE,E000), got (%04X,%04X): %w", group, elem, kernel.ErrMalformed)
		}
		if n == 0xFFFFFFFF {
			return nil, fmt.Errorf("dicom: undefined-length sequence item not supported: %w", kernel.ErrMalformed)
		}
		if len(b) < 8+int(n) {
			return nil, fmt.Errorf("dicom: truncated sequence item: %w", kernel.ErrMalformed)
		}
		ds, err := DecodeDataset(b[8 : 8+n])
		if err != nil {
			return nil, err
		}
		items = append(items, ds)
		b = b[8+n:]
	}
	return items, nil
}

// --- DIMSE command set + message ------------------------------------

// DIMSEMessage is one C-ECHO/C-STORE/C-FIND request or response.
// DataSet is the explicit-VR data set (C-STORE object, C-FIND
// identifier/response identifier); nil means no data set follows.
type DIMSEMessage struct {
	CommandField uint16
	MessageID    uint16 // requests
	// MessageIDBeingRespondedTo is set on responses.
	MessageIDBeingRespondedTo uint16
	// SOPClassUID is Affected SOP Class UID (0000,0002).
	SOPClassUID string
	// SOPInstanceUID is Affected SOP Instance UID (0000,1000),
	// used by C-STORE.
	SOPInstanceUID string
	Priority       uint16 // C-STORE/C-FIND/C-GET/C-MOVE requests (0=medium)
	Status         uint16 // responses
	HasStatus      bool
	// MoveDestination is (0000,0600), the destination AE title of a
	// C-MOVE-RQ.
	MoveDestination string
	// SubOperations carries the (0000,1020-1023) counts of a
	// C-GET/C-MOVE response; nil fields are omitted.
	SubOperations *SubOperationCounts
	DataSet       *Dataset
	// UseRequestedSOP selects Requested SOP Class/Instance UID
	// (0000,0003)/(0000,1001) instead of Affected (0000,0002)/
	// (0000,1000); set for N-ACTION/N-EVENT-REPORT (v0.4.0).
	UseRequestedSOP bool
	// ActionTypeID is (0000,1008) on N-ACTION-RQ; EventTypeID is
	// (0000,1002) on N-EVENT-REPORT-RQ. Nil omits the element.
	ActionTypeID *uint16
	EventTypeID  *uint16
}

// SubOperationCounts is the C-GET/C-MOVE sub-operation accounting
// reported in pending (and usually final) responses. Pointer fields:
// nil means the element is absent (e.g. Remaining is commonly
// omitted from the final response).
type SubOperationCounts struct {
	Remaining *uint16
	Completed *uint16
	Failed    *uint16
	Warning   *uint16
}

// Uint16Ptr is a helper for building SubOperationCounts.
func Uint16Ptr(v uint16) *uint16 { return &v }

// IsResponse reports whether the command field is a response (0x8xxx).
func (m *DIMSEMessage) IsResponse() bool { return m.CommandField&0x8000 != 0 }

// NewCEchoRequest builds a C-ECHO-RQ (Verification SOP Class).
func NewCEchoRequest(messageID uint16) *DIMSEMessage {
	return &DIMSEMessage{CommandField: CommandCEchoRQ, MessageID: messageID, SOPClassUID: SOPVerification}
}

// NewCEchoResponse builds a C-ECHO-RSP to req.
func NewCEchoResponse(req *DIMSEMessage, status uint16) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCEchoRSP, MessageIDBeingRespondedTo: req.MessageID,
		SOPClassUID: SOPVerification, Status: status, HasStatus: true,
	}
}

// NewCStoreRequest builds a C-STORE-RQ carrying ds.
func NewCStoreRequest(messageID uint16, sopClassUID, sopInstanceUID string, ds *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCStoreRQ, MessageID: messageID,
		SOPClassUID: sopClassUID, SOPInstanceUID: sopInstanceUID, DataSet: ds,
	}
}

// NewCStoreResponse builds a C-STORE-RSP to req.
func NewCStoreResponse(req *DIMSEMessage, status uint16) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCStoreRSP, MessageIDBeingRespondedTo: req.MessageID,
		SOPClassUID: req.SOPClassUID, SOPInstanceUID: req.SOPInstanceUID,
		Status: status, HasStatus: true,
	}
}

// NewCFindRequest builds a C-FIND-RQ with identifier query keys.
func NewCFindRequest(messageID uint16, sopClassUID string, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCFindRQ, MessageID: messageID,
		SOPClassUID: sopClassUID, DataSet: identifier,
	}
}

// NewCFindResponse builds a C-FIND-RSP; identifier is non-nil for
// pending (0xFF00) responses carrying one match.
func NewCFindResponse(req *DIMSEMessage, status uint16, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCFindRSP, MessageIDBeingRespondedTo: req.MessageID,
		SOPClassUID: req.SOPClassUID, Status: status, HasStatus: true, DataSet: identifier,
	}
}

// NewCMoveRequest builds a C-MOVE-RQ: identifier query keys plus the
// destination AE title the matches should be C-STOREd to.
func NewCMoveRequest(messageID uint16, sopClassUID, moveDestinationAE string, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCMoveRQ, MessageID: messageID,
		SOPClassUID: sopClassUID, MoveDestination: moveDestinationAE,
		DataSet: identifier,
	}
}

// NewCMoveResponse builds a C-MOVE-RSP. Pending responses
// (StatusPending) carry sub-operation counts and may carry an
// identifier data set; the final response carries the totals.
func NewCMoveResponse(req *DIMSEMessage, status uint16, counts *SubOperationCounts, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCMoveRSP, MessageIDBeingRespondedTo: req.MessageID,
		SOPClassUID: req.SOPClassUID, Status: status, HasStatus: true,
		SubOperations: counts, DataSet: identifier,
	}
}

// NewCGetRequest builds a C-GET-RQ with identifier query keys
// (matches are C-STOREd back on the same association).
func NewCGetRequest(messageID uint16, sopClassUID string, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCGetRQ, MessageID: messageID,
		SOPClassUID: sopClassUID, DataSet: identifier,
	}
}

// NewCGetResponse builds a C-GET-RSP with sub-operation counts.
func NewCGetResponse(req *DIMSEMessage, status uint16, counts *SubOperationCounts, identifier *Dataset) *DIMSEMessage {
	return &DIMSEMessage{
		CommandField: CommandCGetRSP, MessageIDBeingRespondedTo: req.MessageID,
		SOPClassUID: req.SOPClassUID, Status: status, HasStatus: true,
		SubOperations: counts, DataSet: identifier,
	}
}

func (m *DIMSEMessage) validate() error {
	switch m.CommandField {
	case CommandCEchoRQ, CommandCEchoRSP:
		if m.DataSet != nil {
			return fmt.Errorf("dicom: C-ECHO must not carry a data set: %w", kernel.ErrMalformed)
		}
	case CommandCStoreRQ:
		if m.DataSet == nil {
			return fmt.Errorf("dicom: C-STORE-RQ requires a data set: %w", kernel.ErrMalformed)
		}
	case CommandCFindRQ:
		if m.DataSet == nil {
			return fmt.Errorf("dicom: C-FIND-RQ requires an identifier data set: %w", kernel.ErrMalformed)
		}
	case CommandCMoveRQ:
		if m.DataSet == nil {
			return fmt.Errorf("dicom: C-MOVE-RQ requires an identifier data set: %w", kernel.ErrMalformed)
		}
		if m.MoveDestination == "" {
			return fmt.Errorf("dicom: C-MOVE-RQ requires a move destination AE title: %w", kernel.ErrMalformed)
		}
	case CommandCGetRQ:
		if m.DataSet == nil {
			return fmt.Errorf("dicom: C-GET-RQ requires an identifier data set: %w", kernel.ErrMalformed)
		}
	case CommandNActionRQ, CommandNEventReportRQ:
		if m.DataSet == nil {
			return fmt.Errorf("dicom: N-ACTION/N-EVENT-REPORT-RQ requires a data set: %w", kernel.ErrMalformed)
		}
	case CommandCStoreRSP, CommandCFindRSP, CommandCGetRSP, CommandCMoveRSP,
		CommandNActionRSP, CommandNEventReportRSP:
	default:
		return fmt.Errorf("dicom: unsupported DIMSE command field 0x%04X: %w", m.CommandField, kernel.ErrMalformed)
	}
	return nil
}

// commandElements returns the implicit-VR command elements in tag
// order, without the group-length element.
func (m *DIMSEMessage) commandElements() []Element {
	var els []Element
	add := func(tag Tag, vr string, v []byte) {
		els = append(els, Element{Tag: tag, VR: vr, Value: v})
	}
	us := func(tag Tag, v uint16) {
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, v)
		add(tag, "US", b)
	}
	if m.SOPClassUID != "" {
		v := []byte(m.SOPClassUID)
		if len(v)%2 == 1 {
			v = append(v, 0)
		}
		if m.UseRequestedSOP {
			add(TagRequestedSOPClassUID, "UI", v)
		} else {
			add(TagAffectedSOPClassUID, "UI", v)
		}
	}
	us(TagCommandField, m.CommandField)
	if m.IsResponse() {
		us(TagMessageIDBeingRespondedTo, m.MessageIDBeingRespondedTo)
	} else {
		us(TagMessageID, m.MessageID)
	}
	if m.MoveDestination != "" {
		v := []byte(m.MoveDestination)
		if len(v)%2 == 1 {
			v = append(v, ' ')
		}
		add(TagMoveDestination, "AE", v)
	}
	if m.CommandField == CommandCStoreRQ || m.CommandField == CommandCFindRQ ||
		m.CommandField == CommandCGetRQ || m.CommandField == CommandCMoveRQ {
		us(TagPriority, m.Priority)
	}
	if m.DataSet != nil {
		us(TagDataSetType, DataSetPresent)
	} else {
		us(TagDataSetType, DataSetAbsent)
	}
	if m.HasStatus {
		us(TagStatus, m.Status)
	}
	if m.SOPInstanceUID != "" {
		v := []byte(m.SOPInstanceUID)
		if len(v)%2 == 1 {
			v = append(v, 0)
		}
		if m.UseRequestedSOP {
			add(TagRequestedSOPInstanceUID, "UI", v)
		} else {
			add(TagAffectedSOPInstanceUID, "UI", v)
		}
	}
	if m.EventTypeID != nil {
		us(TagEventTypeID, *m.EventTypeID)
	}
	if m.ActionTypeID != nil {
		us(TagActionTypeID, *m.ActionTypeID)
	}
	if m.SubOperations != nil {
		for _, f := range []struct {
			tag Tag
			val *uint16
		}{
			{TagNumberOfRemainingSubops, m.SubOperations.Remaining},
			{TagNumberOfCompletedSubops, m.SubOperations.Completed},
			{TagNumberOfFailedSubops, m.SubOperations.Failed},
			{TagNumberOfWarningSubops, m.SubOperations.Warning},
		} {
			if f.val != nil {
				us(f.tag, *f.val)
			}
		}
	}
	return els
}

// EncodeCommandDataset serialises the command set as Implicit VR
// Little Endian, prefixed by (0000,0000) Command Group Length.
func (m *DIMSEMessage) EncodeCommandDataset() ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	var body []byte
	for _, e := range m.commandElements() {
		body = binary.LittleEndian.AppendUint16(body, e.Tag.Group)
		body = binary.LittleEndian.AppendUint16(body, e.Tag.Elem)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(e.Value)))
		body = append(body, e.Value...)
	}
	out := make([]byte, 0, 12+len(body))
	out = binary.LittleEndian.AppendUint16(out, 0x0000)
	out = binary.LittleEndian.AppendUint16(out, 0x0000)
	out = binary.LittleEndian.AppendUint32(out, 4)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
	return append(out, body...), nil
}

// DecodeCommandDataset parses an Implicit VR LE command set. Unknown
// command elements are ignored (forward compatibility); the group
// length, when present, is verified against the remaining bytes.
func DecodeCommandDataset(b []byte) (*DIMSEMessage, error) {
	m := &DIMSEMessage{}
	seenCommand := false
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, fmt.Errorf("dicom: truncated command element header: %w", kernel.ErrMalformed)
		}
		tag := Tag{binary.LittleEndian.Uint16(b[0:2]), binary.LittleEndian.Uint16(b[2:4])}
		n := binary.LittleEndian.Uint32(b[4:8])
		if n == 0xFFFFFFFF || int(n) > len(b)-8 {
			return nil, fmt.Errorf("dicom: truncated command value at %s: %w", tag, kernel.ErrMalformed)
		}
		v := b[8 : 8+n]
		switch tag {
		case TagCommandGroupLength:
			if len(v) != 4 || int(binary.LittleEndian.Uint32(v)) != len(b)-8-int(n) {
				return nil, fmt.Errorf("dicom: command group length mismatch: %w", kernel.ErrMalformed)
			}
		case TagAffectedSOPClassUID, TagRequestedSOPClassUID:
			m.SOPClassUID = strings.TrimRight(string(v), "\x00 ")
			if tag == TagRequestedSOPClassUID {
				m.UseRequestedSOP = true
			}
		case TagCommandField:
			if len(v) != 2 {
				return nil, fmt.Errorf("dicom: command field length %d: %w", len(v), kernel.ErrMalformed)
			}
			m.CommandField = binary.LittleEndian.Uint16(v)
			seenCommand = true
		case TagMessageID:
			if len(v) == 2 {
				m.MessageID = binary.LittleEndian.Uint16(v)
			}
		case TagMessageIDBeingRespondedTo:
			if len(v) == 2 {
				m.MessageIDBeingRespondedTo = binary.LittleEndian.Uint16(v)
			}
		case TagPriority:
			if len(v) == 2 {
				m.Priority = binary.LittleEndian.Uint16(v)
			}
		case TagDataSetType:
			// Recorded implicitly via DataSet presence on decode of
			// the full message; nothing to store here.
		case TagStatus:
			if len(v) == 2 {
				m.Status = binary.LittleEndian.Uint16(v)
				m.HasStatus = true
			}
		case TagAffectedSOPInstanceUID, TagRequestedSOPInstanceUID:
			m.SOPInstanceUID = strings.TrimRight(string(v), "\x00 ")
			if tag == TagRequestedSOPInstanceUID {
				m.UseRequestedSOP = true
			}
		case TagEventTypeID:
			if len(v) == 2 {
				val := binary.LittleEndian.Uint16(v)
				m.EventTypeID = &val
			}
		case TagActionTypeID:
			if len(v) == 2 {
				val := binary.LittleEndian.Uint16(v)
				m.ActionTypeID = &val
			}
		case TagMoveDestination:
			m.MoveDestination = strings.TrimRight(string(v), " \x00")
		case TagNumberOfRemainingSubops, TagNumberOfCompletedSubops,
			TagNumberOfFailedSubops, TagNumberOfWarningSubops:
			if len(v) == 2 {
				if m.SubOperations == nil {
					m.SubOperations = &SubOperationCounts{}
				}
				val := binary.LittleEndian.Uint16(v)
				switch tag {
				case TagNumberOfRemainingSubops:
					m.SubOperations.Remaining = &val
				case TagNumberOfCompletedSubops:
					m.SubOperations.Completed = &val
				case TagNumberOfFailedSubops:
					m.SubOperations.Failed = &val
				case TagNumberOfWarningSubops:
					m.SubOperations.Warning = &val
				}
			}
		}
		b = b[8+n:]
	}
	if !seenCommand {
		return nil, fmt.Errorf("dicom: command set without (0000,0100) command field: %w", kernel.ErrMalformed)
	}
	return m, nil
}

// EncodeDIMSE returns the command-set bytes and data-set bytes
// (data nil when the message carries no data set).
func EncodeDIMSE(m *DIMSEMessage) (command, data []byte, err error) {
	command, err = m.EncodeCommandDataset()
	if err != nil {
		return nil, nil, err
	}
	if m.DataSet != nil {
		data, err = EncodeDataset(m.DataSet)
		if err != nil {
			return nil, nil, err
		}
	}
	return command, data, nil
}

// DecodeDIMSE parses command bytes plus optional data-set bytes.
func DecodeDIMSE(command, data []byte) (*DIMSEMessage, error) {
	m, err := DecodeCommandDataset(command)
	if err != nil {
		return nil, err
	}
	if data != nil {
		ds, err := DecodeDataset(data)
		if err != nil {
			return nil, err
		}
		m.DataSet = ds
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// --- P-DATA-TF PDVs --------------------------------------------------

// PDV is one Presentation Data Value item inside a P-DATA-TF PDU.
type PDV struct {
	ContextID byte
	Command   bool // control bit 0: true=command, false=data
	Last      bool // control bit 1: last fragment of its kind
	Fragment  []byte
}

// EncodePDataTF builds a P-DATA-TF PDU (type 0x04) from PDVs.
func EncodePDataTF(pdvs []PDV) ([]byte, error) {
	var body []byte
	for _, p := range pdvs {
		if len(p.Fragment)+2 > MaxPDUSize {
			return nil, fmt.Errorf("dicom: PDV fragment too large: %w", kernel.ErrTooLarge)
		}
		body = binary.BigEndian.AppendUint32(body, uint32(len(p.Fragment)+2))
		body = append(body, p.ContextID)
		var control byte
		if p.Command {
			control |= 0x01
		}
		if p.Last {
			control |= 0x02
		}
		body = append(body, control)
		body = append(body, p.Fragment...)
	}
	return EncodePDU(PDUPDataTF, body), nil
}

// DecodePDataTF parses a P-DATA-TF PDU into its PDVs.
func DecodePDataTF(b []byte) ([]PDV, error) {
	pduType, body, err := DecodePDU(b)
	if err != nil {
		return nil, err
	}
	if pduType != PDUPDataTF {
		return nil, fmt.Errorf("dicom: expected P-DATA-TF (0x04), got 0x%02x: %w", pduType, kernel.ErrMalformed)
	}
	var pdvs []PDV
	for len(body) > 0 {
		if len(body) < 6 {
			return nil, fmt.Errorf("dicom: truncated PDV item: %w", kernel.ErrMalformed)
		}
		n := int(binary.BigEndian.Uint32(body[0:4]))
		if n < 2 || len(body) < 4+n {
			return nil, fmt.Errorf("dicom: PDV length %d exceeds PDU: %w", n, kernel.ErrMalformed)
		}
		control := body[5]
		pdvs = append(pdvs, PDV{
			ContextID: body[4],
			Command:   control&0x01 != 0,
			Last:      control&0x02 != 0,
			Fragment:  append([]byte(nil), body[6:4+n]...),
		})
		body = body[4+n:]
	}
	return pdvs, nil
}

// EncodeDIMSEPDU fragments a DIMSE message into one P-DATA-TF PDU on
// the given presentation context. maxFragment <= 0 means no
// fragmentation (one command PDV, one data PDV). Real peers also cap
// by the negotiated maximum PDU length; that negotiation is the
// caller's job.
func EncodeDIMSEPDU(contextID byte, m *DIMSEMessage, maxFragment int) ([]byte, error) {
	command, data, err := EncodeDIMSE(m)
	if err != nil {
		return nil, err
	}
	var pdvs []PDV
	appendFrags := func(isCommand bool, payload []byte) {
		if payload == nil {
			return
		}
		if maxFragment <= 0 || len(payload) <= maxFragment {
			pdvs = append(pdvs, PDV{ContextID: contextID, Command: isCommand, Last: true, Fragment: payload})
			return
		}
		for len(payload) > 0 {
			n := maxFragment
			if n > len(payload) {
				n = len(payload)
			}
			pdvs = append(pdvs, PDV{
				ContextID: contextID, Command: isCommand,
				Last: n == len(payload), Fragment: payload[:n],
			})
			payload = payload[n:]
		}
	}
	appendFrags(true, command)
	appendFrags(false, data)
	return EncodePDataTF(pdvs)
}

// ReassembleDIMSE joins PDV fragments (possibly from several
// P-DATA-TF PDUs) into a DIMSE message. Command fragments must come
// first and end with Last before data fragments start.
func ReassembleDIMSE(pdvs []PDV) (*DIMSEMessage, error) {
	var command, data []byte
	commandDone, dataDone := false, false
	for _, p := range pdvs {
		if p.Command {
			if commandDone || data != nil {
				return nil, fmt.Errorf("dicom: command fragment after command/data complete: %w", kernel.ErrMalformed)
			}
			command = append(command, p.Fragment...)
			commandDone = p.Last
		} else {
			if !commandDone {
				return nil, fmt.Errorf("dicom: data fragment before command complete: %w", kernel.ErrMalformed)
			}
			if dataDone {
				return nil, fmt.Errorf("dicom: data fragment after data complete: %w", kernel.ErrMalformed)
			}
			data = append(data, p.Fragment...)
			dataDone = p.Last
		}
	}
	if !commandDone {
		return nil, fmt.Errorf("dicom: incomplete command fragments: %w", kernel.ErrMalformed)
	}
	if data != nil && !dataDone {
		return nil, fmt.Errorf("dicom: incomplete data fragments: %w", kernel.ErrMalformed)
	}
	return DecodeDIMSE(command, data)
}
