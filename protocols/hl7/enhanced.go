package hl7

// Enhanced acknowledgement mode, repeating-field access and batch
// (FHS/BHS/BTS/FTS) subset.
//
// Enhanced mode (HL7 v2 ch. 2): when MSH-15 (accept acknowledgement
// type) and/or MSH-16 (application acknowledgement type) is populated,
// the receiver first returns an accept acknowledgement — CA (commit
// accept), CE (commit error) or CR (commit reject) — and later an
// application acknowledgement AA/AE/AR. MSH-15/MSH-16 values are AL
// (always), NE (never), ER (error/reject only) and SU (success only).
// In this subset an empty MSH-15 or MSH-16 next to a populated one is
// treated as NE; both empty is original mode (single AA/AE/AR).
//
// Batch subset: FHS ... [BHS ... messages ... BTS] ... FTS framing
// with header/trailer fields and message/batch counts. Batch
// acknowledgements, continuation pointers (DSC) and file-level
// responses are not implemented.

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Acknowledgement codes. AA/AE/AR are application-level (original and
// enhanced mode); CA/CE/CR are the enhanced-mode accept (commit) codes.
const (
	AckApplicationAccept = "AA"
	AckApplicationError  = "AE"
	AckApplicationReject = "AR"
	AckCommitAccept      = "CA"
	AckCommitError       = "CE"
	AckCommitReject      = "CR"
)

// MSH-15/MSH-16 acknowledgement-type values.
const (
	AckTypeAlways      = "AL"
	AckTypeNever       = "NE"
	AckTypeErrorReject = "ER"
	AckTypeSuccess     = "SU"
)

// IsEnhancedAckCode reports whether code is CA, CE or CR.
func IsEnhancedAckCode(code string) bool {
	return code == AckCommitAccept || code == AckCommitError || code == AckCommitReject
}

// IsApplicationAckCode reports whether code is AA, AE or AR.
func IsApplicationAckCode(code string) bool {
	return code == AckApplicationAccept || code == AckApplicationError || code == AckApplicationReject
}

// AcceptAckType returns MSH-15 ("" in original mode).
func (m *Message) AcceptAckType() string { return m.Get("MSH", 15) }

// ApplicationAckType returns MSH-16 ("" in original mode).
func (m *Message) ApplicationAckType() string { return m.Get("MSH", 16) }

// EnhancedAckRequested reports whether MSH-15 or MSH-16 is populated.
func (m *Message) EnhancedAckRequested() bool {
	return m.AcceptAckType() != "" || m.ApplicationAckType() != ""
}

// ackWanted applies an AL/NE/ER/SU rule to a concrete code.
func ackWanted(rule, code string) bool {
	success := code == AckCommitAccept || code == AckApplicationAccept
	switch rule {
	case AckTypeAlways:
		return true
	case AckTypeErrorReject:
		return !success
	case AckTypeSuccess:
		return success
	default: // NE, "" and unknown values: not wanted
		return false
	}
}

// ShouldSendAcceptAck reports whether an accept acknowledgement with
// the given CA/CE/CR code should be sent for m.
func (m *Message) ShouldSendAcceptAck(code string) bool {
	return ackWanted(m.AcceptAckType(), code)
}

// ShouldSendApplicationAck reports whether an application
// acknowledgement with the given AA/AE/AR code should be sent for m.
// In original mode (MSH-15 and MSH-16 both empty) it always should.
func (m *Message) ShouldSendApplicationAck(code string) bool {
	if !m.EnhancedAckRequested() {
		return true
	}
	return ackWanted(m.ApplicationAckType(), code)
}

// BuildEnhancedACK builds an accept acknowledgement (CA/CE/CR) for
// orig. MSH-9 is ACK^<orig trigger>^ACK when the original message type
// carries a trigger event. CE/CR carry an ERR segment with the text in
// ERR-8 (user message) and severity E in ERR-4.
func BuildEnhancedACK(orig *Message, code, text string) (string, error) {
	if orig == nil {
		return "", fmt.Errorf("hl7: nil original message: %w", kernel.ErrMalformed)
	}
	if !IsEnhancedAckCode(code) {
		return "", fmt.Errorf("hl7: enhanced ack code must be CA/CE/CR, got %q: %w", code, kernel.ErrMalformed)
	}
	ack := BuildACK(orig, code, text)
	// Rewrite MSH-9 from plain "ACK" to ACK^trigger^ACK when known.
	if mt := orig.MessageType(); strings.Contains(mt, "^") {
		trigger := strings.Split(mt, "^")[1]
		if trigger != "" {
			ack = strings.Replace(ack, "||ACK|", "||ACK^"+trigger+"^ACK|", 1)
		}
	}
	if code != AckCommitAccept {
		errSeg := strings.Join([]string{
			"ERR", "", "", "207^Application internal error^HL70357", "E",
			"", "", "", strings.ReplaceAll(text, "|", " "),
		}, "|")
		ack += errSeg + "\r"
	}
	return ack, nil
}

// AckCode returns MSA-1 of an acknowledgement message ("" if none).
func (m *Message) AckCode() string { return m.Get("MSA", 1) }

// --- Repeating fields, components, subcomponents ---------------------

// rawField returns segment occurrence occ (0-based) field using HL7
// 1-based numbering, or "" when absent.
func (m *Message) rawField(segment string, occ, field int) string {
	seen := 0
	for _, s := range m.Segments {
		if s.Name != segment {
			continue
		}
		if seen == occ {
			return segmentField(s, field)
		}
		seen++
	}
	return ""
}

// segmentField applies MSH/FHS/BHS numbering (field 1 is the "|"
// separator itself, so stored fields are offset by one).
func segmentField(s Segment, field int) string {
	if s.Name == "MSH" || s.Name == "FHS" || s.Name == "BHS" {
		if field == 1 {
			return "|"
		}
		if field >= 2 && field-1 < len(s.Fields) {
			return s.Fields[field-1]
		}
		return ""
	}
	if field >= 1 && field < len(s.Fields) {
		return s.Fields[field]
	}
	return ""
}

// SegmentsNamed returns every segment with the given name, in order.
func (m *Message) SegmentsNamed(name string) []Segment {
	var out []Segment
	for _, s := range m.Segments {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

// GetAll returns field from every occurrence of segment.
func (m *Message) GetAll(segment string, field int) []string {
	var out []string
	for _, s := range m.SegmentsNamed(segment) {
		out = append(out, segmentField(s, field))
	}
	return out
}

// Repetitions splits a raw field value on the repetition separator '~'.
// An empty field yields one empty repetition, matching HL7 presence
// semantics loosely; use RepetitionCount to distinguish.
func Repetitions(raw string) []string {
	return strings.Split(raw, "~")
}

// GetRepetitions returns the repetitions of segment.field (first
// occurrence of the segment). MSH-2 encoding characters contain '~'
// themselves and are returned unsplit.
func (m *Message) GetRepetitions(segment string, field int) []string {
	raw := m.Get(segment, field)
	if segment == "MSH" && field == 2 {
		return []string{raw}
	}
	return Repetitions(raw)
}

// RepetitionCount returns how many repetitions segment.field carries
// (0 when the field is empty/absent).
func (m *Message) RepetitionCount(segment string, field int) int {
	if m.Get(segment, field) == "" {
		return 0
	}
	return len(m.GetRepetitions(segment, field))
}

// GetRepetition returns the rep-th repetition (1-based) of
// segment.field, or "" when out of range.
func (m *Message) GetRepetition(segment string, field, rep int) string {
	reps := m.GetRepetitions(segment, field)
	if rep >= 1 && rep <= len(reps) {
		return reps[rep-1]
	}
	return ""
}

// Components splits one repetition on '^'.
func Components(rep string) []string { return strings.Split(rep, "^") }

// Subcomponents splits one component on '&'.
func Subcomponents(comp string) []string { return strings.Split(comp, "&") }

// GetComponent returns component comp (1-based) of repetition rep
// (1-based) of segment.field.
func (m *Message) GetComponent(segment string, field, rep, comp int) string {
	comps := Components(m.GetRepetition(segment, field, rep))
	if comp >= 1 && comp <= len(comps) {
		return comps[comp-1]
	}
	return ""
}

// GetSubcomponent returns subcomponent sub (1-based) of component comp
// of repetition rep of segment.field.
func (m *Message) GetSubcomponent(segment string, field, rep, comp, sub int) string {
	subs := Subcomponents(m.GetComponent(segment, field, rep, comp))
	if sub >= 1 && sub <= len(subs) {
		return subs[sub-1]
	}
	return ""
}

// --- Batch files (FHS/BHS/BTS/FTS) ----------------------------------

// BatchHeader carries the FHS or BHS fields this subset interprets.
// Field numbering follows the standard: 1 is the field separator,
// 2 the encoding characters, 3/4 sending application/facility,
// 5/6 receiving application/facility, 7 date/time, 9 name/ID/type,
// 11 control ID, 12 reference control ID.
type BatchHeader struct {
	SendingApp   string
	SendingFac   string
	ReceivingApp string
	ReceivingFac string
	DateTime     string
	NameIDType   string // FHS-9 / BHS-9
	Comment      string // FHS-10 / BHS-10
	ControlID    string // FHS-11 / BHS-11
	ReferenceID  string // FHS-12 / BHS-12
}

// Batch is one BHS...BTS group of messages.
type Batch struct {
	Header   BatchHeader
	Messages []*Message
	Raw      []string // raw message texts, parallel to Messages
	// TrailerMessageCount is BTS-1 as sent (-1 when absent). ParseBatch
	// rejects a present count that disagrees with the actual messages.
	TrailerMessageCount int
	TrailerComment      string // BTS-2
}

// FileBatch is one FHS...FTS file: batches plus any messages carried
// directly at file level (allowed by some senders).
type FileBatch struct {
	Header   BatchHeader
	Batches  []Batch
	Messages []*Message // unbatched, file-level
	Raw      []string
	// TrailerBatchCount is FTS-1 as sent (-1 when absent); a present
	// count that disagrees with len(Batches) is rejected.
	TrailerBatchCount int
	TrailerComment    string // FTS-2
}

func parseBatchHeader(s Segment) BatchHeader {
	return BatchHeader{
		SendingApp:   segmentField(s, 3),
		SendingFac:   segmentField(s, 4),
		ReceivingApp: segmentField(s, 5),
		ReceivingFac: segmentField(s, 6),
		DateTime:     segmentField(s, 7),
		NameIDType:   segmentField(s, 9),
		Comment:      segmentField(s, 10),
		ControlID:    segmentField(s, 11),
		ReferenceID:  segmentField(s, 12),
	}
}

func encodeBatchHeader(name string, h BatchHeader) string {
	// Fields[0]=name is field 1's separator position; stored fields
	// start at field 2, mirroring MSH.
	fields := []string{
		name, `^~\&`,
		h.SendingApp, h.SendingFac, h.ReceivingApp, h.ReceivingFac,
		h.DateTime, "", h.NameIDType, h.Comment, h.ControlID, h.ReferenceID,
	}
	return strings.Join(fields, "|")
}

func parseCount(s string) (int, error) {
	if s == "" {
		return -1, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return -1, fmt.Errorf("hl7: bad trailer count %q: %w", s, kernel.ErrMalformed)
	}
	return n, nil
}

// ParseBatch parses an FHS...FTS batch file. Each message inside must
// itself parse (start with MSH). Trailer counts, when present, are
// verified against the actual contents.
func ParseBatch(raw string) (*FileBatch, error) {
	raw = strings.Trim(raw, "\x0b\x1c\r\n")
	lines := strings.FieldsFunc(raw, func(r rune) bool { return r == '\r' || r == '\n' })
	if len(lines) == 0 {
		return nil, fmt.Errorf("hl7: empty batch file: %w", kernel.ErrMalformed)
	}
	var segs []Segment
	for _, line := range lines {
		if len(line) < 3 {
			return nil, fmt.Errorf("hl7: segment too short %q: %w", line, kernel.ErrMalformed)
		}
		fields := strings.Split(line, "|")
		segs = append(segs, Segment{Name: fields[0], Fields: fields})
	}
	if segs[0].Name != "FHS" {
		return nil, fmt.Errorf("hl7: batch file must start with FHS, got %s: %w", segs[0].Name, kernel.ErrMalformed)
	}
	fb := &FileBatch{Header: parseBatchHeader(segs[0]), TrailerBatchCount: -1}
	var curBatch *Batch
	var curMsg []string
	flushMsg := func() error {
		if curMsg == nil {
			return nil
		}
		text := strings.Join(curMsg, "\r") + "\r"
		msg, err := Parse(text)
		if err != nil {
			return err
		}
		if curBatch != nil {
			curBatch.Messages = append(curBatch.Messages, msg)
			curBatch.Raw = append(curBatch.Raw, text)
		} else {
			fb.Messages = append(fb.Messages, msg)
			fb.Raw = append(fb.Raw, text)
		}
		curMsg = nil
		return nil
	}
	sawFTS := false
	for _, s := range segs[1:] {
		switch s.Name {
		case "BHS":
			if err := flushMsg(); err != nil {
				return nil, err
			}
			if curBatch != nil {
				return nil, fmt.Errorf("hl7: BHS inside open batch (missing BTS): %w", kernel.ErrMalformed)
			}
			fb.Batches = append(fb.Batches, Batch{Header: parseBatchHeader(s), TrailerMessageCount: -1})
			curBatch = &fb.Batches[len(fb.Batches)-1]
		case "BTS":
			if err := flushMsg(); err != nil {
				return nil, err
			}
			if curBatch == nil {
				return nil, fmt.Errorf("hl7: BTS without BHS: %w", kernel.ErrMalformed)
			}
			n, err := parseCount(segmentField(s, 1))
			if err != nil {
				return nil, err
			}
			curBatch.TrailerMessageCount = n
			curBatch.TrailerComment = segmentField(s, 2)
			if n >= 0 && n != len(curBatch.Messages) {
				return nil, fmt.Errorf("hl7: BTS count %d, actual %d messages: %w", n, len(curBatch.Messages), kernel.ErrMalformed)
			}
			curBatch = nil
		case "FTS":
			if err := flushMsg(); err != nil {
				return nil, err
			}
			if curBatch != nil {
				return nil, fmt.Errorf("hl7: FTS inside open batch (missing BTS): %w", kernel.ErrMalformed)
			}
			n, err := parseCount(segmentField(s, 1))
			if err != nil {
				return nil, err
			}
			fb.TrailerBatchCount = n
			fb.TrailerComment = segmentField(s, 2)
			sawFTS = true
		case "MSH":
			if err := flushMsg(); err != nil {
				return nil, err
			}
			curMsg = []string{strings.Join(s.Fields, "|")}
		default:
			if curMsg == nil {
				return nil, fmt.Errorf("hl7: segment %s outside any message: %w", s.Name, kernel.ErrMalformed)
			}
			curMsg = append(curMsg, strings.Join(s.Fields, "|"))
		}
	}
	if err := flushMsg(); err != nil {
		return nil, err
	}
	if curBatch != nil {
		return nil, fmt.Errorf("hl7: batch missing BTS trailer: %w", kernel.ErrMalformed)
	}
	if !sawFTS {
		return nil, fmt.Errorf("hl7: batch file missing FTS trailer: %w", kernel.ErrMalformed)
	}
	if fb.TrailerBatchCount >= 0 && fb.TrailerBatchCount != len(fb.Batches) {
		return nil, fmt.Errorf("hl7: FTS count %d, actual %d batches: %w", fb.TrailerBatchCount, len(fb.Batches), kernel.ErrMalformed)
	}
	return fb, nil
}

// EncodeBatch serialises fb as FHS...FTS, computing BTS/FTS counts
// from the actual contents. Raw message texts are used when present;
// otherwise messages are re-serialised from their segments.
func EncodeBatch(fb *FileBatch) (string, error) {
	if fb == nil {
		return "", fmt.Errorf("hl7: nil batch file: %w", kernel.ErrMalformed)
	}
	var b strings.Builder
	b.WriteString(encodeBatchHeader("FHS", fb.Header) + "\r")
	writeMsgs := func(msgs []*Message, raw []string) error {
		for i, m := range msgs {
			if i < len(raw) && raw[i] != "" {
				b.WriteString(strings.TrimRight(raw[i], "\r\n") + "\r")
				continue
			}
			if m == nil {
				return fmt.Errorf("hl7: nil message in batch: %w", kernel.ErrMalformed)
			}
			for _, s := range m.Segments {
				b.WriteString(strings.Join(s.Fields, "|") + "\r")
			}
		}
		// Raw-only entries beyond Messages.
		for i := len(msgs); i < len(raw); i++ {
			b.WriteString(strings.TrimRight(raw[i], "\r\n") + "\r")
		}
		return nil
	}
	if err := writeMsgs(fb.Messages, fb.Raw); err != nil {
		return "", err
	}
	for _, batch := range fb.Batches {
		b.WriteString(encodeBatchHeader("BHS", batch.Header) + "\r")
		if err := writeMsgs(batch.Messages, batch.Raw); err != nil {
			return "", err
		}
		count := len(batch.Messages)
		if len(batch.Raw) > count {
			count = len(batch.Raw)
		}
		fmt.Fprintf(&b, "BTS|%d|%s\r", count, batch.TrailerComment)
	}
	fmt.Fprintf(&b, "FTS|%d|%s\r", len(fb.Batches), fb.TrailerComment)
	return b.String(), nil
}
