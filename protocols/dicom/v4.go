package dicom

// v0.4.0: C-MOVE sub-operation driving and storage commitment
// (N-ACTION / N-EVENT-REPORT push model) over an in-memory AE
// registry.
//
// There is still no TCP DICOM server in this package: associations
// here are in-memory, but every step goes through the real wire
// codecs — A-ASSOCIATE-RQ/AC PDUs are encoded and decoded, and each
// DIMSE message is fragmented into a P-DATA-TF PDU and reassembled
// before dispatch, with the response taking the same path back. So
// the state machines, counts and statuses are exercised end to end;
// only the transport is a registry lookup instead of a socket.
//
// C-MOVE: MoveExecutor matches identifier keys against an Archive,
// opens an association to the destination AE from the registry, and
// C-STOREs each matching instance, reporting pending responses with
// sub-operation counts and a final status (success, B000 warning
// when some sub-operations failed/warned, A801 unknown destination,
// A702 when no sub-operation could be performed).
//
// Storage commitment (PS3.4 Annex J subset): the SCU sends
// N-ACTION-RQ (Action Type 1, Requested SOP Class = Storage
// Commitment Push Model 1.2.840.10008.1.20.1, well-known instance
// ...1.20.1.1) with Transaction UID (0008,1195) and Referenced SOP
// Sequence (0008,1199). The SCP checks its archive, answers
// N-ACTION-RSP, then pushes N-EVENT-REPORT-RQ back over a new
// association to the requesting AE: Event Type 1 when every instance
// is committed, 2 when failures exist, carrying the successful
// Referenced SOP Sequence and/or Failed SOP Sequence (0008,1198)
// with Failure Reason (0008,1197). No pull model, no transaction
// persistence across restarts.

import (
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// Storage commitment SOP class / well-known instance and tags.
const (
	SOPStorageCommitmentPush     = "1.2.840.10008.1.20.1"
	SOPStorageCommitmentInstance = "1.2.840.10008.1.20.1.1"
)

var (
	TagTransactionUID        = Tag{0x0008, 0x1195}
	TagReferencedSOPSequence = Tag{0x0008, 0x1199}
	TagFailedSOPSequence     = Tag{0x0008, 0x1198}
	TagFailureReason         = Tag{0x0008, 0x1197}
	TagReferencedSOPClass    = Tag{0x0008, 0x1150}
	TagReferencedSOPInstance = Tag{0x0008, 0x1155}
	TagQueryRetrieveLevel    = Tag{0x0008, 0x0052}
)

// Commitment failure reasons (0008,1197), subset.
const (
	CommitmentFailureProcessing    uint16 = 0x0110
	CommitmentFailureNoSuchObject  uint16 = 0x0112
	CommitmentFailureResourceLimit uint16 = 0x0113
	CommitmentFailureClassNotSupp  uint16 = 0x0119
)

// StoredInstance is one SOP instance held by an Archive/AE node.
type StoredInstance struct {
	SOPClassUID    string
	SOPInstanceUID string
	DataSet        *Dataset
}

// Archive is a thread-safe in-memory instance store with
// identifier-key matching for C-FIND/C-MOVE style queries: every
// non-empty identifier element must match the instance's element of
// the same tag (empty = universal match; trailing '*' = prefix
// match; QueryRetrieveLevel is ignored).
type Archive struct {
	mu        sync.RWMutex
	instances []StoredInstance
}

// NewArchive returns an empty archive.
func NewArchive() *Archive { return &Archive{} }

// Add stores an instance (replacing any with the same SOP Instance UID).
func (a *Archive) Add(inst StoredInstance) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, cur := range a.instances {
		if cur.SOPInstanceUID == inst.SOPInstanceUID {
			a.instances[i] = inst
			return
		}
	}
	a.instances = append(a.instances, inst)
}

// Instances returns a snapshot of all stored instances.
func (a *Archive) Instances() []StoredInstance {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]StoredInstance(nil), a.instances...)
}

// Has reports whether the SOP instance is stored.
func (a *Archive) Has(sopInstanceUID string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, inst := range a.instances {
		if inst.SOPInstanceUID == sopInstanceUID {
			return true
		}
	}
	return false
}

func instanceValue(inst StoredInstance, tag Tag) string {
	if tag == TagSOPClassUID && inst.SOPClassUID != "" {
		return inst.SOPClassUID
	}
	if tag == TagSOPInstanceUID && inst.SOPInstanceUID != "" {
		return inst.SOPInstanceUID
	}
	return inst.DataSet.GetString(tag)
}

// Find returns instances matching the identifier data set.
func (a *Archive) Find(identifier *Dataset) []StoredInstance {
	var out []StoredInstance
	for _, inst := range a.Instances() {
		if matchesIdentifier(inst, identifier) {
			out = append(out, inst)
		}
	}
	return out
}

func matchesIdentifier(inst StoredInstance, identifier *Dataset) bool {
	if identifier == nil {
		return true
	}
	for _, e := range identifier.Elements {
		if e.Tag == TagQueryRetrieveLevel {
			continue
		}
		want := e.String()
		if want == "" {
			continue // universal match
		}
		got := instanceValue(inst, e.Tag)
		if strings.HasSuffix(want, "*") {
			if !strings.HasPrefix(strings.ToUpper(got), strings.ToUpper(strings.TrimSuffix(want, "*"))) {
				return false
			}
			continue
		}
		if e.VR == "PN" {
			if !strings.EqualFold(got, want) {
				return false
			}
		} else if got != want {
			return false
		}
	}
	return true
}

// --- AE registry + in-memory association -----------------------------

// AENode is one Application Entity in the registry. The default
// dispatch answers C-ECHO, C-STORE (into Archive, honouring
// FailStore statuses), and storage-commitment N-ACTION (checking
// Archive and pushing the event report back via Registry). Handler,
// when set, replaces the default dispatch entirely.
type AENode struct {
	Title   string
	Archive *Archive
	// Registry enables push-back associations (storage commitment).
	Registry *AERegistry
	// FailStore maps SOP Instance UID -> C-STORE response status to
	// return instead of storing (failure/warning injection).
	FailStore map[string]uint16
	// RejectAssociations makes OpenAssociation fail (A-ASSOCIATE-RJ).
	RejectAssociations bool
	Handler            func(callingAE string, msg *DIMSEMessage) *DIMSEMessage

	mu           sync.Mutex
	associations int
}

// Associations returns how many associations were opened to this AE.
func (n *AENode) Associations() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.associations
}

func (n *AENode) archive() *Archive {
	if n.Archive == nil {
		n.Archive = NewArchive()
	}
	return n.Archive
}

func (n *AENode) dispatch(callingAE string, msg *DIMSEMessage) *DIMSEMessage {
	if n.Handler != nil {
		return n.Handler(callingAE, msg)
	}
	switch msg.CommandField {
	case CommandCEchoRQ:
		return NewCEchoResponse(msg, StatusSuccess)
	case CommandCStoreRQ:
		if status, fail := n.FailStore[msg.SOPInstanceUID]; fail {
			return NewCStoreResponse(msg, status)
		}
		n.archive().Add(StoredInstance{
			SOPClassUID: msg.SOPClassUID, SOPInstanceUID: msg.SOPInstanceUID, DataSet: msg.DataSet,
		})
		return NewCStoreResponse(msg, StatusSuccess)
	case CommandNActionRQ:
		scp := &StorageCommitmentSCP{Archive: n.archive(), Registry: n.Registry, OwnAE: n.Title}
		rsp, _, _ := scp.ProcessCommitment(callingAE, msg)
		return rsp
	default:
		// Generic failure response in the request's command family.
		return &DIMSEMessage{
			CommandField:              msg.CommandField | 0x8000,
			MessageIDBeingRespondedTo: msg.MessageID,
			SOPClassUID:               msg.SOPClassUID, SOPInstanceUID: msg.SOPInstanceUID,
			UseRequestedSOP: msg.UseRequestedSOP,
			Status:          StatusFailure, HasStatus: true,
		}
	}
}

// AERegistry maps AE titles to nodes.
type AERegistry struct {
	mu    sync.RWMutex
	nodes map[string]*AENode
}

// NewAERegistry returns an empty registry.
func NewAERegistry() *AERegistry { return &AERegistry{nodes: map[string]*AENode{}} }

// Register adds (or replaces) a node under its title and wires its
// Registry back-reference for push-back associations.
func (r *AERegistry) Register(node *AENode) {
	node.Registry = r
	r.mu.Lock()
	r.nodes[node.Title] = node
	r.mu.Unlock()
}

// Lookup returns the node for an AE title.
func (r *AERegistry) Lookup(title string) (*AENode, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.nodes[title]
	return n, ok
}

// Association is one open (in-memory) association to a registry AE.
type Association struct {
	CallingAE string
	CalledAE  string
	// PDUsSent counts P-DATA-TF PDUs exchanged (request+response).
	PDUsSent int

	node   *AENode
	closed bool
}

// OpenAssociation performs the A-ASSOCIATE-RQ/AC exchange (through
// the real PDU codecs) with the named AE. abstractSyntax is the
// proposed presentation-context abstract syntax (default
// Verification SOP Class).
func (r *AERegistry) OpenAssociation(callingAE, calledAE, abstractSyntax string) (*Association, error) {
	node, ok := r.Lookup(calledAE)
	if !ok {
		return nil, fmt.Errorf("dicom: unknown AE title %q: %w", calledAE, kernel.ErrMalformed)
	}
	if abstractSyntax == "" {
		abstractSyntax = SOPVerification
	}
	rq, err := EncodeAssociate(Associate{
		Type: PDUAssociateRQ, CalledAE: calledAE, CallingAE: callingAE,
		Items: []Item{
			ApplicationContextItem("1.2.840.10008.3.1.1.1"),
			PresentationContextItem(1, abstractSyntax, TransferSyntaxExplicit),
			UserInfoItem(16384),
		},
	})
	if err != nil {
		return nil, err
	}
	decodedRQ, err := DecodeAssociate(rq)
	if err != nil {
		return nil, err
	}
	if decodedRQ.CalledAE != node.Title {
		return nil, fmt.Errorf("dicom: association called AE %q != node %q: %w",
			decodedRQ.CalledAE, node.Title, kernel.ErrMalformed)
	}
	if node.RejectAssociations {
		// A-ASSOCIATE-RJ: reserved, result, source, reason.
		rj := EncodePDU(PDUAssociateRJ, []byte{0, 1, 1, 7})
		if _, _, err := DecodePDU(rj); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("dicom: association to %q rejected (called AE not recognised): %w",
			calledAE, kernel.ErrMalformed)
	}
	ac, err := EncodeAssociate(Associate{
		Type: PDUAssociateAC, CalledAE: calledAE, CallingAE: callingAE,
		Items: []Item{
			ApplicationContextItem("1.2.840.10008.3.1.1.1"),
			UserInfoItem(16384),
		},
	})
	if err != nil {
		return nil, err
	}
	if _, err := DecodeAssociate(ac); err != nil {
		return nil, err
	}
	node.mu.Lock()
	node.associations++
	node.mu.Unlock()
	return &Association{CallingAE: callingAE, CalledAE: calledAE, node: node}, nil
}

// Send transmits one DIMSE request (via P-DATA-TF encode/reassemble)
// and returns the response, which takes the same path back.
func (a *Association) Send(msg *DIMSEMessage) (*DIMSEMessage, error) {
	if a.closed {
		return nil, fmt.Errorf("dicom: association to %q closed: %w", a.CalledAE, kernel.ErrMalformed)
	}
	wire, err := roundTripDIMSE(msg)
	if err != nil {
		return nil, err
	}
	a.PDUsSent++
	resp := a.node.dispatch(a.CallingAE, wire)
	if resp == nil {
		return nil, fmt.Errorf("dicom: AE %q returned no response: %w", a.CalledAE, kernel.ErrMalformed)
	}
	out, err := roundTripDIMSE(resp)
	if err != nil {
		return nil, err
	}
	a.PDUsSent++
	return out, nil
}

func roundTripDIMSE(msg *DIMSEMessage) (*DIMSEMessage, error) {
	pdu, err := EncodeDIMSEPDU(1, msg, 0)
	if err != nil {
		return nil, err
	}
	pdvs, err := DecodePDataTF(pdu)
	if err != nil {
		return nil, err
	}
	return ReassembleDIMSE(pdvs)
}

// Close performs the A-RELEASE-RQ/RP exchange (codec round-trip) and
// closes the association.
func (a *Association) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true
	for _, pduType := range []byte{PDUReleaseRQ, PDUReleaseRP} {
		pdu := EncodePDU(pduType, []byte{0, 0, 0, 0})
		if _, _, err := DecodePDU(pdu); err != nil {
			return err
		}
	}
	return nil
}

// --- C-MOVE driving ----------------------------------------------------

// MoveExecutor drives C-MOVE sub-operations from an Archive to a
// destination AE in a Registry.
type MoveExecutor struct {
	Archive   *Archive
	Registry  *AERegistry
	CallingAE string // default "MOVE-SCU"
}

// ExecuteCMove runs a C-MOVE-RQ: matches, opens an association to
// req.MoveDestination, C-STOREs each match, invokes progress with a
// pending response after each sub-operation that leaves work
// remaining, and returns the final response with total counts.
func (e *MoveExecutor) ExecuteCMove(req *DIMSEMessage, progress func(*DIMSEMessage)) (*DIMSEMessage, error) {
	if req == nil || req.CommandField != CommandCMoveRQ {
		return nil, fmt.Errorf("dicom: ExecuteCMove needs a C-MOVE-RQ: %w", kernel.ErrMalformed)
	}
	calling := e.CallingAE
	if calling == "" {
		calling = "MOVE-SCU"
	}
	matches := e.Archive.Find(req.DataSet)
	counts := func(remaining, completed, failed, warning int) *SubOperationCounts {
		return &SubOperationCounts{
			Remaining: Uint16Ptr(uint16(remaining)), Completed: Uint16Ptr(uint16(completed)),
			Failed: Uint16Ptr(uint16(failed)), Warning: Uint16Ptr(uint16(warning)),
		}
	}
	assoc, err := e.Registry.OpenAssociation(calling, req.MoveDestination, SOPCTImageStorage)
	if err != nil {
		// Unknown destination is a DIMSE final status, not a Go error.
		if _, known := e.Registry.Lookup(req.MoveDestination); !known {
			return NewCMoveResponse(req, StatusMoveDestinationUnknown,
				counts(0, 0, 0, 0), nil), nil
		}
		return NewCMoveResponse(req, StatusRefusedOutOfResourcesSubops,
			counts(0, 0, len(matches), 0), nil), nil
	}
	defer assoc.Close()

	completed, failed, warning := 0, 0, 0
	for i, inst := range matches {
		storeReq := NewCStoreRequest(uint16(i+1), inst.SOPClassUID, inst.SOPInstanceUID, inst.DataSet)
		rsp, err := assoc.Send(storeReq)
		switch {
		case err != nil:
			failed++
		case rsp.Status == StatusSuccess:
			completed++
		case rsp.Status&0xF000 == 0xB000:
			warning++
		default:
			failed++
		}
		remaining := len(matches) - i - 1
		if progress != nil && remaining > 0 {
			progress(NewCMoveResponse(req, StatusPending,
				counts(remaining, completed, failed, warning), nil))
		}
	}
	final := uint16(StatusSuccess)
	switch {
	case failed == 0 && warning == 0:
		final = StatusSuccess
	case completed+warning > 0:
		final = StatusSubopsCompleteWithFailures // 0xB000
	default:
		final = StatusRefusedOutOfResourcesSubops // 0xA702, none performed
	}
	return NewCMoveResponse(req, final,
		counts(0, completed, failed, warning), nil), nil
}

// --- storage commitment ------------------------------------------------

// SOPReference identifies one referenced SOP instance.
type SOPReference struct {
	SOPClassUID    string
	SOPInstanceUID string
}

// FailedSOPReference is a failed commitment entry with its reason.
type FailedSOPReference struct {
	SOPReference
	FailureReason uint16
}

// CommitmentRequest is a parsed N-ACTION data set.
type CommitmentRequest struct {
	TransactionUID string
	Referenced     []SOPReference
}

// CommitmentReport is a parsed N-EVENT-REPORT data set.
type CommitmentReport struct {
	TransactionUID string
	EventTypeID    uint16 // 1 = all committed, 2 = failures exist
	Committed      []SOPReference
	Failed         []FailedSOPReference
}

func sopRefSequence(refs []SOPReference) (Element, error) {
	var items []*Dataset
	for _, ref := range refs {
		ds := &Dataset{}
		ds.Set(StringElement(TagReferencedSOPClass, "UI", ref.SOPClassUID))
		ds.Set(StringElement(TagReferencedSOPInstance, "UI", ref.SOPInstanceUID))
		items = append(items, ds)
	}
	value, err := EncodeSequence(items)
	if err != nil {
		return Element{}, err
	}
	return Element{Tag: TagReferencedSOPSequence, VR: "SQ", Value: value}, nil
}

func parseSOPRefSequence(ds *Dataset, tag Tag) ([]SOPReference, []FailedSOPReference, error) {
	e, ok := ds.Get(tag)
	if !ok {
		return nil, nil, nil
	}
	items, err := DecodeSequence(e.Value)
	if err != nil {
		return nil, nil, err
	}
	var refs []SOPReference
	var failed []FailedSOPReference
	for _, item := range items {
		ref := SOPReference{
			SOPClassUID:    item.GetString(TagReferencedSOPClass),
			SOPInstanceUID: item.GetString(TagReferencedSOPInstance),
		}
		refs = append(refs, ref)
		f := FailedSOPReference{SOPReference: ref}
		if fe, ok := item.Get(TagFailureReason); ok {
			f.FailureReason, _ = fe.Uint16()
		}
		failed = append(failed, f)
	}
	return refs, failed, nil
}

// NewStorageCommitmentRequest builds an N-ACTION-RQ (Action Type 1).
func NewStorageCommitmentRequest(messageID uint16, transactionUID string, refs []SOPReference) (*DIMSEMessage, error) {
	seq, err := sopRefSequence(refs)
	if err != nil {
		return nil, err
	}
	ds := &Dataset{}
	ds.Set(StringElement(TagTransactionUID, "UI", transactionUID))
	ds.Set(seq)
	return &DIMSEMessage{
		CommandField: CommandNActionRQ, MessageID: messageID,
		SOPClassUID: SOPStorageCommitmentPush, SOPInstanceUID: SOPStorageCommitmentInstance,
		UseRequestedSOP: true, ActionTypeID: Uint16Ptr(1), DataSet: ds,
	}, nil
}

// ParseCommitmentRequest parses an N-ACTION data set.
func ParseCommitmentRequest(ds *Dataset) (*CommitmentRequest, error) {
	if ds == nil {
		return nil, fmt.Errorf("dicom: storage commitment request without data set: %w", kernel.ErrMalformed)
	}
	refs, _, err := parseSOPRefSequence(ds, TagReferencedSOPSequence)
	if err != nil {
		return nil, err
	}
	return &CommitmentRequest{TransactionUID: ds.GetString(TagTransactionUID), Referenced: refs}, nil
}

// NewStorageCommitmentReport builds an N-EVENT-REPORT-RQ from a report.
func NewStorageCommitmentReport(messageID uint16, report *CommitmentReport) (*DIMSEMessage, error) {
	ds := &Dataset{}
	ds.Set(StringElement(TagTransactionUID, "UI", report.TransactionUID))
	if len(report.Committed) > 0 {
		seq, err := sopRefSequence(report.Committed)
		if err != nil {
			return nil, err
		}
		ds.Set(seq)
	}
	if len(report.Failed) > 0 {
		var items []*Dataset
		for _, f := range report.Failed {
			item := &Dataset{}
			item.Set(StringElement(TagReferencedSOPClass, "UI", f.SOPClassUID))
			item.Set(StringElement(TagReferencedSOPInstance, "UI", f.SOPInstanceUID))
			item.Set(Uint16Element(TagFailureReason, f.FailureReason))
			items = append(items, item)
		}
		value, err := EncodeSequence(items)
		if err != nil {
			return nil, err
		}
		ds.Set(Element{Tag: TagFailedSOPSequence, VR: "SQ", Value: value})
	}
	eventType := report.EventTypeID
	if eventType == 0 {
		eventType = 1
		if len(report.Failed) > 0 {
			eventType = 2
		}
	}
	return &DIMSEMessage{
		CommandField: CommandNEventReportRQ, MessageID: messageID,
		SOPClassUID: SOPStorageCommitmentPush, SOPInstanceUID: SOPStorageCommitmentInstance,
		UseRequestedSOP: true, EventTypeID: Uint16Ptr(eventType), DataSet: ds,
	}, nil
}

// ParseCommitmentReport parses an N-EVENT-REPORT message.
func ParseCommitmentReport(msg *DIMSEMessage) (*CommitmentReport, error) {
	if msg == nil || msg.DataSet == nil {
		return nil, fmt.Errorf("dicom: storage commitment report without data set: %w", kernel.ErrMalformed)
	}
	committed, _, err := parseSOPRefSequence(msg.DataSet, TagReferencedSOPSequence)
	if err != nil {
		return nil, err
	}
	_, failed, err := parseSOPRefSequence(msg.DataSet, TagFailedSOPSequence)
	if err != nil {
		return nil, err
	}
	report := &CommitmentReport{
		TransactionUID: msg.DataSet.GetString(TagTransactionUID),
		Committed:      committed, Failed: failed,
	}
	if msg.EventTypeID != nil {
		report.EventTypeID = *msg.EventTypeID
	}
	return report, nil
}

// StorageCommitmentSCP is the SCP side: it checks referenced
// instances against Archive and pushes the event report back to the
// requesting AE through Registry.
type StorageCommitmentSCP struct {
	Archive  *Archive
	Registry *AERegistry
	OwnAE    string
}

// Evaluate checks a commitment request against the archive without
// any association traffic.
func (scp *StorageCommitmentSCP) Evaluate(req *CommitmentRequest) *CommitmentReport {
	report := &CommitmentReport{TransactionUID: req.TransactionUID, EventTypeID: 1}
	for _, ref := range req.Referenced {
		if scp.Archive != nil && scp.Archive.Has(ref.SOPInstanceUID) {
			report.Committed = append(report.Committed, ref)
		} else {
			report.Failed = append(report.Failed, FailedSOPReference{
				SOPReference: ref, FailureReason: CommitmentFailureNoSuchObject,
			})
		}
	}
	if len(report.Failed) > 0 {
		report.EventTypeID = 2
	}
	return report
}

// ProcessCommitment handles an N-ACTION-RQ: returns the N-ACTION-RSP
// and, when a Registry and requesting AE are available, pushes the
// N-EVENT-REPORT-RQ back over a new association (push model) and
// returns its response status via the report. Push failures are
// reported as err but the N-ACTION-RSP is still returned.
func (scp *StorageCommitmentSCP) ProcessCommitment(requestingAE string, msg *DIMSEMessage) (rsp *DIMSEMessage, report *CommitmentReport, err error) {
	rsp = &DIMSEMessage{
		CommandField: CommandNActionRSP, MessageIDBeingRespondedTo: msg.MessageID,
		SOPClassUID: msg.SOPClassUID, SOPInstanceUID: msg.SOPInstanceUID,
		UseRequestedSOP: true, Status: StatusSuccess, HasStatus: true,
	}
	req, perr := ParseCommitmentRequest(msg.DataSet)
	if perr != nil {
		rsp.Status = StatusFailure
		return rsp, nil, perr
	}
	report = scp.Evaluate(req)
	if scp.Registry == nil || requestingAE == "" {
		return rsp, report, nil
	}
	own := scp.OwnAE
	if own == "" {
		own = "COMMIT-SCP"
	}
	assoc, aerr := scp.Registry.OpenAssociation(own, requestingAE, SOPStorageCommitmentPush)
	if aerr != nil {
		return rsp, report, aerr
	}
	defer assoc.Close()
	eventMsg, merr := NewStorageCommitmentReport(1, report)
	if merr != nil {
		return rsp, report, merr
	}
	eventRsp, serr := assoc.Send(eventMsg)
	if serr != nil {
		return rsp, report, serr
	}
	if eventRsp.Status != StatusSuccess {
		return rsp, report, fmt.Errorf("dicom: N-EVENT-REPORT rejected with status 0x%04X: %w",
			eventRsp.Status, kernel.ErrMalformed)
	}
	return rsp, report, nil
}

// CommitmentReceiver is the SCU side handler for pushed
// N-EVENT-REPORT-RQs; install its Handler on the requesting AE node.
type CommitmentReceiver struct {
	mu      sync.Mutex
	Reports []*CommitmentReport
}

// Handler records commitment reports and answers success.
func (rcv *CommitmentReceiver) Handler(callingAE string, msg *DIMSEMessage) *DIMSEMessage {
	if msg.CommandField == CommandNEventReportRQ {
		if report, err := ParseCommitmentReport(msg); err == nil {
			rcv.mu.Lock()
			rcv.Reports = append(rcv.Reports, report)
			rcv.mu.Unlock()
		}
		return &DIMSEMessage{
			CommandField: CommandNEventReportRSP, MessageIDBeingRespondedTo: msg.MessageID,
			SOPClassUID: msg.SOPClassUID, SOPInstanceUID: msg.SOPInstanceUID,
			UseRequestedSOP: true, Status: StatusSuccess, HasStatus: true,
		}
	}
	return NewCEchoResponse(msg, StatusSuccess)
}

// RequestStorageCommitment is the SCU convenience flow: open an
// association to scpAE and send the N-ACTION-RQ. The event report
// arrives separately at the calling AE's node (push model).
func RequestStorageCommitment(registry *AERegistry, callingAE, scpAE, transactionUID string, refs []SOPReference) (*DIMSEMessage, error) {
	assoc, err := registry.OpenAssociation(callingAE, scpAE, SOPStorageCommitmentPush)
	if err != nil {
		return nil, err
	}
	defer assoc.Close()
	req, err := NewStorageCommitmentRequest(1, transactionUID, refs)
	if err != nil {
		return nil, err
	}
	return assoc.Send(req)
}
