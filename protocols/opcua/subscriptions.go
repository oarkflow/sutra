package opcua

// Address space, Browse / TranslateBrowsePathsToNodeIds, and
// subscriptions with monitored items and Publish data-change
// notifications, plus DeleteSubscriptions / DeleteMonitoredItems /
// SetPublishingMode. Service codecs follow OPC UA Part 4 structures;
// the SecureChannelServer dispatches them against an in-memory
// AddressSpace (attach with SetAddressSpace; without one, Browse
// sees only the flat node map and subscriptions sample it).
//
// Honest subset: data-change and event notifications (events.go;
// no alarms, deadband filters, triggering, or sampling timers —
// Publish samples current values and reports changes since the
// last Publish, blocking in the long-poll queue when configured,
// see publish.go), no continuation points (all references returned
// at once), no BrowseNext/RegisterNodes, subscriptions are
// server-global rather than per-session, and revised intervals are
// echoes/clamps of the requested values.

import (
	"fmt"
	"reflect"
	"sort"

	"github.com/oarkflow/sutra/kernel"
)

// Additional status codes (OPC UA Part 4).
const (
	StatusBadUserAccessDenied       = 0x801F0000
	StatusBadIdentityTokenInvalid   = 0x80200000
	StatusBadIdentityTokenRejected  = 0x80210000
	StatusBadSubscriptionIDInvalid  = 0x80280000
	StatusBadMonitoredItemIDInvalid = 0x80290000
	StatusBadBrowseDirectionInvalid = 0x806E0000
	StatusBadNoMatch                = 0x806F0000
)

// Service type ids for view/subscription services.
const (
	TypeBrowseRequest                = 527
	TypeBrowseResponse               = 530
	TypeTranslateBrowsePathsRequest  = 554
	TypeTranslateBrowsePathsResponse = 557
	TypeCreateMonitoredItemsRequest  = 751
	TypeCreateMonitoredItemsResponse = 754
	TypeDeleteMonitoredItemsRequest  = 781
	TypeDeleteMonitoredItemsResponse = 784
	TypeCreateSubscriptionRequest    = 787
	TypeCreateSubscriptionResponse   = 790
	TypeSetPublishingModeRequest     = 799
	TypeSetPublishingModeResponse    = 802
	TypeDataChangeNotification       = 811
	TypePublishRequest               = 826
	TypePublishResponse              = 829
	TypeDeleteSubscriptionsRequest   = 847
	TypeDeleteSubscriptionsResponse  = 850
)

// Node classes.
const (
	NodeClassUnspecified   = 0
	NodeClassObject        = 1
	NodeClassVariable      = 2
	NodeClassMethod        = 4
	NodeClassObjectType    = 8
	NodeClassVariableType  = 16
	NodeClassReferenceType = 32
	NodeClassDataType      = 64
	NodeClassView          = 128
)

// Well-known reference type ids (namespace 0).
var (
	RefHierarchicalReferences = NumericNodeID(0, 33)
	RefHasChild               = NumericNodeID(0, 34)
	RefOrganizes              = NumericNodeID(0, 35)
	RefHasTypeDefinition      = NumericNodeID(0, 40)
	RefHasComponent           = NumericNodeID(0, 47)
	RefHasProperty            = NumericNodeID(0, 46)
	ObjectsFolder             = NumericNodeID(0, 85)
)

// Browse directions.
const (
	BrowseForward = 0
	BrowseInverse = 1
	BrowseBoth    = 2
)

// Monitoring modes.
const (
	MonitoringDisabled  = 0
	MonitoringSampling  = 1
	MonitoringReporting = 2
)

// QualifiedName is a namespace-qualified browse name.
type QualifiedName struct {
	Namespace uint16
	Name      string
}

// Reference is one directed reference from a node.
type Reference struct {
	TypeID    NodeID
	IsForward bool
	Target    NodeID
}

// AddressNode is one node in the address space.
type AddressNode struct {
	ID             NodeID
	BrowseName     QualifiedName
	DisplayName    string
	NodeClass      int32
	TypeDefinition NodeID
	Value          *Variant
	References     []Reference
}

// AddressSpace is an in-memory node graph. Not safe for concurrent
// use on its own; the SecureChannelServer serialises access, and
// direct users should do the same (or finish building before use).
type AddressSpace struct {
	nodes map[string]*AddressNode
	order []string
}

// NewAddressSpace returns an empty address space with the standard
// Objects folder (i=85) pre-created.
func NewAddressSpace() *AddressSpace {
	a := &AddressSpace{nodes: map[string]*AddressNode{}}
	a.AddNode(&AddressNode{
		ID: ObjectsFolder, BrowseName: QualifiedName{0, "Objects"},
		DisplayName: "Objects", NodeClass: NodeClassObject,
	})
	return a
}

// AddNode inserts or replaces a node.
func (a *AddressSpace) AddNode(n *AddressNode) {
	key := n.ID.key()
	if _, exists := a.nodes[key]; !exists {
		a.order = append(a.order, key)
	}
	cp := *n
	cp.References = append([]Reference(nil), n.References...)
	a.nodes[key] = &cp
}

// AddReference adds a forward reference from->to and the inverse
// reference on the target (both directions browsable).
func (a *AddressSpace) AddReference(from, to, refType NodeID) error {
	src, ok := a.nodes[from.key()]
	if !ok {
		return fmt.Errorf("%w: unknown source node", kernel.ErrMalformed)
	}
	dst, ok := a.nodes[to.key()]
	if !ok {
		return fmt.Errorf("%w: unknown target node", kernel.ErrMalformed)
	}
	src.References = append(src.References, Reference{TypeID: refType, IsForward: true, Target: to})
	dst.References = append(dst.References, Reference{TypeID: refType, IsForward: false, Target: from})
	return nil
}

// Get returns a node by id.
func (a *AddressSpace) Get(id NodeID) (*AddressNode, bool) {
	n, ok := a.nodes[id.key()]
	return n, ok
}

func (a *AddressSpace) setValueLocked(id NodeID, v Variant) {
	if n, ok := a.nodes[id.key()]; ok {
		vv := v
		n.Value = &vv
	}
}

// SetValue sets a node's Value attribute.
func (a *AddressSpace) SetValue(id NodeID, v Variant) error {
	if _, ok := a.nodes[id.key()]; !ok {
		return fmt.Errorf("%w: unknown node", kernel.ErrMalformed)
	}
	a.setValueLocked(id, v)
	return nil
}

// --- Browse ------------------------------------------------------------

// BrowseDescription is one node to browse.
type BrowseDescription struct {
	NodeID          NodeID
	BrowseDirection int32
	ReferenceTypeID NodeID // zero NodeID = all reference types
	IncludeSubtypes bool   // accepted; subtype expansion not modelled
	NodeClassMask   uint32
	ResultMask      uint32
}

// ReferenceDescription is one browse result row.
type ReferenceDescription struct {
	ReferenceTypeID NodeID
	IsForward       bool
	NodeID          ExpandedNodeID
	BrowseName      QualifiedName
	DisplayName     string
	NodeClass       int32
	TypeDefinition  ExpandedNodeID
}

// BrowseResult is the per-node browse outcome.
type BrowseResult struct {
	StatusCode        uint32
	ContinuationPoint []byte
	References        []ReferenceDescription
}

// BrowseRequest / BrowseResponse subsets (view description carried
// but only its presence is modelled).
type BrowseRequest struct {
	Header                        RequestHeader
	ViewID                        NodeID
	ViewTimestamp                 int64
	ViewVersion                   uint32
	RequestedMaxReferencesPerNode uint32
	NodesToBrowse                 []BrowseDescription
}
type BrowseResponse struct {
	Header  ResponseHeader
	Results []BrowseResult
}

func (w *writer) qualifiedName(q QualifiedName) {
	w.u16(q.Namespace)
	w.str(q.Name)
}
func (r *reader) qualifiedName() QualifiedName {
	return QualifiedName{Namespace: r.u16(), Name: r.str()}
}

// EncodeBrowseRequest / DecodeBrowseRequest codec the service body.
func EncodeBrowseRequest(req BrowseRequest) []byte {
	return serviceBody(TypeBrowseRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.nodeID(req.ViewID)
		w.i64(req.ViewTimestamp)
		w.u32(req.ViewVersion)
		w.u32(req.RequestedMaxReferencesPerNode)
		w.i32(int32(len(req.NodesToBrowse)))
		for _, n := range req.NodesToBrowse {
			w.nodeID(n.NodeID)
			w.i32(n.BrowseDirection)
			w.nodeID(n.ReferenceTypeID)
			w.u8(boolByte(n.IncludeSubtypes))
			w.u32(n.NodeClassMask)
			w.u32(n.ResultMask)
		}
	})
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func DecodeBrowseRequest(b []byte) (BrowseRequest, error) {
	r, err := parseServiceBody(b, TypeBrowseRequest)
	if err != nil {
		return BrowseRequest{}, err
	}
	req := BrowseRequest{Header: r.requestHeader()}
	req.ViewID = r.nodeID()
	req.ViewTimestamp = r.i64()
	req.ViewVersion = r.u32()
	req.RequestedMaxReferencesPerNode = r.u32()
	n := r.i32()
	if n < 0 || n > 100000 {
		return BrowseRequest{}, fmt.Errorf("opcua: bad NodesToBrowse count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var d BrowseDescription
		d.NodeID = r.nodeID()
		d.BrowseDirection = r.i32()
		d.ReferenceTypeID = r.nodeID()
		d.IncludeSubtypes = r.u8() != 0
		d.NodeClassMask = r.u32()
		d.ResultMask = r.u32()
		req.NodesToBrowse = append(req.NodesToBrowse, d)
	}
	return req, r.done()
}

// EncodeBrowseResponse / DecodeBrowseResponse codec the service body.
func EncodeBrowseResponse(resp BrowseResponse) []byte {
	return serviceBody(TypeBrowseResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, res := range resp.Results {
			w.u32(res.StatusCode)
			w.bytes(res.ContinuationPoint)
			w.i32(int32(len(res.References)))
			for _, ref := range res.References {
				w.nodeID(ref.ReferenceTypeID)
				w.u8(boolByte(ref.IsForward))
				w.expandedNodeID(ref.NodeID)
				w.qualifiedName(ref.BrowseName)
				w.localizedText("", ref.DisplayName)
				w.i32(ref.NodeClass)
				w.expandedNodeID(ref.TypeDefinition)
			}
		}
		w.i32(-1) // DiagnosticInfos
	})
}

func DecodeBrowseResponse(b []byte) (BrowseResponse, error) {
	r, err := parseServiceBody(b, TypeBrowseResponse)
	if err != nil {
		return BrowseResponse{}, err
	}
	resp := BrowseResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return BrowseResponse{}, fmt.Errorf("opcua: bad browse Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var res BrowseResult
		res.StatusCode = r.u32()
		res.ContinuationPoint = r.bytes()
		m := r.i32()
		if m < 0 || m > 1000000 {
			return BrowseResponse{}, fmt.Errorf("opcua: bad References count %d: %w", m, kernel.ErrMalformed)
		}
		for j := int32(0); j < m; j++ {
			var ref ReferenceDescription
			ref.ReferenceTypeID = r.nodeID()
			ref.IsForward = r.u8() != 0
			ref.NodeID = r.expandedNodeID()
			ref.BrowseName = r.qualifiedName()
			_, ref.DisplayName = r.localizedText()
			ref.NodeClass = r.i32()
			ref.TypeDefinition = r.expandedNodeID()
			res.References = append(res.References, ref)
		}
		resp.Results = append(resp.Results, res)
	}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// Browse evaluates one BrowseDescription against the address space.
func (a *AddressSpace) Browse(desc BrowseDescription) BrowseResult {
	node, ok := a.nodes[desc.NodeID.key()]
	if !ok {
		return BrowseResult{StatusCode: StatusBadNodeIDUnknown}
	}
	if desc.BrowseDirection < BrowseForward || desc.BrowseDirection > BrowseBoth {
		return BrowseResult{StatusCode: StatusBadBrowseDirectionInvalid}
	}
	res := BrowseResult{StatusCode: StatusGood}
	for _, ref := range node.References {
		switch desc.BrowseDirection {
		case BrowseForward:
			if !ref.IsForward {
				continue
			}
		case BrowseInverse:
			if ref.IsForward {
				continue
			}
		}
		if desc.ReferenceTypeID != (NodeID{}) && ref.TypeID.key() != desc.ReferenceTypeID.key() {
			continue
		}
		target, ok := a.nodes[ref.Target.key()]
		if !ok {
			continue
		}
		if desc.NodeClassMask != 0 && desc.NodeClassMask&uint32(target.NodeClass) == 0 {
			continue
		}
		res.References = append(res.References, ReferenceDescription{
			ReferenceTypeID: ref.TypeID,
			IsForward:       ref.IsForward,
			NodeID:          ExpandedNodeID{NodeID: target.ID},
			BrowseName:      target.BrowseName,
			DisplayName:     target.DisplayName,
			NodeClass:       target.NodeClass,
			TypeDefinition:  ExpandedNodeID{NodeID: target.TypeDefinition},
		})
	}
	return res
}

// --- TranslateBrowsePathsToNodeIds -------------------------------------

// RelativePathElement is one step of a browse path.
type RelativePathElement struct {
	ReferenceTypeID NodeID
	IsInverse       bool
	IncludeSubtypes bool
	TargetName      QualifiedName
}

// BrowsePath is a starting node plus relative path elements.
type BrowsePath struct {
	StartingNode NodeID
	Elements     []RelativePathElement
}

// BrowsePathTarget is one resolved target.
type BrowsePathTarget struct {
	TargetID           ExpandedNodeID
	RemainingPathIndex uint32
}

// BrowsePathResult is the per-path outcome.
type BrowsePathResult struct {
	StatusCode uint32
	Targets    []BrowsePathTarget
}

// TranslateBrowsePathsRequest / Response subsets.
type TranslateBrowsePathsRequest struct {
	Header      RequestHeader
	BrowsePaths []BrowsePath
}
type TranslateBrowsePathsResponse struct {
	Header  ResponseHeader
	Results []BrowsePathResult
}

// EncodeTranslateBrowsePathsRequest / Decode... codec the bodies.
func EncodeTranslateBrowsePathsRequest(req TranslateBrowsePathsRequest) []byte {
	return serviceBody(TypeTranslateBrowsePathsRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.i32(int32(len(req.BrowsePaths)))
		for _, p := range req.BrowsePaths {
			w.nodeID(p.StartingNode)
			w.i32(int32(len(p.Elements)))
			for _, e := range p.Elements {
				w.nodeID(e.ReferenceTypeID)
				w.u8(boolByte(e.IsInverse))
				w.u8(boolByte(e.IncludeSubtypes))
				w.qualifiedName(e.TargetName)
			}
		}
	})
}

func DecodeTranslateBrowsePathsRequest(b []byte) (TranslateBrowsePathsRequest, error) {
	r, err := parseServiceBody(b, TypeTranslateBrowsePathsRequest)
	if err != nil {
		return TranslateBrowsePathsRequest{}, err
	}
	req := TranslateBrowsePathsRequest{Header: r.requestHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return TranslateBrowsePathsRequest{}, fmt.Errorf("opcua: bad BrowsePaths count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var p BrowsePath
		p.StartingNode = r.nodeID()
		m := r.i32()
		if m < 0 || m > 10000 {
			return TranslateBrowsePathsRequest{}, fmt.Errorf("opcua: bad path elements count %d: %w", m, kernel.ErrMalformed)
		}
		for j := int32(0); j < m; j++ {
			var e RelativePathElement
			e.ReferenceTypeID = r.nodeID()
			e.IsInverse = r.u8() != 0
			e.IncludeSubtypes = r.u8() != 0
			e.TargetName = r.qualifiedName()
			p.Elements = append(p.Elements, e)
		}
		req.BrowsePaths = append(req.BrowsePaths, p)
	}
	return req, r.done()
}

func EncodeTranslateBrowsePathsResponse(resp TranslateBrowsePathsResponse) []byte {
	return serviceBody(TypeTranslateBrowsePathsResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, res := range resp.Results {
			w.u32(res.StatusCode)
			w.i32(int32(len(res.Targets)))
			for _, t := range res.Targets {
				w.expandedNodeID(t.TargetID)
				w.u32(t.RemainingPathIndex)
			}
		}
		w.i32(-1)
	})
}

func DecodeTranslateBrowsePathsResponse(b []byte) (TranslateBrowsePathsResponse, error) {
	r, err := parseServiceBody(b, TypeTranslateBrowsePathsResponse)
	if err != nil {
		return TranslateBrowsePathsResponse{}, err
	}
	resp := TranslateBrowsePathsResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return TranslateBrowsePathsResponse{}, fmt.Errorf("opcua: bad Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var res BrowsePathResult
		res.StatusCode = r.u32()
		m := r.i32()
		if m < 0 || m > 100000 {
			return TranslateBrowsePathsResponse{}, fmt.Errorf("opcua: bad Targets count %d: %w", m, kernel.ErrMalformed)
		}
		for j := int32(0); j < m; j++ {
			var t BrowsePathTarget
			t.TargetID = r.expandedNodeID()
			t.RemainingPathIndex = r.u32()
			res.Targets = append(res.Targets, t)
		}
		resp.Results = append(resp.Results, res)
	}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// TranslateBrowsePath resolves a browse path: each element follows
// forward (or inverse) references whose target browse name matches.
func (a *AddressSpace) TranslateBrowsePath(path BrowsePath) BrowsePathResult {
	current, ok := a.nodes[path.StartingNode.key()]
	if !ok {
		return BrowsePathResult{StatusCode: StatusBadNodeIDUnknown}
	}
	for i, elem := range path.Elements {
		var next *AddressNode
		for _, ref := range current.References {
			if ref.IsForward == elem.IsInverse {
				continue
			}
			if elem.ReferenceTypeID != (NodeID{}) && ref.TypeID.key() != elem.ReferenceTypeID.key() {
				continue
			}
			target, ok := a.nodes[ref.Target.key()]
			if !ok {
				continue
			}
			if target.BrowseName == elem.TargetName {
				next = target
				break
			}
		}
		if next == nil {
			return BrowsePathResult{
				StatusCode: StatusBadNoMatch,
				Targets: []BrowsePathTarget{{
					TargetID:           ExpandedNodeID{NodeID: current.ID},
					RemainingPathIndex: uint32(i),
				}},
			}
		}
		current = next
	}
	return BrowsePathResult{
		StatusCode: StatusGood,
		Targets: []BrowsePathTarget{{
			TargetID:           ExpandedNodeID{NodeID: current.ID},
			RemainingPathIndex: 0xFFFFFFFF,
		}},
	}
}

// --- Subscriptions / monitored items / publish -------------------------

// CreateSubscriptionRequest / Response subsets.
type CreateSubscriptionRequest struct {
	Header                      RequestHeader
	RequestedPublishingInterval float64 // ms
	RequestedLifetimeCount      uint32
	RequestedMaxKeepAliveCount  uint32
	MaxNotificationsPerPublish  uint32
	PublishingEnabled           bool
	Priority                    byte
}
type CreateSubscriptionResponse struct {
	Header                    ResponseHeader
	SubscriptionID            uint32
	RevisedPublishingInterval float64
	RevisedLifetimeCount      uint32
	RevisedMaxKeepAliveCount  uint32
}

// MonitoredItemCreateRequest / Result subsets.
type MonitoredItemCreateRequest struct {
	ItemToMonitor    ReadValueID
	MonitoringMode   int32
	ClientHandle     uint32
	SamplingInterval float64 // ms; -1 = publishing interval
	QueueSize        uint32
	DiscardOldest    bool
	// EventFilter applies to event monitored items
	// (ItemToMonitor.AttributeID == AttributeEventNotifier).
	EventFilter *EventFilter
}
type MonitoredItemCreateResult struct {
	StatusCode              uint32
	MonitoredItemID         uint32
	RevisedSamplingInterval float64
	RevisedQueueSize        uint32
}

// CreateMonitoredItemsRequest / Response subsets. The filter
// ExtensionObject carries an EventFilter for event monitored
// items, and is empty otherwise (no data-change filter).
type CreateMonitoredItemsRequest struct {
	Header             RequestHeader
	SubscriptionID     uint32
	TimestampsToReturn int32
	ItemsToCreate      []MonitoredItemCreateRequest
}
type CreateMonitoredItemsResponse struct {
	Header  ResponseHeader
	Results []MonitoredItemCreateResult
}

// DeleteMonitoredItemsRequest / Response, DeleteSubscriptions
// Request/Response, SetPublishingMode Request/Response subsets.
type DeleteMonitoredItemsRequest struct {
	Header           RequestHeader
	SubscriptionID   uint32
	MonitoredItemIDs []uint32
}
type DeleteMonitoredItemsResponse struct {
	Header  ResponseHeader
	Results []uint32
}
type DeleteSubscriptionsRequest struct {
	Header          RequestHeader
	SubscriptionIDs []uint32
}
type DeleteSubscriptionsResponse struct {
	Header  ResponseHeader
	Results []uint32
}
type SetPublishingModeRequest struct {
	Header            RequestHeader
	PublishingEnabled bool
	SubscriptionIDs   []uint32
}
type SetPublishingModeResponse struct {
	Header  ResponseHeader
	Results []uint32
}

// SubscriptionAcknowledgement is one Publish ack entry.
type SubscriptionAcknowledgement struct {
	SubscriptionID uint32
	SequenceNumber uint32
}

// PublishRequest subset.
type PublishRequest struct {
	Header                       RequestHeader
	SubscriptionAcknowledgements []SubscriptionAcknowledgement
}

// MonitoredItemNotification is one data-change entry.
type MonitoredItemNotification struct {
	ClientHandle uint32
	Value        DataValue
}

// NotificationMessage is the Publish payload.
type NotificationMessage struct {
	SequenceNumber uint32
	PublishTime    int64                       // DateTime ticks
	MonitoredItems []MonitoredItemNotification // data-change
	Events         []EventNotification         // event notifications
}

// PublishResponse subset.
type PublishResponse struct {
	Header                   ResponseHeader
	SubscriptionID           uint32
	AvailableSequenceNumbers []uint32
	MoreNotifications        bool
	NotificationMessage      NotificationMessage
	Results                  []uint32 // per-acknowledgement status
}

func (w *writer) uint32Array(vs []uint32) {
	if vs == nil {
		w.i32(-1)
		return
	}
	w.i32(int32(len(vs)))
	for _, v := range vs {
		w.u32(v)
	}
}
func (r *reader) uint32Array() []uint32 {
	n := r.i32()
	if n <= 0 {
		return nil
	}
	if n > 1000000 {
		r.err = fmt.Errorf("opcua: bad uint32 array length %d: %w", n, kernel.ErrMalformed)
		return nil
	}
	out := make([]uint32, 0, n)
	for i := int32(0); i < n; i++ {
		out = append(out, r.u32())
	}
	return out
}

// Encode/Decode for the subscription service bodies.
func EncodeCreateSubscriptionRequest(req CreateSubscriptionRequest) []byte {
	return serviceBody(TypeCreateSubscriptionRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.f64(req.RequestedPublishingInterval)
		w.u32(req.RequestedLifetimeCount)
		w.u32(req.RequestedMaxKeepAliveCount)
		w.u32(req.MaxNotificationsPerPublish)
		w.u8(boolByte(req.PublishingEnabled))
		w.u8(req.Priority)
	})
}
func DecodeCreateSubscriptionRequest(b []byte) (CreateSubscriptionRequest, error) {
	r, err := parseServiceBody(b, TypeCreateSubscriptionRequest)
	if err != nil {
		return CreateSubscriptionRequest{}, err
	}
	req := CreateSubscriptionRequest{Header: r.requestHeader()}
	req.RequestedPublishingInterval = r.f64()
	req.RequestedLifetimeCount = r.u32()
	req.RequestedMaxKeepAliveCount = r.u32()
	req.MaxNotificationsPerPublish = r.u32()
	req.PublishingEnabled = r.u8() != 0
	req.Priority = r.u8()
	return req, r.done()
}
func EncodeCreateSubscriptionResponse(resp CreateSubscriptionResponse) []byte {
	return serviceBody(TypeCreateSubscriptionResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.u32(resp.SubscriptionID)
		w.f64(resp.RevisedPublishingInterval)
		w.u32(resp.RevisedLifetimeCount)
		w.u32(resp.RevisedMaxKeepAliveCount)
	})
}
func DecodeCreateSubscriptionResponse(b []byte) (CreateSubscriptionResponse, error) {
	r, err := parseServiceBody(b, TypeCreateSubscriptionResponse)
	if err != nil {
		return CreateSubscriptionResponse{}, err
	}
	resp := CreateSubscriptionResponse{Header: r.responseHeader()}
	resp.SubscriptionID = r.u32()
	resp.RevisedPublishingInterval = r.f64()
	resp.RevisedLifetimeCount = r.u32()
	resp.RevisedMaxKeepAliveCount = r.u32()
	return resp, r.done()
}

func EncodeCreateMonitoredItemsRequest(req CreateMonitoredItemsRequest) []byte {
	return serviceBody(TypeCreateMonitoredItemsRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.u32(req.SubscriptionID)
		w.i32(req.TimestampsToReturn)
		w.i32(int32(len(req.ItemsToCreate)))
		for _, item := range req.ItemsToCreate {
			w.nodeID(item.ItemToMonitor.NodeID)
			w.u32(item.ItemToMonitor.AttributeID)
			w.str(item.ItemToMonitor.IndexRange)
			w.qualifiedName(QualifiedName{item.ItemToMonitor.DataEncodingNS, item.ItemToMonitor.DataEncodingName})
			w.i32(item.MonitoringMode)
			w.u32(item.ClientHandle)
			w.f64(item.SamplingInterval)
			if item.EventFilter != nil {
				w.eventFilterExtensionObject(item.EventFilter)
			} else {
				w.emptyExtensionObject()
			}
			w.u32(item.QueueSize)
			w.u8(boolByte(item.DiscardOldest))
		}
	})
}
func DecodeCreateMonitoredItemsRequest(b []byte) (CreateMonitoredItemsRequest, error) {
	r, err := parseServiceBody(b, TypeCreateMonitoredItemsRequest)
	if err != nil {
		return CreateMonitoredItemsRequest{}, err
	}
	req := CreateMonitoredItemsRequest{Header: r.requestHeader()}
	req.SubscriptionID = r.u32()
	req.TimestampsToReturn = r.i32()
	n := r.i32()
	if n < 0 || n > 100000 {
		return CreateMonitoredItemsRequest{}, fmt.Errorf("opcua: bad ItemsToCreate count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var item MonitoredItemCreateRequest
		item.ItemToMonitor.NodeID = r.nodeID()
		item.ItemToMonitor.AttributeID = r.u32()
		item.ItemToMonitor.IndexRange = r.str()
		qn := r.qualifiedName()
		item.ItemToMonitor.DataEncodingNS = qn.Namespace
		item.ItemToMonitor.DataEncodingName = qn.Name
		item.MonitoringMode = r.i32()
		item.ClientHandle = r.u32()
		item.SamplingInterval = r.f64()
		item.EventFilter = r.filterExtensionObject()
		item.QueueSize = r.u32()
		item.DiscardOldest = r.u8() != 0
		req.ItemsToCreate = append(req.ItemsToCreate, item)
	}
	return req, r.done()
}
func EncodeCreateMonitoredItemsResponse(resp CreateMonitoredItemsResponse) []byte {
	return serviceBody(TypeCreateMonitoredItemsResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, res := range resp.Results {
			w.u32(res.StatusCode)
			w.u32(res.MonitoredItemID)
			w.f64(res.RevisedSamplingInterval)
			w.u32(res.RevisedQueueSize)
			w.emptyExtensionObject() // filter result
		}
		w.i32(-1)
	})
}
func DecodeCreateMonitoredItemsResponse(b []byte) (CreateMonitoredItemsResponse, error) {
	r, err := parseServiceBody(b, TypeCreateMonitoredItemsResponse)
	if err != nil {
		return CreateMonitoredItemsResponse{}, err
	}
	resp := CreateMonitoredItemsResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return CreateMonitoredItemsResponse{}, fmt.Errorf("opcua: bad Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var res MonitoredItemCreateResult
		res.StatusCode = r.u32()
		res.MonitoredItemID = r.u32()
		res.RevisedSamplingInterval = r.f64()
		res.RevisedQueueSize = r.u32()
		r.extensionObject()
		resp.Results = append(resp.Results, res)
	}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

func EncodeDeleteMonitoredItemsRequest(req DeleteMonitoredItemsRequest) []byte {
	return serviceBody(TypeDeleteMonitoredItemsRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.u32(req.SubscriptionID)
		w.uint32Array(req.MonitoredItemIDs)
	})
}
func DecodeDeleteMonitoredItemsRequest(b []byte) (DeleteMonitoredItemsRequest, error) {
	r, err := parseServiceBody(b, TypeDeleteMonitoredItemsRequest)
	if err != nil {
		return DeleteMonitoredItemsRequest{}, err
	}
	req := DeleteMonitoredItemsRequest{Header: r.requestHeader(), SubscriptionID: r.u32()}
	req.MonitoredItemIDs = r.uint32Array()
	return req, r.done()
}
func EncodeDeleteMonitoredItemsResponse(resp DeleteMonitoredItemsResponse) []byte {
	return serviceBody(TypeDeleteMonitoredItemsResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.uint32Array(resp.Results)
		w.i32(-1)
	})
}
func DecodeDeleteMonitoredItemsResponse(b []byte) (DeleteMonitoredItemsResponse, error) {
	r, err := parseServiceBody(b, TypeDeleteMonitoredItemsResponse)
	if err != nil {
		return DeleteMonitoredItemsResponse{}, err
	}
	resp := DeleteMonitoredItemsResponse{Header: r.responseHeader(), Results: r.uint32Array()}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

func EncodeDeleteSubscriptionsRequest(req DeleteSubscriptionsRequest) []byte {
	return serviceBody(TypeDeleteSubscriptionsRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.uint32Array(req.SubscriptionIDs)
	})
}
func DecodeDeleteSubscriptionsRequest(b []byte) (DeleteSubscriptionsRequest, error) {
	r, err := parseServiceBody(b, TypeDeleteSubscriptionsRequest)
	if err != nil {
		return DeleteSubscriptionsRequest{}, err
	}
	req := DeleteSubscriptionsRequest{Header: r.requestHeader(), SubscriptionIDs: r.uint32Array()}
	return req, r.done()
}
func EncodeDeleteSubscriptionsResponse(resp DeleteSubscriptionsResponse) []byte {
	return serviceBody(TypeDeleteSubscriptionsResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.uint32Array(resp.Results)
		w.i32(-1)
	})
}
func DecodeDeleteSubscriptionsResponse(b []byte) (DeleteSubscriptionsResponse, error) {
	r, err := parseServiceBody(b, TypeDeleteSubscriptionsResponse)
	if err != nil {
		return DeleteSubscriptionsResponse{}, err
	}
	resp := DeleteSubscriptionsResponse{Header: r.responseHeader(), Results: r.uint32Array()}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

func EncodeSetPublishingModeRequest(req SetPublishingModeRequest) []byte {
	return serviceBody(TypeSetPublishingModeRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.u8(boolByte(req.PublishingEnabled))
		w.uint32Array(req.SubscriptionIDs)
	})
}
func DecodeSetPublishingModeRequest(b []byte) (SetPublishingModeRequest, error) {
	r, err := parseServiceBody(b, TypeSetPublishingModeRequest)
	if err != nil {
		return SetPublishingModeRequest{}, err
	}
	req := SetPublishingModeRequest{Header: r.requestHeader(), PublishingEnabled: r.u8() != 0}
	req.SubscriptionIDs = r.uint32Array()
	return req, r.done()
}
func EncodeSetPublishingModeResponse(resp SetPublishingModeResponse) []byte {
	return serviceBody(TypeSetPublishingModeResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.uint32Array(resp.Results)
		w.i32(-1)
	})
}
func DecodeSetPublishingModeResponse(b []byte) (SetPublishingModeResponse, error) {
	r, err := parseServiceBody(b, TypeSetPublishingModeResponse)
	if err != nil {
		return SetPublishingModeResponse{}, err
	}
	resp := SetPublishingModeResponse{Header: r.responseHeader(), Results: r.uint32Array()}
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

func EncodePublishRequest(req PublishRequest) []byte {
	return serviceBody(TypePublishRequest, func(w *writer) {
		w.requestHeader(req.Header)
		w.i32(int32(len(req.SubscriptionAcknowledgements)))
		for _, ack := range req.SubscriptionAcknowledgements {
			w.u32(ack.SubscriptionID)
			w.u32(ack.SequenceNumber)
		}
	})
}
func DecodePublishRequest(b []byte) (PublishRequest, error) {
	r, err := parseServiceBody(b, TypePublishRequest)
	if err != nil {
		return PublishRequest{}, err
	}
	req := PublishRequest{Header: r.requestHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return PublishRequest{}, fmt.Errorf("opcua: bad acknowledgements count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		req.SubscriptionAcknowledgements = append(req.SubscriptionAcknowledgements,
			SubscriptionAcknowledgement{SubscriptionID: r.u32(), SequenceNumber: r.u32()})
	}
	return req, r.done()
}

func EncodePublishResponse(resp PublishResponse) []byte {
	return serviceBody(TypePublishResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.u32(resp.SubscriptionID)
		w.uint32Array(resp.AvailableSequenceNumbers)
		w.u8(boolByte(resp.MoreNotifications))
		// NotificationMessage
		w.u32(resp.NotificationMessage.SequenceNumber)
		w.i64(resp.NotificationMessage.PublishTime)
		notificationCount := int32(0)
		if len(resp.NotificationMessage.MonitoredItems) > 0 {
			notificationCount++
		}
		if len(resp.NotificationMessage.Events) > 0 {
			notificationCount++
		}
		w.i32(notificationCount) // 0 = keep-alive
		if len(resp.NotificationMessage.MonitoredItems) > 0 {
			// DataChangeNotification ExtensionObject
			w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeDataChangeNotification)})
			w.u8(1)
			var body writer
			body.i32(int32(len(resp.NotificationMessage.MonitoredItems)))
			for _, item := range resp.NotificationMessage.MonitoredItems {
				body.u32(item.ClientHandle)
				body.dataValue(item.Value)
			}
			body.i32(-1) // DiagnosticInfos
			w.bytes(body.b)
		}
		if len(resp.NotificationMessage.Events) > 0 {
			// EventNotificationList ExtensionObject
			w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeEventNotificationList)})
			w.u8(1)
			var body writer
			body.i32(int32(len(resp.NotificationMessage.Events)))
			for _, ev := range resp.NotificationMessage.Events {
				body.u32(ev.ClientHandle)
				body.i32(int32(len(ev.EventFields)))
				for _, f := range ev.EventFields {
					body.variant(f)
				}
			}
			w.bytes(body.b)
		}
		w.uint32Array(resp.Results)
		w.i32(-1)
	})
}

func DecodePublishResponse(b []byte) (PublishResponse, error) {
	r, err := parseServiceBody(b, TypePublishResponse)
	if err != nil {
		return PublishResponse{}, err
	}
	resp := PublishResponse{Header: r.responseHeader()}
	resp.SubscriptionID = r.u32()
	resp.AvailableSequenceNumbers = r.uint32Array()
	resp.MoreNotifications = r.u8() != 0
	resp.NotificationMessage.SequenceNumber = r.u32()
	resp.NotificationMessage.PublishTime = r.i64()
	n := r.i32()
	if n < 0 || n > 1000 {
		return PublishResponse{}, fmt.Errorf("opcua: bad notificationData count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		tid := r.expandedNodeID()
		enc := r.u8()
		if enc&0x01 == 0 {
			return PublishResponse{}, fmt.Errorf("opcua: notification type %d without binary body: %w", tid.ID, kernel.ErrMalformed)
		}
		body := r.bytes()
		br := &reader{b: body}
		switch tid.ID {
		case TypeDataChangeNotification:
			m := br.i32()
			if m < 0 || m > 1000000 {
				return PublishResponse{}, fmt.Errorf("opcua: bad monitoredItems count %d: %w", m, kernel.ErrMalformed)
			}
			for j := int32(0); j < m; j++ {
				var item MonitoredItemNotification
				item.ClientHandle = br.u32()
				item.Value = br.dataValue()
				resp.NotificationMessage.MonitoredItems = append(resp.NotificationMessage.MonitoredItems, item)
			}
			if dm := br.i32(); dm > 0 {
				for j := int32(0); j < dm; j++ {
					br.diagnosticInfo()
				}
			}
		case TypeEventNotificationList:
			m := br.i32()
			if m < 0 || m > 1000000 {
				return PublishResponse{}, fmt.Errorf("opcua: bad event count %d: %w", m, kernel.ErrMalformed)
			}
			for j := int32(0); j < m; j++ {
				var ev EventNotification
				ev.ClientHandle = br.u32()
				k := br.i32()
				if k < 0 || k > 100000 {
					return PublishResponse{}, fmt.Errorf("opcua: bad event field count %d: %w", k, kernel.ErrMalformed)
				}
				for f := int32(0); f < k; f++ {
					ev.EventFields = append(ev.EventFields, br.variant())
				}
				resp.NotificationMessage.Events = append(resp.NotificationMessage.Events, ev)
			}
		default:
			return PublishResponse{}, fmt.Errorf("opcua: notification type %d not in subset: %w", tid.ID, kernel.ErrMalformed)
		}
		if err := br.done(); err != nil {
			return PublishResponse{}, err
		}
	}
	resp.Results = r.uint32Array()
	if m := r.i32(); m > 0 {
		for i := int32(0); i < m; i++ {
			r.diagnosticInfo()
		}
	}
	return resp, r.done()
}

// --- server-side state ---------------------------------------------------

type monitoredItem struct {
	id            uint32
	nodeID        NodeID
	attributeID   uint32
	mode          int32
	clientHandle  uint32
	lastValue     *Variant
	lastStatus    uint32
	reported      bool
	isEvent       bool
	eventFilter   *EventFilter
	queueSize     uint32
	pendingEvents []EventNotification
}

type subscription struct {
	id                uint32
	publishingEnabled bool
	interval          float64
	sequence          uint32
	items             map[uint32]*monitoredItem
}

// UserTokenChecker validates a username/password token. Return true
// to accept. The password is as sent (plaintext under policy None).
type UserTokenChecker func(userName string, password []byte) bool

// SetAddressSpace attaches an address space for Browse/Translate and
// monitored-item sampling. Node values in the space take precedence
// over the flat node map.
func (s *SecureChannelServer) SetAddressSpace(a *AddressSpace) {
	s.mu.Lock()
	s.addr = a
	s.mu.Unlock()
}

// SetUserTokenChecker installs a username/password check hook for
// ActivateSession. If requireUsername is true, anonymous/no-token
// activation is rejected with BadIdentityTokenRejected. Without a
// checker, username tokens are accepted unchecked (subset default —
// install a checker before exposing the server).
func (s *SecureChannelServer) SetUserTokenChecker(check UserTokenChecker, requireUsername bool) {
	s.mu.Lock()
	s.userCheck = check
	s.requireUser = requireUsername
	s.mu.Unlock()
}

func (s *SecureChannelServer) nodeValueLocked(id NodeID) (Variant, bool) {
	if s.addr != nil {
		if n, ok := s.addr.nodes[id.key()]; ok && n.Value != nil {
			return *n.Value, true
		}
	}
	v, ok := s.nodes[id.key()]
	return v, ok
}

func (s *SecureChannelServer) nodeExistsLocked(id NodeID) bool {
	if s.addr != nil {
		if _, ok := s.addr.nodes[id.key()]; ok {
			return true
		}
	}
	_, ok := s.nodes[id.key()]
	return ok
}

func (s *SecureChannelServer) sessionOK(header RequestHeader) bool {
	return s.sessions[header.AuthenticationToken.key()]
}

func (s *SecureChannelServer) dispatchSubscriptionServices(typeID uint32, body []byte) ([]byte, bool, error) {
	switch typeID {
	case TypeBrowseRequest:
		req, err := DecodeBrowseRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := BrowseResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeBrowseResponse(resp), true, nil
		}
		for _, desc := range req.NodesToBrowse {
			if s.addr != nil {
				resp.Results = append(resp.Results, s.addr.Browse(desc))
			} else if s.nodeExistsLocked(desc.NodeID) {
				resp.Results = append(resp.Results, BrowseResult{StatusCode: StatusGood})
			} else {
				resp.Results = append(resp.Results, BrowseResult{StatusCode: StatusBadNodeIDUnknown})
			}
		}
		return EncodeBrowseResponse(resp), true, nil
	case TypeTranslateBrowsePathsRequest:
		req, err := DecodeTranslateBrowsePathsRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := TranslateBrowsePathsResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeTranslateBrowsePathsResponse(resp), true, nil
		}
		for _, path := range req.BrowsePaths {
			if s.addr != nil {
				resp.Results = append(resp.Results, s.addr.TranslateBrowsePath(path))
			} else {
				resp.Results = append(resp.Results, BrowsePathResult{StatusCode: StatusBadNoMatch})
			}
		}
		return EncodeTranslateBrowsePathsResponse(resp), true, nil
	case TypeCreateSubscriptionRequest:
		req, err := DecodeCreateSubscriptionRequest(body)
		if err != nil {
			return nil, true, err
		}
		if !s.sessionOK(req.Header) {
			return EncodeCreateSubscriptionResponse(CreateSubscriptionResponse{
				Header: respHeader(req.Header, StatusBadSessionIDInvalid)}), true, nil
		}
		if s.subs == nil {
			s.subs = map[uint32]*subscription{}
		}
		s.nextSub++
		interval := req.RequestedPublishingInterval
		if interval <= 0 {
			interval = 1000
		}
		lifetime := req.RequestedLifetimeCount
		if lifetime == 0 {
			lifetime = 10000
		}
		keepAlive := req.RequestedMaxKeepAliveCount
		if keepAlive == 0 {
			keepAlive = 10
		}
		s.subs[s.nextSub] = &subscription{
			id: s.nextSub, publishingEnabled: req.PublishingEnabled,
			interval: interval, items: map[uint32]*monitoredItem{},
		}
		return EncodeCreateSubscriptionResponse(CreateSubscriptionResponse{
			Header: respHeader(req.Header, StatusGood), SubscriptionID: s.nextSub,
			RevisedPublishingInterval: interval, RevisedLifetimeCount: lifetime,
			RevisedMaxKeepAliveCount: keepAlive,
		}), true, nil
	case TypeCreateMonitoredItemsRequest:
		req, err := DecodeCreateMonitoredItemsRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := CreateMonitoredItemsResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeCreateMonitoredItemsResponse(resp), true, nil
		}
		sub, ok := s.subs[req.SubscriptionID]
		if !ok {
			resp.Header.ServiceResult = StatusBadSubscriptionIDInvalid
			return EncodeCreateMonitoredItemsResponse(resp), true, nil
		}
		for _, item := range req.ItemsToCreate {
			res := MonitoredItemCreateResult{
				RevisedSamplingInterval: item.SamplingInterval,
				RevisedQueueSize:        item.QueueSize,
			}
			isEvent := item.ItemToMonitor.AttributeID == AttributeEventNotifier
			switch {
			case item.ItemToMonitor.AttributeID != AttributeValue && !isEvent:
				res.StatusCode = StatusBadAttributeIDInvalid
			case !s.nodeExistsLocked(item.ItemToMonitor.NodeID) &&
				item.ItemToMonitor.NodeID.key() != ServerObject.key():
				res.StatusCode = StatusBadNodeIDUnknown
			default:
				s.nextItem++
				res.StatusCode = StatusGood
				res.MonitoredItemID = s.nextItem
				if res.RevisedQueueSize == 0 {
					res.RevisedQueueSize = 1
				}
				sub.items[s.nextItem] = &monitoredItem{
					id: s.nextItem, nodeID: item.ItemToMonitor.NodeID,
					attributeID: item.ItemToMonitor.AttributeID,
					mode:        item.MonitoringMode, clientHandle: item.ClientHandle,
					isEvent: isEvent, eventFilter: item.EventFilter,
					queueSize: res.RevisedQueueSize,
				}
				s.signalPublishLocked() // initial values may be pending
			}
			resp.Results = append(resp.Results, res)
		}
		return EncodeCreateMonitoredItemsResponse(resp), true, nil
	case TypeDeleteMonitoredItemsRequest:
		req, err := DecodeDeleteMonitoredItemsRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := DeleteMonitoredItemsResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeDeleteMonitoredItemsResponse(resp), true, nil
		}
		sub, ok := s.subs[req.SubscriptionID]
		if !ok {
			resp.Header.ServiceResult = StatusBadSubscriptionIDInvalid
			return EncodeDeleteMonitoredItemsResponse(resp), true, nil
		}
		for _, id := range req.MonitoredItemIDs {
			if _, ok := sub.items[id]; ok {
				delete(sub.items, id)
				resp.Results = append(resp.Results, StatusGood)
			} else {
				resp.Results = append(resp.Results, StatusBadMonitoredItemIDInvalid)
			}
		}
		return EncodeDeleteMonitoredItemsResponse(resp), true, nil
	case TypeDeleteSubscriptionsRequest:
		req, err := DecodeDeleteSubscriptionsRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := DeleteSubscriptionsResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeDeleteSubscriptionsResponse(resp), true, nil
		}
		for _, id := range req.SubscriptionIDs {
			if _, ok := s.subs[id]; ok {
				delete(s.subs, id)
				resp.Results = append(resp.Results, StatusGood)
			} else {
				resp.Results = append(resp.Results, StatusBadSubscriptionIDInvalid)
			}
		}
		return EncodeDeleteSubscriptionsResponse(resp), true, nil
	case TypeSetPublishingModeRequest:
		req, err := DecodeSetPublishingModeRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp := SetPublishingModeResponse{Header: respHeader(req.Header, StatusGood)}
		if !s.sessionOK(req.Header) {
			resp.Header.ServiceResult = StatusBadSessionIDInvalid
			return EncodeSetPublishingModeResponse(resp), true, nil
		}
		for _, id := range req.SubscriptionIDs {
			if sub, ok := s.subs[id]; ok {
				sub.publishingEnabled = req.PublishingEnabled
				resp.Results = append(resp.Results, StatusGood)
			} else {
				resp.Results = append(resp.Results, StatusBadSubscriptionIDInvalid)
			}
		}
		return EncodeSetPublishingModeResponse(resp), true, nil
	case TypePublishRequest:
		req, err := DecodePublishRequest(body)
		if err != nil {
			return nil, true, err
		}
		resp, _ := s.collectPublishLocked(req)
		return EncodePublishResponse(resp), true, nil
	}
	return nil, false, nil
}

// sampleSubscriptionLocked returns pending data changes. When commit
// is false it only peeks (for MoreNotifications) without updating
// last-reported values.
func (s *SecureChannelServer) sampleSubscriptionLocked(sub *subscription, commit bool) []MonitoredItemNotification {
	itemIDs := make([]uint32, 0, len(sub.items))
	for id := range sub.items {
		itemIDs = append(itemIDs, id)
	}
	sort.Slice(itemIDs, func(i, j int) bool { return itemIDs[i] < itemIDs[j] })
	var out []MonitoredItemNotification
	for _, id := range itemIDs {
		item := sub.items[id]
		if item.mode != MonitoringReporting || item.isEvent {
			continue
		}
		value, ok := s.nodeValueLocked(item.nodeID)
		status := uint32(StatusGood)
		if !ok {
			status = StatusBadNodeIDUnknown
		}
		changed := !item.reported || status != item.lastStatus ||
			(ok && (item.lastValue == nil || !reflect.DeepEqual(*item.lastValue, value)))
		if !changed {
			continue
		}
		dv := DataValue{HasStatus: true, Status: status, HasServerTS: true, ServerTimestamp: nowTicks()}
		if ok {
			vv := value
			dv.Value = &vv
		}
		out = append(out, MonitoredItemNotification{ClientHandle: item.clientHandle, Value: dv})
		if commit {
			item.reported = true
			item.lastStatus = status
			if ok {
				vv := value
				item.lastValue = &vv
			} else {
				item.lastValue = nil
			}
		}
	}
	return out
}
