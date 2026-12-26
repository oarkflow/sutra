package opcua

// Events and EventFilter subset (OPC UA Part 4 §5.12/§7.17, Part 5
// BaseEventType): event monitored items (AttributeId 12,
// EventNotifier) on a node — the Server object (i=2253) receives
// every event in this subset — with an EventFilter whose select
// clauses choose the reported fields and whose where clause is a
// ContentFilter over the operators below. Events are raised
// in-process with SecureChannelServer.RaiseEvent and delivered as
// EventNotificationList entries in Publish responses.
//
// Honest limits: no alarm/condition state machines, no event type
// hierarchy (OfType matches the exact event type only), no
// RelatedTo/InView/Cast evaluation beyond returning false/an error
// as documented, browse paths in select clauses resolve by their
// last element name against the standard BaseEventType fields and
// Event.Fields, and there is no historical event read.

import (
	"crypto/rand"
	"fmt"
	"reflect"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// AttributeEventNotifier is the EventNotifier attribute id (12);
// monitored items on it report events instead of value changes.
const AttributeEventNotifier = 12

// Well-known event-related node ids (namespace 0).
var (
	ServerObject       = NumericNodeID(0, 2253)
	BaseEventType      = NumericNodeID(0, 2041)
	AuditEventType     = NumericNodeID(0, 2052)
	SystemEventType    = NumericNodeID(0, 2130)
	GeneralModelChange = NumericNodeID(0, 2133)
)

// ExtensionObject type ids for filters and event notifications.
const (
	TypeEventFilter            = 725
	TypeEventNotificationList  = 914
	TypeSimpleAttributeOperand = 601
	TypeLiteralOperand         = 595
	TypeElementOperand         = 592
)

// ContentFilter operators (OPC UA Part 4 FilterOperator).
const (
	FilterEquals             = 0
	FilterIsNull             = 1
	FilterGreaterThan        = 2
	FilterLessThan           = 3
	FilterGreaterThanOrEqual = 4
	FilterLessThanOrEqual    = 5
	FilterLike               = 6
	FilterNot                = 7
	FilterBetween            = 8
	FilterInList             = 9
	FilterAnd                = 10
	FilterOr                 = 11
	FilterCast               = 12
	FilterInView             = 13
	FilterOfType             = 14
	FilterRelatedTo          = 15
	FilterBitwiseAnd         = 16
	FilterBitwiseOr          = 17
)

// SimpleAttributeOperand selects one event field by browse path.
// Only the last browse-path element's name is used for resolution
// in this subset.
type SimpleAttributeOperand struct {
	TypeDefinitionID NodeID
	BrowsePath       []QualifiedName
	AttributeID      uint32 // normally AttributeValue (13)
	IndexRange       string
}

// FieldName is the resolved field name of the operand.
func (o SimpleAttributeOperand) FieldName() string {
	if len(o.BrowsePath) == 0 {
		return ""
	}
	return o.BrowsePath[len(o.BrowsePath)-1].Name
}

// FilterOperand kinds.
const (
	OperandLiteral = iota
	OperandSimpleAttribute
	OperandElement
)

// FilterOperand is one ContentFilter operand: a literal Variant, a
// simple-attribute (event field) reference, or a reference to
// another where-clause element by index.
type FilterOperand struct {
	Kind         int
	Literal      Variant
	Simple       SimpleAttributeOperand
	ElementIndex uint32
}

// LiteralOperand / FieldOperand / ElementOperand constructors.
func LiteralOperand(v Variant) FilterOperand { return FilterOperand{Kind: OperandLiteral, Literal: v} }
func FieldOperand(name string) FilterOperand {
	return FilterOperand{Kind: OperandSimpleAttribute, Simple: SimpleAttributeOperand{
		TypeDefinitionID: BaseEventType,
		BrowsePath:       []QualifiedName{{Namespace: 0, Name: name}},
		AttributeID:      AttributeValue,
	}}
}
func ElementOperand(index uint32) FilterOperand {
	return FilterOperand{Kind: OperandElement, ElementIndex: index}
}

// ContentFilterElement is one where-clause element. Element 0 is
// the root of the filter expression.
type ContentFilterElement struct {
	FilterOperator int32
	Operands       []FilterOperand
}

// EventFilter is the monitored-item event filter: select clauses
// (reported fields; empty = the standard BaseEventType fields) and
// a where clause (empty = accept every event).
type EventFilter struct {
	SelectClauses []SimpleAttributeOperand
	WhereClause   []ContentFilterElement
}

// StandardEventFields are reported when an EventFilter has no
// select clauses.
var StandardEventFields = []string{
	"EventId", "EventType", "SourceNode", "SourceName",
	"Time", "ReceiveTime", "Message", "Severity",
}

// Event is one raised event (BaseEventType fields plus custom
// fields by name).
type Event struct {
	EventID     []byte
	EventType   NodeID
	SourceNode  NodeID
	SourceName  string
	Time        int64 // DateTime ticks; 0 = set on raise
	ReceiveTime int64 // DateTime ticks; 0 = set on raise
	Message     string
	Severity    uint16 // 1..1000
	Fields      map[string]Variant
}

// Field returns the named event field as a Variant.
func (e Event) Field(name string) (Variant, bool) {
	switch name {
	case "EventId":
		return Variant{Type: VarByteStr, Bytes: e.EventID}, true
	case "EventType":
		return Variant{Type: VarNodeID, Node: e.EventType}, true
	case "SourceNode":
		return Variant{Type: VarNodeID, Node: e.SourceNode}, true
	case "SourceName":
		return StringVariant(e.SourceName), true
	case "Time":
		return Variant{Type: VarDateTime, Int: e.Time}, true
	case "ReceiveTime":
		return Variant{Type: VarDateTime, Int: e.ReceiveTime}, true
	case "Message":
		return StringVariant(e.Message), true
	case "Severity":
		return Variant{Type: VarUInt16, Uint: uint64(e.Severity)}, true
	}
	if e.Fields != nil {
		v, ok := e.Fields[name]
		return v, ok
	}
	return Variant{}, false
}

// EventNotification is one event entry in a Publish response:
// the monitored item's client handle and the selected fields.
type EventNotification struct {
	ClientHandle uint32
	EventFields  []Variant
}

// numericValue extracts a float64 from numeric variants.
func numericValue(v Variant) (float64, bool) {
	switch v.Type {
	case VarBoolean:
		if v.Bool {
			return 1, true
		}
		return 0, true
	case VarSByte, VarInt16, VarInt32, VarInt64, VarDateTime:
		return float64(v.Int), true
	case VarByte, VarUInt16, VarUInt32, VarUInt64, VarStatus:
		return float64(v.Uint), true
	case VarFloat, VarDouble:
		return v.Float, true
	}
	return 0, false
}

func variantEqual(a, b Variant) bool {
	if an, ok := numericValue(a); ok {
		bn, ok := numericValue(b)
		return ok && an == bn
	}
	if a.Type == VarString || b.Type == VarString {
		return a.Type == b.Type && a.Str == b.Str
	}
	if a.Type == VarNodeID || b.Type == VarNodeID {
		return a.Type == b.Type && a.Node.key() == b.Node.key()
	}
	return reflect.DeepEqual(a, b)
}

func variantCompare(a, b Variant) (int, bool) {
	if an, ok := numericValue(a); ok {
		bn, ok := numericValue(b)
		if !ok {
			return 0, false
		}
		switch {
		case an < bn:
			return -1, true
		case an > bn:
			return 1, true
		}
		return 0, true
	}
	if a.Type == VarString && b.Type == VarString {
		return strings.Compare(a.Str, b.Str), true
	}
	return 0, false
}

func variantBool(v Variant) (bool, bool) {
	if v.Type == VarBoolean {
		return v.Bool, true
	}
	if n, ok := numericValue(v); ok {
		return n != 0, true
	}
	return false, false
}

// likeMatch implements the OPC UA Like operator subset: % matches
// any run, _ matches one character, no escape handling.
func likeMatch(pattern, s string) bool {
	// Iterative wildcard match.
	px, sx, starP, starS := 0, 0, -1, -1
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '_' || pattern[px] == s[sx]):
			px++
			sx++
		case px < len(pattern) && pattern[px] == '%':
			starP, starS = px, sx
			px++
		case starP >= 0:
			px = starP + 1
			starS++
			sx = starS
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '%' {
		px++
	}
	return px == len(pattern)
}

type filterEval struct {
	filter *EventFilter
	event  Event
	depth  int
}

func (f *filterEval) operandValue(op FilterOperand) (Variant, bool, error) {
	switch op.Kind {
	case OperandLiteral:
		return op.Literal, true, nil
	case OperandSimpleAttribute:
		v, ok := f.event.Field(op.Simple.FieldName())
		return v, ok, nil
	case OperandElement:
		b, err := f.elementBool(int(op.ElementIndex))
		if err != nil {
			return Variant{}, false, err
		}
		return BoolVariant(b), true, nil
	}
	return Variant{}, false, fmt.Errorf("%w: unknown filter operand kind %d", kernel.ErrMalformed, op.Kind)
}

func (f *filterEval) elementBool(idx int) (bool, error) {
	if idx < 0 || idx >= len(f.filter.WhereClause) {
		return false, fmt.Errorf("%w: filter element index %d out of range", kernel.ErrMalformed, idx)
	}
	f.depth++
	if f.depth > 64 {
		return false, fmt.Errorf("%w: filter expression too deep (cycle?)", kernel.ErrMalformed)
	}
	defer func() { f.depth-- }()
	el := f.filter.WhereClause[idx]
	vals := make([]Variant, len(el.Operands))
	present := make([]bool, len(el.Operands))
	for i, op := range el.Operands {
		v, ok, err := f.operandValue(op)
		if err != nil {
			return false, err
		}
		vals[i], present[i] = v, ok
	}
	need := func(n int) error {
		if len(vals) < n {
			return fmt.Errorf("%w: filter operator %d wants %d operands, got %d", kernel.ErrMalformed, el.FilterOperator, n, len(vals))
		}
		return nil
	}
	switch el.FilterOperator {
	case FilterEquals:
		if err := need(2); err != nil {
			return false, err
		}
		return present[0] && present[1] && variantEqual(vals[0], vals[1]), nil
	case FilterIsNull:
		if err := need(1); err != nil {
			return false, err
		}
		return !present[0] || vals[0].Null, nil
	case FilterGreaterThan, FilterLessThan, FilterGreaterThanOrEqual, FilterLessThanOrEqual:
		if err := need(2); err != nil {
			return false, err
		}
		if !present[0] || !present[1] {
			return false, nil
		}
		cmp, ok := variantCompare(vals[0], vals[1])
		if !ok {
			return false, nil
		}
		switch el.FilterOperator {
		case FilterGreaterThan:
			return cmp > 0, nil
		case FilterLessThan:
			return cmp < 0, nil
		case FilterGreaterThanOrEqual:
			return cmp >= 0, nil
		default:
			return cmp <= 0, nil
		}
	case FilterLike:
		if err := need(2); err != nil {
			return false, err
		}
		if !present[0] || !present[1] || vals[0].Type != VarString || vals[1].Type != VarString {
			return false, nil
		}
		return likeMatch(vals[1].Str, vals[0].Str), nil
	case FilterNot:
		if err := need(1); err != nil {
			return false, err
		}
		b, _ := variantBool(vals[0])
		return present[0] && !b, nil
	case FilterBetween:
		if err := need(3); err != nil {
			return false, err
		}
		if !present[0] || !present[1] || !present[2] {
			return false, nil
		}
		lo, ok1 := variantCompare(vals[0], vals[1])
		hi, ok2 := variantCompare(vals[0], vals[2])
		return ok1 && ok2 && lo >= 0 && hi <= 0, nil
	case FilterInList:
		if err := need(2); err != nil {
			return false, err
		}
		if !present[0] {
			return false, nil
		}
		for i := 1; i < len(vals); i++ {
			if present[i] && variantEqual(vals[0], vals[i]) {
				return true, nil
			}
		}
		return false, nil
	case FilterAnd, FilterOr:
		if err := need(2); err != nil {
			return false, err
		}
		result := el.FilterOperator == FilterAnd
		for i := range vals {
			b, _ := variantBool(vals[i])
			b = present[i] && b
			if el.FilterOperator == FilterAnd {
				result = result && b
			} else {
				result = result || b
			}
		}
		return result, nil
	case FilterOfType:
		if err := need(1); err != nil {
			return false, err
		}
		// Exact type match only; no type hierarchy in this subset.
		return present[0] && vals[0].Type == VarNodeID &&
			vals[0].Node.key() == f.event.EventType.key(), nil
	case FilterBitwiseAnd, FilterBitwiseOr:
		if err := need(2); err != nil {
			return false, err
		}
		an, ok1 := numericValue(vals[0])
		bn, ok2 := numericValue(vals[1])
		if !present[0] || !present[1] || !ok1 || !ok2 {
			return false, nil
		}
		if el.FilterOperator == FilterBitwiseAnd {
			return int64(an)&int64(bn) != 0, nil
		}
		return int64(an)|int64(bn) != 0, nil
	case FilterCast, FilterInView, FilterRelatedTo:
		// Not evaluated in this subset: never match, rather than
		// silently matching everything.
		return false, nil
	}
	return false, fmt.Errorf("%w: unknown filter operator %d", kernel.ErrMalformed, el.FilterOperator)
}

// EvaluateEventFilter applies filter to ev: accepted reports the
// where-clause result, fields the selected field values (in select
// clause order; missing fields are null String variants, matching
// the spec's Bad_NoMatch placeholder only loosely — documented
// subset behaviour).
func EvaluateEventFilter(filter *EventFilter, ev Event) (accepted bool, fields []Variant, err error) {
	if filter == nil {
		filter = &EventFilter{}
	}
	if len(filter.WhereClause) > 0 {
		fe := &filterEval{filter: filter, event: ev}
		accepted, err = fe.elementBool(0)
		if err != nil || !accepted {
			return accepted, nil, err
		}
	} else {
		accepted = true
	}
	if len(filter.SelectClauses) == 0 {
		for _, name := range StandardEventFields {
			v, _ := ev.Field(name)
			fields = append(fields, v)
		}
		return true, fields, nil
	}
	for _, sel := range filter.SelectClauses {
		v, ok := ev.Field(sel.FieldName())
		if !ok {
			v = Variant{Type: VarString, Null: true}
		}
		fields = append(fields, v)
	}
	return true, fields, nil
}

// --- EventFilter ExtensionObject codec -------------------------------

func (w *writer) simpleAttributeOperand(o SimpleAttributeOperand) {
	w.nodeID(o.TypeDefinitionID)
	w.i32(int32(len(o.BrowsePath)))
	for _, q := range o.BrowsePath {
		w.qualifiedName(q)
	}
	w.u32(o.AttributeID)
	w.str(o.IndexRange)
}

func (r *reader) simpleAttributeOperand() SimpleAttributeOperand {
	var o SimpleAttributeOperand
	o.TypeDefinitionID = r.nodeID()
	n := r.i32()
	if n < 0 || n > 1000 {
		r.err = fmt.Errorf("opcua: bad browse path length %d: %w", n, kernel.ErrMalformed)
		return o
	}
	for i := int32(0); i < n; i++ {
		o.BrowsePath = append(o.BrowsePath, r.qualifiedName())
	}
	o.AttributeID = r.u32()
	o.IndexRange = r.str()
	return o
}

func (w *writer) filterOperand(op FilterOperand) {
	var body writer
	var typeID uint32
	switch op.Kind {
	case OperandElement:
		typeID = TypeElementOperand
		body.u32(op.ElementIndex)
	case OperandSimpleAttribute:
		typeID = TypeSimpleAttributeOperand
		body.simpleAttributeOperand(op.Simple)
	default: // literal
		typeID = TypeLiteralOperand
		body.variant(op.Literal)
	}
	w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, typeID)})
	w.u8(1)
	w.bytes(body.b)
}

func (r *reader) filterOperand() FilterOperand {
	tid := r.expandedNodeID()
	enc := r.u8()
	if enc&0x01 == 0 {
		return FilterOperand{Kind: OperandLiteral, Literal: Variant{Type: VarString, Null: true}}
	}
	body := r.bytes()
	br := &reader{b: body}
	var op FilterOperand
	switch tid.ID {
	case TypeElementOperand:
		op = ElementOperand(br.u32())
	case TypeSimpleAttributeOperand:
		op = FilterOperand{Kind: OperandSimpleAttribute, Simple: br.simpleAttributeOperand()}
	case TypeLiteralOperand:
		op = LiteralOperand(br.variant())
	default:
		r.err = fmt.Errorf("opcua: filter operand type %d not in subset: %w", tid.ID, kernel.ErrMalformed)
		return op
	}
	if br.err != nil {
		r.err = br.err
	}
	return op
}

// encodeEventFilterExtensionObject writes the filter as an
// ExtensionObject (type 725, binary body).
func (w *writer) eventFilterExtensionObject(f *EventFilter) {
	var body writer
	body.i32(int32(len(f.SelectClauses)))
	for _, sel := range f.SelectClauses {
		body.simpleAttributeOperand(sel)
	}
	body.i32(int32(len(f.WhereClause)))
	for _, el := range f.WhereClause {
		body.i32(el.FilterOperator)
		body.i32(int32(len(el.Operands)))
		for _, op := range el.Operands {
			body.filterOperand(op)
		}
	}
	w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeEventFilter)})
	w.u8(1)
	w.bytes(body.b)
}

// decodeFilterExtensionObject reads a monitored-item filter
// ExtensionObject, returning the EventFilter when present (nil for
// no filter / other filter types, which are skipped).
func (r *reader) filterExtensionObject() *EventFilter {
	tid := r.expandedNodeID()
	enc := r.u8()
	if enc&0x01 == 0 {
		if enc&0x02 != 0 {
			r.str()
		}
		return nil
	}
	body := r.bytes()
	if tid.ID != TypeEventFilter {
		return nil // DataChange/Aggregate filter: not in subset, skipped
	}
	br := &reader{b: body}
	f := &EventFilter{}
	n := br.i32()
	if n < 0 || n > 10000 {
		r.err = fmt.Errorf("opcua: bad select clause count %d: %w", n, kernel.ErrMalformed)
		return nil
	}
	for i := int32(0); i < n; i++ {
		f.SelectClauses = append(f.SelectClauses, br.simpleAttributeOperand())
	}
	m := br.i32()
	if m < 0 || m > 10000 {
		r.err = fmt.Errorf("opcua: bad where clause count %d: %w", m, kernel.ErrMalformed)
		return nil
	}
	for i := int32(0); i < m; i++ {
		var el ContentFilterElement
		el.FilterOperator = br.i32()
		k := br.i32()
		if k < 0 || k > 10000 {
			r.err = fmt.Errorf("opcua: bad operand count %d: %w", k, kernel.ErrMalformed)
			return nil
		}
		for j := int32(0); j < k; j++ {
			el.Operands = append(el.Operands, br.filterOperand())
		}
		f.WhereClause = append(f.WhereClause, el)
	}
	if br.err != nil {
		r.err = br.err
		return nil
	}
	return f
}

// RaiseEvent delivers ev to every event monitored item whose node
// is the event's source node or the Server object, applying each
// item's EventFilter. Missing EventID/Time/ReceiveTime/EventType
// are filled in. Queued events wake long-polling Publish calls.
// Returns the number of monitored items the event was queued on.
func (s *SecureChannelServer) RaiseEvent(ev Event) int {
	if len(ev.EventID) == 0 {
		ev.EventID = make([]byte, 16)
		_, _ = rand.Read(ev.EventID)
	}
	if ev.Time == 0 {
		ev.Time = nowTicks()
	}
	if ev.ReceiveTime == 0 {
		ev.ReceiveTime = ev.Time
	}
	if ev.EventType == (NodeID{}) {
		ev.EventType = BaseEventType
	}
	if ev.Severity == 0 {
		ev.Severity = 500
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	queued := 0
	for _, sub := range s.subs {
		for _, item := range sub.items {
			if !item.isEvent || item.mode != MonitoringReporting {
				continue
			}
			if item.nodeID.key() != ServerObject.key() &&
				item.nodeID.key() != ev.SourceNode.key() {
				continue
			}
			accepted, fields, err := EvaluateEventFilter(item.eventFilter, ev)
			if err != nil || !accepted {
				continue
			}
			item.pendingEvents = append(item.pendingEvents, EventNotification{
				ClientHandle: item.clientHandle, EventFields: fields,
			})
			// Queue-size cap, discard-oldest (subset: always
			// discard oldest regardless of DiscardOldest flag).
			cap := int(item.queueSize)
			if cap <= 0 {
				cap = 10
			}
			if len(item.pendingEvents) > cap {
				item.pendingEvents = item.pendingEvents[len(item.pendingEvents)-cap:]
			}
			queued++
		}
	}
	if queued > 0 {
		s.signalPublishLocked()
	}
	return queued
}
