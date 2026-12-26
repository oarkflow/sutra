package opcua

// HistoryRead subset (OPC UA Part 4 §5.10, Part 11): an in-memory
// historian records value changes (server SetNode / Write service,
// once EnableHistory or SetHistorian is called), and HistoryRead
// serves ReadRawModifiedDetails (raw values, optional bounds,
// NumValuesPerNode + continuation points) and ReadProcessedDetails
// (fixed-interval aggregates: Average, Minimum, Maximum, Count,
// Total over numeric values).
//
// Honest limits: memory only (no persistence, no deletion/update
// services, no modified-value history — IsReadModified returns
// Bad_HistoryOperationUnsupported), no ReadEventDetails /
// ReadAtTimeDetails, processed aggregates are simple bucket
// statistics (no Part 11 status-code propagation rules, no
// interpolative aggregate), and continuation points are opaque
// offsets valid only for the same query shape.

import (
	"fmt"
	"sort"
	"strconv"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// History service type ids and details encoding ids.
const (
	TypeHistoryReadRequest        = 662
	TypeHistoryReadResponse       = 665
	TypeReadRawModifiedDetails    = 649
	TypeReadProcessedDetails      = 652
	TypeHistoryData               = 659
	StatusBadNoData               = 0x809B0000
	StatusBadHistoryOpUnsupported = 0x80720000
	StatusBadContinuationInvalid  = 0x804A0000
)

// Aggregate function node ids recognised by this subset
// (namespace 0; Part 11 aggregate functions).
var (
	AggregateAverage = NumericNodeID(0, 2342)
	AggregateMinimum = NumericNodeID(0, 2346)
	AggregateMaximum = NumericNodeID(0, 2347)
	AggregateCount   = NumericNodeID(0, 2352)
	AggregateTotal   = NumericNodeID(0, 2345)
)

// HistoryValue is one recorded sample.
type HistoryValue struct {
	NodeID NodeID
	Value  DataValue // ServerTimestamp = recording time (ticks)
}

// Historian is a concurrency-safe in-memory value-change recorder.
type Historian struct {
	mu         sync.Mutex
	series     map[string][]HistoryValue
	maxPerNode int // 0 = unbounded
}

// NewHistorian returns a historian retaining at most maxPerNode
// samples per node (0 = unbounded).
func NewHistorian(maxPerNode int) *Historian {
	return &Historian{series: map[string][]HistoryValue{}, maxPerNode: maxPerNode}
}

// Record appends a sample. Identical consecutive values (same
// variant) are deduplicated: only value changes are recorded.
func (h *Historian) Record(node NodeID, v Variant, timestampTicks int64) {
	if timestampTicks == 0 {
		timestampTicks = nowTicks()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := node.key()
	series := h.series[key]
	if n := len(series); n > 0 && series[n-1].Value.Value != nil &&
		variantEqual(*series[n-1].Value.Value, v) {
		return
	}
	vv := v
	series = append(series, HistoryValue{NodeID: node, Value: DataValue{
		Value: &vv, HasStatus: true, Status: StatusGood,
		HasServerTS: true, ServerTimestamp: timestampTicks,
		HasSourceTS: true, SourceTimestamp: timestampTicks,
	}})
	if h.maxPerNode > 0 && len(series) > h.maxPerNode {
		series = series[len(series)-h.maxPerNode:]
	}
	h.series[key] = series
}

// Len reports the recorded sample count for a node.
func (h *Historian) Len(node NodeID) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.series[node.key()])
}

// samples returns a time-ordered copy for a node.
func (h *Historian) samples(node NodeID) []HistoryValue {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := append([]HistoryValue(nil), h.series[node.key()]...)
	sort.Slice(out, func(i, j int) bool {
		return out[i].Value.ServerTimestamp < out[j].Value.ServerTimestamp
	})
	return out
}

// HistoryReadDetails is the union of the raw/processed details
// structures. Kind selects which fields apply.
type HistoryReadDetails struct {
	Kind               int // HistoryDetailsRaw or HistoryDetailsProcessed
	IsReadModified     bool
	StartTime          int64 // DateTime ticks; 0 = unbounded (raw) / required (processed)
	EndTime            int64 // DateTime ticks; 0 = unbounded (raw) / required (processed)
	NumValuesPerNode   uint32
	ReturnBounds       bool
	ProcessingInterval float64 // ms (processed)
	AggregateType      NodeID  // processed
}

// History details kinds.
const (
	HistoryDetailsRaw = iota
	HistoryDetailsProcessed
)

// HistoryReadValueID is one node entry in a HistoryRead request.
type HistoryReadValueID struct {
	NodeID            NodeID
	IndexRange        string
	DataEncodingNS    uint16
	DataEncodingName  string
	ContinuationPoint []byte
}

// HistoryReadRequest / Response subsets.
type HistoryReadRequest struct {
	Header                    RequestHeader
	Details                   HistoryReadDetails
	TimestampsToReturn        int32
	ReleaseContinuationPoints bool
	NodesToRead               []HistoryReadValueID
}

// HistoryReadResult is one node's history result.
type HistoryReadResult struct {
	StatusCode        uint32
	ContinuationPoint []byte
	Values            []DataValue
}

// HistoryReadResponse subset.
type HistoryReadResponse struct {
	Header  ResponseHeader
	Results []HistoryReadResult
}

// EncodeHistoryReadRequest encodes the request body. The details
// ExtensionObject carries the raw or processed structure.
func EncodeHistoryReadRequest(req HistoryReadRequest) []byte {
	return serviceBody(TypeHistoryReadRequest, func(w *writer) {
		w.requestHeader(req.Header)
		var body writer
		d := req.Details
		typeID := uint32(TypeReadRawModifiedDetails)
		if d.Kind == HistoryDetailsProcessed {
			typeID = TypeReadProcessedDetails
		}
		if d.Kind == HistoryDetailsProcessed {
			body.i64(d.StartTime)
			body.i64(d.EndTime)
			body.f64(d.ProcessingInterval)
			body.i32(1)
			body.nodeID(d.AggregateType)
			body.emptyExtensionObject() // aggregate configuration: none
		} else {
			body.u8(boolByte(d.IsReadModified))
			body.i64(d.StartTime)
			body.i64(d.EndTime)
			body.u32(d.NumValuesPerNode)
			body.u8(boolByte(d.ReturnBounds))
		}
		w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, typeID)})
		w.u8(1)
		w.bytes(body.b)
		w.i32(req.TimestampsToReturn)
		w.u8(boolByte(req.ReleaseContinuationPoints))
		w.i32(int32(len(req.NodesToRead)))
		for _, n := range req.NodesToRead {
			w.nodeID(n.NodeID)
			w.str(n.IndexRange)
			w.qualifiedName(QualifiedName{n.DataEncodingNS, n.DataEncodingName})
			w.bytes(n.ContinuationPoint)
		}
	})
}

// DecodeHistoryReadRequest parses the request body.
func DecodeHistoryReadRequest(b []byte) (HistoryReadRequest, error) {
	r, err := parseServiceBody(b, TypeHistoryReadRequest)
	if err != nil {
		return HistoryReadRequest{}, err
	}
	req := HistoryReadRequest{Header: r.requestHeader()}
	tid := r.expandedNodeID()
	enc := r.u8()
	if enc&0x01 == 0 {
		return req, fmt.Errorf("opcua: history details without binary body: %w", kernel.ErrMalformed)
	}
	body := r.bytes()
	br := &reader{b: body}
	switch tid.ID {
	case TypeReadProcessedDetails:
		req.Details.Kind = HistoryDetailsProcessed
		req.Details.StartTime = br.i64()
		req.Details.EndTime = br.i64()
		req.Details.ProcessingInterval = br.f64()
		n := br.i32()
		if n < 0 || n > 100 {
			return req, fmt.Errorf("opcua: bad aggregate count %d: %w", n, kernel.ErrMalformed)
		}
		for i := int32(0); i < n; i++ {
			agg := br.nodeID()
			if i == 0 {
				req.Details.AggregateType = agg
			}
		}
		br.extensionObject() // aggregate configuration, discarded
	case TypeReadRawModifiedDetails:
		req.Details.Kind = HistoryDetailsRaw
		req.Details.IsReadModified = br.u8() != 0
		req.Details.StartTime = br.i64()
		req.Details.EndTime = br.i64()
		req.Details.NumValuesPerNode = br.u32()
		req.Details.ReturnBounds = br.u8() != 0
	default:
		return req, fmt.Errorf("opcua: history details type %d not in subset: %w", tid.ID, kernel.ErrMalformed)
	}
	if br.err != nil {
		return req, br.err
	}
	req.TimestampsToReturn = r.i32()
	req.ReleaseContinuationPoints = r.u8() != 0
	n := r.i32()
	if n < 0 || n > 100000 {
		return req, fmt.Errorf("opcua: bad NodesToRead count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var node HistoryReadValueID
		node.NodeID = r.nodeID()
		node.IndexRange = r.str()
		qn := r.qualifiedName()
		node.DataEncodingNS, node.DataEncodingName = qn.Namespace, qn.Name
		node.ContinuationPoint = r.bytes()
		req.NodesToRead = append(req.NodesToRead, node)
	}
	return req, r.done()
}

// EncodeHistoryReadResponse encodes the response body; each result
// carries a HistoryData ExtensionObject.
func EncodeHistoryReadResponse(resp HistoryReadResponse) []byte {
	return serviceBody(TypeHistoryReadResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.i32(int32(len(resp.Results)))
		for _, res := range resp.Results {
			w.u32(res.StatusCode)
			w.bytes(res.ContinuationPoint)
			var body writer
			body.i32(int32(len(res.Values)))
			for _, v := range res.Values {
				body.dataValue(v)
			}
			w.expandedNodeID(ExpandedNodeID{NodeID: NumericNodeID(0, TypeHistoryData)})
			w.u8(1)
			w.bytes(body.b)
		}
		w.i32(-1)
	})
}

// DecodeHistoryReadResponse parses the response body.
func DecodeHistoryReadResponse(b []byte) (HistoryReadResponse, error) {
	r, err := parseServiceBody(b, TypeHistoryReadResponse)
	if err != nil {
		return HistoryReadResponse{}, err
	}
	resp := HistoryReadResponse{Header: r.responseHeader()}
	n := r.i32()
	if n < 0 || n > 100000 {
		return resp, fmt.Errorf("opcua: bad Results count %d: %w", n, kernel.ErrMalformed)
	}
	for i := int32(0); i < n; i++ {
		var res HistoryReadResult
		res.StatusCode = r.u32()
		res.ContinuationPoint = r.bytes()
		tid := r.expandedNodeID()
		enc := r.u8()
		if tid.ID != TypeHistoryData || enc&0x01 == 0 {
			return resp, fmt.Errorf("opcua: history data type %d not in subset: %w", tid.ID, kernel.ErrMalformed)
		}
		body := r.bytes()
		br := &reader{b: body}
		m := br.i32()
		if m < 0 || m > 1000000 {
			return resp, fmt.Errorf("opcua: bad history value count %d: %w", m, kernel.ErrMalformed)
		}
		for j := int32(0); j < m; j++ {
			res.Values = append(res.Values, br.dataValue())
		}
		if br.err != nil {
			return resp, br.err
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

// ReadRaw returns raw samples for node in [start, end] (0 =
// unbounded; start after end returns newest-first), honouring
// limit (0 = all) and a continuation offset from a previous call.
func (h *Historian) ReadRaw(node NodeID, start, end int64, limit uint32, returnBounds bool, continuation []byte) HistoryReadResult {
	samples := h.samples(node)
	reverse := start != 0 && end != 0 && start > end
	lo, hi := start, end
	if reverse {
		lo, hi = end, start
	}
	var inRange []DataValue
	var before, after *DataValue
	for _, s := range samples {
		ts := s.Value.ServerTimestamp
		switch {
		case lo != 0 && ts < lo:
			v := s.Value
			before = &v
		case hi != 0 && ts > hi:
			if after == nil {
				v := s.Value
				after = &v
			}
		default:
			inRange = append(inRange, s.Value)
		}
	}
	if returnBounds {
		var withBounds []DataValue
		if before != nil {
			withBounds = append(withBounds, *before)
		}
		withBounds = append(withBounds, inRange...)
		if after != nil {
			withBounds = append(withBounds, *after)
		}
		inRange = withBounds
	}
	if reverse {
		for i, j := 0, len(inRange)-1; i < j; i, j = i+1, j-1 {
			inRange[i], inRange[j] = inRange[j], inRange[i]
		}
	}
	offset := 0
	if len(continuation) > 0 {
		n, err := strconv.Atoi(string(continuation))
		if err != nil || n < 0 {
			return HistoryReadResult{StatusCode: StatusBadContinuationInvalid}
		}
		offset = n
	}
	if offset > len(inRange) {
		return HistoryReadResult{StatusCode: StatusBadContinuationInvalid}
	}
	inRange = inRange[offset:]
	res := HistoryReadResult{StatusCode: StatusGood}
	if limit > 0 && uint32(len(inRange)) > limit {
		res.ContinuationPoint = []byte(strconv.Itoa(offset + int(limit)))
		inRange = inRange[:limit]
	}
	res.Values = inRange
	return res
}

// ReadProcessed aggregates numeric samples into fixed buckets of
// intervalMs over [start, end]. Empty buckets report Bad_NoData.
func (h *Historian) ReadProcessed(node NodeID, start, end int64, intervalMs float64, aggregate NodeID) HistoryReadResult {
	if start == 0 || end == 0 || end <= start || intervalMs <= 0 {
		return HistoryReadResult{StatusCode: StatusBadHistoryOpUnsupported}
	}
	known := false
	for _, agg := range []NodeID{AggregateAverage, AggregateMinimum, AggregateMaximum, AggregateCount, AggregateTotal} {
		if aggregate.key() == agg.key() {
			known = true
		}
	}
	if !known {
		return HistoryReadResult{StatusCode: StatusBadHistoryOpUnsupported}
	}
	intervalTicks := int64(intervalMs * 10000) // ms -> 100ns ticks
	if intervalTicks <= 0 {
		intervalTicks = 1
	}
	samples := h.samples(node)
	res := HistoryReadResult{StatusCode: StatusGood}
	for bucketStart := start; bucketStart < end; bucketStart += intervalTicks {
		bucketEnd := bucketStart + intervalTicks
		var nums []float64
		for _, s := range samples {
			ts := s.Value.ServerTimestamp
			if ts < bucketStart || ts >= bucketEnd || s.Value.Value == nil {
				continue
			}
			if n, ok := numericValue(*s.Value.Value); ok {
				nums = append(nums, n)
			}
		}
		dv := DataValue{HasServerTS: true, ServerTimestamp: bucketStart,
			HasSourceTS: true, SourceTimestamp: bucketStart, HasStatus: true}
		if len(nums) == 0 {
			dv.Status = StatusBadNoData
			res.Values = append(res.Values, dv)
			continue
		}
		var out float64
		switch aggregate.key() {
		case AggregateCount.key():
			out = float64(len(nums))
		case AggregateTotal.key():
			for _, n := range nums {
				out += n
			}
		case AggregateAverage.key():
			for _, n := range nums {
				out += n
			}
			out /= float64(len(nums))
		case AggregateMinimum.key():
			out = nums[0]
			for _, n := range nums[1:] {
				if n < out {
					out = n
				}
			}
		case AggregateMaximum.key():
			out = nums[0]
			for _, n := range nums[1:] {
				if n > out {
					out = n
				}
			}
		}
		v := DoubleVariant(out)
		dv.Value = &v
		dv.Status = StatusGood
		res.Values = append(res.Values, dv)
	}
	return res
}

// EnableHistory starts recording value changes into a new historian
// (maxPerNode samples retained per node, 0 = unbounded) and seeds
// it with current node values.
func (s *SecureChannelServer) EnableHistory(maxPerNode int) *Historian {
	h := NewHistorian(maxPerNode)
	s.SetHistorian(h)
	return h
}

// SetHistorian attaches a historian; current node values are seeded
// as initial samples. Passing nil disables recording.
func (s *SecureChannelServer) SetHistorian(h *Historian) {
	s.mu.Lock()
	s.historian = h
	if h != nil {
		// Seed from the address space; flat-map-only nodes are
		// recorded from their next change (the map key is not
		// reversible to a NodeID).
		now := nowTicks()
		if s.addr != nil {
			for _, n := range s.addr.nodes {
				if n.Value != nil {
					h.Record(n.ID, *n.Value, now)
				}
			}
		}
	}
	s.mu.Unlock()
}

// Historian returns the attached historian, if any.
func (s *SecureChannelServer) Historian() *Historian {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.historian
}

// recordHistoryLocked records a value change when a historian is
// attached. Caller holds s.mu.
func (s *SecureChannelServer) recordHistoryLocked(id NodeID, v Variant) {
	if s.historian != nil {
		s.historian.Record(id, v, nowTicks())
	}
}

// dispatchHistoryRead serves TypeHistoryReadRequest. Caller holds s.mu.
func (s *SecureChannelServer) dispatchHistoryRead(body []byte) ([]byte, error) {
	req, err := DecodeHistoryReadRequest(body)
	if err != nil {
		return nil, err
	}
	resp := HistoryReadResponse{Header: respHeader(req.Header, StatusGood)}
	if !s.sessionOK(req.Header) {
		resp.Header.ServiceResult = StatusBadSessionIDInvalid
		return EncodeHistoryReadResponse(resp), nil
	}
	for _, node := range req.NodesToRead {
		switch {
		case s.historian == nil:
			resp.Results = append(resp.Results, HistoryReadResult{StatusCode: StatusBadHistoryOpUnsupported})
		case !s.nodeExistsLocked(node.NodeID) && s.historian.Len(node.NodeID) == 0:
			resp.Results = append(resp.Results, HistoryReadResult{StatusCode: StatusBadNodeIDUnknown})
		case req.Details.Kind == HistoryDetailsProcessed:
			resp.Results = append(resp.Results, s.historian.ReadProcessed(
				node.NodeID, req.Details.StartTime, req.Details.EndTime,
				req.Details.ProcessingInterval, req.Details.AggregateType))
		case req.Details.IsReadModified:
			resp.Results = append(resp.Results, HistoryReadResult{StatusCode: StatusBadHistoryOpUnsupported})
		default:
			resp.Results = append(resp.Results, s.historian.ReadRaw(
				node.NodeID, req.Details.StartTime, req.Details.EndTime,
				req.Details.NumValuesPerNode, req.Details.ReturnBounds,
				node.ContinuationPoint))
		}
	}
	return EncodeHistoryReadResponse(resp), nil
}
