package grpc

import (
	"context"
	"errors"
	"io"
	"sync"
)

// grpc.health.v1.Health: Check (unary) and Watch (server-streaming)
// with hand-encoded protobuf, served by ServeH2 alongside reflection
// whether or not a Registry is configured.
//
// HealthCheckRequest  { string service = 1; }
// HealthCheckResponse { ServingStatus status = 1; }
// ServingStatus: UNKNOWN=0, SERVING=1, NOT_SERVING=2,
// SERVICE_UNKNOWN=3 (Watch only, for unregistered services).
//
// Semantics follow the gRPC health checking protocol: Check of an
// unknown service fails with NOT_FOUND; Watch of an unknown service
// first reports SERVICE_UNKNOWN and then reports the status if/when
// the service is registered with SetServingStatus. The empty service
// name is the overall server health and defaults to SERVING;
// services in the Registry default to SERVING unless overridden here.

const HealthService = "grpc.health.v1.Health"

type HealthStatus int

const (
	HealthUnknown        HealthStatus = 0
	HealthServing        HealthStatus = 1
	HealthNotServing     HealthStatus = 2
	HealthServiceUnknown HealthStatus = 3
)

func (s HealthStatus) String() string {
	switch s {
	case HealthServing:
		return "SERVING"
	case HealthNotServing:
		return "NOT_SERVING"
	case HealthServiceUnknown:
		return "SERVICE_UNKNOWN"
	default:
		return "UNKNOWN"
	}
}

// HealthServer holds per-service serving statuses and wakes Watch
// streams on change. The zero value is usable; NewHealthServer is
// the conventional constructor. Supply one via H2Options.Health to
// control statuses from application code.
type HealthServer struct {
	mu       sync.Mutex
	statuses map[string]HealthStatus
	changed  chan struct{} // closed and replaced on every change
}

func NewHealthServer() *HealthServer {
	return &HealthServer{statuses: map[string]HealthStatus{}, changed: make(chan struct{})}
}

func (h *HealthServer) initLocked() {
	if h.statuses == nil {
		h.statuses = map[string]HealthStatus{}
	}
	if h.changed == nil {
		h.changed = make(chan struct{})
	}
}

// SetServingStatus records a service's status and notifies Watchers.
func (h *HealthServer) SetServingStatus(service string, status HealthStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initLocked()
	if cur, ok := h.statuses[service]; ok && cur == status {
		return
	}
	h.statuses[service] = status
	close(h.changed)
	h.changed = make(chan struct{})
}

// ClearServingStatus removes a service (Watchers see SERVICE_UNKNOWN,
// Check sees NOT_FOUND, unless the Registry still lists it).
func (h *HealthServer) ClearServingStatus(service string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initLocked()
	if _, ok := h.statuses[service]; !ok {
		return
	}
	delete(h.statuses, service)
	close(h.changed)
	h.changed = make(chan struct{})
}

// ServingStatus returns the explicit status for a service.
func (h *HealthServer) ServingStatus(service string) (HealthStatus, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.statuses[service]
	return st, ok
}

// lookup resolves a service against explicit statuses, the overall
// default, and the registry default. It also returns the change
// channel to wait on for Watch.
func (h *HealthServer) lookup(service string, reg *Registry) (HealthStatus, bool, <-chan struct{}) {
	h.mu.Lock()
	h.initLocked()
	changed := h.changed
	st, ok := h.statuses[service]
	h.mu.Unlock()
	if ok {
		return st, true, changed
	}
	if service == "" {
		return HealthServing, true, changed
	}
	if reg != nil {
		if _, found := reg.LookupService(service); found {
			return HealthServing, true, changed
		}
	}
	return HealthServiceUnknown, false, changed
}

// EncodeHealthCheckRequest builds a HealthCheckRequest message.
func EncodeHealthCheckRequest(service string) []byte {
	if service == "" {
		return nil
	}
	return protoStringField(1, service)
}

// DecodeHealthCheckRequest extracts the service from a request.
func DecodeHealthCheckRequest(req []byte) (string, error) {
	fields, err := parseProtoFields(req)
	if err != nil {
		return "", err
	}
	if vs, ok := fields[1]; ok && len(vs) > 0 {
		return string(vs[0]), nil
	}
	return "", nil
}

// EncodeHealthCheckResponse builds a HealthCheckResponse message.
func EncodeHealthCheckResponse(status HealthStatus) []byte {
	if status == HealthUnknown {
		return nil // proto3 default: field omitted
	}
	out := protoVarint(1<<3 | 0)
	return append(out, protoVarint(uint64(status))...)
}

// DecodeHealthCheckResponse extracts the status from a response.
func DecodeHealthCheckResponse(resp []byte) (HealthStatus, error) {
	fields, err := parseProtoFields(resp)
	if err != nil {
		return HealthUnknown, err
	}
	if vs, ok := fields[1]; ok && len(vs) > 0 {
		v := 0
		for i := 0; i < 8; i++ {
			v |= int(vs[0][i]) << (8 * i)
		}
		return HealthStatus(v), nil
	}
	return HealthUnknown, nil
}

// serveHealth handles Check and Watch on a ServerStream, returning
// the final grpc-status.
func serveHealth(ctx context.Context, stream *ServerStream, health *HealthServer, reg *Registry, method string) int {
	req, err := stream.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		return stream.finish(InvalidArgument, "grpc: bad health request frame")
	}
	service, err := DecodeHealthCheckRequest(req)
	if err != nil {
		return stream.finish(InvalidArgument, "grpc: malformed health request")
	}
	switch method {
	case "Check":
		status, found, _ := health.lookup(service, reg)
		if !found {
			return stream.finish(NotFound, "grpc: unknown service "+service)
		}
		if err := stream.Send(EncodeHealthCheckResponse(status)); err != nil {
			return stream.finish(Internal, err.Error())
		}
		return stream.finish(OK, "")
	case "Watch":
		var last HealthStatus
		sent := false
		for {
			status, _, changed := health.lookup(service, reg)
			if !sent || status != last {
				if err := stream.Send(EncodeHealthCheckResponse(status)); err != nil {
					return stream.finish(Internal, err.Error())
				}
				last, sent = status, true
			}
			select {
			case <-ctx.Done():
				return stream.finish(OK, "")
			case <-changed:
			}
		}
	default:
		return stream.finish(Unimplemented, "grpc: unknown health method "+method)
	}
}

// HealthCheck performs a unary grpc.health.v1 Check call.
func HealthCheck(ctx context.Context, addr, service string, o CallOptions) (HealthStatus, error) {
	out, err := CallH2WithOptions(ctx, addr, HealthService, "Check",
		EncodeHealthCheckRequest(service), o)
	if err != nil {
		return HealthUnknown, err
	}
	return DecodeHealthCheckResponse(out)
}

// WatchHealth starts a grpc.health.v1 Watch call: Recv on the
// returned stream yields HealthCheckResponse messages (decode with
// DecodeHealthCheckResponse) on every status change.
func WatchHealth(ctx context.Context, addr, service string, o CallOptions) (*ClientStream, error) {
	return ServerStreamingCall(ctx, addr, HealthService, "Watch",
		EncodeHealthCheckRequest(service), o)
}
