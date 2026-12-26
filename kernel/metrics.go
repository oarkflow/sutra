package kernel

import (
	"context"
	"sort"
	"sync"
	"time"
)

// ProtocolStats are counters for one protocol.
type ProtocolStats struct {
	Interactions uint64
	Errors       uint64
	BytesIn      uint64
	BytesOut     uint64
	TotalLatency time.Duration
}

// Metrics collects per-protocol interaction counters. Safe for
// concurrent use.
type Metrics struct {
	mu    sync.Mutex
	stats map[string]*ProtocolStats
}

func NewMetrics() *Metrics { return &Metrics{stats: map[string]*ProtocolStats{}} }

// Record counts one completed interaction.
func (m *Metrics) Record(protocol string, inBytes, outBytes int, latency time.Duration, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.stats[protocol]
	if s == nil {
		s = &ProtocolStats{}
		m.stats[protocol] = s
	}
	s.Interactions++
	if err != nil {
		s.Errors++
	}
	if inBytes > 0 {
		s.BytesIn += uint64(inBytes)
	}
	if outBytes > 0 {
		s.BytesOut += uint64(outBytes)
	}
	s.TotalLatency += latency
}

// Snapshot returns a copy of all counters keyed by protocol.
func (m *Metrics) Snapshot() map[string]ProtocolStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ProtocolStats, len(m.stats))
	for k, v := range m.stats {
		out[k] = *v
	}
	return out
}

// Protocols returns protocol names with counters, sorted.
func (m *Metrics) Protocols() []string {
	snap := m.Snapshot()
	names := make([]string, 0, len(snap))
	for n := range snap {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Tracer is the tracing hook: Start is called before handling and
// returns a context plus a finish func called with the handler error.
type Tracer interface {
	Start(ctx context.Context, in *Interaction) (context.Context, func(error))
}

// TracerFunc adapts a function to Tracer.
type TracerFunc func(ctx context.Context, in *Interaction) (context.Context, func(error))

func (f TracerFunc) Start(ctx context.Context, in *Interaction) (context.Context, func(error)) {
	return f(ctx, in)
}

// Instrument wraps h with metrics recording and optional tracing.
// Either argument may be nil.
func Instrument(h Handler, m *Metrics, tr Tracer) Handler {
	return HandlerFunc(func(ctx context.Context, in *Interaction) (*Reply, error) {
		start := time.Now()
		finish := func(error) {}
		if tr != nil {
			ctx, finish = tr.Start(ctx, in)
		}
		reply, err := h.Handle(ctx, in)
		finish(err)
		if m != nil {
			out := 0
			if reply != nil {
				out = len(reply.Body)
			}
			m.Record(in.Protocol, len(in.Body), out, time.Since(start), err)
		}
		return reply, err
	})
}

// MetricsMiddleware is Instrument as Middleware (metrics only).
func MetricsMiddleware(m *Metrics) Middleware {
	return func(h Handler) Handler { return Instrument(h, m, nil) }
}

// TraceMiddleware is Instrument as Middleware (tracing only).
func TraceMiddleware(tr Tracer) Middleware {
	return func(h Handler) Handler { return Instrument(h, nil, tr) }
}
