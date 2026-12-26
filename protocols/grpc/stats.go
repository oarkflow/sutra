package grpc

import (
	"sort"
	"sync"
	"time"
)

// Channelz-lite: per-service/method call counters recorded by
// ServeH2 when a Stats is supplied via H2Options.Stats. This is a
// deliberately small subset of grpc.channelz.v1 — counters,
// errors, message counts and latency aggregates in-process, no
// channelz wire service, no per-channel/socket tracking.

type methodKey struct{ service, method string }

// MethodStats is a snapshot of one service/method's counters.
type MethodStats struct {
	Service       string
	Method        string
	Calls         uint64
	Errors        uint64 // calls ending with grpc-status != OK
	MessagesIn    uint64
	MessagesOut   uint64
	TotalLatency  time.Duration
	MaxLatency    time.Duration
	LastLatency   time.Duration
	LastStatus    int
	LastErrorTime time.Time // zero when no error yet
}

// AverageLatency is TotalLatency/Calls (0 with no calls).
func (m MethodStats) AverageLatency() time.Duration {
	if m.Calls == 0 {
		return 0
	}
	return m.TotalLatency / time.Duration(m.Calls)
}

// Stats collects MethodStats; safe for concurrent use. The zero
// value is usable.
type Stats struct {
	mu      sync.Mutex
	methods map[methodKey]*MethodStats
}

func NewStats() *Stats {
	return &Stats{methods: map[methodKey]*MethodStats{}}
}

func (s *Stats) record(service, method string, status, msgsIn, msgsOut int, latency time.Duration) {
	if s == nil || service == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.methods == nil {
		s.methods = map[methodKey]*MethodStats{}
	}
	k := methodKey{service, method}
	m := s.methods[k]
	if m == nil {
		m = &MethodStats{Service: service, Method: method}
		s.methods[k] = m
	}
	m.Calls++
	if status != OK {
		m.Errors++
		m.LastErrorTime = time.Now()
	}
	if msgsIn > 0 {
		m.MessagesIn += uint64(msgsIn)
	}
	if msgsOut > 0 {
		m.MessagesOut += uint64(msgsOut)
	}
	m.TotalLatency += latency
	m.LastLatency = latency
	if latency > m.MaxLatency {
		m.MaxLatency = latency
	}
	m.LastStatus = status
}

// Snapshot returns all counters sorted by service then method.
func (s *Stats) Snapshot() []MethodStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]MethodStats, 0, len(s.methods))
	for _, m := range s.methods {
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Service != out[j].Service {
			return out[i].Service < out[j].Service
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// Method returns one service/method's counters.
func (s *Stats) Method(service, method string) (MethodStats, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.methods[methodKey{service, method}]
	if !ok {
		return MethodStats{}, false
	}
	return *m, true
}

// Reset clears all counters.
func (s *Stats) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.methods = map[methodKey]*MethodStats{}
}
