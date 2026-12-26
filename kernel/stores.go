package kernel

import (
	"sort"
	"strings"
	"sync"
)

// KVStore is a thread-safe in-memory key/value store: the demo capability
// backend behind kv.* operations. Values are copied in and out.
type KVStore struct {
	mu      sync.RWMutex
	m       map[string][]byte
	log     *appendLog // nil = in-memory only (see OpenKVStore)
	lastErr error
}

func NewKVStore() *KVStore { return &KVStore{m: make(map[string][]byte)} }

func (s *KVStore) Get(key string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[key]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

func (s *KVStore) Set(key string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = append([]byte(nil), value...)
	if s.log != nil {
		s.lastErr = s.log.append(logRecord{Op: "set", Key: key, Value: value})
	}
}

func (s *KVStore) Del(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok {
		return false
	}
	delete(s.m, key)
	if s.log != nil {
		s.lastErr = s.log.append(logRecord{Op: "del", Key: key})
	}
	return true
}

// Keys returns all keys sorted.
func (s *KVStore) Keys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TopicMatch reports whether an MQTT-style topic filter matches a topic:
// "+" matches exactly one level, "#" (final level only) matches the
// remaining levels including the parent level itself.
func TopicMatch(pattern, topic string) bool {
	if pattern == topic {
		return true
	}
	pp := strings.Split(pattern, "/")
	tp := strings.Split(topic, "/")
	for i, p := range pp {
		if p == "#" {
			return i == len(pp)-1 && len(tp) >= i
		}
		if i >= len(tp) {
			return false
		}
		if p != "+" && p != tp[i] {
			return false
		}
	}
	return len(pp) == len(tp)
}

type subscription struct {
	pattern string
	ch      chan []byte
}

// Broker is a minimal in-memory pub/sub broker with MQTT-style wildcard
// subscriptions. Delivery is non-blocking: a subscriber whose buffer is
// full misses that message (counted as not delivered), so a slow consumer
// can never stall publishers.
type Broker struct {
	mu      sync.RWMutex
	subs    map[*subscription]struct{}
	log     *appendLog  // nil = in-memory only (see OpenBroker)
	history []logRecord // published messages, replayed to new subscribers
	lastErr error
}

func NewBroker() *Broker { return &Broker{subs: make(map[*subscription]struct{})} }

// Subscribe registers pattern and returns the message channel plus an
// unsubscribe function (idempotent; does not close the channel).
func (b *Broker) Subscribe(pattern string) (<-chan []byte, func()) {
	sub := &subscription{pattern: pattern, ch: make(chan []byte, 64)}
	b.mu.Lock()
	b.subs[sub] = struct{}{}
	// Replay persisted history matching the pattern (retained semantics).
	for _, rec := range b.history {
		if TopicMatch(pattern, rec.Key) {
			select {
			case sub.ch <- append([]byte(nil), rec.Value...):
			default:
			}
		}
	}
	b.mu.Unlock()
	var once sync.Once
	return sub.ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, sub)
			b.mu.Unlock()
		})
	}
}

// Publish delivers body to every matching subscriber and returns how many
// accepted it.
func (b *Broker) Publish(topic string, body []byte) int {
	b.mu.Lock()
	if b.log != nil {
		rec := logRecord{Op: "pub", Key: topic, Value: append([]byte(nil), body...)}
		b.history = append(b.history, rec)
		b.lastErr = b.log.append(rec)
	}
	b.mu.Unlock()
	b.mu.RLock()
	defer b.mu.RUnlock()
	delivered := 0
	for sub := range b.subs {
		if !TopicMatch(sub.pattern, topic) {
			continue
		}
		select {
		case sub.ch <- append([]byte(nil), body...):
			delivered++
		default:
		}
	}
	return delivered
}
