package atcommands

import (
	"sort"
	"strings"
	"sync"
)

// URC (unsolicited result code) routing: register a handler per line
// prefix ("+CREG:", "+CMTI:", "RING", …). Longest matching prefix
// wins, so "+CMTI:" can be handled separately from a generic "+CM".
// Handlers run on the goroutine reading the modem (SendCommand /
// ReadEvent) — keep them short, or hand off to a channel.

// URCHandler receives one unsolicited line (trimmed, no CRLF).
type URCHandler func(line string)

// URCRouter routes lines to per-prefix handlers. Safe for concurrent
// use; handlers are invoked without the router lock held, so a
// handler may register/unregister.
type URCRouter struct {
	mu       sync.RWMutex
	handlers map[string]URCHandler
}

// NewURCRouter returns an empty router.
func NewURCRouter() *URCRouter {
	return &URCRouter{handlers: map[string]URCHandler{}}
}

// Register installs h for prefix, replacing any previous handler.
// A nil handler unregisters. Empty prefix is ignored.
func (r *URCRouter) Register(prefix string, h URCHandler) {
	if prefix == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h == nil {
		delete(r.handlers, prefix)
		return
	}
	r.handlers[prefix] = h
}

// Unregister removes the handler for prefix.
func (r *URCRouter) Unregister(prefix string) { r.Register(prefix, nil) }

// Prefixes returns the registered prefixes, longest first.
func (r *URCRouter) Prefixes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.handlers))
	for p := range r.handlers {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// Match returns the handler for line (longest prefix), if any.
func (r *URCRouter) Match(line string) (URCHandler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var best URCHandler
	bestLen := -1
	for p, h := range r.handlers {
		if len(p) > bestLen && strings.HasPrefix(line, p) {
			best, bestLen = h, len(p)
		}
	}
	return best, bestLen >= 0
}

// Dispatch routes line to its handler; reports whether one matched.
func (r *URCRouter) Dispatch(line string) bool {
	h, ok := r.Match(line)
	if !ok {
		return false
	}
	h(line)
	return true
}

// RegisterURC registers a per-prefix unsolicited handler on the
// client. Lines matching a registered prefix are treated as
// unsolicited even mid-command (like UnsolicitedPrefixes) and are
// routed to the handler instead of the command Response; while idle,
// ReadEvent dispatches them and keeps waiting. A nil handler
// unregisters. OnUnsolicited/Events still fire as before.
func (c *Client) RegisterURC(prefix string, h URCHandler) {
	c.urcMu.Lock()
	if c.urc == nil {
		c.urc = NewURCRouter()
	}
	router := c.urc
	c.urcMu.Unlock()
	router.Register(prefix, h)
}

// UnregisterURC removes a per-prefix handler.
func (c *Client) UnregisterURC(prefix string) { c.RegisterURC(prefix, nil) }

func (c *Client) urcRouter() *URCRouter {
	c.urcMu.Lock()
	defer c.urcMu.Unlock()
	return c.urc
}
