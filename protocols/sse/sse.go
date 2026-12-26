// Package sse serves Server-Sent Events over HTTP/1.1. The handler is
// called for events; Reply.Body lines become data: events. With ?once the
// stream closes after one handler call (used by tests); otherwise the
// handler is polled on Options.Interval until the client disconnects.
//
// Reconnect/replay: the server keeps a bounded ring of recently emitted
// data events per path (Options.ReplayCapacity, default 128;
// Options.DisableReplay turns it off). Data events the handler does not
// give an ID (Reply.Metadata["id"]) are assigned a monotonically
// increasing numeric ID per path. A reconnecting client sends the
// Last-Event-ID header; stored events after that ID are replayed before
// the handler is polled again, and the handler then sees
// Interaction.Metadata["last-event-id"] advanced to the newest replayed
// ID (plus Metadata["replayed"]="true" when a replay happened), so it
// only needs to produce newer events. An unknown Last-Event-ID replays
// the whole ring (bounded), which can duplicate events the client
// already saw; handlers that manage their own IDs should keep them
// monotonic. The ring is in-memory only and shared by all clients of a
// path: with several concurrent clients each handler poll is a distinct
// event in the ring, so handlers should return an empty Reply when
// there is nothing new. Reply.Metadata["retry"] (milliseconds, or a Go
// duration such as "3s") and Options.Retry emit the retry: field, which
// tells the client how long to wait before reconnecting.
// Options.Heartbeat emits periodic ": heartbeat" comment lines so idle
// streams survive proxies; comments never dispatch an event.
//
// TLS: set Options.TLSConfig or use ServeTLS for https streams.
//
// Limits: HTTP/1.1 only, replay history is lost on restart and bounded
// by the ring (events evicted from the ring cannot be replayed), and
// polling (not push) — event latency is bounded by Options.Interval.
package sse

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol sse {
  version "html" tier "A" oracle "browsers"
  bearer http1
  security none
  framing lines { field: ("data"|"event"|"id"|"retry") ":" value }
  map event -> pubsub.subscribe(stream)
  compliance { unknown_fields: ignore }
}`

type Options struct {
	// Interval is the handler polling period (default 1s).
	Interval time.Duration
	// Retry, when > 0, is emitted once at stream start as the retry:
	// field (client reconnect delay). A per-event
	// Reply.Metadata["retry"] overrides it for that event.
	Retry time.Duration
	// Heartbeat, when > 0, emits a ": heartbeat" comment line at this
	// interval on long-lived streams. It is suppressed in ?once mode.
	Heartbeat time.Duration
	// TLSConfig, when non-nil, serves the stream over TLS (https).
	TLSConfig *tls.Config
	// ReplayCapacity bounds the per-path ring of emitted data events
	// kept for Last-Event-ID replay. Zero means the default of 128.
	ReplayCapacity int
	// DisableReplay turns the replay ring (and server-assigned event
	// IDs) off, restoring handler-managed replay only.
	DisableReplay bool
}

// eventStore is the bounded per-path replay ring.
type eventStore struct {
	mu     sync.Mutex
	cap    int
	byPath map[string]*pathRing
}

type pathRing struct {
	events []Event // oldest first, len <= cap
	nextID uint64
}

func newEventStore(capacity int) *eventStore {
	if capacity <= 0 {
		capacity = 128
	}
	return &eventStore{cap: capacity, byPath: map[string]*pathRing{}}
}

func (s *eventStore) ring(path string) *pathRing {
	r, ok := s.byPath[path]
	if !ok {
		r = &pathRing{}
		s.byPath[path] = r
	}
	return r
}

// record stores ev, assigning a numeric ID when it has none, and
// returns the event as stored. Handler-supplied numeric IDs advance the
// assignment counter so server-assigned IDs never go backwards.
func (s *eventStore) record(path string, ev Event) Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.ring(path)
	if ev.ID == "" {
		r.nextID++
		ev.ID = strconv.FormatUint(r.nextID, 10)
	} else if n, err := strconv.ParseUint(ev.ID, 10, 64); err == nil && n > r.nextID {
		r.nextID = n
	}
	r.events = append(r.events, ev)
	if len(r.events) > s.cap {
		r.events = append([]Event(nil), r.events[len(r.events)-s.cap:]...)
	}
	return ev
}

// replay returns stored events after lastID. A numeric lastID selects
// events with a greater numeric ID; a non-numeric one selects events
// after the matching entry. An ID not in the ring replays everything
// still buffered (bounded by capacity).
func (s *eventStore) replay(path, lastID string) []Event {
	if lastID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byPath[path]
	if !ok {
		return nil
	}
	if n, err := strconv.ParseUint(lastID, 10, 64); err == nil {
		var out []Event
		for _, ev := range r.events {
			if id, err := strconv.ParseUint(ev.ID, 10, 64); err == nil && id > n {
				out = append(out, ev)
			}
		}
		return out
	}
	for i, ev := range r.events {
		if ev.ID == lastID {
			return append([]Event(nil), r.events[i+1:]...)
		}
	}
	return append([]Event(nil), r.events...)
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeTLS is ServeWithOptions with Options.TLSConfig set from cfg.
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg})
}

func ServeWithOptions(addr string, h kernel.Handler, o Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("sse: nil handler")
	}
	if o.Interval <= 0 {
		o.Interval = time.Second
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if o.TLSConfig != nil {
		ln = tls.NewListener(ln, o.TLSConfig)
	}
	var store *eventStore
	if !o.DisableReplay {
		store = newEventStore(o.ReplayCapacity)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, o, store)
		}
	}()
	return ln, nil
}

// Event is one Server-Sent Event. ID, when set, becomes the client's
// Last-Event-ID; Retry, when > 0, sets the client's reconnect delay.
type Event struct {
	Event string
	Data  string
	ID    string
	Retry time.Duration
}

// Encode renders the event block, terminated by a blank line. Single-line
// fields (event/id) are truncated at any CR/LF/NUL so a value cannot
// inject extra fields; multi-line data becomes multiple data: lines.
func (e Event) Encode() string {
	var b strings.Builder
	if e.ID != "" {
		fmt.Fprintf(&b, "id: %s\n", sanitizeField(e.ID))
	}
	if e.Event != "" {
		fmt.Fprintf(&b, "event: %s\n", sanitizeField(e.Event))
	}
	if e.Retry > 0 {
		fmt.Fprintf(&b, "retry: %d\n", e.Retry.Milliseconds())
	}
	if e.Data != "" || (e.ID == "" && e.Retry <= 0) {
		data := strings.ReplaceAll(strings.ReplaceAll(e.Data, "\r\n", "\n"), "\r", "\n")
		for _, line := range strings.Split(data, "\n") {
			fmt.Fprintf(&b, "data: %s\n", line)
		}
	}
	b.WriteString("\n")
	return b.String()
}

// EncodeEvent encodes one event; multi-line data becomes multiple data: lines.
func EncodeEvent(event, data string) string {
	return Event{Event: event, Data: data}.Encode()
}

// EncodeEventWithRetry encodes one event with a retry: field (client
// reconnect delay). A retry <= 0 omits the field.
func EncodeEventWithRetry(event, data string, retry time.Duration) string {
	return Event{Event: event, Data: data, Retry: retry}.Encode()
}

// EncodeComment encodes a comment block (": text"). Clients ignore
// comments; they keep idle connections and proxies from timing out.
func EncodeComment(text string) string {
	return ": " + sanitizeField(text) + "\n\n"
}

func sanitizeField(s string) string {
	if i := strings.IndexAny(s, "\r\n\x00"); i >= 0 {
		s = s[:i]
	}
	return s
}

// parseRetry accepts Reply.Metadata["retry"] as integer milliseconds or a
// Go duration string ("3s"). Unparseable/non-positive values yield 0.
func parseRetry(s string) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if ms, err := strconv.ParseInt(s, 10, 64); err == nil {
		if ms <= 0 {
			return 0
		}
		return time.Duration(ms) * time.Millisecond
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	return 0
}

func serveConn(c net.Conn, h kernel.Handler, o Options, store *eventStore) {
	defer c.Close()
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) != 3 {
		fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	lastEventID := ""
	for {
		hl, err := r.ReadString('\n')
		if err != nil || strings.TrimRight(hl, "\r\n") == "" {
			break
		}
		if name, value, ok := strings.Cut(hl, ":"); ok &&
			strings.EqualFold(strings.TrimSpace(name), "Last-Event-ID") {
			lastEventID = strings.TrimSpace(value)
		}
	}
	target := parts[1]
	once := strings.Contains(target, "once")
	path := target
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	// All stream writes (events, retry, heartbeat) share one mutex so a
	// heartbeat can never interleave inside an event block.
	var wmu sync.Mutex
	write := func(s string) error {
		wmu.Lock()
		defer wmu.Unlock()
		_, err := fmt.Fprint(c, s)
		return err
	}
	if err := write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n"); err != nil {
		return
	}
	if o.Retry > 0 {
		if err := write(Event{Retry: o.Retry}.Encode()); err != nil {
			return
		}
	}
	if o.Heartbeat > 0 && !once {
		done := make(chan struct{})
		defer close(done)
		go func() {
			t := time.NewTicker(o.Heartbeat)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					if err := write(EncodeComment("heartbeat")); err != nil {
						return
					}
				}
			}
		}()
	}
	// Replay buffered events the reconnecting client missed, then
	// advance its position so the handler only produces newer events.
	replayed := false
	if store != nil && lastEventID != "" {
		for _, ev := range store.replay(path, lastEventID) {
			if err := write(ev.Encode()); err != nil {
				return
			}
			lastEventID = ev.ID
			replayed = true
		}
	}
	for {
		md := map[string]string{}
		if lastEventID != "" {
			md["last-event-id"] = lastEventID
		}
		if replayed {
			md["replayed"] = "true"
		}
		reply, herr := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "sse", Kind: kernel.KindPubSub, Operation: "pubsub.subscribe", Target: path,
			Metadata: md,
		})
		if herr != nil {
			write(EncodeEvent("error", herr.Error()))
			return
		}
		if reply != nil {
			ev := Event{Data: string(reply.Body)}
			if reply.Metadata != nil {
				ev.Event = reply.Metadata["event"]
				ev.ID = reply.Metadata["id"]
				ev.Retry = parseRetry(reply.Metadata["retry"])
			}
			// Emit when there is data, or a field-only block (id/retry)
			// the client must still process. Data events go through
			// the replay ring, which assigns an ID when the handler
			// did not; field-only blocks are not stored.
			if len(reply.Body) > 0 || ev.ID != "" || ev.Retry > 0 {
				if store != nil && len(reply.Body) > 0 {
					ev = store.record(path, ev)
					lastEventID = ev.ID
				}
				if err := write(ev.Encode()); err != nil {
					return
				}
			}
		}
		if once {
			return
		}
		time.Sleep(o.Interval)
	}
}
