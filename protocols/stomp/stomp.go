// Package stomp is a STOMP 1.2 subset: CONNECT/CONNECTED with
// heart-beat negotiation, SEND, SUBSCRIBE/MESSAGE routing by
// destination (broadcast to every matching subscription), the
// ack:auto / ack:client (cumulative) / ack:client-individual modes
// with ACK/NACK, transactions (BEGIN/COMMIT/ABORT buffering SEND,
// ACK and NACK frames), receipts on any client frame, and redelivery
// of unacked messages on NACK, UNSUBSCRIBE and subscriber disconnect.
//
// Destination semantics: /queue/<name> is point-to-point (exactly
// one subscriber, round-robin; messages with no subscriber are held
// in Options.Store and delivered to the next subscriber), while
// /topic/<name> and any other destination broadcast to every
// subscriber. Header escaping follows STOMP 1.2 (\\, \r, \n, \c;
// CONNECT/CONNECTED headers are exempt per spec). Options.CheckAuth
// validates login/passcode when set.
//
// v0.4.0: durable topic subscriptions — SUBSCRIBE with
// durable-subscription-name (also subscription-name / durable-name
// / activemq.subscriptionName, or durable:<name>) plus CONNECT
// client-id (or login) registers a durable subscription: messages
// published while it is disconnected are stored (in Options.Store,
// so a FileStore survives restart) and replayed in order on
// reconnect with the same client-id + name; unacked durable
// deliveries are re-stored on disconnect. UNSUBSCRIBE only
// deactivates; UNSUBSCRIBE with delete-durable:true removes it and
// its stored messages. A second simultaneously-active connection
// for the same durable subscription is rejected. Transactions
// spanning multiple destinations commit atomically (see COMMIT).
//
// Limits (not full STOMP 1.2 compliance): broadcast destinations
// drop messages with no subscribers (the handler still sees them,
// except copies stored for offline durable subscriptions) and
// redeliver to all current subscribers; queue/durable persistence
// is only as durable as the configured Store (in-memory default);
// accept-version is not negotiated (CONNECTED always says 1.2);
// heart-beat enforcement is lenient — a client is dropped only
// after 2x the negotiated interval with no inbound bytes.
package stomp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol stomp {
  version "1.2" tier "A" oracle "activemq"
  bearer tcp
  security none
  framing headers_plus_body_plus_nul
  map SEND -> queue.publish(destination)
  map SUBSCRIBE -> queue.consume(destination)
  map ACK -> queue.ack(id)
  map NACK -> queue.nack(id)
  map BEGIN -> transaction.begin(id)
  map COMMIT -> transaction.commit(id)
  map ABORT -> transaction.abort(id)
  compliance { unknown_fields: ignore }
}`

type Frame struct {
	Command string
	Headers map[string]string
	Body    []byte
}

// Options tunes ServeWithOptions. The zero value is the default
// behaviour of Serve.
type Options struct {
	// HeartBeatSendMS is sx, the fastest heart-beat (ms) the server
	// offers to send in CONNECTED. 0 means the default 10000;
	// negative advertises 0 (server will not send heart-beats).
	HeartBeatSendMS int
	// HeartBeatRecvMS is sy, the fastest heart-beat (ms) the server
	// asks the client to send. 0 means the default 10000; negative
	// advertises 0 (server does not expect heart-beats).
	HeartBeatRecvMS int
	// CheckAuth, when set, validates CONNECT login/passcode;
	// rejection sends ERROR and closes the connection.
	CheckAuth func(login, passcode string) bool
	// Store persists queued (/queue/) messages until acked, and
	// messages held for offline durable topic subscriptions.
	// Nil means a fresh in-memory store.
	Store Store
	// DurableMaxMessages caps stored messages per durable
	// subscription; further messages for a full subscription are
	// dropped for that subscription. 0 means 10000, negative
	// means unlimited.
	DurableMaxMessages int
}

func (o Options) heartBeat() (sx, sy int) {
	sx, sy = o.HeartBeatSendMS, o.HeartBeatRecvMS
	if sx == 0 {
		sx = 10000
	} else if sx < 0 {
		sx = 0
	}
	if sy == 0 {
		sy = 10000
	} else if sy < 0 {
		sy = 0
	}
	return sx, sy
}

// parseHeartBeat parses a "cx,cy" heart-beat header value. An absent
// or malformed header means 0,0, per spec for CONNECT.
func parseHeartBeat(v string) (int, int) {
	if v == "" {
		return 0, 0
	}
	a, b, ok := strings.Cut(v, ",")
	if !ok {
		return 0, 0
	}
	cx, err1 := strconv.Atoi(strings.TrimSpace(a))
	cy, err2 := strconv.Atoi(strings.TrimSpace(b))
	if err1 != nil || err2 != nil || cx < 0 || cy < 0 {
		return 0, 0
	}
	return cx, cy
}

// negotiateHeartBeat applies the STOMP 1.2 max() rules: the server
// sends every max(sx, cy) ms and expects the client every
// max(cx, sy) ms; a 0 on either side disables that direction.
func negotiateHeartBeat(cx, cy, sx, sy int) (serverSendMS, expectClientMS int) {
	if sx > 0 && cy > 0 {
		serverSendMS = max(sx, cy)
	}
	if cx > 0 && sy > 0 {
		expectClientMS = max(cx, sy)
	}
	return serverSendMS, expectClientMS
}

// STOMP 1.2 header escaping. CONNECT/STOMP/CONNECTED frames are
// exempt (their headers are never escaped, for 1.0 compatibility).
func escapeHeader(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\r", "\\r", "\n", "\\n", ":", "\\c").Replace(s)
}

func unescapeHeader(s string) (string, error) {
	if !strings.Contains(s, "\\") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return "", kernel.ErrMalformed
		}
		switch s[i] {
		case 'r':
			b.WriteByte('\r')
		case 'n':
			b.WriteByte('\n')
		case 'c':
			b.WriteByte(':')
		case '\\':
			b.WriteByte('\\')
		default:
			return "", kernel.ErrMalformed
		}
	}
	return b.String(), nil
}

func headerEscapingExempt(command string) bool {
	return command == "CONNECT" || command == "STOMP" || command == "CONNECTED"
}

func writeFrame(w io.Writer, f Frame) error {
	// Deterministic header order (sorted) keeps wire output testable.
	keys := make([]string, 0, len(f.Headers))
	for k := range f.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(f.Command + "\n")
	hasCL := false
	for _, k := range keys {
		if k == "content-length" {
			hasCL = true
		}
		key, val := k, f.Headers[k]
		if !headerEscapingExempt(f.Command) {
			key, val = escapeHeader(key), escapeHeader(val)
		}
		fmt.Fprintf(&b, "%s:%s\n", key, val)
	}
	if !hasCL && len(f.Body) > 0 {
		fmt.Fprintf(&b, "content-length:%d\n", len(f.Body))
	}
	b.WriteString("\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if len(f.Body) > 0 {
		if _, err := w.Write(f.Body); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte{0})
	return err
}

func readFrame(r *bufio.Reader) (Frame, error) {
	// skip leading newlines (heart-beats)
	var cmd string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return Frame{}, err
		}
		cmd = strings.TrimRight(line, "\r\n")
		if cmd != "" {
			break
		}
	}
	headers := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return Frame{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return Frame{}, kernel.ErrMalformed
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !headerEscapingExempt(cmd) {
			var err error
			if k, err = unescapeHeader(k); err != nil {
				return Frame{}, err
			}
			if v, err = unescapeHeader(v); err != nil {
				return Frame{}, err
			}
		}
		// Per spec, for repeated headers only the first counts.
		if _, dup := headers[k]; !dup {
			headers[k] = v
		}
	}
	var body []byte
	if cl := headers["content-length"]; cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 || n > 16<<20 {
			return Frame{}, kernel.ErrMalformed
		}
		body = make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return Frame{}, err
		}
		b, err := r.ReadByte()
		if err != nil || b != 0 {
			return Frame{}, kernel.ErrMalformed
		}
	} else {
		for {
			b, err := r.ReadByte()
			if err != nil {
				return Frame{}, err
			}
			if b == 0 {
				break
			}
			body = append(body, b)
			if len(body) > 16<<20 {
				return Frame{}, kernel.ErrTooLarge
			}
		}
	}
	return Frame{Command: cmd, Headers: headers, Body: body}, nil
}

// message is one published message; deliveries of it (initial and
// redeliveries) share msgID but get distinct ack ids.
type message struct {
	msgID   int
	dest    string
	body    []byte
	headers map[string]string // pass-through SEND headers
	storeID string            // Store id for /queue/ or durable messages
	// durableKey identifies the durable subscription a stored
	// replay belongs to ("" for ordinary messages).
	durableKey string
}

func isQueueDest(dest string) bool { return strings.HasPrefix(dest, "/queue/") }
func isTopicDest(dest string) bool { return strings.HasPrefix(dest, "/topic/") }

type subscription struct {
	id   string
	dest string
	ack  string // auto | client | client-individual
	// durableKey is set for durable topic subscriptions.
	durableKey string
}

// durableSub is a registered durable topic subscription. Stored
// messages live in the Store under durableStoreDest(key).
type durableSub struct {
	key    string
	dest   string
	active *conn // nil while disconnected
	subID  string
}

func durableStoreDest(key string) string { return "durable\x00" + key }

// pending is one delivered-but-unacked message on a connection.
type pending struct {
	ackID      string
	subID      string
	ack        string // subscription ack mode at delivery time
	msg        message
	durableKey string
}

type server struct {
	mu      sync.Mutex
	clients map[*conn]bool
	handler kernel.Handler
	opts    Options
	seq     int // message ids
	ackSeq  int // per-delivery ack ids
	sessSeq int
	backlog map[string][]message // redeliveries awaiting a subscriber
	store   Store
	// inflight holds storeIDs delivered but not yet acked, so a
	// second subscriber does not also drain them.
	inflight map[string]bool
	// deliveredStored marks storeIDs delivered at least once, so
	// a later drain is flagged redelivered.
	deliveredStored map[string]bool
	queueRR         map[string]uint64
	connSeq         int
	durable         map[string]*durableSub
	// deliveryMu serializes publish/redeliver/commit so a
	// multi-destination transaction commit is not interleaved
	// with other deliveries.
	deliveryMu sync.Mutex
}

type txOp struct {
	kind    string // SEND | ACK | NACK
	frame   Frame  // for SEND
	ackID   string // for ACK/NACK
	receipt string
}

type conn struct {
	nc   net.Conn
	srv  *server
	seq  int // connection order, for queue round-robin
	wmu  sync.Mutex
	done chan struct{}
	once sync.Once

	clientID string // CONNECT client-id (or login), for durable subs

	// Guarded by srv.mu:
	subs    map[string]*subscription
	pending []*pending // delivery order

	// Only touched by the serve goroutine:
	txs map[string][]txOp

	lastRead  atomic.Int64 // unix nano of last inbound byte
	lastWrite atomic.Int64 // unix nano of last outbound byte/frame
	hbStop    chan struct{}
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	store := opts.Store
	if store == nil {
		store = NewMemoryStore()
	}
	s := &server{
		clients:         map[*conn]bool{},
		handler:         h,
		opts:            opts,
		backlog:         map[string][]message{},
		store:           store,
		inflight:        map[string]bool{},
		deliveredStored: map[string]bool{},
		queueRR:         map[string]uint64{},
		durable:         map[string]*durableSub{},
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			c := &conn{
				nc: nc, srv: s, done: make(chan struct{}),
				subs: map[string]*subscription{}, txs: map[string][]txOp{},
			}
			c.lastRead.Store(time.Now().UnixNano())
			c.lastWrite.Store(time.Now().UnixNano())
			s.mu.Lock()
			s.connSeq++
			c.seq = s.connSeq
			s.clients[c] = true
			s.mu.Unlock()
			go c.serve()
		}
	}()
	return ln, nil
}

func (c *conn) send(f Frame) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if writeFrame(c.nc, f) == nil {
		c.lastWrite.Store(time.Now().UnixNano())
	}
}

func (c *conn) receipt(id string) {
	if id != "" {
		c.send(Frame{Command: "RECEIPT", Headers: map[string]string{"receipt-id": id}})
	}
}

func (c *conn) fail(msg string) {
	c.send(Frame{Command: "ERROR", Headers: map[string]string{"message": msg}, Body: []byte(msg)})
}

// activityReader stamps lastRead on every inbound chunk so the
// heart-beat watchdog sees heart-beat newlines as activity.
type activityReader struct {
	r io.Reader
	c *conn
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.c.lastRead.Store(time.Now().UnixNano())
	}
	return n, err
}

// startHeartBeat launches the sender/watchdog for the negotiated
// intervals (ms; 0 disables that direction).
func (c *conn) startHeartBeat(sendMS, expectMS int) {
	if c.hbStop != nil {
		close(c.hbStop)
	}
	stop := make(chan struct{})
	c.hbStop = stop
	if sendMS > 0 {
		go func() {
			interval := time.Duration(sendMS) * time.Millisecond
			tick := interval / 4
			if tick < time.Millisecond {
				tick = time.Millisecond
			}
			t := time.NewTicker(tick)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-c.done:
					return
				case now := <-t.C:
					if now.Sub(time.Unix(0, c.lastWrite.Load())) >= interval {
						c.wmu.Lock()
						if _, err := c.nc.Write([]byte("\n")); err == nil {
							c.lastWrite.Store(time.Now().UnixNano())
						}
						c.wmu.Unlock()
					}
				}
			}
		}()
	}
	if expectMS > 0 {
		go func() {
			interval := time.Duration(expectMS) * time.Millisecond
			tick := interval / 4
			if tick < 5*time.Millisecond {
				tick = 5 * time.Millisecond
			}
			t := time.NewTicker(tick)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-c.done:
					return
				case now := <-t.C:
					// Lenient enforcement: 2x tolerance, then drop.
					if now.Sub(time.Unix(0, c.lastRead.Load())) > 2*interval {
						c.nc.Close()
						return
					}
				}
			}
		}()
	}
}

func (c *conn) serve() {
	defer c.cleanup()
	r := bufio.NewReader(activityReader{r: c.nc, c: c})
	for {
		f, err := readFrame(r)
		if err != nil {
			return
		}
		if !c.dispatch(f) {
			return
		}
	}
}

// cleanup removes the connection and requeues its unacked messages to
// the remaining subscribers of each destination (or the backlog).
func (c *conn) cleanup() {
	c.once.Do(func() { close(c.done) })
	s := c.srv
	s.mu.Lock()
	delete(s.clients, c)
	orphaned := append([]*pending(nil), c.pending...)
	c.pending = nil
	c.subs = map[string]*subscription{}
	for _, d := range s.durable {
		if d.active == c {
			d.active = nil
			d.subID = ""
		}
	}
	s.mu.Unlock()
	c.nc.Close()
	s.deliveryMu.Lock()
	for _, p := range orphaned {
		s.orphanPendingLocked(p)
	}
	s.deliveryMu.Unlock()
}

// orphanPendingLocked handles an unacked delivery whose subscriber
// went away: durable deliveries are re-stored for replay, others
// are redelivered. Caller holds deliveryMu.
func (s *server) orphanPendingLocked(p *pending) {
	if p.durableKey != "" {
		if p.msg.storeID != "" {
			s.releaseStored(p.msg.storeID)
		} else if id := s.storeDurableCopy(p.durableKey, p.msg); id != "" {
			// It was already delivered once live; replay is a
			// redelivery.
			s.mu.Lock()
			s.deliveredStored[id] = true
			s.mu.Unlock()
		}
		return
	}
	s.redeliverLocked(p.msg)
}

// storeDurableCopy persists one message for an offline durable
// subscription, respecting Options.DurableMaxMessages. It returns
// the store id, or "" when dropped/failed.
func (s *server) storeDurableCopy(key string, m message) string {
	cap := s.opts.DurableMaxMessages
	if cap == 0 {
		cap = 10000
	}
	dest := durableStoreDest(key)
	if cap > 0 {
		if existing, err := s.store.List(dest); err == nil && len(existing) >= cap {
			return ""
		}
	}
	headers := map[string]string{}
	for k, v := range m.headers {
		headers[k] = v
	}
	headers["x-sutra-destination"] = m.dest
	id, err := s.store.Put(StoredMessage{Destination: dest, Body: m.body, Headers: headers})
	if err != nil {
		return ""
	}
	return id
}

// dispatch handles one frame; false means close the connection.
func (c *conn) dispatch(f Frame) bool {
	s := c.srv
	rc := f.Headers["receipt"]
	switch f.Command {
	case "CONNECT", "STOMP":
		if s.opts.CheckAuth != nil &&
			!s.opts.CheckAuth(f.Headers["login"], f.Headers["passcode"]) {
			c.fail("authentication failed")
			return false
		}
		c.clientID = f.Headers["client-id"]
		if c.clientID == "" {
			c.clientID = f.Headers["login"]
		}
		cx, cy := parseHeartBeat(f.Headers["heart-beat"])
		sx, sy := s.opts.heartBeat()
		sendMS, expectMS := negotiateHeartBeat(cx, cy, sx, sy)
		s.mu.Lock()
		s.sessSeq++
		sess := s.sessSeq
		s.mu.Unlock()
		c.lastRead.Store(time.Now().UnixNano())
		c.send(Frame{Command: "CONNECTED", Headers: map[string]string{
			"version":    "1.2",
			"heart-beat": fmt.Sprintf("%d,%d", sx, sy),
			"session":    strconv.Itoa(sess),
		}})
		c.startHeartBeat(sendMS, expectMS)
		c.receipt(rc)
	case "SEND":
		if f.Headers["destination"] == "" {
			c.fail("SEND requires destination")
			return false
		}
		if tx := f.Headers["transaction"]; tx != "" {
			ops, ok := c.txs[tx]
			if !ok {
				c.fail("unknown transaction: " + tx)
				return false
			}
			// Receipt is deferred until COMMIT applies the frame.
			c.txs[tx] = append(ops, txOp{kind: "SEND", frame: f, receipt: rc})
			return true
		}
		s.publish(f)
		c.receipt(rc)
	case "SUBSCRIBE":
		dest := f.Headers["destination"]
		if dest == "" {
			c.fail("SUBSCRIBE requires destination")
			return false
		}
		id := f.Headers["id"]
		if id == "" {
			id = dest // lenient: STOMP 1.0 style
		}
		mode := f.Headers["ack"]
		switch mode {
		case "", "auto":
			mode = "auto"
		case "client", "client-individual":
		default:
			c.fail("unknown ack mode: " + mode)
			return false
		}
		sub := &subscription{id: id, dest: dest, ack: mode}
		// Durable topic subscription (non-queue destinations).
		durableName := ""
		for _, h := range []string{"durable-subscription-name", "subscription-name",
			"durable-name", "activemq.subscriptionName"} {
			if v := f.Headers[h]; v != "" {
				durableName = v
				break
			}
		}
		if durableName == "" {
			if v := f.Headers["durable"]; v == "true" {
				durableName = id
			} else if v != "" && v != "false" {
				durableName = v
			}
		}
		if durableName != "" && !isQueueDest(dest) {
			sub.durableKey = c.clientID + "\x00" + durableName + "\x00" + dest
		}
		s.mu.Lock()
		if sub.durableKey != "" {
			d := s.durable[sub.durableKey]
			if d == nil {
				d = &durableSub{key: sub.durableKey, dest: dest}
				s.durable[sub.durableKey] = d
			}
			if d.active != nil && d.active != c {
				s.mu.Unlock()
				c.fail("durable subscription already active: " + durableName)
				return false
			}
			d.active = c
			d.subID = id
		}
		c.subs[id] = sub
		held := s.backlog[dest]
		delete(s.backlog, dest)
		s.mu.Unlock()
		// Receipt confirms the subscription; held redeliveries and
		// durable replay follow.
		c.receipt(rc)
		s.deliveryMu.Lock()
		for _, m := range held {
			s.deliver(c, sub, m, true)
		}
		if isQueueDest(dest) {
			for _, d := range s.drainStored(dest) {
				s.deliver(c, sub, d.msg, d.redelivered)
			}
		}
		if sub.durableKey != "" {
			for _, d := range s.drainStored(durableStoreDest(sub.durableKey)) {
				s.deliver(c, sub, d.msg, d.redelivered)
			}
		}
		s.deliveryMu.Unlock()
	case "UNSUBSCRIBE":
		id := f.Headers["id"]
		deleteDurable := f.Headers["delete-durable"] == "true" ||
			f.Headers["durable-delete"] == "true"
		s.mu.Lock()
		sub := c.subs[id]
		delete(c.subs, id)
		var orphaned []*pending
		if sub != nil {
			kept := c.pending[:0]
			for _, p := range c.pending {
				if p.subID == id {
					orphaned = append(orphaned, p)
				} else {
					kept = append(kept, p)
				}
			}
			c.pending = kept
			if sub.durableKey != "" {
				if d := s.durable[sub.durableKey]; d != nil && d.active == c {
					d.active = nil
					d.subID = ""
					if deleteDurable {
						delete(s.durable, sub.durableKey)
					}
				}
			}
		}
		s.mu.Unlock()
		s.deliveryMu.Lock()
		if deleteDurable && sub != nil && sub.durableKey != "" {
			// Drop stored copies and settle orphaned deliveries.
			if stored, err := s.store.List(durableStoreDest(sub.durableKey)); err == nil {
				for _, sm := range stored {
					s.settleStored(sm.ID)
				}
			}
			for _, p := range orphaned {
				s.settleStored(p.msg.storeID)
			}
		} else {
			for _, p := range orphaned {
				s.orphanPendingLocked(p)
			}
		}
		s.deliveryMu.Unlock()
		c.receipt(rc)
	case "ACK", "NACK":
		ackID := f.Headers["id"]
		if ackID == "" {
			ackID = f.Headers["message-id"] // STOMP 1.1 style
		}
		if ackID == "" {
			c.fail(f.Command + " requires id")
			return false
		}
		if tx := f.Headers["transaction"]; tx != "" {
			ops, ok := c.txs[tx]
			if !ok {
				c.fail("unknown transaction: " + tx)
				return false
			}
			c.txs[tx] = append(ops, txOp{kind: f.Command, ackID: ackID, receipt: rc})
			return true
		}
		s.deliveryMu.Lock()
		c.applyAckLocked(f.Command, ackID)
		s.deliveryMu.Unlock()
		c.receipt(rc)
	case "BEGIN":
		tx := f.Headers["transaction"]
		if tx == "" {
			c.fail("BEGIN requires transaction")
			return false
		}
		if _, exists := c.txs[tx]; exists {
			c.fail("transaction already exists: " + tx)
			return false
		}
		c.txs[tx] = nil
		c.receipt(rc)
	case "COMMIT":
		tx := f.Headers["transaction"]
		ops, ok := c.txs[tx]
		if tx == "" || !ok {
			c.fail("unknown transaction: " + tx)
			return false
		}
		delete(c.txs, tx)
		if err := s.commitTx(c, ops); err != "" {
			// Atomic abort: nothing was applied, deferred
			// receipts are not sent.
			c.fail(err)
			return false
		}
		c.receipt(rc)
	case "ABORT":
		tx := f.Headers["transaction"]
		if _, ok := c.txs[tx]; tx == "" || !ok {
			c.fail("unknown transaction: " + tx)
			return false
		}
		// Buffered frames and their deferred receipts are discarded.
		delete(c.txs, tx)
		c.receipt(rc)
	case "DISCONNECT":
		c.receipt(rc)
		return false
	default:
		c.fail("unknown command: " + f.Command)
		return false
	}
	return true
}

type deliveryTarget struct {
	c   *conn
	sub *subscription
}

// targetsFor lists current subscribers of dest in stable order.
func (s *server) targetsFor(dest string) []deliveryTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	var targets []deliveryTarget
	for c := range s.clients {
		for _, sub := range c.subs {
			if sub.dest == dest {
				targets = append(targets, deliveryTarget{c, sub})
			}
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].c.seq != targets[j].c.seq {
			return targets[i].c.seq < targets[j].c.seq
		}
		return targets[i].sub.id < targets[j].sub.id
	})
	return targets
}

// pickQueueTarget chooses exactly one target round-robin.
func (s *server) pickQueueTarget(dest string, targets []deliveryTarget) []deliveryTarget {
	if len(targets) == 0 {
		return nil
	}
	s.mu.Lock()
	idx := s.queueRR[dest] % uint64(len(targets))
	s.queueRR[dest]++
	s.mu.Unlock()
	return targets[idx : idx+1]
}

// drainStored returns stored queue messages for dest that are not
// already inflight, marking them inflight for this subscriber.
type drainedMessage struct {
	msg         message
	redelivered bool
}

func (s *server) drainStored(dest string) []drainedMessage {
	stored, err := s.store.List(dest)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []drainedMessage
	for _, sm := range stored {
		if s.inflight[sm.ID] {
			continue
		}
		s.inflight[sm.ID] = true
		s.seq++
		m := message{
			msgID: s.seq, dest: sm.Destination, body: sm.Body,
			headers: sm.Headers, storeID: sm.ID,
		}
		if orig, ok := sm.Headers["x-sutra-destination"]; ok {
			// Durable-subscription replay: restore the real
			// destination and hide the storage marker.
			m.dest = orig
			m.durableKey = strings.TrimPrefix(sm.Destination, "durable\x00")
			m.headers = map[string]string{}
			for k, v := range sm.Headers {
				if k != "x-sutra-destination" {
					m.headers[k] = v
				}
			}
		}
		out = append(out, drainedMessage{
			msg:         m,
			redelivered: s.deliveredStored[sm.ID],
		})
	}
	return out
}

func (s *server) settleStored(storeID string) {
	if storeID == "" {
		return
	}
	s.mu.Lock()
	delete(s.inflight, storeID)
	s.mu.Unlock()
	s.store.Delete(storeID)
}

func (s *server) releaseStored(storeID string) {
	if storeID == "" {
		return
	}
	s.mu.Lock()
	delete(s.inflight, storeID)
	s.mu.Unlock()
}

// preparedPublish carries store ids written during transaction
// commit preparation, so commit can roll them back on failure
// before anything is delivered.
type preparedPublish struct {
	queueStoreID string
	durableIDs   map[string]string // durableKey -> store id ("" = dropped)
}

// passHeaders extracts pass-through SEND headers.
func passHeaders(f Frame) map[string]string {
	pass := map[string]string{}
	for k, v := range f.Headers {
		switch k {
		case "destination", "transaction", "receipt", "content-length":
		default:
			pass[k] = v
		}
	}
	return pass
}

// offlineDurableKeys lists durable subscriptions of dest with no
// active connection (they get a stored copy on publish).
func (s *server) offlineDurableKeys(dest string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for key, d := range s.durable {
		if d.dest == dest && d.active == nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// publish routes a SEND frame (see publishLocked) and then invokes
// the handler outside deliveryMu.
func (s *server) publish(f Frame) {
	s.deliveryMu.Lock()
	interaction := s.publishLocked(f, nil)
	s.deliveryMu.Unlock()
	s.fireHandler(interaction)
}

func (s *server) fireHandler(in *kernel.Interaction) {
	if in != nil && s.handler != nil {
		s.handler.Handle(context.Background(), in)
	}
}

// publishLocked routes a SEND frame: /queue/ to exactly one
// subscriber (persisted in the Store until acked, held when none),
// /topic/ and other destinations broadcast, plus a stored copy for
// each offline durable subscription of the destination. Caller
// holds deliveryMu. The returned interaction (for the handler) is
// fired by the caller after unlocking.
func (s *server) publishLocked(f Frame, prep *preparedPublish) *kernel.Interaction {
	dest := f.Headers["destination"]
	pass := passHeaders(f)
	s.mu.Lock()
	s.seq++
	m := message{msgID: s.seq, dest: dest, body: append([]byte(nil), f.Body...), headers: pass}
	s.mu.Unlock()
	if isQueueDest(dest) {
		if prep != nil {
			m.storeID = prep.queueStoreID
		} else if id, err := s.store.Put(StoredMessage{
			Destination: dest, Body: m.body, Headers: pass,
		}); err == nil {
			m.storeID = id
		}
		if m.storeID != "" {
			s.mu.Lock()
			s.inflight[m.storeID] = true
			s.mu.Unlock()
		}
	} else {
		// Stored copies for offline durable subscriptions.
		if prep != nil {
			// Already written during commit preparation.
		} else {
			for _, key := range s.offlineDurableKeys(dest) {
				s.storeDurableCopy(key, m)
			}
		}
	}
	targets := s.targetsFor(dest)
	if isQueueDest(dest) {
		targets = s.pickQueueTarget(dest, targets)
		if len(targets) == 0 {
			s.releaseStored(m.storeID) // held in store for next subscriber
		}
	}
	for _, t := range targets {
		s.deliver(t.c, t.sub, m, false)
	}
	return &kernel.Interaction{
		Protocol: "stomp", Kind: kernel.KindPubSub, Operation: "queue.publish",
		Target: dest, Body: m.body,
	}
}

// commitTx applies a transaction atomically across destinations:
// it validates every op and writes every store record (queue +
// offline-durable copies) before delivering anything; any failure
// rolls the store writes back and applies nothing. Delivery then
// happens under deliveryMu, so no other publish/redelivery
// interleaves between destinations. Honest limit: a process crash
// mid-commit is not atomic (no WAL), and socket writes themselves
// are sequential. Returns "" on success or an error message.
func (s *server) commitTx(c *conn, ops []txOp) string {
	s.deliveryMu.Lock()
	// Validate ACK/NACK ids against current pending (an id settled
	// by an earlier op in this transaction is allowed).
	s.mu.Lock()
	pendingIDs := map[string]bool{}
	for _, p := range c.pending {
		pendingIDs[p.ackID] = true
		pendingIDs[strconv.Itoa(p.msg.msgID)] = true
	}
	s.mu.Unlock()
	seenAck := map[string]bool{}
	for _, op := range ops {
		if op.kind == "ACK" || op.kind == "NACK" {
			if !pendingIDs[op.ackID] && !seenAck[op.ackID] {
				s.deliveryMu.Unlock()
				return "transaction aborted: unknown ack id " + op.ackID
			}
			seenAck[op.ackID] = true
		}
		if op.kind == "SEND" && op.frame.Headers["destination"] == "" {
			s.deliveryMu.Unlock()
			return "transaction aborted: SEND without destination"
		}
	}
	// Prepare: write all store records first.
	preps := make([]*preparedPublish, len(ops))
	var written []string
	rollback := func() {
		for _, id := range written {
			s.store.Delete(id)
		}
		s.deliveryMu.Unlock()
	}
	for i, op := range ops {
		if op.kind != "SEND" {
			continue
		}
		dest := op.frame.Headers["destination"]
		pass := passHeaders(op.frame)
		prep := &preparedPublish{durableIDs: map[string]string{}}
		preps[i] = prep
		if isQueueDest(dest) {
			id, err := s.store.Put(StoredMessage{
				Destination: dest, Body: append([]byte(nil), op.frame.Body...),
				Headers: pass,
			})
			if err != nil {
				rollback()
				return "transaction aborted: store write failed: " + err.Error()
			}
			prep.queueStoreID = id
			written = append(written, id)
		} else {
			m := message{dest: dest, body: op.frame.Body, headers: pass}
			for _, key := range s.offlineDurableKeys(dest) {
				id := s.storeDurableCopy(key, m)
				prep.durableIDs[key] = id
				if id != "" {
					written = append(written, id)
				}
			}
		}
	}
	// Apply: deliver everything, then receipts in op order.
	var interactions []*kernel.Interaction
	for i, op := range ops {
		switch op.kind {
		case "SEND":
			interactions = append(interactions, s.publishLocked(op.frame, preps[i]))
		case "ACK", "NACK":
			c.applyAckLocked(op.kind, op.ackID)
		}
	}
	s.deliveryMu.Unlock()
	for _, in := range interactions {
		s.fireHandler(in)
	}
	for _, op := range ops {
		c.receipt(op.receipt)
	}
	return ""
}

// redeliver requeues a message (see redeliverLocked).
func (s *server) redeliver(m message) {
	s.deliveryMu.Lock()
	s.redeliverLocked(m)
	s.deliveryMu.Unlock()
}

// redeliverLocked: /queue/ to exactly one current subscriber (or
// held in the Store), durable replay to its active subscription
// (or back to the durable store), other destinations to all
// current subscribers (or the in-memory backlog). Caller holds
// deliveryMu.
func (s *server) redeliverLocked(m message) {
	if m.durableKey != "" {
		s.mu.Lock()
		d := s.durable[m.durableKey]
		var target *deliveryTarget
		if d != nil && d.active != nil {
			if sub := d.active.subs[d.subID]; sub != nil {
				target = &deliveryTarget{d.active, sub}
			}
		}
		s.mu.Unlock()
		if target == nil {
			s.releaseStored(m.storeID)
			return
		}
		s.mu.Lock()
		if m.storeID != "" {
			s.inflight[m.storeID] = true
		}
		s.mu.Unlock()
		s.deliver(target.c, target.sub, m, true)
		return
	}
	targets := s.targetsFor(m.dest)
	if isQueueDest(m.dest) {
		targets = s.pickQueueTarget(m.dest, targets)
		if len(targets) == 0 {
			s.releaseStored(m.storeID)
			return
		}
		s.mu.Lock()
		if m.storeID != "" {
			s.inflight[m.storeID] = true
		}
		s.mu.Unlock()
	} else if len(targets) == 0 {
		s.mu.Lock()
		s.backlog[m.dest] = append(s.backlog[m.dest], m)
		s.mu.Unlock()
		return
	}
	for _, t := range targets {
		s.deliver(t.c, t.sub, m, true)
	}
}

// deliver sends one MESSAGE and, for manual ack modes, records it as
// pending on the receiving connection.
func (s *server) deliver(c *conn, sub *subscription, m message, redelivered bool) {
	s.mu.Lock()
	s.ackSeq++
	ackID := strconv.Itoa(s.ackSeq)
	if m.storeID != "" {
		if s.deliveredStored == nil {
			s.deliveredStored = map[string]bool{}
		}
		s.deliveredStored[m.storeID] = true
	}
	if sub.ack != "auto" {
		c.pending = append(c.pending, &pending{ackID: ackID, subID: sub.id,
			ack: sub.ack, msg: m, durableKey: sub.durableKey})
	}
	s.mu.Unlock()
	headers := map[string]string{}
	for k, v := range m.headers {
		headers[k] = v
	}
	headers["destination"] = m.dest
	headers["subscription"] = sub.id
	headers["message-id"] = strconv.Itoa(m.msgID)
	headers["ack"] = ackID
	if redelivered {
		headers["redelivered"] = "true"
	} else {
		delete(headers, "redelivered") // never trust a SEND-supplied value
	}
	c.send(Frame{Command: "MESSAGE", Headers: headers, Body: m.body})
	if sub.ack == "auto" {
		s.settleStored(m.storeID)
	}
}

// applyAckLocked settles an ACK/NACK. Caller holds deliveryMu. ack:client is cumulative (the named
// message and every earlier pending one on that subscription);
// ack:client-individual settles only the named message. NACKed
// messages are redelivered. Unknown ids are ignored (lenient).
func (c *conn) applyAckLocked(command, ackID string) {
	s := c.srv
	s.mu.Lock()
	idx := -1
	for i, p := range c.pending {
		if p.ackID == ackID || strconv.Itoa(p.msg.msgID) == ackID {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return
	}
	target := c.pending[idx]
	var settled []*pending
	if target.ack == "client" {
		kept := c.pending[:0]
		for i, p := range c.pending {
			if p.subID == target.subID && i <= idx {
				settled = append(settled, p)
			} else {
				kept = append(kept, p)
			}
		}
		c.pending = kept
	} else {
		settled = []*pending{target}
		c.pending = append(c.pending[:idx], c.pending[idx+1:]...)
	}
	s.mu.Unlock()
	if command == "NACK" {
		for _, p := range settled {
			s.releaseStored(p.msg.storeID)
			s.redeliverLocked(p.msg)
		}
	} else {
		for _, p := range settled {
			s.settleStored(p.msg.storeID)
		}
	}
}

// ---- Client helpers ----

type Message struct {
	Destination  string
	Body         []byte
	ID           string // message-id header
	Ack          string // ack header: pass to Client.Ack/Nack
	Subscription string
	Headers      map[string]string
}

type Client struct {
	nc     net.Conn
	r      *bufio.Reader
	msgs   chan Message
	wmu    sync.Mutex
	subSeq int
}

// DialOptions configures DialWithOptions.
type DialOptions struct {
	Login    string
	Passcode string
	Host     string // default "sutra"
	// ClientID is sent as CONNECT client-id (durable subscriptions
	// are keyed by it).
	ClientID string
}

func Dial(addr string) (*Client, error) {
	return DialWithOptions(addr, DialOptions{})
}

// DialWithOptions connects with login/passcode when set.
func DialWithOptions(addr string, o DialOptions) (*Client, error) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(nc)
	host := o.Host
	if host == "" {
		host = "sutra"
	}
	headers := map[string]string{"accept-version": "1.2", "host": host}
	if o.Login != "" {
		headers["login"] = o.Login
		headers["passcode"] = o.Passcode
	}
	if o.ClientID != "" {
		headers["client-id"] = o.ClientID
	}
	if err := writeFrame(nc, Frame{Command: "CONNECT", Headers: headers}); err != nil {
		nc.Close()
		return nil, err
	}
	f, err := readFrame(r)
	if err != nil || f.Command != "CONNECTED" {
		nc.Close()
		return nil, fmt.Errorf("stomp: CONNECT failed %v %v", f.Command, err)
	}
	cl := &Client{nc: nc, r: r, msgs: make(chan Message, 64)}
	go func() {
		for {
			f, err := readFrame(r)
			if err != nil {
				return
			}
			if f.Command == "MESSAGE" {
				cl.msgs <- Message{
					Destination: f.Headers["destination"], Body: f.Body,
					ID: f.Headers["message-id"], Ack: f.Headers["ack"],
					Subscription: f.Headers["subscription"], Headers: f.Headers,
				}
			}
		}
	}()
	return cl, nil
}

func (cl *Client) write(f Frame) error {
	cl.wmu.Lock()
	defer cl.wmu.Unlock()
	return writeFrame(cl.nc, f)
}

func (cl *Client) Send(dest string, body []byte) error {
	return cl.write(Frame{Command: "SEND", Headers: map[string]string{"destination": dest}, Body: body})
}

func (cl *Client) Subscribe(dest string) (<-chan Message, error) {
	return cl.SubscribeAck(dest, "auto")
}

// SubscribeAck subscribes with ack mode "auto", "client" or
// "client-individual". Each call uses a fresh subscription id; all
// subscriptions share the returned channel.
func (cl *Client) SubscribeAck(dest, mode string) (<-chan Message, error) {
	cl.wmu.Lock()
	cl.subSeq++
	id := "sub-" + strconv.Itoa(cl.subSeq)
	cl.wmu.Unlock()
	err := cl.write(Frame{Command: "SUBSCRIBE", Headers: map[string]string{"id": id, "destination": dest, "ack": mode}})
	return cl.msgs, err
}

// SubscribeDurable registers/reattaches a durable topic
// subscription (see package docs); the Client must have been
// dialed with a stable DialOptions.ClientID for replay across
// reconnects.
func (cl *Client) SubscribeDurable(dest, durableName string) (<-chan Message, error) {
	return cl.SubscribeDurableAck(dest, durableName, "auto")
}

func (cl *Client) SubscribeDurableAck(dest, durableName, mode string) (<-chan Message, error) {
	cl.wmu.Lock()
	cl.subSeq++
	id := "sub-" + strconv.Itoa(cl.subSeq)
	cl.wmu.Unlock()
	err := cl.write(Frame{Command: "SUBSCRIBE", Headers: map[string]string{
		"id": id, "destination": dest, "ack": mode,
		"durable-subscription-name": durableName,
	}})
	return cl.msgs, err
}

func (cl *Client) Ack(ackID string) error {
	return cl.write(Frame{Command: "ACK", Headers: map[string]string{"id": ackID}})
}

func (cl *Client) Nack(ackID string) error {
	return cl.write(Frame{Command: "NACK", Headers: map[string]string{"id": ackID}})
}

func (cl *Client) Close() error {
	cl.write(Frame{Command: "DISCONNECT", Headers: map[string]string{}})
	return cl.nc.Close()
}
