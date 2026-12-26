package fix

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Clone returns a deep copy of the message fields.
func (m *Message) Clone() *Message {
	return &Message{Fields: append([]Field(nil), m.Fields...)}
}

// Set replaces the first field with tag, or appends it if absent.
func (m *Message) Set(tag int, value string) {
	for i := range m.Fields {
		if m.Fields[i].Tag == tag {
			m.Fields[i].Value = value
			return
		}
	}
	m.Fields = append(m.Fields, Field{tag, value})
}

// insertAfter inserts tag=value right after the first afterTag field
// (or appends). Used for PossDupFlag/OrigSendingTime placement.
func (m *Message) insertAfter(afterTag, tag int, value string) {
	for i, f := range m.Fields {
		if f.Tag == afterTag {
			m.Fields = append(m.Fields, Field{})
			copy(m.Fields[i+2:], m.Fields[i+1:])
			m.Fields[i+1] = Field{tag, value}
			return
		}
	}
	m.Fields = append(m.Fields, Field{tag, value})
}

// Session message builders (client side / tests).

// BuildResendRequest builds 35=2 with BeginSeqNo (7) / EndSeqNo (16);
// end 0 means "all subsequent".
func BuildResendRequest(sender, target string, seq, begin, end int) ([]byte, error) {
	return Build("2", sender, target, seq,
		Field{7, strconv.Itoa(begin)}, Field{16, strconv.Itoa(end)})
}

// BuildSequenceReset builds 35=4 with NewSeqNo (36); gapFill sets
// GapFillFlag (123=Y), otherwise it is a hard reset (123=N).
func BuildSequenceReset(sender, target string, seq, newSeq int, gapFill bool) ([]byte, error) {
	flag := "N"
	if gapFill {
		flag = "Y"
	}
	return Build("4", sender, target, seq,
		Field{123, flag}, Field{36, strconv.Itoa(newSeq)})
}

// BuildTestRequest builds 35=1 with TestReqID (112).
func BuildTestRequest(sender, target string, seq int, id string) ([]byte, error) {
	return Build("1", sender, target, seq, Field{112, id})
}

// BuildHeartbeat builds 35=0, echoing TestReqID when id is non-empty.
func BuildHeartbeat(sender, target string, seq int, testReqID string) ([]byte, error) {
	if testReqID == "" {
		return Build("0", sender, target, seq)
	}
	return Build("0", sender, target, seq, Field{112, testReqID})
}

// BuildLogout builds 35=5 with optional Text (58).
func BuildLogout(sender, target string, seq int, text string) ([]byte, error) {
	if text == "" {
		return Build("5", sender, target, seq)
	}
	return Build("5", sender, target, seq, Field{58, text})
}

// MessageStore is a thread-safe in-memory store of outbound messages
// by MsgSeqNum, used to serve ResendRequests. Capacity <= 0 means
// unbounded; when full, the lowest sequence numbers are evicted
// (evicted ranges are later gap-filled, per FIX session rules).
type MessageStore struct {
	mu       sync.RWMutex
	capacity int
	msgs     map[int][]byte
	lastPut  time.Time
}

// NewMessageStore returns a store holding at most capacity messages.
func NewMessageStore(capacity int) *MessageStore {
	return &MessageStore{capacity: capacity, msgs: map[int][]byte{}}
}

// Put stores raw under seq (copied).
func (s *MessageStore) Put(seq int, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.msgs[seq] = append([]byte(nil), raw...)
	s.lastPut = time.Now()
	for s.capacity > 0 && len(s.msgs) > s.capacity {
		lowest := -1
		for k := range s.msgs {
			if lowest < 0 || k < lowest {
				lowest = k
			}
		}
		delete(s.msgs, lowest)
	}
}

// Get returns the stored message for seq.
func (s *MessageStore) Get(seq int) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok := s.msgs[seq]
	return append([]byte(nil), raw...), ok
}

// Len returns the number of stored messages.
func (s *MessageStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.msgs)
}

// Highest returns the highest stored sequence number, or 0.
func (s *MessageStore) Highest() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hi := 0
	for k := range s.msgs {
		if k > hi {
			hi = k
		}
	}
	return hi
}

// Clear drops all stored messages (ResetSeqNumFlag logon).
func (s *MessageStore) Clear() {
	s.mu.Lock()
	s.msgs = map[int][]byte{}
	s.lastPut = time.Time{}
	s.mu.Unlock()
}

// LastWrite returns when the store was last Put to (zero if empty
// since creation/Clear); used by the daily-reset schedule.
func (s *MessageStore) LastWrite() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastPut
}

// adminTypes are gap-filled rather than resent (FIX session rules).
var adminTypes = map[string]bool{
	"0": true, "1": true, "2": true, "3": true,
	"4": true, "5": true, "A": true,
}

// resendResponses builds the reply sequence for a ResendRequest:
// application messages are resent with PossDupFlag (43=Y),
// OrigSendingTime (122, the original 52) and a fresh SendingTime;
// runs of administrative or missing messages collapse into one
// SequenceReset-GapFill (34=run start, 36=run end+1, 123=Y).
// end 0 means up to the highest stored sequence.
func resendResponses(store storeIface, sender, target string, begin, end int) ([][]byte, error) {
	if begin < 1 {
		return nil, fmt.Errorf("fix: BeginSeqNo %d < 1: %w", begin, kernel.ErrMalformed)
	}
	if end == 0 {
		end = store.Highest()
	}
	if end < begin {
		return nil, fmt.Errorf("fix: EndSeqNo %d < BeginSeqNo %d: %w", end, begin, kernel.ErrMalformed)
	}
	var out [][]byte
	gapStart := -1
	flushGap := func(upto int) error {
		if gapStart < 0 {
			return nil
		}
		raw, err := BuildSequenceReset(sender, target, gapStart, upto, true)
		if err != nil {
			return err
		}
		out = append(out, raw)
		gapStart = -1
		return nil
	}
	for seq := begin; seq <= end; seq++ {
		raw, ok := store.Get(seq)
		var m *Message
		if ok {
			var err error
			m, err = Parse(raw)
			if err != nil {
				ok = false
			}
		}
		if !ok || adminTypes[m.MsgType()] {
			if gapStart < 0 {
				gapStart = seq
			}
			continue
		}
		if err := flushGap(seq); err != nil {
			return nil, err
		}
		resent := m.Clone()
		origSending := resent.Get(52)
		resent.insertAfter(34, 43, "Y")
		if origSending != "" {
			resent.insertAfter(43, 122, origSending)
		}
		resent.Set(52, time.Now().UTC().Format("20060102-15:04:05"))
		encoded, err := Encode(resent.Fields)
		if err != nil {
			return nil, err
		}
		out = append(out, encoded)
	}
	if err := flushGap(end + 1); err != nil {
		return nil, err
	}
	return out, nil
}

// Options tunes ServeWithOptions. Zero values preserve Serve behaviour.
type Options struct {
	// Store, if set, is the outbound message store for every
	// connection (share it to inspect/resend across reconnects;
	// sequence numbers are then the caller's responsibility).
	// Default: a fresh 10000-message store per connection.
	Store *MessageStore
	// FileStore, if set, takes precedence over Store: outbound
	// messages are appended to its file and ResendRequests are
	// served from disk, surviving restarts (see store.go).
	FileStore *FileMessageStore
	// Schedule, if set, enables the daily sequence-reset subset:
	// passing the reset time mid-session initiates Logout and
	// clears the store; a Logon whose store predates the latest
	// scheduled reset is treated as ResetSeqNumFlag (141=Y echoed).
	Schedule *SessionSchedule
	now      func() time.Time // test clock; nil = time.Now
	// HeartbeatInterval overrides the Logon HeartBtInt (108, seconds).
	// Useful for tests; 0 means use the logon value.
	HeartbeatInterval time.Duration
	// TestRequestGrace is the extra silence tolerated after the
	// heartbeat interval before sending a TestRequest, and again
	// before Logout. Default: the heartbeat interval itself.
	TestRequestGrace time.Duration
	// LogoutTimeout bounds waiting for the peer's Logout reply after
	// we initiate logout. Default 2s.
	LogoutTimeout time.Duration
	// OnGapResendRequest: on an inbound sequence gap, send a
	// ResendRequest and wait for the resend instead of the default
	// session Reject + skip-ahead.
	OnGapResendRequest bool
}

// ServeWithOptions is Serve with session options.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, opts)
		}
	}()
	return ln, nil
}

type inbound struct {
	raw []byte
	m   *Message
	err error
}

func serveConn(c net.Conn, h kernel.Handler, opts Options) {
	defer c.Close()
	var store storeIface
	switch {
	case opts.FileStore != nil:
		store = opts.FileStore
	case opts.Store != nil:
		store = opts.Store
	default:
		store = NewMessageStore(10000)
	}
	nowFn := opts.now
	if nowFn == nil {
		nowFn = time.Now
	}
	scheduleChecked := nowFn()
	logoutTimeout := opts.LogoutTimeout
	if logoutTimeout <= 0 {
		logoutTimeout = 2 * time.Second
	}
	done := make(chan struct{})
	defer close(done)
	inCh := make(chan inbound, 16)
	go func() {
		r := bufio.NewReader(c)
		for {
			raw, err := readMessage(r)
			var m *Message
			if err == nil {
				m, err = Parse(raw)
			}
			select {
			case inCh <- inbound{raw: raw, m: m, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	outSeq := 1
	expectedIn := -1
	orderSeq := 0
	replySender, replyTarget := "SUTRA", ""
	loggedOn := false
	var hbInterval time.Duration
	lastIn := time.Now()
	lastOut := time.Now()
	var testPendingSince time.Time
	testCounter := 0
	gapRequestedFor := -1
	loggingOut := false
	var logoutDeadline time.Time

	sendRaw := func(raw []byte, seq int, storeIt bool) bool {
		if storeIt {
			store.Put(seq, raw)
		}
		lastOut = time.Now()
		_, err := c.Write(raw)
		return err == nil
	}
	send := func(msgType string, extra ...Field) bool {
		raw, err := Build(msgType, replySender, replyTarget, outSeq, extra...)
		if err != nil {
			return false
		}
		seq := outSeq
		outSeq++
		return sendRaw(raw, seq, true)
	}
	initiateLogout := func(text string) bool {
		if !send("5", Field{58, text}) {
			return false
		}
		loggingOut = true
		logoutDeadline = time.Now().Add(logoutTimeout)
		return true
	}

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			now := time.Now()
			if loggedOn && !loggingOut && opts.Schedule != nil &&
				opts.Schedule.DueSince(scheduleChecked, nowFn()) {
				// Daily reset time passed mid-session: log out and
				// clear; sequences restart at 1 on the next Logon.
				if !initiateLogout("session schedule: daily sequence reset") {
					return
				}
				store.Clear()
				outSeq = 1
				scheduleChecked = nowFn()
				continue
			}
			scheduleChecked = nowFn()
			if loggingOut {
				if now.After(logoutDeadline) {
					return
				}
				continue
			}
			if !loggedOn || hbInterval <= 0 {
				continue
			}
			grace := opts.TestRequestGrace
			if grace <= 0 {
				grace = hbInterval
			}
			if now.Sub(lastOut) >= hbInterval {
				if !send("0") {
					return
				}
			}
			switch {
			case testPendingSince.IsZero() && now.Sub(lastIn) > hbInterval+grace:
				testCounter++
				if !send("1", Field{112, fmt.Sprintf("TEST-%d", testCounter)}) {
					return
				}
				testPendingSince = now
			case !testPendingSince.IsZero() && now.Sub(testPendingSince) > hbInterval+grace:
				if !initiateLogout("heartbeat timeout: no response to TestRequest") {
					return
				}
			}
		case in := <-inCh:
			if in.err != nil {
				return // malformed framing/checksum or EOF: drop, never hang
			}
			m, raw := in.m, in.raw
			lastIn = time.Now()
			testPendingSince = time.Time{}
			if m.Get(56) != "" {
				replySender = m.Get(56)
			}
			replyTarget = m.Get(49)
			seq, _ := strconv.Atoi(m.Get(34))
			if expectedIn == -1 {
				expectedIn = seq
			}
			// SequenceReset: 36=NewSeqNo moves the expectation forward
			// (gap fill or hard reset); never backwards.
			if m.MsgType() == "4" {
				newSeq, err := strconv.Atoi(m.Get(36))
				if err != nil || newSeq <= expectedIn {
					if !send("3", Field{45, strconv.Itoa(seq)},
						Field{58, fmt.Sprintf("NewSeqNo %q not greater than expected %d", m.Get(36), expectedIn)},
						Field{372, "4"}, Field{373, "5"}) {
						return
					}
					continue
				}
				expectedIn = newSeq
				gapRequestedFor = -1
				continue
			}
			if seq > expectedIn {
				if opts.OnGapResendRequest {
					if gapRequestedFor != expectedIn {
						gapRequestedFor = expectedIn
						if !send("2", Field{7, strconv.Itoa(expectedIn)}, Field{16, "0"}) {
							return
						}
					}
					continue // wait for the resend; do not process out of order
				}
				if !send("3", Field{45, strconv.Itoa(seq)},
					Field{58, fmt.Sprintf("sequence gap: expected %d got %d", expectedIn, seq)},
					Field{373, "5"}) {
					return
				}
				expectedIn = seq + 1
				continue
			}
			if seq < expectedIn {
				if m.Get(43) == "Y" {
					continue // PossDup resend of an already-processed message
				}
				if !initiateLogout(fmt.Sprintf("MsgSeqNum too low: expected %d got %d", expectedIn, seq)) {
					return
				}
				continue
			}
			expectedIn++
			gapRequestedFor = -1

			switch m.MsgType() {
			case "A": // Logon -> Logon ack
				reset := m.Get(141) == "Y" // ResetSeqNumFlag
				if !reset && opts.Schedule != nil {
					// Store written before the latest scheduled
					// reset: a new session day — reset anyway.
					if lw, ok := store.(lastWriter); ok &&
						opts.Schedule.DueSince(lw.LastWrite(), nowFn()) {
						reset = true
					}
				}
				if reset {
					outSeq = 1
					store.Clear()
				}
				hb := m.Get(108)
				if hb == "" {
					hb = "30"
				}
				if secs, err := strconv.Atoi(hb); err == nil && secs > 0 {
					hbInterval = time.Duration(secs) * time.Second
				}
				if opts.HeartbeatInterval > 0 {
					hbInterval = opts.HeartbeatInterval
				}
				loggedOn = true
				lastIn = time.Now()
				lastOut = time.Now()
				ack := []Field{{98, "0"}, {108, hb}}
				if reset {
					ack = append(ack, Field{141, "Y"})
				}
				if !send("A", ack...) {
					return
				}
			case "0": // Heartbeat -> Heartbeat (subset echo)
				if !send("0") {
					return
				}
			case "1": // TestRequest -> Heartbeat with TestReqID
				if !send("0", Field{112, m.Get(112)}) {
					return
				}
			case "2": // ResendRequest -> resend / gap-fill from the store
				begin, _ := strconv.Atoi(m.Get(7))
				end, _ := strconv.Atoi(m.Get(16))
				responses, err := resendResponses(store, replySender, replyTarget, begin, end)
				if err != nil {
					if !send("3", Field{45, strconv.Itoa(seq)},
						Field{58, err.Error()}, Field{372, "2"}, Field{373, "5"}) {
						return
					}
					continue
				}
				for _, resp := range responses {
					// Resent/gap-fill messages reuse old sequence
					// numbers: do not store them or advance outSeq.
					if !sendRaw(resp, 0, false) {
						return
					}
				}
			case "5": // Logout handshake
				if loggingOut {
					return // peer acknowledged our logout
				}
				send("5")
				return
			case "D": // NewOrderSingle -> handler -> ExecutionReport
				orderSeq++
				var reply *kernel.Reply
				var err error
				if h != nil {
					reply, err = h.Handle(context.Background(), &kernel.Interaction{
						Protocol: "fix", Kind: kernel.KindTransaction,
						Operation: "document.submit", Target: m.Get(55),
						Principal: m.Get(49),
						Metadata: map[string]string{
							"cl_ord_id": m.Get(11), "symbol": m.Get(55),
							"side": m.Get(54), "order_qty": m.Get(38), "price": m.Get(44),
						},
						Args: []string{m.Get(11), m.Get(55), m.Get(54), m.Get(38)},
						Body: raw,
					})
				}
				if err != nil {
					if !send("8", Field{37, "NONE"}, Field{11, m.Get(11)},
						Field{17, strconv.Itoa(orderSeq)},
						Field{150, "8"}, Field{39, "8"},
						Field{55, m.Get(55)}, Field{54, m.Get(54)},
						Field{58, err.Error()}) {
						return
					}
					continue
				}
				orderID := fmt.Sprintf("ORD-%d", orderSeq)
				if reply != nil && reply.Metadata["order_id"] != "" {
					orderID = reply.Metadata["order_id"]
				}
				if !send("8", Field{37, orderID}, Field{11, m.Get(11)},
					Field{17, strconv.Itoa(orderSeq)},
					Field{150, "0"}, Field{39, "0"},
					Field{55, m.Get(55)}, Field{54, m.Get(54)},
					Field{38, m.Get(38)}, Field{14, "0"}, Field{151, m.Get(38)}) {
					return
				}
			default:
				if !send("3", Field{45, strconv.Itoa(seq)},
					Field{58, "unsupported MsgType " + m.MsgType()},
					Field{372, m.MsgType()}, Field{373, "11"}) {
					return
				}
			}
		}
	}
}
