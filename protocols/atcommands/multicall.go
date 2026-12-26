package atcommands

// Multi-call tracking (3GPP TS 27.007): +CLCC current-call listing
// parse/generate, a tracker for several concurrent calls (active +
// held + waiting), and the +CHLD hold/swap/release subset.
//
// Honest limits: no multiparty conference state beyond marking
// calls Multiparty from +CLCC (AT+CHLD=3 join is generated but the
// tracker only flags it), call indices are modem-assigned via +CLCC
// or locally allocated for URC-driven tracking and may differ from
// the modem's until the next +CLCC reconciliation, and data/fax
// call modes are carried as numbers, not interpreted.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// CLCCState is the +CLCC call state (TS 27.007 <stat>).
type CLCCState int

const (
	CLCCActive   CLCCState = 0
	CLCCHeld     CLCCState = 1
	CLCCDialing  CLCCState = 2 // outgoing, dialing (MO)
	CLCCAlerting CLCCState = 3 // outgoing, alerting (MO)
	CLCCIncoming CLCCState = 4 // incoming, ringing (MT)
	CLCCWaiting  CLCCState = 5 // call waiting (MT)
)

func (s CLCCState) String() string {
	switch s {
	case CLCCActive:
		return "active"
	case CLCCHeld:
		return "held"
	case CLCCDialing:
		return "dialing"
	case CLCCAlerting:
		return "alerting"
	case CLCCIncoming:
		return "incoming"
	case CLCCWaiting:
		return "waiting"
	}
	return "unknown"
}

// CLCCEntry is one +CLCC line:
// +CLCC: <idx>,<dir>,<stat>,<mode>,<mpty>[,"<number>",<type>[,<alpha>[,<CLI validity>]]]
type CLCCEntry struct {
	Index       int
	Outgoing    bool // dir: 0 = MO (outgoing), 1 = MT (incoming)
	State       CLCCState
	Mode        int // 0 voice, 1 data, 2 fax, ...
	Multiparty  bool
	Number      string
	NumberType  int // TON/NPI; -1 absent
	Alpha       string
	CLIValidity int // -1 absent
}

// ParseCLCCLine parses one +CLCC information line.
func ParseCLCCLine(line string) (*CLCCEntry, error) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "+CLCC:") {
		return nil, fmt.Errorf("%w: not a +CLCC line: %q", kernel.ErrMalformed, line)
	}
	fields := splitATFields(strings.TrimSpace(s[len("+CLCC:"):]))
	if len(fields) < 5 {
		return nil, fmt.Errorf("%w: +CLCC line has %d fields, want >= 5",
			kernel.ErrMalformed, len(fields))
	}
	atoi := func(i int) (int, error) {
		n, err := strconv.Atoi(strings.TrimSpace(fields[i]))
		if err != nil {
			return 0, fmt.Errorf("%w: +CLCC field %d %q not a number",
				kernel.ErrMalformed, i, fields[i])
		}
		return n, nil
	}
	e := &CLCCEntry{NumberType: -1, CLIValidity: -1}
	var err error
	if e.Index, err = atoi(0); err != nil {
		return nil, err
	}
	dir, err := atoi(1)
	if err != nil {
		return nil, err
	}
	e.Outgoing = dir == 0
	stat, err := atoi(2)
	if err != nil {
		return nil, err
	}
	e.State = CLCCState(stat)
	if e.Mode, err = atoi(3); err != nil {
		return nil, err
	}
	mpty, err := atoi(4)
	if err != nil {
		return nil, err
	}
	e.Multiparty = mpty != 0
	if len(fields) > 5 {
		e.Number = unquoteAT(strings.TrimSpace(fields[5]))
	}
	if len(fields) > 6 && strings.TrimSpace(fields[6]) != "" {
		if e.NumberType, err = atoi(6); err != nil {
			return nil, err
		}
	}
	if len(fields) > 7 {
		e.Alpha = unquoteAT(strings.TrimSpace(fields[7]))
	}
	if len(fields) > 8 && strings.TrimSpace(fields[8]) != "" {
		if e.CLIValidity, err = atoi(8); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// String renders the entry as a +CLCC line (as a modem would).
func (e *CLCCEntry) String() string {
	dir, mpty := 1, 0
	if e.Outgoing {
		dir = 0
	}
	if e.Multiparty {
		mpty = 1
	}
	out := fmt.Sprintf("+CLCC: %d,%d,%d,%d,%d", e.Index, dir,
		int(e.State), e.Mode, mpty)
	if e.Number != "" || e.NumberType >= 0 {
		typ := e.NumberType
		if typ < 0 {
			typ = 129
		}
		out += fmt.Sprintf(",%q,%d", e.Number, typ)
		if e.Alpha != "" || e.CLIValidity >= 0 {
			out += fmt.Sprintf(",%q", e.Alpha)
			if e.CLIValidity >= 0 {
				out += fmt.Sprintf(",%d", e.CLIValidity)
			}
		}
	}
	return out
}

// ParseCLCCResponse extracts all +CLCC entries from response lines,
// ignoring other lines.
func ParseCLCCResponse(lines []string) ([]*CLCCEntry, error) {
	var out []*CLCCEntry
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "+CLCC:") {
			e, err := ParseCLCCLine(line)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// ListCallsCommand is AT+CLCC.
func ListCallsCommand() string { return "AT+CLCC" }

// Hold/swap/release commands (AT+CHLD, TS 27.007 §7.13 subset):
//
//	0    release all held / waiting-reject (UDUB)
//	1    release all active, accept held/waiting
//	1x   release call x
//	2    hold all active, accept held/waiting (swap)
//	2x   hold all except call x
//	3    join held into multiparty conference
func CHLDCommand(code string) (string, error) {
	switch code {
	case "0", "1", "2", "3":
		return "AT+CHLD=" + code, nil
	}
	if len(code) >= 2 && (code[0] == '1' || code[0] == '2') {
		if _, err := strconv.Atoi(code[1:]); err == nil {
			return "AT+CHLD=" + code, nil
		}
	}
	return "", fmt.Errorf("%w: unsupported +CHLD code %q", kernel.ErrMalformed, code)
}

// TrackedCall is one call in a MultiCallTracker.
type TrackedCall struct {
	Index      int
	Number     string
	Outgoing   bool
	State      CLCCState
	Multiparty bool
	Rings      int
	StartedAt  time.Time // when it became active (zero if never)
}

// MultiCallTracker tracks several concurrent calls. Feed it modem
// lines (HandleLine), local actions (Dialing/Answered/Held/...),
// and +CLCC listings (ApplyCLCC reconciles to modem truth). Safe
// for concurrent use.
type MultiCallTracker struct {
	Clock func() time.Time

	mu      sync.Mutex
	calls   map[int]*TrackedCall
	nextIdx int
}

func (t *MultiCallTracker) now() time.Time {
	if t.Clock != nil {
		return t.Clock()
	}
	return time.Now()
}

func (t *MultiCallTracker) allocLocked() int {
	if t.calls == nil {
		t.calls = map[int]*TrackedCall{}
	}
	for {
		t.nextIdx++
		if _, taken := t.calls[t.nextIdx]; !taken {
			return t.nextIdx
		}
	}
}

// Dialing records a new outgoing call and returns its index. Any
// currently active call is held first (as the modem does when a
// second call is dialed after hold; callers that dial without
// holding get the same bookkeeping).
func (t *MultiCallTracker) Dialing(number string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.calls {
		if c.State == CLCCActive {
			c.State = CLCCHeld
		}
	}
	idx := t.allocLocked()
	t.calls[idx] = &TrackedCall{Index: idx, Number: number,
		Outgoing: true, State: CLCCDialing}
	return idx
}

// Calls returns a snapshot sorted by index.
func (t *MultiCallTracker) Calls() []TrackedCall {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TrackedCall, 0, len(t.calls))
	for _, c := range t.calls {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// Active returns the active call, if any.
func (t *MultiCallTracker) Active() (TrackedCall, bool) {
	for _, c := range t.Calls() {
		if c.State == CLCCActive {
			return c, true
		}
	}
	return TrackedCall{}, false
}

// ApplyCLCC reconciles the tracker to a +CLCC listing (modem truth):
// calls not listed are gone, listed calls take the modem's index,
// state and number.
func (t *MultiCallTracker) ApplyCLCC(entries []*CLCCEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := map[int]*TrackedCall{}
	for _, e := range entries {
		c := &TrackedCall{Index: e.Index, Number: e.Number,
			Outgoing: e.Outgoing, State: e.State, Multiparty: e.Multiparty}
		if old, ok := t.calls[e.Index]; ok {
			c.Rings = old.Rings
			c.StartedAt = old.StartedAt
			if c.Number == "" {
				c.Number = old.Number
			}
		}
		if c.State == CLCCActive && c.StartedAt.IsZero() {
			c.StartedAt = t.now()
		}
		next[e.Index] = c
		if e.Index >= t.nextIdx {
			t.nextIdx = e.Index
		}
	}
	t.calls = next
}

// HandleLine feeds one modem line. Transitions: RING/+CLIP create
// an incoming call (or a waiting call when one is active),
// +CCWA creates a waiting call, CONNECT activates the
// dialing/incoming call, NO CARRIER/BUSY/NO ANSWER end the
// dialing/alerting/incoming call (or the active one). Returns the
// parsed event like CallTracker.HandleLine.
func (t *MultiCallTracker) HandleLine(line string) (CallEvent, bool) {
	ev, ok := ParseCallEvent(line)
	if !ok {
		return ev, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.calls == nil {
		t.calls = map[int]*TrackedCall{}
	}
	find := func(states ...CLCCState) *TrackedCall {
		var best *TrackedCall
		for _, c := range t.calls {
			for _, s := range states {
				if c.State == s && (best == nil || c.Index < best.Index) {
					best = c
				}
			}
		}
		return best
	}
	switch ev.Kind {
	case CallEventRing:
		if c := find(CLCCIncoming, CLCCWaiting); c != nil {
			c.Rings++
		} else {
			state := CLCCIncoming
			if find(CLCCActive, CLCCHeld) != nil {
				state = CLCCWaiting
			}
			idx := t.allocLocked()
			t.calls[idx] = &TrackedCall{Index: idx, State: state, Rings: 1}
		}
	case CallEventCallerID:
		c := find(CLCCIncoming, CLCCWaiting)
		if c == nil {
			state := CLCCIncoming
			if find(CLCCActive, CLCCHeld) != nil {
				state = CLCCWaiting
			}
			idx := t.allocLocked()
			c = &TrackedCall{Index: idx, State: state}
			t.calls[idx] = c
		}
		if ev.Caller != nil && ev.Caller.Number != "" {
			c.Number = ev.Caller.Number
		}
	case CallEventCallWaiting:
		idx := t.allocLocked()
		c := &TrackedCall{Index: idx, State: CLCCWaiting}
		if ev.Caller != nil {
			c.Number = ev.Caller.Number
		}
		t.calls[idx] = c
	case CallEventConnected:
		c := find(CLCCDialing, CLCCAlerting, CLCCIncoming, CLCCWaiting)
		if c == nil {
			idx := t.allocLocked()
			c = &TrackedCall{Index: idx, Outgoing: true}
			t.calls[idx] = c
		}
		for _, other := range t.calls {
			if other != c && other.State == CLCCActive {
				other.State = CLCCHeld
			}
		}
		c.State = CLCCActive
		c.StartedAt = t.now()
		if ev.Caller != nil && ev.Caller.Number != "" {
			c.Number = ev.Caller.Number
		}
	case CallEventNoCarrier, CallEventBusy, CallEventNoAnswer, CallEventNoDialtone:
		c := find(CLCCDialing, CLCCAlerting, CLCCIncoming, CLCCWaiting)
		if c == nil {
			c = find(CLCCActive)
		}
		if c != nil {
			delete(t.calls, c.Index)
		}
	}
	return ev, true
}

// HoldSwap applies AT+CHLD=2 semantics locally: active calls are
// held and one held/waiting call (lowest index) becomes active.
// Returns false when there is nothing to swap.
func (t *MultiCallTracker) HoldSwap() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	var active, next *TrackedCall
	for _, c := range t.calls {
		switch c.State {
		case CLCCActive:
			active = c
		case CLCCHeld, CLCCWaiting:
			if next == nil || c.Index < next.Index {
				next = c
			}
		}
	}
	if active == nil && next == nil {
		return false
	}
	if active != nil {
		active.State = CLCCHeld
	}
	if next != nil {
		next.State = CLCCActive
		if next.StartedAt.IsZero() {
			next.StartedAt = t.now()
		}
	}
	return true
}

// ReleaseHeld applies AT+CHLD=0: held and waiting calls are
// released. Returns how many.
func (t *MultiCallTracker) ReleaseHeld() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for idx, c := range t.calls {
		if c.State == CLCCHeld || c.State == CLCCWaiting {
			delete(t.calls, idx)
			n++
		}
	}
	return n
}

// ReleaseActiveAcceptHeld applies AT+CHLD=1: active calls are
// released and one held/waiting call becomes active.
func (t *MultiCallTracker) ReleaseActiveAcceptHeld() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	var next *TrackedCall
	changed := false
	for idx, c := range t.calls {
		switch c.State {
		case CLCCActive:
			delete(t.calls, idx)
			changed = true
		case CLCCHeld, CLCCWaiting:
			if next == nil || c.Index < next.Index {
				next = c
			}
		}
	}
	if next != nil {
		next.State = CLCCActive
		if next.StartedAt.IsZero() {
			next.StartedAt = t.now()
		}
		changed = true
	}
	return changed
}

// ReleaseCall applies AT+CHLD=1x: releases call idx.
func (t *MultiCallTracker) ReleaseCall(idx int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.calls[idx]; !ok {
		return false
	}
	delete(t.calls, idx)
	return true
}

// CLCCEntries renders the tracker state as +CLCC entries (for
// tests, simulators and the built-in server).
func (t *MultiCallTracker) CLCCEntries() []*CLCCEntry {
	var out []*CLCCEntry
	for _, c := range t.Calls() {
		out = append(out, &CLCCEntry{Index: c.Index, Outgoing: c.Outgoing,
			State: c.State, Mode: 0, Multiparty: c.Multiparty,
			Number: c.Number, NumberType: 129, CLIValidity: -1})
	}
	return out
}

// --- Client helpers ---

// ListCalls sends AT+CLCC and parses the listing; when tracker is
// non-nil it is reconciled to the listing.
func (c *Client) ListCalls(tracker *MultiCallTracker) ([]*CLCCEntry, error) {
	resp, err := c.SendCommand(ListCallsCommand())
	if err != nil {
		return nil, err
	}
	entries, err := ParseCLCCResponse(resp.Lines)
	if err != nil {
		return nil, err
	}
	if tracker != nil && resp.OK {
		tracker.ApplyCLCC(entries)
	}
	return entries, nil
}

// HoldSwap sends AT+CHLD=2 and applies it to the tracker on OK.
func (c *Client) HoldSwap(tracker *MultiCallTracker) (*Response, error) {
	cmd, _ := CHLDCommand("2")
	resp, err := c.SendCommand(cmd)
	if err == nil && resp.OK && tracker != nil {
		tracker.HoldSwap()
	}
	return resp, err
}

// ReleaseHeld sends AT+CHLD=0 and applies it to the tracker on OK.
func (c *Client) ReleaseHeld(tracker *MultiCallTracker) (*Response, error) {
	cmd, _ := CHLDCommand("0")
	resp, err := c.SendCommand(cmd)
	if err == nil && resp.OK && tracker != nil {
		tracker.ReleaseHeld()
	}
	return resp, err
}
