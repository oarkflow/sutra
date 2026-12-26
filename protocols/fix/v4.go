package fix

// v0.4.0 additions: a weekly/holiday session calendar and a FIXP
// (FIX Performance Session Layer) subset over TCP with SOFH framing.
//
// Calendar: weekday open/close windows plus holiday dates, with
// next-open/next-close computation. This complements SessionSchedule
// (daily sequence-reset time, store.go); it does not by itself start
// or stop the tag=value session server — callers gate Logon/Logout on
// IsOpen/NextOpen/NextClose.
//
// FIXP subset: Establish/EstablishmentAck (with EstablishmentReject),
// Sequence (heartbeat / next-seq announcement), RetransmitRequest /
// Retransmission replay of stored outbound application messages,
// FinishedSending/FinishedReceiving, and Terminate. Framing is the
// standard 6-byte SOFH: Message_Length uint32 big-endian including
// the header, Encoding_Type uint16 big-endian (0xEB50 = SBE 1.0
// little-endian for session messages, 0xF000 = FIX tag=value for
// application messages, whose sequence numbers are implicit).
// Session messages carry an SBE message header (blockLength,
// templateId, schemaId 2748, version 0; little-endian) followed by a
// fixed little-endian block and, for Establish, length-prefixed
// credentials. Honest limits: no Negotiate phase, no credentials
// cryptography (an optional validator callback only), template IDs
// and field layout are this subset's assignment following FIXP
// semantics — not byte-identical to any venue's SBE schema (CME/B3
// assign their own), no multicast/idempotent flows, no
// NotApplied/Applied, keep-alive is a Sequence heartbeat only (no
// lapsed-interval enforcement beyond read deadlines the caller sets).

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// --- weekly / holiday calendar ---------------------------------------

// DayWindow is one open window on a weekday, local wall clock.
// If Close is at or before Open the window closes on the following
// calendar day (Close == Open therefore means a 24-hour window).
type DayWindow struct {
	OpenHour, OpenMinute   int
	CloseHour, CloseMinute int
}

func (w DayWindow) validate() error {
	for _, v := range []struct {
		name string
		h, m int
	}{{"open", w.OpenHour, w.OpenMinute}, {"close", w.CloseHour, w.CloseMinute}} {
		if v.h < 0 || v.h > 23 || v.m < 0 || v.m > 59 {
			return fmt.Errorf("fix: bad calendar window %s %02d:%02d: %w", v.name, v.h, v.m, kernel.ErrMalformed)
		}
	}
	return nil
}

// bounds returns the concrete [start,end) of w on the given local day.
func (w DayWindow) bounds(day time.Time, loc *time.Location) (time.Time, time.Time) {
	d := day.In(loc)
	start := time.Date(d.Year(), d.Month(), d.Day(), w.OpenHour, w.OpenMinute, 0, 0, loc)
	end := time.Date(d.Year(), d.Month(), d.Day(), w.CloseHour, w.CloseMinute, 0, 0, loc)
	if !end.After(start) {
		end = end.AddDate(0, 0, 1)
	}
	return start, end
}

// WeeklyCalendar is a session calendar: open windows per weekday and
// holiday dates ("2006-01-02" in Location) on which no window starts.
// A window that started the previous (non-holiday) day and runs past
// midnight stays open into a holiday; a holiday suppresses only
// windows starting that day.
type WeeklyCalendar struct {
	Location *time.Location // nil = time.Local
	Windows  map[time.Weekday][]DayWindow
	Holidays map[string]bool
}

func (c *WeeklyCalendar) location() *time.Location {
	if c != nil && c.Location != nil {
		return c.Location
	}
	return time.Local
}

// Validate reports malformed windows or holiday keys.
func (c *WeeklyCalendar) Validate() error {
	if c == nil {
		return fmt.Errorf("fix: nil calendar: %w", kernel.ErrMalformed)
	}
	for wd, ws := range c.Windows {
		if wd < time.Sunday || wd > time.Saturday {
			return fmt.Errorf("fix: bad weekday %d: %w", int(wd), kernel.ErrMalformed)
		}
		for _, w := range ws {
			if err := w.validate(); err != nil {
				return err
			}
		}
	}
	for h := range c.Holidays {
		if _, err := time.ParseInLocation("2006-01-02", h, c.location()); err != nil {
			return fmt.Errorf("fix: bad holiday date %q: %w", h, kernel.ErrMalformed)
		}
	}
	return nil
}

// IsHoliday reports whether the local date of t is a holiday.
func (c *WeeklyCalendar) IsHoliday(t time.Time) bool {
	return c.Holidays[t.In(c.location()).Format("2006-01-02")]
}

// IsTradingDay reports whether any window starts on t's local date.
func (c *WeeklyCalendar) IsTradingDay(t time.Time) bool {
	d := t.In(c.location())
	return !c.IsHoliday(d) && len(c.Windows[d.Weekday()]) > 0
}

// windowsStartingOn returns concrete windows starting on local day d.
func (c *WeeklyCalendar) windowsStartingOn(d time.Time) [][2]time.Time {
	loc := c.location()
	d = d.In(loc)
	if c.IsHoliday(d) {
		return nil
	}
	var out [][2]time.Time
	for _, w := range c.Windows[d.Weekday()] {
		s, e := w.bounds(d, loc)
		out = append(out, [2]time.Time{s, e})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0].Before(out[j][0]) })
	return out
}

// CurrentWindow returns the [start,end) window containing t, if open.
func (c *WeeklyCalendar) CurrentWindow(t time.Time) (start, end time.Time, open bool) {
	loc := c.location()
	day := t.In(loc)
	// Yesterday's overnight windows may still be running.
	for _, off := range []int{-1, 0} {
		for _, w := range c.windowsStartingOn(day.AddDate(0, 0, off)) {
			if !t.Before(w[0]) && t.Before(w[1]) {
				return w[0], w[1], true
			}
		}
	}
	return time.Time{}, time.Time{}, false
}

// IsOpen reports whether the session is open at t.
func (c *WeeklyCalendar) IsOpen(t time.Time) bool {
	_, _, open := c.CurrentWindow(t)
	return open
}

// calendarHorizonDays bounds next-open/close searches (a calendar
// with no windows at all reports not-found instead of looping).
const calendarHorizonDays = 370

// NextOpen returns the next instant the session opens at or after t.
// If already open it returns t itself. ok=false if no window starts
// within the search horizon.
func (c *WeeklyCalendar) NextOpen(t time.Time) (time.Time, bool) {
	if c.IsOpen(t) {
		return t, true
	}
	loc := c.location()
	day := t.In(loc)
	for i := 0; i <= calendarHorizonDays; i++ {
		for _, w := range c.windowsStartingOn(day.AddDate(0, 0, i)) {
			if w[0].After(t) {
				return w[0], true
			}
		}
	}
	return time.Time{}, false
}

// NextClose returns when the current (or next) window closes: if
// open at t, the current window's end; otherwise the end of the next
// window to open. ok=false if none within the horizon.
func (c *WeeklyCalendar) NextClose(t time.Time) (time.Time, bool) {
	if _, end, open := c.CurrentWindow(t); open {
		return end, true
	}
	next, ok := c.NextOpen(t)
	if !ok {
		return time.Time{}, false
	}
	_, end, _ := c.CurrentWindow(next)
	return end, true
}

// --- FIXP ------------------------------------------------------------

// SOFH encoding types used by this subset.
const (
	SOFHEncodingSBELittleEndian = 0xEB50
	SOFHEncodingTagValue        = 0xF000
	sofhHeaderLen               = 6
	fixpSchemaID                = 2748
	fixpMaxFrame                = 16 << 20
)

// FIXP session-message template IDs (this subset's assignment; see
// the file header).
const (
	FIXPTemplateEstablish           uint16 = 1
	FIXPTemplateEstablishmentAck    uint16 = 2
	FIXPTemplateEstablishmentReject uint16 = 3
	FIXPTemplateSequence            uint16 = 4
	FIXPTemplateRetransmitRequest   uint16 = 5
	FIXPTemplateRetransmission      uint16 = 6
	FIXPTemplateFinishedSending     uint16 = 7
	FIXPTemplateFinishedReceiving   uint16 = 8
	FIXPTemplateTerminate           uint16 = 9
)

// FIXPMessage is one FIXP session message (union of the subset's
// fields; TemplateID selects which are meaningful), or, when
// Application is non-nil, one application message payload.
type FIXPMessage struct {
	TemplateID      uint16
	SessionID       uint64 // Establish/Ack/Reject
	NextSeqNo       uint64 // Establish, Ack, Sequence
	PreviousSeqNo   uint64 // Ack: sender's last sent seq (NextSeqNo-1)
	KeepAliveMillis uint32 // Establish, Ack
	FromSeqNo       uint64 // RetransmitRequest, Retransmission
	Count           uint32 // RetransmitRequest (0 = to latest), Retransmission
	LastSeqNo       uint64 // FinishedSending
	Code            byte   // Reject/Terminate reason code
	Credentials     []byte // Establish (opaque)
	Application     []byte // application payload (tag=value bytes)
}

// fixpBlockLen is the fixed-block size per template.
func fixpBlockLen(template uint16) (int, bool) {
	switch template {
	case FIXPTemplateEstablish:
		return 8 + 8 + 4, true
	case FIXPTemplateEstablishmentAck:
		return 8 + 8 + 8 + 4, true
	case FIXPTemplateEstablishmentReject:
		return 8 + 1, true
	case FIXPTemplateSequence, FIXPTemplateFinishedSending:
		return 8, true
	case FIXPTemplateRetransmitRequest, FIXPTemplateRetransmission:
		return 8 + 4, true
	case FIXPTemplateFinishedReceiving:
		return 0, true
	case FIXPTemplateTerminate:
		return 1, true
	}
	return 0, false
}

// EncodeSOFH frames payload with a 6-byte SOFH header.
func EncodeSOFH(encodingType uint16, payload []byte) []byte {
	out := make([]byte, sofhHeaderLen, sofhHeaderLen+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(sofhHeaderLen+len(payload)))
	binary.BigEndian.PutUint16(out[4:6], encodingType)
	return append(out, payload...)
}

// EncodeFIXP serialises one session message (SOFH + SBE header +
// fixed block [+ credentials varData for Establish]), or an
// application message when m.Application is non-nil.
func EncodeFIXP(m *FIXPMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("fix: nil FIXP message: %w", kernel.ErrMalformed)
	}
	if m.Application != nil {
		return EncodeSOFH(SOFHEncodingTagValue, m.Application), nil
	}
	blockLen, ok := fixpBlockLen(m.TemplateID)
	if !ok {
		return nil, fmt.Errorf("fix: unknown FIXP template %d: %w", m.TemplateID, kernel.ErrMalformed)
	}
	if len(m.Credentials) > 0xFFFF {
		return nil, fmt.Errorf("fix: FIXP credentials too large: %w", kernel.ErrTooLarge)
	}
	body := make([]byte, 8, 8+blockLen+2+len(m.Credentials))
	binary.LittleEndian.PutUint16(body[0:2], uint16(blockLen))
	binary.LittleEndian.PutUint16(body[2:4], m.TemplateID)
	binary.LittleEndian.PutUint16(body[4:6], fixpSchemaID)
	// version 0 at body[6:8]
	le := binary.LittleEndian
	switch m.TemplateID {
	case FIXPTemplateEstablish:
		body = le.AppendUint64(body, m.SessionID)
		body = le.AppendUint64(body, m.NextSeqNo)
		body = le.AppendUint32(body, m.KeepAliveMillis)
		body = le.AppendUint16(body, uint16(len(m.Credentials)))
		body = append(body, m.Credentials...)
	case FIXPTemplateEstablishmentAck:
		body = le.AppendUint64(body, m.SessionID)
		body = le.AppendUint64(body, m.NextSeqNo)
		body = le.AppendUint64(body, m.PreviousSeqNo)
		body = le.AppendUint32(body, m.KeepAliveMillis)
	case FIXPTemplateEstablishmentReject:
		body = le.AppendUint64(body, m.SessionID)
		body = append(body, m.Code)
	case FIXPTemplateSequence:
		body = le.AppendUint64(body, m.NextSeqNo)
	case FIXPTemplateFinishedSending:
		body = le.AppendUint64(body, m.LastSeqNo)
	case FIXPTemplateRetransmitRequest, FIXPTemplateRetransmission:
		body = le.AppendUint64(body, m.FromSeqNo)
		body = le.AppendUint32(body, m.Count)
	case FIXPTemplateFinishedReceiving:
	case FIXPTemplateTerminate:
		body = append(body, m.Code)
	}
	return EncodeSOFH(SOFHEncodingSBELittleEndian, body), nil
}

// DecodeFIXP parses one complete SOFH frame.
func DecodeFIXP(frame []byte) (*FIXPMessage, error) {
	if len(frame) < sofhHeaderLen {
		return nil, fmt.Errorf("fix: SOFH frame too short (%d): %w", len(frame), kernel.ErrMalformed)
	}
	n := binary.BigEndian.Uint32(frame[0:4])
	if int(n) != len(frame) {
		return nil, fmt.Errorf("fix: SOFH length %d != frame %d: %w", n, len(frame), kernel.ErrMalformed)
	}
	enc := binary.BigEndian.Uint16(frame[4:6])
	payload := frame[sofhHeaderLen:]
	if enc == SOFHEncodingTagValue {
		return &FIXPMessage{Application: append([]byte(nil), payload...)}, nil
	}
	if enc != SOFHEncodingSBELittleEndian {
		return nil, fmt.Errorf("fix: SOFH encoding type 0x%04X unsupported: %w", enc, kernel.ErrMalformed)
	}
	if len(payload) < 8 {
		return nil, fmt.Errorf("fix: FIXP message missing SBE header: %w", kernel.ErrMalformed)
	}
	le := binary.LittleEndian
	blockLen := int(le.Uint16(payload[0:2]))
	template := le.Uint16(payload[2:4])
	if schema := le.Uint16(payload[4:6]); schema != fixpSchemaID {
		return nil, fmt.Errorf("fix: FIXP schema id %d, want %d: %w", schema, fixpSchemaID, kernel.ErrMalformed)
	}
	want, ok := fixpBlockLen(template)
	if !ok {
		return nil, fmt.Errorf("fix: unknown FIXP template %d: %w", template, kernel.ErrMalformed)
	}
	if blockLen != want || len(payload) < 8+blockLen {
		return nil, fmt.Errorf("fix: FIXP template %d block %d, want %d: %w", template, blockLen, want, kernel.ErrMalformed)
	}
	b := payload[8 : 8+blockLen]
	m := &FIXPMessage{TemplateID: template}
	switch template {
	case FIXPTemplateEstablish:
		m.SessionID, m.NextSeqNo = le.Uint64(b[0:8]), le.Uint64(b[8:16])
		m.KeepAliveMillis = le.Uint32(b[16:20])
		rest := payload[8+blockLen:]
		if len(rest) < 2 || int(le.Uint16(rest[0:2])) != len(rest)-2 {
			return nil, fmt.Errorf("fix: FIXP Establish credentials length mismatch: %w", kernel.ErrMalformed)
		}
		m.Credentials = append([]byte(nil), rest[2:]...)
	case FIXPTemplateEstablishmentAck:
		m.SessionID, m.NextSeqNo, m.PreviousSeqNo = le.Uint64(b[0:8]), le.Uint64(b[8:16]), le.Uint64(b[16:24])
		m.KeepAliveMillis = le.Uint32(b[24:28])
	case FIXPTemplateEstablishmentReject:
		m.SessionID, m.Code = le.Uint64(b[0:8]), b[8]
	case FIXPTemplateSequence:
		m.NextSeqNo = le.Uint64(b[0:8])
	case FIXPTemplateFinishedSending:
		m.LastSeqNo = le.Uint64(b[0:8])
	case FIXPTemplateRetransmitRequest, FIXPTemplateRetransmission:
		m.FromSeqNo, m.Count = le.Uint64(b[0:8]), le.Uint32(b[8:12])
	case FIXPTemplateFinishedReceiving:
	case FIXPTemplateTerminate:
		m.Code = b[0]
	}
	return m, nil
}

// readSOFHFrame reads one SOFH frame from r.
func readSOFHFrame(r io.Reader) ([]byte, error) {
	var hdr [sofhHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[0:4])
	if n < sofhHeaderLen || n > fixpMaxFrame {
		return nil, fmt.Errorf("fix: SOFH length %d out of range: %w", n, kernel.ErrMalformed)
	}
	frame := make([]byte, n)
	copy(frame, hdr[:])
	if _, err := io.ReadFull(r, frame[sofhHeaderLen:]); err != nil {
		return nil, err
	}
	return frame, nil
}

func writeFIXP(w io.Writer, m *FIXPMessage) error {
	frame, err := EncodeFIXP(m)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// --- FIXP server -----------------------------------------------------

type fixpSession struct {
	id uint64

	mu       sync.Mutex
	conn     net.Conn // current binding, nil when unbound
	outNext  uint64   // next outbound application seq (starts 1)
	inExpect uint64   // next expected inbound application seq
	stored   map[uint64][]byte
	finished bool
}

// FIXPServer is the server side of the FIXP subset. Sessions persist
// across transport bindings keyed by SessionID, so a client may
// re-Establish after a disconnect and request retransmission of
// stored outbound application messages.
type FIXPServer struct {
	// OnApplication, when set, is called for each inbound application
	// message with its implicit sequence number.
	OnApplication func(sessionID, seqNo uint64, payload []byte)
	// ValidateCredentials, when set, gates Establish; false rejects.
	ValidateCredentials func(sessionID uint64, credentials []byte) bool

	mu       sync.Mutex
	sessions map[uint64]*fixpSession
}

// NewFIXPServer returns an empty FIXP server.
func NewFIXPServer() *FIXPServer {
	return &FIXPServer{sessions: map[uint64]*fixpSession{}}
}

func (s *FIXPServer) session(id uint64) *fixpSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if !ok {
		sess = &fixpSession{id: id, outNext: 1, inExpect: 1, stored: map[uint64][]byte{}}
		s.sessions[id] = sess
	}
	return sess
}

// SendApplication assigns the next outbound sequence number to
// payload, stores it for retransmission, and writes it to the
// session's current binding (stored only, if unbound).
func (s *FIXPServer) SendApplication(sessionID uint64, payload []byte) (uint64, error) {
	sess := s.session(sessionID)
	sess.mu.Lock()
	defer sess.mu.Unlock()
	seq := sess.outNext
	sess.outNext++
	sess.stored[seq] = append([]byte(nil), payload...)
	if sess.conn != nil {
		if err := writeFIXP(sess.conn, &FIXPMessage{Application: payload}); err != nil {
			return seq, err
		}
	}
	return seq, nil
}

// ServeFIXP binds addr and serves FIXP sessions in a goroutine.
func ServeFIXP(addr string, s *FIXPServer) (net.Listener, error) {
	if s == nil {
		s = NewFIXPServer()
	}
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
			go s.serveConn(c)
		}
	}()
	return ln, nil
}

func (s *FIXPServer) serveConn(c net.Conn) {
	defer c.Close()
	frame, err := readSOFHFrame(c)
	if err != nil {
		return
	}
	est, err := DecodeFIXP(frame)
	if err != nil || est.TemplateID != FIXPTemplateEstablish {
		_ = writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateTerminate, Code: 1})
		return
	}
	if s.ValidateCredentials != nil && !s.ValidateCredentials(est.SessionID, est.Credentials) {
		_ = writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateEstablishmentReject, SessionID: est.SessionID, Code: 1})
		return
	}
	sess := s.session(est.SessionID)
	sess.mu.Lock()
	sess.conn = c
	if est.NextSeqNo > 0 {
		sess.inExpect = est.NextSeqNo
	}
	ack := &FIXPMessage{
		TemplateID: FIXPTemplateEstablishmentAck, SessionID: est.SessionID,
		NextSeqNo: sess.outNext, KeepAliveMillis: est.KeepAliveMillis,
	}
	if sess.outNext > 1 {
		ack.PreviousSeqNo = sess.outNext - 1
	}
	sess.mu.Unlock()
	if err := writeFIXP(c, ack); err != nil {
		s.unbind(sess, c)
		return
	}
	// Keep-alive Sequence heartbeat.
	stop := make(chan struct{})
	defer close(stop)
	if est.KeepAliveMillis > 0 {
		go func() {
			t := time.NewTicker(time.Duration(est.KeepAliveMillis) * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					sess.mu.Lock()
					next := sess.outNext
					sess.mu.Unlock()
					_ = writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateSequence, NextSeqNo: next})
				}
			}
		}()
	}
	defer s.unbind(sess, c)
	for {
		frame, err := readSOFHFrame(c)
		if err != nil {
			return
		}
		m, err := DecodeFIXP(frame)
		if err != nil {
			return
		}
		if m.Application != nil {
			sess.mu.Lock()
			seq := sess.inExpect
			sess.inExpect++
			sess.mu.Unlock()
			if s.OnApplication != nil {
				s.OnApplication(sess.id, seq, m.Application)
			}
			continue
		}
		switch m.TemplateID {
		case FIXPTemplateSequence:
			// A Sequence announcing a NextSeqNo beyond what we have
			// seen means a gap: ask for retransmission of the hole.
			sess.mu.Lock()
			expect := sess.inExpect
			sess.mu.Unlock()
			if m.NextSeqNo > expect {
				_ = writeFIXP(c, &FIXPMessage{
					TemplateID: FIXPTemplateRetransmitRequest,
					FromSeqNo:  expect, Count: uint32(m.NextSeqNo - expect),
				})
			}
		case FIXPTemplateRetransmitRequest:
			if err := s.retransmit(sess, c, m); err != nil {
				return
			}
		case FIXPTemplateRetransmission, FIXPTemplateFinishedReceiving:
			// Header for replayed application messages that follow
			// (counted as inbound above), or the peer's finish ack.
			continue
		case FIXPTemplateFinishedSending:
			sess.mu.Lock()
			sess.finished = true
			sess.mu.Unlock()
			_ = writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateFinishedReceiving})
			return
		case FIXPTemplateTerminate:
			return
		default:
			_ = writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateTerminate, Code: 2})
			return
		}
	}
}

func (s *FIXPServer) unbind(sess *fixpSession, c net.Conn) {
	sess.mu.Lock()
	if sess.conn == c {
		sess.conn = nil
	}
	sess.mu.Unlock()
}

// retransmit replays stored outbound messages [FromSeqNo, +Count)
// (Count 0 = through the latest), preceded by a Retransmission
// header and followed by a Sequence with the current NextSeqNo.
func (s *FIXPServer) retransmit(sess *fixpSession, c net.Conn, req *FIXPMessage) error {
	sess.mu.Lock()
	from := req.FromSeqNo
	if from < 1 {
		from = 1
	}
	end := sess.outNext // exclusive
	if req.Count > 0 && from+uint64(req.Count) < end {
		end = from + uint64(req.Count)
	}
	var payloads [][]byte
	for seq := from; seq < end; seq++ {
		if p, ok := sess.stored[seq]; ok {
			payloads = append(payloads, p)
		}
	}
	next := sess.outNext
	sess.mu.Unlock()
	if err := writeFIXP(c, &FIXPMessage{
		TemplateID: FIXPTemplateRetransmission, FromSeqNo: from, Count: uint32(len(payloads)),
	}); err != nil {
		return err
	}
	for _, p := range payloads {
		if err := writeFIXP(c, &FIXPMessage{Application: p}); err != nil {
			return err
		}
	}
	return writeFIXP(c, &FIXPMessage{TemplateID: FIXPTemplateSequence, NextSeqNo: next})
}

// --- FIXP client -----------------------------------------------------

// FIXPClient is the client side of one bound FIXP session.
type FIXPClient struct {
	conn      net.Conn
	SessionID uint64
	// Ack is the EstablishmentAck received at Dial time.
	Ack *FIXPMessage

	mu      sync.Mutex
	outNext uint64
	stored  map[uint64][]byte
}

// DialFIXP connects and performs Establish (nextSeqNo is the client's
// next outbound application sequence, normally 1 for a new session).
func DialFIXP(addr string, sessionID, nextSeqNo uint64, keepAliveMillis uint32, credentials []byte) (*FIXPClient, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	cl := &FIXPClient{conn: c, SessionID: sessionID, outNext: nextSeqNo, stored: map[uint64][]byte{}}
	if cl.outNext < 1 {
		cl.outNext = 1
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeFIXP(c, &FIXPMessage{
		TemplateID: FIXPTemplateEstablish, SessionID: sessionID,
		NextSeqNo: cl.outNext, KeepAliveMillis: keepAliveMillis, Credentials: credentials,
	}); err != nil {
		c.Close()
		return nil, err
	}
	resp, err := cl.Recv()
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	if resp.TemplateID == FIXPTemplateEstablishmentReject {
		c.Close()
		return nil, fmt.Errorf("fix: FIXP establishment rejected (code %d): %w", resp.Code, kernel.ErrMalformed)
	}
	if resp.TemplateID != FIXPTemplateEstablishmentAck {
		c.Close()
		return nil, fmt.Errorf("fix: FIXP expected EstablishmentAck, got template %d: %w", resp.TemplateID, kernel.ErrMalformed)
	}
	cl.Ack = resp
	return cl, nil
}

// SendApplication sends one application payload with the next implicit
// sequence number (stored for answering RetransmitRequests).
func (cl *FIXPClient) SendApplication(payload []byte) (uint64, error) {
	cl.mu.Lock()
	seq := cl.outNext
	cl.outNext++
	cl.stored[seq] = append([]byte(nil), payload...)
	cl.mu.Unlock()
	return seq, writeFIXP(cl.conn, &FIXPMessage{Application: payload})
}

// SendSequence announces the client's NextSeqNo (heartbeat / gap signal).
func (cl *FIXPClient) SendSequence() error {
	cl.mu.Lock()
	next := cl.outNext
	cl.mu.Unlock()
	return writeFIXP(cl.conn, &FIXPMessage{TemplateID: FIXPTemplateSequence, NextSeqNo: next})
}

// RequestRetransmit asks the server to replay outbound messages
// [fromSeqNo, fromSeqNo+count); count 0 means through the latest.
func (cl *FIXPClient) RequestRetransmit(fromSeqNo uint64, count uint32) error {
	return writeFIXP(cl.conn, &FIXPMessage{
		TemplateID: FIXPTemplateRetransmitRequest, FromSeqNo: fromSeqNo, Count: count,
	})
}

// AnswerRetransmit replays stored client messages for a server
// RetransmitRequest, preceded by Retransmission and followed by
// Sequence, mirroring the server behaviour.
func (cl *FIXPClient) AnswerRetransmit(req *FIXPMessage) error {
	cl.mu.Lock()
	from := req.FromSeqNo
	if from < 1 {
		from = 1
	}
	end := cl.outNext
	if req.Count > 0 && from+uint64(req.Count) < end {
		end = from + uint64(req.Count)
	}
	var payloads [][]byte
	for seq := from; seq < end; seq++ {
		if p, ok := cl.stored[seq]; ok {
			payloads = append(payloads, p)
		}
	}
	next := cl.outNext
	cl.mu.Unlock()
	if err := writeFIXP(cl.conn, &FIXPMessage{
		TemplateID: FIXPTemplateRetransmission, FromSeqNo: from, Count: uint32(len(payloads)),
	}); err != nil {
		return err
	}
	for _, p := range payloads {
		if err := writeFIXP(cl.conn, &FIXPMessage{Application: p}); err != nil {
			return err
		}
	}
	return writeFIXP(cl.conn, &FIXPMessage{TemplateID: FIXPTemplateSequence, NextSeqNo: next})
}

// FinishSending sends FinishedSending and waits for FinishedReceiving.
func (cl *FIXPClient) FinishSending() error {
	cl.mu.Lock()
	last := cl.outNext - 1
	cl.mu.Unlock()
	if err := writeFIXP(cl.conn, &FIXPMessage{TemplateID: FIXPTemplateFinishedSending, LastSeqNo: last}); err != nil {
		return err
	}
	for {
		m, err := cl.Recv()
		if err != nil {
			return err
		}
		if m.TemplateID == FIXPTemplateFinishedReceiving {
			return nil
		}
		// Drain heartbeats/application messages until the reply.
	}
}

// Recv reads the next FIXP session or application message.
func (cl *FIXPClient) Recv() (*FIXPMessage, error) {
	frame, err := readSOFHFrame(cl.conn)
	if err != nil {
		return nil, err
	}
	return DecodeFIXP(frame)
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (cl *FIXPClient) SetReadDeadline(t time.Time) error { return cl.conn.SetReadDeadline(t) }

// Close terminates the transport binding (the server-side session
// persists for re-establishment).
func (cl *FIXPClient) Close() error { return cl.conn.Close() }
