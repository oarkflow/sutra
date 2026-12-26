package fix

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWeeklyCalendarWindowsHolidaysOvernight(t *testing.T) {
	loc := time.UTC
	cal := &WeeklyCalendar{
		Location: loc,
		Windows: map[time.Weekday][]DayWindow{
			time.Monday:    {{9, 30, 16, 0}},
			time.Tuesday:   {{9, 30, 16, 0}},
			time.Wednesday: {{9, 30, 16, 0}},
			time.Thursday:  {{9, 30, 16, 0}},
			time.Friday:    {{9, 30, 16, 0}, {20, 0, 2, 0}}, // evening overnight
		},
		Holidays: map[string]bool{"2026-12-25": true}, // a Friday
	}
	if err := cal.Validate(); err != nil {
		t.Fatal(err)
	}
	// 2026-12-21 is a Monday; 2026-12-25 Friday (holiday), 26 Sat, 28 Mon.
	mon := time.Date(2026, 12, 21, 10, 0, 0, 0, loc)
	if !cal.IsOpen(mon) || !cal.IsTradingDay(mon) {
		t.Fatal("Monday 10:00 should be open")
	}
	if cal.IsOpen(time.Date(2026, 12, 21, 9, 29, 0, 0, loc)) {
		t.Fatal("before open")
	}
	if cal.IsOpen(time.Date(2026, 12, 21, 16, 0, 0, 0, loc)) {
		t.Fatal("close is exclusive")
	}
	// Next open from Monday evening -> Tuesday 09:30.
	next, ok := cal.NextOpen(time.Date(2026, 12, 21, 17, 0, 0, 0, loc))
	if !ok || !next.Equal(time.Date(2026, 12, 22, 9, 30, 0, 0, loc)) {
		t.Fatalf("next open %v %v", next, ok)
	}
	// Next close while open.
	end, ok := cal.NextClose(mon)
	if !ok || !end.Equal(time.Date(2026, 12, 21, 16, 0, 0, 0, loc)) {
		t.Fatalf("next close %v %v", end, ok)
	}
	// Holiday Friday: closed all day incl. the overnight window;
	// next open skips the weekend to Monday 2026-12-28 09:30.
	fri := time.Date(2026, 12, 25, 10, 0, 0, 0, loc)
	if cal.IsOpen(fri) || !cal.IsHoliday(fri) || cal.IsTradingDay(fri) {
		t.Fatal("holiday Friday should be closed")
	}
	next, ok = cal.NextOpen(time.Date(2026, 12, 24, 17, 0, 0, 0, loc))
	if !ok || !next.Equal(time.Date(2026, 12, 28, 9, 30, 0, 0, loc)) {
		t.Fatalf("next open over holiday/weekend %v %v", next, ok)
	}
	// Overnight: Friday 2026-12-18 20:00 -> Saturday 02:00.
	if !cal.IsOpen(time.Date(2026, 12, 19, 1, 0, 0, 0, loc)) {
		t.Fatal("overnight spill into Saturday should be open")
	}
	if cal.IsOpen(time.Date(2026, 12, 19, 3, 0, 0, 0, loc)) {
		t.Fatal("after overnight close")
	}
	// Empty calendar: not found, no hang.
	empty := &WeeklyCalendar{Location: loc}
	if _, ok := empty.NextOpen(mon); ok {
		t.Fatal("empty calendar next open")
	}
	if err := (&WeeklyCalendar{Holidays: map[string]bool{"25-12-2026": true}}).Validate(); err == nil {
		t.Fatal("bad holiday key accepted")
	}
}

func TestFIXPCodecRoundTrip(t *testing.T) {
	for _, m := range []*FIXPMessage{
		{TemplateID: FIXPTemplateEstablish, SessionID: 42, NextSeqNo: 7, KeepAliveMillis: 5000, Credentials: []byte("secret")},
		{TemplateID: FIXPTemplateEstablishmentAck, SessionID: 42, NextSeqNo: 3, PreviousSeqNo: 2, KeepAliveMillis: 5000},
		{TemplateID: FIXPTemplateSequence, NextSeqNo: 9},
		{TemplateID: FIXPTemplateRetransmitRequest, FromSeqNo: 2, Count: 3},
		{TemplateID: FIXPTemplateFinishedSending, LastSeqNo: 8},
		{TemplateID: FIXPTemplateFinishedReceiving},
		{Application: []byte("8=FIX.4.4\x01...")},
	} {
		frame, err := EncodeFIXP(m)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeFIXP(frame)
		if err != nil {
			t.Fatal(err)
		}
		if got.TemplateID != m.TemplateID || got.SessionID != m.SessionID ||
			got.NextSeqNo != m.NextSeqNo || got.FromSeqNo != m.FromSeqNo ||
			got.Count != m.Count || got.LastSeqNo != m.LastSeqNo ||
			string(got.Credentials) != string(m.Credentials) ||
			string(got.Application) != string(m.Application) {
			t.Fatalf("round trip %+v != %+v", got, m)
		}
	}
	if _, err := DecodeFIXP([]byte{0, 0, 0, 99, 0xEB, 0x50}); err == nil {
		t.Fatal("bad SOFH length accepted")
	}
}

func TestFIXPSessionRetransmitAndFinish(t *testing.T) {
	srv := NewFIXPServer()
	var mu sync.Mutex
	var inbound []string
	srv.OnApplication = func(sessionID, seqNo uint64, payload []byte) {
		mu.Lock()
		inbound = append(inbound, string(payload))
		mu.Unlock()
	}
	ln, err := ServeFIXP("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cl, err := DialFIXP(ln.Addr().String(), 1001, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Ack.NextSeqNo != 1 || cl.Ack.PreviousSeqNo != 0 {
		t.Fatalf("ack %+v", cl.Ack)
	}
	if _, err := cl.SendApplication([]byte("order-1")); err != nil {
		t.Fatal(err)
	}
	// Server sends two application messages; client reads them.
	for _, p := range []string{"exec-1", "exec-2"} {
		if _, err := srv.SendApplication(1001, []byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	for _, want := range []string{"exec-1", "exec-2"} {
		m, err := cl.Recv()
		if err != nil || string(m.Application) != want {
			t.Fatalf("recv %v %+v want %s", err, m, want)
		}
	}
	// Retransmit request replays from seq 1: Retransmission, both
	// payloads, then Sequence(NextSeqNo=3).
	if err := cl.RequestRetransmit(1, 0); err != nil {
		t.Fatal(err)
	}
	m, err := cl.Recv()
	if err != nil || m.TemplateID != FIXPTemplateRetransmission || m.FromSeqNo != 1 || m.Count != 2 {
		t.Fatalf("retransmission header %v %+v", err, m)
	}
	for _, want := range []string{"exec-1", "exec-2"} {
		m, err = cl.Recv()
		if err != nil || string(m.Application) != want {
			t.Fatalf("replay %v %+v want %s", err, m, want)
		}
	}
	m, err = cl.Recv()
	if err != nil || m.TemplateID != FIXPTemplateSequence || m.NextSeqNo != 3 {
		t.Fatalf("sequence after replay %v %+v", err, m)
	}
	// Gap signal: client announces NextSeqNo far ahead; server asks
	// for the hole, client answers with stored messages.
	cl.mu.Lock()
	cl.outNext = 5 // simulate lost seqs 2..4 announcement
	cl.mu.Unlock()
	if err := cl.SendSequence(); err != nil {
		t.Fatal(err)
	}
	m, err = cl.Recv()
	if err != nil || m.TemplateID != FIXPTemplateRetransmitRequest || m.FromSeqNo != 2 || m.Count != 3 {
		t.Fatalf("gap retransmit request %v %+v", err, m)
	}
	if err := cl.AnswerRetransmit(m); err != nil {
		t.Fatal(err)
	}
	if err := cl.FinishSending(); err != nil {
		t.Fatal(err)
	}
	cl.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(inbound) != 1 || inbound[0] != "order-1" {
		t.Fatalf("inbound %v", inbound)
	}
	// Re-establish same session: ack reflects prior outbound state.
	cl2, err := DialFIXP(ln.Addr().String(), 1001, 2, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cl2.Close()
	if cl2.Ack.NextSeqNo != 3 || cl2.Ack.PreviousSeqNo != 2 {
		t.Fatalf("re-establish ack %+v", cl2.Ack)
	}
}

func TestFIXPCredentialReject(t *testing.T) {
	srv := NewFIXPServer()
	srv.ValidateCredentials = func(sessionID uint64, credentials []byte) bool {
		return string(credentials) == "good"
	}
	ln, err := ServeFIXP("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := DialFIXP(ln.Addr().String(), 7, 1, 0, []byte("bad")); err == nil ||
		!strings.Contains(err.Error(), "rejected") {
		t.Fatalf("bad credentials: %v", err)
	}
	cl, err := DialFIXP(ln.Addr().String(), 7, 1, 0, []byte("good"))
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
}
