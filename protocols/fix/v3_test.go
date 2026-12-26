package fix

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestFileMessageStoreReloadAndResendFromDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.log")
	s, err := OpenFileMessageStore(path, FileStoreOptions{Sync: true})
	if err != nil {
		t.Fatal(err)
	}
	for seq := 1; seq <= 3; seq++ {
		raw, _ := Build("8", "BROKER", "CLIENT", seq, Field{11, "O" + string(rune('0'+seq))})
		if err := s.PutErr(seq, raw); err != nil {
			t.Fatal(err)
		}
	}
	// Supersede seq 2 (append-only: last record wins).
	raw2, _ := Build("8", "BROKER", "CLIENT", 2, Field{11, "O2b"})
	s.Put(2, raw2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Simulate a torn tail from a crash mid-append.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.Write([]byte{0, 0, 0, 9, 0, 0}) // partial header
	f.Close()

	s2, err := OpenFileMessageStore(path, FileStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.Len() != 3 || s2.Highest() != 3 {
		t.Fatalf("reloaded len/highest = %d/%d", s2.Len(), s2.Highest())
	}
	got, ok := s2.Get(2)
	if !ok {
		t.Fatal("seq 2 missing after reload")
	}
	m, err := Parse(got)
	if err != nil || m.Get(11) != "O2b" {
		t.Fatalf("seq2 = %v %v", m, err)
	}
	// Resend served from the reloaded file store.
	resps, err := resendResponses(s2, "BROKER", "CLIENT", 1, 0)
	if err != nil || len(resps) != 3 {
		t.Fatalf("resendResponses = %d, %v", len(resps), err)
	}
	rm, _ := Parse(resps[1])
	if rm.Get(43) != "Y" || rm.Get(11) != "O2b" {
		t.Fatalf("resent = %+v", rm.Fields)
	}
	// Compact keeps index, shrinks file; Clear truncates.
	before, _ := os.Stat(path)
	if err := s2.Compact(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(path)
	if after.Size() >= before.Size() {
		t.Fatalf("compact size %d -> %d", before.Size(), after.Size())
	}
	if _, ok := s2.Get(3); !ok {
		t.Fatal("seq3 lost in compact")
	}
	s2.Clear()
	if s2.Len() != 0 {
		t.Fatal("clear did not empty")
	}
	if st, _ := os.Stat(path); st.Size() != 0 {
		t.Fatalf("clear file size = %d", st.Size())
	}
}

func TestFileStoreServerResendAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "srv.log")
	fs, err := OpenFileMessageStore(path, FileStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{FileStore: fs})
	if err != nil {
		t.Fatal(err)
	}
	f := dialFix(t, ln.Addr().String())
	logon(t, f, 1)
	order, _ := Build("D", "CLIENT", "BROKER", 2, Field{11, "O1"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "10"})
	if m := f.exchange(order); m.MsgType() != "8" {
		t.Fatalf("exec = %+v", m.Fields)
	}
	ln.Close()
	f.c.Close()
	fs.Close()

	// "Restart": reopen store, new server, resend from disk.
	fs2, err := OpenFileMessageStore(path, FileStoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fs2.Close()
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{FileStore: fs2})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	f2 := dialFix(t, ln2.Addr().String())
	logon(t, f2, 1) // ack stored at seq 1 (supersedes old logon ack)
	rr, _ := BuildResendRequest("CLIENT", "BROKER", 2, 2, 2)
	f2.send(rr)
	m := f2.recv()
	if m.MsgType() != "8" || m.Get(11) != "O1" || m.Get(43) != "Y" {
		t.Fatalf("resent after restart = %+v", m.Fields)
	}
}

func TestSessionScheduleTimes(t *testing.T) {
	loc := time.UTC
	sched := &SessionSchedule{ResetHour: 17, ResetMinute: 0, Location: loc}
	if err := sched.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 18, 30, 0, 0, loc)
	if got := sched.LastReset(now); !got.Equal(time.Date(2026, 12, 25, 17, 0, 0, 0, loc)) {
		t.Fatalf("LastReset = %v", got)
	}
	if got := sched.NextReset(now); !got.Equal(time.Date(2026, 12, 26, 17, 0, 0, 0, loc)) {
		t.Fatalf("NextReset = %v", got)
	}
	morning := time.Date(2026, 12, 25, 9, 0, 0, 0, loc)
	if got := sched.LastReset(morning); !got.Equal(time.Date(2026, 12, 24, 17, 0, 0, 0, loc)) {
		t.Fatalf("LastReset morning = %v", got)
	}
	if !sched.DueSince(time.Date(2026, 12, 25, 16, 0, 0, 0, loc), now) {
		t.Fatal("DueSince should be true across 17:00")
	}
	if sched.DueSince(time.Date(2026, 12, 25, 17, 30, 0, 0, loc), now) {
		t.Fatal("DueSince should be false after reset")
	}
	if err := (&SessionSchedule{ResetHour: 24}).Validate(); err == nil {
		t.Fatal("hour 24 accepted")
	}
}

func TestScheduleResetOnLogonAndMidSessionLogout(t *testing.T) {
	loc := time.UTC
	sched := &SessionSchedule{ResetHour: 17, ResetMinute: 0, Location: loc}
	// Clock starts before reset, store has yesterday's messages.
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 25, 16, 59, 0, 0, loc).Unix())
	nowFn := func() time.Time { return time.Unix(clock.Load(), 0).In(loc) }
	store := NewMessageStore(100)
	old, _ := Build("8", "BROKER", "CLIENT", 7, Field{11, "OLD"})
	store.Put(7, old)
	store.lastPut = time.Date(2026, 12, 24, 20, 0, 0, 0, loc) // before latest reset (24th 17:00? no: 25th 16:59 -> last reset 24th 17:00; 24th 20:00 is after) -- adjust below
	store.lastPut = time.Date(2026, 12, 24, 16, 0, 0, 0, loc) // before 24th 17:00 reset

	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		Store: store, Schedule: sched, now: nowFn,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := dialFix(t, ln.Addr().String())
	ack := logon(t, f, 1)
	if ack.Get(141) != "Y" || ack.Get(34) != "1" {
		t.Fatalf("schedule-reset logon ack = %+v", ack.Fields)
	}
	if store.Len() != 1 { // only the ack; OLD cleared
		t.Fatalf("store len after reset = %d", store.Len())
	}
	// Advance clock past 17:00: server initiates Logout for daily reset.
	clock.Store(time.Date(2026, 12, 25, 17, 0, 1, 0, loc).Unix())
	m := f.recv()
	if m.MsgType() != "5" {
		t.Fatalf("expected schedule Logout, got %+v", m.Fields)
	}
	// Acknowledge logout.
	lo, _ := BuildLogout("CLIENT", "BROKER", 2, "")
	f.send(lo)
}
