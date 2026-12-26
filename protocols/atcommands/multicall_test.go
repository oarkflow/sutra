package atcommands

import "testing"

func TestCLCCParseGenerate(t *testing.T) {
	lines := []string{
		`+CLCC: 1,0,0,0,0,"+15551234567",145,"Alice",0`,
		`+CLCC: 2,1,5,0,0,"+15559876543",145`,
		`+CLCC: 3,1,1,0,1`,
		"OK",
	}
	entries, err := ParseCLCCResponse(lines)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries %d", len(entries))
	}
	e := entries[0]
	if e.Index != 1 || !e.Outgoing || e.State != CLCCActive ||
		e.Number != "+15551234567" || e.NumberType != 145 ||
		e.Alpha != "Alice" || e.CLIValidity != 0 {
		t.Fatalf("entry %+v", e)
	}
	if entries[1].Outgoing || entries[1].State != CLCCWaiting {
		t.Fatalf("waiting entry %+v", entries[1])
	}
	if entries[2].State != CLCCHeld || !entries[2].Multiparty ||
		entries[2].Number != "" {
		t.Fatalf("held entry %+v", entries[2])
	}
	// Generate -> parse round trip.
	for _, e := range entries {
		back, err := ParseCLCCLine(e.String())
		if err != nil {
			t.Fatalf("reparse %q: %v", e.String(), err)
		}
		if back.Index != e.Index || back.State != e.State ||
			back.Number != e.Number || back.Outgoing != e.Outgoing ||
			back.Multiparty != e.Multiparty {
			t.Fatalf("round trip %+v -> %q -> %+v", e, e.String(), back)
		}
	}
	for _, bad := range []string{"+CLCC: 1,0", "+CLCC: x,0,0,0,0", "RING"} {
		if _, err := ParseCLCCLine(bad); err == nil {
			t.Fatalf("bad CLCC %q accepted", bad)
		}
	}
	for code, want := range map[string]string{
		"0": "AT+CHLD=0", "1": "AT+CHLD=1", "2": "AT+CHLD=2",
		"3": "AT+CHLD=3", "12": "AT+CHLD=12", "21": "AT+CHLD=21",
	} {
		got, err := CHLDCommand(code)
		if err != nil || got != want {
			t.Fatalf("CHLD %q = %q err=%v", code, got, err)
		}
	}
	if _, err := CHLDCommand("9"); err == nil {
		t.Fatal("bad CHLD code accepted")
	}
}

func TestMultiCallTrackerHoldSwap(t *testing.T) {
	tr := &MultiCallTracker{}
	idx := tr.Dialing("+15551111111")
	tr.HandleLine("CONNECT")
	if active, ok := tr.Active(); !ok || active.Index != idx ||
		active.Number != "+15551111111" {
		t.Fatalf("active %+v ok=%v", active, ok)
	}
	// Call waiting arrives.
	tr.HandleLine(`+CCWA: "+15552222222",145`)
	calls := tr.Calls()
	if len(calls) != 2 || calls[1].State != CLCCWaiting ||
		calls[1].Number != "+15552222222" {
		t.Fatalf("calls %+v", calls)
	}
	// Swap: waiting becomes active, previous held.
	if !tr.HoldSwap() {
		t.Fatal("swap failed")
	}
	calls = tr.Calls()
	if calls[0].State != CLCCHeld || calls[1].State != CLCCActive {
		t.Fatalf("after swap %+v", calls)
	}
	// Swap back.
	tr.HoldSwap()
	calls = tr.Calls()
	if calls[0].State != CLCCActive || calls[1].State != CLCCHeld {
		t.Fatalf("after swap back %+v", calls)
	}
	// Release held (CHLD=0).
	if n := tr.ReleaseHeld(); n != 1 || len(tr.Calls()) != 1 {
		t.Fatalf("release held n=%d calls=%+v", n, tr.Calls())
	}
	// Dial a second call while active: first is held.
	idx2 := tr.Dialing("+15553333333")
	calls = tr.Calls()
	if len(calls) != 2 || calls[0].State != CLCCHeld ||
		calls[1].Index != idx2 || calls[1].State != CLCCDialing {
		t.Fatalf("second dial %+v", calls)
	}
	tr.HandleLine("CONNECT")
	// Release active, accept held (CHLD=1).
	if !tr.ReleaseActiveAcceptHeld() {
		t.Fatal("release-active failed")
	}
	calls = tr.Calls()
	if len(calls) != 1 || calls[0].Number != "+15551111111" ||
		calls[0].State != CLCCActive {
		t.Fatalf("after CHLD=1 %+v", calls)
	}
	// NO CARRIER ends the active call.
	tr.HandleLine("NO CARRIER")
	if len(tr.Calls()) != 0 {
		t.Fatalf("calls after hangup %+v", tr.Calls())
	}
	// Incoming call ringing then answered via CONNECT.
	tr.HandleLine("RING")
	tr.HandleLine(`+CLIP: "+15554444444",145`)
	calls = tr.Calls()
	if len(calls) != 1 || calls[0].State != CLCCIncoming ||
		calls[0].Number != "+15554444444" || calls[0].Rings != 1 {
		t.Fatalf("incoming %+v", calls)
	}
	tr.HandleLine("CONNECT")
	if active, ok := tr.Active(); !ok || active.Outgoing {
		t.Fatalf("answered incoming %+v ok=%v", active, ok)
	}
}

func TestMultiCallApplyCLCC(t *testing.T) {
	tr := &MultiCallTracker{}
	tr.Dialing("+15550000000")
	entries, err := ParseCLCCResponse([]string{
		`+CLCC: 1,0,1,0,0,"+15551111111",145`,
		`+CLCC: 2,1,0,0,0,"+15552222222",145`,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr.ApplyCLCC(entries)
	calls := tr.Calls()
	if len(calls) != 2 || calls[0].State != CLCCHeld ||
		calls[1].State != CLCCActive || calls[1].StartedAt.IsZero() {
		t.Fatalf("reconciled %+v", calls)
	}
	// Empty listing clears everything.
	tr.ApplyCLCC(nil)
	if len(tr.Calls()) != 0 {
		t.Fatalf("calls after empty CLCC %+v", tr.Calls())
	}
	// Tracker renders back to CLCC entries.
	tr.Dialing("+15551111111")
	tr.HandleLine("CONNECT")
	rendered := tr.CLCCEntries()
	if len(rendered) != 1 || rendered[0].State != CLCCActive ||
		rendered[0].Number != "+15551111111" {
		t.Fatalf("rendered %+v", rendered)
	}
	if _, err := ParseCLCCLine(rendered[0].String()); err != nil {
		t.Fatal(err)
	}
}
