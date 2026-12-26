package atcommands

import (
	"math"
	"net"
	"strings"
	"testing"
	"time"
)

func TestVoiceCommandsAndCallerID(t *testing.T) {
	cmd, err := DialCommand("+9779800000000")
	if err != nil || cmd != "ATD+9779800000000;" {
		t.Fatalf("dial %q err=%v", cmd, err)
	}
	if _, err := DialCommand("call mom"); err == nil {
		t.Fatal("bad dial number accepted")
	}
	if _, err := DialCommand(""); err == nil {
		t.Fatal("empty dial number accepted")
	}
	if AnswerCommand() != "ATA" || HangupCommand() != "ATH" ||
		CallerIDCommand(true) != "AT+CLIP=1" {
		t.Fatal("command builders wrong")
	}
	caller, err := ParseCallerID(`+CLIP: "+9779800000000",145,"",0,"Sujit, K",0`)
	if err != nil || caller.Number != "+9779800000000" || caller.Type != 145 ||
		caller.Alpha != "Sujit, K" || caller.CLIValidity != 0 {
		t.Fatalf("clip %+v err=%v", caller, err)
	}
	caller, err = ParseCallerID(`+CLIP: "",128,,,,1`)
	if err != nil || caller.Number != "" || caller.CLIValidity != 1 {
		t.Fatalf("withheld clip %+v err=%v", caller, err)
	}
	if _, err := ParseCallerID("+CSQ: 20,0"); err == nil {
		t.Fatal("non-CLIP line parsed as caller ID")
	}
	for line, kind := range map[string]CallEventKind{
		"RING":               CallEventRing,
		"+CRING: VOICE":      CallEventRing,
		"CONNECT":            CallEventConnected,
		"NO CARRIER":         CallEventNoCarrier,
		"BUSY":               CallEventBusy,
		"NO ANSWER":          CallEventNoAnswer,
		"NO DIALTONE":        CallEventNoDialtone,
		"+CCWA: \"123\",129": CallEventCallWaiting,
	} {
		ev, ok := ParseCallEvent(line)
		if !ok || ev.Kind != kind {
			t.Errorf("%q -> %+v ok=%v", line, ev, ok)
		}
	}
	if ev, _ := ParseCallEvent("+CRING: VOICE"); ev.RingType != "VOICE" {
		t.Fatalf("cring type %q", ev.RingType)
	}
	if _, ok := ParseCallEvent("+CSQ: 20,0"); ok {
		t.Fatal("CSQ parsed as call event")
	}
}

func TestCallTrackerIncomingAndOutgoing(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tracker := &CallTracker{Clock: func() time.Time { return now }}
	// Incoming: RING, +CLIP, RING again, answer, hangup via NO CARRIER.
	tracker.HandleLine("RING")
	tracker.HandleLine(`+CLIP: "+9779811111111",145`)
	tracker.HandleLine("RING")
	state, number, incoming, rings := tracker.State()
	if state != CallRinging || number != "+9779811111111" || !incoming || rings != 2 {
		t.Fatalf("ringing state=%v number=%q incoming=%v rings=%d",
			state, number, incoming, rings)
	}
	tracker.Answered()
	if state, _, _, _ := tracker.State(); state != CallActive {
		t.Fatal("not active after answer")
	}
	now = now.Add(65 * time.Second)
	if d := tracker.Duration(); d != 65*time.Second {
		t.Fatalf("duration %v", d)
	}
	tracker.HandleLine("NO CARRIER")
	if state, number, _, _ := tracker.State(); state != CallIdle || number != "" {
		t.Fatal("not idle after NO CARRIER")
	}
	// Outgoing: dial, busy.
	tracker.Dialing("+9779822222222")
	if state, _, incoming, _ := tracker.State(); state != CallDialing || incoming {
		t.Fatal("not dialing")
	}
	tracker.HandleLine("BUSY")
	if state, _, _, _ := tracker.State(); state != CallIdle {
		t.Fatal("not idle after BUSY")
	}
	// Outgoing connect then local hangup.
	tracker.Dialing("+9779833333333")
	tracker.HandleLine("CONNECT")
	if state, _, _, _ := tracker.State(); state != CallActive {
		t.Fatal("not active after CONNECT")
	}
	tracker.HungUp()
	if state, _, _, _ := tracker.State(); state != CallIdle {
		t.Fatal("not idle after hangup")
	}
}

// pipeClient wires a Client to a scripted modem over net.Pipe.
func pipeClient(t *testing.T, script func(net.Conn)) *Client {
	t.Helper()
	clientEnd, modemEnd := net.Pipe()
	go script(modemEnd)
	t.Cleanup(func() { clientEnd.Close(); modemEnd.Close() })
	return NewClient(clientEnd)
}

func TestVoiceClientHelpersOverPipe(t *testing.T) {
	client := pipeClient(t, func(conn net.Conn) {
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(string(buf[:n]))
			switch {
			case strings.HasPrefix(cmd, "ATD"):
				conn.Write([]byte("\r\nOK\r\n"))
			case cmd == "ATA" || cmd == "ATH":
				conn.Write([]byte("\r\nOK\r\n"))
			default:
				conn.Write([]byte("\r\nERROR\r\n"))
			}
		}
	})
	tracker := &CallTracker{}
	resp, err := client.DialVoice("+9779800000000", tracker)
	if err != nil || !resp.OK {
		t.Fatalf("dial resp %+v err=%v", resp, err)
	}
	if state, number, _, _ := tracker.State(); state != CallDialing ||
		number != "+9779800000000" {
		t.Fatal("tracker not dialing")
	}
	if _, err := client.HangupVoice(tracker); err != nil {
		t.Fatal(err)
	}
	if state, _, _, _ := tracker.State(); state != CallIdle {
		t.Fatal("tracker not idle after hangup")
	}
}

func approx(a, b, eps float64) bool { return math.Abs(a-b) < eps }

func TestParseCGPSINFO(t *testing.T) {
	// Kathmandu-ish: 27°42.000'N = 27.7, 85°19.200'E = 85.32.
	fix, err := ParseCGPSINFO(
		"+CGPSINFO: 2742.000000,N,08519.200000,E,251226,123045.5,1400.0,10.0,90.0")
	if err != nil || !fix.Valid {
		t.Fatalf("fix %+v err=%v", fix, err)
	}
	if !approx(fix.Latitude, 27.7, 1e-9) || !approx(fix.Longitude, 85.32, 1e-9) {
		t.Fatalf("coords %f,%f", fix.Latitude, fix.Longitude)
	}
	if fix.AltitudeM != 1400 || fix.SpeedKnots != 10 ||
		!approx(fix.SpeedKmh, 18.52, 1e-9) || fix.CourseDeg != 90 {
		t.Fatalf("fix fields %+v", fix)
	}
	want := time.Date(2026, 12, 25, 12, 30, 45, 500_000_000, time.UTC)
	if !fix.Time.Equal(want) {
		t.Fatalf("time %v want %v", fix.Time, want)
	}
	// Southern/western hemispheres, empty course.
	fix, err = ParseCGPSINFO(
		"+CGPSINFO: 3352.5000,S,15112.5000,W,010126,000000.0,10.0,0.0,")
	if err != nil || fix.Latitude >= 0 || fix.Longitude >= 0 ||
		fix.CourseDeg != -1 {
		t.Fatalf("S/W fix %+v err=%v", fix, err)
	}
	// No fix: empty fields, not an error.
	fix, err = ParseCGPSINFO("+CGPSINFO: ,,,,,,,,")
	if err != nil || fix.Valid {
		t.Fatalf("no-fix %+v err=%v", fix, err)
	}
	if _, err := ParseCGPSINFO("+CGPSINFO: 2760.0000,N,08519.2000,E,,,,,"); err == nil {
		t.Fatal("minutes=60 accepted")
	}
	if _, err := ParseCGPSINFO("+QGPSLOC: 000000.0"); err == nil {
		t.Fatal("wrong prefix accepted")
	}
}

func TestParseQGPSLOC(t *testing.T) {
	fix, err := ParseQGPSLOC(
		"+QGPSLOC: 123045.0,2742.0000N,08519.2000E,0.9,1400.5,3,90.0,18.5,10.0,251226,09")
	if err != nil || !fix.Valid {
		t.Fatalf("fix %+v err=%v", fix, err)
	}
	if !approx(fix.Latitude, 27.7, 1e-9) || !approx(fix.Longitude, 85.32, 1e-9) ||
		fix.HDOP != 0.9 || fix.FixMode != 3 || fix.Satellites != 9 ||
		fix.SpeedKmh != 18.5 || fix.SpeedKnots != 10.0 || fix.CourseDeg != 90 {
		t.Fatalf("fix fields %+v", fix)
	}
	if fix.Time.Year() != 2026 || fix.Time.Hour() != 12 {
		t.Fatalf("time %v", fix.Time)
	}
	// Dispatch helper + builders.
	fix, err = ParseGNSSResponse(
		"+CGPSINFO: 2742.000000,N,08519.200000,E,251226,123045.5,1400.0,10.0,90.0")
	if err != nil || fix.Source != "CGPSINFO" {
		t.Fatalf("dispatch %+v err=%v", fix, err)
	}
	if CGPSInfoCommand() != "AT+CGPSINFO" || QGPSLocCommand() != "AT+QGPSLOC=0" ||
		CGPSEnableCommand(true) != "AT+CGPS=1" || QGPSEnableCommand(false) != "AT+QGPSEND" {
		t.Fatal("GNSS command builders wrong")
	}
	if _, err := ParseGNSSResponse("+CSQ: 20,0"); err == nil {
		t.Fatal("non-GNSS line accepted")
	}
}

func TestQueryGNSSOverPipe(t *testing.T) {
	client := pipeClient(t, func(conn net.Conn) {
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(string(buf[:n]))
			if cmd == "AT+CGPSINFO" {
				conn.Write([]byte("\r\n+CGPSINFO: 2742.000000,N,08519.200000,E," +
					"251226,123045.5,1400.0,10.0,90.0\r\nOK\r\n"))
			} else {
				conn.Write([]byte("\r\nERROR\r\n"))
			}
		}
	})
	fix, err := client.QueryGNSS(CGPSInfoCommand())
	if err != nil || !fix.Valid || !approx(fix.Latitude, 27.7, 1e-9) {
		t.Fatalf("query fix %+v err=%v", fix, err)
	}
}
