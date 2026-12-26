package atcommands

// Voice call control subset (3GPP TS 27.007: ATD/ATA/ATH, +CLIP
// caller ID, call-state unsolicited codes) and GNSS position parsing
// (SIMCom AT+CGPSINFO, Quectel AT+QGPSLOC).
//
// Multi-call tracking (+CLCC/+CHLD) lives in multicall.go; the
// CallTracker here remains the single-call convenience. Honest
// limits: no
// DTMF (+VTS) or audio routing, and GNSS parsers cover the two named
// response shapes (QGPSLOC mode 0 ddmm.mmmmN/S form; mode 2 decimal
// degrees is not distinguished).

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// --- Voice call commands ---

// DialCommand builds ATD<number>; for a voice call (the trailing
// semicolon selects voice; without it the modem starts a data call).
// The number may contain digits, +, *, # and pause/wait characters
// (comma, w, p).
func DialCommand(number string) (string, error) {
	number = strings.TrimSpace(number)
	if number == "" {
		return "", fmt.Errorf("%w: empty dial number", kernel.ErrMalformed)
	}
	for _, c := range number {
		if !(c >= '0' && c <= '9' || c == '+' || c == '*' || c == '#' ||
			c == ',' || c == 'w' || c == 'W' || c == 'p' || c == 'P') {
			return "", fmt.Errorf("%w: bad dial character %q", kernel.ErrMalformed, c)
		}
	}
	return "ATD" + number + ";", nil
}

// AnswerCommand is ATA (answer incoming call).
func AnswerCommand() string { return "ATA" }

// HangupCommand is ATH (hang up / reject incoming call).
func HangupCommand() string { return "ATH" }

// HangupCallCommand is AT+CHUP (hang up current call, 3GPP).
func HangupCallCommand() string { return "AT+CHUP" }

// CallerIDCommand enables/disables +CLIP unsolicited caller-ID
// presentation (AT+CLIP=1/0).
func CallerIDCommand(enable bool) string {
	if enable {
		return "AT+CLIP=1"
	}
	return "AT+CLIP=0"
}

// CallWaitingCommand enables/disables +CCWA call-waiting
// presentation (AT+CCWA=1,1 / 0,0 subset).
func CallWaitingCommand(enable bool) string {
	if enable {
		return "AT+CCWA=1,1"
	}
	return "AT+CCWA=0,0"
}

// CallerID is a parsed +CLIP / +CCWA / +COLP presentation:
// +CLIP: "<number>",<type>[,"<subaddr>",<satype>,"<alpha>",<CLI validity>]
type CallerID struct {
	Number      string
	Type        int // TON/NPI, e.g. 145 = international, 129 = unknown
	Subaddress  string
	Alpha       string // phonebook name, when present
	CLIValidity int    // 0 valid, 1 withheld, 2 unavailable; -1 absent
}

// splitATFields splits a comma-separated AT parameter list honoring
// double-quoted strings (which may contain commas).
func splitATFields(s string) []string {
	var out []string
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

func unquoteAT(s string) string {
	return strings.Trim(strings.TrimSpace(s), "\"")
}

// ParseCallerID parses a +CLIP:, +CCWA: or +COLP: line.
func ParseCallerID(line string) (*CallerID, error) {
	s := strings.TrimSpace(line)
	rest := ""
	for _, prefix := range []string{"+CLIP:", "+CCWA:", "+COLP:"} {
		if strings.HasPrefix(s, prefix) {
			rest = strings.TrimSpace(s[len(prefix):])
			break
		}
	}
	if rest == "" {
		return nil, fmt.Errorf("%w: not a caller-ID line %q", kernel.ErrMalformed, line)
	}
	fields := splitATFields(rest)
	if len(fields) < 2 {
		return nil, fmt.Errorf("%w: caller-ID line too short %q", kernel.ErrMalformed, line)
	}
	typ, err := strconv.Atoi(fields[1])
	if err != nil {
		return nil, fmt.Errorf("%w: caller-ID type %q", kernel.ErrMalformed, fields[1])
	}
	c := &CallerID{Number: unquoteAT(fields[0]), Type: typ, CLIValidity: -1}
	if len(fields) > 2 {
		c.Subaddress = unquoteAT(fields[2])
	}
	if len(fields) > 4 {
		c.Alpha = unquoteAT(fields[4])
	}
	if len(fields) > 5 {
		if v, err := strconv.Atoi(fields[5]); err == nil {
			c.CLIValidity = v
		}
	}
	return c, nil
}

// CallEventKind classifies voice-call unsolicited/final lines.
type CallEventKind int

const (
	CallEventRing        CallEventKind = iota // RING / +CRING
	CallEventCallerID                         // +CLIP
	CallEventCallWaiting                      // +CCWA
	CallEventConnected                        // CONNECT / +COLP
	CallEventNoCarrier                        // NO CARRIER
	CallEventBusy                             // BUSY
	CallEventNoAnswer                         // NO ANSWER
	CallEventNoDialtone                       // NO DIALTONE
)

// CallEvent is one parsed call-state line.
type CallEvent struct {
	Kind     CallEventKind
	Caller   *CallerID // for CallerID / CallWaiting / Connected(+COLP)
	RingType string    // +CRING type, e.g. "VOICE"
	Raw      string
}

// ParseCallEvent recognizes voice-call lines. The second result is
// false for lines that are not call events.
func ParseCallEvent(line string) (CallEvent, bool) {
	s := strings.TrimSpace(line)
	switch {
	case s == "RING":
		return CallEvent{Kind: CallEventRing, Raw: s}, true
	case strings.HasPrefix(s, "+CRING:"):
		return CallEvent{Kind: CallEventRing,
			RingType: strings.TrimSpace(s[len("+CRING:"):]), Raw: s}, true
	case strings.HasPrefix(s, "+CLIP:"):
		caller, err := ParseCallerID(s)
		if err != nil {
			return CallEvent{}, false
		}
		return CallEvent{Kind: CallEventCallerID, Caller: caller, Raw: s}, true
	case strings.HasPrefix(s, "+CCWA:"):
		caller, err := ParseCallerID(s)
		if err != nil {
			return CallEvent{}, false
		}
		return CallEvent{Kind: CallEventCallWaiting, Caller: caller, Raw: s}, true
	case strings.HasPrefix(s, "+COLP:"):
		caller, err := ParseCallerID(s)
		if err != nil {
			return CallEvent{}, false
		}
		return CallEvent{Kind: CallEventConnected, Caller: caller, Raw: s}, true
	case s == "CONNECT" || strings.HasPrefix(s, "CONNECT "):
		return CallEvent{Kind: CallEventConnected, Raw: s}, true
	case s == "NO CARRIER":
		return CallEvent{Kind: CallEventNoCarrier, Raw: s}, true
	case s == "BUSY":
		return CallEvent{Kind: CallEventBusy, Raw: s}, true
	case s == "NO ANSWER":
		return CallEvent{Kind: CallEventNoAnswer, Raw: s}, true
	case s == "NO DIALTONE":
		return CallEvent{Kind: CallEventNoDialtone, Raw: s}, true
	}
	return CallEvent{}, false
}

// CallState is the tracker's view of the (single) voice call.
type CallState int

const (
	CallIdle    CallState = iota
	CallDialing           // ATD sent, not yet connected
	CallRinging           // incoming call ringing
	CallActive            // connected
)

func (s CallState) String() string {
	switch s {
	case CallIdle:
		return "idle"
	case CallDialing:
		return "dialing"
	case CallRinging:
		return "ringing"
	case CallActive:
		return "active"
	}
	return "unknown"
}

// CallTracker is a single-call state machine fed with local actions
// (Dialing/Answered/HungUp) and modem lines (HandleLine). Safe for
// concurrent use.
type CallTracker struct {
	mu        sync.Mutex
	state     CallState
	number    string // remote number (dialed or caller ID)
	incoming  bool
	startedAt time.Time // when the call became active
	ringCount int
	// Clock supplies "now"; nil means time.Now.
	Clock func() time.Time
}

func (t *CallTracker) now() time.Time {
	if t.Clock != nil {
		return t.Clock()
	}
	return time.Now()
}

// Dialing records a local outgoing call attempt (after ATD).
func (t *CallTracker) Dialing(number string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state, t.number, t.incoming, t.ringCount = CallDialing, number, false, 0
}

// Answered records a local answer (after ATA).
func (t *CallTracker) Answered() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state == CallRinging {
		t.state = CallActive
		t.startedAt = t.now()
	}
}

// HungUp records a local hangup (after ATH/AT+CHUP).
func (t *CallTracker) HungUp() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state, t.number, t.ringCount = CallIdle, "", 0
}

// HandleLine feeds one modem line; it returns the parsed event and
// whether the line was a call event. State transitions: RING ->
// ringing (idle only), +CLIP records the caller number, CONNECT ->
// active, NO CARRIER/BUSY/NO ANSWER/NO DIALTONE -> idle.
func (t *CallTracker) HandleLine(line string) (CallEvent, bool) {
	ev, ok := ParseCallEvent(line)
	if !ok {
		return ev, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch ev.Kind {
	case CallEventRing:
		if t.state == CallIdle {
			t.state, t.incoming, t.ringCount = CallRinging, true, 1
		} else if t.state == CallRinging {
			t.ringCount++
		}
	case CallEventCallerID:
		if ev.Caller != nil && ev.Caller.Number != "" {
			t.number = ev.Caller.Number
		}
		if t.state == CallIdle {
			// +CLIP normally follows RING; tolerate it arriving first.
			t.state, t.incoming = CallRinging, true
		}
	case CallEventConnected:
		t.state = CallActive
		t.startedAt = t.now()
		if ev.Caller != nil && ev.Caller.Number != "" {
			t.number = ev.Caller.Number
		}
	case CallEventNoCarrier, CallEventBusy, CallEventNoAnswer, CallEventNoDialtone:
		t.state, t.number, t.ringCount = CallIdle, "", 0
	case CallEventCallWaiting:
		// Recognized but not tracked here (single-call tracker;
		// see MultiCallTracker in multicall.go).
	}
	return ev, true
}

// State returns the current call state, remote number, direction and
// ring count.
func (t *CallTracker) State() (state CallState, number string, incoming bool, rings int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state, t.number, t.incoming, t.ringCount
}

// Duration returns how long the call has been active (0 when not
// active).
func (t *CallTracker) Duration() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state != CallActive {
		return 0
	}
	return t.now().Sub(t.startedAt)
}

// Client helpers: send the command and update the tracker when given.
// Note ATD; typically answers OK immediately; CONNECT / NO CARRIER
// then arrive as unsolicited lines for ReadEvent/HandleLine.

// DialVoice sends ATD<number>; via the client.
func (c *Client) DialVoice(number string, tracker *CallTracker) (*Response, error) {
	cmd, err := DialCommand(number)
	if err != nil {
		return nil, err
	}
	resp, err := c.SendCommand(cmd)
	if err == nil && resp.OK && tracker != nil {
		tracker.Dialing(number)
	}
	return resp, err
}

// AnswerVoice sends ATA via the client.
func (c *Client) AnswerVoice(tracker *CallTracker) (*Response, error) {
	resp, err := c.SendCommand(AnswerCommand())
	if err == nil && resp.OK && tracker != nil {
		tracker.Answered()
	}
	return resp, err
}

// HangupVoice sends ATH via the client.
func (c *Client) HangupVoice(tracker *CallTracker) (*Response, error) {
	resp, err := c.SendCommand(HangupCommand())
	if err == nil && tracker != nil {
		tracker.HungUp()
	}
	return resp, err
}

// --- GNSS ---

// GNSSFix is a parsed position fix. Valid is false when the modem
// reported no fix (empty coordinate fields); other fields are then
// zero. Speed is reported in both knots and km/h (converted when the
// source gives only one).
type GNSSFix struct {
	Valid      bool
	Latitude   float64 // decimal degrees, +N/-S
	Longitude  float64 // decimal degrees, +E/-W
	AltitudeM  float64
	SpeedKnots float64
	SpeedKmh   float64
	CourseDeg  float64 // course over ground, degrees true; -1 when absent
	Time       time.Time
	HDOP       float64 // QGPSLOC only; 0 when absent
	FixMode    int     // QGPSLOC: 2 = 2D, 3 = 3D; 0 when absent
	Satellites int     // QGPSLOC only; -1 when absent
	Source     string  // "CGPSINFO" or "QGPSLOC"
}

const knotsToKmh = 1.852

// nmeaToDegrees converts ddmm.mmmm / dddmm.mmmm to decimal degrees.
func nmeaToDegrees(value string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%w: bad coordinate %q", kernel.ErrMalformed, value)
	}
	degrees := int(v / 100)
	minutes := v - float64(degrees*100)
	if minutes >= 60 {
		return 0, fmt.Errorf("%w: coordinate minutes %.4f >= 60", kernel.ErrMalformed, minutes)
	}
	return float64(degrees) + minutes/60, nil
}

func parseGNSSFloat(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil
}

// parseGNSSDateTime combines ddmmyy and hhmmss.s into a UTC time.
func parseGNSSDateTime(date, clock string) time.Time {
	date, clock = strings.TrimSpace(date), strings.TrimSpace(clock)
	if len(date) != 6 || len(clock) < 6 {
		return time.Time{}
	}
	day, e1 := strconv.Atoi(date[0:2])
	month, e2 := strconv.Atoi(date[2:4])
	year, e3 := strconv.Atoi(date[4:6])
	hour, e4 := strconv.Atoi(clock[0:2])
	minute, e5 := strconv.Atoi(clock[2:4])
	secFloat, e6 := strconv.ParseFloat(clock[4:], 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return time.Time{}
	}
	sec := int(secFloat)
	nanos := int((secFloat - float64(sec)) * 1e9)
	return time.Date(2000+year, time.Month(month), day, hour, minute, sec,
		nanos, time.UTC)
}

// ParseCGPSINFO parses a SIMCom +CGPSINFO response:
// +CGPSINFO: <lat>,<N/S>,<lon>,<E/W>,<date ddmmyy>,<UTC hhmmss.s>,
// <alt m>,<speed knots>,<course deg>. Empty fields mean no fix.
func ParseCGPSINFO(line string) (*GNSSFix, error) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "+CGPSINFO:") {
		return nil, fmt.Errorf("%w: not a +CGPSINFO line %q", kernel.ErrMalformed, line)
	}
	fields := splitATFields(strings.TrimSpace(s[len("+CGPSINFO:"):]))
	fix := &GNSSFix{Source: "CGPSINFO", CourseDeg: -1, Satellites: -1}
	if len(fields) < 4 || fields[0] == "" || fields[2] == "" {
		return fix, nil // no fix yet: "+CGPSINFO: ,,,,,,,,"
	}
	lat, err := nmeaToDegrees(fields[0])
	if err != nil {
		return nil, err
	}
	lon, err := nmeaToDegrees(fields[2])
	if err != nil {
		return nil, err
	}
	switch strings.ToUpper(fields[1]) {
	case "N":
	case "S":
		lat = -lat
	default:
		return nil, fmt.Errorf("%w: latitude hemisphere %q", kernel.ErrMalformed, fields[1])
	}
	switch strings.ToUpper(fields[3]) {
	case "E":
	case "W":
		lon = -lon
	default:
		return nil, fmt.Errorf("%w: longitude hemisphere %q", kernel.ErrMalformed, fields[3])
	}
	fix.Valid, fix.Latitude, fix.Longitude = true, lat, lon
	if len(fields) > 5 {
		fix.Time = parseGNSSDateTime(fields[4], fields[5])
	}
	if len(fields) > 6 {
		fix.AltitudeM, _ = parseGNSSFloat(fields[6])
	}
	if len(fields) > 7 {
		if knots, ok := parseGNSSFloat(fields[7]); ok {
			fix.SpeedKnots = knots
			fix.SpeedKmh = knots * knotsToKmh
		}
	}
	if len(fields) > 8 {
		if course, ok := parseGNSSFloat(fields[8]); ok {
			fix.CourseDeg = course
		}
	}
	return fix, nil
}

// ParseQGPSLOC parses a Quectel +QGPSLOC response (mode 0):
// +QGPSLOC: <UTC hhmmss.s>,<lat ddmm.mmmmN/S>,<lon dddmm.mmmmE/W>,
// <HDOP>,<alt m>,<fix 2/3>,<COG deg>,<spkm km/h>,<spkn knots>,
// <date ddmmyy>,<nsat>.
func ParseQGPSLOC(line string) (*GNSSFix, error) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "+QGPSLOC:") {
		return nil, fmt.Errorf("%w: not a +QGPSLOC line %q", kernel.ErrMalformed, line)
	}
	fields := splitATFields(strings.TrimSpace(s[len("+QGPSLOC:"):]))
	fix := &GNSSFix{Source: "QGPSLOC", CourseDeg: -1, Satellites: -1}
	if len(fields) < 3 || fields[1] == "" || fields[2] == "" {
		return fix, nil
	}
	parseCoord := func(field string, positive, negative byte) (float64, error) {
		if len(field) < 2 {
			return 0, fmt.Errorf("%w: bad coordinate %q", kernel.ErrMalformed, field)
		}
		hemi := field[len(field)-1]
		value, err := nmeaToDegrees(field[:len(field)-1])
		if err != nil {
			return 0, err
		}
		switch hemi {
		case positive:
			return value, nil
		case negative:
			return -value, nil
		}
		return 0, fmt.Errorf("%w: coordinate hemisphere %q", kernel.ErrMalformed, field)
	}
	lat, err := parseCoord(fields[1], 'N', 'S')
	if err != nil {
		return nil, err
	}
	lon, err := parseCoord(fields[2], 'E', 'W')
	if err != nil {
		return nil, err
	}
	fix.Valid, fix.Latitude, fix.Longitude = true, lat, lon
	if len(fields) > 3 {
		fix.HDOP, _ = parseGNSSFloat(fields[3])
	}
	if len(fields) > 4 {
		fix.AltitudeM, _ = parseGNSSFloat(fields[4])
	}
	if len(fields) > 5 {
		fix.FixMode, _ = strconv.Atoi(fields[5])
	}
	if len(fields) > 6 {
		if course, ok := parseGNSSFloat(fields[6]); ok {
			fix.CourseDeg = course
		}
	}
	if len(fields) > 7 {
		fix.SpeedKmh, _ = parseGNSSFloat(fields[7])
	}
	if len(fields) > 8 {
		fix.SpeedKnots, _ = parseGNSSFloat(fields[8])
	}
	if len(fields) > 9 {
		fix.Time = parseGNSSDateTime(fields[9], fields[0])
	}
	if len(fields) > 10 {
		if n, err := strconv.Atoi(fields[10]); err == nil {
			fix.Satellites = n
		}
	}
	return fix, nil
}

// ParseGNSSResponse dispatches on the response prefix
// (+CGPSINFO: / +QGPSLOC:).
func ParseGNSSResponse(line string) (*GNSSFix, error) {
	s := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(s, "+CGPSINFO:"):
		return ParseCGPSINFO(s)
	case strings.HasPrefix(s, "+QGPSLOC:"):
		return ParseQGPSLOC(s)
	}
	return nil, fmt.Errorf("%w: not a GNSS response %q", kernel.ErrMalformed, line)
}

// GNSS command builders (enable/query per vendor family).
func CGPSEnableCommand(enable bool) string {
	if enable {
		return "AT+CGPS=1"
	}
	return "AT+CGPS=0"
}

// CGPSInfoCommand queries SIMCom GNSS position.
func CGPSInfoCommand() string { return "AT+CGPSINFO" }

// QGPSEnableCommand enables/disables Quectel GNSS.
func QGPSEnableCommand(enable bool) string {
	if enable {
		return "AT+QGPS=1"
	}
	return "AT+QGPSEND"
}

// QGPSLocCommand queries Quectel GNSS position (mode 0 format).
func QGPSLocCommand() string { return "AT+QGPSLOC=0" }

// QueryGNSS sends a GNSS query command via the client and parses the
// matching information line from the response.
func (c *Client) QueryGNSS(command string) (*GNSSFix, error) {
	resp, err := c.SendCommand(command)
	if err != nil {
		return nil, err
	}
	for _, line := range resp.Lines {
		if fix, err := ParseGNSSResponse(line); err == nil {
			return fix, nil
		}
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: GNSS query failed: %s", kernel.ErrMalformed, resp.Final)
	}
	return nil, fmt.Errorf("%w: no GNSS position in response", kernel.ErrMalformed)
}
