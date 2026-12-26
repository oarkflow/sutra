package rtsp

// SET_PARAMETER / GET_PARAMETER (RFC 2326 §10.8/§10.9) and
// Speed/Scale playback-rate headers on PLAY (RFC 2326 §12.35/§12.36,
// RFC 7826 §18.48/§18.49).
//
// Parameter state is per-connection (seeded from
// Options.Parameters), stored as text/parameters name: value
// pairs. Honest limits: parameters are opaque strings (no
// semantics are enforced, e.g. setting "volume" does not change
// any media, since no media is streamed), aggregate (multi-URI)
// parameter requests are not distinguished, and Speed/Scale are
// validated and echoed/stored but do not pace any stream.

import (
	"sort"
	"strconv"
	"strings"
)

// ParseParameters parses a text/parameters body: one
// "name: value" per line (CRLF or LF). Blank lines are ignored; a
// line without a colon is an error.
func ParseParameters(body []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, malformed("parameter line %q without colon", line)
		}
		out[name] = strings.TrimSpace(value)
	}
	return out, nil
}

// FormatParameters renders parameters as a text/parameters body in
// sorted name order (deterministic for tests).
func FormatParameters(params map[string]string) []byte {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	var sb strings.Builder
	for _, name := range names {
		sb.WriteString(name + ": " + params[name] + "\r\n")
	}
	return []byte(sb.String())
}

// ParseParameterNames parses a GET_PARAMETER body: one parameter
// name per line (a "name: value" line contributes just its name).
func ParseParameterNames(body []byte) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// ParseSpeedScale parses Speed and Scale header values. Empty means
// "not present" (present=false). Values must be non-zero numbers;
// Scale must additionally be positive in this subset (reverse
// playback is expressed with a negative Speed).
func ParseSpeedScale(speedHeader, scaleHeader string) (speed, scale float64, speedPresent, scalePresent bool, err error) {
	if strings.TrimSpace(speedHeader) != "" {
		v, perr := strconv.ParseFloat(strings.TrimSpace(speedHeader), 64)
		if perr != nil || v == 0 {
			return 0, 0, false, false, malformed("bad Speed header %q", speedHeader)
		}
		speed, speedPresent = v, true
	}
	if strings.TrimSpace(scaleHeader) != "" {
		v, perr := strconv.ParseFloat(strings.TrimSpace(scaleHeader), 64)
		if perr != nil || v <= 0 {
			return 0, 0, false, false, malformed("bad Scale header %q", scaleHeader)
		}
		scale, scalePresent = v, true
	}
	return speed, scale, speedPresent, scalePresent, nil
}

// FormatRate renders a Speed/Scale value compactly ("2", "0.5", "-1").
func FormatRate(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
