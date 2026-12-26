// Package fix is a FIX 4.4 session subset: tag=value<SOH> framing with
// BodyLength (9) and CheckSum (10), Logon/Heartbeat/TestRequest/Logout
// session handling with heartbeat timing (TestRequest after a silent
// interval, Logout after a further grace), ResendRequest (35=2) served
// from an outbound message store with SequenceReset-GapFill (35=4,
// 123=Y) for administrative/missing ranges, inbound SequenceReset
// handling, PossDupFlag duplicate suppression, NewOrderSingle (35=D)
// dispatched to the kernel handler with an ExecutionReport (35=8) reply,
// and inbound sequence tracking (first message sets the baseline; a gap
// gets a session Reject by default, or a ResendRequest with
// Options.OnGapResendRequest).
//
// Not implemented: encryption, FIXT/FIX 5.0, full order lifecycle,
// repeating-groups validation, persistent (on-disk) message store,
// comp-id authentication/authorization, logon scheduling. The message
// store is in-memory and per-connection unless shared via Options.
// Subset only, no compliance claim.
package fix

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: B; oracle: fix-4.4-spec
protocol fix {
  version "4.4"
  bearer tcp
  security none
  framing soh_tag_value
  map logon -> session.open
  map new_order_single -> document.submit
  map heartbeat -> session.keepalive
}`

// SOH is the FIX field delimiter.
const SOH = 0x01

const sohStr = "\x01"

// Field is one tag=value pair.
type Field struct {
	Tag   int
	Value string
}

// Message is an ordered field list (excluding 8/9/10 framing fields).
type Message struct {
	Fields []Field
}

// Get returns the first value for tag, or "".
func (m *Message) Get(tag int) string {
	for _, f := range m.Fields {
		if f.Tag == tag {
			return f.Value
		}
	}
	return ""
}

// MsgType returns tag 35.
func (m *Message) MsgType() string { return m.Get(35) }

// Checksum computes the FIX checksum: sum of all bytes mod 256.
func Checksum(b []byte) int {
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	return sum % 256
}

// Encode builds a wire message from fields (which must include 35 and
// normally 49/56/34/52), computing 8=FIX.4.4, 9=BodyLength, 10=CheckSum.
func Encode(fields []Field) ([]byte, error) {
	var body strings.Builder
	hasType := false
	for _, f := range fields {
		if f.Tag <= 0 || f.Tag == 8 || f.Tag == 9 || f.Tag == 10 {
			return nil, fmt.Errorf("fix: tag %d not allowed in body: %w", f.Tag, kernel.ErrMalformed)
		}
		if strings.ContainsRune(f.Value, SOH) {
			return nil, fmt.Errorf("fix: value for tag %d contains SOH: %w", f.Tag, kernel.ErrMalformed)
		}
		if f.Tag == 35 {
			hasType = true
		}
		fmt.Fprintf(&body, "%d=%s%c", f.Tag, f.Value, SOH)
	}
	if !hasType {
		return nil, fmt.Errorf("fix: missing MsgType (35): %w", kernel.ErrMalformed)
	}
	head := fmt.Sprintf("8=FIX.4.4%c9=%d%c", SOH, body.Len(), SOH)
	msg := head + body.String()
	return []byte(fmt.Sprintf("%s10=%03d%c", msg, Checksum([]byte(msg)), SOH)), nil
}

// Parse validates framing (8, 9 body length, 10 checksum) and returns fields.
func Parse(raw []byte) (*Message, error) {
	s := string(raw)
	if !strings.HasSuffix(s, sohStr) {
		return nil, fmt.Errorf("fix: message must end with SOH: %w", kernel.ErrMalformed)
	}
	parts := strings.Split(s[:len(s)-1], sohStr)
	if len(parts) < 4 {
		return nil, fmt.Errorf("fix: too few fields: %w", kernel.ErrMalformed)
	}
	if parts[0] != "8=FIX.4.4" {
		return nil, fmt.Errorf("fix: bad BeginString %q: %w", parts[0], kernel.ErrMalformed)
	}
	if !strings.HasPrefix(parts[1], "9=") {
		return nil, fmt.Errorf("fix: missing BodyLength: %w", kernel.ErrMalformed)
	}
	declared, err := strconv.Atoi(parts[1][2:])
	if err != nil {
		return nil, fmt.Errorf("fix: bad BodyLength: %w", kernel.ErrMalformed)
	}
	last := parts[len(parts)-1]
	if len(last) != 6 || !strings.HasPrefix(last, "10=") {
		return nil, fmt.Errorf("fix: bad CheckSum field %q: %w", last, kernel.ErrMalformed)
	}
	// BodyLength counts bytes after the 9 field's SOH up to (not incl.) 10=.
	headLen := len(parts[0]) + 1 + len(parts[1]) + 1
	bodyLen := len(raw) - headLen - len(last) - 1
	if declared != bodyLen {
		return nil, fmt.Errorf("fix: BodyLength %d != actual %d: %w", declared, bodyLen, kernel.ErrMalformed)
	}
	want, err := strconv.Atoi(last[3:])
	if err != nil || want != Checksum(raw[:len(raw)-len(last)-1]) {
		return nil, fmt.Errorf("fix: checksum mismatch: %w", kernel.ErrMalformed)
	}
	m := &Message{}
	for _, p := range parts[2 : len(parts)-1] {
		eq := strings.IndexByte(p, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("fix: malformed field %q: %w", p, kernel.ErrMalformed)
		}
		tag, err := strconv.Atoi(p[:eq])
		if err != nil || tag <= 0 {
			return nil, fmt.Errorf("fix: bad tag in %q: %w", p, kernel.ErrMalformed)
		}
		m.Fields = append(m.Fields, Field{Tag: tag, Value: p[eq+1:]})
	}
	if m.MsgType() == "" {
		return nil, fmt.Errorf("fix: missing MsgType (35): %w", kernel.ErrMalformed)
	}
	return m, nil
}

// Build is a convenience constructor for client messages.
func Build(msgType, sender, target string, seq int, extra ...Field) ([]byte, error) {
	fields := []Field{
		{35, msgType}, {49, sender}, {56, target},
		{34, strconv.Itoa(seq)}, {52, time.Now().UTC().Format("20060102-15:04:05")},
	}
	return Encode(append(fields, extra...))
}

// readMessage reads one framed FIX message from a stream.
func readMessage(r *bufio.Reader) ([]byte, error) {
	// Read 8=...SOH then 9=N SOH, then N body bytes + "10=xxx" + SOH (7).
	readField := func() (string, error) {
		var sb strings.Builder
		for {
			c, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			if c == SOH {
				return sb.String(), nil
			}
			sb.WriteByte(c)
			if sb.Len() > 64 {
				return "", fmt.Errorf("fix: header field too long: %w", kernel.ErrMalformed)
			}
		}
	}
	begin, err := readField()
	if err != nil {
		return nil, err
	}
	lenField, err := readField()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(lenField, "9=") {
		return nil, fmt.Errorf("fix: missing BodyLength: %w", kernel.ErrMalformed)
	}
	n, err := strconv.Atoi(lenField[2:])
	if err != nil || n < 0 || n > 1<<20 {
		return nil, fmt.Errorf("fix: bad BodyLength %q: %w", lenField, kernel.ErrMalformed)
	}
	rest := make([]byte, n+7)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	raw := []byte(begin + sohStr + lenField + sohStr)
	return append(raw, rest...), nil
}

// Serve binds addr and serves FIX sessions in a goroutine.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}
