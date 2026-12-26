// Package sip is a SIP (RFC 3261) subset: request/response parsing (start
// line, headers incl. folding, Content-Length body such as SDP), response
// building preserving dialog headers, and a UDP server that maps INVITE to
// the canonical media.session_offer operation. Dialog state, digest
// auth and Via-branch transaction matching live in dialog.go/auth.go;
// the REGISTER registrar and presence SUBSCRIBE/NOTIFY in registrar.go.
// Honest limits: no retransmission timers (forking in fork.go), compact header
// forms are not expanded, TCP/TLS bearers are not implemented.
package sip

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 3261 examples, SIPp scenarios
protocol sip {
  version "3261"
  bearer udp
  security none
  framing header_body
  map invite -> media.session_offer
  map request -> media.request
}
`

// Message is a parsed SIP request or response. Header keys are stored in
// canonical form (e.g. "Call-Id" is stored as "Call-ID" via canon).
type Message struct {
	IsResponse bool
	Method     string // requests
	URI        string // requests
	StatusCode int    // responses
	Reason     string // responses
	Version    string // normally "SIP/2.0"
	Headers    map[string][]string
	Order      []string // canonical header names in wire order (first occurrence)
	Body       []byte
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: sip: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

var canonSpecial = map[string]string{
	"call-id": "Call-ID", "cseq": "CSeq", "www-authenticate": "WWW-Authenticate",
}

func canon(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if s, ok := canonSpecial[lower]; ok {
		return s
	}
	parts := strings.Split(lower, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

// Header returns the first value of a header (case-insensitive), or "".
func (m *Message) Header(name string) string {
	if vs := m.Headers[canon(name)]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// SetHeader replaces a header value.
func (m *Message) SetHeader(name, value string) {
	if m.Headers == nil {
		m.Headers = map[string][]string{}
	}
	c := canon(name)
	if _, ok := m.Headers[c]; !ok {
		m.Order = append(m.Order, c)
	}
	m.Headers[c] = []string{value}
}

// Parse parses one SIP message from raw bytes.
func Parse(b []byte) (*Message, error) {
	text := string(b)
	// Split head/body on blank line (CRLF or LF tolerant).
	head, body := text, ""
	if i := strings.Index(text, "\r\n\r\n"); i >= 0 {
		head, body = text[:i], text[i+4:]
	} else if i := strings.Index(text, "\n\n"); i >= 0 {
		head, body = text[:i], text[i+2:]
	} else {
		return nil, malformed("no header/body separator")
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, malformed("empty start line")
	}
	m := &Message{Headers: map[string][]string{}}
	start := strings.TrimSpace(lines[0])
	if strings.HasPrefix(start, "SIP/") {
		parts := strings.SplitN(start, " ", 3)
		if len(parts) < 2 {
			return nil, malformed("bad status line %q", start)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 699 {
			return nil, malformed("bad status code %q", parts[1])
		}
		m.IsResponse, m.Version, m.StatusCode = true, parts[0], code
		if len(parts) == 3 {
			m.Reason = parts[2]
		}
	} else {
		parts := strings.Split(start, " ")
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "SIP/") {
			return nil, malformed("bad request line %q", start)
		}
		m.Method, m.URI, m.Version = parts[0], parts[1], parts[2]
	}
	var last string
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' { // folded continuation
			if last == "" {
				return nil, malformed("folded line without header")
			}
			vs := m.Headers[last]
			vs[len(vs)-1] += " " + strings.TrimSpace(line)
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			return nil, malformed("bad header line %q", line)
		}
		name := canon(line[:i])
		value := strings.TrimSpace(line[i+1:])
		if _, ok := m.Headers[name]; !ok {
			m.Order = append(m.Order, name)
		}
		m.Headers[name] = append(m.Headers[name], value)
		last = name
	}
	if cl := m.Header("Content-Length"); cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 {
			return nil, malformed("bad Content-Length %q", cl)
		}
		if len(body) < n {
			return nil, malformed("body truncated: %d < Content-Length %d", len(body), n)
		}
		body = body[:n]
	}
	m.Body = []byte(body)
	return m, nil
}

// Encode serializes the message, recomputing Content-Length.
func (m *Message) Encode() []byte {
	var sb strings.Builder
	version := m.Version
	if version == "" {
		version = "SIP/2.0"
	}
	if m.IsResponse {
		reason := m.Reason
		if reason == "" {
			reason = ReasonPhrase(m.StatusCode)
		}
		fmt.Fprintf(&sb, "%s %d %s\r\n", version, m.StatusCode, reason)
	} else {
		fmt.Fprintf(&sb, "%s %s %s\r\n", m.Method, m.URI, version)
	}
	seen := map[string]bool{}
	write := func(name string) {
		if canon(name) == "Content-Length" || seen[canon(name)] {
			return
		}
		seen[canon(name)] = true
		for _, v := range m.Headers[canon(name)] {
			fmt.Fprintf(&sb, "%s: %s\r\n", canon(name), v)
		}
	}
	for _, name := range m.Order {
		write(name)
	}
	for name := range m.Headers { // any not in Order (map order; tests set Order via SetHeader)
		write(name)
	}
	fmt.Fprintf(&sb, "Content-Length: %d\r\n\r\n", len(m.Body))
	sb.Write(m.Body)
	return []byte(sb.String())
}

// ReasonPhrase returns the standard phrase for common codes.
func ReasonPhrase(code int) string {
	switch code {
	case 100:
		return "Trying"
	case 180:
		return "Ringing"
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 423:
		return "Interval Too Brief"
	case 481:
		return "Call/Transaction Does Not Exist"
	case 486:
		return "Busy Here"
	case 489:
		return "Bad Event"
	case 500:
		return "Server Internal Error"
	case 603:
		return "Decline"
	default:
		return "Unknown"
	}
}

// BuildResponse builds a response to req preserving Via, From, To, Call-ID
// and CSeq (adding a To tag if absent and code is not 100). body may be nil;
// if non-nil and contentType non-empty, Content-Type is set.
func BuildResponse(req *Message, code int, body []byte, contentType string) *Message {
	resp := &Message{IsResponse: true, StatusCode: code, Reason: ReasonPhrase(code),
		Version: "SIP/2.0", Headers: map[string][]string{}, Body: body}
	for _, name := range []string{"Via", "From", "To", "Call-ID", "CSeq"} {
		for _, v := range req.Headers[name] {
			if name == "To" && code != 100 && !strings.Contains(v, "tag=") {
				v += ";tag=sutra-1"
			}
			if _, ok := resp.Headers[name]; !ok {
				resp.Order = append(resp.Order, name)
			}
			resp.Headers[name] = append(resp.Headers[name], v)
		}
	}
	if len(body) > 0 && contentType != "" {
		resp.SetHeader("Content-Type", contentType)
	}
	return resp
}

// ServeUDP binds addr and serves SIP requests in a goroutine until the
// returned conn is closed. INVITE maps to media.session_offer (Kind
// MediaFlow, Body = SDP), other methods to media.<lowercase method>. A nil
// handler or nil reply yields 200 OK (echoing the SDP body for INVITE); a
// handler error yields 500; malformed datagrams get a bare 400.
func ServeUDP(addr string, h kernel.Handler) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			raw := append([]byte(nil), buf[:n]...)
			go func() {
				if out := processDatagram(raw, h); out != nil {
					_, _ = conn.WriteToUDP(out, src)
				}
			}()
		}
	}()
	return conn, nil
}

// processDatagram maps one request datagram to response bytes.
func processDatagram(raw []byte, h kernel.Handler) []byte {
	req, err := Parse(raw)
	if err != nil || req.IsResponse {
		return []byte("SIP/2.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	}
	op := "media." + strings.ToLower(req.Method)
	if req.Method == "INVITE" {
		op = "media.session_offer"
	}
	var reply *kernel.Reply
	if h != nil {
		reply, err = h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "sip", Kind: kernel.KindMediaFlow, Operation: op, Target: req.URI,
			Principal: req.Header("From"),
			Metadata: map[string]string{
				"method": req.Method, "call_id": req.Header("Call-ID"),
				"cseq": req.Header("CSeq"), "content_type": req.Header("Content-Type"),
			},
			Body: req.Body,
		})
		if err != nil {
			return BuildResponse(req, 500, nil, "").Encode()
		}
	}
	code := 200
	var body []byte
	ct := ""
	if reply != nil {
		if reply.Status != 0 {
			code = reply.Status
		}
		body = reply.Body
		ct = reply.Metadata["content_type"]
	}
	if body == nil && req.Method == "INVITE" && len(req.Body) > 0 {
		body, ct = req.Body, req.Header("Content-Type") // echo SDP offer as answer (subset)
	}
	return BuildResponse(req, code, body, ct).Encode()
}
