// Package atcommands implements Hayes/3GPP AT command line handling:
// a client that sends commands and parses OK/ERROR/+XXX responses and
// unsolicited result codes, plus a TCP test server.
//
// Honest subset: line-oriented AT over any stream (TCP here, serial in
// production via the same Client over a serial conn), SMS PDU mode
// codec (sms.go), per-prefix URC routing (urc.go), and voice call
// control + GNSS parsing (voice_gnss.go). No binary/data
// mode (+++ escape) and no vendor command semantics beyond those —
// +CSQ-style
// replies come from the handler or the small built-in defaults
// documented on Serve.
package atcommands

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: B; oracle: 3GPP TS 27.007, modem AT manuals
protocol atcommands {
  version "27.007"
  bearer tcp | serial
  security none
  framing lines
  map command -> device.command
  map unsolicited -> device.telemetry
}
`

// DefaultMaxLine bounds one AT line.
const DefaultMaxLine = 8192

// Options configures client/server limits. Zero values use defaults.
type Options struct {
	MaxLine int
}

func (o Options) maxLine() int {
	if o.MaxLine > 0 {
		return o.MaxLine
	}
	return DefaultMaxLine
}

// LineKind classifies one received line.
type LineKind int

const (
	LineEmpty LineKind = iota
	LineOK             // final: OK
	LineError          // final: ERROR, +CME ERROR:, +CMS ERROR:, NO CARRIER, BUSY, NO ANSWER
	LineInfo           // +XXX: ... information response
	LineOther          // anything else (echo, plain text, RING, ...)
)

// ClassifyLine classifies a single line (CRLF optional).
func ClassifyLine(line string) LineKind {
	s := strings.TrimSpace(line)
	switch {
	case s == "":
		return LineEmpty
	case s == "OK":
		return LineOK
	case s == "ERROR" || s == "NO CARRIER" || s == "BUSY" || s == "NO ANSWER" ||
		strings.HasPrefix(s, "+CME ERROR:") || strings.HasPrefix(s, "+CMS ERROR:"):
		return LineError
	case strings.HasPrefix(s, "+") && strings.Contains(s, ":"):
		return LineInfo
	default:
		return LineOther
	}
}

// Response is the parsed result of one AT command.
type Response struct {
	Command string
	Lines   []string // information/other lines before the final result
	Final   string   // "OK", "ERROR", "+CME ERROR: 10", ...
	OK      bool
}

// Info returns the first information line with the given prefix
// (e.g. "+CSQ:"), or "".
func (r *Response) Info(prefix string) string {
	for _, l := range r.Lines {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// Client speaks AT over a stream connection. SendCommand and
// ReadEvent must not run concurrently on one Client (a modem link is
// half-duplex); SendCommand itself is mutex-serialized.
type Client struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
	opts Options

	urcMu sync.Mutex
	urc   *URCRouter

	// UnsolicitedPrefixes lists line prefixes (e.g. "+CREG:", "RING")
	// treated as unsolicited events even mid-command: they are routed
	// to OnUnsolicited / the Events channel instead of the Response.
	UnsolicitedPrefixes []string
	// OnUnsolicited, if set, is called for each unsolicited line.
	OnUnsolicited func(line string)
	// Events, if non-nil, receives unsolicited lines (non-blocking:
	// dropped if the buffer is full and no callback is set).
	Events chan string
}

// NewClient wraps an existing connection (TCP or serial-as-net.Conn).
func NewClient(conn net.Conn) *Client {
	return &Client{conn: conn, r: bufio.NewReader(conn)}
}

// Dial connects to a TCP AT endpoint.
func Dial(addr string) (*Client, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	return NewClient(conn), nil
}

// Close closes the underlying connection.
func (c *Client) Close() error { return c.conn.Close() }

// SetDeadline sets read/write deadlines on the underlying connection.
func (c *Client) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

func (c *Client) isUnsolicited(line string) bool {
	for _, p := range c.UnsolicitedPrefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	if router := c.urcRouter(); router != nil {
		_, ok := router.Match(line)
		return ok
	}
	return false
}

func (c *Client) dispatchUnsolicited(line string) {
	if router := c.urcRouter(); router != nil {
		router.Dispatch(line)
	}
	if c.OnUnsolicited != nil {
		c.OnUnsolicited(line)
	}
	if c.Events != nil {
		select {
		case c.Events <- line:
		default:
		}
	}
}

func (c *Client) readLine() (string, error) {
	line, err := c.r.ReadString('\n')
	if len(line) > c.opts.maxLine() {
		return "", fmt.Errorf("%w: AT line too long", kernel.ErrTooLarge)
	}
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}

// SendCommand sends one AT command (CRLF appended if missing) and
// reads lines until a final result (OK/ERROR/...). Echo of the
// command itself is skipped. Unsolicited lines matching
// UnsolicitedPrefixes are dispatched, not collected.
func (c *Client) SendCommand(cmd string) (*Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmd = strings.TrimRight(cmd, "\r\n")
	if cmd == "" || strings.ContainsAny(cmd, "\r\n") {
		return nil, fmt.Errorf("%w: invalid AT command %q", kernel.ErrMalformed, cmd)
	}
	if _, err := c.conn.Write([]byte(cmd + "\r\n")); err != nil {
		return nil, err
	}
	resp := &Response{Command: cmd}
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			continue
		case trimmed == cmd: // command echo
			continue
		case c.isUnsolicited(trimmed):
			c.dispatchUnsolicited(trimmed)
		default:
			switch ClassifyLine(trimmed) {
			case LineOK:
				resp.Final, resp.OK = trimmed, true
				return resp, nil
			case LineError:
				resp.Final, resp.OK = trimmed, false
				return resp, nil
			default:
				resp.Lines = append(resp.Lines, trimmed)
			}
		}
	}
}

// ReadEvent reads one unsolicited line while idle (no command in
// flight). Lines matching a RegisterURC prefix are dispatched to
// their handler and waiting continues. Set a deadline via
// SetDeadline to bound the wait.
func (c *Client) ReadEvent() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		line, err := c.readLine()
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if router := c.urcRouter(); router != nil && router.Dispatch(trimmed) {
			continue
		}
		return trimmed, nil
	}
}

// Serve binds addr and serves AT commands over TCP in a goroutine,
// returning the listener; the caller closes it.
//
// If h is nil, built-in defaults answer: AT -> OK, AT+CSQ ->
// "+CSQ: 20,0" + OK, AT+CGMI/AT+CGMM/AT+CGMR -> a Sutra identity
// line + OK, any other AT... -> OK, non-AT lines -> ERROR.
// If h is non-nil, each command becomes Interaction{Protocol:
// "atcommands", Kind:request_reply, Operation:"device.command",
// Target:command name (e.g. "+CSQ" or "AT"), Args: parameters after
// '=' or '?', Body:raw command}. The reply Body, if any, is written
// as information line(s) followed by OK (unless it already ends with
// a final result); an empty body yields OK; a handler error yields
// ERROR. A reply Metadata["final"] overrides the final result line.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with custom limits.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(conn, h, opts)
		}
	}()
	return ln, nil
}

func commandName(cmd string) (name, params string) {
	upper := strings.ToUpper(cmd)
	if !strings.HasPrefix(upper, "AT") {
		return upper, ""
	}
	rest := cmd[2:]
	if rest == "" {
		return "AT", ""
	}
	// Name runs until '=', '?' or end; keep the leading '+' etc.
	i := strings.IndexAny(rest, "=?")
	if i < 0 {
		return strings.ToUpper(rest), ""
	}
	return strings.ToUpper(rest[:i]), rest[i:]
}

func defaultReply(cmd string) string {
	name, _ := commandName(cmd)
	switch {
	case !strings.HasPrefix(strings.ToUpper(cmd), "AT"):
		return "ERROR\r\n"
	case name == "+CSQ":
		return "+CSQ: 20,0\r\nOK\r\n"
	case name == "+CGMI":
		return "Sutra\r\nOK\r\n"
	case name == "+CGMM":
		return "Sutra AT emulator\r\nOK\r\n"
	case name == "+CGMR":
		return "1.0\r\nOK\r\n"
	default:
		return "OK\r\n"
	}
}

func serveConn(conn net.Conn, h kernel.Handler, opts Options) {
	defer conn.Close()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 512), opts.maxLine())
	for sc.Scan() {
		cmd := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if cmd == "" {
			continue
		}
		if h == nil {
			if _, err := conn.Write([]byte(defaultReply(cmd))); err != nil {
				return
			}
			continue
		}
		name, params := commandName(cmd)
		var args []string
		if params != "" {
			args = []string{params}
		}
		in := &kernel.Interaction{
			Protocol:  "atcommands",
			Kind:      kernel.KindRequestReply,
			Operation: "device.command",
			Target:    name,
			Metadata:  map[string]string{"remote": conn.RemoteAddr().String()},
			Args:      args,
			Body:      []byte(cmd),
			Deadline:  time.Now().Add(30 * time.Second),
		}
		ctx, cancel := context.WithDeadline(context.Background(), in.Deadline)
		reply, err := h.Handle(ctx, in)
		cancel()
		var out string
		switch {
		case err != nil:
			out = "ERROR\r\n"
		case reply == nil || len(reply.Body) == 0:
			out = finalLine(reply) + "\r\n"
		default:
			body := strings.TrimRight(string(reply.Body), "\r\n")
			lines := strings.Split(body, "\n")
			last := strings.TrimSpace(lines[len(lines)-1])
			if k := ClassifyLine(last); k == LineOK || k == LineError {
				out = body + "\r\n"
			} else {
				out = body + "\r\n" + finalLine(reply) + "\r\n"
			}
		}
		if _, err := conn.Write([]byte(out)); err != nil {
			return
		}
	}
}

func finalLine(reply *kernel.Reply) string {
	if reply != nil && reply.Metadata != nil && reply.Metadata["final"] != "" {
		return reply.Metadata["final"]
	}
	return "OK"
}
