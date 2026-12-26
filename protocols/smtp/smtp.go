// Package smtp implements an SMTP server subset: EHLO/HELO, MAIL FROM,
// RCPT TO, DATA, BDAT, RSET, NOOP, VRFY, HELP, QUIT, plus the ESMTP
// extensions SIZE, 8BITMIME, BINARYMIME, PIPELINING, CHUNKING (BDAT),
// SMTPUTF8, DSN (below), REQUIRETLS (RFC 8689, advertised only on a
// TLS connection), AUTH PLAIN/LOGIN, and STARTTLS (when
// Options.TLSConfig is set). Submitted mail goes to
// handler operation document.submit with Args=[from, rcpt...] and
// Body=raw message; a nil handler accepts and drops.
//
// DSN/SMTPUTF8 parameters are validated and passed to the handler in
// Interaction.Metadata: "smtp.ret", "smtp.envid", "smtp.smtputf8"
// ("true" when present), "smtp.body", and per-recipient
// "smtp.rcpt.<n>.notify" / "smtp.rcpt.<n>.orcpt" (n is the 1-based
// recipient index in Args order, i.e. Args[n]), and
// "smtp.requiretls" ("true" when present). DSN messages are
// generated and handed to Options.DSNHandler when the handler
// accepts or rejects a message whose recipients requested
// notification (see dsn.go; without a DSNHandler there is no relay
// to send them through, so none is generated). UTF-8 envelope
// addresses are accepted only when the MAIL FROM carries the
// SMTPUTF8 parameter (RFC 6531).
//
// REQUIRETLS: the MAIL FROM parameter is refused with 530 on a
// plaintext connection, and with 554 5.7.10 when Options says the
// next hop cannot do TLS (NextHopTLSUnavailable, or
// NextHopSupportsTLS returning false for a recipient, checked at
// RCPT TO). Otherwise handler acceptance is final delivery over the
// TLS connection the message arrived on.
//
// Limits: no relay policy; AUTH is accept-any unless Options.CheckAuth
// is set (documented, for tests and trusted networks only); no
// per-recipient validation beyond syntax.
package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol smtp {
  bearer tcp
  framing lines { code: u16, text }
  session { greeting -> EHLO -> MAIL -> RCPT+ -> DATA -> QUIT }
  map DATA -> document.submit(message)
  compliance { max_line: 1000, unknown_fields: reject }
}`

type Options struct {
	Hostname   string
	MaxMessage int
	// TLSConfig, when set, enables STARTTLS (advertised in EHLO).
	TLSConfig *tls.Config
	// CheckAuth verifies AUTH PLAIN/LOGIN credentials. When nil, any
	// credentials are accepted (documented accept-any).
	CheckAuth func(user, pass string) bool
	// RequireAuth rejects MAIL FROM with 530 until AUTH succeeds.
	RequireAuth bool
	// DSNHandler, when set, receives generated delivery status
	// notifications (see dsn.go) synchronously before the final
	// DATA/BDAT reply; it should not block for long. When nil, no
	// DSN is generated (this subset has no relay to send one).
	DSNHandler func(*DSN)
	// NextHopTLSUnavailable declares that onward delivery cannot
	// use TLS, so MAIL FROM with REQUIRETLS is refused 554 5.7.10.
	NextHopTLSUnavailable bool
	// NextHopSupportsTLS, when set, is consulted per recipient at
	// RCPT TO for REQUIRETLS transactions; returning false refuses
	// that recipient with 554 5.7.10.
	NextHopSupportsTLS func(rcpt string) bool
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.Hostname == "" {
		opts.Hostname = "sutra.local"
	}
	if opts.MaxMessage <= 0 {
		opts.MaxMessage = 25 << 20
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
			go handle(c, h, opts)
		}
	}()
	return ln, nil
}

type session struct {
	c       net.Conn
	r       *bufio.Reader
	w       *bufio.Writer
	h       kernel.Handler
	opts    Options
	tlsOn   bool
	greeted bool
	authed  bool
	user    string
	from    string
	haveFr  bool
	rcpts   []string
	meta    map[string]string // MAIL FROM parameters (DSN/SMTPUTF8/BODY)
	smtpUTF bool
	reqTLS  bool   // MAIL FROM carried REQUIRETLS
	bdat    []byte // assembled BDAT chunks for the current transaction
	bdatOn  bool   // at least one BDAT chunk received
	bdatBig bool   // assembled BDAT exceeded MaxMessage; discarding
}

func (s *session) reply(format string, a ...any) {
	fmt.Fprintf(s.w, format+"\r\n", a...)
	s.w.Flush()
}

func (s *session) resetTxn() {
	s.from, s.haveFr, s.rcpts = "", false, nil
	s.meta, s.smtpUTF, s.reqTLS = nil, false, false
	s.bdat, s.bdatOn, s.bdatBig = nil, false, false
}

// submit hands the assembled message to the handler (nil handler
// accepts and drops it), generating a DSN for recipients who asked
// for one (success on acceptance, failure on handler error; this
// subset has no queue, so a handler error is the final outcome).
// Metadata carries the DSN/SMTPUTF8 parameters. Returns an error
// string for a 451 reply, or "" on acceptance.
func (s *session) submit(h kernel.Handler, body []byte) string {
	if h == nil {
		s.notifyDSN(body, true, "250 OK: message accepted")
		return ""
	}
	args := append([]string{s.from}, s.rcpts...)
	var meta map[string]string
	if len(s.meta) > 0 {
		meta = make(map[string]string, len(s.meta))
		for k, v := range s.meta {
			meta[k] = v
		}
	}
	_, err := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "smtp", Kind: kernel.KindTransaction,
		Operation: "document.submit", Target: s.rcpts[0],
		Args: args, Body: body, Metadata: meta,
	})
	if err != nil {
		s.notifyDSN(body, false, "451 "+sanitize(err.Error()))
		return sanitize(err.Error())
	}
	s.notifyDSN(body, true, "250 OK: message accepted")
	return ""
}

func handle(c net.Conn, h kernel.Handler, opts Options) {
	s := &session{c: c, h: h, opts: opts,
		r: bufio.NewReader(c), w: bufio.NewWriter(c)}
	defer func() { s.c.Close() }()
	s.reply("220 %s Sutra SMTP ready", opts.Hostname)
	for {
		line, err := readLine(s.r, 4096)
		if err != nil {
			return
		}
		cmd, arg := splitCmd(line)
		switch cmd {
		case "EHLO":
			s.greeted = true
			s.resetTxn()
			var b strings.Builder
			fmt.Fprintf(&b, "250-%s greets %s\r\n", opts.Hostname, arg)
			fmt.Fprintf(&b, "250-SIZE %d\r\n", opts.MaxMessage)
			b.WriteString("250-8BITMIME\r\n250-BINARYMIME\r\n250-PIPELINING\r\n250-CHUNKING\r\n250-SMTPUTF8\r\n250-DSN\r\n")
			if opts.TLSConfig != nil && !s.tlsOn {
				b.WriteString("250-STARTTLS\r\n")
			}
			if s.tlsOn {
				// RFC 8689: REQUIRETLS must not be advertised
				// on a plaintext connection.
				b.WriteString("250-REQUIRETLS\r\n")
			}
			b.WriteString("250 AUTH PLAIN LOGIN\r\n")
			io.WriteString(s.w, b.String())
			s.w.Flush()
		case "HELO":
			s.greeted = true
			s.resetTxn()
			s.reply("250 %s", opts.Hostname)
		case "STARTTLS":
			if opts.TLSConfig == nil || s.tlsOn {
				s.reply("454 TLS not available")
				break
			}
			s.reply("220 2.0.0 Ready to start TLS")
			if !s.upgradeTLS() {
				return
			}
			// RFC 3207: discard all prior state; client must re-EHLO.
			s.greeted, s.authed, s.user = false, false, ""
			s.resetTxn()
		case "AUTH":
			if !s.doAuth(arg) {
				return
			}
		case "MAIL":
			if !s.greeted {
				s.reply("503 Send EHLO first")
				break
			}
			if opts.RequireAuth && !s.authed {
				s.reply("530 Authentication required")
				break
			}
			addr, params, ok := extractPathParams(arg, "FROM:")
			if !ok {
				s.reply("501 Syntax: MAIL FROM: <address>")
				break
			}
			meta, utf8Param, code, msg, ok := checkMailParams(params, opts.MaxMessage)
			if !ok {
				s.reply("%d %s", code, msg)
				break
			}
			if !utf8.ValidString(addr) {
				s.reply("553 Address is not valid UTF-8")
				break
			}
			if !isASCII(addr) && !utf8Param {
				s.reply("553 UTF-8 address requires SMTPUTF8 parameter")
				break
			}
			requireTLS := meta["smtp.requiretls"] == "true"
			if requireTLS && !s.tlsOn {
				s.reply("530 5.7.0 Must issue STARTTLS first")
				break
			}
			if requireTLS && opts.NextHopTLSUnavailable {
				s.reply("554 5.7.10 TLS required but next hop does not support TLS")
				break
			}
			s.resetTxn()
			s.from, s.haveFr, s.rcpts = addr, true, nil
			s.meta, s.smtpUTF, s.reqTLS = meta, utf8Param, requireTLS
			s.reply("250 OK")
		case "RCPT":
			if !s.haveFr {
				s.reply("503 Need MAIL FROM first")
				break
			}
			addr, params, ok := extractPathParams(arg, "TO:")
			if !ok {
				s.reply("501 Syntax: RCPT TO: <address>")
				break
			}
			if s.bdatOn {
				s.reply("503 RCPT TO not allowed after BDAT")
				break
			}
			notify, orcpt, code, msg, ok := checkRcptParams(params)
			if !ok {
				s.reply("%d %s", code, msg)
				break
			}
			if !utf8.ValidString(addr) {
				s.reply("553 Address is not valid UTF-8")
				break
			}
			if !isASCII(addr) && !s.smtpUTF {
				s.reply("553 UTF-8 address requires SMTPUTF8 on MAIL FROM")
				break
			}
			if s.reqTLS && opts.NextHopSupportsTLS != nil && !opts.NextHopSupportsTLS(addr) {
				s.reply("554 5.7.10 TLS required but next hop does not support TLS")
				break
			}
			s.rcpts = append(s.rcpts, addr)
			if notify != "" || orcpt != "" {
				if s.meta == nil {
					s.meta = map[string]string{}
				}
				n := len(s.rcpts) // 1-based; Args[n] is this recipient
				if notify != "" {
					s.meta[fmt.Sprintf("smtp.rcpt.%d.notify", n)] = notify
				}
				if orcpt != "" {
					s.meta[fmt.Sprintf("smtp.rcpt.%d.orcpt", n)] = orcpt
				}
			}
			s.reply("250 OK")
		case "DATA":
			if s.bdatOn {
				s.reply("503 DATA not allowed after BDAT; use BDAT LAST")
				break
			}
			if len(s.rcpts) == 0 {
				s.reply("503 Need RCPT TO first")
				break
			}
			s.reply("354 End data with <CR><LF>.<CR><LF>")
			var msg strings.Builder
			tooLarge := false
			for {
				l, err := readLine(s.r, 8192)
				if err != nil {
					return
				}
				if l == "." {
					break
				}
				l = strings.TrimPrefix(l, ".") // dot-unstuffing (one level)
				if msg.Len()+len(l)+2 > opts.MaxMessage {
					tooLarge = true
					continue
				}
				msg.WriteString(l)
				msg.WriteString("\r\n")
			}
			if tooLarge {
				s.notifyDSN(nil, false, "552 Message too large")
				s.reply("552 Message too large")
				s.resetTxn()
				break
			}
			if errMsg := s.submit(h, []byte(msg.String())); errMsg != "" {
				s.reply("451 %s", errMsg)
				s.resetTxn()
				break
			}
			s.resetTxn()
			s.reply("250 OK: message accepted")
		case "BDAT":
			if !s.doBDAT(h, arg) {
				return
			}
		case "RSET":
			s.resetTxn()
			s.reply("250 OK")
		case "NOOP":
			s.reply("250 OK")
		case "VRFY", "EXPN":
			s.reply("252 Cannot verify user")
		case "HELP":
			s.reply("214 EHLO MAIL RCPT DATA BDAT RSET NOOP AUTH STARTTLS QUIT")
		case "QUIT":
			s.reply("221 Bye")
			return
		default:
			s.reply("502 Command not implemented")
		}
	}
}

// upgradeTLS wraps the connection. Any plaintext already buffered beyond
// the STARTTLS line is discarded, per RFC 3207.
func (s *session) upgradeTLS() bool {
	if n := s.r.Buffered(); n > 0 {
		_, _ = s.r.Discard(n)
	}
	tc := tls.Server(s.c, s.opts.TLSConfig)
	_ = tc.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		return false
	}
	_ = tc.SetDeadline(time.Time{})
	s.c = tc
	s.r = bufio.NewReader(tc)
	s.w = bufio.NewWriter(tc)
	s.tlsOn = true
	return true
}

// doAuth runs AUTH PLAIN/LOGIN. Returns false if the connection is dead.
func (s *session) doAuth(arg string) bool {
	if s.authed {
		s.reply("503 Already authenticated")
		return true
	}
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		s.reply("501 Syntax: AUTH mechanism")
		return true
	}
	mech := strings.ToUpper(fields[0])
	initial := ""
	if len(fields) > 1 {
		initial = fields[1]
	}
	var user, pass string
	switch mech {
	case "PLAIN":
		resp := initial
		if resp == "" {
			s.reply("334 ")
			l, err := readLine(s.r, 4096)
			if err != nil {
				return false
			}
			resp = strings.TrimSpace(l)
		}
		if resp == "*" {
			s.reply("501 Authentication cancelled")
			return true
		}
		dec, err := base64.StdEncoding.DecodeString(resp)
		if err != nil {
			s.reply("501 Malformed authentication response")
			return true
		}
		parts := strings.Split(string(dec), "\x00")
		if len(parts) != 3 {
			s.reply("501 Malformed authentication response")
			return true
		}
		user, pass = parts[1], parts[2]
	case "LOGIN":
		u64 := initial
		if u64 == "" {
			s.reply("334 VXNlcm5hbWU6") // "Username:"
			l, err := readLine(s.r, 4096)
			if err != nil {
				return false
			}
			u64 = strings.TrimSpace(l)
		}
		if u64 == "*" {
			s.reply("501 Authentication cancelled")
			return true
		}
		ub, err := base64.StdEncoding.DecodeString(u64)
		if err != nil {
			s.reply("501 Malformed authentication response")
			return true
		}
		user = string(ub)
		s.reply("334 UGFzc3dvcmQ6") // "Password:"
		l, err := readLine(s.r, 4096)
		if err != nil {
			return false
		}
		p64 := strings.TrimSpace(l)
		if p64 == "*" {
			s.reply("501 Authentication cancelled")
			return true
		}
		pb, err := base64.StdEncoding.DecodeString(p64)
		if err != nil {
			s.reply("501 Malformed authentication response")
			return true
		}
		pass = string(pb)
	default:
		s.reply("504 Unrecognized authentication type")
		return true
	}
	if s.opts.CheckAuth != nil && !s.opts.CheckAuth(user, pass) {
		s.reply("535 Authentication credentials invalid")
		return true
	}
	s.authed, s.user = true, user
	s.reply("235 Authentication successful")
	return true
}

// checkMailParams validates MAIL FROM ESMTP parameters: SIZE, BODY
// (7BIT/8BITMIME/BINARYMIME), SMTPUTF8 (flag), and the DSN parameters
// RET=FULL|HDRS and ENVID=<xtext>. Valid DSN/SMTPUTF8/BODY values are
// returned as handler Metadata. Unknown parameters are ignored
// (lenient subset); known parameters with bad values are rejected.
func checkMailParams(params string, max int) (meta map[string]string, smtpUTF8 bool, code int, msg string, ok bool) {
	for _, p := range strings.Fields(params) {
		k, v, hasEq := strings.Cut(p, "=")
		switch strings.ToUpper(k) {
		case "SIZE":
			if !hasEq {
				return nil, false, 501, "SIZE requires a value", false
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, false, 501, "Invalid SIZE value", false
			}
			if n > max {
				return nil, false, 552, "Message size exceeds fixed limit", false
			}
		case "BODY":
			switch strings.ToUpper(v) {
			case "7BIT", "8BITMIME", "BINARYMIME":
				meta = setMeta(meta, "smtp.body", strings.ToUpper(v))
			default:
				return nil, false, 501, "Unsupported BODY type", false
			}
		case "SMTPUTF8":
			if hasEq {
				return nil, false, 501, "SMTPUTF8 takes no value", false
			}
			smtpUTF8 = true
			meta = setMeta(meta, "smtp.smtputf8", "true")
		case "RET":
			switch strings.ToUpper(v) {
			case "FULL", "HDRS":
				meta = setMeta(meta, "smtp.ret", strings.ToUpper(v))
			default:
				return nil, false, 501, "RET must be FULL or HDRS", false
			}
		case "REQUIRETLS":
			if hasEq {
				return nil, false, 501, "REQUIRETLS takes no value", false
			}
			meta = setMeta(meta, "smtp.requiretls", "true")
		case "ENVID":
			if !hasEq || v == "" || len(v) > 100 {
				return nil, false, 501, "Invalid ENVID value", false
			}
			meta = setMeta(meta, "smtp.envid", decodeXtext(v))
		default:
			// Unknown ESMTP parameters are ignored (lenient subset).
		}
	}
	return meta, smtpUTF8, 0, "", true
}

// checkRcptParams validates RCPT TO DSN parameters: NOTIFY= (comma
// list of SUCCESS/FAILURE/DELAY, or NEVER alone) and ORCPT=type;addr.
func checkRcptParams(params string) (notify, orcpt string, code int, msg string, ok bool) {
	for _, p := range strings.Fields(params) {
		k, v, hasEq := strings.Cut(p, "=")
		switch strings.ToUpper(k) {
		case "NOTIFY":
			if !hasEq || v == "" {
				return "", "", 501, "NOTIFY requires a value", false
			}
			parts := strings.Split(strings.ToUpper(v), ",")
			seen := map[string]bool{}
			for _, part := range parts {
				switch part {
				case "SUCCESS", "FAILURE", "DELAY", "NEVER":
					if seen[part] {
						return "", "", 501, "Duplicate NOTIFY value", false
					}
					seen[part] = true
				default:
					return "", "", 501, "Invalid NOTIFY value", false
				}
			}
			if seen["NEVER"] && len(parts) > 1 {
				return "", "", 501, "NOTIFY=NEVER must stand alone", false
			}
			notify = strings.Join(parts, ",")
		case "ORCPT":
			typ, addr, found := strings.Cut(v, ";")
			if !hasEq || !found || typ == "" || addr == "" {
				return "", "", 501, "ORCPT must be type;address", false
			}
			orcpt = typ + ";" + decodeXtext(addr)
		default:
			// Unknown parameters ignored (lenient subset).
		}
	}
	return notify, orcpt, 0, "", true
}

func setMeta(meta map[string]string, k, v string) map[string]string {
	if meta == nil {
		meta = map[string]string{}
	}
	meta[k] = v
	return meta
}

// decodeXtext decodes RFC 3461 xtext (+XX hex escapes); malformed
// escapes are left as-is (lenient subset).
func decodeXtext(v string) string {
	if !strings.Contains(v, "+") {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '+' && i+2 < len(v) {
			if n, err := strconv.ParseUint(v[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(v[i])
	}
	return b.String()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// doBDAT handles one BDAT chunk (RFC 3030 CHUNKING): "BDAT n [LAST]"
// followed by exactly n raw octets (binary-safe, no dot-stuffing).
// Chunks assemble into the transaction message; BDAT LAST submits it
// like DATA. Oversize assemblies are drained chunk by chunk so the
// session stays in sync, then refused with 552. Returns false when
// the connection is dead.
func (s *session) doBDAT(h kernel.Handler, arg string) bool {
	fields := strings.Fields(arg)
	if len(fields) == 0 || len(fields) > 2 {
		s.reply("501 Syntax: BDAT chunk-size [LAST]")
		return true
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil || n < 0 {
		s.reply("501 Invalid BDAT chunk size")
		return true
	}
	last := false
	if len(fields) == 2 {
		if !strings.EqualFold(fields[1], "LAST") {
			s.reply("501 Syntax: BDAT chunk-size [LAST]")
			return true
		}
		last = true
	}
	if len(s.rcpts) == 0 {
		// The chunk octets follow the command line immediately
		// (RFC 3030 has no 354 wait), so drain them to stay in sync.
		if _, err := io.CopyN(io.Discard, s.r, int64(n)); err != nil {
			return false
		}
		s.reply("503 Need RCPT TO first")
		return true
	}
	s.bdatOn = true
	// Read exactly n octets, keeping only what fits under MaxMessage.
	remaining := n
	buf := make([]byte, 32<<10)
	for remaining > 0 {
		want := min(remaining, len(buf))
		m, err := io.ReadFull(s.r, buf[:want])
		if m > 0 {
			if !s.bdatBig && len(s.bdat)+m > s.opts.MaxMessage {
				s.bdatBig = true
				s.bdat = nil
			}
			if !s.bdatBig {
				s.bdat = append(s.bdat, buf[:m]...)
			}
			remaining -= m
		}
		if err != nil {
			return false
		}
	}
	if s.bdatBig {
		if last {
			s.notifyDSN(nil, false, "552 Message too large")
		}
		s.reply("552 Message too large")
		if last {
			s.resetTxn()
		}
		return true
	}
	if !last {
		s.reply("250 OK %d octets received", n)
		return true
	}
	body := s.bdat
	if errMsg := s.submit(h, body); errMsg != "" {
		s.reply("451 %s", errMsg)
		s.resetTxn()
		return true
	}
	s.resetTxn()
	s.reply("250 OK: message accepted")
	return true
}

// extractPathParams returns the address and any ESMTP parameters after it.
func extractPathParams(arg, prefix string) (string, string, bool) {
	up := strings.ToUpper(arg)
	idx := strings.Index(up, prefix)
	if idx < 0 {
		return "", "", false
	}
	rest := strings.TrimSpace(arg[idx+len(prefix):])
	if strings.HasPrefix(rest, "<") {
		end := strings.Index(rest, ">")
		if end < 0 {
			return "", "", false
		}
		return rest[1:end], strings.TrimSpace(rest[end+1:]), true
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return "", "", false
	}
	params := strings.TrimSpace(strings.TrimPrefix(rest, fields[0]))
	return fields[0], params, true
}

func splitCmd(line string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
	arg := ""
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}
	return strings.ToUpper(parts[0]), arg
}

func sanitize(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			if sb.Len() > 0 && err == io.EOF {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
		if sb.Len() > max {
			return "", fmt.Errorf("line too long")
		}
	}
}
