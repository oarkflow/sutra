// Package websocket is an RFC 6455 subset: HTTP upgrade handshake, frame
// codec with masking, fragmentation reassembly, ping/pong, close
// handshake with codes and reasons, subprotocol negotiation, UTF-8
// validation of text messages (invalid payloads are failed with close
// code 1007), and the permessage-deflate extension (RFC 7692).
// Unmasked client frames are failed with close code 1002 (RFC 6455
// §5.1), as are masked server frames seen by the client.
//
// TLS (wss): set Options.TLSConfig / use ServeTLS on the server and
// DialOptions.TLSConfig on the client.
//
// permessage-deflate defaults to no-context-takeover in both
// directions. Options.ContextTakeover (server) and
// DialOptions.ContextTakeover (client) allow context takeover: the
// *_no_context_takeover parameters are then omitted for each direction
// the peer did not forbid, and each side keeps the last 32 KiB of
// compressed-message plaintext as the DEFLATE dictionary for the next
// message in that direction (wire-equivalent to a persistent stream).
//
// Keepalive: Options.PingInterval makes the server ping periodically;
// Options.PongTimeout closes the connection when no pong arrives
// within that long after a ping (any pong resets the wait).
// Options.ReadTimeout/WriteTimeout bound frame reads/writes.
//
// Close notification: when a connection ends the handler receives one
// final Interaction with Operation "stream.close" and Metadata
// "close_code"/"close_reason" (1005 when the peer sent no code, 1006
// for abnormal closure, or the protocol-error code we failed the peer
// with). Its reply, if any, is discarded.
//
// Limits, honestly: no other extensions, messages are buffered whole
// in memory, server_max_window_bits/client_max_window_bits are
// accepted but the window is always the full 32 KiB, and the handler
// model is request/reply per message (no server push channel).
package websocket

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol websocket {
  version "6455" tier "B" oracle "browsers"
  bearer http1_upgrade
  security none
  framing frames { fin: bits(1), opcode: bits(4), mask: bits(1), length: varint }
  session { open -- CLOSE --> closing -- CLOSE --> closed }
  map TEXT|BINARY -> stream.message
  compliance { client_masking: required }
}`

const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
const maxPayload = 16 << 20

// Close codes (RFC 6455 §7.4).
const (
	CloseNormalClosure   = 1000
	CloseGoingAway       = 1001
	CloseProtocolError   = 1002
	CloseUnsupportedData = 1003
	CloseInvalidPayload  = 1007
	ClosePolicyViolation = 1008
	CloseMessageTooBig   = 1009
	CloseInternalError   = 1011
)

// CloseError reports a close frame received from the peer. Client.Recv
// returns it (wrapped in nothing) when the peer closes, so callers can
// errors.As it to read the code and reason.
type CloseError struct {
	Code   int
	Reason string
}

func (e *CloseError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("websocket: close %d: %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("websocket: close %d", e.Code)
}

// validCloseCode reports whether code may appear on the wire: 1000-1014
// except the reserved 1004/1005/1006, plus application codes 3000-4999.
func validCloseCode(code int) bool {
	switch {
	case code >= 1000 && code <= 1014:
		return code != 1004 && code != 1005 && code != 1006
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}

// parseClosePayload decodes a close frame body. An empty body is a close
// with no status (reported as 1005, which never appears on the wire);
// a one-byte body or an invalid code is a protocol error, and a
// non-UTF-8 reason is invalid payload data.
func parseClosePayload(payload []byte) (*CloseError, error) {
	if len(payload) == 0 {
		return &CloseError{Code: 1005}, nil
	}
	if len(payload) == 1 {
		return nil, &CloseError{Code: CloseProtocolError, Reason: "one-byte close payload"}
	}
	code := int(binary.BigEndian.Uint16(payload[:2]))
	if !validCloseCode(code) {
		return nil, &CloseError{Code: CloseProtocolError, Reason: "invalid close code"}
	}
	reason := string(payload[2:])
	if !utf8.ValidString(reason) {
		return nil, &CloseError{Code: CloseInvalidPayload, Reason: "close reason is not utf-8"}
	}
	return &CloseError{Code: code, Reason: reason}, nil
}

func closePayload(code int, reason string) []byte {
	if code == 0 {
		return nil
	}
	// Reason must fit a control frame: 2 + 123 bytes max.
	if len(reason) > 123 {
		reason = reason[:123]
		for len(reason) > 0 && !utf8.ValidString(reason) {
			reason = reason[:len(reason)-1]
		}
	}
	p := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(p, uint16(code))
	copy(p[2:], reason)
	return p
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + guid))
	return base64.StdEncoding.EncodeToString(h[:])
}

// Options configures ServeWithOptions.
type Options struct {
	// Subprotocols lists the subprotocols the server supports, in
	// server-preference order. Negotiation echoes the first
	// client-offered protocol that appears in this list; if none
	// matches, no Sec-WebSocket-Protocol header is sent (the
	// connection still succeeds, per RFC 6455 §4.2.2).
	Subprotocols []string
	// DisableCompression refuses permessage-deflate even when the
	// client offers it. By default the extension is negotiated
	// whenever offered.
	DisableCompression bool
	// MaxPayload caps a single reassembled message. Default 16 MiB.
	MaxPayload int64
	// TLSConfig, when non-nil, serves wss.
	TLSConfig *tls.Config
	// ContextTakeover allows permessage-deflate context takeover in
	// each direction the client's offer does not forbid with
	// server_no_context_takeover / client_no_context_takeover.
	ContextTakeover bool
	// PingInterval, when > 0, sends a ping at this interval.
	PingInterval time.Duration
	// PongTimeout, when > 0 (and PingInterval > 0), closes the
	// connection if no pong arrives within this duration of a ping.
	PongTimeout time.Duration
	// ReadTimeout, when > 0, bounds waiting for each frame.
	ReadTimeout time.Duration
	// WriteTimeout, when > 0, bounds each frame write.
	WriteTimeout time.Duration
}

func (o Options) maxPayload() int64 {
	if o.MaxPayload > 0 {
		return o.MaxPayload
	}
	return maxPayload
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeTLS is ServeWithOptions with Options.TLSConfig set from cfg (wss).
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg})
}

func ServeWithOptions(addr string, h kernel.Handler, o Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("websocket: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if o.TLSConfig != nil {
		ln = tls.NewListener(ln, o.TLSConfig)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, o)
		}
	}()
	return ln, nil
}

// connState is the negotiated per-connection state shared by the frame
// reader/writer on both server and client sides. Copies share the
// dictionary state through the dicts pointer.
type connState struct {
	compress     bool // permessage-deflate negotiated
	maxPayload   int64
	sendTakeover bool // our compressed messages may reference prior plaintext
	recvTakeover bool // peer's compressed messages may reference prior plaintext
	requireMask  bool // server side: client frames must be masked
	forbidMask   bool // client side: server frames must not be masked
	dicts        *dictState
}

// dictState holds the LZ77 dictionary (last 32 KiB of plaintext) for
// each direction under permessage-deflate context takeover.
type dictState struct {
	send []byte
	recv []byte
}

func (s connState) dict() *dictState {
	if s.dicts == nil {
		return &dictState{} // unshared fallback; conns always initialise
	}
	return s.dicts
}

// tailDict returns the last 32 KiB of prev+next as a DEFLATE dictionary.
func tailDict(prev, next []byte) []byte {
	combined := make([]byte, 0, len(prev)+len(next))
	combined = append(combined, prev...)
	combined = append(combined, next...)
	if len(combined) > 32768 {
		combined = combined[len(combined)-32768:]
	}
	return combined
}

func (s connState) limit() int64 {
	if s.maxPayload > 0 {
		return s.maxPayload
	}
	return maxPayload
}

func serveConn(c net.Conn, h kernel.Handler, o Options) {
	defer c.Close()
	r := bufio.NewReader(c)
	path, headers, err := readHandshake(r)
	if err != nil {
		fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	key := headers["sec-websocket-key"]
	if key == "" || !hasToken(headers["upgrade"], "websocket") || !hasToken(headers["connection"], "upgrade") {
		fmt.Fprintf(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if v := headers["sec-websocket-version"]; v != "" && v != "13" {
		fmt.Fprintf(c, "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n")
		return
	}
	subprotocol := negotiateSubprotocol(headers["sec-websocket-protocol"], o.Subprotocols)
	offer, compress := parsePermessageDeflateOffer(headers["sec-websocket-extensions"])
	compress = compress && !o.DisableCompression
	// Context takeover per direction, unless the client forbade it in
	// its offer or the server disabled it via Options.
	serverTakeover := compress && o.ContextTakeover && !offer["server_no_context_takeover"]
	clientTakeover := compress && o.ContextTakeover && !offer["client_no_context_takeover"]

	var resp strings.Builder
	fmt.Fprintf(&resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n", acceptKey(key))
	if subprotocol != "" {
		fmt.Fprintf(&resp, "Sec-WebSocket-Protocol: %s\r\n", subprotocol)
	}
	if compress {
		resp.WriteString("Sec-WebSocket-Extensions: permessage-deflate")
		if !serverTakeover {
			resp.WriteString("; server_no_context_takeover")
		}
		if !clientTakeover {
			resp.WriteString("; client_no_context_takeover")
		}
		resp.WriteString("\r\n")
	}
	resp.WriteString("\r\n")
	if _, err := io.WriteString(c, resp.String()); err != nil {
		return
	}

	st := connState{
		compress: compress, maxPayload: o.maxPayload(),
		sendTakeover: serverTakeover, recvTakeover: clientTakeover,
		requireMask: true, dicts: &dictState{},
	}
	mr := &msgReader{r: r, st: st}
	// All frame writes (replies, pongs, keepalive pings, close) share
	// one mutex so the ping goroutine can never interleave a frame.
	var wmu sync.Mutex
	write := func(op byte, payload []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		if o.WriteTimeout > 0 {
			c.SetWriteDeadline(time.Now().Add(o.WriteTimeout))
		}
		writeFrame(c, op, payload, false)
	}
	writeMsg := func(op byte, payload []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		if o.WriteTimeout > 0 {
			c.SetWriteDeadline(time.Now().Add(o.WriteTimeout))
		}
		writeMessage(c, op, payload, false, st)
	}
	// Keepalive: ping on a ticker; a pong must arrive within
	// PongTimeout of the most recent ping or the connection closes.
	var pongMu sync.Mutex
	lastPong := time.Now()
	lastPing := time.Time{}
	done := make(chan struct{})
	defer close(done)
	if o.PingInterval > 0 {
		go func() {
			t := time.NewTicker(o.PingInterval)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case now := <-t.C:
					pongMu.Lock()
					overdue := o.PongTimeout > 0 && !lastPing.IsZero() &&
						lastPong.Before(lastPing) && now.Sub(lastPing) > o.PongTimeout
					lastPing = now
					pongMu.Unlock()
					if overdue {
						c.Close() // unblocks the read loop
						return
					}
					write(0x9, []byte("ping"))
				}
			}
		}()
	}
	notifyClose := func(code int, reason string) {
		md := map[string]string{
			"close_code":   strconv.Itoa(code),
			"close_reason": reason,
		}
		if subprotocol != "" {
			md["subprotocol"] = subprotocol
		}
		// Reply discarded: the connection is already closing.
		h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "websocket", Kind: kernel.KindStream, Operation: "stream.close",
			Target: path, Metadata: md,
		})
	}
	for {
		if o.ReadTimeout > 0 {
			c.SetReadDeadline(time.Now().Add(o.ReadTimeout))
		}
		op, payload, err := mr.next()
		if err != nil {
			var ce *CloseError
			if errors.As(err, &ce) {
				if op == 0x8 {
					// Peer-initiated close: echo the same
					// payload back and finish.
					write(0x8, payload)
				} else {
					write(0x8, closePayload(ce.Code, ce.Reason))
				}
				notifyClose(ce.Code, ce.Reason)
			} else {
				notifyClose(1006, err.Error())
			}
			return
		}
		switch op {
		case 0x9: // ping
			write(0xA, payload)
			continue
		case 0xA: // pong
			pongMu.Lock()
			lastPong = time.Now()
			pongMu.Unlock()
			continue
		}
		kind := "text"
		if op == 0x2 {
			kind = "binary"
		}
		md := map[string]string{"frame": kind}
		if subprotocol != "" {
			md["subprotocol"] = subprotocol
		}
		if compress {
			md["compression"] = "permessage-deflate"
		}
		reply, herr := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "websocket", Kind: kernel.KindStream, Operation: "stream.message",
			Target: path, Metadata: md, Body: payload,
		})
		replyOp := op
		if reply != nil {
			switch reply.Metadata["frame"] {
			case "binary":
				replyOp = 0x2
			case "text":
				replyOp = 0x1
			}
		}
		switch {
		case herr != nil:
			writeMsg(0x1, []byte(herr.Error()))
		case reply != nil && len(reply.Body) > 0:
			writeMsg(replyOp, reply.Body)
		}
	}
}

// negotiateSubprotocol returns the first client-offered protocol the
// server also supports, or "".
func negotiateSubprotocol(offered string, supported []string) string {
	if len(supported) == 0 {
		return ""
	}
	for _, p := range strings.Split(offered, ",") {
		p = strings.TrimSpace(p)
		for _, s := range supported {
			if p == s && p != "" {
				return p
			}
		}
	}
	return ""
}

// offerPermessageDeflate reports whether the Sec-WebSocket-Extensions
// header contains an acceptable permessage-deflate offer.
func offerPermessageDeflate(header string) bool {
	_, ok := parsePermessageDeflateOffer(header)
	return ok
}

// parsePermessageDeflateOffer parses an acceptable permessage-deflate
// offer/response and returns its parameter names. Offers with unknown
// parameters are declined (extension not negotiated) rather than
// failing the handshake, as RFC 7692 §5 permits.
func parsePermessageDeflateOffer(header string) (map[string]bool, bool) {
	for _, ext := range strings.Split(header, ",") {
		parts := strings.Split(ext, ";")
		if !strings.EqualFold(strings.TrimSpace(parts[0]), "permessage-deflate") {
			continue
		}
		ok := true
		params := map[string]bool{}
		for _, param := range parts[1:] {
			name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
			params[strings.ToLower(strings.TrimSpace(name))] = true
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "server_no_context_takeover", "client_no_context_takeover":
				if value != "" {
					ok = false
				}
			case "server_max_window_bits", "client_max_window_bits":
				// Accepted and ignored: we always use a fresh
				// stream (no context takeover) and never emit
				// a window larger than the peer can inflate
				// with the default window. A value, when
				// present, must be 8-15.
				if value != "" {
					v := strings.Trim(strings.TrimSpace(value), "\"")
					n := 0
					for _, ch := range v {
						if ch < '0' || ch > '9' {
							ok = false
							break
						}
						n = n*10 + int(ch-'0')
					}
					if n < 8 || n > 15 {
						ok = false
					}
				}
			default:
				ok = false
			}
		}
		if ok {
			return params, true
		}
	}
	return nil, false
}

func hasToken(value, tok string) bool {
	for _, p := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(p), tok) {
			return true
		}
	}
	return false
}

func readHandshake(r *bufio.Reader) (string, map[string]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", nil, err
	}
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) != 3 || parts[0] != "GET" {
		return "", nil, kernel.ErrMalformed
	}
	headers := map[string]string{}
	for {
		hl, err := r.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		hl = strings.TrimRight(hl, "\r\n")
		if hl == "" {
			break
		}
		k, v, ok := strings.Cut(hl, ":")
		if !ok {
			return "", nil, kernel.ErrMalformed
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if prev, dup := headers[k]; dup {
			headers[k] = prev + ", " + v
		} else {
			headers[k] = v
		}
	}
	return parts[1], headers, nil
}

// msgReader reads complete messages or control frames from one
// connection, reassembling fragments (control frames may legally
// interleave a fragmented message, so fragment state lives here, not
// in a single call), inflating permessage-deflate payloads, and
// validating text payloads as UTF-8. Protocol violations are returned
// as *CloseError carrying the code the peer should be failed with; a
// peer-initiated close is returned as op 0x8 with the raw payload and a
// *CloseError describing it.
type msgReader struct {
	r              io.Reader
	st             connState
	frag           []byte
	fragOp         byte
	fragCompressed bool
	inFrag         bool
}

func (m *msgReader) next() (byte, []byte, error) {
	st := m.st
	for {
		fin, rsv1, op, payload, err := readFrame(m.r, st)
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case 0x8, 0x9, 0xA: // control frames: never fragmented/compressed
			if !fin || len(payload) > 125 || rsv1 {
				return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "malformed control frame"}
			}
			if op == 0x8 {
				ce, perr := parseClosePayload(payload)
				if perr != nil {
					return 0, nil, perr
				}
				return 0x8, payload, ce
			}
			return op, payload, nil
		case 0x0: // continuation
			if !m.inFrag {
				return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "unexpected continuation frame"}
			}
			if rsv1 {
				return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "rsv1 on continuation frame"}
			}
			m.frag = append(m.frag, payload...)
			if int64(len(m.frag)) > st.limit() {
				return 0, nil, &CloseError{Code: CloseMessageTooBig, Reason: "message too big"}
			}
			if !fin {
				continue
			}
			op, payload = m.fragOp, m.frag
			rsv1 = m.fragCompressed
			m.frag, m.inFrag = nil, false
		case 0x1, 0x2:
			if m.inFrag {
				return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "new message during fragmented message"}
			}
			if rsv1 && !st.compress {
				return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "rsv1 without permessage-deflate"}
			}
			if !fin {
				m.frag = append([]byte(nil), payload...)
				m.fragOp, m.fragCompressed, m.inFrag = op, rsv1, true
				continue
			}
		default:
			return 0, nil, &CloseError{Code: CloseProtocolError, Reason: "unknown opcode"}
		}
		// Complete data message in op/payload; rsv1 marks compression.
		if rsv1 {
			var dict []byte
			if st.recvTakeover {
				dict = st.dict().recv
			}
			payload, err = inflateMessageDict(payload, st.limit(), dict)
			if err == nil && st.recvTakeover {
				st.dict().recv = tailDict(st.dict().recv, payload)
			}
			if err != nil {
				if errors.Is(err, kernel.ErrTooLarge) {
					return 0, nil, &CloseError{Code: CloseMessageTooBig, Reason: "message too big"}
				}
				return 0, nil, &CloseError{Code: CloseInvalidPayload, Reason: "permessage-deflate inflate failed"}
			}
		}
		if op == 0x1 && !utf8.Valid(payload) {
			return 0, nil, &CloseError{Code: CloseInvalidPayload, Reason: "text message is not utf-8"}
		}
		return op, payload, nil
	}
}

func readFrame(r io.Reader, st connState) (bool, bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false, false, 0, nil, err
	}
	fin := hdr[0]&0x80 != 0
	rsv1 := hdr[0]&0x40 != 0
	if hdr[0]&0x30 != 0 { // RSV2/RSV3: no extension defines them here
		return false, false, 0, nil, &CloseError{Code: CloseProtocolError, Reason: "rsv2/rsv3 set"}
	}
	op := hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	if st.requireMask && !masked {
		return false, false, 0, nil, &CloseError{Code: CloseProtocolError, Reason: "unmasked client frame"}
	}
	if st.forbidMask && masked {
		return false, false, 0, nil, &CloseError{Code: CloseProtocolError, Reason: "masked server frame"}
	}
	length := int64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return false, false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return false, false, 0, nil, err
		}
		if b[0]&0x80 != 0 {
			return false, false, 0, nil, &CloseError{Code: CloseProtocolError, Reason: "invalid 64-bit length"}
		}
		length = int64(binary.BigEndian.Uint64(b[:]))
	}
	if length < 0 || length > st.limit() {
		return false, false, 0, nil, &CloseError{Code: CloseMessageTooBig, Reason: "frame too big"}
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return false, false, 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return false, false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, rsv1, op, payload, nil
}

func writeFrame(w io.Writer, op byte, payload []byte, mask bool) error {
	return writeFrameRSV1(w, op, payload, mask, false)
}

func writeFrameRSV1(w io.Writer, op byte, payload []byte, mask, rsv1 bool) error {
	var hdr []byte
	b0 := 0x80 | op
	if rsv1 {
		b0 |= 0x40
	}
	var maskBit byte
	if mask {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		hdr = []byte{b0, maskBit | byte(n)}
	case n <= 65535:
		hdr = make([]byte, 4)
		hdr[0], hdr[1] = b0, maskBit|126
		binary.BigEndian.PutUint16(hdr[2:], uint16(n))
	default:
		hdr = make([]byte, 10)
		hdr[0], hdr[1] = b0, maskBit|127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
	}
	data := payload
	if mask {
		var m [4]byte
		rand.Read(m[:])
		hdr = append(hdr, m[:]...)
		data = make([]byte, len(payload))
		for i := range payload {
			data[i] = payload[i] ^ m[i%4]
		}
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// writeMessage sends one data message, compressing it with
// permessage-deflate when negotiated. Empty messages are sent plain:
// there is nothing to gain and some peers mishandle compressed empties.
func writeMessage(w io.Writer, op byte, payload []byte, mask bool, st connState) error {
	if st.compress && len(payload) > 0 {
		var dict []byte
		if st.sendTakeover {
			dict = st.dict().send
		}
		compressed, err := deflateMessageDict(payload, dict)
		if err == nil {
			if st.sendTakeover {
				st.dict().send = tailDict(st.dict().send, payload)
			}
			return writeFrameRSV1(w, op, compressed, mask, true)
		}
	}
	return writeFrame(w, op, payload, mask)
}

// deflateMessage compresses one message per RFC 7692 §7.2.1: DEFLATE
// with a fresh stream (no context takeover), sync-flushed, with the
// trailing 00 00 ff ff empty stored block stripped.
func deflateMessage(payload []byte) ([]byte, error) {
	return deflateMessageDict(payload, nil)
}

// deflateMessageDict is deflateMessage with an LZ77 dictionary (the
// previous plaintext under context takeover). A fresh DEFLATE stream
// whose blocks may reference the dictionary is wire-equivalent to
// continuing the previous stream after its sync flush, because the
// peer's inflate window holds exactly that plaintext.
func deflateMessageDict(payload, dict []byte) ([]byte, error) {
	var buf bytes.Buffer
	var fw *flate.Writer
	var err error
	if len(dict) > 0 {
		fw, err = flate.NewWriterDict(&buf, flate.DefaultCompression, dict)
	} else {
		fw, err = flate.NewWriter(&buf, flate.DefaultCompression)
	}
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write(payload); err != nil {
		return nil, err
	}
	// Flush (sync flush) terminates the payload with the empty stored
	// block 00 00 ff ff; the stream is deliberately not Closed, which
	// would append a final block RFC 7692 does not want on the wire.
	if err := fw.Flush(); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if n := len(b); n >= 4 && b[n-4] == 0x00 && b[n-3] == 0x00 && b[n-2] == 0xff && b[n-1] == 0xff {
		b = b[:n-4]
	}
	return b, nil
}

// inflateMessage reverses deflateMessage: the stripped empty stored
// block is restored and the result inflated, capped at limit bytes.
func inflateMessage(payload []byte, limit int64) ([]byte, error) {
	return inflateMessageDict(payload, limit, nil)
}

// inflateMessageDict is inflateMessage with the context-takeover
// dictionary (previous plaintext) the peer's compressor referenced.
func inflateMessageDict(payload []byte, limit int64, dict []byte) ([]byte, error) {
	src := make([]byte, 0, len(payload)+4)
	src = append(src, payload...)
	src = append(src, 0x00, 0x00, 0xff, 0xff)
	var fr io.ReadCloser
	if len(dict) > 0 {
		fr = flate.NewReaderDict(bytes.NewReader(src), dict)
	} else {
		fr = flate.NewReader(bytes.NewReader(src))
	}
	defer fr.Close()
	out, err := io.ReadAll(io.LimitReader(fr, limit+1))
	// The restored stream ends in a non-final empty stored block, so
	// Go's flate reader reports ErrUnexpectedEOF after delivering all
	// data. That specific error means "complete message"; corrupt
	// input reports a flate error instead. (A payload truncated
	// mid-block is indistinguishable and yields partial data.)
	if errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, kernel.ErrTooLarge
	}
	return out, nil
}

// Client is a minimal WebSocket client for tests/examples.
type Client struct {
	c  net.Conn
	r  *bufio.Reader
	st connState
	mr *msgReader
	mu sync.Mutex // serializes frame writes (Send vs pong/close)

	// Subprotocol is the negotiated subprotocol, "" if none.
	Subprotocol string
	// Compression reports whether permessage-deflate was negotiated.
	Compression bool
	// ContextTakeover reports whether permessage-deflate context
	// takeover was negotiated in at least one direction.
	ContextTakeover bool
}

// DialOptions configures DialWithOptions.
type DialOptions struct {
	// Subprotocols offered to the server, in preference order. The
	// server may echo one of them; an echoed protocol that was not
	// offered fails the handshake.
	Subprotocols []string
	// Compression offers permessage-deflate. When negotiated,
	// Send/SendBinary compress and Recv inflates transparently.
	Compression bool
	// ContextTakeover offers permessage-deflate without the
	// *_no_context_takeover parameters, allowing context takeover in
	// whichever directions the server's response permits. Without it
	// the client requests no-context-takeover in both directions.
	// Requires Compression.
	ContextTakeover bool
	// TLSConfig, when non-nil, dials wss with this config.
	TLSConfig *tls.Config
}

func Dial(addr, path string) (*Client, error) {
	return DialWithOptions(addr, path, DialOptions{})
}

func DialWithOptions(addr, path string, o DialOptions) (*Client, error) {
	var c net.Conn
	var err error
	if o.TLSConfig != nil {
		c, err = tls.Dial("tcp", addr, o.TLSConfig)
	} else {
		c, err = net.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	var kb [16]byte
	rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	if path == "" {
		path = "/"
	}
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", path, addr, key)
	if len(o.Subprotocols) > 0 {
		fmt.Fprintf(&req, "Sec-WebSocket-Protocol: %s\r\n", strings.Join(o.Subprotocols, ", "))
	}
	if o.Compression {
		if o.ContextTakeover {
			req.WriteString("Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n")
		} else {
			req.WriteString("Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover; client_max_window_bits\r\n")
		}
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(c, req.String()); err != nil {
		c.Close()
		return nil, err
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line, "101") {
		c.Close()
		return nil, fmt.Errorf("websocket: handshake failed: %q %v", line, err)
	}
	headers := map[string]string{}
	for {
		hl, err := r.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, err
		}
		hl = strings.TrimRight(hl, "\r\n")
		if hl == "" {
			break
		}
		k, v, _ := strings.Cut(hl, ":")
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if prev, dup := headers[k]; dup {
			headers[k] = prev + ", " + v
		} else {
			headers[k] = v
		}
	}
	if headers["sec-websocket-accept"] != acceptKey(key) {
		c.Close()
		return nil, errors.New("websocket: bad accept key")
	}
	cl := &Client{c: c, r: r, st: connState{maxPayload: maxPayload, forbidMask: true, dicts: &dictState{}}}
	if proto := headers["sec-websocket-protocol"]; proto != "" {
		offered := false
		for _, p := range o.Subprotocols {
			if p == proto {
				offered = true
			}
		}
		if !offered {
			c.Close()
			return nil, fmt.Errorf("websocket: server selected unoffered subprotocol %q", proto)
		}
		cl.Subprotocol = proto
	}
	if ext := headers["sec-websocket-extensions"]; ext != "" {
		params, ok := parsePermessageDeflateOffer(ext)
		if !o.Compression || !ok {
			c.Close()
			return nil, fmt.Errorf("websocket: server negotiated unexpected extension %q", ext)
		}
		cl.Compression = true
		cl.st.compress = true
		// Takeover in a direction is on exactly when the server's
		// response omits that direction's *_no_context_takeover.
		// (If we requested no-takeover and the server omitted it
		// anyway, honouring the response keeps the wire in sync.)
		cl.st.recvTakeover = !params["server_no_context_takeover"]
		cl.st.sendTakeover = !params["client_no_context_takeover"]
		// ContextTakeover field reports the negotiated outcome.
		cl.ContextTakeover = cl.st.recvTakeover || cl.st.sendTakeover
	}
	cl.mr = &msgReader{r: r, st: cl.st}
	return cl, nil
}

func (cl *Client) write(op byte, payload []byte) error {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return writeFrame(cl.c, op, payload, true)
}

// Send sends one text message, compressed when permessage-deflate was
// negotiated.
func (cl *Client) Send(text string) error {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return writeMessage(cl.c, 0x1, []byte(text), true, cl.st)
}

// SendBinary sends one binary message, compressed when negotiated.
func (cl *Client) SendBinary(payload []byte) error {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	return writeMessage(cl.c, 0x2, payload, true, cl.st)
}

func (cl *Client) Ping() error { return cl.write(0x9, []byte("p")) }

// Recv returns the next text/binary message, answering pings and
// reassembling fragments. When the peer closes, Recv returns a
// *CloseError with the peer's code and reason (code 1005 if the close
// frame carried none). Invalid UTF-8 in a text message is failed with
// a 1007 close and reported as a *CloseError.
func (cl *Client) Recv() (string, error) {
	for {
		op, payload, err := cl.mr.next()
		if err != nil {
			var ce *CloseError
			if errors.As(err, &ce) {
				if op == 0x8 {
					cl.write(0x8, payload) // echo peer close
				} else {
					cl.write(0x8, closePayload(ce.Code, ce.Reason))
				}
			}
			return "", err
		}
		switch op {
		case 0x1, 0x2:
			return string(payload), nil
		case 0x9:
			cl.write(0xA, payload)
		}
	}
}

// CloseWithCode sends a close frame with the given code and reason,
// then closes the connection. It does not wait for the peer's close
// echo.
func (cl *Client) CloseWithCode(code int, reason string) error {
	if !validCloseCode(code) {
		return fmt.Errorf("websocket: invalid close code %d", code)
	}
	if !utf8.ValidString(reason) {
		return errors.New("websocket: close reason is not utf-8")
	}
	cl.write(0x8, closePayload(code, reason))
	return cl.c.Close()
}

func (cl *Client) Close() error {
	return cl.CloseWithCode(CloseNormalClosure, "")
}
