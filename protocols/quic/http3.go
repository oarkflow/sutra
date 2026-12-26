package quic

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// HTTP/3 frame types (RFC 9114 §7.2) and stream types (§6.2).
const (
	h3FrameData     = 0x00
	h3FrameHeaders  = 0x01
	h3FrameSettings = 0x04
	h3FrameGoaway   = 0x07

	h3StreamControl     = 0x00
	h3StreamPush        = 0x01
	h3StreamQPACKEnc    = 0x02
	h3StreamQPACKDec    = 0x03
	h3SettingQPACKCap   = 0x01 // QPACK_MAX_TABLE_CAPACITY
	h3SettingMaxField   = 0x06 // MAX_FIELD_SECTION_SIZE
	h3SettingQPACKBlock = 0x07 // QPACK_BLOCKED_STREAMS
)

type h3Response struct {
	status int
	body   []byte
	err    error
}

// startHTTP3Locked opens the control stream (with SETTINGS advertising
// a nonzero QPACK dynamic table capacity and blocked-stream limit) and
// the QPACK encoder/decoder streams. Called once the TLS handshake
// completes. Caller holds c.mu.
func (c *conn) startHTTP3Locked() {
	if c.h3Started {
		return
	}
	c.h3Started = true
	var controlID, encID, decID uint64
	if c.isClient {
		controlID, encID, decID = 2, 6, 10
	} else {
		controlID, encID, decID = 3, 7, 11
	}
	c.controlID, c.encStreamID, c.decStreamID = controlID, encID, decID
	var settings []byte
	settings = AppendVarint(settings, h3SettingQPACKCap)
	settings = AppendVarint(settings, qpackTableCapacity)
	settings = AppendVarint(settings, h3SettingQPACKBlock)
	settings = AppendVarint(settings, qpackBlockedStreams)
	settings = AppendVarint(settings, h3SettingMaxField)
	settings = AppendVarint(settings, 1<<20)
	var ctrl []byte
	ctrl = AppendVarint(ctrl, h3StreamControl)
	ctrl = append(ctrl, encodeH3Frame(h3FrameSettings, settings)...)
	c.sendStreamDataLocked(controlID, ctrl, false)
	c.sendStreamDataLocked(encID, AppendVarint(nil, h3StreamQPACKEnc), false)
	c.sendStreamDataLocked(decID, AppendVarint(nil, h3StreamQPACKDec), false)
	c.flushAllLocked()
}

func encodeH3Frame(typ uint64, payload []byte) []byte {
	b := AppendVarint(nil, typ)
	b = AppendVarint(b, uint64(len(payload)))
	return append(b, payload...)
}

// parseH3Frames parses complete frames from b, returning them and the
// number of bytes consumed (a trailing partial frame is left unconsumed).
func parseH3Frames(b []byte) ([]struct {
	typ     uint64
	payload []byte
}, int, error) {
	var frames []struct {
		typ     uint64
		payload []byte
	}
	off := 0
	for off < len(b) {
		typ, n, err := ParseVarint(b[off:])
		if err != nil {
			break
		}
		l, m, err := ParseVarint(b[off+n:])
		if err != nil {
			break
		}
		if l > uint64(len(b)-off-n-m) {
			break // incomplete frame
		}
		start := off + n + m
		frames = append(frames, struct {
			typ     uint64
			payload []byte
		}{typ, b[start : start+int(l)]})
		off = start + int(l)
	}
	return frames, off, nil
}

// onStreamDataLocked reacts to newly assembled stream data. Caller holds c.mu.
func (c *conn) onStreamDataLocked(id uint64, st *streamState) {
	isUni := id&0x02 != 0
	if isUni {
		// Identify the unidirectional stream type, then consume.
		if st.uniType < 0 && len(st.buf) > 0 {
			t, n, err := ParseVarint(st.buf)
			if err != nil {
				return
			}
			st.uniType = int64(t)
			st.h3Off = n
		}
		switch st.uniType {
		case h3StreamControl:
			frames, consumed, _ := parseH3Frames(st.buf[st.h3Off:])
			st.h3Off += consumed
			for _, fr := range frames {
				if fr.typ == h3FrameSettings {
					c.applyPeerSettingsLocked(fr.payload)
				}
			}
		case h3StreamQPACKEnc:
			consumed, inserts, err := c.qpackDec.processEncoderInstructions(st.buf[st.h3Off:])
			st.h3Off += consumed
			if err != nil {
				c.closeWithErrorLocked(0x200, "qpack encoder stream error: "+err.Error())
				return
			}
			if inserts > 0 {
				// Insert Count Increment on our decoder stream.
				inc := appendPrefixedInt(nil, 0x00, 6, inserts)
				c.sendStreamDataLocked(c.decStreamID, inc, false)
				c.wakeQPACKWaitersLocked()
			}
		case h3StreamQPACKDec:
			consumed, acks, increment, err := processDecoderInstructions(st.buf[st.h3Off:])
			st.h3Off += consumed
			if err != nil {
				c.closeWithErrorLocked(0x200, "qpack decoder stream error: "+err.Error())
				return
			}
			if increment > 0 {
				c.qpackEnc.onInsertCountIncrement(increment)
			}
			for _, ackID := range acks {
				if ric, ok := c.sentRIC[ackID]; ok {
					c.qpackEnc.onSectionAck(ric)
					delete(c.sentRIC, ackID)
				}
			}
		}
		// Compact consumed uni-stream bytes so long-lived control /
		// QPACK streams do not grow without bound.
		if st.h3Off > 4096 {
			st.buf = append([]byte(nil), st.buf[st.h3Off:]...)
			st.h3Off = 0
		}
		return
	}
	// Bidirectional stream.
	if !st.complete || st.responded {
		return
	}
	if !c.isClient && id&0x01 == 0 {
		// Client-initiated request stream: answer it (handler runs
		// outside the connection lock; QPACK decode may block).
		st.responded = true
		req := append([]byte(nil), st.buf...)
		go c.serveRequest(id, req)
	}
	if c.isClient && id&0x01 == 0 && st.waiter != nil {
		st.responded = true
		waiter := st.waiter
		buf := append([]byte(nil), st.buf...)
		go func() {
			resp := c.parseH3Response(id, buf)
			select {
			case waiter <- resp:
			default:
			}
		}()
	}
}

func (c *conn) applyPeerSettingsLocked(payload []byte) {
	for len(payload) > 0 {
		id, n, err := ParseVarint(payload)
		if err != nil {
			return
		}
		payload = payload[n:]
		v, n, err := ParseVarint(payload)
		if err != nil {
			return
		}
		payload = payload[n:]
		c.peerSettings[id] = v
	}
	if cap, ok := c.peerSettings[h3SettingQPACKCap]; ok {
		c.qpackEnc.setPeerCapacity(int(cap))
	}
}

func (c *conn) wakeQPACKWaitersLocked() {
	close(c.qpackNotify)
	c.qpackNotify = make(chan struct{})
}

// encodeHeadersLocked encodes a field section with the dynamic-table
// encoder, sending any encoder-stream instructions first. Before
// HTTP/3 streams are open (0-RTT responses) it falls back to the
// static-only encoder. Caller holds c.mu.
func (c *conn) encodeHeadersLocked(streamID uint64, fields []hpackField) []byte {
	if !c.h3Started {
		return qpackEncode(fields)
	}
	section, instructions, ric := c.qpackEnc.encode(fields)
	if len(instructions) > 0 {
		c.sendStreamDataLocked(c.encStreamID, instructions, false)
	}
	if ric > 0 {
		c.sentRIC[streamID] = ric
	}
	return section
}

// decodeHeaders decodes a field section, waiting (bounded) for
// encoder-stream inserts if the section is blocked on the dynamic
// table. Must not be called with c.mu held. On success it sends a
// Section Acknowledgment when the section referenced dynamic entries.
func (c *conn) decodeHeaders(streamID uint64, section []byte) ([]hpackField, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.mu.Lock()
		fields, ric, err := c.qpackDec.decode(section)
		if err == nil {
			if ric > 0 && c.h3Started {
				ack := appendPrefixedInt(nil, 0x80, 7, streamID)
				c.sendStreamDataLocked(c.decStreamID, ack, false)
				c.flushAllLocked()
			}
			c.mu.Unlock()
			return fields, nil
		}
		if !errors.Is(err, errQPACKBlocked) {
			c.mu.Unlock()
			return nil, err
		}
		if c.qpackBlocked >= qpackBlockedStreams {
			c.mu.Unlock()
			return nil, fmt.Errorf("qpack: blocked stream limit %d exceeded", qpackBlockedStreams)
		}
		c.qpackBlocked++
		notify := c.qpackNotify
		done := c.done
		c.mu.Unlock()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.mu.Lock()
			c.qpackBlocked--
			c.mu.Unlock()
			return nil, errors.New("qpack: timed out waiting for dynamic table inserts")
		}
		select {
		case <-notify:
		case <-done:
			c.mu.Lock()
			c.qpackBlocked--
			c.mu.Unlock()
			return nil, errors.New("quic: connection closed while QPACK-blocked")
		case <-time.After(remaining):
		}
		c.mu.Lock()
		c.qpackBlocked--
		c.mu.Unlock()
	}
}

func (c *conn) serveRequest(id uint64, req []byte) {
	method, path := "GET", "/"
	frames, _, _ := parseH3Frames(req)
	for _, fr := range frames {
		if fr.typ == h3FrameHeaders {
			fields, err := c.decodeHeaders(id, fr.payload)
			if err == nil {
				for _, f := range fields {
					switch f.name {
					case ":method":
						method = f.value
					case ":path":
						path = f.value
					}
				}
			}
		}
	}
	status, body := 404, []byte("not found")
	if c.handler != nil {
		status, body = c.handler(method, path)
	}
	if status == 0 {
		status = 200
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	headers := c.encodeHeadersLocked(id, []hpackField{
		{":status", strconv.Itoa(status)},
		{"content-length", strconv.Itoa(len(body))},
		{"content-type", "text/plain; charset=utf-8"},
	})
	var out []byte
	out = append(out, encodeH3Frame(h3FrameHeaders, headers)...)
	if len(body) > 0 {
		out = append(out, encodeH3Frame(h3FrameData, body)...)
	}
	c.sendStreamDataLocked(id, out, true)
	c.flushAllLocked()
}

func (c *conn) parseH3Response(streamID uint64, buf []byte) h3Response {
	frames, _, _ := parseH3Frames(buf)
	var resp h3Response
	for _, fr := range frames {
		switch fr.typ {
		case h3FrameHeaders:
			fields, err := c.decodeHeaders(streamID, fr.payload)
			if err != nil {
				return h3Response{err: err}
			}
			for _, f := range fields {
				if f.name == ":status" {
					resp.status, _ = strconv.Atoi(f.value)
				}
			}
		case h3FrameData:
			resp.body = append(resp.body, fr.payload...)
		}
	}
	if resp.status == 0 {
		resp.err = errors.New("quic: http3 response without :status")
	}
	return resp
}

// GetContext performs an HTTP/3 GET on a fresh bidirectional stream.
func (cl *Client) GetContext(ctx context.Context, path string) (int, []byte, error) {
	c := cl.c
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		c.mu.Unlock()
		if err == nil {
			err = errors.New("quic: connection closed")
		}
		return 0, nil, err
	}
	id := c.nextBidiID
	if id>>2 >= c.peerMaxStreamsBidi {
		c.queueFrameLocked(levelApp, encodeFrame(nil, &frame{typ: frameStreamsBlockedBi, max: c.peerMaxStreamsBidi}))
		c.flushAllLocked()
		c.mu.Unlock()
		return 0, nil, fmt.Errorf("quic: peer MAX_STREAMS (bidi) limit %d reached", c.peerMaxStreamsBidi)
	}
	c.nextBidiID += 4
	st := c.streamLocked(id)
	st.waiter = make(chan h3Response, 1)
	headers := c.encodeHeadersLocked(id, []hpackField{
		{":method", "GET"},
		{":scheme", "https"},
		{":path", path},
		{":authority", c.authority},
	})
	req := encodeH3Frame(h3FrameHeaders, headers)
	c.sendStreamDataLocked(id, req, true)
	c.flushAllLocked()
	waiter := st.waiter
	c.mu.Unlock()

	select {
	case resp := <-waiter:
		return resp.status, resp.body, resp.err
	case <-ctx.Done():
		return 0, nil, fmt.Errorf("quic: http3 GET %s: %w", path, ctx.Err())
	}
}

// --- QPACK (RFC 9204): static-table codec here; dynamic table and
// Huffman coding in qpack_dyn.go ---

type hpackField struct{ name, value string }

// qpackStaticTable is the RFC 9204 Appendix A static table (99 entries).
var qpackStaticTable = []hpackField{
	{":authority", ""}, {":path", "/"}, {"age", "0"}, {"content-disposition", ""},
	{"content-length", "0"}, {"cookie", ""}, {"date", ""}, {"etag", ""},
	{"if-modified-since", ""}, {"if-none-match", ""}, {"last-modified", ""},
	{"link", ""}, {"location", ""}, {"referer", ""}, {"set-cookie", ""},
	{":method", "CONNECT"}, {":method", "DELETE"}, {":method", "GET"},
	{":method", "HEAD"}, {":method", "OPTIONS"}, {":method", "POST"},
	{":method", "PUT"}, {":scheme", "http"}, {":scheme", "https"},
	{":status", "103"}, {":status", "200"}, {":status", "304"},
	{":status", "404"}, {":status", "503"}, {"accept", "*/*"},
	{"accept", "application/dns-message"}, {"accept-encoding", "gzip, deflate, br"},
	{"accept-ranges", "bytes"}, {"access-control-allow-headers", "cache-control"},
	{"access-control-allow-headers", "content-type"}, {"access-control-allow-origin", "*"},
	{"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
	{"cache-control", "max-age=604800"}, {"cache-control", "no-cache"},
	{"cache-control", "no-store"}, {"cache-control", "public, max-age=31536000"},
	{"content-encoding", "br"}, {"content-encoding", "gzip"},
	{"content-type", "application/dns-message"}, {"content-type", "application/javascript"},
	{"content-type", "application/json"}, {"content-type", "application/x-www-form-urlencoded"},
	{"content-type", "image/gif"}, {"content-type", "image/jpeg"},
	{"content-type", "image/png"}, {"content-type", "text/css"},
	{"content-type", "text/html; charset=utf-8"}, {"content-type", "text/plain"},
	{"content-type", "text/plain;charset=utf-8"}, {"range", "bytes=0-"},
	{"strict-transport-security", "max-age=31536000"},
	{"strict-transport-security", "max-age=31536000; includesubdomains"},
	{"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
	{"vary", "accept-encoding"}, {"vary", "origin"},
	{"x-content-type-options", "nosniff"}, {"x-xss-protection", "1; mode=block"},
	{":status", "100"}, {":status", "204"}, {":status", "206"}, {":status", "302"},
	{":status", "400"}, {":status", "403"}, {":status", "421"}, {":status", "425"},
	{":status", "500"}, {"accept-language", ""},
	{"access-control-allow-credentials", "FALSE"}, {"access-control-allow-credentials", "TRUE"},
	{"access-control-allow-headers", "*"}, {"access-control-allow-methods", "get"},
	{"access-control-allow-methods", "get, post, options"}, {"access-control-allow-methods", "options"},
	{"access-control-expose-headers", "content-length"}, {"access-control-request-headers", "content-type"},
	{"access-control-request-method", "get"}, {"access-control-request-method", "post"},
	{"alt-svc", "clear"}, {"authorization", ""},
	{"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
	{"early-data", "1"}, {"expect-ct", ""}, {"forwarded", ""}, {"if-range", ""},
	{"origin", ""}, {"purpose", "prefetch"}, {"server", ""},
	{"timing-allow-origin", "*"}, {"upgrade-insecure-requests", "1"},
	{"user-agent", ""}, {"x-forwarded-for", ""},
	{"x-frame-options", "deny"}, {"x-frame-options", "sameorigin"},
}

// appendPrefixedInt encodes a QPACK/HPACK prefixed integer: prefixBits low
// bits of the first byte (whose high bits are pattern), continuation bytes
// in 7-bit little-endian groups.
func appendPrefixedInt(b []byte, pattern byte, prefixBits uint, v uint64) []byte {
	max := uint64(1<<prefixBits) - 1
	if v < max {
		return append(b, pattern|byte(v))
	}
	b = append(b, pattern|byte(max))
	v -= max
	for v >= 128 {
		b = append(b, byte(v%128)+128)
		v /= 128
	}
	return append(b, byte(v))
}

func parsePrefixedInt(b []byte, prefixBits uint) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, errors.New("qpack: truncated prefixed integer")
	}
	max := uint64(1<<prefixBits) - 1
	v := uint64(b[0]) & max
	off := 1
	if v < max {
		return v, off, nil
	}
	shift := uint(0)
	for {
		if off >= len(b) {
			return 0, 0, errors.New("qpack: truncated prefixed integer")
		}
		c := b[off]
		off++
		v += uint64(c&0x7f) << shift
		shift += 7
		if c&0x80 == 0 {
			break
		}
		if shift > 56 {
			return 0, 0, errors.New("qpack: prefixed integer too large")
		}
	}
	return v, off, nil
}

func appendQPACKString(b []byte, s string) []byte {
	b = appendPrefixedInt(b, 0x00, 7, uint64(len(s))) // H=0: not Huffman
	return append(b, s...)
}

func parseQPACKString(b []byte) (string, int, error) {
	// H bit + 7-bit length prefix; Huffman-coded strings are decoded
	// with the RFC 7541 table.
	return parseQPACKStringPrefixed(b, 8)
}

// qpackEncode encodes a field section using only the static table:
// indexed field lines for exact matches, literal-with-name-reference for
// name matches, literal-with-literal-name otherwise. The required insert
// count and base are both zero (no dynamic table).
func qpackEncode(fields []hpackField) []byte {
	b := []byte{0x00, 0x00} // Required Insert Count=0, Base=0
	for _, f := range fields {
		exact, nameRef := -1, -1
		for i, e := range qpackStaticTable {
			if e.name == f.name {
				if e.value == f.value {
					exact = i
					break
				}
				if nameRef < 0 {
					nameRef = i
				}
			}
		}
		switch {
		case exact >= 0:
			// Indexed Field Line: 1 T=1 index(6+)
			b = appendPrefixedInt(b, 0xc0, 6, uint64(exact))
		case nameRef >= 0:
			// Literal With Name Reference: 01 N=0 T=1 index(4+), value
			b = appendPrefixedInt(b, 0x50, 4, uint64(nameRef))
			b = appendQPACKString(b, f.value)
		default:
			// Literal With Literal Name: 001 N=0 H=0 nameLen(3+), name, value
			b = appendPrefixedInt(b, 0x20, 3, uint64(len(f.name)))
			b = append(b, f.name...)
			b = appendQPACKString(b, f.value)
		}
	}
	return b
}

// qpackDecode decodes a static-table-only field section (Huffman
// strings supported). Dynamic-table references are explicit errors
// here; qpackDecoder.decode handles them against a dynamic table.
func qpackDecode(b []byte) ([]hpackField, error) {
	ric, n, err := parsePrefixedInt(b, 8)
	if err != nil {
		return nil, err
	}
	if ric != 0 {
		return nil, fmt.Errorf("qpack: required insert count %d needs the dynamic table (capacity advertised as 0)", ric)
	}
	b = b[n:]
	if len(b) == 0 {
		return nil, errors.New("qpack: missing base")
	}
	_, n, err = parsePrefixedInt(b, 7) // sign bit + base; base must be 0 here
	if err != nil {
		return nil, err
	}
	b = b[n:]
	var fields []hpackField
	for len(b) > 0 {
		switch {
		case b[0]&0x80 != 0: // Indexed Field Line
			if b[0]&0x40 == 0 {
				return nil, errors.New("qpack: dynamic-table indexed field line not supported")
			}
			idx, n, err := parsePrefixedInt(b, 6)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			if idx >= uint64(len(qpackStaticTable)) {
				return nil, fmt.Errorf("qpack: static index %d out of range", idx)
			}
			fields = append(fields, qpackStaticTable[idx])
		case b[0]&0xc0 == 0x40: // Literal With Name Reference
			if b[0]&0x10 == 0 {
				return nil, errors.New("qpack: dynamic-table name reference not supported")
			}
			idx, n, err := parsePrefixedInt(b, 4)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			if idx >= uint64(len(qpackStaticTable)) {
				return nil, fmt.Errorf("qpack: static index %d out of range", idx)
			}
			val, n, err := parseQPACKString(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			fields = append(fields, hpackField{qpackStaticTable[idx].name, val})
		case b[0]&0xe0 == 0x20: // Literal With Literal Name
			name, n, err := parseQPACKStringPrefixed(b, 4)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			val, n, err := parseQPACKString(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			fields = append(fields, hpackField{name, val})
		default:
			return nil, fmt.Errorf("qpack: unsupported field line representation 0x%02x (dynamic table)", b[0])
		}
	}
	return fields, nil
}
