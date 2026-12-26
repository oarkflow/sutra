// Package http1 is a from-scratch HTTP/1.1 server subset: request line
// (origin, absolute and asterisk form), headers, Content-Length and
// chunked bodies with trailers, Expect: 100-continue, HEAD, HTTP/1.0 and
// HTTP/1.1 keep-alive/close semantics, and request-smuggling guards
// (conflicting duplicate Content-Length, Content-Length together with
// Transfer-Encoding, obs-fold, whitespace before the header colon,
// missing or duplicated Host on HTTP/1.1 — an absolute-form authority
// satisfies Host). Oversized request lines get 414 and oversized header
// blocks 431; both limits are configurable via Options.
//
// TLS: set Options.TLSConfig or use ServeTLS.
//
// Bodies are buffered whole by default. For streaming, set
// Options.StreamHandler: it receives the request body as an io.Reader
// (chunked and Content-Length framing decoded incrementally, still
// capped by MaxBodyBytes) and writes the response through a
// StreamResponseWriter, which uses chunked transfer encoding on
// HTTP/1.1. Buffered replies can also opt into a chunked response with
// Reply.Metadata["chunked"]="1" (HTTP/1.1 only; HTTP/1.0 falls back to
// Content-Length).
//
// Ranges: the Range/If-Range headers reach the handler in Metadata.
// ApplyRange slices a buffered body for a single-range request;
// ApplyRanges additionally answers multi-range requests with a
// multipart/byteranges body. The server applies ranges automatically
// for GET/HEAD 200 replies when the handler sets
// Reply.Metadata["range"] to the range spec to honour, or when
// Options.ApplyRange is set and the request carried a Range header
// (If-Range is honoured against the reply's ETag metadata when both are
// present).
//
// Response trailers (buffered path): Reply.Metadata keys of the form
// "trailer:<name>" declare that trailer in the Trailer header and send
// it after the final chunk; their presence forces chunked encoding on
// HTTP/1.1. HTTP/1.0 has no trailers, so they are dropped there.
// Framing/routing names (Content-Length, Transfer-Encoding, Trailer,
// Host, Expect, Content-Type, ...) are refused as trailers.
//
// Deadlines: Options.ReadTimeout bounds reading one request (for a
// StreamHandler it also bounds how long the handler may take reading
// the body); Options.WriteTimeout bounds each response write (refreshed
// on every streaming Write).
//
// Limits, honestly: no HTTP/2 or HTTP/3, no server push, no pipelining
// beyond sequential keep-alive processing, buffered mode holds bodies
// whole in memory, only the "chunked" transfer coding is decoded
// (others get 501), and streaming responses do not emit trailers
// (buffered replies do; see above).
package http1

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol http1 {
  version "1.1" tier "B" oracle "curl"
  bearer tcp
  security none
  framing header_body { start_line, headers, body: chunked | length }
  message request { method: token, target: uri, headers, body: stream }
  map request -> rpc.call(method, target, headers, body)
  compliance { keep_alive: true, unknown_fields: preserve }
}`

// Options bounds what a single request may consume. Zero fields take the
// defaults noted on each field.
type Options struct {
	// MaxHeaderBytes caps the whole header block (request line excluded
	// from the running total once parsed, header lines and trailers
	// included). Exceeding it yields 431. Default 64 KiB.
	MaxHeaderBytes int
	// MaxBodyBytes caps the decoded request body. Exceeding it yields
	// 413. Default 32 MiB.
	MaxBodyBytes int64
	// MaxRequestLineBytes caps the request line. Exceeding it yields
	// 414. Default 8192.
	MaxRequestLineBytes int
	// MaxURIBytes, when positive, caps the request target alone.
	// Exceeding it yields 414. Default 0 (bounded only by the request
	// line limit).
	MaxURIBytes int
	// MaxHeaderCount caps the number of header fields (trailers
	// included). Exceeding it yields 431. Default 1000.
	MaxHeaderCount int
	// TLSConfig, when non-nil, serves over TLS (https).
	TLSConfig *tls.Config
	// ReadTimeout, when > 0, is the deadline for reading one request
	// (request line, headers and — in buffered mode — body; with a
	// StreamHandler it also covers the handler reading the body).
	// It also bounds idle time between keep-alive requests.
	ReadTimeout time.Duration
	// WriteTimeout, when > 0, bounds each response write. For
	// streaming responses it is refreshed on every Write/Flush, so a
	// long-lived stream is fine as long as writes keep succeeding.
	WriteTimeout time.Duration
	// StreamHandler, when non-nil, handles every request in streaming
	// mode instead of the buffered kernel.Handler. The kernel handler
	// may then be nil.
	StreamHandler StreamHandler
	// ApplyRange applies a Range request header (single or
	// multi-range; see ApplyRanges) to buffered GET/HEAD 200 replies
	// automatically (206, or 416 when unsatisfiable).
	ApplyRange bool
	// AllowMissingHost disables the HTTP/1.1 Host requirement
	// (RFC 9112 §3.2). By default a missing/empty or duplicated Host
	// on HTTP/1.1 gets 400; an absolute-form authority counts as Host.
	AllowMissingHost bool
}

// StreamRequest is one request handed to a StreamHandler. Interaction
// carries method/target/headers in Metadata as in buffered mode, with
// Body nil: the body is read from Body instead.
type StreamRequest struct {
	Interaction *kernel.Interaction
	// Body streams the decoded request body (chunked or
	// Content-Length framing), capped at Options.MaxBodyBytes;
	// reading past the cap returns kernel.ErrTooLarge. If the handler
	// returns without consuming the body, the server drains what
	// remains (bounded) or closes the connection.
	Body     io.Reader
	trailers func() map[string]string
}

// Trailers returns chunked-body trailer fields; valid after Body has
// been read to EOF (empty before that / for Content-Length bodies).
func (r *StreamRequest) Trailers() map[string]string {
	if r.trailers == nil {
		return nil
	}
	return r.trailers()
}

// StreamResponseWriter writes a streaming response. WriteHeader is
// optional: the first Write implies 200 with no extra metadata.
// Metadata entries become response headers (framing headers such as
// Content-Length/Transfer-Encoding/Connection are ignored, as in
// buffered mode). On HTTP/1.1 the body is chunked; on HTTP/1.0 it is
// written raw and the connection closes after the response.
type StreamResponseWriter interface {
	WriteHeader(status int, metadata map[string]string)
	Write(p []byte) (int, error)
	// Flush pushes buffered response bytes to the client.
	Flush() error
}

// StreamHandler handles one request with streaming request/response
// bodies. Returning an error before any Write produces a 500 (or the
// kernel.Error status); after Write it just ends the response.
type StreamHandler func(ctx context.Context, req *StreamRequest, w StreamResponseWriter) error

func defaults(o Options) Options {
	if o.MaxHeaderBytes <= 0 {
		o.MaxHeaderBytes = 64 << 10
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = 32 << 20
	}
	if o.MaxRequestLineBytes <= 0 {
		o.MaxRequestLineBytes = 8192
	}
	if o.MaxHeaderCount <= 0 {
		o.MaxHeaderCount = 1000
	}
	return o
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeTLS is ServeWithOptions with Options.TLSConfig set from cfg.
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg})
}

func ServeWithOptions(addr string, h kernel.Handler, o Options) (net.Listener, error) {
	if h == nil && o.StreamHandler == nil {
		return nil, errors.New("http1: nil handler")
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
			go serveConn(c, h, defaults(o))
		}
	}()
	return ln, nil
}

var errLineTooLong = errors.New("http1: line too long")

// readLine reads one CRLF- or LF-terminated line, refusing to buffer more
// than max bytes for it. A line longer than max yields errLineTooLong.
func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if sb.Len()+len(frag) > max {
			return "", errLineTooLong
		}
		sb.Write(frag)
		switch err {
		case nil:
			return strings.TrimRight(sb.String(), "\r\n"), nil
		case bufio.ErrBufferFull:
			continue
		default:
			if sb.Len() > 0 && errors.Is(err, io.EOF) {
				return strings.TrimRight(sb.String(), "\r\n"), nil
			}
			return "", err
		}
	}
}

func serveConn(c net.Conn, h kernel.Handler, o Options) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		if o.ReadTimeout > 0 {
			c.SetReadDeadline(time.Now().Add(o.ReadTimeout))
		}
		keep, err := handleOne(c, r, h, o)
		if err != nil || !keep {
			return
		}
	}
}

func setWriteDeadline(c net.Conn, o Options) {
	if o.WriteTimeout > 0 {
		c.SetWriteDeadline(time.Now().Add(o.WriteTimeout))
	}
}

// hasToken reports whether a comma-separated header value contains tok
// (case-insensitive), e.g. Connection: keep-alive, foo.
func hasToken(value, tok string) bool {
	for _, p := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(p), tok) {
			return true
		}
	}
	return false
}

func isTokenChar(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}

// parseField validates and splits one header/trailer line. Obs-fold
// (leading whitespace) and whitespace before the colon are rejected:
// both are classic request-smuggling vectors.
func parseField(hl string) (name, value string, ok bool) {
	if hl == "" || hl[0] == ' ' || hl[0] == '\t' {
		return "", "", false
	}
	k, v, found := strings.Cut(hl, ":")
	if !found || !isToken(k) {
		return "", "", false
	}
	return strings.ToLower(k), strings.TrimSpace(v), true
}

func handleOne(c net.Conn, r *bufio.Reader, h kernel.Handler, o Options) (bool, error) {
	line, err := readLine(r, o.MaxRequestLineBytes)
	if errors.Is(err, errLineTooLong) {
		writeResponse(c, "HTTP/1.1", 414, nil, []byte("uri too long"), false, false)
		return false, kernel.ErrTooLarge
	}
	if err != nil {
		return false, err
	}
	if line == "" { // tolerate one leading blank line (RFC 9112 §2.2)
		line, err = readLine(r, o.MaxRequestLineBytes)
		if errors.Is(err, errLineTooLong) {
			writeResponse(c, "HTTP/1.1", 414, nil, []byte("uri too long"), false, false)
			return false, kernel.ErrTooLarge
		}
		if err != nil {
			return false, err
		}
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !isToken(parts[0]) || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/") {
		writeResponse(c, "HTTP/1.1", 400, nil, []byte("malformed request line"), false, false)
		return false, kernel.ErrMalformed
	}
	method, target, version := parts[0], parts[1], parts[2]
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		writeResponse(c, "HTTP/1.1", 505, nil, []byte("http version not supported"), false, false)
		return false, kernel.ErrMalformed
	}
	if o.MaxURIBytes > 0 && len(target) > o.MaxURIBytes {
		writeResponse(c, version, 414, nil, []byte("uri too long"), false, false)
		return false, kernel.ErrTooLarge
	}

	// Header block. Duplicates are joined with ", " for Metadata, but
	// Content-Length values are also kept separately for the smuggling
	// check below.
	headers := map[string]string{}
	var contentLengths []string
	var hostValues []string
	total, count := 0, 0
	for {
		hl, err := readLine(r, o.MaxHeaderBytes)
		if errors.Is(err, errLineTooLong) {
			writeResponse(c, version, 431, nil, []byte("headers too large"), false, false)
			return false, kernel.ErrTooLarge
		}
		if err != nil {
			return false, err
		}
		total += len(hl) + 2
		if total > o.MaxHeaderBytes {
			writeResponse(c, version, 431, nil, []byte("headers too large"), false, false)
			return false, kernel.ErrTooLarge
		}
		if hl == "" {
			break
		}
		count++
		if count > o.MaxHeaderCount {
			writeResponse(c, version, 431, nil, []byte("too many headers"), false, false)
			return false, kernel.ErrTooLarge
		}
		k, v, ok := parseField(hl)
		if !ok {
			writeResponse(c, version, 400, nil, []byte("malformed header"), false, false)
			return false, kernel.ErrMalformed
		}
		if k == "content-length" {
			contentLengths = append(contentLengths, v)
		}
		if k == "host" {
			hostValues = append(hostValues, v)
		}
		if prev, dup := headers[k]; dup {
			headers[k] = prev + ", " + v
		} else {
			headers[k] = v
		}
	}

	// Host requirement (RFC 9112 §3.2): HTTP/1.1 requests must carry
	// exactly one non-empty Host, unless the absolute-form authority
	// provides it. Duplicated Host is ambiguous routing: reject.
	if version == "HTTP/1.1" && !o.AllowMissingHost {
		_, _, absHost, _ := splitTarget(target)
		if len(hostValues) > 1 || (len(hostValues) == 0 && absHost == "") ||
			(len(hostValues) == 1 && hostValues[0] == "") {
			writeResponse(c, version, 400, nil, []byte("missing or duplicate host"), false, false)
			return false, kernel.ErrMalformed
		}
	}

	// Request-smuggling guards (RFC 9112 §6.3): Transfer-Encoding and
	// Content-Length together, or duplicate Content-Length fields that
	// disagree, are ambiguous framing and must be rejected, not guessed.
	te, hasTE := headers["transfer-encoding"]
	if hasTE && len(contentLengths) > 0 {
		writeResponse(c, version, 400, nil, []byte("content-length with transfer-encoding"), false, false)
		return false, kernel.ErrMalformed
	}
	var contentLength int64 = -1
	for _, v := range contentLengths {
		for _, piece := range strings.Split(v, ",") {
			piece = strings.TrimSpace(piece)
			n, perr := parseContentLength(piece)
			if perr != nil {
				writeResponse(c, version, 400, nil, []byte("bad content-length"), false, false)
				return false, kernel.ErrMalformed
			}
			if contentLength >= 0 && n != contentLength {
				writeResponse(c, version, 400, nil, []byte("conflicting content-length"), false, false)
				return false, kernel.ErrMalformed
			}
			contentLength = n
		}
	}
	chunked := false
	if hasTE {
		codings := strings.Split(te, ",")
		last := strings.TrimSpace(codings[len(codings)-1])
		if !strings.EqualFold(last, "chunked") {
			// A transfer coding we cannot decode (or chunked not in
			// final position): framing is unknowable to us.
			writeResponse(c, version, 501, nil, []byte("transfer-encoding not supported"), false, false)
			return false, kernel.ErrMalformed
		}
		chunked = true
	}

	// Expect: 100-continue must be answered before the body is read so
	// the client knows to send it; unknown expectations get 417.
	if exp, ok := headers["expect"]; ok {
		if hasToken(exp, "100-continue") {
			if chunked || contentLength > 0 {
				if _, err := io.WriteString(c, version+" 100 Continue\r\n\r\n"); err != nil {
					return false, err
				}
			}
		} else {
			writeResponse(c, version, 417, nil, []byte("expectation failed"), false, false)
			return false, kernel.ErrMalformed
		}
	}

	// Close semantics are needed before the body branch (streaming
	// responses on HTTP/1.0 must close). Computed here, used below.
	connHdr := headers["connection"]
	keep := false
	if version == "HTTP/1.1" {
		keep = !hasToken(connHdr, "close")
	} else {
		keep = hasToken(connHdr, "keep-alive") && !hasToken(connHdr, "close")
	}

	path, query, absHost, ok := splitTarget(target)
	if !ok {
		writeResponse(c, version, 400, nil, []byte("malformed request target"), false, false)
		return false, kernel.ErrMalformed
	}
	md := map[string]string{"method": method, "version": version}
	for k, v := range headers {
		md[k] = v
	}
	if v, ok := headers["range"]; ok {
		md["range"] = v
	}
	if v, ok := headers["if-range"]; ok {
		md["if-range"] = v
	}
	if query != "" {
		md["query"] = query
	}
	if absHost != "" {
		md["absolute-form-host"] = absHost
		if _, hasHost := headers["host"]; !hasHost {
			md["host"] = absHost
		}
	}

	if o.StreamHandler != nil {
		return handleStream(c, r, o, streamParams{
			method: method, target: target, path: path, version: version,
			md: md, chunked: chunked, contentLength: contentLength, keep: keep,
		})
	}

	var body []byte
	var trailers map[string]string
	if chunked {
		var err error
		body, trailers, err = readChunked(r, o.MaxBodyBytes, o)
		if err != nil {
			status := 400
			if errors.Is(err, kernel.ErrTooLarge) {
				status = 413
			}
			writeResponse(c, version, status, nil, []byte(err.Error()), false, false)
			return false, err
		}
	} else if contentLength >= 0 {
		if contentLength > o.MaxBodyBytes {
			writeResponse(c, version, 413, nil, []byte("body too large"), false, false)
			return false, kernel.ErrTooLarge
		}
		body = make([]byte, contentLength)
		if _, err := io.ReadFull(r, body); err != nil {
			return false, err
		}
	}

	for k, v := range trailers {
		md["trailer:"+k] = v
	}

	reply, herr := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "http1", Kind: kernel.KindRequestReply, Operation: "rpc.call",
		Target: path, Metadata: md, Args: []string{method, target}, Body: body,
	})
	status := 200
	var rbody []byte
	var rmd map[string]string
	if herr != nil {
		status = 500
		var ke *kernel.Error
		if errors.As(herr, &ke) && ke.Status != 0 {
			status = ke.Status
		}
		rbody = []byte(herr.Error())
	} else if reply != nil {
		if reply.Status != 0 {
			status = reply.Status
		}
		rbody = reply.Body
		rmd = reply.Metadata
	}
	// Server-side range application (single range, GET/HEAD, 200):
	// triggered by Reply.Metadata["range"] or Options.ApplyRange with
	// a request Range header. The triggering metadata keys are not
	// emitted as headers.
	rangeSpec := ""
	if rmd != nil {
		rangeSpec = rmd["range"]
	}
	if rangeSpec == "" && o.ApplyRange {
		rangeSpec = headers["range"]
		if ifRange := headers["if-range"]; ifRange != "" && rmd != nil {
			if etag := rmd["etag"]; etag != "" && etag != ifRange {
				rangeSpec = "" // representation changed: send it whole
			}
		}
	}
	if rangeSpec != "" && status == 200 && (method == "GET" || method == "HEAD") {
		ct := ""
		if rmd != nil {
			ct = rmd["content-type"]
		}
		if sliced, outCT, contentRange, rstatus, applied := ApplyRanges(rbody, rangeSpec, ct); applied {
			if rmd == nil {
				rmd = map[string]string{}
			}
			if contentRange != "" {
				rmd["content-range"] = contentRange
			} else {
				delete(rmd, "content-range")
			}
			if outCT != "" {
				rmd["content-type"] = outCT
			}
			rmd["accept-ranges"] = "bytes"
			status = rstatus
			rbody = sliced
		}
	}
	chunkedResp := version == "HTTP/1.1" && rmd != nil && rmd["chunked"] == "1" &&
		status != 204 && status != 304
	if version == "HTTP/1.1" && status != 204 && status != 304 &&
		len(responseTrailers(rmd)) > 0 {
		chunkedResp = true // trailers need chunked framing
	}
	setWriteDeadline(c, o)
	// HEAD: identical headers to GET (including the Content-Length the
	// body would have had), but no body bytes. A chunked HEAD sends
	// the terminating chunk only.
	writeResponseMode(c, version, status, rmd, rbody, keep, method == "HEAD", chunkedResp)
	return keep, nil
}

// ApplyRange slices body for a single-range Range header value
// ("bytes=START-END", "bytes=START-", "bytes=-SUFFIX"). It returns the
// sliced body, the Content-Range value, and the status to send (206, or
// 416 with an empty body when the range is unsatisfiable). applied is
// false — send the full body with 200 — for absent, malformed,
// non-bytes, or multi-range values, per RFC 9110 §14.2 (a server may
// ignore Range).
func ApplyRange(body []byte, rangeHeader string) (sliced []byte, contentRange string, status int, applied bool) {
	spec := strings.TrimSpace(rangeHeader)
	unit, rest, ok := strings.Cut(spec, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") {
		return nil, "", 0, false
	}
	rest = strings.TrimSpace(rest)
	if strings.Contains(rest, ",") {
		return nil, "", 0, false // multi-range: not applied
	}
	startStr, endStr, ok := strings.Cut(rest, "-")
	if !ok {
		return nil, "", 0, false
	}
	startStr, endStr = strings.TrimSpace(startStr), strings.TrimSpace(endStr)
	size := int64(len(body))
	unsatisfiable := func() ([]byte, string, int, bool) {
		return nil, fmt.Sprintf("bytes */%d", size), 416, true
	}
	var start, end int64
	if startStr == "" {
		// Suffix range: last N bytes.
		n, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || n < 0 {
			return nil, "", 0, false
		}
		if n == 0 || size == 0 {
			return unsatisfiable()
		}
		if n > size {
			n = size
		}
		start, end = size-n, size-1
	} else {
		var err error
		start, err = strconv.ParseInt(startStr, 10, 64)
		if err != nil || start < 0 {
			return nil, "", 0, false
		}
		if start >= size {
			return unsatisfiable()
		}
		end = size - 1
		if endStr != "" {
			end, err = strconv.ParseInt(endStr, 10, 64)
			if err != nil || end < start {
				return nil, "", 0, false
			}
			if end >= size {
				end = size - 1
			}
		}
	}
	return body[start : end+1],
		fmt.Sprintf("bytes %d-%d/%d", start, end, size), 206, true
}

func parseContentLength(s string) (int64, error) {
	if s == "" {
		return 0, kernel.ErrMalformed
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, kernel.ErrMalformed
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// splitTarget reduces a request target to path and query. Absolute-form
// (http://host/path?x) yields the path, with the authority returned
// separately; asterisk-form "*" passes through as the path.
func splitTarget(target string) (path, query, absHost string, ok bool) {
	rest := target
	if i := strings.Index(rest, "://"); i > 0 && isScheme(rest[:i]) {
		rest = rest[i+3:]
		// Authority runs to the first '/', '?' or '#'.
		j := strings.IndexAny(rest, "/?#")
		if j < 0 {
			absHost, rest = rest, "/"
		} else {
			absHost, rest = rest[:j], rest[j:]
			if rest[0] != '/' {
				rest = "/" + rest
			}
		}
		if absHost == "" {
			return "", "", "", false
		}
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i] // fragments should not arrive; drop defensively
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query, rest = rest[i+1:], rest[:i]
	}
	if rest == "" {
		rest = "/"
	}
	return rest, query, absHost, true
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		alpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && !(b >= '0' && b <= '9') && b != '+' && b != '-' && b != '.' {
			return false
		}
	}
	return len(s) > 0
}

// readChunked decodes a chunked body and returns any trailer fields.
// Framing fields (Content-Length, Transfer-Encoding, Host, Trailer,
// Expect) in trailers are rejected: they are smuggling vectors and
// RFC 9110 §6.5.1 forbids them there.
func readChunked(r *bufio.Reader, max int64, o Options) ([]byte, map[string]string, error) {
	var out []byte
	for {
		line, err := readLine(r, 8192)
		if err != nil {
			return nil, nil, err
		}
		sizeStr, _, _ := strings.Cut(line, ";") // chunk extensions ignored
		sizeStr = strings.TrimSpace(sizeStr)
		n, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil || n < 0 || sizeStr == "" {
			return nil, nil, kernel.ErrMalformed
		}
		if n == 0 {
			trailers := map[string]string{}
			total, count := 0, 0
			for {
				tl, err := readLine(r, o.MaxHeaderBytes)
				if errors.Is(err, errLineTooLong) {
					return nil, nil, kernel.ErrTooLarge
				}
				if err != nil {
					return nil, nil, err
				}
				total += len(tl) + 2
				if total > o.MaxHeaderBytes {
					return nil, nil, kernel.ErrTooLarge
				}
				if tl == "" {
					return out, trailers, nil
				}
				count++
				if count > o.MaxHeaderCount {
					return nil, nil, kernel.ErrTooLarge
				}
				k, v, ok := parseField(tl)
				if !ok {
					return nil, nil, kernel.ErrMalformed
				}
				switch k {
				case "content-length", "transfer-encoding", "host", "trailer", "expect":
					return nil, nil, kernel.ErrMalformed
				}
				if prev, dup := trailers[k]; dup {
					trailers[k] = prev + ", " + v
				} else {
					trailers[k] = v
				}
			}
		}
		if int64(len(out))+n > max {
			return nil, nil, kernel.ErrTooLarge
		}
		chunk := make([]byte, n+2)
		if _, err := io.ReadFull(r, chunk); err != nil {
			return nil, nil, err
		}
		if chunk[n] != '\r' || chunk[n+1] != '\n' {
			return nil, nil, kernel.ErrMalformed
		}
		out = append(out, chunk[:n]...)
	}
}

var statusText = map[int]string{
	100: "Continue", 101: "Switching Protocols",
	200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
	206: "Partial Content",
	301: "Moved Permanently", 302: "Found", 303: "See Other",
	304: "Not Modified", 307: "Temporary Redirect", 308: "Permanent Redirect",
	400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
	404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout",
	409: "Conflict", 410: "Gone", 411: "Length Required",
	413: "Payload Too Large", 414: "URI Too Long",
	416: "Range Not Satisfiable", 417: "Expectation Failed",
	426: "Upgrade Required", 431: "Request Header Fields Too Large",
	500: "Internal Server Error", 501: "Not Implemented",
	502: "Bad Gateway", 503: "Service Unavailable",
	505: "HTTP Version Not Supported",
}

// writeResponse writes status, handler metadata as headers, and body.
// headOnly suppresses the body bytes while keeping the Content-Length
// the body would have had (HEAD semantics).
func writeResponse(c net.Conn, version string, status int, md map[string]string, body []byte, keep, headOnly bool) {
	writeResponseMode(c, version, status, md, body, keep, headOnly, false)
}

// forbiddenTrailers are field names that must never appear as
// trailers (RFC 9110 §6.5.1: framing, routing, request modifiers,
// authentication and content-negotiation fields).
var forbiddenTrailers = map[string]bool{
	"content-length": true, "transfer-encoding": true, "trailer": true,
	"host": true, "expect": true, "content-type": true,
	"content-encoding": true, "content-range": true, "te": true,
	"authorization": true, "cookie": true, "set-cookie": true,
	"cache-control": true, "pragma": true, "connection": true,
	"chunked": true, "range": true,
}

type trailerField struct{ name, value string }

// responseTrailers extracts valid "trailer:<name>" metadata entries,
// sorted by name for deterministic output. Invalid names/values and
// forbidden fields are dropped rather than emitted.
func responseTrailers(md map[string]string) []trailerField {
	var out []trailerField
	seen := map[string]bool{}
	for k, v := range md {
		name, ok := strings.CutPrefix(strings.ToLower(k), "trailer:")
		if !ok || !isToken(name) || forbiddenTrailers[name] || seen[name] ||
			strings.ContainsAny(v, "\r\n") {
			continue
		}
		seen[name] = true
		out = append(out, trailerField{canonicalHeaderKey(name), v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// writeResponseMode is writeResponse with optional chunked transfer
// encoding (HTTP/1.1). In chunked mode no Content-Length is sent; a
// headOnly chunked response sends only the terminating chunk.
// "trailer:<name>" metadata is declared in the Trailer header and
// sent after the final chunk in chunked mode; without chunked
// framing (HTTP/1.0, 204/304) trailers cannot be sent and are dropped.
func writeResponseMode(c net.Conn, version string, status int, md map[string]string, body []byte, keep, headOnly, chunked bool) {
	text := statusText[status]
	if text == "" {
		text = "Status"
	}
	if version == "" {
		version = "HTTP/1.1"
	}
	// 204/304 must not carry a body.
	noBody := status == 204 || status == 304
	declared := len(body)
	if noBody {
		declared = 0
	}
	trailers := responseTrailers(md)
	if !chunked || noBody {
		trailers = nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d %s\r\n", version, status, text)
	hasCT, hasDate := false, false
	for k, v := range md {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "connection" || lk == "transfer-encoding" ||
			lk == "chunked" || lk == "range" || lk == "trailer" ||
			strings.HasPrefix(lk, "trailer:") {
			continue // framing/control metadata, never response headers
		}
		if !isToken(k) || strings.ContainsAny(v, "\r\n") {
			continue // never let handler metadata split the response
		}
		if lk == "content-type" {
			hasCT = true
		}
		if lk == "date" {
			hasDate = true
		}
		fmt.Fprintf(&b, "%s: %s\r\n", canonicalHeaderKey(k), v)
	}
	if !hasDate {
		fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(httpTimeFormat))
	}
	if !hasCT && !noBody {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	}
	if chunked && !noBody {
		b.WriteString("Transfer-Encoding: chunked\r\n")
		if len(trailers) > 0 {
			names := make([]string, len(trailers))
			for i, t := range trailers {
				names[i] = t.name
			}
			fmt.Fprintf(&b, "Trailer: %s\r\n", strings.Join(names, ", "))
		}
	} else {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", declared)
	}
	if keep {
		b.WriteString("Connection: keep-alive\r\n")
	} else {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	c.Write([]byte(b.String()))
	if chunked && !noBody {
		if !headOnly && len(body) > 0 {
			fmt.Fprintf(c, "%x\r\n", len(body))
			c.Write(body)
			io.WriteString(c, "\r\n")
		}
		io.WriteString(c, "0\r\n")
		for _, t := range trailers {
			fmt.Fprintf(c, "%s: %s\r\n", t.name, t.value)
		}
		io.WriteString(c, "\r\n")
		return
	}
	if !headOnly && !noBody && len(body) > 0 {
		c.Write(body)
	}
}

// canonicalHeaderKey renders a metadata key as a canonical HTTP header
// name ("content-range" -> "Content-Range").
func canonicalHeaderKey(k string) string {
	parts := strings.Split(k, "-")
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = strings.ToUpper(part[:1]) + strings.ToLower(part[1:])
	}
	return strings.Join(parts, "-")
}

const httpTimeFormat = "Mon, 02 Jan 2006 15:04:05 GMT"

// Do is a minimal client helper for tests/examples.
func Do(addr, method, path string, body []byte) (int, map[string]string, []byte, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return 0, nil, nil, err
	}
	defer c.Close()
	return doOnConn(c, addr, method, path, body)
}

func doOnConn(c net.Conn, addr, method, path string, body []byte) (int, map[string]string, []byte, error) {
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", method, path, addr, len(body))
	if len(body) > 0 {
		c.Write(body)
	}
	r := bufio.NewReader(c)
	for {
		status, headers, err := readResponseHead(r)
		if err != nil {
			return 0, nil, nil, err
		}
		if status >= 100 && status < 200 && status != 101 {
			continue // interim response, e.g. 100 Continue
		}
		var rbody []byte
		switch {
		case method == "HEAD" || status == 204 || status == 304:
			// Headers only; Content-Length describes a body that
			// is not sent.
		case strings.Contains(strings.ToLower(headers["transfer-encoding"]), "chunked"):
			var trailers map[string]string
			rbody, trailers, err = readChunked(r, 32<<20, defaults(Options{}))
			for k, v := range trailers {
				headers["trailer:"+k] = v
			}
		default:
			if cl := headers["content-length"]; cl != "" {
				n, perr := strconv.ParseInt(cl, 10, 64)
				if perr != nil || n < 0 {
					return status, headers, nil, kernel.ErrMalformed
				}
				rbody = make([]byte, n)
				_, err = io.ReadFull(r, rbody)
			} else {
				rbody, err = io.ReadAll(r)
			}
		}
		return status, headers, rbody, err
	}
}

func readResponseHead(r *bufio.Reader) (int, map[string]string, error) {
	line, err := readLine(r, 65536)
	if err != nil {
		return 0, nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return 0, nil, kernel.ErrMalformed
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, kernel.ErrMalformed
	}
	headers := map[string]string{}
	for {
		hl, err := readLine(r, 65536)
		if err != nil {
			return 0, nil, err
		}
		if hl == "" {
			break
		}
		k, v, _ := strings.Cut(hl, ":")
		headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return status, headers, nil
}
