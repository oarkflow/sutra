package http1

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

type streamParams struct {
	method, target, path, version string
	md                            map[string]string
	chunked                       bool
	contentLength                 int64
	keep                          bool
}

// handleStream runs Options.StreamHandler for one request. The request
// body is exposed as a decoding reader; the response is written through
// a chunked (HTTP/1.1) or raw-close (HTTP/1.0) writer.
func handleStream(c net.Conn, r *bufio.Reader, o Options, p streamParams) (bool, error) {
	var body io.Reader
	var trailersFn func() map[string]string
	var drain func() bool // true when the body was fully consumed/drained
	switch {
	case p.chunked:
		cr := &chunkReader{r: r, max: o.MaxBodyBytes, o: o}
		body = cr
		trailersFn = func() map[string]string { return cr.trailers }
		drain = func() bool {
			_, err := io.Copy(io.Discard, cr)
			return err == nil && cr.done
		}
	case p.contentLength > 0:
		if p.contentLength > o.MaxBodyBytes {
			writeResponse(c, p.version, 413, nil, []byte("body too large"), false, false)
			return false, kernel.ErrTooLarge
		}
		lr := &io.LimitedReader{R: r, N: p.contentLength}
		body = lr
		drain = func() bool {
			_, err := io.Copy(io.Discard, lr)
			return err == nil && lr.N == 0
		}
	default:
		body = strings.NewReader("")
		drain = func() bool { return true }
	}

	req := &StreamRequest{
		Interaction: &kernel.Interaction{
			Protocol: "http1", Kind: kernel.KindRequestReply, Operation: "rpc.call",
			Target: p.path, Metadata: p.md, Args: []string{p.method, p.target},
		},
		Body:     body,
		trailers: trailersFn,
	}
	w := &streamWriter{c: c, o: o, version: p.version, keep: p.keep, headOnly: p.method == "HEAD"}
	herr := o.StreamHandler(context.Background(), req, w)
	// Whatever the handler left unread must be drained before the next
	// request on this connection can be parsed; if that fails (or the
	// handler errored mid-body), close instead of guessing framing.
	consumed := drain()
	if herr != nil && !w.sentHead {
		status := 500
		var ke *kernel.Error
		if errors.As(herr, &ke) && ke.Status != 0 {
			status = ke.Status
		}
		setWriteDeadline(c, o)
		writeResponse(c, p.version, status, nil, []byte(herr.Error()), p.keep && consumed, false)
		return p.keep && consumed, nil
	}
	if err := w.finish(); err != nil {
		return false, err
	}
	keep := p.keep && consumed && !w.mustClose
	return keep, nil
}

// streamWriter implements StreamResponseWriter.
type streamWriter struct {
	c         net.Conn
	o         Options
	version   string
	keep      bool
	headOnly  bool
	status    int
	metadata  map[string]string
	wroteHead bool // WriteHeader called (or implied)
	sentHead  bool // header bytes on the wire
	chunked   bool
	mustClose bool
	buf       []byte // pending chunk payload, flushed on Flush/large Write
	err       error
}

func (w *streamWriter) WriteHeader(status int, metadata map[string]string) {
	if w.wroteHead {
		return
	}
	w.wroteHead = true
	w.status = status
	w.metadata = metadata
}

func (w *streamWriter) sendHead() error {
	if w.sentHead {
		return w.err
	}
	if !w.wroteHead {
		w.WriteHeader(200, nil)
	}
	w.sentHead = true
	status := w.status
	if status == 0 {
		status = 200
	}
	noBody := status == 204 || status == 304
	w.chunked = w.version == "HTTP/1.1" && !noBody
	w.mustClose = !w.chunked && !noBody // HTTP/1.0 raw body: close delimits it
	text := statusText[status]
	if text == "" {
		text = "Status"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %d %s\r\n", w.version, status, text)
	hasCT, hasDate := false, false
	for k, v := range w.metadata {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "connection" || lk == "transfer-encoding" ||
			lk == "chunked" || lk == "range" {
			continue
		}
		if !isToken(k) || strings.ContainsAny(v, "\r\n") {
			continue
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
	if w.chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n")
	} else if noBody {
		b.WriteString("Content-Length: 0\r\n")
	}
	if w.keep && !w.mustClose {
		b.WriteString("Connection: keep-alive\r\n")
	} else {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	setWriteDeadline(w.c, w.o)
	_, w.err = io.WriteString(w.c, b.String())
	return w.err
}

func (w *streamWriter) Write(p []byte) (int, error) {
	if err := w.sendHead(); err != nil {
		return 0, err
	}
	if w.headOnly || w.status == 204 || w.status == 304 {
		return len(p), nil // HEAD/204/304: count but do not send
	}
	w.buf = append(w.buf, p...)
	if len(w.buf) >= 32<<10 {
		if err := w.Flush(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (w *streamWriter) Flush() error {
	if err := w.sendHead(); err != nil {
		return err
	}
	if len(w.buf) == 0 {
		return nil
	}
	setWriteDeadline(w.c, w.o)
	var err error
	if w.chunked {
		if _, err = fmt.Fprintf(w.c, "%x\r\n", len(w.buf)); err == nil {
			if _, err = w.c.Write(w.buf); err == nil {
				_, err = io.WriteString(w.c, "\r\n")
			}
		}
	} else {
		_, err = w.c.Write(w.buf)
	}
	w.buf = w.buf[:0]
	if err != nil {
		w.err = err
	}
	return err
}

// finish flushes and terminates a chunked response.
func (w *streamWriter) finish() error {
	if err := w.Flush(); err != nil {
		return err
	}
	if w.chunked {
		setWriteDeadline(w.c, w.o)
		if _, err := io.WriteString(w.c, "0\r\n\r\n"); err != nil {
			return err
		}
	}
	return nil
}

// chunkReader decodes a chunked request body incrementally, enforcing
// the same trailer rules as the buffered decoder (readChunked).
type chunkReader struct {
	r        *bufio.Reader
	o        Options
	max      int64
	total    int64
	remain   int64 // bytes left in current chunk (excluding trailing CRLF)
	needCRLF bool
	done     bool
	err      error
	trailers map[string]string
}

func (cr *chunkReader) Read(p []byte) (int, error) {
	if cr.err != nil {
		return 0, cr.err
	}
	if cr.done {
		return 0, io.EOF
	}
	for cr.remain == 0 {
		if cr.needCRLF {
			var crlf [2]byte
			if _, err := io.ReadFull(cr.r, crlf[:]); err != nil {
				cr.err = err
				return 0, err
			}
			if crlf[0] != '\r' || crlf[1] != '\n' {
				cr.err = kernel.ErrMalformed
				return 0, cr.err
			}
			cr.needCRLF = false
		}
		line, err := readLine(cr.r, 8192)
		if err != nil {
			cr.err = err
			return 0, err
		}
		sizeStr, _, _ := strings.Cut(line, ";")
		sizeStr = strings.TrimSpace(sizeStr)
		n, perr := strconv.ParseInt(sizeStr, 16, 64)
		if perr != nil || n < 0 || sizeStr == "" {
			cr.err = kernel.ErrMalformed
			return 0, cr.err
		}
		if n == 0 {
			if err := cr.readTrailers(); err != nil {
				cr.err = err
				return 0, err
			}
			cr.done = true
			return 0, io.EOF
		}
		cr.total += n
		if cr.total > cr.max {
			cr.err = kernel.ErrTooLarge
			return 0, cr.err
		}
		cr.remain = n
	}
	if int64(len(p)) > cr.remain {
		p = p[:cr.remain]
	}
	n, err := cr.r.Read(p)
	cr.remain -= int64(n)
	if cr.remain == 0 {
		cr.needCRLF = true
	}
	if err != nil && n == 0 {
		cr.err = err
	}
	return n, err
}

func (cr *chunkReader) readTrailers() error {
	cr.trailers = map[string]string{}
	total, count := 0, 0
	for {
		tl, err := readLine(cr.r, cr.o.MaxHeaderBytes)
		if errors.Is(err, errLineTooLong) {
			return kernel.ErrTooLarge
		}
		if err != nil {
			return err
		}
		total += len(tl) + 2
		if total > cr.o.MaxHeaderBytes {
			return kernel.ErrTooLarge
		}
		if tl == "" {
			return nil
		}
		count++
		if count > cr.o.MaxHeaderCount {
			return kernel.ErrTooLarge
		}
		k, v, ok := parseField(tl)
		if !ok {
			return kernel.ErrMalformed
		}
		switch k {
		case "content-length", "transfer-encoding", "host", "trailer", "expect":
			return kernel.ErrMalformed
		}
		if prev, dup := cr.trailers[k]; dup {
			cr.trailers[k] = prev + ", " + v
		} else {
			cr.trailers[k] = v
		}
	}
}

// DoTLS is Do over TLS with the given client config.
func DoTLS(addr, method, path string, body []byte, cfg *tls.Config) (int, map[string]string, []byte, error) {
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return 0, nil, nil, err
	}
	defer c.Close()
	return doOnConn(c, addr, method, path, body)
}
