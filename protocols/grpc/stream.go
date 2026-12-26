package grpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// Streaming over HTTP/2. A StreamHandler receives messages
// incrementally (Recv blocks for the next frame; io.EOF means the
// client half-closed) and sends replies as they are produced (Send
// writes and flushes one frame immediately), so server-streaming,
// client-streaming and bidirectional calls interleave on the wire
// instead of batching. Register one via H2Options.StreamHandler
// (all methods) or H2Options.StreamHandlers (per "service/method",
// taking precedence); methods without a stream handler fall back to
// the kernel handler, which is also driven incrementally (one
// Interaction per request frame, reply flushed before the next frame
// is read).
//
// Client side: NewClientStream returns a ClientStream with Send /
// CloseSend / Recv; Send and Recv may run in different goroutines
// for bidirectional calls. Messages remain opaque bytes, as
// everywhere in this package.

// StreamHandler handles one streaming (or unary) call.
type StreamHandler func(ctx context.Context, stream *ServerStream) error

// ServerStream is one in-flight call on the server side.
type ServerStream struct {
	ctx      context.Context
	service  string
	method   string
	metadata map[string]string
	body     io.Reader
	w        http.ResponseWriter
	limit    int

	mu        sync.Mutex
	wroteHead bool
	header    map[string]string
	trailers  map[string]string
	status    int
	statusMsg string
	recvCount int
	sendCount int
}

func (s *ServerStream) Context() context.Context { return s.ctx }
func (s *ServerStream) Service() string          { return s.service }
func (s *ServerStream) Method() string           { return s.method }

// Metadata returns the request headers (lower-cased, comma-joined).
func (s *ServerStream) Metadata() map[string]string {
	out := make(map[string]string, len(s.metadata))
	for k, v := range s.metadata {
		out[k] = v
	}
	return out
}

// SetHeader sets response headers; only effective before the first
// Send. Framing headers are ignored.
func (s *ServerStream) SetHeader(md map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wroteHead {
		return
	}
	if s.header == nil {
		s.header = map[string]string{}
	}
	for k, v := range md {
		s.header[k] = v
	}
}

// SetTrailer sets custom response trailers (sent after the final
// message). Names are declared in the Trailer header when set before
// the first Send; later names still ride as trailers when the
// transport allows, but declaration is the reliable path.
func (s *ServerStream) SetTrailer(md map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trailers == nil {
		s.trailers = map[string]string{}
	}
	for k, v := range md {
		s.trailers[k] = v
	}
}

// SetStatus sets the final grpc-status/grpc-message, overriding the
// OK default (a handler error overrides both; see serveGRPC).
func (s *ServerStream) SetStatus(code int, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.statusMsg = code, message
}

// Recv reads the next request message, blocking until a frame
// arrives. io.EOF means the client half-closed cleanly.
func (s *ServerStream) Recv() ([]byte, error) {
	msg, err := DecodeGzipFrameLimit(s.body, s.limit)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.recvCount++
	s.mu.Unlock()
	return msg, nil
}

// RecvMsg is an alias for Recv (grpc-go naming).
func (s *ServerStream) RecvMsg() ([]byte, error) { return s.Recv() }

func (s *ServerStream) sendHeadLocked() {
	if s.wroteHead {
		return
	}
	s.wroteHead = true
	// Declare custom trailers alongside the status trailers.
	declared := []string{"Grpc-Status", "Grpc-Message"}
	for k := range s.trailers {
		declared = append(declared, http.CanonicalHeaderKey(k))
	}
	s.w.Header().Set("Trailer", strings.Join(declared, ", "))
	for k, v := range s.header {
		switch strings.ToLower(k) {
		case "content-type", "content-length", "trailer", "grpc-status", "grpc-message":
		default:
			s.w.Header().Set(k, v)
		}
	}
	s.w.WriteHeader(http.StatusOK)
}

// Send writes one response message and flushes it immediately.
func (s *ServerStream) Send(msg []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendHeadLocked()
	if _, err := s.w.Write(EncodeFrame(msg, false)); err != nil {
		return err
	}
	if f, ok := s.w.(http.Flusher); ok {
		f.Flush()
	}
	s.sendCount++
	return nil
}

// SendMsg is an alias for Send (grpc-go naming).
func (s *ServerStream) SendMsg(msg []byte) error { return s.Send(msg) }

// finish writes the head (if never sent) and the status trailers.
// It returns the final status code.
func (s *ServerStream) finish(status int, statusMsg string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if status == OK && s.status != OK {
		status, statusMsg = s.status, s.statusMsg
	}
	s.sendHeadLocked()
	for k, v := range s.trailers {
		s.w.Header().Set(http.CanonicalHeaderKey(k), v)
	}
	s.w.Header().Set("Grpc-Status", strconv.Itoa(status))
	if statusMsg != "" {
		s.w.Header().Set("Grpc-Message", percentEncode(statusMsg))
	}
	return status
}

func (s *ServerStream) counts() (recv, sent int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recvCount, s.sendCount
}

// ---- client streaming ----

type streamResponse struct {
	resp *http.Response
	err  error
}

// ClientStream is one in-flight call on the client side. Send and
// Recv may be called from different goroutines; Recv must not be
// called concurrently with itself, nor Send with itself.
type ClientStream struct {
	pw       *io.PipeWriter
	respCh   chan streamResponse
	cancel   context.CancelFunc
	limit    int
	sendMu   sync.Mutex
	closed   bool
	resp     *http.Response
	respErr  error
	once     sync.Once
	trailer  map[string]string
	finished bool
}

// NewClientStream starts a streaming call. The request body is an
// io.Pipe fed by Send; the HTTP/2 round trip runs in the background
// so Send/Recv can interleave before response headers arrive.
func NewClientStream(ctx context.Context, addr, service, method string, o CallOptions) (*ClientStream, error) {
	transport, scheme := newH2ClientTransport(o)
	// Owned cancel so Close can abort the call; timeout layers on top.
	ctx, cancel := context.WithCancel(ctx)
	if o.Timeout > 0 {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, o.Timeout)
		inner := cancel
		cancel = func() { timeoutCancel(); inner() }
	}
	pr, pw := io.Pipe()
	url := scheme + "://" + addr + "/" + service + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, pr)
	if err != nil {
		cancel()
		transport.CloseIdleConnections()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	for k, v := range o.Metadata {
		req.Header.Set(k, v)
	}
	if o.Timeout > 0 {
		req.Header.Set("Grpc-Timeout", FormatTimeout(o.Timeout))
	}
	cs := &ClientStream{
		pw: pw, respCh: make(chan streamResponse, 1),
		cancel: cancel, limit: MaxMessageBytes,
	}
	go func() {
		resp, err := (&http.Client{Transport: transport}).Do(req)
		if err != nil {
			// Unblock a Send waiting on the pipe.
			pw.CloseWithError(err)
		}
		cs.respCh <- streamResponse{resp, err}
		transport.CloseIdleConnections()
	}()
	return cs, nil
}

func newH2ClientTransport(o CallOptions) (*http.Transport, string) {
	protos := &http.Protocols{}
	protos.SetHTTP2(true)
	scheme := "http"
	transport := &http.Transport{Protocols: protos, DisableKeepAlives: true}
	if o.TLSConfig != nil {
		scheme = "https"
		cfg := o.TLSConfig.Clone()
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"h2"}
		}
		transport.TLSClientConfig = cfg
		transport.ForceAttemptHTTP2 = true
	} else {
		protos.SetUnencryptedHTTP2(true)
	}
	return transport, scheme
}

// Send writes one request message. It blocks until the transport
// takes the frame (HTTP/2 flow control applies).
func (cs *ClientStream) Send(msg []byte) error {
	cs.sendMu.Lock()
	defer cs.sendMu.Unlock()
	if cs.closed {
		return errors.New("grpc: Send after CloseSend")
	}
	_, err := cs.pw.Write(EncodeFrame(msg, false))
	return err
}

// SendMsg is an alias for Send.
func (cs *ClientStream) SendMsg(msg []byte) error { return cs.Send(msg) }

// CloseSend half-closes the request stream.
func (cs *ClientStream) CloseSend() error {
	cs.sendMu.Lock()
	defer cs.sendMu.Unlock()
	if cs.closed {
		return nil
	}
	cs.closed = true
	return cs.pw.Close()
}

func (cs *ClientStream) awaitResponse() error {
	cs.once.Do(func() {
		r := <-cs.respCh
		cs.resp, cs.respErr = r.resp, r.err
	})
	return cs.respErr
}

// Header returns response headers once they arrive (blocks).
func (cs *ClientStream) Header() (map[string]string, error) {
	if err := cs.awaitResponse(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, vs := range cs.resp.Header {
		out[strings.ToLower(k)] = strings.Join(vs, ",")
	}
	return out, nil
}

// Trailer returns response trailers; valid after Recv returns io.EOF
// or a *StatusError.
func (cs *ClientStream) Trailer() map[string]string {
	out := make(map[string]string, len(cs.trailer))
	for k, v := range cs.trailer {
		out[k] = v
	}
	return out
}

// Recv reads the next response message. At end of stream it returns
// io.EOF when grpc-status is OK, or *StatusError otherwise.
func (cs *ClientStream) Recv() ([]byte, error) {
	if cs.finished {
		return nil, io.EOF
	}
	if err := cs.awaitResponse(); err != nil {
		cs.finished = true
		return nil, err
	}
	msg, err := DecodeGzipFrameLimit(cs.resp.Body, cs.limit)
	if err == nil {
		return msg, nil
	}
	cs.finished = true
	cs.resp.Body.Close()
	cs.trailer = map[string]string{}
	for k, vs := range cs.resp.Trailer {
		cs.trailer[strings.ToLower(k)] = strings.Join(vs, ",")
	}
	if _, ok := cs.trailer["grpc-status"]; !ok {
		if v := cs.resp.Header.Get("Grpc-Status"); v != "" {
			cs.trailer["grpc-status"] = v
			cs.trailer["grpc-message"] = cs.resp.Header.Get("Grpc-Message")
		}
	}
	if errors.Is(err, io.EOF) {
		code, message, perr := ParseStatusTrailer(cs.trailer)
		if perr != nil {
			return nil, fmt.Errorf("grpc: response without grpc-status (http %d)", cs.resp.StatusCode)
		}
		if code != OK {
			return nil, &StatusError{Code: code, Message: message}
		}
		return nil, io.EOF
	}
	if errors.Is(err, kernel.ErrTooLarge) {
		return nil, err
	}
	return nil, err
}

// RecvMsg is an alias for Recv.
func (cs *ClientStream) RecvMsg() ([]byte, error) { return cs.Recv() }

// Close aborts the call and releases the connection.
func (cs *ClientStream) Close() error {
	cs.pw.CloseWithError(errors.New("grpc: stream closed"))
	cs.cancel() // aborts the round trip and response body
	return nil
}

// ServerStreamingCall sends one message, half-closes, and returns
// the stream to Recv the replies from.
func ServerStreamingCall(ctx context.Context, addr, service, method string, msg []byte, o CallOptions) (*ClientStream, error) {
	cs, err := NewClientStream(ctx, addr, service, method, o)
	if err != nil {
		return nil, err
	}
	go func() {
		// Send may block on flow control while replies arrive; the
		// caller Recvs concurrently.
		cs.Send(msg)
		cs.CloseSend()
	}()
	return cs, nil
}

// ClientStreamingCall sends all messages, half-closes, and returns
// the single reply.
func ClientStreamingCall(ctx context.Context, addr, service, method string, msgs [][]byte, o CallOptions) ([]byte, error) {
	cs, err := NewClientStream(ctx, addr, service, method, o)
	if err != nil {
		return nil, err
	}
	defer cs.Close()
	sendErr := make(chan error, 1)
	go func() {
		for _, m := range msgs {
			if err := cs.Send(m); err != nil {
				sendErr <- err
				return
			}
		}
		sendErr <- cs.CloseSend()
	}()
	out, err := cs.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if _, err := cs.Recv(); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := <-sendErr; err != nil {
		return nil, err
	}
	return out, nil
}
