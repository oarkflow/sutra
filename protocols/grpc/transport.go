package grpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// H2Options configures ServeH2WithOptions.
type H2Options struct {
	// TLSConfig, when non-nil, serves HTTP/2 over TLS (ALPN "h2");
	// when nil, cleartext HTTP/2 (h2c, prior knowledge) is served.
	TLSConfig *tls.Config
	// Registry, when non-nil, enables grpc.reflection.v1
	// (list_services, file_by_filename and file_containing_symbol
	// from registered descriptors) and rejects calls to
	// unregistered services/methods with UNIMPLEMENTED. When nil,
	// every service/method is passed to the handler and reflection
	// lists only the built-in reflection/health services. The
	// reflection and health services are always served.
	Registry *Registry
	// MaxMessageBytes caps each message frame (default MaxMessageBytes).
	MaxMessageBytes int
	// StreamHandler, when non-nil, handles every non-built-in call
	// as a stream (see ServerStream), taking precedence over the
	// kernel handler. StreamHandlers overrides it per
	// "service/method" key.
	StreamHandler  StreamHandler
	StreamHandlers map[string]StreamHandler
	// Health, when non-nil, backs grpc.health.v1 Check/Watch with
	// caller-controlled statuses. When nil, a fresh HealthServer is
	// used (overall and registered services report SERVING).
	Health *HealthServer
	// Stats, when non-nil, records channelz-lite per-method
	// counters for every call, including health/reflection.
	Stats *Stats
}

func (o H2Options) limit() int {
	if o.MaxMessageBytes <= 0 {
		return MaxMessageBytes
	}
	return o.MaxMessageBytes
}

// ServeH2 serves gRPC over HTTP/2 using the standard library transport:
// h2c (prior-knowledge cleartext) when tlsConfig is nil, HTTP/2 over
// TLS otherwise. POST /service/method with Content-Type
// application/grpc is mapped to the kernel handler as Operation
// "rpc.call", Target "/service/method", Metadata from request headers
// (lower-cased, comma-joined), Body the first message's bytes (gzip
// frames are decompressed). The Reply body becomes the response
// message; grpc-status/grpc-message are sent as trailers. A handler
// error maps through MapCanonicalError; Reply.Metadata may override
// "grpc-status"/"grpc-message" and set other response headers.
// grpc-timeout sets the handler context deadline.
//
// Streaming is incremental: with H2Options.StreamHandler(s) a
// handler Recv/Sends messages as they arrive (server-, client- and
// bidirectional streaming); the kernel handler is likewise called
// once per request frame with the reply flushed before the next
// frame is read. grpc.health.v1 Check/Watch and grpc.reflection.v1
// are served alongside application services.
func ServeH2(addr string, h kernel.Handler, tlsConfig *tls.Config) (net.Listener, error) {
	return ServeH2WithOptions(addr, h, H2Options{TLSConfig: tlsConfig})
}

// ServeH2WithOptions is ServeH2 with a Registry and message cap.
func ServeH2WithOptions(addr string, h kernel.Handler, o H2Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("grpc: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	protos := &http.Protocols{}
	protos.SetHTTP2(true)
	if o.TLSConfig == nil {
		protos.SetUnencryptedHTTP2(true)
	}
	srv := &http.Server{
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveGRPC(w, r, h, o) }),
		Protocols: protos,
	}
	if o.TLSConfig != nil {
		cfg := o.TLSConfig.Clone()
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"h2"}
		}
		ln = tls.NewListener(ln, cfg)
	}
	go srv.Serve(ln)
	// Closing the listener stops Accept; in-flight calls finish on
	// their own connections (http.Server has no listener-close hook
	// here because Serve owns the loop).
	return ln, nil
}

const reflectionService = "grpc.reflection.v1.ServerReflection"
const reflectionServiceAlpha = "grpc.reflection.v1alpha.ServerReflection"

func serveGRPC(w http.ResponseWriter, r *http.Request, h kernel.Handler, o H2Options) {
	start := time.Now()
	// Trailers are declared up front so net/http emits them as HTTP/2
	// trailers rather than headers.
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	service, method, pathOK := splitMethodPath(r.URL.Path)
	status := OK
	msgsIn, msgsOut := 0, 0
	defer func() {
		o.Stats.record(service, method, status, msgsIn, msgsOut, time.Since(start))
	}()
	fail := func(code int, msg string) {
		status = code
		w.Header().Set("Grpc-Status", strconv.Itoa(code))
		if msg != "" {
			w.Header().Set("Grpc-Message", percentEncode(msg))
		}
		w.WriteHeader(http.StatusOK) // gRPC errors ride in trailers
	}
	if r.Method != http.MethodPost {
		fail(Unimplemented, "grpc: method must be POST")
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/grpc") {
		fail(InvalidArgument, "grpc: content-type must be application/grpc")
		return
	}
	if !pathOK {
		fail(Unimplemented, "grpc: path must be /service/method")
		return
	}

	ctx := r.Context()
	md := map[string]string{}
	for k, vs := range r.Header {
		md[strings.ToLower(k)] = strings.Join(vs, ",")
	}
	if timeout, present, err := ParseTimeoutMetadata(md); err == nil && present {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	stream := &ServerStream{
		ctx: ctx, service: service, method: method, metadata: md,
		body: r.Body, w: w, limit: o.limit(),
	}
	defer func() { msgsIn, msgsOut = stream.counts() }()

	// Built-in services: reflection (bidi stream of requests) and
	// health (Check unary, Watch server-streaming).
	if method == "ServerReflectionInfo" &&
		(service == reflectionService || service == reflectionServiceAlpha) {
		for {
			req, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				status = stream.finish(InvalidArgument, err.Error())
				return
			}
			resp := handleReflectionRequestReg(req, o.Registry)
			if err := stream.Send(resp); err != nil {
				status = stream.finish(Internal, err.Error())
				return
			}
		}
		status = stream.finish(OK, "")
		return
	}
	if service == HealthService {
		health := o.Health
		if health == nil {
			health = NewHealthServer()
		}
		status = serveHealth(ctx, stream, health, o.Registry, method)
		return
	}
	if o.Registry != nil {
		svc, found := o.Registry.LookupService(service)
		if !found {
			fail(Unimplemented, "grpc: unknown service "+service)
			return
		}
		known := false
		for _, m := range svc.Methods {
			if m == method {
				known = true
			}
		}
		if len(svc.Methods) > 0 && !known {
			fail(Unimplemented, "grpc: unknown method "+service+"/"+method)
			return
		}
	}

	// Streaming handler (per-method beats the catch-all).
	sh := o.StreamHandler
	if o.StreamHandlers != nil {
		if specific, ok := o.StreamHandlers[service+"/"+method]; ok {
			sh = specific
		}
	}
	if sh != nil {
		if err := sh(ctx, stream); err != nil {
			var se *StatusError
			if errors.As(err, &se) {
				status = stream.finish(se.Code, se.Message)
			} else {
				status = stream.finish(MapCanonicalError(err), err.Error())
			}
			return
		}
		status = stream.finish(OK, "")
		return
	}

	// Kernel handler, driven incrementally: read one frame, handle,
	// flush the reply, repeat. An empty request stream still calls
	// the handler once with an empty message (unary compatibility).
	wroteHead := false
	for frames := 0; ; frames++ {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			if frames > 0 {
				break
			}
			msg = []byte{}
		} else if err != nil {
			code := InvalidArgument
			if errors.Is(err, kernel.ErrTooLarge) {
				code = ResourceExhausted
			}
			status = stream.finish(code, err.Error())
			return
		}
		reply, herr := h.Handle(ctx, &kernel.Interaction{
			Protocol: "grpc", Kind: kernel.KindRequestReply, Operation: "rpc.call",
			Target: r.URL.Path, Metadata: md,
			Args: []string{service, method}, Body: msg,
		})
		if herr != nil {
			status = stream.finish(MapCanonicalError(herr), herr.Error())
			return
		}
		var rbody []byte
		replyStatus, replyMsg := OK, ""
		if reply != nil {
			rbody = reply.Body
			if !wroteHead {
				header := map[string]string{}
				for k, v := range reply.Metadata {
					lk := strings.ToLower(k)
					switch lk {
					case "grpc-status":
						if n, err := strconv.Atoi(v); err == nil {
							replyStatus = n
						}
					case "grpc-message":
						replyMsg = v
					case "content-type", "content-length", "trailer":
						// framing: never handler-controlled
					default:
						header[k] = v
					}
				}
				stream.SetHeader(header)
			}
		}
		if replyStatus != OK {
			status = stream.finish(replyStatus, replyMsg)
			return
		}
		if err := stream.Send(rbody); err != nil {
			status = stream.finish(Internal, err.Error())
			return
		}
		wroteHead = true
		if frames == 0 && errors.Is(err, io.EOF) {
			break
		}
	}
	status = stream.finish(OK, "")
}

func splitMethodPath(path string) (service, method string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// StatusError is a non-OK grpc-status returned by CallH2.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("grpc: status %d (%s): %s", e.Code, StatusName(e.Code), e.Message)
}

// CallOptions configures CallH2WithOptions.
type CallOptions struct {
	// TLSConfig, when non-nil, dials HTTP/2 over TLS; nil means h2c.
	TLSConfig *tls.Config
	// Metadata is sent as request headers.
	Metadata map[string]string
	// Timeout, when > 0, sets the grpc-timeout header and context.
	Timeout time.Duration
}

// CallH2 makes one unary gRPC call over HTTP/2 (h2c when tlsConfig is
// nil, TLS otherwise) and returns the response message bytes. A non-OK
// grpc-status trailer is returned as *StatusError.
func CallH2(ctx context.Context, addr, service, method string, msg []byte, tlsConfig *tls.Config) ([]byte, error) {
	return CallH2WithOptions(ctx, addr, service, method, msg, CallOptions{TLSConfig: tlsConfig})
}

// CallH2WithOptions is CallH2 with metadata and timeout.
func CallH2WithOptions(ctx context.Context, addr, service, method string, msg []byte, o CallOptions) ([]byte, error) {
	transport, scheme := newH2ClientTransport(o)
	defer transport.CloseIdleConnections()
	if o.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.Timeout)
		defer cancel()
	}
	url := scheme + "://" + addr + "/" + service + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url,
		bytes.NewReader(EncodeFrame(msg, false)))
	if err != nil {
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
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessageBytes+5))
	if err != nil {
		return nil, err
	}
	// Trailers are populated after the body is consumed.
	trailers := map[string]string{}
	for k, vs := range resp.Trailer {
		trailers[strings.ToLower(k)] = strings.Join(vs, ",")
	}
	if _, ok := trailers["grpc-status"]; !ok {
		// Trailers-only response: status may arrive as a header.
		if v := resp.Header.Get("Grpc-Status"); v != "" {
			trailers["grpc-status"] = v
			trailers["grpc-message"] = resp.Header.Get("Grpc-Message")
		}
	}
	code, message, err := ParseStatusTrailer(trailers)
	if err != nil {
		return nil, fmt.Errorf("grpc: response without grpc-status (http %d)", resp.StatusCode)
	}
	if code != OK {
		return nil, &StatusError{Code: code, Message: message}
	}
	if len(body) == 0 {
		return nil, nil
	}
	out, err := DecodeGzipFrame(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ---- grpc.reflection.v1 subset (manual protobuf) ----
//
// Real reflection.proto field numbers. ServerReflectionRequest:
// field 1 host, oneof message_request { 3 file_by_filename,
// 4 file_containing_symbol, 5 file_containing_extension,
// 6 all_extension_numbers_of_type, 7 list_services }.
// ServerReflectionResponse: field 2 original_request, oneof
// message_response { 4 file_descriptor_response { repeated bytes
// file_descriptor_proto = 1 }, 6 list_services_response { repeated
// ServiceResponse service = 1 { string name = 1 } },
// 7 error_response { int32 error_code = 1, string error_message = 2 } }.
// Answered: list_services, file_by_filename and
// file_containing_symbol (from Registry descriptors, dependencies
// included); extension queries get UNIMPLEMENTED. A legacy v0.3.0
// list request (field 3, empty) is still answered as list_services,
// and the decoder still accepts the legacy field-4 list response.

func protoVarint(n uint64) []byte {
	var out []byte
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func protoBytesField(num int, payload []byte) []byte {
	out := protoVarint(uint64(num)<<3 | 2)
	out = append(out, protoVarint(uint64(len(payload)))...)
	return append(out, payload...)
}

func protoStringField(num int, s string) []byte {
	return protoBytesField(num, []byte(s))
}

// EncodeReflectionListRequest builds a ServerReflectionRequest asking
// for list_services.
func EncodeReflectionListRequest() []byte {
	return protoStringField(7, "")
}

// EncodeReflectionFileByFilenameRequest builds a file_by_filename
// ServerReflectionRequest.
func EncodeReflectionFileByFilenameRequest(filename string) []byte {
	return protoStringField(3, filename)
}

// EncodeReflectionFileContainingSymbolRequest builds a
// file_containing_symbol ServerReflectionRequest.
func EncodeReflectionFileContainingSymbolRequest(symbol string) []byte {
	return protoStringField(4, symbol)
}

// EncodeListServicesResponse builds a ServerReflectionResponse whose
// list_services_response names the given services.
func EncodeListServicesResponse(names []string) []byte {
	var list []byte
	for _, name := range names {
		list = append(list, protoBytesField(1, protoStringField(1, name))...)
	}
	return protoBytesField(6, list)
}

// EncodeFileDescriptorResponse builds a ServerReflectionResponse
// whose file_descriptor_response carries the given serialized
// FileDescriptorProto bytes.
func EncodeFileDescriptorResponse(descriptors [][]byte) []byte {
	var fdr []byte
	for _, d := range descriptors {
		fdr = append(fdr, protoBytesField(1, d)...)
	}
	return protoBytesField(4, fdr)
}

func encodeReflectionError(code int, message string) []byte {
	var errResp []byte
	errResp = append(errResp, protoVarint(1<<3|0)...)
	errResp = append(errResp, protoVarint(uint64(code))...)
	errResp = append(errResp, protoStringField(2, message)...)
	return protoBytesField(7, errResp)
}

// parseProtoFields splits a protobuf message into field number ->
// raw values (length-delimited payloads, or varint values as 8-byte
// little-endian). Unknown wire types are an error.
func parseProtoFields(b []byte) (map[int][][]byte, error) {
	fields := map[int][][]byte{}
	for len(b) > 0 {
		tag, n := consumeVarint(b)
		if n <= 0 {
			return nil, kernel.ErrMalformed
		}
		b = b[n:]
		num, wire := int(tag>>3), int(tag&7)
		switch wire {
		case 0: // varint
			v, n := consumeVarint(b)
			if n <= 0 {
				return nil, kernel.ErrMalformed
			}
			b = b[n:]
			var raw [8]byte
			for i := 0; i < 8; i++ {
				raw[i] = byte(v >> (8 * i))
			}
			fields[num] = append(fields[num], raw[:])
		case 2: // length-delimited
			length, n := consumeVarint(b)
			if n <= 0 || uint64(len(b)-n) < length {
				return nil, kernel.ErrMalformed
			}
			b = b[n:]
			fields[num] = append(fields[num], b[:length])
			b = b[length:]
		case 1: // 64-bit
			if len(b) < 8 {
				return nil, kernel.ErrMalformed
			}
			fields[num] = append(fields[num], b[:8])
			b = b[8:]
		case 5: // 32-bit
			if len(b) < 4 {
				return nil, kernel.ErrMalformed
			}
			fields[num] = append(fields[num], b[:4])
			b = b[4:]
		default:
			return nil, kernel.ErrMalformed
		}
	}
	return fields, nil
}

func consumeVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7F) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, -1
}

// handleReflectionRequest answers one ServerReflectionRequest from a
// bare name list (no descriptors): list_services only.
func handleReflectionRequest(req []byte, names []string) []byte {
	reg := NewRegistry()
	for _, n := range names {
		reg.RegisterService(n)
	}
	return handleReflectionRequestReg(req, reg)
}

// handleReflectionRequestReg answers one ServerReflectionRequest
// from the Registry (nil registry: built-in services only). The
// original request is echoed in field 2, per reflection.proto.
func handleReflectionRequestReg(req []byte, reg *Registry) []byte {
	fields, err := parseProtoFields(req)
	if err != nil {
		return encodeReflectionError(InvalidArgument, "malformed reflection request")
	}
	var resp []byte
	resp = append(resp, protoBytesField(2, req)...)
	first := func(num int) (string, bool) {
		if vs, ok := fields[num]; ok && len(vs) > 0 {
			return string(vs[0]), true
		}
		return "", false
	}
	if _, ok := fields[7]; ok { // list_services
		resp = append(resp, EncodeListServicesResponse(reflectionNames(reg))...)
		return resp
	}
	if filename, ok := first(3); ok {
		if filename == "" { // legacy v0.3.0 list_services encoding
			resp = append(resp, EncodeListServicesResponse(reflectionNames(reg))...)
			return resp
		}
		if reg != nil {
			if descriptors, found := reg.descriptorClosure(filename); found {
				resp = append(resp, EncodeFileDescriptorResponse(descriptors)...)
				return resp
			}
		}
		resp = append(resp, encodeReflectionError(NotFound,
			"file not found: "+filename)...)
		return resp
	}
	if symbol, ok := first(4); ok {
		if reg != nil {
			if fd, found := reg.FileForSymbol(symbol); found {
				descriptors, _ := reg.descriptorClosure(fd.Filename)
				resp = append(resp, EncodeFileDescriptorResponse(descriptors)...)
				return resp
			}
		}
		resp = append(resp, encodeReflectionError(NotFound,
			"symbol not found: "+symbol)...)
		return resp
	}
	resp = append(resp, encodeReflectionError(Unimplemented,
		"only list_services, file_by_filename and file_containing_symbol reflection are supported")...)
	return resp
}

func reflectionNames(reg *Registry) []string {
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if reg != nil {
		for _, svc := range reg.ListServices() {
			add(svc.Name)
		}
	}
	add(reflectionService)
	add(HealthService)
	return names
}

// reflectionError extracts an error_response, if present.
func reflectionError(fields map[int][][]byte) error {
	errs, ok := fields[7]
	if !ok || len(errs) == 0 {
		return nil
	}
	ef, err := parseProtoFields(errs[0])
	if err != nil {
		return err
	}
	code := 0
	if vs, ok := ef[1]; ok && len(vs) > 0 {
		for i := 0; i < 8; i++ {
			code |= int(vs[0][i]) << (8 * i)
		}
	}
	msg := ""
	if vs, ok := ef[2]; ok && len(vs) > 0 {
		msg = string(vs[0])
	}
	return &StatusError{Code: code, Message: msg}
}

// DecodeReflectionFileDescriptors extracts the serialized
// FileDescriptorProto bytes from a file_descriptor_response. An
// error_response is returned as *StatusError.
func DecodeReflectionFileDescriptors(resp []byte) ([][]byte, error) {
	fields, err := parseProtoFields(resp)
	if err != nil {
		return nil, err
	}
	if err := reflectionError(fields); err != nil {
		return nil, err
	}
	fds, ok := fields[4]
	if !ok || len(fds) == 0 {
		return nil, fmt.Errorf("grpc: no file_descriptor_response in reflection reply")
	}
	ff, err := parseProtoFields(fds[0])
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, d := range ff[1] {
		out = append(out, append([]byte(nil), d...))
	}
	return out, nil
}

// DecodeReflectionListServices extracts service names from a
// ServerReflectionResponse produced by EncodeListServicesResponse (or
// a real reflection server's list-services answer). An error_response
// is returned as *StatusError.
func DecodeReflectionListServices(resp []byte) ([]string, error) {
	fields, err := parseProtoFields(resp)
	if err != nil {
		return nil, err
	}
	if err := reflectionError(fields); err != nil {
		return nil, err
	}
	lists, ok := fields[6]
	if !ok || len(lists) == 0 {
		lists, ok = fields[4] // legacy v0.3.0 encoding
	}
	if !ok || len(lists) == 0 {
		return nil, fmt.Errorf("grpc: no list_services_response in reflection reply")
	}
	lf, err := parseProtoFields(lists[0])
	if err != nil {
		return nil, err
	}
	var names []string
	for _, svc := range lf[1] {
		sf, err := parseProtoFields(svc)
		if err != nil {
			return nil, err
		}
		if vs, ok := sf[1]; ok && len(vs) > 0 {
			names = append(names, string(vs[0]))
		}
	}
	return names, nil
}
