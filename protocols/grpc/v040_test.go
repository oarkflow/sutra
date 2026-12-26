package grpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func streamTestServer(t *testing.T) (string, *Stats, *HealthServer) {
	t.Helper()
	reg := NewRegistry()
	if err := reg.RegisterService("echo.Echo", "Say", "Bidi", "ServerStream", "ClientStream", "Fail"); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterFile(FileDescriptor{
		Filename: "dep.proto", Proto: []byte("dep-descriptor"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterFile(FileDescriptor{
		Filename: "echo.proto", Proto: []byte("echo-descriptor"),
		Dependencies: []string{"dep.proto"}, Services: []string{"echo.Echo"},
	}); err != nil {
		t.Fatal(err)
	}
	health := NewHealthServer()
	health.SetServingStatus("echo.Echo", HealthNotServing)
	stats := NewStats()
	ln, err := ServeH2WithOptions("127.0.0.1:0", echoHandler(), H2Options{
		Registry: reg, Health: health, Stats: stats,
		StreamHandlers: map[string]StreamHandler{
			"echo.Echo/Bidi": func(ctx context.Context, s *ServerStream) error {
				for {
					msg, err := s.Recv()
					if errors.Is(err, io.EOF) {
						return nil
					}
					if err != nil {
						return err
					}
					if err := s.Send(append([]byte("echo:"), msg...)); err != nil {
						return err
					}
				}
			},
			"echo.Echo/ServerStream": func(ctx context.Context, s *ServerStream) error {
				msg, err := s.Recv()
				if err != nil {
					return err
				}
				for i := 0; i < 3; i++ {
					if err := s.Send([]byte(fmt.Sprintf("%s-%d", msg, i))); err != nil {
						return err
					}
				}
				return nil
			},
			"echo.Echo/ClientStream": func(ctx context.Context, s *ServerStream) error {
				n := 0
				for {
					_, err := s.Recv()
					if errors.Is(err, io.EOF) {
						return s.Send([]byte(fmt.Sprintf("count=%d", n)))
					}
					if err != nil {
						return err
					}
					n++
				}
			},
			"echo.Echo/Fail": func(ctx context.Context, s *ServerStream) error {
				s.Recv()
				return &StatusError{Code: PermissionDenied, Message: "nope"}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), stats, health
}

func TestStreamingBidiIncremental(t *testing.T) {
	addr, stats, _ := streamTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Bidirectional: reply to message 1 must arrive before message 2
	// is sent and before CloseSend — impossible under batching.
	cs, err := NewClientStream(ctx, addr, "echo.Echo", "Bidi", CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if err := cs.Send([]byte("one")); err != nil {
		t.Fatal(err)
	}
	out, err := cs.Recv()
	if err != nil || string(out) != "echo:one" {
		t.Fatalf("bidi first %q %v", out, err)
	}
	if err := cs.Send([]byte("two")); err != nil {
		t.Fatal(err)
	}
	out, err = cs.Recv()
	if err != nil || string(out) != "echo:two" {
		t.Fatalf("bidi second %q %v", out, err)
	}
	if err := cs.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("bidi EOF %v", err)
	}

	// Server streaming: one request, three replies.
	ss, err := ServerStreamingCall(ctx, addr, "echo.Echo", "ServerStream", []byte("tick"), CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	for i := 0; i < 3; i++ {
		out, err := ss.Recv()
		if err != nil || string(out) != fmt.Sprintf("tick-%d", i) {
			t.Fatalf("server stream %d %q %v", i, out, err)
		}
	}
	if _, err := ss.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("server stream EOF %v", err)
	}

	// Client streaming: many requests, one reply.
	out, err = ClientStreamingCall(ctx, addr, "echo.Echo", "ClientStream",
		[][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d")}, CallOptions{})
	if err != nil || string(out) != "count=4" {
		t.Fatalf("client stream %q %v", out, err)
	}

	// Kernel-handler fallback is incremental too (Say has no stream
	// handler): reply arrives before CloseSend.
	ks, err := NewClientStream(ctx, addr, "echo.Echo", "Say", CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer ks.Close()
	if err := ks.Send([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	out, err = ks.Recv()
	if err != nil || string(out) != "echo:hi" {
		t.Fatalf("kernel incremental %q %v", out, err)
	}
	ks.CloseSend()
	if _, err := ks.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("kernel EOF %v", err)
	}

	// Stream handler StatusError reaches the client.
	fs, err := ServerStreamingCall(ctx, addr, "echo.Echo", "Fail", []byte("x"), CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	_, err = fs.Recv()
	var se *StatusError
	if !errors.As(err, &se) || se.Code != PermissionDenied {
		t.Fatalf("stream fail %v", err)
	}

	// Channelz-lite stats recorded every call above.
	bidi, ok := stats.Method("echo.Echo", "Bidi")
	if !ok || bidi.Calls != 1 || bidi.Errors != 0 ||
		bidi.MessagesIn != 2 || bidi.MessagesOut != 2 || bidi.LastStatus != OK {
		t.Fatalf("bidi stats %+v", bidi)
	}
	fail, ok := stats.Method("echo.Echo", "Fail")
	if !ok || fail.Calls != 1 || fail.Errors != 1 || fail.LastStatus != PermissionDenied {
		t.Fatalf("fail stats %+v", fail)
	}
	if snap := stats.Snapshot(); len(snap) < 5 {
		t.Fatalf("stats snapshot %v", snap)
	}
}

func TestHealthCheckWatch(t *testing.T) {
	addr, stats, health := streamTestServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := HealthCheck(ctx, addr, "", CallOptions{})
	if err != nil || st != HealthServing {
		t.Fatalf("overall health %v %v", st, err)
	}
	st, err = HealthCheck(ctx, addr, "echo.Echo", CallOptions{})
	if err != nil || st != HealthNotServing {
		t.Fatalf("echo health %v %v", st, err)
	}
	_, err = HealthCheck(ctx, addr, "nope.Nope", CallOptions{})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != NotFound {
		t.Fatalf("unknown health %v", err)
	}

	// Watch an unregistered service: SERVICE_UNKNOWN first, then the
	// status when it registers, then changes.
	ws, err := WatchHealth(ctx, addr, "later.Svc", CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	recvStatus := func() HealthStatus {
		t.Helper()
		msg, err := ws.Recv()
		if err != nil {
			t.Fatalf("watch recv %v", err)
		}
		st, err := DecodeHealthCheckResponse(msg)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := recvStatus(); st != HealthServiceUnknown {
		t.Fatalf("watch initial %v", st)
	}
	health.SetServingStatus("later.Svc", HealthServing)
	if st := recvStatus(); st != HealthServing {
		t.Fatalf("watch registered %v", st)
	}
	health.SetServingStatus("later.Svc", HealthNotServing)
	if st := recvStatus(); st != HealthNotServing {
		t.Fatalf("watch changed %v", st)
	}
	// Codec round-trip.
	if got, err := DecodeHealthCheckResponse(EncodeHealthCheckResponse(HealthServing)); err != nil || got != HealthServing {
		t.Fatalf("health codec %v %v", got, err)
	}
	if svc, err := DecodeHealthCheckRequest(EncodeHealthCheckRequest("a.B")); err != nil || svc != "a.B" {
		t.Fatalf("health req codec %q %v", svc, err)
	}
	if _, ok := stats.Method(HealthService, "Check"); !ok {
		t.Fatalf("health stats missing: %v", stats.Snapshot())
	}
}

func TestReflectionFileDescriptors(t *testing.T) {
	addr, _, _ := streamTestServer(t)
	ctx := context.Background()
	call := func(req []byte) []byte {
		t.Helper()
		out, err := CallH2(ctx, addr, "grpc.reflection.v1.ServerReflection",
			"ServerReflectionInfo", req, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// list_services now uses real field numbers and includes health.
	names, err := DecodeReflectionListServices(call(EncodeReflectionListRequest()))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"echo.Echo", "grpc.reflection.v1.ServerReflection", HealthService} {
		if !strings.Contains(joined, want) {
			t.Fatalf("reflection names %v missing %s", names, want)
		}
	}
	// file_by_filename returns the file plus its dependency closure.
	descriptors, err := DecodeReflectionFileDescriptors(
		call(EncodeReflectionFileByFilenameRequest("echo.proto")))
	if err != nil || len(descriptors) != 2 ||
		string(descriptors[0]) != "echo-descriptor" ||
		string(descriptors[1]) != "dep-descriptor" {
		t.Fatalf("file_by_filename %q %v", descriptors, err)
	}
	// file_containing_symbol resolves service and service.method.
	for _, sym := range []string{"echo.Echo", "echo.Echo.Say"} {
		descriptors, err = DecodeReflectionFileDescriptors(
			call(EncodeReflectionFileContainingSymbolRequest(sym)))
		if err != nil || len(descriptors) != 2 {
			t.Fatalf("symbol %s %q %v", sym, descriptors, err)
		}
	}
	// Unknown file/symbol: NOT_FOUND error_response.
	for _, req := range [][]byte{
		EncodeReflectionFileByFilenameRequest("nope.proto"),
		EncodeReflectionFileContainingSymbolRequest("nope.Nope"),
	} {
		_, err := DecodeReflectionFileDescriptors(call(req))
		var se *StatusError
		if !errors.As(err, &se) || se.Code != NotFound {
			t.Fatalf("reflection not-found %v", err)
		}
	}
	// Multiple reflection requests on one bidi stream.
	cs, err := NewClientStream(ctx, addr, "grpc.reflection.v1.ServerReflection",
		"ServerReflectionInfo", CallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if err := cs.Send(EncodeReflectionListRequest()); err != nil {
		t.Fatal(err)
	}
	resp, err := cs.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeReflectionListServices(resp); err != nil {
		t.Fatal(err)
	}
	if err := cs.Send(EncodeReflectionFileByFilenameRequest("dep.proto")); err != nil {
		t.Fatal(err)
	}
	resp, err = cs.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if descriptors, err := DecodeReflectionFileDescriptors(resp); err != nil ||
		len(descriptors) != 1 || string(descriptors[0]) != "dep-descriptor" {
		t.Fatalf("reflection stream %q %v", descriptors, err)
	}
	cs.CloseSend()
	if _, err := cs.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("reflection stream EOF %v", err)
	}
	// Registry validation.
	reg := NewRegistry()
	if err := reg.RegisterFileDescriptor("", []byte("x")); err == nil {
		t.Fatal("empty filename accepted")
	}
	if err := reg.RegisterFileDescriptor("a.proto", nil); err == nil {
		t.Fatal("empty proto accepted")
	}
	var _ kernel.Handler
}
