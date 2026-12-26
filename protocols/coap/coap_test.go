package coap

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto; server receives, reply cannot leave). These tests
// therefore drive the real wire bytes through process(); Serve/Get/Put
// loopback needs verification on unrestricted hardware.
func TestGetPutNotFoundWireBytes(t *testing.T) {
	var mu sync.Mutex
	store := map[string][]byte{}
	s := &server{observers: map[string][]*observer{}, handler: kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		mu.Lock()
		defer mu.Unlock()
		switch in.Operation {
		case "coap.put":
			store[in.Target] = in.Body
			return &kernel.Reply{Status: 204}, nil
		case "coap.get":
			v, ok := store[in.Target]
			if !ok {
				return nil, kernel.ErrNotFound
			}
			return kernel.OKReply(v), nil
		}
		return nil, kernel.ErrUnknownOperation
	})}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9999}
	do := func(code int, path string, payload []byte) *message {
		resp := s.process(buildRequest(code, 42, []byte{1, 2}, path, payload), addr)
		if resp == nil {
			t.Fatal("nil response")
		}
		m, err := parse(resp)
		if err != nil {
			t.Fatal(err)
		}
		if m.mid != 42 {
			t.Fatalf("ACK mid %d", m.mid)
		}
		return m
	}
	if m := do(CodePUT, "/sensors/temp", []byte("21")); m.code != CodeChanged {
		t.Fatalf("put code %d", m.code)
	}
	if m := do(CodeGET, "/sensors/temp", nil); m.code != CodeContent || string(m.payload) != "21" {
		t.Fatalf("get %d %q", m.code, m.payload)
	}
	if m := do(CodeGET, "/nope", nil); m.code != CodeNotFound {
		t.Fatalf("404 code %d", m.code)
	}
}

func TestServeBinds(t *testing.T) {
	conn, err := Serve("127.0.0.1:0", kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply(nil), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestParseMalformed(t *testing.T) {
	for _, b := range [][]byte{{}, {0x40}, {0x4F, 1, 0, 1}, {0x40, 1, 0, 1, 0xFF}} {
		parse(b) // must not panic
	}
	if _, err := parse([]byte{0x00, 1, 0, 1}); err == nil {
		t.Fatal("bad version should error")
	}
}

// ---- v0.2.0: block-wise, ETag/preconditions, separate responses ----

type kvStore struct {
	mu    sync.Mutex
	store map[string][]byte
	calls int
}

func (k *kvStore) handler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.calls++
		switch in.Operation {
		case "coap.put", "coap.post":
			k.store[in.Target] = append([]byte(nil), in.Body...)
			return &kernel.Reply{Status: 204}, nil
		case "coap.get":
			v, ok := k.store[in.Target]
			if !ok {
				return nil, kernel.ErrNotFound
			}
			return kernel.OKReply(append([]byte(nil), v...)), nil
		case "coap.delete":
			if _, ok := k.store[in.Target]; !ok {
				return nil, kernel.ErrNotFound
			}
			delete(k.store, in.Target)
			return &kernel.Reply{Status: 204}, nil
		}
		return nil, kernel.ErrUnknownOperation
	})
}

func newTestServer(h kernel.Handler, opts Options) *server {
	return &server{handler: h, opts: opts, observers: map[string][]*observer{}}
}

var testAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9999}

func mustParse(t *testing.T, data []byte) *message {
	t.Helper()
	m, err := parse(data)
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	return m
}

func oneResp(t *testing.T, s *server, req []byte) *message {
	t.Helper()
	all := s.processAll(req, testAddr)
	if len(all) != 1 {
		t.Fatalf("expected 1 datagram, got %d", len(all))
	}
	return mustParse(t, all[0])
}

func TestBlock1Reassembly(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{})
	body := make([]byte, 200)
	for i := range body {
		body[i] = byte(i)
	}
	// SZX 2 = 64-byte blocks: 64+64+64+8.
	for num := 0; num < 4; num++ {
		end := (num + 1) * 64
		if end > len(body) {
			end = len(body)
		}
		b := blockOption{num: num, more: end < len(body), szx: 2}
		opts := []option{{optBlock1, b.encode()}}
		if num == 0 {
			opts = append(opts, option{optSize1, encodeUint(uint32(len(body)))})
		}
		m := oneResp(t, s, buildRequestOpts(typeCON, CodePUT, uint16(100+num), []byte{9}, "/big", body[num*64:end], opts))
		if b.more {
			if m.code != CodeContinue {
				t.Fatalf("block %d: code %d, want 2.31 Continue", num, m.code)
			}
			if m.block1 == nil || m.block1.num != num || !m.block1.more || m.block1.szx != 2 {
				t.Fatalf("block %d: bad Block1 echo %+v", num, m.block1)
			}
			if kv.calls != 0 {
				t.Fatal("handler called before final block")
			}
		} else {
			if m.code != CodeChanged {
				t.Fatalf("final block code %d", m.code)
			}
			if m.block1 == nil || m.block1.num != 3 || m.block1.more {
				t.Fatalf("final Block1 echo %+v", m.block1)
			}
			if len(m.etags) != 1 {
				t.Fatal("final response should carry ETag")
			}
		}
	}
	if kv.calls != 1 {
		t.Fatalf("handler calls %d, want 1", kv.calls)
	}
	m := oneResp(t, s, buildRequest(CodeGET, 200, []byte{9}, "/big", nil))
	if m.code != CodeContent || len(m.payload) != 200 || m.payload[199] != 199 {
		t.Fatalf("get reassembled: code %d len %d", m.code, len(m.payload))
	}
}

func TestBlock1OutOfOrderAndTooLarge(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{MaxPayload: 100})
	// Block 1 without block 0 -> 4.08.
	b := blockOption{num: 1, more: true, szx: 2}
	m := oneResp(t, s, buildRequestOpts(typeCON, CodePUT, 1, []byte{1}, "/x", make([]byte, 64),
		[]option{{optBlock1, b.encode()}}))
	if m.code != CodeRequestIncomplete {
		t.Fatalf("out of order code %d, want 4.08", m.code)
	}
	// Size1 above MaxPayload -> 4.13 up front.
	b0 := blockOption{num: 0, more: true, szx: 2}
	m = oneResp(t, s, buildRequestOpts(typeCON, CodePUT, 2, []byte{1}, "/x", make([]byte, 64),
		[]option{{optBlock1, b0.encode()}, {optSize1, encodeUint(5000)}}))
	if m.code != CodeRequestTooLarge {
		t.Fatalf("oversize code %d, want 4.13", m.code)
	}
	if kv.calls != 0 {
		t.Fatal("handler must not run")
	}
}

// datagramTransport drives the client helpers through processAll, absorbing
// empty ACKs and ACKing separate CON responses like udpTransport does.
type datagramTransport struct {
	t *testing.T
	s *server
}

func (d *datagramTransport) roundTrip(req []byte) (*message, error) {
	all := d.s.processAll(req, testAddr)
	var final *message
	for _, dg := range all {
		m, err := parse(dg)
		if err != nil {
			d.t.Fatalf("parse: %v", err)
		}
		if m.code == 0 {
			continue // empty ACK, separate response follows
		}
		if m.typ == typeCON {
			ack := buildMsg(typeACK, 0, m.mid, nil, nil, nil)
			if resp := d.s.processAll(ack, testAddr); len(resp) != 0 {
				d.t.Fatalf("ACK of separate response got %d datagrams back", len(resp))
			}
		}
		final = m
	}
	if final == nil {
		d.t.Fatal("no final response")
	}
	return final, nil
}

func TestBlockwiseClientRoundTrip(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{})
	tr := &datagramTransport{t: t, s: s}
	body := make([]byte, 500)
	for i := range body {
		body[i] = byte(i * 7)
	}
	code, _, err := putBlockwise(tr, "/blob", body, 2) // 64-byte blocks
	if err != nil || code != CodeChanged {
		t.Fatalf("putBlockwise code %d err %v", code, err)
	}
	code, got, err := getBlockwise(tr, "/blob", 2)
	if err != nil || code != CodeContent {
		t.Fatalf("getBlockwise code %d err %v", code, err)
	}
	if len(got) != len(body) {
		t.Fatalf("got %d bytes, want %d", len(got), len(body))
	}
	for i := range body {
		if got[i] != body[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
}

func TestBlock2SplittingAndFollowUp(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/big": make([]byte, 200)}}
	s := newTestServer(kv.handler(), Options{BlockSize: 64})
	// No Block2 option: server initiates splitting at its block size.
	m := oneResp(t, s, buildRequest(CodeGET, 1, []byte{1}, "/big", nil))
	if m.block2 == nil || m.block2.num != 0 || !m.block2.more || m.block2.szx != 2 {
		t.Fatalf("server-initiated Block2 %+v", m.block2)
	}
	if len(m.payload) != 64 {
		t.Fatalf("first block %d bytes", len(m.payload))
	}
	if v := m.optionValues(optSize2); len(v) != 1 || decodeUint(v[0]) != 200 {
		t.Fatalf("Size2 %v", v)
	}
	if len(m.etags) != 1 {
		t.Fatal("Block2 response should carry ETag")
	}
	// Follow-up for the last block.
	b := blockOption{num: 3, szx: 2}
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 2, []byte{1}, "/big", nil,
		[]option{{optBlock2, b.encode()}}))
	if m.block2 == nil || m.block2.more || len(m.payload) != 8 {
		t.Fatalf("last block %+v len %d", m.block2, len(m.payload))
	}
	// Block beyond the representation -> 4.02.
	b = blockOption{num: 9, szx: 2}
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 3, []byte{1}, "/big", nil,
		[]option{{optBlock2, b.encode()}}))
	if m.code != CodeBadOption {
		t.Fatalf("beyond-end code %d, want 4.02", m.code)
	}
}

func TestETagValidation(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/r": []byte("v1")}}
	s := newTestServer(kv.handler(), Options{})
	m := oneResp(t, s, buildRequest(CodeGET, 1, []byte{1}, "/r", nil))
	if len(m.etags) != 1 {
		t.Fatal("GET should return ETag")
	}
	etag := m.etags[0]
	// Matching ETag -> 2.03 Valid, no payload.
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 2, []byte{1}, "/r", nil,
		[]option{{optETag, etag}}))
	if m.code != CodeValid || len(m.payload) != 0 {
		t.Fatalf("validation code %d payload %q", m.code, m.payload)
	}
	if len(m.etags) != 1 || !etagEqual(m.etags[0], etag) {
		t.Fatal("2.03 should echo ETag")
	}
	// Stale ETag -> full 2.05.
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 3, []byte{1}, "/r", nil,
		[]option{{optETag, []byte("stale")}}))
	if m.code != CodeContent || string(m.payload) != "v1" {
		t.Fatalf("stale etag code %d payload %q", m.code, m.payload)
	}
}

func TestIfMatchIfNoneMatch(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/r": []byte("v1")}}
	s := newTestServer(kv.handler(), Options{})
	m := oneResp(t, s, buildRequest(CodeGET, 1, []byte{1}, "/r", nil))
	etag := m.etags[0]

	put := func(mid uint16, path, body string, opts []option) *message {
		return oneResp(t, s, buildRequestOpts(typeCON, CodePUT, mid, []byte{1}, path, []byte(body), opts))
	}
	// If-Match with current ETag succeeds.
	if m := put(2, "/r", "v2", []option{{optIfMatch, etag}}); m.code != CodeChanged {
		t.Fatalf("if-match ok code %d", m.code)
	}
	// The old ETag no longer matches.
	if m := put(3, "/r", "v3", []option{{optIfMatch, etag}}); m.code != CodePreconditionFailed {
		t.Fatalf("if-match stale code %d, want 4.12", m.code)
	}
	if string(kv.store["/r"]) != "v2" {
		t.Fatal("failed precondition must not mutate")
	}
	// If-Match "*" on a missing resource -> 4.12 (probe path).
	if m := put(4, "/missing", "x", []option{{optIfMatch, nil}}); m.code != CodePreconditionFailed {
		t.Fatalf("if-match * missing code %d, want 4.12", m.code)
	}
	// If-None-Match (create-only) on existing -> 4.12; on missing -> ok.
	if m := put(5, "/r", "v9", []option{{optIfNoneMatch, nil}}); m.code != CodePreconditionFailed {
		t.Fatalf("if-none-match existing code %d, want 4.12", m.code)
	}
	if m := put(6, "/new", "fresh", []option{{optIfNoneMatch, nil}}); m.code != CodeChanged {
		t.Fatalf("if-none-match create code %d", m.code)
	}
	// If-Match on GET with wrong ETag -> 4.12.
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 7, []byte{1}, "/r", nil,
		[]option{{optIfMatch, []byte("nope")}}))
	if m.code != CodePreconditionFailed {
		t.Fatalf("GET if-match code %d, want 4.12", m.code)
	}
}

func TestSeparateResponseServerOption(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/r": []byte("hello")}}
	s := newTestServer(kv.handler(), Options{Separate: true})
	all := s.processAll(buildRequest(CodeGET, 42, []byte{7, 7}, "/r", nil), testAddr)
	if len(all) != 2 {
		t.Fatalf("expected ACK + CON, got %d datagrams", len(all))
	}
	ack := mustParse(t, all[0])
	if ack.typ != typeACK || ack.code != 0 || ack.mid != 42 {
		t.Fatalf("empty ACK typ %d code %d mid %d", ack.typ, ack.code, ack.mid)
	}
	resp := mustParse(t, all[1])
	if resp.typ != typeCON || resp.code != CodeContent || string(resp.payload) != "hello" {
		t.Fatalf("separate CON typ %d code %d payload %q", resp.typ, resp.code, resp.payload)
	}
	if resp.mid == 42 || !etagEqual(resp.token, []byte{7, 7}) {
		t.Fatalf("separate CON mid %d token %v", resp.mid, resp.token)
	}
	// Client ACKs the separate CON; server stays silent and forgets it.
	if out := s.processAll(buildMsg(typeACK, 0, resp.mid, nil, nil, nil), testAddr); len(out) != 0 {
		t.Fatalf("ACK handling produced %d datagrams", len(out))
	}
	s.mu.Lock()
	pending := len(s.pending)
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending separate responses %d", pending)
	}
}

func TestSeparateResponseHandlerDriven(t *testing.T) {
	// Via RequestSeparate(ctx).
	expectSeparate := true
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if got := RequestSeparate(ctx); got != expectSeparate {
			t.Errorf("RequestSeparate = %v, want %v", got, expectSeparate)
		}
		return kernel.TextReply("slow"), nil
	})
	s := newTestServer(h, Options{})
	all := s.processAll(buildRequest(CodeGET, 10, []byte{3}, "/slow", nil), testAddr)
	if len(all) != 2 {
		t.Fatalf("expected ACK + CON, got %d", len(all))
	}
	if ack := mustParse(t, all[0]); ack.typ != typeACK || ack.code != 0 || ack.mid != 10 {
		t.Fatalf("bad empty ACK %+v", ack)
	}
	if resp := mustParse(t, all[1]); resp.typ != typeCON || string(resp.payload) != "slow" {
		t.Fatalf("bad separate response %+v", resp)
	}
	// Via Reply metadata.
	h2 := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Status: 200, Body: []byte("meta"),
			Metadata: map[string]string{"coap.separate": "true"}}, nil
	})
	s2 := newTestServer(h2, Options{})
	all = s2.processAll(buildRequest(CodeGET, 11, []byte{3}, "/slow", nil), testAddr)
	if len(all) != 2 || mustParse(t, all[1]).typ != typeCON {
		t.Fatalf("metadata separate: %d datagrams", len(all))
	}
	// NON request never separates.
	expectSeparate = false
	all = s.processAll(buildRequestOpts(typeNON, CodeGET, 12, []byte{3}, "/slow", nil, nil), testAddr)
	if len(all) != 1 || mustParse(t, all[0]).typ != typeNON {
		t.Fatalf("NON should get one NON response, got %d", len(all))
	}
}

func TestUnknownOptionsAndPing(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/r": []byte("v")}}
	s := newTestServer(kv.handler(), Options{})
	// Unknown critical (odd) option 99 -> 4.02.
	m := oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 1, []byte{1}, "/r", nil,
		[]option{{99, []byte("x")}}))
	if m.code != CodeBadOption {
		t.Fatalf("unknown critical code %d, want 4.02", m.code)
	}
	// Unknown elective (even) option 100 is ignored.
	m = oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 2, []byte{1}, "/r", nil,
		[]option{{100, []byte("x")}}))
	if m.code != CodeContent {
		t.Fatalf("unknown elective code %d", m.code)
	}
	// Empty CON (ping) -> RST.
	all := s.processAll(buildMsg(typeCON, 0, 77, nil, nil, nil), testAddr)
	if len(all) != 1 {
		t.Fatalf("ping: %d datagrams", len(all))
	}
	if rst := mustParse(t, all[0]); rst.typ != typeRST || rst.mid != 77 {
		t.Fatalf("ping response typ %d mid %d", rst.typ, rst.mid)
	}
}

func TestServeWithOptionsValidation(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply(nil), nil
	})
	if _, err := ServeWithOptions("127.0.0.1:0", h, Options{BlockSize: 100}); err == nil {
		t.Fatal("non-power-of-two BlockSize should error")
	}
	conn, err := ServeWithOptions("127.0.0.1:0", h, Options{BlockSize: 64, Separate: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestBlockwiseSeparateAndRenegotiation(t *testing.T) {
	// Server caps blocks at 64 bytes and uses separate responses; the
	// client starts at SZX 6 (1024) and must adapt after 2.31 Continue.
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{BlockSize: 64, Separate: true})
	tr := &datagramTransport{t: t, s: s}
	body := make([]byte, 2000)
	for i := range body {
		body[i] = byte(i >> 3)
	}
	code, _, err := putBlockwise(tr, "/big", body, 6)
	if err != nil || code != CodeChanged {
		t.Fatalf("putBlockwise code %d err %v", code, err)
	}
	if len(kv.store["/big"]) != 2000 {
		t.Fatalf("stored %d bytes", len(kv.store["/big"]))
	}
	code, got, err := getBlockwise(tr, "/big", 6)
	if err != nil || code != CodeContent || len(got) != 2000 {
		t.Fatalf("getBlockwise code %d len %d err %v", code, len(got), err)
	}
	for i := range body {
		if got[i] != body[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
}

func TestBlock2ETagChangeDetected(t *testing.T) {
	n := 0
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		n++
		return kernel.OKReply(make([]byte, 200+n)), nil // representation keeps changing
	})
	s := newTestServer(h, Options{})
	tr := &datagramTransport{t: t, s: s}
	if _, _, err := getBlockwise(tr, "/unstable", 2); err == nil {
		t.Fatal("expected ETag-change error during Block2 transfer")
	}
}

func TestObserveRegisterDeregisterNoConn(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/r": []byte("v1")}}
	s := newTestServer(kv.handler(), Options{})
	zero, one := 0, 1
	m := oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 1, []byte{5}, "/r", nil,
		[]option{{optObserve, encodeUint(uint32(zero))}}))
	if m.observe == nil || *m.observe != 0 {
		t.Fatalf("observe echo %+v", m.observe)
	}
	// PUT triggers notify; with no UDP conn it must not panic.
	oneResp(t, s, buildRequest(CodePUT, 2, []byte{6}, "/r", []byte("v2")))
	oneResp(t, s, buildRequestOpts(typeCON, CodeGET, 3, []byte{5}, "/r", nil,
		[]option{{optObserve, encodeUint(uint32(one))}}))
	s.mu.Lock()
	left := len(s.observers["/r"])
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("observers after deregister %d", left)
	}
}
