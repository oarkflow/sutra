package coap

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/dtls"
)

func TestDedupCachedResponse(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{})
	req := buildRequest(CodePUT, 4242, []byte{9}, "/dedup", []byte("v"))
	var first, second [][]byte
	s.handleDatagram(req, testAddr, func(b []byte) { first = append(first, b) })
	s.handleDatagram(req, testAddr, func(b []byte) { second = append(second, b) })
	if kv.calls != 1 {
		t.Fatalf("handler calls %d, want 1 (dedup)", kv.calls)
	}
	if len(first) != 1 || len(second) != 1 || !bytes.Equal(first[0], second[0]) {
		t.Fatalf("cached response mismatch %v %v", first, second)
	}
	// Different MID is a new request.
	s.handleDatagram(buildRequest(CodePUT, 4243, []byte{9}, "/dedup", []byte("v")),
		testAddr, func(b []byte) {})
	if kv.calls != 2 {
		t.Fatalf("handler calls %d, want 2", kv.calls)
	}
}

type fakePacketConn struct {
	writes   [][]byte
	reads    [][]byte
	timeouts int // number of initial Reads that time out
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func (f *fakePacketConn) Write(b []byte) (int, error) {
	f.writes = append(f.writes, append([]byte(nil), b...))
	return len(b), nil
}
func (f *fakePacketConn) Read(b []byte) (int, error) {
	if f.timeouts > 0 {
		f.timeouts--
		return 0, timeoutErr{}
	}
	if len(f.reads) == 0 {
		return 0, errors.New("no more datagrams")
	}
	n := copy(b, f.reads[0])
	f.reads = f.reads[1:]
	return n, nil
}
func (f *fakePacketConn) SetReadDeadline(time.Time) error { return nil }
func (f *fakePacketConn) Close() error                    { return nil }

func TestClientCONRetransmission(t *testing.T) {
	token := []byte{1, 2, 3}
	resp := buildMsg(typeACK, CodeContent, 77, token, nil, []byte("hello"))
	fake := &fakePacketConn{timeouts: 2, reads: [][]byte{resp}}
	tr := &udpTransport{conn: fake, ackTimeout: time.Millisecond, maxRetransmit: 4}
	m, err := tr.roundTrip(buildRequest(CodeGET, 77, token, "/x", nil))
	if err != nil {
		t.Fatal(err)
	}
	if string(m.payload) != "hello" {
		t.Fatalf("payload %q", m.payload)
	}
	if len(fake.writes) != 3 {
		t.Fatalf("writes %d, want 3 (initial + 2 retransmits)", len(fake.writes))
	}
	for _, w := range fake.writes {
		if !bytes.Equal(w, fake.writes[0]) {
			t.Fatal("retransmit differs from original")
		}
	}
	// Exhaustion: all timeouts -> error after maxRetransmit+1 sends.
	fake2 := &fakePacketConn{timeouts: 100}
	tr2 := &udpTransport{conn: fake2, ackTimeout: time.Millisecond, maxRetransmit: 2}
	if _, err := tr2.roundTrip(buildRequest(CodeGET, 78, token, "/x", nil)); err == nil {
		t.Fatal("expected retransmission exhaustion error")
	}
	if len(fake2.writes) != 3 {
		t.Fatalf("writes %d, want 3", len(fake2.writes))
	}
	// RST stops retransmission.
	fake3 := &fakePacketConn{reads: [][]byte{buildMsg(typeRST, 0, 79, nil, nil, nil)}}
	tr3 := &udpTransport{conn: fake3, ackTimeout: time.Millisecond, maxRetransmit: 4}
	if _, err := tr3.roundTrip(buildRequest(CodeGET, 79, token, "/x", nil)); err == nil {
		t.Fatal("expected RST error")
	}
}

func TestObserveCONNotification(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/temp": []byte("20")}}
	s := newTestServer(kv.handler(), Options{ObserveCON: true})
	var notes [][]byte
	get := buildRequestOpts(typeCON, CodeGET, 10, []byte{5}, "/temp", nil,
		[]option{{optObserve, encodeUint(0)}})
	s.handleDatagram(get, testAddr, func(b []byte) { notes = append(notes, b) })
	if len(notes) != 1 {
		t.Fatalf("registration responses %d", len(notes))
	}
	notes = nil
	s.process(buildRequest(CodePUT, 11, []byte{6}, "/temp", []byte("21")), testAddr)
	if len(notes) != 1 {
		t.Fatalf("notifications %d", len(notes))
	}
	m := mustParse(t, notes[0])
	if m.typ != typeCON || string(m.payload) != "21" ||
		m.observe == nil || *m.observe != 1 {
		t.Fatalf("notification typ %d payload %q observe %v", m.typ, m.payload, m.observe)
	}
	// ACK clears pending.
	s.process(buildMsg(typeACK, 0, m.mid, nil, nil, nil), testAddr)
	s.mu.Lock()
	pending := len(s.pending)
	s.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending %d after ACK", pending)
	}
}

func TestProxyURIHandling(t *testing.T) {
	var gotPath string
	var gotMeta map[string]string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotPath, gotMeta = in.Target, in.Metadata
		return kernel.OKReply([]byte("proxied")), nil
	})
	req := buildRequestOpts(typeCON, CodeGET, 20, []byte{1}, "/ignored", nil,
		[]option{{optProxyURI, []byte("coap://example.com/sensors/temp?unit=c")}})
	// Default: 5.05.
	s := newTestServer(h, Options{})
	m := mustParse(t, s.process(req, testAddr))
	if m.code != CodeProxyingNotSupported {
		t.Fatalf("proxy code %d, want 5.05 (%d)", m.code, CodeProxyingNotSupported)
	}
	// AllowProxy: forwarded with metadata.
	s2 := newTestServer(h, Options{AllowProxy: true})
	m = mustParse(t, s2.process(req, testAddr))
	if m.code != CodeContent || string(m.payload) != "proxied" {
		t.Fatalf("proxied response %d %q", m.code, m.payload)
	}
	if gotPath != "/sensors/temp" || gotMeta["proxy_uri"] == "" ||
		gotMeta["query"] != "unit=c" {
		t.Fatalf("handler path %q meta %v", gotPath, gotMeta)
	}
}

func TestDTLSLoopback(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	ln, err := ServeDTLSPSK("127.0.0.1:0", kv.handler(), []byte("secret-psk"), "coap")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := &dtls.Config{PSK: []byte("secret-psk"), Identity: "coap",
		HandshakeTimeout: 5 * time.Second}
	addr := ln.Addr().String()
	code, _, err := PutDTLS(addr, "/secure", []byte("s3cr3t"), cfg)
	if err != nil {
		// UDP loopback may be blocked in the build sandbox.
		t.Skipf("DTLS loopback unavailable in sandbox: %v", err)
	}
	if code != CodeChanged {
		t.Fatalf("put code %d", code)
	}
	code, body, err := GetDTLS(addr, "/secure", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if code != CodeContent || string(body) != "s3cr3t" {
		t.Fatalf("get %d %q", code, body)
	}
	_ = net.IPv4len
}

func TestTCPAndBERT(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	ln, err := ServeTCP("127.0.0.1:0", kv.handler(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	cl, err := DialTCP(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.Ping(); err != nil {
		t.Fatal(err)
	}
	cl.Close()

	if code, _, err := PutTCP(addr, "/small", []byte("tcp")); err != nil || code != CodeChanged {
		t.Fatalf("PutTCP %d %v", code, err)
	}
	if code, body, err := GetTCP(addr, "/small"); err != nil ||
		code != CodeContent || string(body) != "tcp" {
		t.Fatalf("GetTCP %d %q %v", code, body, err)
	}
	// BERT upload/download of 10000 bytes (multiple 1024 blocks,
	// multiple BERT messages at 8 blocks each).
	big := bytes.Repeat([]byte("bert-block!"), 1000)[:10000]
	if code, _, err := PutBERT(addr, "/big", big); err != nil || code != CodeChanged {
		t.Fatalf("PutBERT %d %v", code, err)
	}
	code, body, err := GetBERT(addr, "/big")
	if err != nil || code != CodeContent || !bytes.Equal(body, big) {
		t.Fatalf("GetBERT %d len %d err %v", code, len(body), err)
	}
}

// memPacketConn is an in-memory net.PacketConn pair endpoint, used
// to run a real DTLS handshake where UDP loopback is blocked.
type memPacket struct {
	data []byte
	from net.Addr
}

type memPacketConn struct {
	local    *net.UDPAddr
	inbox    chan memPacket
	peer     *memPacketConn
	deadline time.Time
	closed   chan struct{}
}

func memPair() (*memPacketConn, *memPacketConn) {
	a := &memPacketConn{local: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10001},
		inbox: make(chan memPacket, 64), closed: make(chan struct{})}
	b := &memPacketConn{local: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10002},
		inbox: make(chan memPacket, 64), closed: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timeout <-chan time.Time
	if !c.deadline.IsZero() {
		timeout = time.After(time.Until(c.deadline))
	}
	select {
	case pkt := <-c.inbox:
		return copy(p, pkt.data), pkt.from, nil
	case <-timeout:
		return 0, nil, timeoutErr{}
	case <-c.closed:
		return 0, nil, errors.New("closed")
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.peer.inbox <- memPacket{data: append([]byte(nil), p...), from: c.local}
	return len(p), nil
}

func (c *memPacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *memPacketConn) LocalAddr() net.Addr           { return c.local }
func (c *memPacketConn) SetDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return nil
}
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestDTLSInMemory(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := &server{handler: kv.handler(), observers: map[string][]*observer{}}
	serverPC, clientPC := memPair()
	cfg := &dtls.Config{PSK: []byte("secret-psk"), Identity: "coap",
		HandshakeTimeout: 5 * time.Second}
	type result struct {
		conn *dtls.Conn
		err  error
	}
	resCh := make(chan result, 1)
	go func() {
		conn, err := dtls.Server(serverPC, cfg)
		resCh <- result{conn, err}
	}()
	clientConn, err := dtls.Client(clientPC, serverPC.local, cfg)
	if err != nil {
		t.Fatalf("dtls client: %v", err)
	}
	defer clientConn.Close()
	res := <-resCh
	if res.err != nil {
		t.Fatalf("dtls server: %v", res.err)
	}
	go serveDTLSConn(s, res.conn)
	tr := &udpTransport{conn: clientConn, ackTimeout: time.Second, maxRetransmit: 2}
	token, mid := randomTokenMID()
	m, err := tr.roundTrip(buildRequest(CodePUT, mid, token, "/secure", []byte("s3cr3t")))
	if err != nil || m.code != CodeChanged {
		t.Fatalf("dtls put %v %+v", err, m)
	}
	token, mid = randomTokenMID()
	m, err = tr.roundTrip(buildRequest(CodeGET, mid, token, "/secure", nil))
	if err != nil || m.code != CodeContent || string(m.payload) != "s3cr3t" {
		t.Fatalf("dtls get %v %+v", err, m)
	}
}
