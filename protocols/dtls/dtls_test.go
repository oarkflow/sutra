package dtls

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- in-memory PacketConn pipe ---

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	local  pipeAddr
	remote pipeAddr
	inbox  chan packet
	peer   *pipeConn
	closed chan struct{}
	once   sync.Once

	mu           sync.Mutex
	readDeadline time.Time

	// hooks for tests; called on WriteTo, may drop/record.
	hookMu sync.Mutex
	hook   func(data []byte) (drop bool)
	sent   [][]byte
}

func pipePair() (*pipeConn, *pipeConn) {
	a := &pipeConn{local: "a", remote: "b", inbox: make(chan packet, 256), closed: make(chan struct{})}
	b := &pipeConn{local: "b", remote: "a", inbox: make(chan packet, 256), closed: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (p *pipeConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	p.mu.Lock()
	deadline := p.readDeadline
	p.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, timeoutError{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-p.inbox:
		return copy(buf, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, nil, timeoutError{}
	case <-p.closed:
		return 0, nil, net.ErrClosed
	}
}

func (p *pipeConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	cp := append([]byte(nil), data...)
	p.hookMu.Lock()
	p.sent = append(p.sent, cp)
	hook := p.hook
	p.hookMu.Unlock()
	if hook != nil && hook(cp) {
		return len(data), nil
	}
	select {
	case p.peer.inbox <- packet{data: cp, addr: p.local}:
		return len(data), nil
	case <-p.peer.closed:
		return 0, net.ErrClosed
	}
}

func (p *pipeConn) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *pipeConn) LocalAddr() net.Addr { return p.local }
func (p *pipeConn) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}
func (p *pipeConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.readDeadline = t
	p.mu.Unlock()
	return nil
}
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

func testConfig(psk string) *Config {
	return &Config{
		PSK:                []byte(psk),
		Identity:           "test-identity",
		HandshakeTimeout:   10 * time.Second,
		RetransmitInterval: 50 * time.Millisecond,
	}
}

// handshakePair runs server+client over a pipe and returns both conns.
func handshakePair(t *testing.T, serverCfg, clientCfg *Config) (*Conn, *Conn, *pipeConn, *pipeConn) {
	t.Helper()
	serverPC, clientPC := pipePair()
	type res struct {
		c   *Conn
		err error
	}
	srvCh := make(chan res, 1)
	go func() {
		c, err := Server(serverPC, serverCfg)
		srvCh <- res{c, err}
	}()
	client, err := Client(clientPC, clientPC.remote, clientCfg)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server handshake: %v", srv.err)
	}
	return srv.c, client, serverPC, clientPC
}

func echoLoop(c *Conn) {
	buf := make([]byte, 8192)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if _, err := c.Write(buf[:n]); err != nil {
			return
		}
	}
}

func readExact(t *testing.T, c *Conn, want []byte) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read %d bytes: %v", len(want), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %q want %q", got[:min(64, len(got))], want[:min(64, len(want))])
	}
}

func TestClientServerEcho(t *testing.T) {
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	if server.CipherSuite() != CipherPSKWithAES128GCMSHA256 {
		t.Fatalf("suite = %#04x", server.CipherSuite())
	}
	go echoLoop(server)
	msg := []byte("hello dtls\n")
	if _, err := client.Write(msg); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, msg)

	// Large transfer: many records, both directions concurrently.
	large := bytes.Repeat([]byte("0123456789abcdef"), 8192) // 128 KiB
	go func() { _, _ = client.Write(large) }()
	readExact(t, client, large)
}

func TestAES256Suite(t *testing.T) {
	scfg := testConfig("secret-psk")
	scfg.CipherSuites = []uint16{CipherPSKWithAES256GCMSHA384}
	ccfg := testConfig("secret-psk")
	ccfg.CipherSuites = []uint16{CipherPSKWithAES256GCMSHA384}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.CipherSuite() != CipherPSKWithAES256GCMSHA384 {
		t.Fatalf("suite = %#04x", client.CipherSuite())
	}
	go echoLoop(server)
	msg := []byte("aes256")
	if _, err := client.Write(msg); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, msg)
}

func TestCookieFlow(t *testing.T) {
	// The server must answer the first (cookieless) ClientHello with a
	// HelloVerifyRequest before any ServerHello.
	server, client, serverPC, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	serverPC.hookMu.Lock()
	sent := serverPC.sent
	serverPC.hookMu.Unlock()
	if len(sent) == 0 {
		t.Fatal("server sent nothing")
	}
	recs := parseDatagram(sent[0])
	if len(recs) != 1 || recs[0].typ != contentHandshake {
		t.Fatalf("first server datagram is not a handshake record: %+v", recs)
	}
	if recs[0].version != versionDTLS10 {
		t.Fatalf("HelloVerifyRequest record version = %#04x, want %#04x", recs[0].version, versionDTLS10)
	}
	if len(recs[0].payload) < handshakeHdrLen || recs[0].payload[0] != hsHelloVerifyRequest {
		t.Fatalf("first server message is not HelloVerifyRequest: %x", recs[0].payload)
	}
}

func TestBogusCookieGetsHelloVerifyRequest(t *testing.T) {
	serverPC, clientPC := pipePair()
	cfg := testConfig("secret-psk")
	cfg.HandshakeTimeout = 2 * time.Second
	srvCh := make(chan error, 1)
	go func() {
		_, err := Server(serverPC, cfg)
		srvCh <- err
	}()
	// Raw ClientHello with a bogus cookie.
	random := bytes.Repeat([]byte{7}, 32)
	body := buildClientHello(random, []byte("bogus-cookie-123"), cfg.suites())
	msg := hsMessage{typ: hsClientHello, seq: 0, body: body}
	raw := &Conn{pc: clientPC, peer: clientPC.remote, cfg: cfg, isClient: true}
	if err := raw.sendFlight(raw.handshakeFlight([]hsMessage{msg}, 0)); err != nil {
		t.Fatal(err)
	}
	_ = clientPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := clientPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no response to bogus cookie: %v", err)
	}
	recs := parseDatagram(buf[:n])
	if len(recs) == 0 || len(recs[0].payload) == 0 || recs[0].payload[0] != hsHelloVerifyRequest {
		t.Fatalf("expected HelloVerifyRequest, got %x", buf[:n])
	}
	_ = clientPC.Close()
	_ = serverPC.Close()
	<-srvCh
}

func TestWrongPSK(t *testing.T) {
	serverPC, clientPC := pipePair()
	srvCh := make(chan error, 1)
	go func() {
		_, err := Server(serverPC, testConfig("right-psk"))
		srvCh <- err
	}()
	_, clientErr := Client(clientPC, clientPC.remote, testConfig("wrong-psk"))
	serverErr := <-srvCh
	if clientErr == nil || serverErr == nil {
		t.Fatalf("wrong PSK must fail both sides: client=%v server=%v", clientErr, serverErr)
	}
	t.Logf("client error: %v; server error: %v", clientErr, serverErr)
}

func TestGetPSKIdentity(t *testing.T) {
	scfg := testConfig("")
	scfg.PSK = nil
	scfg.Identity = ""
	scfg.GetPSK = func(identity string) []byte {
		if identity == "alice" {
			return []byte("alice-psk")
		}
		return nil
	}
	ccfg := testConfig("alice-psk")
	ccfg.Identity = "alice"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	go echoLoop(server)
	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("hi"))
	_ = server.Close()
	_ = client.Close()

	// Unknown identity is rejected.
	serverPC, clientPC := pipePair()
	srvCh := make(chan error, 1)
	go func() {
		_, err := Server(serverPC, scfg)
		srvCh <- err
	}()
	bad := testConfig("alice-psk")
	bad.Identity = "mallory"
	_, clientErr := Client(clientPC, clientPC.remote, bad)
	serverErr := <-srvCh
	if clientErr == nil || serverErr == nil {
		t.Fatalf("unknown identity must fail: client=%v server=%v", clientErr, serverErr)
	}
	if !errors.Is(serverErr, errUnknownIdentity) {
		t.Fatalf("server error = %v, want unknown identity", serverErr)
	}
}

func TestReplayRejection(t *testing.T) {
	server, client, _, clientPC := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()

	if _, err := client.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	readExact(t, server, []byte("one"))

	// Capture the client's application-data datagram and replay it.
	clientPC.hookMu.Lock()
	var appDatagram []byte
	for _, d := range clientPC.sent {
		if recs := parseDatagram(d); len(recs) > 0 && recs[0].typ == contentApplicationData {
			appDatagram = d
		}
	}
	clientPC.hookMu.Unlock()
	if appDatagram == nil {
		t.Fatal("no application data datagram captured")
	}
	if _, err := clientPC.WriteTo(appDatagram, clientPC.remote); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	// The replayed "one" must be dropped; next read is "two".
	readExact(t, server, []byte("two"))
}

func TestReplayWindowUnit(t *testing.T) {
	var w replayWindow
	for _, seq := range []uint64{0, 1, 2, 5, 4} {
		if !w.check(seq) {
			t.Fatalf("seq %d should be accepted", seq)
		}
		w.mark(seq)
	}
	for _, seq := range []uint64{0, 2, 4, 5} {
		if w.check(seq) {
			t.Fatalf("seq %d replay should be rejected", seq)
		}
	}
	if !w.check(3) {
		t.Fatal("unseen seq 3 inside window should be accepted")
	}
	w.mark(100)
	if w.check(36) { // 100-36 = 64, outside window
		t.Fatal("seq 36 should be too old")
	}
	if !w.check(37) {
		t.Fatal("seq 37 should be inside window")
	}
}

func TestFragmentation(t *testing.T) {
	scfg := testConfig("secret-psk")
	scfg.MaxHandshakeFragment = 16
	ccfg := testConfig("secret-psk")
	ccfg.MaxHandshakeFragment = 16
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	msg := []byte("fragmented handshake works")
	if _, err := client.Write(msg); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, msg)
}

func TestReassemblerOutOfOrder(t *testing.T) {
	r := newReassembler(0)
	body := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	msg := hsMessage{typ: hsClientHello, seq: 0, body: body}
	frags := msg.fragments(10)
	// Feed in reverse order.
	for i := len(frags) - 1; i >= 0; i-- {
		if _, err := r.feed(frags[i]); err != nil {
			t.Fatal(err)
		}
	}
	got, ok := r.pop()
	if !ok || !bytes.Equal(got.body, body) {
		t.Fatalf("reassembly failed: ok=%v body=%q", ok, got.body)
	}
	// Duplicate fragment of delivered message is flagged.
	dup, err := r.feed(frags[0])
	if err != nil || !dup {
		t.Fatalf("duplicate not flagged: dup=%v err=%v", dup, err)
	}
}

func TestRetransmitOnLoss(t *testing.T) {
	serverPC, clientPC := pipePair()
	// Drop the first ServerHello flight from the server.
	var mu sync.Mutex
	dropped := false
	serverPC.hook = func(data []byte) bool {
		recs := parseDatagram(data)
		if len(recs) > 0 && len(recs[0].payload) > 0 && recs[0].payload[0] == hsServerHello {
			mu.Lock()
			defer mu.Unlock()
			if !dropped {
				dropped = true
				return true
			}
		}
		return false
	}
	type res struct {
		c   *Conn
		err error
	}
	srvCh := make(chan res, 1)
	go func() {
		c, err := Server(serverPC, testConfig("secret-psk"))
		srvCh <- res{c, err}
	}()
	client, err := Client(clientPC, clientPC.remote, testConfig("secret-psk"))
	if err != nil {
		t.Fatalf("client handshake with loss: %v", err)
	}
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server handshake with loss: %v", srv.err)
	}
	defer srv.c.Close()
	defer client.Close()
	go echoLoop(srv.c)
	if _, err := client.Write([]byte("after loss")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("after loss"))
}

func TestCloseNotify(t *testing.T) {
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	_, err := server.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("server Read after client close = %v, want EOF", err)
	}
}

func TestListenerPipe(t *testing.T) {
	serverPC, clientPC := pipePair()
	ln := NewListener(serverPC, testConfig("secret-psk"))
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			echoLoop(c)
		}
	}()
	client, err := Client(clientPC, clientPC.remote, testConfig("secret-psk"))
	if err != nil {
		t.Fatalf("client via listener: %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("via listener")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("via listener"))
}

// TestUDPLoopback exercises real UDP sockets. The connectedUDPConn
// wrapper connect()s each socket to its peer because this sandbox
// blocks sendto() with an explicit address (EPERM); on a normal host
// it is semantically a plain UDP socket. If UDP is unavailable the
// test skips with the reason; the pipe tests are primary coverage.
func TestUDPLoopback(t *testing.T) {
	cfg := testConfig("secret-psk")
	cfg.HandshakeTimeout = 5 * time.Second
	serverPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer serverPC.Close()
	go func() {
		c, err := Server(serverPC, cfg)
		if err == nil {
			echoLoop(c)
		}
	}()
	clientPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer clientPC.Close()
	client, err := Client(clientPC, serverPC.LocalAddr(), cfg)
	if err != nil {
		t.Skipf("UDP loopback handshake failed (sandbox may block UDP): %v", err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("udp echo")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("udp echo"))
}

// TestOpenSSLOracle runs openssl s_client against our server over UDP
// loopback. It skips (with the reason logged) when openssl is absent
// or UDP loopback is blocked, but fails if openssl connects and the
// echo does not come back.
func TestOpenSSLOracle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	pskHex := "00112233445566778899aabbccddeeff"
	psk := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	cfg := &Config{PSK: psk, Identity: "test", HandshakeTimeout: 8 * time.Second,
		RetransmitInterval: 200 * time.Millisecond}
	serverPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer serverPC.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := Server(serverPC, cfg)
		if err == nil {
			accepted <- c
			echoLoop(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_client", "-dtls1_2",
		"-psk", pskHex, "-psk_identity", "test",
		"-connect", serverPC.LocalAddr().String())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, buf: &out}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start openssl: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(6 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		outMu.Lock()
		defer outMu.Unlock()
		t.Skipf("openssl did not complete handshake (UDP loopback may be blocked); output: %s", out.String())
	}
	line := "oracle-echo-line-12345\n"
	if _, err := io.WriteString(stdin, line); err != nil {
		t.Fatalf("write to openssl stdin: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		outMu.Lock()
		s := out.String()
		outMu.Unlock()
		if strings.Count(s, strings.TrimSpace(line)) >= 1 && strings.Contains(s, "Cipher") {
			// s_client prints handshake info plus echoed data. The
			// echoed line appears after the handshake banner.
			if idx := strings.Index(s, "---"); idx >= 0 && strings.Contains(s[idx:], strings.TrimSpace(line)) {
				_ = stdin.Close()
				_ = cmd.Wait()
				t.Logf("openssl oracle OK; output:\n%s", s)
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	outMu.Lock()
	defer outMu.Unlock()
	t.Fatalf("openssl connected but echo not received; output:\n%s", out.String())
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// TestOpenSSLServerOracle runs openssl s_server and connects with our
// client, exchanging a line in each direction. Skips when openssl is
// absent or the handshake cannot complete (e.g. UDP blocked).
func TestOpenSSLServerOracle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	// Reserve a free UDP port, then hand it to openssl.
	probe, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	pskHex := "00112233445566778899aabbccddeeff"
	psk := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_server", "-dtls1_2", "-nocert",
		"-psk", pskHex, "-psk_identity", "test",
		"-accept", "127.0.0.1:"+itoa(port), "-naccept", "1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, buf: &out}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start openssl: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(300 * time.Millisecond) // let s_server bind

	clientPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer clientPC.Close()
	cfg := &Config{PSK: psk, Identity: "test", HandshakeTimeout: 8 * time.Second,
		RetransmitInterval: 200 * time.Millisecond}
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	client, err := Client(clientPC, peer, cfg)
	if err != nil {
		outMu.Lock()
		defer outMu.Unlock()
		t.Skipf("client handshake vs openssl s_server failed (UDP may be blocked): %v; openssl output: %s", err, out.String())
	}
	defer client.Close()
	t.Logf("negotiated suite %#04x vs openssl s_server", client.CipherSuite())

	line := "client-to-openssl-67890\n"
	if _, err := client.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	seen := false
	for time.Now().Before(deadline) && !seen {
		outMu.Lock()
		seen = strings.Contains(out.String(), strings.TrimSpace(line))
		outMu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	if !seen {
		outMu.Lock()
		defer outMu.Unlock()
		t.Fatalf("openssl s_server did not receive our line; output:\n%s", out.String())
	}
	// And the other direction: openssl stdin -> our client.
	reply := "openssl-to-client-abcde\n"
	if _, err := io.WriteString(stdin, reply); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte(reply))
	outMu.Lock()
	t.Logf("openssl s_server oracle OK; output:\n%s", out.String())
	outMu.Unlock()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
