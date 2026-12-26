package fix

import (
	"bufio"
	"net"
	"testing"
	"time"
)

type fixClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialFix(t *testing.T, addr string) *fixClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return &fixClient{t: t, c: c, r: bufio.NewReader(c)}
}

func (f *fixClient) send(raw []byte) {
	f.t.Helper()
	if _, err := f.c.Write(raw); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixClient) recv() *Message {
	f.t.Helper()
	raw, err := readMessage(f.r)
	if err != nil {
		f.t.Fatal(err)
	}
	m, err := Parse(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

func (f *fixClient) exchange(raw []byte) *Message {
	f.send(raw)
	return f.recv()
}

func logon(t *testing.T, f *fixClient, seq int) *Message {
	t.Helper()
	raw, _ := Build("A", "CLIENT", "BROKER", seq, Field{98, "0"}, Field{108, "30"})
	return f.exchange(raw)
}

func TestResendRequestGapFill(t *testing.T) {
	store := NewMessageStore(100)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := dialFix(t, ln.Addr().String())
	// Outbound seq plan: 1=Logon ack (admin), 2=ExecutionReport,
	// 3=Heartbeat (admin echo), 4=ExecutionReport.
	if m := logon(t, f, 1); m.MsgType() != "A" || m.Get(34) != "1" {
		t.Fatalf("logon ack = %+v", m.Fields)
	}
	order, _ := Build("D", "CLIENT", "BROKER", 2, Field{11, "O1"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "10"})
	if m := f.exchange(order); m.MsgType() != "8" || m.Get(34) != "2" {
		t.Fatalf("exec report = %+v", m.Fields)
	}
	hb, _ := BuildHeartbeat("CLIENT", "BROKER", 3, "")
	if m := f.exchange(hb); m.MsgType() != "0" || m.Get(34) != "3" {
		t.Fatalf("heartbeat = %+v", m.Fields)
	}
	order2, _ := Build("D", "CLIENT", "BROKER", 4, Field{11, "O2"}, Field{55, "MSFT"}, Field{54, "2"}, Field{38, "5"})
	if m := f.exchange(order2); m.MsgType() != "8" || m.Get(34) != "4" {
		t.Fatalf("exec report 2 = %+v", m.Fields)
	}
	if store.Len() != 4 {
		t.Fatalf("store len = %d, want 4", store.Len())
	}
	// Resend 1..0 (all): expect GapFill(34=1,36=2), resent 8 (34=2,
	// 43=Y, 122 set), GapFill(34=3,36=4), resent 8 (34=4, 43=Y).
	rr, _ := BuildResendRequest("CLIENT", "BROKER", 5, 1, 0)
	f.send(rr)
	m := f.recv()
	if m.MsgType() != "4" || m.Get(34) != "1" || m.Get(36) != "2" || m.Get(123) != "Y" {
		t.Fatalf("gapfill 1 = %+v", m.Fields)
	}
	m = f.recv()
	if m.MsgType() != "8" || m.Get(34) != "2" || m.Get(43) != "Y" || m.Get(122) == "" || m.Get(11) != "O1" {
		t.Fatalf("resent exec = %+v", m.Fields)
	}
	m = f.recv()
	if m.MsgType() != "4" || m.Get(34) != "3" || m.Get(36) != "4" {
		t.Fatalf("gapfill 2 = %+v", m.Fields)
	}
	m = f.recv()
	if m.MsgType() != "8" || m.Get(34) != "4" || m.Get(43) != "Y" || m.Get(11) != "O2" {
		t.Fatalf("resent exec 2 = %+v", m.Fields)
	}
	// Next fresh outbound message continues at seq 5 (resends did not
	// consume sequence numbers).
	hb2, _ := BuildHeartbeat("CLIENT", "BROKER", 6, "")
	if m := f.exchange(hb2); m.Get(34) != "5" {
		t.Fatalf("post-resend seq = %s, want 5", m.Get(34))
	}
	// Invalid resend range -> session Reject.
	bad, _ := BuildResendRequest("CLIENT", "BROKER", 7, 0, 0)
	if m := f.exchange(bad); m.MsgType() != "3" {
		t.Fatalf("bad resend reply = %+v", m.Fields)
	}
}

func TestInboundSequenceResetAndGapResend(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{OnGapResendRequest: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := dialFix(t, ln.Addr().String())
	logon(t, f, 1)
	// Gap: send seq 5, expect ResendRequest 7=2 16=0, message not processed.
	order, _ := Build("D", "CLIENT", "BROKER", 5, Field{11, "O9"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "1"})
	m := f.exchange(order)
	if m.MsgType() != "2" || m.Get(7) != "2" || m.Get(16) != "0" {
		t.Fatalf("gap reply = %+v, want ResendRequest 7=2", m.Fields)
	}
	// Peer gap-fills 2..4 with SequenceReset (34=2, 36=5), then resends
	// the order as PossDup with its original seq 5.
	sr, _ := BuildSequenceReset("CLIENT", "BROKER", 2, 5, true)
	f.send(sr)
	resent, _ := Build("D", "CLIENT", "BROKER", 5, Field{43, "Y"}, Field{11, "O9"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "1"})
	if m := f.exchange(resent); m.MsgType() != "8" || m.Get(11) != "O9" {
		t.Fatalf("resent order reply = %+v", m.Fields)
	}
	// Duplicate PossDup (seq 5 again, expected 6) is silently ignored;
	// the next heartbeat (seq 6) is the next reply.
	f.send(resent)
	hb, _ := BuildHeartbeat("CLIENT", "BROKER", 6, "")
	if m := f.exchange(hb); m.MsgType() != "0" {
		t.Fatalf("after duplicate = %+v, want heartbeat", m.Fields)
	}
	// SequenceReset backwards -> Reject.
	sr2, _ := BuildSequenceReset("CLIENT", "BROKER", 7, 3, false)
	if m := f.exchange(sr2); m.MsgType() != "3" {
		t.Fatalf("backwards reset reply = %+v", m.Fields)
	}
}

func TestTestRequestTimingAndLogoutHandshake(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		HeartbeatInterval: 100 * time.Millisecond,
		TestRequestGrace:  100 * time.Millisecond,
		LogoutTimeout:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := dialFix(t, ln.Addr().String())
	logon(t, f, 1)
	// Stay silent: server should send TestRequest (35=1) with a
	// TestReqID after ~interval+grace (heartbeats may arrive first).
	deadline := time.Now().Add(3 * time.Second)
	var testReq *Message
	for time.Now().Before(deadline) {
		m := f.recv()
		if m.MsgType() == "1" {
			testReq = m
			break
		}
		if m.MsgType() != "0" {
			t.Fatalf("unexpected message while idle: %+v", m.Fields)
		}
	}
	if testReq == nil || testReq.Get(112) == "" {
		t.Fatalf("no TestRequest received, got %+v", testReq)
	}
	// Answer with Heartbeat echoing TestReqID; then Logout handshake:
	// we send Logout, server replies Logout and closes.
	hb, _ := BuildHeartbeat("CLIENT", "BROKER", 2, testReq.Get(112))
	f.send(hb)
	lo, _ := BuildLogout("CLIENT", "BROKER", 3, "bye")
	f.send(lo)
	// Drain any timer heartbeats until the Logout reply.
	for {
		m := f.recv()
		if m.MsgType() == "5" {
			break
		}
		if m.MsgType() != "0" && m.MsgType() != "1" {
			t.Fatalf("unexpected pre-logout message %+v", m.Fields)
		}
	}
	// Connection should now be closed by the server.
	_ = f.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := readMessage(f.r); err == nil {
		t.Fatal("connection still open after logout handshake")
	}
}

func TestHeartbeatTimeoutInitiatesLogout(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		HeartbeatInterval: 80 * time.Millisecond,
		TestRequestGrace:  80 * time.Millisecond,
		LogoutTimeout:     300 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := dialFix(t, ln.Addr().String())
	logon(t, f, 1)
	// Never answer: expect TestRequest, then server-initiated Logout.
	sawTest, sawLogout := false, false
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !sawLogout {
		m := f.recv()
		switch m.MsgType() {
		case "1":
			sawTest = true
		case "5":
			sawLogout = true
			if m.Get(58) == "" {
				t.Fatal("logout without reason text")
			}
		case "0":
		default:
			t.Fatalf("unexpected %+v", m.Fields)
		}
	}
	if !sawTest || !sawLogout {
		t.Fatalf("sawTest=%v sawLogout=%v", sawTest, sawLogout)
	}
	// Acknowledge logout; server closes.
	lo, _ := BuildLogout("CLIENT", "BROKER", 2, "")
	f.send(lo)
	_ = f.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := readMessage(f.r); err == nil {
		t.Fatal("connection still open after logout ack")
	}
}

func TestMessageStoreEviction(t *testing.T) {
	s := NewMessageStore(3)
	for i := 1; i <= 5; i++ {
		raw, _ := Build("8", "BROKER", "CLIENT", i, Field{11, "O"})
		s.Put(i, raw)
	}
	if s.Len() != 3 || s.Highest() != 5 {
		t.Fatalf("store len/highest = %d/%d", s.Len(), s.Highest())
	}
	if _, ok := s.Get(1); ok {
		t.Fatal("evicted message still present")
	}
	// Resending an evicted range gap-fills it.
	responses, err := resendResponses(s, "BROKER", "CLIENT", 1, 3)
	if err != nil || len(responses) != 2 {
		t.Fatalf("resendResponses = %d err=%v", len(responses), err)
	}
	m, _ := Parse(responses[0])
	if m.MsgType() != "4" || m.Get(34) != "1" || m.Get(36) != "3" {
		t.Fatalf("evicted gapfill = %+v", m.Fields)
	}
	m, _ = Parse(responses[1])
	if m.MsgType() != "8" || m.Get(43) != "Y" {
		t.Fatalf("resent = %+v", m.Fields)
	}
}
