package stomp

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// raw is a wire-level STOMP client for compliance tests.
type raw struct {
	t  *testing.T
	nc net.Conn
	r  *bufio.Reader
}

func rawConnect(t *testing.T, addr string, headers map[string]string) (*raw, Frame) {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c := &raw{t: t, nc: nc, r: bufio.NewReader(nc)}
	if headers == nil {
		headers = map[string]string{}
	}
	if _, ok := headers["accept-version"]; !ok {
		headers["accept-version"] = "1.2"
	}
	if _, ok := headers["host"]; !ok {
		headers["host"] = "sutra"
	}
	c.write(Frame{Command: "CONNECT", Headers: headers})
	f := c.read()
	if f.Command != "CONNECTED" {
		t.Fatalf("want CONNECTED, got %+v", f)
	}
	return c, f
}

func (c *raw) write(f Frame) {
	c.t.Helper()
	if f.Headers == nil {
		f.Headers = map[string]string{}
	}
	if err := writeFrame(c.nc, f); err != nil {
		c.t.Fatal(err)
	}
}

func (c *raw) read() Frame {
	c.t.Helper()
	c.nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	f, err := readFrame(c.r)
	if err != nil {
		c.t.Fatalf("readFrame: %v", err)
	}
	return f
}

// expectReceipt reads one frame and asserts it is the RECEIPT for id.
func (c *raw) expectReceipt(id string) {
	c.t.Helper()
	f := c.read()
	if f.Command != "RECEIPT" || f.Headers["receipt-id"] != id {
		c.t.Fatalf("want RECEIPT %s, got %+v", id, f)
	}
}

// expectNoFrame asserts nothing arrives within d (heart-beats off).
func (c *raw) expectNoFrame(d time.Duration) {
	c.t.Helper()
	c.nc.SetReadDeadline(time.Now().Add(d))
	f, err := readFrame(c.r)
	if err == nil {
		c.t.Fatalf("unexpected frame %+v", f)
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		c.t.Fatalf("want timeout, got %v", err)
	}
}

func serveOpts(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestHeartBeatNegotiation(t *testing.T) {
	for _, tc := range []struct {
		cx, cy, sx, sy   int
		wantSend, wantIn int
	}{
		{0, 0, 10000, 10000, 0, 0},                // client disables both
		{5000, 5000, 0, 0, 0, 0},                  // server disables both
		{5000, 20000, 10000, 10000, 20000, 10000}, // max() each way
		{20000, 5000, 10000, 30000, 10000, 30000},
		{0, 5000, 10000, 10000, 10000, 0}, // one-way only
		{5000, 0, 10000, 10000, 0, 10000},
	} {
		send, in := negotiateHeartBeat(tc.cx, tc.cy, tc.sx, tc.sy)
		if send != tc.wantSend || in != tc.wantIn {
			t.Errorf("negotiate(%d,%d,%d,%d) = %d,%d want %d,%d",
				tc.cx, tc.cy, tc.sx, tc.sy, send, in, tc.wantSend, tc.wantIn)
		}
	}
	for v, want := range map[string][2]int{
		"": {0, 0}, "100,200": {100, 200}, " 100 , 200 ": {100, 200},
		"junk": {0, 0}, "100": {0, 0}, "-1,5": {0, 0}, "a,b": {0, 0},
	} {
		cx, cy := parseHeartBeat(v)
		if cx != want[0] || cy != want[1] {
			t.Errorf("parseHeartBeat(%q) = %d,%d want %v", v, cx, cy, want)
		}
	}
}

func TestHeartBeatServerSendsWhenIdle(t *testing.T) {
	addr := serveOpts(t, Options{HeartBeatSendMS: 50, HeartBeatRecvMS: 50})
	// cy=50: client wants server heart-beats; cx=0: client sends none.
	c, connected := rawConnect(t, addr, map[string]string{"heart-beat": "0,50"})
	defer c.nc.Close()
	if connected.Headers["heart-beat"] != "50,50" {
		t.Fatalf("CONNECTED heart-beat = %q, want 50,50", connected.Headers["heart-beat"])
	}
	// Idle: a bare newline must arrive well within 1s.
	c.nc.SetReadDeadline(time.Now().Add(time.Second))
	b, err := c.r.ReadByte()
	if err != nil || b != '\n' {
		t.Fatalf("want heart-beat newline, got %q %v", b, err)
	}
}

func TestHeartBeatMaxRuleOnWire(t *testing.T) {
	addr := serveOpts(t, Options{HeartBeatSendMS: 50, HeartBeatRecvMS: 50})
	// cy=400 > sx=50, so the server sends every max(50,400)=400ms,
	// not every 50ms. Nothing should arrive in the first 150ms.
	c, _ := rawConnect(t, addr, map[string]string{"heart-beat": "0,400"})
	defer c.nc.Close()
	c.nc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if b, err := c.r.ReadByte(); err == nil {
		t.Fatalf("heart-beat %q arrived before negotiated 400ms interval", b)
	}
	c.nc.SetReadDeadline(time.Now().Add(time.Second))
	if b, err := c.r.ReadByte(); err != nil || b != '\n' {
		t.Fatalf("want heart-beat after 400ms, got %q %v", b, err)
	}
}

func TestHeartBeatAbsentHeaderDisables(t *testing.T) {
	addr := serveOpts(t, Options{HeartBeatSendMS: 50, HeartBeatRecvMS: 50})
	c, connected := rawConnect(t, addr, nil) // no heart-beat header = 0,0
	defer c.nc.Close()
	if connected.Headers["heart-beat"] != "50,50" {
		t.Fatalf("CONNECTED heart-beat = %q", connected.Headers["heart-beat"])
	}
	c.expectNoFrame(200 * time.Millisecond)
}

func TestHeartBeatClientEnforcement(t *testing.T) {
	addr := serveOpts(t, Options{HeartBeatSendMS: 50, HeartBeatRecvMS: 50})

	// Silent client: cx=50, sy=50 -> expect every 50ms, drop after
	// the lenient 2x tolerance.
	c, _ := rawConnect(t, addr, map[string]string{"heart-beat": "50,0"})
	c.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.r.ReadByte()
	if err == nil {
		t.Fatal("silent client not dropped")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("silent client not dropped within 2s (read timed out)")
	}
	c.nc.Close()

	// Client that heart-beats stays connected and can still SEND.
	c2, _ := rawConnect(t, addr, map[string]string{"heart-beat": "50,0"})
	defer c2.nc.Close()
	for i := 0; i < 10; i++ {
		if _, err := c2.nc.Write([]byte("\n")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	c2.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/queue/hb", "receipt": "hb-1"}, Body: []byte("x")})
	c2.expectReceipt("hb-1")
}

func TestTransactionsCommitAndAbort(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.Subscribe("/queue/tx")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := rawConnect(t, addr, nil)
	defer pub.nc.Close()
	time.Sleep(50 * time.Millisecond) // let SUBSCRIBE land

	pub.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "tx1", "receipt": "b1"}})
	pub.expectReceipt("b1")
	pub.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/queue/tx", "transaction": "tx1", "receipt": "s1"}, Body: []byte("one")})
	pub.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/queue/tx", "transaction": "tx1"}, Body: []byte("two")})
	// Buffered: neither delivered nor receipted before COMMIT.
	select {
	case m := <-ch:
		t.Fatalf("transactional SEND delivered before COMMIT: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
	pub.expectNoFrame(100 * time.Millisecond)

	pub.write(Frame{Command: "COMMIT", Headers: map[string]string{"transaction": "tx1", "receipt": "c1"}})
	pub.expectReceipt("s1") // deferred SEND receipt, after applying
	pub.expectReceipt("c1")
	for _, want := range []string{"one", "two"} {
		select {
		case m := <-ch:
			if string(m.Body) != want {
				t.Fatalf("got %q want %q", m.Body, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for %q", want)
		}
	}

	// ABORT discards.
	pub.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "tx2"}})
	pub.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/queue/tx", "transaction": "tx2"}, Body: []byte("three")})
	pub.write(Frame{Command: "ABORT", Headers: map[string]string{"transaction": "tx2", "receipt": "a2"}})
	pub.expectReceipt("a2")
	select {
	case m := <-ch:
		t.Fatalf("aborted SEND delivered: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestTransactionErrors(t *testing.T) {
	addr := serveOpts(t, Options{})
	for _, f := range []Frame{
		{Command: "SEND", Headers: map[string]string{"destination": "/q", "transaction": "nope"}},
		{Command: "COMMIT", Headers: map[string]string{"transaction": "nope"}},
		{Command: "ABORT", Headers: map[string]string{"transaction": "nope"}},
		{Command: "BEGIN", Headers: map[string]string{}},
	} {
		c, _ := rawConnect(t, addr, nil)
		c.write(f)
		got := c.read()
		if got.Command != "ERROR" {
			t.Fatalf("%s: want ERROR, got %+v", f.Command, got)
		}
		c.nc.Close()
	}
	// Duplicate BEGIN id.
	c, _ := rawConnect(t, addr, nil)
	defer c.nc.Close()
	c.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "t", "receipt": "r"}})
	c.expectReceipt("r")
	c.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "t"}})
	if got := c.read(); got.Command != "ERROR" {
		t.Fatalf("duplicate BEGIN: want ERROR, got %+v", got)
	}
}

func TestReceiptsOnAnyFrame(t *testing.T) {
	addr := serveOpts(t, Options{})
	c, _ := rawConnect(t, addr, nil)
	defer c.nc.Close()
	c.write(Frame{Command: "SUBSCRIBE", Headers: map[string]string{
		"id": "s1", "destination": "/queue/r", "ack": "client", "receipt": "sub-r"}})
	c.expectReceipt("sub-r")
	c.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": "/queue/r", "receipt": "send-r"}, Body: []byte("hi")})
	// Own subscription gets the MESSAGE; order vs RECEIPT is not
	// asserted, collect both.
	seen := map[string]Frame{}
	for len(seen) < 2 {
		f := c.read()
		seen[f.Command] = f
	}
	if seen["RECEIPT"].Headers["receipt-id"] != "send-r" || string(seen["MESSAGE"].Body) != "hi" {
		t.Fatalf("seen %+v", seen)
	}
	ackID := seen["MESSAGE"].Headers["ack"]
	if ackID == "" || seen["MESSAGE"].Headers["message-id"] == "" {
		t.Fatalf("MESSAGE missing ack/message-id: %+v", seen["MESSAGE"].Headers)
	}
	c.write(Frame{Command: "ACK", Headers: map[string]string{"id": ackID, "receipt": "ack-r"}})
	c.expectReceipt("ack-r")
	c.write(Frame{Command: "UNSUBSCRIBE", Headers: map[string]string{"id": "s1", "receipt": "unsub-r"}})
	c.expectReceipt("unsub-r")
	c.write(Frame{Command: "DISCONNECT", Headers: map[string]string{"receipt": "bye"}})
	c.expectReceipt("bye")
	c.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := readFrame(c.r); err == nil {
		t.Fatal("connection not closed after DISCONNECT")
	}
}

// subscribeRaw subscribes and syncs via receipt.
func subscribeRaw(t *testing.T, addr, dest, mode string) *raw {
	t.Helper()
	c, _ := rawConnect(t, addr, nil)
	c.write(Frame{Command: "SUBSCRIBE", Headers: map[string]string{
		"id": "s1", "destination": dest, "ack": mode, "receipt": "sub"}})
	c.expectReceipt("sub")
	return c
}

func publish(t *testing.T, addr, dest, body string) {
	t.Helper()
	pub, _ := rawConnect(t, addr, nil)
	defer pub.nc.Close()
	pub.write(Frame{Command: "SEND", Headers: map[string]string{
		"destination": dest, "receipt": "p"}, Body: []byte(body)})
	pub.expectReceipt("p")
}

func TestAckClientIndividualNackRedelivery(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub := subscribeRaw(t, addr, "/queue/ind", "client-individual")
	defer sub.nc.Close()
	publish(t, addr, "/queue/ind", "m1")
	publish(t, addr, "/queue/ind", "m2")
	f1, f2 := sub.read(), sub.read()
	if string(f1.Body) != "m1" || string(f2.Body) != "m2" {
		t.Fatalf("bodies %q %q", f1.Body, f2.Body)
	}
	// NACK m1 only: redelivered with a fresh ack id; m2 untouched.
	sub.write(Frame{Command: "NACK", Headers: map[string]string{"id": f1.Headers["ack"]}})
	r := sub.read()
	if r.Command != "MESSAGE" || string(r.Body) != "m1" ||
		r.Headers["redelivered"] != "true" || r.Headers["ack"] == f1.Headers["ack"] ||
		r.Headers["message-id"] != f1.Headers["message-id"] {
		t.Fatalf("redelivery %+v", r)
	}
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": r.Headers["ack"], "receipt": "a1"}})
	sub.expectReceipt("a1")
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": f2.Headers["ack"], "receipt": "a2"}})
	sub.expectReceipt("a2")
	sub.nc.Close()

	// Everything acked: a fresh subscriber gets no redelivery.
	sub2 := subscribeRaw(t, addr, "/queue/ind", "client-individual")
	defer sub2.nc.Close()
	sub2.expectNoFrame(250 * time.Millisecond)
}

func TestAckClientCumulative(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub := subscribeRaw(t, addr, "/queue/cum", "client")
	defer sub.nc.Close()
	for _, b := range []string{"a", "b", "c"} {
		publish(t, addr, "/queue/cum", b)
	}
	var last Frame
	for i := 0; i < 3; i++ {
		last = sub.read()
	}
	// Cumulative ACK of the third settles all three.
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": last.Headers["ack"], "receipt": "ack"}})
	sub.expectReceipt("ack")
	sub.nc.Close()
	sub2 := subscribeRaw(t, addr, "/queue/cum", "client")
	defer sub2.nc.Close()
	sub2.expectNoFrame(250 * time.Millisecond)
}

func TestNackClientCumulative(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub := subscribeRaw(t, addr, "/queue/cumnack", "client")
	defer sub.nc.Close()
	publish(t, addr, "/queue/cumnack", "x")
	publish(t, addr, "/queue/cumnack", "y")
	sub.read()
	fy := sub.read()
	// Cumulative NACK of y redelivers x and y, in order.
	sub.write(Frame{Command: "NACK", Headers: map[string]string{"id": fy.Headers["ack"]}})
	rx, ry := sub.read(), sub.read()
	if string(rx.Body) != "x" || string(ry.Body) != "y" ||
		rx.Headers["redelivered"] != "true" || ry.Headers["redelivered"] != "true" {
		t.Fatalf("redeliveries %q %q %+v %+v", rx.Body, ry.Body, rx.Headers, ry.Headers)
	}
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": ry.Headers["ack"], "receipt": "done"}})
	sub.expectReceipt("done")
	sub.nc.Close()
	sub2 := subscribeRaw(t, addr, "/queue/cumnack", "client")
	defer sub2.nc.Close()
	sub2.expectNoFrame(250 * time.Millisecond)
}

func TestAckAutoNoRedelivery(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub := subscribeRaw(t, addr, "/queue/auto", "auto")
	publish(t, addr, "/queue/auto", "m")
	if f := sub.read(); string(f.Body) != "m" {
		t.Fatalf("%+v", f)
	}
	sub.nc.Close() // disconnect without ack: auto means settled
	sub2 := subscribeRaw(t, addr, "/queue/auto", "client-individual")
	defer sub2.nc.Close()
	sub2.expectNoFrame(250 * time.Millisecond)
}

func TestDisconnectRedeliveryToNextSubscriber(t *testing.T) {
	addr := serveOpts(t, Options{})
	sub := subscribeRaw(t, addr, "/queue/disc", "client-individual")
	publish(t, addr, "/queue/disc", "keep")
	publish(t, addr, "/queue/disc", "orphan")
	f1 := sub.read()
	f2 := sub.read()
	if string(f1.Body) != "keep" || string(f2.Body) != "orphan" {
		t.Fatalf("%q %q", f1.Body, f2.Body)
	}
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": f1.Headers["ack"], "receipt": "a"}})
	sub.expectReceipt("a")
	sub.nc.Close() // orphan still unacked

	sub2 := subscribeRaw(t, addr, "/queue/disc", "client-individual")
	defer sub2.nc.Close()
	r := sub2.read()
	if string(r.Body) != "orphan" || r.Headers["redelivered"] != "true" {
		t.Fatalf("want redelivered orphan, got %+v body %q", r, r.Body)
	}
	sub2.expectNoFrame(200 * time.Millisecond) // acked "keep" stays settled
}

func TestDisconnectRedeliveryToRemainingSubscriber(t *testing.T) {
	addr := serveOpts(t, Options{})
	// /queue/ is point-to-point (v0.3.0): exactly one of a/b gets
	// the message (round-robin starts with the first subscriber).
	a := subscribeRaw(t, addr, "/queue/both", "client-individual")
	b := subscribeRaw(t, addr, "/queue/both", "client-individual")
	defer b.nc.Close()
	publish(t, addr, "/queue/both", "m")
	fa := a.read()
	b.expectNoFrame(200 * time.Millisecond)
	a.nc.Close() // a's copy unacked -> redelivered to b
	r := b.read()
	if string(r.Body) != "m" || r.Headers["redelivered"] != "true" {
		t.Fatalf("want redelivery to remaining subscriber, got %+v %q", r, r.Body)
	}
	_ = fa
	b.write(Frame{Command: "ACK", Headers: map[string]string{"id": r.Headers["ack"], "receipt": "2"}})
	b.expectReceipt("2")
}

func TestAckInTransaction(t *testing.T) {
	addr := serveOpts(t, Options{})

	// ACK buffered then ABORTed: message stays unacked and is
	// redelivered after disconnect.
	sub := subscribeRaw(t, addr, "/queue/txack", "client-individual")
	publish(t, addr, "/queue/txack", "m")
	f := sub.read()
	sub.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "t1"}})
	sub.write(Frame{Command: "ACK", Headers: map[string]string{"id": f.Headers["ack"], "transaction": "t1"}})
	sub.write(Frame{Command: "ABORT", Headers: map[string]string{"transaction": "t1", "receipt": "ab"}})
	sub.expectReceipt("ab")
	sub.nc.Close()
	sub2 := subscribeRaw(t, addr, "/queue/txack", "client-individual")
	r := sub2.read()
	if string(r.Body) != "m" || r.Headers["redelivered"] != "true" {
		t.Fatalf("aborted ACK should leave message for redelivery, got %+v %q", r, r.Body)
	}
	// Now ACK inside a transaction that COMMITs: settled for good.
	sub2.write(Frame{Command: "BEGIN", Headers: map[string]string{"transaction": "t2"}})
	sub2.write(Frame{Command: "ACK", Headers: map[string]string{
		"id": r.Headers["ack"], "transaction": "t2", "receipt": "tx-ack"}})
	sub2.write(Frame{Command: "COMMIT", Headers: map[string]string{"transaction": "t2", "receipt": "cm"}})
	sub2.expectReceipt("tx-ack")
	sub2.expectReceipt("cm")
	sub2.nc.Close()
	sub3 := subscribeRaw(t, addr, "/queue/txack", "client-individual")
	defer sub3.nc.Close()
	sub3.expectNoFrame(250 * time.Millisecond)
}

func TestClientHelperAckNack(t *testing.T) {
	addr := serveOpts(t, Options{})
	cl, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ch, err := cl.SubscribeAck("/queue/helper", "client-individual")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := cl.Send("/queue/helper", []byte("job")); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-ch:
		if m.Ack == "" || m.ID == "" || !strings.Contains(m.Subscription, "sub-") {
			t.Fatalf("message metadata %+v", m)
		}
		if err := cl.Nack(m.Ack); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
	select {
	case m := <-ch:
		if string(m.Body) != "job" || m.Headers["redelivered"] != "true" {
			t.Fatalf("redelivery %+v", m)
		}
		if err := cl.Ack(m.Ack); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting redelivery")
	}
}

func TestHeartBeatDisabledByOptions(t *testing.T) {
	addr := serveOpts(t, Options{HeartBeatSendMS: -1, HeartBeatRecvMS: -1})
	c, connected := rawConnect(t, addr, map[string]string{"heart-beat": "50,50"})
	defer c.nc.Close()
	if connected.Headers["heart-beat"] != "0,0" {
		t.Fatalf("CONNECTED heart-beat = %q, want 0,0", connected.Headers["heart-beat"])
	}
	c.expectNoFrame(200 * time.Millisecond)
}
