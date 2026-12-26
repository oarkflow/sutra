package amqp

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func (tc *testClient) exchangeDeclareArgs(channel uint16, name, typ string, durable bool, args map[string]any) {
	tc.t.Helper()
	a := binary.BigEndian.AppendUint16(nil, 0)
	a = appendShortStr(a, name)
	a = appendShortStr(a, typ)
	a = appendBits(a, false, durable, false, false, false)
	a = append(a, EncodeFieldTable(args)...)
	tc.sendMethod(channel, ClassExchange, MethodExchangeDeclare, a)
	tc.expectMethod(channel, ClassExchange, MethodExchangeDeclareOK)
}

// WAL: durable state + persistent messages survive restart via log
// replay, including a delivered-but-unacked message; acked messages
// stay gone; torn tail is ignored; compaction shrinks the log.
func TestAMQPWALPersistenceUnackedRecoveryAndCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amqp.wal")
	store1, err := NewWALStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store1.CompactAfter = 0 // manual compaction only, for entry counting
	ln1, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store1})
	if err != nil {
		t.Fatal(err)
	}
	c1 := dialAMQP(t, ln1.Addr().String(), "guest", "guest")
	c1.channelOpen(1)
	c1.exchangeDeclareArgs(1, "wal-ex", "direct", true,
		map[string]any{"x-alternate-exchange": "wal-ae"})
	c1.exchangeDeclareDurable(1, "wal-ae", "fanout")
	c1.queueDeclareArgs(1, "wal-q", true, nil)
	c1.queueDeclareArgs(1, "wal-ae-q", true, nil)
	c1.queueBind(1, "wal-q", "wal-ex", "k")
	c1.queueBind(1, "wal-ae-q", "wal-ae", "")
	for _, body := range []string{"m1", "m2", "m3"} {
		c1.publish(1, "wal-ex", "k", ContentProperties{DeliveryMode: 2}, []byte(body), false)
	}
	// Unroutable -> alternate exchange (also proves AE before restart).
	c1.publish(1, "wal-ex", "nope", ContentProperties{DeliveryMode: 2}, []byte("ae-msg"), false)
	// Consume m1 without acking; ack m2 via a second channel get+ack
	// is complex, so instead: get m1 (no-ack=false path below).
	c1.consume(1, "wal-q", "wal-consumer", false)
	d1 := c1.readDelivery(1)
	if string(d1.body) != "m1" {
		t.Fatalf("first delivery %q", d1.body)
	}
	d2 := c1.readDelivery(1)
	if string(d2.body) != "m2" {
		t.Fatalf("second delivery %q", d2.body)
	}
	c1.ack(1, d2.tag, false) // m2 acked: must not reappear
	d3 := c1.readDelivery(1)
	if string(d3.body) != "m3" {
		t.Fatalf("third delivery %q", d3.body)
	}
	// Barrier on another queue, then simulate crash: close listener
	// and connection without acking m1/m3.
	c1.queueDeclareArgs(1, "barrier", true, nil)
	if _, ok := c1.basicGet(1, "barrier"); ok {
		t.Fatal("barrier not empty")
	}
	entriesBefore := store1.Entries()
	if entriesBefore < 5 {
		t.Fatalf("WAL entries = %d, want several granular records", entriesBefore)
	}
	c1.c.Close()
	ln1.Close()
	store1.Close()

	// Torn tail: partial record appended after crash is ignored.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"crc":123,"record":{"op":"mess`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	store2, err := NewWALStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	broker2 := NewBroker()
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store2, Broker: broker2})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if depth, ok := broker2.QueueDepth("wal-q"); !ok || depth != 2 {
		t.Fatalf("wal-q depth after WAL replay = %d %v, want 2 (m1 unacked + m3)", depth, ok)
	}
	if depth, ok := broker2.QueueDepth("wal-ae-q"); !ok || depth != 1 {
		t.Fatalf("wal-ae-q depth = %d %v, want 1", depth, ok)
	}
	c2 := dialAMQP(t, ln2.Addr().String(), "guest", "guest")
	c2.channelOpen(1)
	// Alternate-exchange config survived: unroutable still reroutes.
	c2.publish(1, "wal-ex", "still-nope", ContentProperties{DeliveryMode: 2}, []byte("ae-2"), false)
	if body, ok := c2.basicGet(1, "wal-ae-q"); !ok || string(body) != "ae-msg" {
		t.Fatalf("ae get 1 = %q %v", body, ok)
	}
	if body, ok := c2.basicGet(1, "wal-ae-q"); !ok || string(body) != "ae-2" {
		t.Fatalf("ae get 2 = %q %v", body, ok)
	}
	// m1 returns first (unacked recovery, redelivered), then m3; no m2.
	c2.consume(1, "wal-q", "recovery-consumer", false)
	r1 := c2.readDelivery(1)
	if string(r1.body) != "m1" || !r1.redelivered {
		t.Fatalf("recovered delivery = %q redelivered=%v, want m1/true", r1.body, r1.redelivered)
	}
	r2 := c2.readDelivery(1)
	if string(r2.body) != "m3" {
		t.Fatalf("second recovered delivery = %q, want m3 (m2 was acked)", r2.body)
	}
	c2.ack(1, r2.tag, true)

	// Compaction: log collapses to one snapshot record and replays.
	if err := store2.Compact(); err != nil {
		t.Fatal(err)
	}
	if got := store2.Entries(); got != 1 {
		t.Fatalf("entries after compaction = %d, want 1", got)
	}
	state, err := store2.Load()
	if err != nil {
		t.Fatal(err)
	}
	foundQueue := false
	for _, q := range state.Queues {
		if q.Name == "wal-q" {
			foundQueue = true
		}
	}
	if !foundQueue {
		t.Fatalf("compacted state lost wal-q: %+v", state.Queues)
	}
}

// Alternate exchange: routable messages do not go to the AE,
// unroutable do, AE cycles terminate.
func TestAMQPAlternateExchange(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.exchangeDeclareArgs(1, "main-ex", "direct", false,
		map[string]any{"x-alternate-exchange": "ae-ex"})
	c.exchangeDeclareArgs(1, "ae-ex", "fanout", false,
		map[string]any{"x-alternate-exchange": "main-ex"}) // cycle
	c.queueDeclare(1, "main-q")
	c.queueDeclare(1, "ae-q")
	c.queueBind(1, "main-q", "main-ex", "hit")
	c.queueBind(1, "ae-q", "ae-ex", "")

	c.publish(1, "main-ex", "hit", ContentProperties{}, []byte("routed"), false)
	c.publish(1, "main-ex", "miss", ContentProperties{}, []byte("unroutable"), true)
	// Mandatory + AE: routed via AE, so no basic.return. Barrier get
	// proves ordering.
	if body, ok := c.basicGet(1, "main-q"); !ok || string(body) != "routed" {
		t.Fatalf("main-q = %q %v", body, ok)
	}
	if body, ok := c.basicGet(1, "ae-q"); !ok || string(body) != "unroutable" {
		t.Fatalf("ae-q = %q %v", body, ok)
	}
	if _, ok := c.basicGet(1, "ae-q"); ok {
		t.Fatal("routable message also went to AE")
	}
	// Cycle: publish to ae-ex with a key no binding matches on
	// main-ex after reroute... ae-ex is fanout to ae-q, so instead
	// declare a direct cycle pair with no queues.
	c.exchangeDeclareArgs(1, "cyc-a", "direct", false,
		map[string]any{"x-alternate-exchange": "cyc-b"})
	c.exchangeDeclareArgs(1, "cyc-b", "direct", false,
		map[string]any{"x-alternate-exchange": "cyc-a"})
	c.publish(1, "cyc-a", "x", ContentProperties{}, []byte("loop"), true)
	// Unroutable after cycle cut: mandatory return arrives.
	c.expectMethod(1, ClassBasic, MethodBasicReturn)
	if _, body := c.readContent(1); string(body) != "loop" {
		t.Fatalf("returned body %q", body)
	}
}

// Queue max-length: drop-head, reject-publish (confirm nack +
// mandatory return), reject-publish-dlx, max-length-bytes.
func TestAMQPQueueMaxLengthOverflow(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)

	// drop-head with DLX: head dead-letters.
	c.exchangeDeclareDurable(1, "dlx-ex", "fanout")
	c.queueDeclareArgs(1, "dlx-q", false, nil)
	c.queueBind(1, "dlx-q", "dlx-ex", "")
	c.queueDeclareArgs(1, "drop-q", false, map[string]any{
		"x-max-length":           int64(2),
		"x-dead-letter-exchange": "dlx-ex",
	})
	for _, body := range []string{"a", "b", "c"} {
		c.publish(1, "", "drop-q", ContentProperties{}, []byte(body), false)
	}
	if body, ok := c.basicGet(1, "dlx-q"); !ok || string(body) != "a" {
		t.Fatalf("dead-lettered head = %q %v, want a", body, ok)
	}
	if body, ok := c.basicGet(1, "drop-q"); !ok || string(body) != "b" {
		t.Fatalf("drop-q first = %q %v, want b", body, ok)
	}
	if body, ok := c.basicGet(1, "drop-q"); !ok || string(body) != "c" {
		t.Fatalf("drop-q second = %q %v, want c", body, ok)
	}

	// reject-publish: confirm nack when full, mandatory return.
	c.queueDeclareArgs(1, "reject-q", false, map[string]any{
		"x-max-length": int64(1),
		"x-overflow":   "reject-publish",
	})
	c.publish(1, "", "reject-q", ContentProperties{}, []byte("first"), false)
	c.sendMethod(1, ClassConfirm, MethodConfirmSelect, appendBits(nil, false))
	c.expectMethod(1, ClassConfirm, MethodConfirmSelectOK)
	c.publish(1, "", "reject-q", ContentProperties{}, []byte("second"), true)
	// basic.return (mandatory, unroutable) then confirm nack.
	c.expectMethod(1, ClassBasic, MethodBasicReturn)
	if _, body := c.readContent(1); string(body) != "second" {
		t.Fatalf("returned %q, want second", body)
	}
	args := c.expectMethod(1, ClassBasic, MethodBasicNack)
	if seq := (&argReader{b: args}).u64(); seq != 1 {
		t.Fatalf("confirm nack seq = %d, want 1", seq)
	}
	if body, ok := c.basicGet(1, "reject-q"); !ok || string(body) != "first" {
		t.Fatalf("reject-q = %q %v, want first only", body, ok)
	}
	if _, ok := c.basicGet(1, "reject-q"); ok {
		t.Fatal("rejected message was enqueued")
	}

	// reject-publish-dlx on a fresh channel (confirm mode off there):
	// refused message dead-letters.
	c.channelOpen(2)
	c.queueDeclareArgs(2, "reject-dlx-q", false, map[string]any{
		"x-max-length":           int64(1),
		"x-overflow":             "reject-publish-dlx",
		"x-dead-letter-exchange": "dlx-ex",
	})
	c.publish(2, "", "reject-dlx-q", ContentProperties{}, []byte("kept"), false)
	c.publish(2, "", "reject-dlx-q", ContentProperties{}, []byte("refused"), false)
	if body, ok := c.basicGet(2, "dlx-q"); !ok || string(body) != "refused" {
		t.Fatalf("dlx-q = %q %v, want refused", body, ok)
	}

	// max-length-bytes drop-head.
	c.queueDeclareArgs(2, "bytes-q", false, map[string]any{
		"x-max-length-bytes": int64(5),
	})
	c.publish(2, "", "bytes-q", ContentProperties{}, []byte("12345"), false)
	c.publish(2, "", "bytes-q", ContentProperties{}, []byte("xy"), false)
	if body, ok := c.basicGet(2, "bytes-q"); !ok || string(body) != "xy" {
		t.Fatalf("bytes-q = %q %v, want xy (12345 dropped)", body, ok)
	}
}

// Clustering: join, mirror, publish on primary appears on mirror,
// mirror not served, failover promotion serves + mirrors back.
func TestAMQPClusterMirrorAndFailover(t *testing.T) {
	primary := NewBroker()
	peer := NewBroker()
	if err := primary.JoinCluster("node-a", peer); err != nil {
		t.Fatal(err)
	}
	if nodes := primary.ClusterNodes(); len(nodes) != 2 {
		t.Fatalf("cluster nodes = %v", nodes)
	}
	lnA, err := ServeWithOptions("127.0.0.1:0", nil, Options{Broker: primary})
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := ServeWithOptions("127.0.0.1:0", nil, Options{Broker: peer})
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()

	ca := dialAMQP(t, lnA.Addr().String(), "guest", "guest")
	ca.channelOpen(1)
	ca.exchangeDeclareDurable(1, "clus-ex", "direct")
	ca.queueDeclareArgs(1, "clus-q", true, nil)
	ca.queueBind(1, "clus-q", "clus-ex", "k")
	if err := primary.MirrorQueue("clus-q"); err != nil {
		t.Fatal(err)
	}
	if !peer.IsMirrored("clus-q") {
		t.Fatal("peer copy is not marked mirrored")
	}
	ca.publish(1, "clus-ex", "k", ContentProperties{DeliveryMode: 2}, []byte("mirrored-1"), false)
	// Barrier, then check mirror depth.
	ca.queueDeclareArgs(1, "barrier-a", true, nil)
	if _, ok := ca.basicGet(1, "barrier-a"); ok {
		t.Fatal("barrier not empty")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if depth, ok := peer.QueueDepth("clus-q"); ok && depth == 1 {
			break
		}
		if time.Now().After(deadline) {
			depth, ok := peer.QueueDepth("clus-q")
			t.Fatalf("mirror depth = %d %v, want 1", depth, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Mirror is not served: consumer on peer gets nothing, publish
	// to peer exchange is unroutable (mandatory return).
	cb := dialAMQP(t, lnB.Addr().String(), "guest", "guest")
	cb.channelOpen(1)
	cb.consume(1, "clus-q", "mirror-consumer", true)
	cb.expectNoFrame(250 * time.Millisecond)
	cb.publish(1, "clus-ex", "k", ContentProperties{}, []byte("to-mirror"), true)
	cb.expectMethod(1, ClassBasic, MethodBasicReturn)
	if _, body := cb.readContent(1); string(body) != "to-mirror" {
		t.Fatalf("returned %q", body)
	}

	// Failover: promote peer; it serves the mirrored message and new
	// publishes, and mirrors back to the old primary (now demoted).
	if err := primary.FailoverQueue("clus-q", peer); err != nil {
		t.Fatal(err)
	}
	if peer.IsMirrored("clus-q") {
		t.Fatal("promoted queue still mirrored")
	}
	if !primary.IsMirrored("clus-q") {
		t.Fatal("old primary not demoted to mirror")
	}
	d := cb.readDelivery(1)
	if string(d.body) != "mirrored-1" {
		t.Fatalf("post-failover delivery %q", d.body)
	}
	cb.publish(1, "clus-ex", "k", ContentProperties{DeliveryMode: 2}, []byte("after-failover"), false)
	d = cb.readDelivery(1)
	if string(d.body) != "after-failover" {
		t.Fatalf("post-failover publish delivery %q", d.body)
	}
	// Old primary now holds the mirror copy (sync on mutation).
	// Cancel the consumer first so the next message stays queued.
	cancelArgs := appendShortStr(nil, "mirror-consumer")
	cancelArgs = appendBits(cancelArgs, false)
	cb.sendMethod(1, ClassBasic, MethodBasicCancel, cancelArgs)
	cb.expectMethod(1, ClassBasic, MethodBasicCancelOK)
	cb.publish(1, "clus-ex", "k", ContentProperties{DeliveryMode: 2}, []byte("mirrored-back"), false)
	cb.queueDeclareArgs(1, "barrier-b", true, nil)
	if _, ok := cb.basicGet(1, "barrier-b"); ok {
		t.Fatal("barrier-b not empty")
	}
	peer.SyncMirrors()
	deadline = time.Now().Add(2 * time.Second)
	for {
		if depth, ok := primary.QueueDepth("clus-q"); ok && depth >= 1 {
			break
		}
		if time.Now().After(deadline) {
			depth, ok := primary.QueueDepth("clus-q")
			t.Fatalf("demoted mirror depth = %d %v, want >=1", depth, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// WAL auto-compaction triggers past CompactAfter entries.
func TestAMQPWALAutoCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auto.wal")
	store, err := NewWALStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.CompactAfter = 3
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := dialAMQP(t, ln.Addr().String(), "guest", "guest")
	c.channelOpen(1)
	c.queueDeclareArgs(1, "auto-q", true, nil)
	for i := 0; i < 6; i++ {
		c.publish(1, "", "auto-q", ContentProperties{DeliveryMode: 2}, []byte("x"), false)
	}
	if _, ok := c.basicGet(1, "auto-q"); !ok {
		t.Fatal("auto-q empty")
	}
	if got := store.Entries(); got > 4 {
		t.Fatalf("entries after auto-compaction = %d, want <=4", got)
	}
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Messages) != 5 {
		t.Fatalf("replayed messages = %d, want 5", len(state.Messages))
	}
}
