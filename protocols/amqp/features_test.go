package amqp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// handshakeAMQP runs the connection handshake on an existing conn
// with a chosen vhost and heartbeat proposal.
func handshakeAMQP(t *testing.T, c net.Conn, vhost string, heartbeat uint16) *testClient {
	t.Helper()
	tc := &testClient{t: t, c: c}
	t.Cleanup(func() { c.Close() })
	if _, err := c.Write(ProtocolHeader); err != nil {
		t.Fatal(err)
	}
	tc.expectMethod(0, ClassConnection, MethodStart)
	startOK := EncodeFieldTable(map[string]any{"product": "raw-test"})
	startOK = appendLongStr(startOK, "PLAIN")
	startOK = appendLongStr(startOK, "\x00guest\x00guest")
	startOK = appendLongStr(startOK, "en_US")
	tc.sendMethod(0, ClassConnection, MethodStartOK, startOK)
	tc.expectMethod(0, ClassConnection, MethodTune)
	tc.sendMethod(0, ClassConnection, MethodTuneOK, EncodeConnectionTune(2047, 131072, heartbeat))
	openArgs := appendShortStr(nil, vhost)
	openArgs = appendShortStr(openArgs, "")
	openArgs = append(openArgs, 0)
	tc.sendMethod(0, ClassConnection, MethodOpen, openArgs)
	tc.expectMethod(0, ClassConnection, MethodOpenOK)
	return tc
}

func dialAMQPFull(t *testing.T, addr, vhost string, heartbeat uint16) *testClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return handshakeAMQP(t, c, vhost, heartbeat)
}

func (tc *testClient) queueDeclareArgs(channel uint16, name string, durable bool, args map[string]any) {
	tc.t.Helper()
	a := binary.BigEndian.AppendUint16(nil, 0)
	a = appendShortStr(a, name)
	a = appendBits(a, false, durable, false, false, false)
	a = append(a, EncodeFieldTable(args)...)
	tc.sendMethod(channel, ClassQueue, MethodQueueDeclare, a)
	tc.expectMethod(channel, ClassQueue, MethodQueueDeclareOK)
}

func (tc *testClient) exchangeDeclareDurable(channel uint16, name, typ string) {
	tc.t.Helper()
	a := binary.BigEndian.AppendUint16(nil, 0)
	a = appendShortStr(a, name)
	a = appendShortStr(a, typ)
	a = appendBits(a, false, true, false, false, false)
	a = append(a, EncodeFieldTable(nil)...)
	tc.sendMethod(channel, ClassExchange, MethodExchangeDeclare, a)
	tc.expectMethod(channel, ClassExchange, MethodExchangeDeclareOK)
}

func (tc *testClient) queueBindArgs(channel uint16, queue, exchange, key string, args map[string]any) {
	tc.t.Helper()
	a := binary.BigEndian.AppendUint16(nil, 0)
	a = appendShortStr(a, queue)
	a = appendShortStr(a, exchange)
	a = appendShortStr(a, key)
	a = appendBits(a, false)
	a = append(a, EncodeFieldTable(args)...)
	tc.sendMethod(channel, ClassQueue, MethodQueueBind, a)
	tc.expectMethod(channel, ClassQueue, MethodQueueBindOK)
}

// basicGet returns (body, true) or ("", false) on get-empty.
func (tc *testClient) basicGet(channel uint16, queue string) ([]byte, bool) {
	tc.t.Helper()
	a := binary.BigEndian.AppendUint16(nil, 0)
	a = appendShortStr(a, queue)
	a = appendBits(a, true) // no-ack
	tc.sendMethod(channel, ClassBasic, MethodBasicGet, a)
	f := tc.readFrame()
	classID, methodID, _, err := ParseMethod(f)
	if err != nil || classID != ClassBasic {
		tc.t.Fatalf("basic.get reply class %d method %d err %v", classID, methodID, err)
	}
	if methodID == MethodBasicGetEmpty {
		return nil, false
	}
	if methodID != MethodBasicGetOK {
		tc.t.Fatalf("basic.get method %d", methodID)
	}
	_, body := tc.readContent(channel)
	return body, true
}

func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestAMQPTLS(t *testing.T) {
	cfg := selfSignedTLS(t)
	ln, err := ServeTLS("127.0.0.1:0", nil, Options{TLSConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := ServeTLS("127.0.0.1:0", nil, Options{}); err == nil {
		t.Fatal("ServeTLS without TLSConfig must error")
	}
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test cert
	if err != nil {
		t.Fatal(err)
	}
	tc := handshakeAMQP(t, c, "/", 60)
	tc.channelOpen(1)
	tc.queueDeclare(1, "tls-q")
	tc.publish(1, "", "tls-q", ContentProperties{}, []byte("secret"), false)
	if body, ok := tc.basicGet(1, "tls-q"); !ok || string(body) != "secret" {
		t.Fatalf("tls get = %q %v", body, ok)
	}
}

func TestAMQPPersistenceAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amqp-store.json")
	store1, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ln1, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store1})
	if err != nil {
		t.Fatal(err)
	}
	c1 := dialAMQP(t, ln1.Addr().String(), "guest", "guest")
	c1.channelOpen(1)
	c1.exchangeDeclareDurable(1, "durable-ex", "direct")
	c1.queueDeclareArgs(1, "durable-q", true, nil)
	c1.queueDeclareArgs(1, "transient-q", false, nil)
	c1.queueBind(1, "durable-q", "durable-ex", "k")
	c1.publish(1, "durable-ex", "k", ContentProperties{DeliveryMode: 2}, []byte("persistent"), false)
	c1.publish(1, "durable-ex", "k", ContentProperties{DeliveryMode: 1}, []byte("transient-msg"), false)
	c1.publish(1, "", "transient-q", ContentProperties{DeliveryMode: 2}, []byte("lost"), false)
	// Barrier: a get on an empty durable queue proves publishes were
	// processed (same connection, ordered) before we restart.
	c1.queueDeclareArgs(1, "barrier-q", true, nil)
	if _, ok := c1.basicGet(1, "barrier-q"); ok {
		t.Fatal("barrier queue not empty")
	}
	c1.c.Close()
	ln1.Close()

	// "Restart": fresh broker, same file store.
	store2, err := NewFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	broker2 := NewBroker()
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: store2, Broker: broker2})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if depth, ok := broker2.QueueDepth("durable-q"); !ok || depth != 1 {
		t.Fatalf("after restart durable-q depth = %d %v, want 1 (persistent only)", depth, ok)
	}
	if _, ok := broker2.QueueDepth("transient-q"); ok {
		t.Fatal("transient queue survived restart")
	}
	c2 := dialAMQP(t, ln2.Addr().String(), "guest", "guest")
	c2.channelOpen(1)
	// Binding restored: publish via exchange reaches the queue.
	c2.publish(1, "durable-ex", "k", ContentProperties{DeliveryMode: 2}, []byte("after-restart"), false)
	if body, ok := c2.basicGet(1, "durable-q"); !ok || string(body) != "persistent" {
		t.Fatalf("first get after restart = %q %v", body, ok)
	}
	if body, ok := c2.basicGet(1, "durable-q"); !ok || string(body) != "after-restart" {
		t.Fatalf("second get after restart = %q %v", body, ok)
	}
	if _, ok := c2.basicGet(1, "durable-q"); ok {
		t.Fatal("transient message survived restart")
	}
}

func TestAMQPPublisherConfirms(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.queueDeclare(1, "confirm-q")
	c.sendMethod(1, ClassConfirm, MethodConfirmSelect, appendBits(nil, false))
	c.expectMethod(1, ClassConfirm, MethodConfirmSelectOK)

	expectAck := func(wantSeq uint64) {
		t.Helper()
		args := c.expectMethod(1, ClassBasic, MethodBasicAck)
		r := &argReader{b: args}
		seq := r.u64()
		multiple := r.bits(1)[0]
		if seq != wantSeq || multiple {
			t.Fatalf("confirm ack seq=%d multiple=%v, want %d/false", seq, multiple, wantSeq)
		}
	}
	c.publish(1, "", "confirm-q", ContentProperties{}, []byte("one"), false)
	expectAck(1)
	c.publish(1, "", "confirm-q", ContentProperties{}, []byte("two"), false)
	expectAck(2)
	// Mandatory unroutable: basic.return first, then ack.
	c.publish(1, "", "no-such-q", ContentProperties{}, []byte("lost"), true)
	c.expectMethod(1, ClassBasic, MethodBasicReturn)
	if _, body := c.readContent(1); string(body) != "lost" {
		t.Fatalf("returned body %q", body)
	}
	expectAck(3)
}

func TestAMQPTransactions(t *testing.T) {
	addr := serveAMQP(t, Options{})
	pub := dialAMQP(t, addr, "guest", "guest")
	sub := dialAMQP(t, addr, "guest", "guest")
	pub.channelOpen(1)
	sub.channelOpen(1)
	sub.queueDeclare(1, "tx-q")
	sub.consume(1, "tx-q", "tx-consumer", false)

	pub.sendMethod(1, ClassTx, MethodTxSelect, nil)
	pub.expectMethod(1, ClassTx, MethodTxSelectOK)
	pub.publish(1, "", "tx-q", ContentProperties{}, []byte("rolled-back"), false)
	sub.expectNoFrame(200 * time.Millisecond) // buffered, not routed
	pub.sendMethod(1, ClassTx, MethodTxRollback, nil)
	pub.expectMethod(1, ClassTx, MethodTxRollbackOK)
	sub.expectNoFrame(200 * time.Millisecond)

	pub.publish(1, "", "tx-q", ContentProperties{}, []byte("committed"), false)
	pub.sendMethod(1, ClassTx, MethodTxCommit, nil)
	pub.expectMethod(1, ClassTx, MethodTxCommitOK)
	d := sub.readDelivery(1)
	if string(d.body) != "committed" {
		t.Fatalf("tx delivery %q", d.body)
	}

	// Buffered ack + rollback: message stays unacked, so a later
	// real ack still succeeds (no unknown-tag channel error).
	sub.sendMethod(1, ClassTx, MethodTxSelect, nil)
	sub.expectMethod(1, ClassTx, MethodTxSelectOK)
	sub.ack(1, d.tag, false)
	sub.sendMethod(1, ClassTx, MethodTxRollback, nil)
	sub.expectMethod(1, ClassTx, MethodTxRollbackOK)
	sub.ack(1, d.tag, false) // would channel-error if rollback had acked
	// Channel still alive:
	sub.queueDeclare(1, "tx-alive")

	// Confirm mode and tx mode are mutually exclusive.
	pub.sendMethod(1, ClassConfirm, MethodConfirmSelect, appendBits(nil, false))
	args := pub.expectMethod(1, ClassChannel, MethodChannelClose)
	if code := (&argReader{b: args}).u16(); code != ReplyPreconditionFailed {
		t.Fatalf("confirm-in-tx error code %d", code)
	}
}

func TestAMQPDeadLetterAndExpiry(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.exchangeDeclare(1, "dlx", "direct")
	c.queueDeclare(1, "dlq")
	c.queueBind(1, "dlq", "dlx", "dead")
	c.queueDeclareArgs(1, "work", false, map[string]any{
		"x-dead-letter-exchange":    "dlx",
		"x-dead-letter-routing-key": "dead",
	})
	c.consume(1, "work", "worker", false)
	c.publish(1, "", "work", ContentProperties{}, []byte("reject-me"), false)
	d := c.readDelivery(1)
	c.nack(1, d.tag, false, false) // no requeue -> DLX
	if body, ok := c.basicGet(1, "dlq"); !ok || string(body) != "reject-me" {
		t.Fatalf("dlq after nack = %q %v", body, ok)
	}

	// Queue TTL expiry dead-letters without any consumer traffic.
	c.queueDeclareArgs(1, "ttl-q", false, map[string]any{
		"x-dead-letter-exchange":    "dlx",
		"x-dead-letter-routing-key": "dead",
		"x-message-ttl":             int64(60),
	})
	c.publish(1, "", "ttl-q", ContentProperties{}, []byte("expire-me"), false)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if body, ok := c.basicGet(1, "dlq"); ok {
			if string(body) != "expire-me" {
				t.Fatalf("dlq after expiry = %q", body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("expired message never dead-lettered")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Per-message expiration also dead-letters (no queue TTL here,
	// and no consumer so it expires while queued).
	c.queueDeclareArgs(1, "exp-q", false, map[string]any{
		"x-dead-letter-exchange":    "dlx",
		"x-dead-letter-routing-key": "dead",
	})
	c.publish(1, "", "exp-q", ContentProperties{Expiration: "60"}, []byte("expire-prop"), false)
	deadline = time.Now().Add(3 * time.Second)
	for {
		if body, ok := c.basicGet(1, "dlq"); ok && string(body) == "expire-prop" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("per-message expiration never dead-lettered")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAMQPHeadersExchange(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.exchangeDeclare(1, "headers-ex", "headers")
	c.queueDeclare(1, "all-q")
	c.queueDeclare(1, "any-q")
	c.queueBindArgs(1, "all-q", "headers-ex", "", map[string]any{
		"x-match": "all", "format": "pdf", "type": "report"})
	c.queueBindArgs(1, "any-q", "headers-ex", "", map[string]any{
		"x-match": "any", "format": "pdf", "type": "report"})

	c.publish(1, "headers-ex", "", ContentProperties{Headers: map[string]any{
		"format": "pdf", "type": "report"}}, []byte("both"), false)
	c.publish(1, "headers-ex", "", ContentProperties{Headers: map[string]any{
		"format": "pdf", "type": "memo"}}, []byte("any-only"), false)
	c.publish(1, "headers-ex", "", ContentProperties{Headers: map[string]any{
		"format": "txt"}}, []byte("neither"), false)

	if body, ok := c.basicGet(1, "all-q"); !ok || string(body) != "both" {
		t.Fatalf("all-q first = %q %v", body, ok)
	}
	if _, ok := c.basicGet(1, "all-q"); ok {
		t.Fatal("all-q received a partial match")
	}
	if body, ok := c.basicGet(1, "any-q"); !ok || string(body) != "both" {
		t.Fatalf("any-q first = %q %v", body, ok)
	}
	if body, ok := c.basicGet(1, "any-q"); !ok || string(body) != "any-only" {
		t.Fatalf("any-q second = %q %v", body, ok)
	}
	if _, ok := c.basicGet(1, "any-q"); ok {
		t.Fatal("any-q received a non-match")
	}
}

func TestAMQPVhostIsolation(t *testing.T) {
	broker := NewBroker()
	addr := serveAMQP(t, Options{Broker: broker})
	a := dialAMQPFull(t, addr, "tenant-a", 60)
	b := dialAMQPFull(t, addr, "tenant-b", 60)
	a.channelOpen(1)
	b.channelOpen(1)
	a.queueDeclare(1, "shared-name")
	b.queueDeclare(1, "shared-name")
	a.publish(1, "", "shared-name", ContentProperties{}, []byte("for-a"), false)
	if _, ok := b.basicGet(1, "shared-name"); ok {
		t.Fatal("message leaked across vhosts")
	}
	if body, ok := a.basicGet(1, "shared-name"); !ok || string(body) != "for-a" {
		t.Fatalf("vhost a get = %q %v", body, ok)
	}
	if depth, ok := broker.QueueDepthInVhost("tenant-b", "shared-name"); !ok || depth != 0 {
		t.Fatalf("tenant-b depth = %d %v", depth, ok)
	}
	// Exchange declared in one vhost is invisible in the other:
	// passive-style publish to it from b channel-errors 404.
	a.exchangeDeclare(1, "only-a", "direct")
	b.publish(1, "only-a", "k", ContentProperties{}, []byte("x"), false)
	args := b.expectMethod(1, ClassChannel, MethodChannelClose)
	if code := (&argReader{b: args}).u16(); code != ReplyNotFound {
		t.Fatalf("cross-vhost publish error code %d, want 404", code)
	}
}

func TestAMQPHeartbeatEnforcement(t *testing.T) {
	addr := serveAMQP(t, Options{Heartbeat: 1})
	c := dialAMQPFull(t, addr, "/", 1)
	// Stay silent: server heartbeats arrive, then the server drops
	// us after ~2s of silence (2x the 1s negotiated interval).
	start := time.Now()
	sawHeartbeat := false
	for {
		_ = c.c.SetReadDeadline(time.Now().Add(5 * time.Second))
		f, err := ReadFrame(c.c)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("server never closed silent connection")
			}
			break // EOF / reset: enforced
		}
		if f.Type == FrameHeartbeat {
			sawHeartbeat = true
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("connection still open after 5s of silence")
		}
	}
	if !sawHeartbeat {
		t.Fatal("server sent no heartbeat frames")
	}
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
		t.Fatalf("closed after %v, want ~2s (2x heartbeat)", elapsed)
	}
}
