package amqp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// --- minimal raw-wire AMQP client -------------------------------------------

type testClient struct {
	t *testing.T
	c net.Conn
}

func dialAMQP(t *testing.T, addr, user, pass string) *testClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tc := &testClient{t: t, c: c}
	t.Cleanup(func() { c.Close() })
	if _, err := c.Write(ProtocolHeader); err != nil {
		t.Fatal(err)
	}
	tc.expectMethod(0, ClassConnection, MethodStart)
	startOK := EncodeFieldTable(map[string]any{"product": "raw-test"})
	startOK = appendLongStr(startOK, "PLAIN")
	startOK = appendLongStr(startOK, "\x00"+user+"\x00"+pass)
	startOK = appendLongStr(startOK, "en_US")
	tc.sendMethod(0, ClassConnection, MethodStartOK, startOK)
	tc.expectMethod(0, ClassConnection, MethodTune)
	tc.sendMethod(0, ClassConnection, MethodTuneOK, EncodeConnectionTune(2047, 131072, 60))
	openArgs := appendShortStr(nil, "/")
	openArgs = appendShortStr(openArgs, "")
	openArgs = append(openArgs, 0)
	tc.sendMethod(0, ClassConnection, MethodOpen, openArgs)
	tc.expectMethod(0, ClassConnection, MethodOpenOK)
	return tc
}

func (tc *testClient) send(b []byte) {
	tc.t.Helper()
	_ = tc.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.c.Write(b); err != nil {
		tc.t.Fatal(err)
	}
}

func (tc *testClient) sendMethod(channel, classID, methodID uint16, args []byte) {
	tc.t.Helper()
	tc.send(EncodeMethodFrame(channel, classID, methodID, args))
}

func (tc *testClient) readFrame() Frame {
	tc.t.Helper()
	_ = tc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := ReadFrame(tc.c)
	if err != nil {
		tc.t.Fatalf("read frame: %v", err)
	}
	return f
}

// expectMethod reads one method frame and checks class/method/channel.
func (tc *testClient) expectMethod(channel, classID, methodID uint16) []byte {
	tc.t.Helper()
	f := tc.readFrame()
	gotClass, gotMethod, args, err := ParseMethod(f)
	if err != nil {
		tc.t.Fatalf("expected method %d/%d, got frame type %d: %v", classID, methodID, f.Type, err)
	}
	if f.Channel != channel || gotClass != classID || gotMethod != methodID {
		tc.t.Fatalf("expected channel %d method %d/%d, got channel %d method %d/%d",
			channel, classID, methodID, f.Channel, gotClass, gotMethod)
	}
	return args
}

func (tc *testClient) expectNoFrame(d time.Duration) {
	tc.t.Helper()
	_ = tc.c.SetReadDeadline(time.Now().Add(d))
	_, err := ReadFrame(tc.c)
	if err == nil {
		tc.t.Fatal("expected no frame, got one")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		tc.t.Fatalf("expected read timeout, got %v", err)
	}
}

func (tc *testClient) channelOpen(channel uint16) {
	tc.t.Helper()
	tc.sendMethod(channel, ClassChannel, MethodChannelOpen, appendShortStr(nil, ""))
	tc.expectMethod(channel, ClassChannel, MethodChannelOpenOK)
}

func (tc *testClient) exchangeDeclare(channel uint16, name, typ string) {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, name)
	args = appendShortStr(args, typ)
	args = appendBits(args, false, false, false, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	tc.sendMethod(channel, ClassExchange, MethodExchangeDeclare, args)
	tc.expectMethod(channel, ClassExchange, MethodExchangeDeclareOK)
}

func (tc *testClient) queueDeclare(channel uint16, name string) string {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, name)
	args = appendBits(args, false, false, false, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	tc.sendMethod(channel, ClassQueue, MethodQueueDeclare, args)
	resp := tc.expectMethod(channel, ClassQueue, MethodQueueDeclareOK)
	r := &argReader{b: resp}
	declared := r.shortStr()
	if r.err != nil {
		tc.t.Fatal(r.err)
	}
	return declared
}

func (tc *testClient) queueBind(channel uint16, queue, exchange, key string) {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, queue)
	args = appendShortStr(args, exchange)
	args = appendShortStr(args, key)
	args = appendBits(args, false)
	args = append(args, EncodeFieldTable(nil)...)
	tc.sendMethod(channel, ClassQueue, MethodQueueBind, args)
	tc.expectMethod(channel, ClassQueue, MethodQueueBindOK)
}

func (tc *testClient) consume(channel uint16, queue, tag string, noAck bool) string {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, queue)
	args = appendShortStr(args, tag)
	args = appendBits(args, false, noAck, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	tc.sendMethod(channel, ClassBasic, MethodBasicConsume, args)
	resp := tc.expectMethod(channel, ClassBasic, MethodBasicConsumeOK)
	r := &argReader{b: resp}
	got := r.shortStr()
	if r.err != nil {
		tc.t.Fatal(r.err)
	}
	return got
}

func (tc *testClient) publish(channel uint16, exchange, key string, props ContentProperties, body []byte, mandatory bool) {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, exchange)
	args = appendShortStr(args, key)
	args = appendBits(args, mandatory, false)
	out := EncodeMethodFrame(channel, ClassBasic, MethodBasicPublish, args)
	out = append(out, EncodeFrame(Frame{Type: FrameHeader, Channel: channel,
		Payload: EncodeContentHeader(ClassBasic, props, uint64(len(body)))})...)
	for off := 0; off < len(body); {
		end := off + 100000
		if end > len(body) {
			end = len(body)
		}
		out = append(out, EncodeFrame(Frame{Type: FrameBody, Channel: channel, Payload: body[off:end]})...)
		off = end
	}
	tc.send(out)
}

type deliveryMsg struct {
	tag         uint64
	consumerTag string
	redelivered bool
	exchange    string
	routingKey  string
	props       ContentProperties
	body        []byte
}

// readContent reads the content header + body frames after a
// deliver/get-ok/return method.
func (tc *testClient) readContent(channel uint16) (ContentProperties, []byte) {
	tc.t.Helper()
	f := tc.readFrame()
	if f.Type != FrameHeader || f.Channel != channel {
		tc.t.Fatalf("expected content header on channel %d, got type %d channel %d", channel, f.Type, f.Channel)
	}
	classID, props, size, err := DecodeContentHeader(f.Payload)
	if err != nil || classID != ClassBasic {
		tc.t.Fatalf("content header class %d err %v", classID, err)
	}
	var body []byte
	for uint64(len(body)) < size {
		bf := tc.readFrame()
		if bf.Type != FrameBody || bf.Channel != channel {
			tc.t.Fatalf("expected body frame, got type %d channel %d", bf.Type, bf.Channel)
		}
		body = append(body, bf.Payload...)
	}
	return props, body
}

func (tc *testClient) readDelivery(channel uint16) deliveryMsg {
	tc.t.Helper()
	args := tc.expectMethod(channel, ClassBasic, MethodBasicDeliver)
	r := &argReader{b: args}
	d := deliveryMsg{consumerTag: r.shortStr(), tag: r.u64()}
	d.redelivered = r.bits(1)[0]
	d.exchange = r.shortStr()
	d.routingKey = r.shortStr()
	if r.err != nil {
		tc.t.Fatal(r.err)
	}
	d.props, d.body = tc.readContent(channel)
	return d
}

func (tc *testClient) ack(channel uint16, tag uint64, multiple bool) {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint64(nil, tag)
	args = appendBits(args, multiple)
	tc.sendMethod(channel, ClassBasic, MethodBasicAck, args)
}

func (tc *testClient) nack(channel uint16, tag uint64, multiple, requeue bool) {
	tc.t.Helper()
	args := binary.BigEndian.AppendUint64(nil, tag)
	args = appendBits(args, multiple, requeue)
	tc.sendMethod(channel, ClassBasic, MethodBasicNack, args)
}

func serveAMQP(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// --- tests --------------------------------------------------------------------

func TestBrokerDirectRoutingAckNack(t *testing.T) {
	addr := serveAMQP(t, Options{})
	pub := dialAMQP(t, addr, "guest", "guest")
	sub := dialAMQP(t, addr, "guest", "guest")
	pub.channelOpen(1)
	sub.channelOpen(1)

	sub.exchangeDeclare(1, "events", "direct")
	sub.queueDeclare(1, "jobs")
	sub.queueBind(1, "jobs", "events", "job.created")
	sub.queueBind(1, "jobs", "events", "job.other")
	tag := sub.consume(1, "jobs", "worker-1", false)
	if tag != "worker-1" {
		t.Fatalf("consumer tag = %q", tag)
	}

	props := ContentProperties{
		ContentType: "application/json", DeliveryMode: 2, MessageID: "msg-1",
		Headers: map[string]any{"attempt": int32(3), "source": "raw-test", "urgent": true},
	}
	pub.publish(1, "events", "job.created", props, []byte(`{"id":1}`), false)
	// Unbound routing key: dropped (not mandatory).
	pub.publish(1, "events", "job.deleted", ContentProperties{}, []byte("nope"), false)

	d := sub.readDelivery(1)
	if d.consumerTag != "worker-1" || d.exchange != "events" || d.routingKey != "job.created" ||
		d.redelivered || string(d.body) != `{"id":1}` {
		t.Fatalf("delivery mismatch: %+v body %q", d, d.body)
	}
	if d.props.ContentType != "application/json" || d.props.DeliveryMode != 2 ||
		d.props.MessageID != "msg-1" || d.props.Headers["attempt"] != int32(3) ||
		d.props.Headers["source"] != "raw-test" || d.props.Headers["urgent"] != true {
		t.Fatalf("props not preserved: %+v", d.props)
	}
	sub.ack(1, d.tag, false)

	// nack with requeue: redelivered.
	pub.publish(1, "events", "job.other", ContentProperties{}, []byte("second"), false)
	d = sub.readDelivery(1)
	sub.nack(1, d.tag, false, true)
	d = sub.readDelivery(1)
	if !d.redelivered || string(d.body) != "second" {
		t.Fatalf("expected redelivery, got %+v %q", d, d.body)
	}
	// nack without requeue: dropped.
	sub.nack(1, d.tag, false, false)
	sub.expectNoFrame(200 * time.Millisecond)
}

func TestBrokerFanoutAndTopicRouting(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.exchangeDeclare(1, "fan", "fanout")
	c.exchangeDeclare(1, "stocks", "topic")
	for _, q := range []string{"qa", "qb", "qc", "qf1", "qf2"} {
		c.queueDeclare(1, q)
	}
	c.queueBind(1, "qa", "stocks", "stock.#")
	c.queueBind(1, "qb", "stocks", "stock.*.nyse")
	c.queueBind(1, "qc", "stocks", "bond.#")
	c.queueBind(1, "qf1", "fan", "")
	c.queueBind(1, "qf2", "fan", "ignored-key")

	c.publish(1, "stocks", "stock.ibm.nyse", ContentProperties{}, []byte("tick"), false)
	c.publish(1, "fan", "anything", ContentProperties{}, []byte("blast"), false)

	get := func(queue string) (string, bool) {
		args := binary.BigEndian.AppendUint16(nil, 0)
		args = appendShortStr(args, queue)
		args = appendBits(args, true) // no-ack
		c.sendMethod(1, ClassBasic, MethodBasicGet, args)
		f := c.readFrame()
		_, methodID, _ /*args*/, err := ParseMethod(f)
		if err != nil {
			t.Fatal(err)
		}
		if methodID == MethodBasicGetEmpty {
			return "", false
		}
		if methodID != MethodBasicGetOK {
			t.Fatalf("basic.get %s: method %d", queue, methodID)
		}
		_, body := c.readContent(1)
		return string(body), true
	}
	if body, ok := get("qa"); !ok || body != "tick" {
		t.Fatalf("qa = %q %v", body, ok)
	}
	if body, ok := get("qb"); !ok || body != "tick" {
		t.Fatalf("qb = %q %v", body, ok)
	}
	if _, ok := get("qc"); ok {
		t.Fatal("qc should not receive stock tick")
	}
	if body, ok := get("qf1"); !ok || body != "blast" {
		t.Fatalf("qf1 = %q %v", body, ok)
	}
	if body, ok := get("qf2"); !ok || body != "blast" {
		t.Fatalf("qf2 = %q %v", body, ok)
	}
}

func TestBrokerDefaultExchangeAndMandatoryReturn(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.queueDeclare(1, "inbox")

	// Mandatory publish to a nonexistent queue via default exchange.
	c.publish(1, "", "no-such-queue", ContentProperties{MessageID: "m-x"}, []byte("lost"), true)
	args := c.expectMethod(1, ClassBasic, MethodBasicReturn)
	r := &argReader{b: args}
	if code := r.u16(); code != ReplyNoRoute {
		t.Fatalf("return code = %d", code)
	}
	_ = r.shortStr()
	if ex := r.shortStr(); ex != "" {
		t.Fatalf("return exchange = %q", ex)
	}
	if rk := r.shortStr(); rk != "no-such-queue" {
		t.Fatalf("return routing key = %q", rk)
	}
	props, body := c.readContent(1)
	if string(body) != "lost" || props.MessageID != "m-x" {
		t.Fatalf("returned content %q props %+v", body, props)
	}

	// Default exchange routes by queue name.
	c.consume(1, "inbox", "", true)
	c.publish(1, "", "inbox", ContentProperties{}, []byte("hello"), false)
	d := c.readDelivery(1)
	if string(d.body) != "hello" || d.exchange != "" || d.routingKey != "inbox" {
		t.Fatalf("default exchange delivery %+v %q", d, d.body)
	}
}

func TestBrokerPrefetchLimitsUnacked(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.queueDeclare(1, "work")

	// basic.qos prefetch=1 (per-consumer).
	qos := binary.BigEndian.AppendUint32(nil, 0)
	qos = binary.BigEndian.AppendUint16(qos, 1)
	qos = appendBits(qos, false)
	c.sendMethod(1, ClassBasic, MethodBasicQos, qos)
	c.expectMethod(1, ClassBasic, MethodBasicQosOK)

	c.consume(1, "work", "w", false)
	for _, body := range []string{"one", "two", "three"} {
		c.publish(1, "", "work", ContentProperties{}, []byte(body), false)
	}
	d := c.readDelivery(1)
	if string(d.body) != "one" {
		t.Fatalf("first delivery %q", d.body)
	}
	c.expectNoFrame(200 * time.Millisecond) // prefetch exhausted
	c.ack(1, d.tag, false)
	d = c.readDelivery(1)
	if string(d.body) != "two" {
		t.Fatalf("second delivery %q", d.body)
	}
	c.expectNoFrame(200 * time.Millisecond)
	c.ack(1, d.tag, false)
	d = c.readDelivery(1)
	if string(d.body) != "three" {
		t.Fatalf("third delivery %q", d.body)
	}
	c.ack(1, d.tag, false)
}

func TestBrokerGlobalQosAndAckMultiple(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.queueDeclare(1, "qa")
	c.queueDeclare(1, "qb")

	qos := binary.BigEndian.AppendUint32(nil, 0)
	qos = binary.BigEndian.AppendUint16(qos, 1)
	qos = appendBits(qos, true) // global: shared across channel consumers
	c.sendMethod(1, ClassBasic, MethodBasicQos, qos)
	c.expectMethod(1, ClassBasic, MethodBasicQosOK)
	c.consume(1, "qa", "ca", false)
	c.consume(1, "qb", "cb", false)

	c.publish(1, "", "qa", ContentProperties{}, []byte("a"), false)
	c.publish(1, "", "qb", ContentProperties{}, []byte("b"), false)
	d := c.readDelivery(1)
	c.expectNoFrame(200 * time.Millisecond) // global prefetch=1 blocks second queue
	c.ack(1, d.tag, true)                   // multiple ack frees the slot
	d2 := c.readDelivery(1)
	if string(d.body) == string(d2.body) {
		t.Fatalf("expected the other queue's message, got %q twice", d.body)
	}
	c.ack(1, d2.tag, false)
}

func TestBrokerCancelAndChannelCloseRequeue(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	c.queueDeclare(1, "q")
	c.consume(1, "q", "c1", false)
	c.publish(1, "", "q", ContentProperties{}, []byte("held"), false)
	d := c.readDelivery(1)
	_ = d // leave unacked

	// Channel close requeues the unacked message.
	closeArgs := binary.BigEndian.AppendUint16(nil, 200)
	closeArgs = appendShortStr(closeArgs, "bye")
	closeArgs = binary.BigEndian.AppendUint16(closeArgs, 0)
	closeArgs = binary.BigEndian.AppendUint16(closeArgs, 0)
	c.sendMethod(1, ClassChannel, MethodChannelClose, closeArgs)
	c.expectMethod(1, ClassChannel, MethodChannelCloseOK)

	c.channelOpen(1)
	c.consume(1, "q", "c2", false)
	d = c.readDelivery(1)
	if string(d.body) != "held" || !d.redelivered {
		t.Fatalf("expected redelivered held, got %+v %q", d, d.body)
	}
	c.ack(1, d.tag, false)

	// Cancel stops deliveries.
	cancelArgs := appendShortStr(nil, "c2")
	cancelArgs = appendBits(cancelArgs, false)
	c.sendMethod(1, ClassBasic, MethodBasicCancel, cancelArgs)
	resp := c.expectMethod(1, ClassBasic, MethodBasicCancelOK)
	if r := (&argReader{b: resp}); r.shortStr() != "c2" {
		t.Fatal("cancel-ok tag mismatch")
	}
	c.publish(1, "", "q", ContentProperties{}, []byte("queued"), false)
	c.expectNoFrame(200 * time.Millisecond)
}

func TestBrokerAuthPlain(t *testing.T) {
	addr := serveAMQP(t, Options{CheckAuth: func(user, pass string) bool {
		return user == "alice" && pass == "secret"
	}})
	// Wrong password: connection.close 403, then close-ok handshake.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := &testClient{t: t, c: c}
	tc.send(ProtocolHeader)
	tc.expectMethod(0, ClassConnection, MethodStart)
	startOK := EncodeFieldTable(nil)
	startOK = appendLongStr(startOK, "PLAIN")
	startOK = appendLongStr(startOK, "\x00alice\x00wrong")
	startOK = appendLongStr(startOK, "en_US")
	tc.sendMethod(0, ClassConnection, MethodStartOK, startOK)
	args := tc.expectMethod(0, ClassConnection, MethodClose)
	r := &argReader{b: args}
	if code := r.u16(); code != ReplyAccessRefused {
		t.Fatalf("auth failure code = %d", code)
	}
	tc.sendMethod(0, ClassConnection, MethodCloseOK, nil)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ReadFrame(c); err == nil {
		t.Fatal("server kept connection open after close-ok")
	}

	// Correct credentials work end to end.
	good := dialAMQP(t, addr, "alice", "secret")
	good.channelOpen(1)
	good.queueDeclare(1, "secure-q")
}

func TestBrokerChannelErrors(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)

	expectChannelError := func(wantCode uint16) {
		t.Helper()
		args := c.expectMethod(1, ClassChannel, MethodChannelClose)
		r := &argReader{b: args}
		if code := r.u16(); code != wantCode {
			t.Fatalf("channel error code = %d, want %d", code, wantCode)
		}
		c.sendMethod(1, ClassChannel, MethodChannelCloseOK, nil)
		c.channelOpen(1) // channel number is reusable
	}

	// Passive declare of a nonexistent queue: 404.
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, "ghost")
	args = appendBits(args, true, false, false, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	c.sendMethod(1, ClassQueue, MethodQueueDeclare, args)
	expectChannelError(ReplyNotFound)

	// Unknown exchange type: 406. (Headers exchanges are supported
	// since v0.3.0; this previously asserted their rejection.)
	args = binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, "h")
	args = appendShortStr(args, "x-bogus")
	args = appendBits(args, false, false, false, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	c.sendMethod(1, ClassExchange, MethodExchangeDeclare, args)
	expectChannelError(ReplyPreconditionFailed)

	// Publish to nonexistent exchange: 404; trailing content ignored.
	c.publish(1, "no-exchange", "k", ContentProperties{}, []byte("x"), false)
	expectChannelError(ReplyNotFound)

	// Consume from nonexistent queue: 404.
	args = binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, "ghost")
	args = appendShortStr(args, "tag")
	args = appendBits(args, false, false, false, false)
	args = append(args, EncodeFieldTable(nil)...)
	c.sendMethod(1, ClassBasic, MethodBasicConsume, args)
	expectChannelError(ReplyNotFound)

	// Channel still usable after errors.
	c.queueDeclare(1, "alive")
	c.publish(1, "", "alive", ContentProperties{}, []byte("ok"), false)
	c.consume(1, "alive", "", true)
	if d := c.readDelivery(1); string(d.body) != "ok" {
		t.Fatalf("delivery after errors %q", d.body)
	}
}

func TestBrokerLargeBodyAndGeneratedQueueName(t *testing.T) {
	addr := serveAMQP(t, Options{})
	c := dialAMQP(t, addr, "guest", "guest")
	c.channelOpen(1)
	name := c.queueDeclare(1, "")
	if name == "" {
		t.Fatal("server-generated queue name is empty")
	}
	c.consume(1, name, "", true)
	body := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320000 bytes > frame-max
	c.publish(1, "", name, ContentProperties{}, body, false)
	d := c.readDelivery(1)
	if !bytes.Equal(d.body, body) {
		t.Fatalf("large body corrupted: got %d bytes", len(d.body))
	}
	// Empty body publish/deliver.
	c.publish(1, "", name, ContentProperties{}, nil, false)
	if d := c.readDelivery(1); len(d.body) != 0 {
		t.Fatalf("empty body delivery has %d bytes", len(d.body))
	}
}

func TestTopicMatch(t *testing.T) {
	cases := []struct {
		pattern, key string
		want         bool
	}{
		{"stock.#", "stock", true},
		{"stock.#", "stock.ibm.nyse", true},
		{"stock.*.nyse", "stock.ibm.nyse", true},
		{"stock.*.nyse", "stock.nyse", false},
		{"stock.*", "stock.ibm.nyse", false},
		{"#", "a.b.c", true},
		{"#", "", true},
		{"a.#.z", "a.z", true},
		{"a.#.z", "a.b.c.z", true},
		{"a.#.z", "a.b.c.y", false},
		{"*.orange.*", "quick.orange.rabbit", true},
		{"*.*.rabbit", "quick.orange.rabbit", true},
		{"lazy.#", "lazy.orange.rabbit", true},
		{"lazy.#", "quick.orange.rabbit", false},
		{"exact", "exact", true},
		{"exact", "exact.more", false},
	}
	for _, tc := range cases {
		if got := topicMatch(tc.pattern, tc.key); got != tc.want {
			t.Errorf("topicMatch(%q, %q) = %v, want %v", tc.pattern, tc.key, got, tc.want)
		}
	}
}

func TestFieldTableAndContentHeaderRoundTrip(t *testing.T) {
	in := map[string]any{
		"s": "text", "i": int32(-7), "l": int64(1 << 40), "b": true,
		"f": float64(2.5), "arr": []any{"x", int32(1)},
		"nested": map[string]any{"k": "v"}, "void": nil,
		"bytes": []byte{1, 2, 3},
	}
	out, rest, err := DecodeFieldTable(append(EncodeFieldTable(in), 0xAA))
	if err != nil || len(rest) != 1 {
		t.Fatalf("table decode err %v rest %v", err, rest)
	}
	if out["s"] != "text" || out["i"] != int32(-7) || out["l"] != int64(1<<40) ||
		out["b"] != true || out["f"] != float64(2.5) || out["void"] != nil {
		t.Fatalf("table round trip mismatch: %#v", out)
	}
	if arr, ok := out["arr"].([]any); !ok || len(arr) != 2 || arr[0] != "x" {
		t.Fatalf("array field mismatch: %#v", out["arr"])
	}
	if nested, ok := out["nested"].(map[string]any); !ok || nested["k"] != "v" {
		t.Fatalf("nested field mismatch: %#v", out["nested"])
	}
	if raw, ok := out["bytes"].([]byte); !ok || !bytes.Equal(raw, []byte{1, 2, 3}) {
		t.Fatalf("bytes field mismatch: %#v", out["bytes"])
	}

	props := ContentProperties{
		ContentType: "text/plain", ContentEncoding: "utf-8",
		Headers: map[string]any{"h": "v"}, DeliveryMode: 2, Priority: 5,
		CorrelationID: "corr", ReplyTo: "reply-q", Expiration: "60000",
		MessageID: "id-1", Timestamp: 1700000000, Type: "order",
		UserID: "guest", AppID: "raw-test",
	}
	classID, got, size, err := DecodeContentHeader(EncodeContentHeader(ClassBasic, props, 42))
	if err != nil || classID != ClassBasic || size != 42 {
		t.Fatalf("header decode class %d size %d err %v", classID, size, err)
	}
	if got.ContentType != props.ContentType || got.DeliveryMode != 2 || got.Priority != 5 ||
		got.CorrelationID != "corr" || got.ReplyTo != "reply-q" || got.Expiration != "60000" ||
		got.MessageID != "id-1" || got.Timestamp != 1700000000 || got.Type != "order" ||
		got.UserID != "guest" || got.AppID != "raw-test" || got.Headers["h"] != "v" {
		t.Fatalf("props round trip mismatch: %+v", got)
	}
	// Re-encoding a decoded header is byte-stable.
	if !bytes.Equal(EncodeContentHeader(ClassBasic, got, 42),
		EncodeContentHeader(ClassBasic, props, 42)) {
		t.Fatal("content header re-encode not stable")
	}
}

func TestBrokerExclusiveQueueDiesWithConnection(t *testing.T) {
	broker := NewBroker()
	addr := serveAMQP(t, Options{Broker: broker})
	c1 := dialAMQP(t, addr, "guest", "guest")
	c1.channelOpen(1)
	args := binary.BigEndian.AppendUint16(nil, 0)
	args = appendShortStr(args, "exclusive-q")
	args = appendBits(args, false, false, true, false, false) // exclusive
	args = append(args, EncodeFieldTable(nil)...)
	c1.sendMethod(1, ClassQueue, MethodQueueDeclare, args)
	c1.expectMethod(1, ClassQueue, MethodQueueDeclareOK)
	if _, ok := broker.QueueDepth("exclusive-q"); !ok {
		t.Fatal("exclusive queue missing")
	}
	c1.c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := broker.QueueDepth("exclusive-q"); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("exclusive queue survived its connection")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Another connection can now declare it non-exclusively.
	c2 := dialAMQP(t, addr, "guest", "guest")
	c2.channelOpen(1)
	c2.queueDeclare(1, "exclusive-q")
}
