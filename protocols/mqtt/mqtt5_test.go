package mqtt

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func serveOpts(t *testing.T, opts Options, h kernel.Handler) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", h, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func recvWithin(t *testing.T, ch <-chan Message, d time.Duration) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(d):
		t.Fatalf("timeout (%v) waiting for message", d)
		return Message{}
	}
}

func expectNoMsg(t *testing.T, ch <-chan Message, d time.Duration) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("unexpected message %+v", m)
	case <-time.After(d):
	}
}

// ---- raw wire helpers ----

type rawClient struct {
	nc net.Conn
	r  *bufio.Reader
}

func dialRaw(t *testing.T, addr string) *rawClient {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	return &rawClient{nc: nc, r: bufio.NewReader(nc)}
}

func (rc *rawClient) send(t *testing.T, b0 byte, body []byte) {
	t.Helper()
	if err := writePacket(rc.nc, b0, body); err != nil {
		t.Fatal(err)
	}
}

func (rc *rawClient) read(t *testing.T) (byte, []byte) {
	t.Helper()
	rc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer rc.nc.SetReadDeadline(time.Time{})
	b0, body, err := readPacket(rc.r)
	if err != nil {
		t.Fatalf("raw read: %v", err)
	}
	return b0, body
}

// connectRaw sends CONNECT and returns the CONNACK body. propsBlock is
// a length-prefixed v5 property block (nil = empty); tail is the
// payload after the client identifier (will/username/password).
func (rc *rawClient) connectRaw(t *testing.T, version int, id string, flags byte, keepalive uint16, propsBlock, tail []byte) []byte {
	t.Helper()
	body := encodeStr("MQTT")
	body = append(body, byte(version), flags, byte(keepalive>>8), byte(keepalive))
	if version == 5 {
		if propsBlock == nil {
			var pw propWriter
			propsBlock = pw.bytes()
		}
		body = append(body, propsBlock...)
	}
	body = append(body, encodeStr(id)...)
	body = append(body, tail...)
	rc.send(t, 0x10, body)
	b0, resp := rc.read(t)
	if b0 != 0x20 {
		t.Fatalf("expected CONNACK, got packet type %d body %x", b0>>4, resp)
	}
	return resp
}

func (rc *rawClient) subscribeRaw(t *testing.T, version int, pid uint16, filter string, opts byte) []byte {
	t.Helper()
	body := []byte{byte(pid >> 8), byte(pid)}
	if version == 5 {
		var pw propWriter
		body = append(body, pw.bytes()...)
	}
	body = append(body, encodeStr(filter)...)
	body = append(body, opts)
	rc.send(t, 0x82, body)
	b0, resp := rc.read(t)
	if b0 != 0x90 {
		t.Fatalf("expected SUBACK, got %d %x", b0>>4, resp)
	}
	return resp
}

func parseRawPublish(t *testing.T, version int, b0 byte, body []byte) (string, uint16, *props, []byte) {
	t.Helper()
	if b0>>4 != 3 {
		t.Fatalf("expected PUBLISH, got type %d", b0>>4)
	}
	rd := &reader{b: body}
	topic := rd.str()
	var pid uint16
	if (b0>>1)&0x3 > 0 {
		pid = rd.u16()
	}
	var p *props
	if version == 5 {
		var err error
		p, err = parseProps(rd)
		if err != nil {
			t.Fatalf("publish props: %v", err)
		}
	}
	if rd.err != nil {
		t.Fatal("malformed publish")
	}
	return topic, pid, p, body[rd.pos:]
}

func ackBody(version int, pid uint16) []byte {
	body := []byte{byte(pid >> 8), byte(pid)}
	if version == 5 {
		var pw propWriter
		body = append(body, 0)
		body = append(body, pw.bytes()...)
	}
	return body
}

func TestMQTT5ConnectPropsUserPropsHandler(t *testing.T) {
	var mu sync.Mutex
	var got []*kernel.Interaction
	addr := serveOpts(t, Options{MaxPacketSize: 8192}, kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			mu.Lock()
			got = append(got, in)
			mu.Unlock()
			return kernel.OKReply(nil), nil
		}))

	sub, err := DialWithOptions(addr, DialOptions{ClientID: "sub5", Version: 5, TopicAliasMaximum: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("dev/#", 2)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DialWithOptions(addr, DialOptions{ClientID: "pub5", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if pub.SessionPresent {
		t.Fatal("session-present set for new session")
	}
	if pub.ServerMaximumPacketSize != 8192 {
		t.Fatalf("CONNACK Maximum Packet Size = %d, want 8192", pub.ServerMaximumPacketSize)
	}
	if pub.ServerTopicAliasMaximum != 16 {
		t.Fatalf("CONNACK Topic Alias Maximum = %d, want 16", pub.ServerTopicAliasMaximum)
	}
	err = pub.PublishWithOptions("dev/temp", []byte("21"), PublishOptions{
		QoS: 1, MessageExpiry: 60, ContentType: "text/plain",
		UserProperties: map[string]string{"trace": "abc"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := recvWithin(t, ch, 3*time.Second)
	if m.Topic != "dev/temp" || string(m.Payload) != "21" || m.QoS != 1 {
		t.Fatalf("delivery %+v", m)
	}
	if m.UserProperties["trace"] != "abc" || m.ContentType != "text/plain" || !m.HasExpiry {
		t.Fatalf("v5 props not passed through: %+v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("handler calls = %d", len(got))
	}
	md := got[0].Metadata
	if md["trace"] != "abc" || md["mqtt.content_type"] != "text/plain" ||
		md["mqtt.qos"] != "1" || md["mqtt.client_id"] != "pub5" || md["mqtt.message_expiry"] == "" {
		t.Fatalf("handler metadata %v", md)
	}
	if got[0].Principal != "pub5" {
		t.Fatalf("principal %q", got[0].Principal)
	}
}

func TestTopicAliasBothDirections(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	raw := dialRaw(t, addr)
	var pw propWriter
	pw.u16Prop(propTopicAliasMax, 4)
	resp := raw.connectRaw(t, 5, "rawsub", 0x02, 60, pw.bytes(), nil)
	if resp[1] != 0 {
		t.Fatalf("connack reason %x", resp)
	}
	suback := raw.subscribeRaw(t, 5, 1, "alias/topic", 1)
	// SUBACK: pid, empty props, granted QoS 1.
	if suback[len(suback)-1] != 1 {
		t.Fatalf("suback %x", suback)
	}

	pub, err := DialWithOptions(addr, DialOptions{ClientID: "aliaspub", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	for _, payload := range []string{"one", "two"} {
		if err := pub.PublishWithOptions("alias/topic", []byte(payload),
			PublishOptions{QoS: 1, UseTopicAlias: true}); err != nil {
			t.Fatal(err)
		}
	}
	// First delivery: full topic + alias registration.
	b0, body := raw.read(t)
	topic, pid, p, payload := parseRawPublish(t, 5, b0, body)
	if topic != "alias/topic" || string(payload) != "one" || p.topicAlias == nil {
		t.Fatalf("first delivery topic=%q payload=%q alias=%v", topic, payload, p.topicAlias)
	}
	alias := *p.topicAlias
	raw.send(t, 0x40, ackBody(5, pid))
	// Second delivery: empty topic name, same alias.
	b0, body = raw.read(t)
	topic, pid, p, payload = parseRawPublish(t, 5, b0, body)
	if topic != "" || string(payload) != "two" || p.topicAlias == nil || *p.topicAlias != alias {
		t.Fatalf("second delivery topic=%q payload=%q alias=%v want %d", topic, payload, p.topicAlias, alias)
	}
	raw.send(t, 0x40, ackBody(5, pid))
}

func TestInvalidTopicAlias(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	for _, alias := range []uint16{99, 1} { // over maximum; unknown alias
		raw := dialRaw(t, addr)
		raw.connectRaw(t, 5, "badalias", 0x02, 60, nil, nil)
		var pw propWriter
		pw.u16Prop(propTopicAlias, alias)
		body := encodeStr("")
		body = append(body, pw.bytes()...)
		body = append(body, []byte("x")...)
		raw.send(t, 0x30, body)
		b0, resp := raw.read(t)
		if b0 != 0xE0 || len(resp) == 0 || resp[0] != reasonTopicAliasInvalid {
			t.Fatalf("alias %d: expected DISCONNECT 0x94, got %x %x", alias, b0, resp)
		}
		raw.nc.Close()
	}
}

func TestQoS2InboundRawHandshake(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := DialWithOptions(addr, DialOptions{ClientID: "q2sub", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("q2/in", 2)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 5, "q2pub", 0x02, 60, nil, nil)
	var pw propWriter
	body := encodeStr("q2/in")
	body = append(body, 0, 7) // pid 7
	body = append(body, pw.bytes()...)
	body = append(body, []byte("exactly-once")...)
	raw.send(t, 0x34, body) // PUBLISH QoS 2
	b0, resp := raw.read(t)
	if b0 != 0x50 || resp[0] != 0 || resp[1] != 7 || resp[2] != 0 {
		t.Fatalf("expected PUBREC pid7 reason0, got %x %x", b0, resp)
	}
	// Not delivered until PUBREL.
	expectNoMsg(t, ch, 200*time.Millisecond)
	raw.send(t, 0x62, ackBody(5, 7)) // PUBREL
	b0, resp = raw.read(t)
	if b0 != 0x70 || resp[1] != 7 || resp[2] != 0 {
		t.Fatalf("expected PUBCOMP pid7, got %x %x", b0, resp)
	}
	m := recvWithin(t, ch, 3*time.Second)
	if string(m.Payload) != "exactly-once" || m.QoS != 2 {
		t.Fatalf("delivery %+v", m)
	}
	// Duplicate PUBREL: PUBCOMP with Packet Identifier not found, no redelivery.
	raw.send(t, 0x62, ackBody(5, 7))
	b0, resp = raw.read(t)
	if b0 != 0x70 || resp[2] != reasonPacketIDNotFound {
		t.Fatalf("duplicate PUBREL: got %x %x", b0, resp)
	}
	expectNoMsg(t, ch, 200*time.Millisecond)
}

func TestQoS2OutboundRawHandshakeAndMinQoS(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 5, "q2rawsub", 0x02, 60, nil, nil)
	raw.subscribeRaw(t, 5, 1, "q2/out", 2)

	pub, err := DialWithOptions(addr, DialOptions{ClientID: "q2pub2", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if err := pub.Publish("q2/out", []byte("outbound"), 2, false); err != nil {
		t.Fatal(err)
	}
	b0, body := raw.read(t)
	topic, pid, _, payload := parseRawPublish(t, 5, b0, body)
	if topic != "q2/out" || string(payload) != "outbound" || (b0>>1)&0x3 != 2 {
		t.Fatalf("outbound publish %x %q %q", b0, topic, payload)
	}
	raw.send(t, 0x50, ackBody(5, pid)) // PUBREC
	b0, resp := raw.read(t)
	if b0 != 0x62 || uint16(resp[0])<<8|uint16(resp[1]) != pid {
		t.Fatalf("expected PUBREL pid %d, got %x %x", pid, b0, resp)
	}
	raw.send(t, 0x70, ackBody(5, pid)) // PUBCOMP

	// Delivery QoS is min(publish, subscription).
	sub1, err := Dial(addr, "minsub1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub1.Close()
	ch1, err := sub1.SubscribeQoS("min/a", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Publish("min/a", []byte("x"), 2, false); err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch1, 3*time.Second); m.QoS != 1 {
		t.Fatalf("pub2/sub1 delivery QoS = %d, want 1", m.QoS)
	}
	sub2, err := Dial(addr, "minsub2")
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	ch2, err := sub2.SubscribeQoS("min/b", 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Publish("min/b", []byte("y"), 1, false); err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch2, 3*time.Second); m.QoS != 1 {
		t.Fatalf("pub1/sub2 delivery QoS = %d, want 1", m.QoS)
	}
}

func TestPersistentSessionV3(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := DialWithOptions(addr, DialOptions{ClientID: "persist1", PersistentSession: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.SubscribeQoS("persist/topic", 2); err != nil {
		t.Fatal(err)
	}
	sub.Close()
	time.Sleep(100 * time.Millisecond)

	pub, err := Dial(addr, "ppub")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	pub.Publish("persist/topic", []byte("queued-qos1"), 1, false)
	pub.Publish("persist/topic", []byte("dropped-qos0"), 0, false)
	pub.Publish("persist/topic", []byte("queued-qos2"), 2, false)

	sub2, err := DialWithOptions(addr, DialOptions{ClientID: "persist1", PersistentSession: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	if !sub2.SessionPresent {
		t.Fatal("session-present not set on persistent reconnect")
	}
	ch := sub2.Messages()
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "queued-qos1" || m.QoS != 1 {
		t.Fatalf("first queued %+v", m)
	}
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "queued-qos2" || m.QoS != 2 {
		t.Fatalf("second queued %+v (qos0 must be dropped offline)", m)
	}
	// Subscription survived: live delivery without resubscribing.
	pub.Publish("persist/topic", []byte("live"), 1, false)
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "live" {
		t.Fatalf("live after reconnect %+v", m)
	}
}

func TestPersistentSessionMQTT5AndExpiry(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := DialWithOptions(addr, DialOptions{
		ClientID: "p5", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.SubscribeQoS("p5/topic", 1); err != nil {
		t.Fatal(err)
	}
	sub.Close()
	time.Sleep(100 * time.Millisecond)
	pub, err := Dial(addr, "p5pub")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	pub.Publish("p5/topic", []byte("while-away"), 1, false)

	sub2, err := DialWithOptions(addr, DialOptions{
		ClientID: "p5", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	if !sub2.SessionPresent {
		t.Fatal("v5 session-present not set")
	}
	if m := recvWithin(t, sub2.Messages(), 3*time.Second); string(m.Payload) != "while-away" {
		t.Fatalf("queued v5 %+v", m)
	}

	// Session expiry lapses: session and subscriptions are gone.
	exp, err := DialWithOptions(addr, DialOptions{
		ClientID: "p5exp", Version: 5, PersistentSession: true, SessionExpiry: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exp.SubscribeQoS("exp/topic", 1); err != nil {
		t.Fatal(err)
	}
	exp.Close()
	time.Sleep(1400 * time.Millisecond)
	exp2, err := DialWithOptions(addr, DialOptions{
		ClientID: "p5exp", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exp2.Close()
	if exp2.SessionPresent {
		t.Fatal("session-present set after session expiry lapsed")
	}
	pub.Publish("exp/topic", []byte("nobody"), 1, false)
	expectNoMsg(t, exp2.Messages(), 300*time.Millisecond)
}

func TestQoS2InboundResumeAfterReconnect(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := Dial(addr, "resume-sub")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("resume/topic", 2)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 4, "resume-pub", 0x00, 60, nil, nil) // clean_session=false
	body := encodeStr("resume/topic")
	body = append(body, 0, 3)
	body = append(body, []byte("resumed")...)
	raw.send(t, 0x34, body)
	b0, _ := raw.read(t)
	if b0 != 0x50 {
		t.Fatalf("expected PUBREC, got %x", b0)
	}
	raw.nc.Close() // ungraceful, before PUBREL
	time.Sleep(100 * time.Millisecond)

	raw2 := dialRaw(t, addr)
	resp := raw2.connectRaw(t, 4, "resume-pub", 0x00, 60, nil, nil)
	if resp[0]&0x1 == 0 {
		t.Fatalf("session-present not set: %x", resp)
	}
	raw2.send(t, 0x62, ackBody(4, 3))
	b0, _ = raw2.read(t)
	if b0 != 0x70 {
		t.Fatalf("expected PUBCOMP, got %x", b0)
	}
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "resumed" {
		t.Fatalf("resumed delivery %+v", m)
	}
}

func TestAuth(t *testing.T) {
	addr := serveOpts(t, Options{
		CheckAuth: func(user, pass string) bool { return user == "alice" && pass == "secret" },
	}, nil)
	if _, err := DialWithOptions(addr, DialOptions{ClientID: "a1", Username: "alice", Password: "wrong"}); err == nil {
		t.Fatal("wrong password accepted (v3)")
	}
	if _, err := DialWithOptions(addr, DialOptions{ClientID: "a2"}); err == nil {
		t.Fatal("missing credentials accepted")
	}
	_, err := DialWithOptions(addr, DialOptions{ClientID: "a3", Version: 5, Username: "alice", Password: "wrong"})
	if err == nil || !strings.Contains(err.Error(), "0x86") {
		t.Fatalf("v5 bad auth error = %v, want reason 0x86", err)
	}
	ok, err := DialWithOptions(addr, DialOptions{ClientID: "a4", Version: 5, Username: "alice", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	ok.Close()
	ok3, err := DialWithOptions(addr, DialOptions{ClientID: "a5", Username: "alice", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	ok3.Close()
}

func TestKeepaliveEnforcement(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 5, "sleepy", 0x02, 1, nil, nil) // keepalive 1s
	start := time.Now()
	b0, resp := raw.read(t)
	if b0 != 0xE0 || len(resp) == 0 || resp[0] != reasonKeepAliveTimeout {
		t.Fatalf("expected DISCONNECT 0x8d, got %x %x", b0, resp)
	}
	if elapsed := time.Since(start); elapsed < 1400*time.Millisecond {
		t.Fatalf("disconnected too early: %v (want ~1.5x keepalive)", elapsed)
	}
}

func TestMaxPacketSize(t *testing.T) {
	addr := serveOpts(t, Options{MaxPacketSize: 128}, nil)
	raw := dialRaw(t, addr)
	resp := raw.connectRaw(t, 5, "mp", 0x02, 60, nil, nil)
	rd := &reader{b: resp, pos: 2}
	p, err := parseProps(rd)
	if err != nil || p.maximumPacket == nil || *p.maximumPacket != 128 {
		t.Fatalf("CONNACK Maximum Packet Size props = %+v err %v", p, err)
	}
	body := encodeStr("big/topic")
	var pw propWriter
	body = append(body, pw.bytes()...)
	body = append(body, make([]byte, 200)...)
	raw.send(t, 0x30, body)
	b0, resp := raw.read(t)
	if b0 != 0xE0 || len(resp) == 0 || resp[0] != reasonPacketTooLarge {
		t.Fatalf("expected DISCONNECT 0x95, got %x %x", b0, resp)
	}
}

func TestWillDelayRetainAndCancel(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := Dial(addr, "willsub")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("will/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	wc, err := DialWithOptions(addr, DialOptions{
		ClientID: "will1", Version: 5, PersistentSession: true, SessionExpiry: 60,
		WillTopic: "will/status", WillPayload: []byte("offline"),
		WillQoS: 1, WillRetain: true, WillDelay: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	wc.Kill()
	expectNoMsg(t, ch, 300*time.Millisecond) // will delay not yet elapsed
	m := recvWithin(t, ch, 3*time.Second)
	if m.Topic != "will/status" || string(m.Payload) != "offline" || m.QoS != 1 {
		t.Fatalf("delayed will %+v", m)
	}
	// Will was retained.
	sub2, err := Dial(addr, "willsub2")
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	ch2, err := sub2.SubscribeQoS("will/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch2, 3*time.Second); string(m.Payload) != "offline" || !m.Retain {
		t.Fatalf("retained will %+v", m)
	}

	// Reconnect before the delay elapses cancels the will.
	wc2, err := DialWithOptions(addr, DialOptions{
		ClientID: "willcancel", Version: 5, PersistentSession: true, SessionExpiry: 60,
		WillTopic: "will/cancel", WillPayload: []byte("gone"), WillDelay: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	wc2.Kill()
	back, err := DialWithOptions(addr, DialOptions{
		ClientID: "willcancel", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	expectNoMsg(t, ch, 1400*time.Millisecond)
}

func TestDisconnectReasonWillAndAuthStub(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	sub, err := Dial(addr, "discsub")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("disc/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := DialWithOptions(addr, DialOptions{
		ClientID: "disc1", Version: 5, WillTopic: "disc/a", WillPayload: []byte("bye"),
	})
	if err != nil {
		t.Fatal(err)
	}
	c1.Disconnect(reasonDisconnectWithWill) // 0x04: publish will anyway
	if m := recvWithin(t, ch, 3*time.Second); m.Topic != "disc/a" || string(m.Payload) != "bye" {
		t.Fatalf("disconnect-with-will %+v", m)
	}
	c2, err := DialWithOptions(addr, DialOptions{
		ClientID: "disc2", Version: 5, WillTopic: "disc/b", WillPayload: []byte("bye"),
	})
	if err != nil {
		t.Fatal(err)
	}
	c2.Close() // normal DISCONNECT: no will
	expectNoMsg(t, ch, 300*time.Millisecond)

	// AUTH after CONNECT: protocol error (enhanced auth stub).
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 5, "authy", 0x02, 60, nil, nil)
	var pw propWriter
	raw.send(t, 0xF0, append([]byte{0}, pw.bytes()...))
	b0, resp := raw.read(t)
	if b0 != 0xE0 || len(resp) == 0 || resp[0] != reasonProtocolError {
		t.Fatalf("AUTH packet: expected DISCONNECT 0x82, got %x %x", b0, resp)
	}
	// CONNECT requesting enhanced auth: CONNACK 0x8C.
	_, err = DialWithOptions(addr, DialOptions{ClientID: "authy2", Version: 5, AuthMethod: "SCRAM-SHA-1"})
	if err == nil || !strings.Contains(err.Error(), "0x8c") {
		t.Fatalf("auth method CONNECT error = %v, want reason 0x8c", err)
	}
}

func TestMessageExpiryRetainedAndQueued(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	pub, err := DialWithOptions(addr, DialOptions{ClientID: "exppub", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	if err := pub.PublishWithOptions("exp/retained", []byte("short-lived"),
		PublishOptions{QoS: 1, Retain: true, MessageExpiry: 1}); err != nil {
		t.Fatal(err)
	}
	sub, err := Dial(addr, "expsub")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := sub.SubscribeQoS("exp/retained", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "short-lived" {
		t.Fatalf("retained before expiry %+v", m)
	}
	sub.Close()

	// Queued offline message that expires before reconnect is dropped.
	away, err := DialWithOptions(addr, DialOptions{
		ClientID: "expaway", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := away.SubscribeQoS("exp/queued", 1); err != nil {
		t.Fatal(err)
	}
	away.Close()
	time.Sleep(100 * time.Millisecond)
	if err := pub.PublishWithOptions("exp/queued", []byte("stale"),
		PublishOptions{QoS: 1, MessageExpiry: 1}); err != nil {
		t.Fatal(err)
	}

	time.Sleep(1300 * time.Millisecond) // both messages expire

	sub2, err := Dial(addr, "expsub2")
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	ch2, err := sub2.SubscribeQoS("exp/retained", 1)
	if err != nil {
		t.Fatal(err)
	}
	expectNoMsg(t, ch2, 300*time.Millisecond)

	away2, err := DialWithOptions(addr, DialOptions{
		ClientID: "expaway", Version: 5, PersistentSession: true, SessionExpiry: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer away2.Close()
	if !away2.SessionPresent {
		t.Fatal("session should still be present (only the message expired)")
	}
	expectNoMsg(t, away2.Messages(), 300*time.Millisecond)
}

func TestSubscribeOptionsNoLocalRetainHandlingUnsubscribe(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	pub, err := Dial(addr, "nlpub")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	pub.Publish("nl/topic", []byte("retained"), 1, true)
	time.Sleep(50 * time.Millisecond)

	c, err := DialWithOptions(addr, DialOptions{ClientID: "nlc", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ch, err := c.SubscribeWithOptions("nl/topic", SubscribeOptions{
		QoS: 1, NoLocal: true, RetainHandling: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	expectNoMsg(t, ch, 250*time.Millisecond) // retain handling 2: no retained
	c.Publish("nl/topic", []byte("self"), 1, false)
	expectNoMsg(t, ch, 250*time.Millisecond) // No Local
	pub.Publish("nl/topic", []byte("other"), 1, false)
	if m := recvWithin(t, ch, 3*time.Second); string(m.Payload) != "other" {
		t.Fatalf("other delivery %+v", m)
	}
	if err := c.Unsubscribe("nl/topic"); err != nil {
		t.Fatal(err)
	}
	pub.Publish("nl/topic", []byte("after-unsub"), 1, false)
	expectNoMsg(t, ch, 250*time.Millisecond)
}

func TestMQTT5Refusals(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	raw := dialRaw(t, addr)
	raw.connectRaw(t, 5, "refuse", 0x02, 60, nil, nil)
	// Shared subscriptions are supported (v0.3.0): granted at QoS 1.
	resp := raw.subscribeRaw(t, 5, 1, "$share/g/t", 1)
	if resp[len(resp)-1] != 1 {
		t.Fatalf("shared sub reason %x", resp)
	}
	// Malformed shared filter (empty group) is refused.
	resp = raw.subscribeRaw(t, 5, 3, "$share//t", 1)
	if resp[len(resp)-1] != reasonTopicFilterInvalid {
		t.Fatalf("bad shared sub reason %x", resp)
	}
	// Invalid topic filter.
	resp = raw.subscribeRaw(t, 5, 2, "a/#/b", 1)
	if resp[len(resp)-1] != reasonTopicFilterInvalid {
		t.Fatalf("invalid filter reason %x", resp)
	}
	// Unsubscribe a filter that was never subscribed.
	var pw propWriter
	body := []byte{0, 9}
	body = append(body, pw.bytes()...)
	body = append(body, encodeStr("never/subscribed")...)
	raw.send(t, 0xA2, body)
	b0, resp := raw.read(t)
	if b0 != 0xB0 || resp[len(resp)-1] != reasonNoSubscription {
		t.Fatalf("unsuback %x %x", b0, resp)
	}
}

func TestSessionTakeover(t *testing.T) {
	addr := serveOpts(t, Options{}, nil)
	c1, err := DialWithOptions(addr, DialOptions{ClientID: "takeover", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Kill()
	c2, err := DialWithOptions(addr, DialOptions{ClientID: "takeover", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	select {
	case <-c1.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("old connection not disconnected on takeover")
	}
	if reason, ok := c1.DisconnectReason(); !ok || reason != reasonSessionTakenOver {
		t.Fatalf("takeover disconnect reason = 0x%02x ok=%v", reason, ok)
	}
}
