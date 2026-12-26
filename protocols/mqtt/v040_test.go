package mqtt

import (
	"bufio"
	"crypto/tls"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSCRAMChannelBinding(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig:        serverCfg,
		SCRAMCredentials: map[string]string{"alice": "wonderland"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// tls-server-end-point binding (PLUS) over TLS.
	c, err := DialWithOptions(addr, DialOptions{
		ClientID: "plus1", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256", SCRAMChannelBinding: "tls-server-end-point",
		TLSConfig: clientCfg,
	})
	if err != nil {
		t.Fatalf("plus dial: %v", err)
	}
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
	// Re-authentication under PLUS keeps the binding.
	if err := c.Reauthenticate(); err != nil {
		t.Fatalf("plus reauth: %v", err)
	}
	c.Close()

	// Naming PLUS directly defaults to tls-server-end-point.
	c2, err := DialWithOptions(addr, DialOptions{
		ClientID: "plus2", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256-PLUS", TLSConfig: clientCfg,
	})
	if err != nil {
		t.Fatalf("plus-named dial: %v", err)
	}
	c2.Close()

	// Wrong password under PLUS still refuses.
	if _, err := DialWithOptions(addr, DialOptions{
		ClientID: "plus3", Version: 5, Username: "alice", Password: "wrong",
		AuthMethod: "SCRAM-SHA-256-PLUS", TLSConfig: clientCfg,
	}); err == nil {
		t.Fatal("plus wrong password accepted")
	}
	// Plain SCRAM over TLS (no binding) still works.
	c3, err := DialWithOptions(addr, DialOptions{
		ClientID: "plain-tls", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256", TLSConfig: clientCfg,
	})
	if err != nil {
		t.Fatalf("plain scram over tls: %v", err)
	}
	c3.Close()
	// PLUS without TLS is refused client-side.
	if _, err := DialWithOptions(addr, DialOptions{
		ClientID: "plus-notls", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256-PLUS",
	}); err == nil || !strings.Contains(err.Error(), "requires TLS") {
		t.Fatalf("plus without tls err %v", err)
	}
	// tls-unique under TLS 1.3 is unavailable and reported, not faked.
	if _, err := DialWithOptions(addr, DialOptions{
		ClientID: "unique13", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256", SCRAMChannelBinding: "tls-unique",
		TLSConfig: clientCfg,
	}); err == nil || !strings.Contains(err.Error(), "tls-unique") {
		t.Fatalf("tls-unique on 1.3 err %v", err)
	}
}

func TestSCRAMTLSUniqueBinding(t *testing.T) {
	serverCfg, clientCfg := testTLSConfig(t)
	serverCfg.MaxVersion = tls.VersionTLS12
	clientCfg.MaxVersion = tls.VersionTLS12
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig:        serverCfg,
		SCRAMCredentials: map[string]string{"alice": "wonderland"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := DialWithOptions(ln.Addr().String(), DialOptions{
		ClientID: "unique12", Version: 5, Username: "alice", Password: "wonderland",
		AuthMethod: "SCRAM-SHA-256", SCRAMChannelBinding: "tls-unique",
		TLSConfig: clientCfg,
	})
	if err != nil {
		t.Fatalf("tls-unique dial: %v", err)
	}
	defer c.Close()
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
}

func TestReauthentication(t *testing.T) {
	addr := serveOpts(t, Options{
		SCRAMCredentials: map[string]string{"alice": "wonderland"},
	}, nil)
	c, err := DialWithOptions(addr, DialOptions{
		ClientID: "reauth1", Version: 5, Username: "alice",
		Password: "wonderland", AuthMethod: "SCRAM-SHA-256",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Reauthenticate(); err != nil {
		t.Fatalf("reauth: %v", err)
	}
	if err := c.Ping(); err != nil {
		t.Fatalf("ping after reauth: %v", err)
	}
	// Wrong password: server disconnects 0x87.
	if err := c.ReauthenticateWithPassword("wrong"); err == nil {
		t.Fatal("reauth with wrong password accepted")
	}
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("connection not closed after failed reauth")
	}
	if reason, seen := c.DisconnectReason(); !seen || reason != reasonNotAuthorized {
		t.Fatalf("disconnect reason %x seen=%v, want 0x87", reason, seen)
	}
	// Plain-auth clients cannot re-authenticate.
	plain, err := DialWithOptions(addr, DialOptions{ClientID: "plain1", Version: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if err := plain.Reauthenticate(); err == nil {
		t.Fatal("plain client reauth accepted")
	}
}

// v040Raw is a minimal packet-level MQTT 5 client for states the
// high-level Client cannot express (incomplete QoS 2, alias-only
// publishes after a restart).
type v040Raw struct {
	nc net.Conn
	r  *bufio.Reader
}

func v040RawConnect(t *testing.T, addr, clientID string) *v040Raw {
	t.Helper()
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	rc := &v040Raw{nc: nc, r: bufio.NewReader(nc)}
	var pw propWriter
	pw.u32Prop(propSessionExpiry, 3600)
	body := encodeStr("MQTT")
	body = append(body, 5, 0, 0, 60) // v5, clean_start=false, keepalive 60
	body = append(body, pw.bytes()...)
	body = append(body, encodeStr(clientID)...)
	if err := writePacket(nc, 0x10, body); err != nil {
		t.Fatal(err)
	}
	b0, resp := rc.read(t)
	if b0 != 0x20 || len(resp) < 2 || resp[1] != 0 {
		t.Fatalf("raw CONNACK %x %x", b0, resp)
	}
	return rc
}

func (rc *v040Raw) read(t *testing.T) (byte, []byte) {
	t.Helper()
	rc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	b0, body, err := readPacket(rc.r)
	if err != nil {
		t.Fatalf("raw read: %v", err)
	}
	return b0, body
}

func (rc *v040Raw) publish(t *testing.T, topic string, pid uint16, qos byte, alias uint16, payload string) {
	t.Helper()
	var pw propWriter
	if alias != 0 {
		pw.u16Prop(propTopicAlias, alias)
	}
	body := encodeStr(topic)
	if qos > 0 {
		body = append(body, byte(pid>>8), byte(pid))
	}
	body = append(body, pw.bytes()...)
	body = append(body, payload...)
	if err := writePacket(rc.nc, 0x30|qos<<1, body); err != nil {
		t.Fatal(err)
	}
}

func TestInboundQoS2AndAliasPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mqtt.json")
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path)})
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	raw := v040RawConnect(t, addr, "raw1")
	// Register inbound alias 1 -> alias/topic (QoS 1, PUBACK).
	raw.publish(t, "alias/topic", 10, 1, 1, "first")
	if b0, _ := raw.read(t); b0>>4 != 4 {
		t.Fatalf("want PUBACK, got %x", b0)
	}
	// Inbound QoS 2 publish, PUBREC received, PUBREL never sent.
	raw.publish(t, "jobs/x", 77, 2, 0, "qos2-payload")
	if b0, _ := raw.read(t); b0>>4 != 5 {
		t.Fatalf("want PUBREC, got %x", b0)
	}
	raw.nc.Close() // ungraceful; session persists
	time.Sleep(100 * time.Millisecond)
	ln.Close() // restart

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	addr2 := ln2.Addr().String()
	sub, err := Dial(addr2, "checker")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("#", 2)
	if err != nil {
		t.Fatal(err)
	}

	// Resume the session: alias-only publish resolves via the
	// restored mapping, and PUBREL completes the stored QoS 2.
	raw2 := v040RawConnect(t, addr2, "raw1")
	defer raw2.nc.Close()
	raw2.publish(t, "", 11, 1, 1, "via-alias")
	if b0, _ := raw2.read(t); b0>>4 != 4 {
		t.Fatalf("want PUBACK for alias publish, got %x", b0)
	}
	if m := recvWithin(t, ch, 3*time.Second); m.Topic != "alias/topic" ||
		string(m.Payload) != "via-alias" {
		t.Fatalf("alias delivery after restart %+v", m)
	}
	// Duplicate QoS 2 PUBLISH with the stored packet id must not
	// replace the stored message.
	raw2.publish(t, "jobs/x", 77, 2, 0, "impostor")
	if b0, _ := raw2.read(t); b0>>4 != 5 {
		t.Fatalf("want PUBREC for duplicate, got %x", b0)
	}
	var pw propWriter
	pubrel := append([]byte{0, 77, 0}, pw.bytes()...)
	if err := writePacket(raw2.nc, 0x62, pubrel); err != nil {
		t.Fatal(err)
	}
	if b0, _ := raw2.read(t); b0>>4 != 7 {
		t.Fatalf("want PUBCOMP, got %x", b0)
	}
	if m := recvWithin(t, ch, 3*time.Second); m.Topic != "jobs/x" ||
		string(m.Payload) != "qos2-payload" {
		t.Fatalf("qos2 delivery after restart %+v", m)
	}
	expectNoMsg(t, ch, 300*time.Millisecond) // exactly once
}

func TestWillPersistence(t *testing.T) {
	// (a) Delayed will pending at restart keeps its deadline.
	path := filepath.Join(t.TempDir(), "mqtt.json")
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path)})
	if err != nil {
		t.Fatal(err)
	}
	dying, err := DialWithOptions(ln.Addr().String(), DialOptions{
		ClientID: "will-a", Version: 5, PersistentSession: true, SessionExpiry: 3600,
		WillTopic: "will/a", WillPayload: []byte("gone-a"), WillQoS: 1, WillDelay: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	dying.Kill()
	time.Sleep(150 * time.Millisecond) // pending will persisted
	ln.Close()

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	sub, err := Dial(ln2.Addr().String(), "will-checker")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.SubscribeQoS("will/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch, 4*time.Second); m.Topic != "will/a" ||
		string(m.Payload) != "gone-a" {
		t.Fatalf("restored delayed will %+v", m)
	}

	// (b) Will of a client connected at snapshot time publishes
	// after restart (restart looks like an ungraceful disconnect),
	// unless the client reconnects and cancels it.
	path2 := filepath.Join(t.TempDir(), "mqtt2.json")
	ln3, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path2)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln3.Close()
	alive, err := DialWithOptions(ln3.Addr().String(), DialOptions{
		ClientID: "will-b", Version: 5, PersistentSession: true, SessionExpiry: 3600,
		WillTopic: "will/b", WillPayload: []byte("gone-b"), WillQoS: 1, WillDelay: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer alive.Kill()
	time.Sleep(100 * time.Millisecond) // connect snapshot persisted the will
	ln4, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path2)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	sub2, err := Dial(ln4.Addr().String(), "will-checker2")
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	ch2, err := sub2.SubscribeQoS("will/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := recvWithin(t, ch2, 4*time.Second); m.Topic != "will/b" ||
		string(m.Payload) != "gone-b" {
		t.Fatalf("connected will after restart %+v", m)
	}

	// (c) Graceful disconnect removes the will from the store:
	// nothing publishes after a restart.
	path3 := filepath.Join(t.TempDir(), "mqtt3.json")
	ln5, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path3)})
	if err != nil {
		t.Fatal(err)
	}
	polite, err := DialWithOptions(ln5.Addr().String(), DialOptions{
		ClientID: "will-c", Version: 5, PersistentSession: true, SessionExpiry: 3600,
		WillTopic: "will/c", WillPayload: []byte("gone-c"), WillQoS: 1, WillDelay: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	polite.Close() // graceful: will suppressed and unpersisted
	time.Sleep(150 * time.Millisecond)
	ln5.Close()
	ln6, err := ServeWithOptions("127.0.0.1:0", nil, Options{Store: NewFileStore(path3)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln6.Close()
	sub3, err := Dial(ln6.Addr().String(), "will-checker3")
	if err != nil {
		t.Fatal(err)
	}
	defer sub3.Close()
	ch3, err := sub3.SubscribeQoS("will/#", 1)
	if err != nil {
		t.Fatal(err)
	}
	expectNoMsg(t, ch3, 1500*time.Millisecond)
}
