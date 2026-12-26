package nats

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func drainN(t *testing.T, ch <-chan Message, n int) []Message {
	t.Helper()
	var out []Message
	for len(out) < n {
		select {
		case m := <-ch:
			out = append(out, m)
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout after %d/%d messages", len(out), n)
		}
	}
	return out
}

func expectNone(t *testing.T, ch <-chan Message, what string) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("unexpected %s message %+v", what, m)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestQueueGroupRoundRobin(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	mk := func() *Client {
		c, err := Dial(addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	w1, w2, plain, pub := mk(), mk(), mk(), mk()
	ch1, _ := w1.SubscribeQueue("jobs", "workers")
	ch2, _ := w2.SubscribeQueue("jobs", "workers")
	chPlain, _ := plain.Subscribe("jobs")
	time.Sleep(100 * time.Millisecond) // let SUBs register
	for i := 0; i < 4; i++ {
		if err := pub.Publish("jobs", []byte(fmt.Sprintf("job-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	// Exactly one queue member per message, alternating round-robin;
	// the plain subscriber sees every message.
	got1 := drainN(t, ch1, 2)
	got2 := drainN(t, ch2, 2)
	if string(got1[0].Payload) != "job-0" || string(got1[1].Payload) != "job-2" ||
		string(got2[0].Payload) != "job-1" || string(got2[1].Payload) != "job-3" {
		t.Fatalf("round-robin split: %q %q / %q %q",
			got1[0].Payload, got1[1].Payload, got2[0].Payload, got2[1].Payload)
	}
	if got := drainN(t, chPlain, 4); len(got) != 4 {
		t.Fatalf("plain subscriber got %d", len(got))
	}
	expectNone(t, ch1, "extra queue")
	expectNone(t, ch2, "extra queue")
}

func TestHeadersRoundTripAndHandlerMetadata(t *testing.T) {
	seen := make(chan *kernel.Interaction, 1)
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(
		func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			seen <- in
			return kernel.OKReply(nil), nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	sub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, _ := sub.Subscribe("orders")
	pub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	time.Sleep(100 * time.Millisecond)
	hdr := Headers{"X-Trace": {"abc"}, "Content-Type": {"text/plain"}}
	if err := pub.PublishWithHeaders("orders", hdr, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	m := drainN(t, ch, 1)[0]
	if string(m.Payload) != "payload" || m.Headers.Get("x-trace") != "abc" ||
		m.Headers.Get("Content-Type") != "text/plain" {
		t.Fatalf("HMSG delivery %+v headers %v", m, m.Headers)
	}
	select {
	case in := <-seen:
		if in.Metadata["x-trace"] != "abc" || in.Metadata["content-type"] != "text/plain" {
			t.Fatalf("handler metadata %v", in.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler not called")
	}
}

func TestHeaderBlockParseBuild(t *testing.T) {
	block, err := Headers{"B": {"2"}, "A": {"1", "x"}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if string(block) != "NATS/1.0\r\nA: 1\r\nA: x\r\nB: 2\r\n\r\n" {
		t.Fatalf("encoded %q", block)
	}
	h, err := ParseHeaders(block)
	if err != nil || h.Get("a") != "1" || len(h["A"]) != 2 || h.Get("B") != "2" {
		t.Fatalf("parsed %v %v", h, err)
	}
	h, err = ParseHeaders([]byte("NATS/1.0 404 No Messages\r\n\r\n"))
	if err != nil || h.Get("Status") != "404 No Messages" {
		t.Fatalf("status line %v %v", h, err)
	}
	for _, bad := range []string{"", "HTTP/1.1\r\n\r\n", "NATS/1.0\r\nNoColon\r\n\r\n", "NATS/1.0\r\nA: 1\r\n"} {
		if _, err := ParseHeaders([]byte(bad)); err == nil {
			t.Fatalf("ParseHeaders(%q) should fail", bad)
		}
	}
	if _, err := (Headers{"A": {"x\r\nInjected: 1"}}).Encode(); err == nil {
		t.Fatal("CRLF in header value should fail")
	}
}

// rawSession dials and consumes INFO, returning conn + reader.
func rawSession(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	info, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(info, "INFO") {
		t.Fatalf("INFO %q %v", info, err)
	}
	return c, r
}

func TestMaxPayloadEnforcement(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{MaxPayload: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Declared PUB size over the cap: -ERR and close, no payload read.
	c, r := rawSession(t, addr)
	fmt.Fprint(c, "CONNECT {}\r\nPUB big 9\r\n")
	line, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line, "Maximum Payload Violation") {
		t.Fatalf("PUB over max: %q %v", line, err)
	}
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("connection should be closed after payload violation")
	}

	// HPUB total (headers+payload) over the cap: same treatment.
	c2, r2 := rawSession(t, addr)
	fmt.Fprint(c2, "CONNECT {}\r\nHPUB big 10 20\r\n")
	line, err = r2.ReadString('\n')
	if err != nil || !strings.Contains(line, "Maximum Payload Violation") {
		t.Fatalf("HPUB over max: %q %v", line, err)
	}

	// At the cap still works end to end.
	sub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, _ := sub.Subscribe("ok")
	pub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	time.Sleep(100 * time.Millisecond)
	pub.Publish("ok", []byte("12345678"))
	if m := drainN(t, ch, 1)[0]; string(m.Payload) != "12345678" {
		t.Fatalf("at-cap payload %q", m.Payload)
	}
}

func TestAuthTokenEnforcement(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{AuthToken: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	// Wrong token: -ERR 'Authorization Violation' + close.
	c, r := rawSession(t, addr)
	fmt.Fprint(c, "CONNECT {\"auth_token\":\"wrong\"}\r\n")
	line, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line, "Authorization Violation") {
		t.Fatalf("wrong token: %q %v", line, err)
	}
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("connection should be closed after auth violation")
	}

	// No CONNECT at all: first op is refused the same way.
	c2, r2 := rawSession(t, addr)
	fmt.Fprint(c2, "PING\r\n")
	line, err = r2.ReadString('\n')
	if err != nil || !strings.Contains(line, "Authorization Violation") {
		t.Fatalf("op before CONNECT: %q %v", line, err)
	}

	// Client helper surfaces the failure at Dial time...
	if _, err := DialWithToken(addr, "wrong"); err == nil ||
		!strings.Contains(err.Error(), "Authorization Violation") {
		t.Fatalf("DialWithToken wrong: %v", err)
	}
	if _, err := Dial(addr); err == nil {
		t.Fatal("Dial without token should fail")
	}
	// ...and the right token works end to end.
	sub, err := DialWithToken(addr, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, _ := sub.Subscribe("secure")
	pub, err := DialWithToken(addr, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	time.Sleep(100 * time.Millisecond)
	pub.Publish("secure", []byte("ok"))
	if m := drainN(t, ch, 1)[0]; string(m.Payload) != "ok" {
		t.Fatalf("authed payload %q", m.Payload)
	}
}
