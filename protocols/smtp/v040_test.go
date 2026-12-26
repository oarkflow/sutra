package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// v0.4.0 raw-wire tests: DSN generation and REQUIRETLS.

type dsnCapture struct {
	mu   sync.Mutex
	dsns []*DSN
	meta map[string]string
}

func (c *dsnCapture) hook(d *DSN) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dsns = append(c.dsns, d)
}

func (c *dsnCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.dsns)
}

func (c *dsnCapture) handler(err error) kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		c.mu.Lock()
		c.meta = in.Metadata
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return kernel.OKReply(nil), nil
	})
}

func TestSMTPDSNSuccessAndFailure(t *testing.T) {
	cap := &dsnCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0", cap.handler(nil), Options{DSNHandler: cap.hook})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	// Success DSN: only the NOTIFY=SUCCESS recipient is reported,
	// RET=FULL embeds the message, ENVID/ORCPT are echoed.
	w.cmd("MAIL FROM: <sender@example.com> RET=FULL ENVID=env-42", "250")
	w.cmd("RCPT TO: <rcpt@example.com> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;orig+40example.com", "250")
	w.cmd("RCPT TO: <quiet@example.com> NOTIFY=NEVER", "250")
	w.cmd("DATA", "354")
	w.send("Subject: hello\r\n\r\nbody text\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("DATA -> %q", l)
	}
	if cap.count() != 1 {
		t.Fatalf("DSNs %d, want 1", cap.count())
	}
	d := cap.dsns[0]
	if d.Sender != "sender@example.com" || d.EnvelopeID != "env-42" || len(d.Recipients) != 1 {
		t.Fatalf("DSN %+v", d)
	}
	r := d.Recipients[0]
	if r.Address != "rcpt@example.com" || r.Action != "delivered" || r.Status != "2.0.0" {
		t.Fatalf("DSN recipient %+v", r)
	}
	msg := string(d.Message)
	for _, want := range []string{
		"multipart/report", "report-type=delivery-status",
		"Content-Type: message/delivery-status",
		"Reporting-MTA: dns; sutra.local",
		"Original-Envelope-Id: env-42",
		"Original-Recipient: rfc822;orig@example.com",
		"Final-Recipient: rfc822; rcpt@example.com",
		"Action: delivered", "Status: 2.0.0",
		"Content-Type: message/rfc822", "body text",
		"To: sender@example.com",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("DSN message missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "quiet@example.com") {
		t.Fatalf("NOTIFY=NEVER recipient in DSN:\n%s", msg)
	}
	// No NOTIFY + success: no DSN (default is failure-only).
	w.cmd("MAIL FROM: <sender@example.com>", "250")
	w.cmd("RCPT TO: <rcpt@example.com>", "250")
	w.cmd("DATA", "354")
	w.send("Subject: again\r\n\r\nx\r\n.\r\n")
	w.read()
	if cap.count() != 1 {
		t.Fatalf("DSNs after default-notify success %d, want 1", cap.count())
	}
	// Empty envelope sender: never a DSN (loop prevention).
	w.cmd("MAIL FROM: <>", "250")
	w.cmd("RCPT TO: <rcpt@example.com> NOTIFY=SUCCESS", "250")
	w.cmd("DATA", "354")
	w.send("Subject: bounce\r\n\r\nx\r\n.\r\n")
	w.read()
	if cap.count() != 1 {
		t.Fatalf("DSNs after <> sender %d, want 1", cap.count())
	}
	// BDAT LAST goes through the same DSN path as DATA.
	w.cmd("MAIL FROM: <sender@example.com>", "250")
	w.cmd("RCPT TO: <rcpt@example.com> NOTIFY=SUCCESS", "250")
	chunk := "Subject: chunked\r\n\r\nx\r\n"
	w.send("BDAT " + itoa(len(chunk)) + " LAST\r\n" + chunk)
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("BDAT LAST -> %q", l)
	}
	if cap.count() != 2 {
		t.Fatalf("DSNs after BDAT %d, want 2", cap.count())
	}
	w.cmd("QUIT", "221")
}

func TestSMTPDSNHandlerFailureAndHeadersOnly(t *testing.T) {
	cap := &dsnCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0",
		cap.handler(errors.New("mailbox full")), Options{DSNHandler: cap.hook})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	// Default NOTIFY (absent) still gets a failure DSN; RET=HDRS
	// embeds headers only, not the body.
	w.cmd("MAIL FROM: <sender@example.com> RET=HDRS", "250")
	w.cmd("RCPT TO: <rcpt@example.com>", "250")
	w.cmd("DATA", "354")
	w.send("Subject: secret subject\r\n\r\nsecret body\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "451") {
		t.Fatalf("DATA -> %q, want 451", l)
	}
	if cap.count() != 1 {
		t.Fatalf("DSNs %d, want 1", cap.count())
	}
	msg := string(cap.dsns[0].Message)
	for _, want := range []string{
		"Action: failed", "Status: 5.0.0", "Diagnostic-Code: smtp; 451 mailbox full",
		"Content-Type: text/rfc822-headers", "Subject: secret subject",
		"Delivery Status Notification (Failure)",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("failure DSN missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "secret body") {
		t.Fatalf("RET=HDRS leaked body:\n%s", msg)
	}
	// NOTIFY=SUCCESS only + failure: no DSN.
	w.cmd("MAIL FROM: <sender@example.com>", "250")
	w.cmd("RCPT TO: <rcpt@example.com> NOTIFY=SUCCESS", "250")
	w.cmd("DATA", "354")
	w.send("Subject: x\r\n\r\ny\r\n.\r\n")
	w.read()
	if cap.count() != 1 {
		t.Fatalf("DSNs after SUCCESS-only failure %d, want 1", cap.count())
	}
	w.cmd("QUIT", "221")
}

func TestSMTPDSNTooLargeAndBuildMessage(t *testing.T) {
	cap := &dsnCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{DSNHandler: cap.hook, MaxMessage: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	w.cmd("MAIL FROM: <sender@example.com>", "250")
	w.cmd("RCPT TO: <rcpt@example.com> NOTIFY=FAILURE", "250")
	w.cmd("DATA", "354")
	w.send("Subject: big\r\n\r\n" + strings.Repeat("x", 200) + "\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "552") {
		t.Fatalf("DATA too large -> %q", l)
	}
	if cap.count() != 1 || !strings.Contains(string(cap.dsns[0].Message), "552 Message too large") {
		t.Fatalf("too-large DSN %+v", cap.dsns)
	}
	w.cmd("QUIT", "221")

	// Exported builder for relay failures/delays the server cannot
	// see: defaults fill Action/Status.
	msg := string(BuildDSNMessage("relay.example", "sender@example.com", "",
		[]DSNRecipient{{Address: "rcpt@example.com", Action: "delayed", Diagnostic: "421 try later"}},
		[]byte("Subject: hi\r\n\r\nbody\r\n"), false))
	for _, want := range []string{"Action: delayed", "Status: 4.0.0",
		"Reporting-MTA: dns; relay.example", "Delivery Status Notification (Delay)"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("BuildDSNMessage missing %q:\n%s", want, msg)
		}
	}
}

func startTLSWire(t *testing.T, w *wire) {
	t.Helper()
	w.cmd("STARTTLS", "220")
	tc := tls.Client(w.c, &tls.Config{InsecureSkipVerify: true}) // test cert
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	w.c, w.r = tc, bufio.NewReader(tc)
}

func TestSMTPRequireTLS(t *testing.T) {
	cap := &dsnCapture{}
	ln, err := ServeWithOptions("127.0.0.1:0", cap.handler(nil),
		Options{TLSConfig: testCert(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	// Not advertised, and refused, on plaintext (RFC 8689).
	if caps := w.ehlo(); strings.Contains(caps, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS advertised pre-TLS:\n%s", caps)
	}
	w.cmd("MAIL FROM: <a@example.com> REQUIRETLS", "530")
	w.cmd("MAIL FROM: <a@example.com> REQUIRETLS=yes", "501")
	startTLSWire(t, w)
	if caps := w.ehlo(); !strings.Contains(caps, "REQUIRETLS") {
		t.Fatalf("REQUIRETLS not advertised post-TLS:\n%s", caps)
	}
	w.cmd("MAIL FROM: <a@example.com> REQUIRETLS", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	w.cmd("DATA", "354")
	w.send("Subject: tls\r\n\r\nsecret\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("DATA -> %q", l)
	}
	cap.mu.Lock()
	meta := cap.meta
	cap.mu.Unlock()
	if meta["smtp.requiretls"] != "true" {
		t.Fatalf("handler meta %v", meta)
	}
	w.cmd("QUIT", "221")
}

func TestSMTPRequireTLSNextHopUnavailable(t *testing.T) {
	// Static: next hop cannot do TLS at all.
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig: testCert(t), NextHopTLSUnavailable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	startTLSWire(t, w)
	w.ehlo()
	if l := w.cmd("MAIL FROM: <a@example.com> REQUIRETLS", "554"); !strings.Contains(l, "5.7.10") {
		t.Fatalf("REQUIRETLS next-hop reply %q", l)
	}
	// Without REQUIRETLS, mail still flows.
	w.cmd("MAIL FROM: <a@example.com>", "250")
	w.cmd("QUIT", "221")

	// Per-recipient next-hop policy, checked at RCPT TO.
	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig:          testCert(t),
		NextHopSupportsTLS: func(rcpt string) bool { return rcpt != "bad@example.com" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	w2 := dialWire(t, ln2.Addr().String())
	w2.read()
	w2.ehlo()
	startTLSWire(t, w2)
	w2.ehlo()
	w2.cmd("MAIL FROM: <a@example.com> REQUIRETLS", "250")
	if l := w2.cmd("RCPT TO: <bad@example.com>", "554"); !strings.Contains(l, "5.7.10") {
		t.Fatalf("RCPT next-hop reply %q", l)
	}
	w2.cmd("RCPT TO: <good@example.com>", "250")
	w2.cmd("QUIT", "221")
}
