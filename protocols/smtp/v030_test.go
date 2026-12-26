package smtp

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

type captured struct {
	mu   sync.Mutex
	args []string
	body []byte
	meta map[string]string
	n    int
}

func (c *captured) handler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.args = append([]string(nil), in.Args...)
		c.body = append([]byte(nil), in.Body...)
		c.meta = in.Metadata
		c.n++
		return kernel.OKReply(nil), nil
	})
}

func TestSMTPBDATChunkingBinary(t *testing.T) {
	cap := &captured{}
	ln, err := Serve("127.0.0.1:0", cap.handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	caps := w.ehlo()
	for _, want := range []string{"CHUNKING", "SMTPUTF8", "DSN", "BINARYMIME"} {
		if !strings.Contains(caps, want) {
			t.Fatalf("EHLO missing %s:\n%s", want, caps)
		}
	}
	// BDAT before RCPT: chunk drained, session stays in sync.
	w.send("BDAT 3\r\nabc")
	if l := w.read(); !strings.HasPrefix(l, "503") {
		t.Fatalf("BDAT before RCPT -> %q", l)
	}
	w.cmd("NOOP", "250")
	w.cmd("MAIL FROM: <a@example.com> BODY=BINARYMIME", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	chunk1 := []byte("Subject: bin\r\n\r\n\x00\xff\xfe binary \r\n.\r\n not terminator\r\n")
	chunk2 := []byte{0x00, 0x01, '.', '\r', '\n', 0xff}
	w.send("BDAT " + itoa(len(chunk1)) + "\r\n")
	w.c.Write(chunk1)
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("BDAT chunk1 -> %q", l)
	}
	// DATA/RCPT not allowed mid-BDAT.
	w.cmd("DATA", "503")
	w.cmd("RCPT TO: <c@example.com>", "503")
	w.send("BDAT " + itoa(len(chunk2)) + " LAST\r\n")
	w.c.Write(chunk2)
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("BDAT LAST -> %q", l)
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	want := append(append([]byte(nil), chunk1...), chunk2...)
	if !bytes.Equal(cap.body, want) {
		t.Fatalf("assembled body %q want %q", cap.body, want)
	}
	if cap.meta["smtp.body"] != "BINARYMIME" {
		t.Fatalf("meta %v", cap.meta)
	}
	w.cmd("QUIT", "221")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestSMTPBDATOversizeAndRSET(t *testing.T) {
	cap := &captured{}
	ln, err := ServeWithOptions("127.0.0.1:0", cap.handler(), Options{MaxMessage: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	w.cmd("MAIL FROM: <a@example.com>", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	w.send("BDAT 20\r\n" + strings.Repeat("x", 20))
	if l := w.read(); !strings.HasPrefix(l, "552") {
		t.Fatalf("oversize BDAT -> %q", l)
	}
	// Still in sync; final chunk also 552, transaction reset.
	w.send("BDAT 1 LAST\r\ny")
	if l := w.read(); !strings.HasPrefix(l, "552") {
		t.Fatalf("oversize BDAT LAST -> %q", l)
	}
	if cap.n != 0 {
		t.Fatalf("oversize message delivered %d times", cap.n)
	}
	// RSET abandons a partial BDAT assembly.
	w.cmd("MAIL FROM: <a@example.com>", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	w.send("BDAT 4\r\njunk")
	w.read()
	w.cmd("RSET", "250")
	w.cmd("MAIL FROM: <a@example.com>", "250")
	w.cmd("RCPT TO: <b@example.com>", "250")
	w.send("BDAT 2 LAST\r\nhi")
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("BDAT after RSET -> %q", l)
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if string(cap.body) != "hi" {
		t.Fatalf("body after RSET %q", cap.body)
	}
	w.cmd("QUIT", "221")
}

func TestSMTPSMTPUTF8AndDSN(t *testing.T) {
	cap := &captured{}
	ln, err := Serve("127.0.0.1:0", cap.handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.read()
	w.ehlo()
	// UTF-8 address without SMTPUTF8 parameter is refused.
	w.cmd("MAIL FROM: <उपयोगकर्ता@example.com>", "553")
	// Bad DSN values refused.
	w.cmd("MAIL FROM: <a@example.com> RET=SOMETIMES", "501")
	w.cmd("MAIL FROM: <a@example.com> SMTPUTF8=yes", "501")
	w.cmd("MAIL FROM: <उपयोगकर्ता@example.com> SMTPUTF8 RET=HDRS ENVID=abc+2B123", "250")
	w.cmd("RCPT TO: <b@example.com> NOTIFY=NEVER,SUCCESS", "501")
	w.cmd("RCPT TO: <b@example.com> NOTIFY=BOGUS", "501")
	w.cmd("RCPT TO: <प्राप्तकर्ता@example.com> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;orig+40example.com", "250")
	w.cmd("RCPT TO: <c@example.com> NOTIFY=NEVER", "250")
	w.cmd("DATA", "354")
	w.send("Subject: utf8\r\n\r\nhello\r\n.\r\n")
	if l := w.read(); !strings.HasPrefix(l, "250") {
		t.Fatalf("DATA -> %q", l)
	}
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.args[0] != "उपयोगकर्ता@example.com" || cap.args[1] != "प्राप्तकर्ता@example.com" {
		t.Fatalf("args %v", cap.args)
	}
	wantMeta := map[string]string{
		"smtp.smtputf8":      "true",
		"smtp.ret":           "HDRS",
		"smtp.envid":         "abc+123",
		"smtp.rcpt.1.notify": "SUCCESS,FAILURE",
		"smtp.rcpt.1.orcpt":  "rfc822;orig@example.com",
		"smtp.rcpt.2.notify": "NEVER",
	}
	for k, v := range wantMeta {
		if cap.meta[k] != v {
			t.Fatalf("meta[%s]=%q want %q (all %v)", k, cap.meta[k], v, cap.meta)
		}
	}
	w.cmd("QUIT", "221")
}
