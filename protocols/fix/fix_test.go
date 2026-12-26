package fix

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

func TestEncodeParseChecksum(t *testing.T) {
	raw, err := Build("D", "CLIENT", "BROKER", 2,
		Field{11, "ORD1"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "100"}, Field{44, "150.25"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.HasPrefix(s, "8=FIX.4.4\x019=") || !strings.Contains(s, "35=D\x01") {
		t.Fatalf("wire = %q", s)
	}
	// Independently verify checksum field.
	idx := strings.LastIndex(s, "10=")
	want := fmt.Sprintf("10=%03d\x01", Checksum(raw[:idx]))
	if s[idx:] != want {
		t.Fatalf("checksum field %q, want %q", s[idx:], want)
	}
	m, err := Parse(raw)
	if err != nil || m.MsgType() != "D" || m.Get(55) != "AAPL" || m.Get(49) != "CLIENT" {
		t.Fatalf("Parse = %+v, %v", m, err)
	}
	// Corrupt a body byte: checksum must fail.
	bad := append([]byte(nil), raw...)
	bad[idx-2] ^= 0x01
	if _, err := Parse(bad); err == nil {
		t.Fatal("corrupt checksum accepted")
	}
	if _, err := Parse([]byte("garbage")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestFixSessionWire(t *testing.T) {
	var got *kernel.Interaction
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		got = in
		return &kernel.Reply{Status: 200, Metadata: map[string]string{"order_id": "EX-1"}}, nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	exchange := func(raw []byte) *Message {
		t.Helper()
		if _, err := c.Write(raw); err != nil {
			t.Fatal(err)
		}
		resp, err := readMessage(r)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Parse(resp)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	logon, _ := Build("A", "CLIENT", "BROKER", 1, Field{98, "0"}, Field{108, "30"})
	if m := exchange(logon); m.MsgType() != "A" || m.Get(49) != "BROKER" || m.Get(56) != "CLIENT" {
		t.Fatalf("logon ack = %+v", m.Fields)
	}
	order, _ := Build("D", "CLIENT", "BROKER", 2,
		Field{11, "ORD1"}, Field{55, "AAPL"}, Field{54, "1"}, Field{38, "100"})
	m := exchange(order)
	if m.MsgType() != "8" || m.Get(37) != "EX-1" || m.Get(39) != "0" || m.Get(11) != "ORD1" {
		t.Fatalf("execution report = %+v", m.Fields)
	}
	if got == nil || got.Operation != "document.submit" || got.Target != "AAPL" {
		t.Fatalf("handler interaction = %+v", got)
	}
	hb, _ := Build("0", "CLIENT", "BROKER", 3)
	if m := exchange(hb); m.MsgType() != "0" {
		t.Fatalf("heartbeat reply = %+v", m.Fields)
	}
	// Sequence gap (expected 4, send 9) -> session Reject 35=3.
	gap, _ := Build("0", "CLIENT", "BROKER", 9)
	if m := exchange(gap); m.MsgType() != "3" || m.Get(45) != "9" {
		t.Fatalf("gap reply = %+v", m.Fields)
	}
}
