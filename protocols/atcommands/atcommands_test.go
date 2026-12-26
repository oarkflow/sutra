package atcommands

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestClassifyLine(t *testing.T) {
	cases := map[string]LineKind{
		"":                LineEmpty,
		"OK":              LineOK,
		"ERROR":           LineError,
		"+CME ERROR: 10":  LineError,
		"+CMS ERROR: 302": LineError,
		"NO CARRIER":      LineError,
		"+CSQ: 20,0":      LineInfo,
		"RING":            LineOther,
		"AT+CSQ":          LineOther,
	}
	for line, want := range cases {
		if got := ClassifyLine(line); got != want {
			t.Errorf("ClassifyLine(%q) = %d, want %d", line, got, want)
		}
	}
}

func dialClient(t *testing.T, ln net.Listener) *Client {
	t.Helper()
	c, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func TestServeDefaultsAndClient(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := dialClient(t, ln)

	resp, err := c.SendCommand("AT")
	if err != nil || !resp.OK {
		t.Fatalf("AT: %+v %v", resp, err)
	}
	resp, err = c.SendCommand("AT+CSQ")
	if err != nil || !resp.OK || resp.Info("+CSQ:") != "+CSQ: 20,0" {
		t.Fatalf("AT+CSQ: %+v %v", resp, err)
	}
	resp, err = c.SendCommand("HELLO")
	if err != nil || resp.OK || resp.Final != "ERROR" {
		t.Fatalf("HELLO: %+v %v", resp, err)
	}
}

func TestServeWithHandler(t *testing.T) {
	var gotTarget string
	var gotArgs []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotTarget, gotArgs = in.Target, in.Args
		if in.Operation != "device.command" || in.Protocol != "atcommands" {
			t.Errorf("interaction %+v", in)
		}
		return kernel.TextReply("+CREG: 0,1"), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := dialClient(t, ln)

	resp, err := c.SendCommand("AT+CREG?")
	if err != nil || !resp.OK || resp.Info("+CREG:") != "+CREG: 0,1" {
		t.Fatalf("resp %+v %v", resp, err)
	}
	if gotTarget != "+CREG" || len(gotArgs) != 1 || gotArgs[0] != "?" {
		t.Errorf("target %q args %v", gotTarget, gotArgs)
	}
}

func TestUnsolicitedDuringCommandAndIdle(t *testing.T) {
	// Raw fake modem: echoes, sends an unsolicited +CREG before the
	// +CSQ reply, then after OK sends RING while idle.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		conn.Read(buf) // AT+CSQ
		conn.Write([]byte("AT+CSQ\r\n+CREG: 1\r\n+CSQ: 17,0\r\nOK\r\n"))
		conn.Write([]byte("\r\nRING\r\n"))
		time.Sleep(100 * time.Millisecond)
	}()

	c := dialClient(t, ln)
	var events []string
	c.UnsolicitedPrefixes = []string{"+CREG:", "RING"}
	c.OnUnsolicited = func(line string) { events = append(events, line) }

	resp, err := c.SendCommand("AT+CSQ")
	if err != nil || !resp.OK {
		t.Fatalf("resp %+v %v", resp, err)
	}
	if resp.Info("+CSQ:") != "+CSQ: 17,0" || resp.Info("+CREG:") != "" {
		t.Errorf("lines %v", resp.Lines)
	}
	if len(events) != 1 || events[0] != "+CREG: 1" {
		t.Errorf("events %v", events)
	}
	ev, err := c.ReadEvent()
	if err != nil || ev != "RING" {
		t.Fatalf("ReadEvent %q %v", ev, err)
	}
}
