package webrtc

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type msgSink struct {
	mu   sync.Mutex
	msgs []sinkMsg
	ch   chan sinkMsg
}
type sinkMsg struct {
	stream uint16
	ppid   uint32
	data   []byte
}

func newSink() *msgSink { return &msgSink{ch: make(chan sinkMsg, 256)} }

func (s *msgSink) onMessage(stream uint16, ppid uint32, data []byte) {
	m := sinkMsg{stream, ppid, append([]byte(nil), data...)}
	s.mu.Lock()
	s.msgs = append(s.msgs, m)
	s.mu.Unlock()
	s.ch <- m
}

func (s *msgSink) next(t *testing.T) sinkMsg {
	t.Helper()
	select {
	case m := <-s.ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SCTP message")
		return sinkMsg{}
	}
}

func sctpPair(t *testing.T, dropA, dropB func([]byte) bool) (*Association, *Association, *msgSink, *msgSink) {
	t.Helper()
	connA, connB, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	if dropA != nil {
		connA.SetDropFilter(dropA)
	}
	if dropB != nil {
		connB.SetDropFilter(dropB)
	}
	sinkA, sinkB := newSink(), newSink()
	cfgA := SCTPConfig{OnMessage: sinkA.onMessage, RTO: 100 * time.Millisecond,
		HandshakeTimeout: 5 * time.Second}
	cfgB := SCTPConfig{OnMessage: sinkB.onMessage, RTO: 100 * time.Millisecond,
		HandshakeTimeout: 5 * time.Second}
	type res struct {
		a   *Association
		err error
	}
	serverCh := make(chan res, 1)
	go func() {
		a, err := AcceptSCTP(&MemDatagramTransport{Conn: connB}, cfgB)
		serverCh <- res{a, err}
	}()
	client, err := DialSCTP(&MemDatagramTransport{Conn: connA}, cfgA)
	if err != nil {
		t.Fatalf("DialSCTP: %v", err)
	}
	sr := <-serverCh
	if sr.err != nil {
		t.Fatalf("AcceptSCTP: %v", sr.err)
	}
	t.Cleanup(func() { client.Close(); sr.a.Close() })
	return client, sr.a, sinkA, sinkB
}

func TestSCTPHandshakeAndData(t *testing.T) {
	client, server, sinkA, sinkB := sctpPair(t, nil, nil)
	if !client.Established() || !server.Established() {
		t.Fatal("not established")
	}
	if err := client.Send(0, PPIDString, []byte("hello"), false); err != nil {
		t.Fatal(err)
	}
	m := sinkB.next(t)
	if string(m.data) != "hello" || m.stream != 0 || m.ppid != PPIDString {
		t.Fatalf("got %+v", m)
	}
	if err := server.Send(1, PPIDBinary, []byte{1, 2, 3}, false); err != nil {
		t.Fatal(err)
	}
	m = sinkA.next(t)
	if !bytes.Equal(m.data, []byte{1, 2, 3}) || m.stream != 1 {
		t.Fatalf("got %+v", m)
	}
}

func TestSCTPFragmentationOrdered(t *testing.T) {
	client, _, _, sinkB := sctpPair(t, nil, nil)
	big := bytes.Repeat([]byte("abcdefgh"), 5000) // 40KB, many fragments
	if err := client.Send(2, PPIDBinary, big, false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := client.Send(2, PPIDString, []byte(fmt.Sprintf("msg-%02d", i)), false); err != nil {
			t.Fatal(err)
		}
	}
	m := sinkB.next(t)
	if !bytes.Equal(m.data, big) {
		t.Fatalf("fragmented message corrupted: %d bytes", len(m.data))
	}
	for i := 0; i < 20; i++ {
		m := sinkB.next(t)
		if want := fmt.Sprintf("msg-%02d", i); string(m.data) != want {
			t.Fatalf("ordered delivery: got %q want %q", m.data, want)
		}
	}
}

func TestSCTPRetransmission(t *testing.T) {
	// Drop the first DATA packet carrying "lost-once", once.
	var mu sync.Mutex
	dropped := false
	drop := func(p []byte) bool {
		if !bytes.Contains(p, []byte("lost-once")) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if dropped {
			return false
		}
		dropped = true
		return true
	}
	client, _, _, sinkB := sctpPair(t, drop, nil)
	if err := client.Send(0, PPIDString, []byte("lost-once"), false); err != nil {
		t.Fatal(err)
	}
	if err := client.Send(0, PPIDString, []byte("after"), false); err != nil {
		t.Fatal(err)
	}
	// Ordered: "after" (higher SSN) must wait for retransmitted first.
	if m := sinkB.next(t); string(m.data) != "lost-once" {
		t.Fatalf("got %q", m.data)
	}
	if m := sinkB.next(t); string(m.data) != "after" {
		t.Fatalf("got %q", m.data)
	}
}

func TestSCTPUnorderedOvertakes(t *testing.T) {
	// Drop first ordered message once; unordered must arrive first.
	var mu sync.Mutex
	dropped := false
	drop := func(p []byte) bool {
		if !bytes.Contains(p, []byte("ordered-first")) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if dropped {
			return false
		}
		dropped = true
		return true
	}
	client, _, _, sinkB := sctpPair(t, drop, nil)
	_ = client.Send(0, PPIDString, []byte("ordered-first"), false)
	_ = client.Send(0, PPIDString, []byte("unordered"), true)
	if m := sinkB.next(t); string(m.data) != "unordered" {
		t.Fatalf("unordered did not overtake: got %q", m.data)
	}
	if m := sinkB.next(t); string(m.data) != "ordered-first" {
		t.Fatalf("got %q", m.data)
	}
}

func TestSCTPStreamReset(t *testing.T) {
	client, server, _, sinkB := sctpPair(t, nil, nil)
	resetCh := make(chan uint16, 1)
	server.cfg.OnStreamReset = func(s uint16) { resetCh <- s }
	_ = client.Send(4, PPIDString, []byte("before"), false)
	if m := sinkB.next(t); string(m.data) != "before" {
		t.Fatalf("got %q", m.data)
	}
	if err := client.ResetStream(4); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-resetCh:
		if s != 4 {
			t.Fatalf("reset stream %d", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no stream reset callback")
	}
	// SSN restarts at 0; message must still be delivered in order.
	_ = client.Send(4, PPIDString, []byte("after-reset"), false)
	if m := sinkB.next(t); string(m.data) != "after-reset" {
		t.Fatalf("got %q", m.data)
	}
}

func TestSCTPOversizeRejected(t *testing.T) {
	client, _, _, _ := sctpPair(t, nil, nil)
	err := client.Send(0, PPIDBinary, make([]byte, client.cfg.MaxMessageSize+1), false)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err %v", err)
	}
}
