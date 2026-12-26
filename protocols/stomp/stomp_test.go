package stomp

import (
	"testing"
	"time"
)

func TestSendSubscribe(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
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
	ch, err := sub.Subscribe("/queue/jobs")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	time.Sleep(50 * time.Millisecond)
	// body containing NUL via content-length
	if err := pub.Send("/queue/jobs", []byte("a\x00b")); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-ch:
		if m.Destination != "/queue/jobs" || string(m.Body) != "a\x00b" {
			t.Fatalf("%+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}
