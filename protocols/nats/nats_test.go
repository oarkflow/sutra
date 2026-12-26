package nats

import (
	"testing"
	"time"
)

func TestPubSubWildcard(t *testing.T) {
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
	ch, err := sub.Subscribe("sensors.*.temp")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	time.Sleep(50 * time.Millisecond)
	pub.Publish("sensors.kitchen.temp", []byte("21"))
	pub.Publish("sensors.kitchen.hum", []byte("40"))
	select {
	case m := <-ch:
		if m.Subject != "sensors.kitchen.temp" || string(m.Payload) != "21" {
			t.Fatalf("%+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	select {
	case m := <-ch:
		t.Fatalf("unexpected %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestSubjectMatch(t *testing.T) {
	if !SubjectMatch("a.>", "a.b.c") || SubjectMatch("a.>", "a") || !SubjectMatch("a.*", "a.b") || SubjectMatch("a.*", "a.b.c") {
		t.Fatal("wildcard semantics")
	}
}
