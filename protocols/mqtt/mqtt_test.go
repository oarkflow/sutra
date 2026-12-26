package mqtt

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func recv(t *testing.T, ch <-chan Message) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for message")
		return Message{}
	}
}

func TestPubSubWildcardRetainedWill(t *testing.T) {
	var mu sync.Mutex
	var handled []string
	ln, err := Serve("127.0.0.1:0", kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		mu.Lock()
		handled = append(handled, in.Target)
		mu.Unlock()
		return kernel.OKReply(nil), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	pub, err := Dial(addr, "pub")
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close()
	// retained before subscriber exists
	if err := pub.Publish("sensors/temp", []byte("21"), 1, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	sub, err := Dial(addr, "sub")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ch, err := sub.Subscribe("sensors/#")
	if err != nil {
		t.Fatal(err)
	}
	if m := recv(t, ch); m.Topic != "sensors/temp" || string(m.Payload) != "21" {
		t.Fatalf("retained %+v", m)
	}
	pub.Publish("sensors/hum", []byte("40"), 0, false)
	if m := recv(t, ch); m.Topic != "sensors/hum" {
		t.Fatalf("%+v", m)
	}
	// will on ungraceful disconnect
	willClient, err := DialWill(addr, "w", "sensors/status", []byte("offline"))
	if err != nil {
		t.Fatal(err)
	}
	willClient.Kill()
	if m := recv(t, ch); m.Topic != "sensors/status" || string(m.Payload) != "offline" {
		t.Fatalf("will %+v", m)
	}
	mu.Lock()
	n := len(handled)
	mu.Unlock()
	if n == 0 {
		t.Fatal("handler not called")
	}
}

func TestTopicMatch(t *testing.T) {
	cases := []struct {
		f, topic string
		want     bool
	}{
		{"a/b", "a/b", true}, {"a/+", "a/b", true}, {"a/+", "a/b/c", false},
		{"a/#", "a/b/c", true}, {"a/#", "a", true}, {"#", "x/y", true},
		{"a/b", "a/c", false},
	}
	for _, c := range cases {
		if got := TopicMatch(c.f, c.topic); got != c.want {
			t.Errorf("TopicMatch(%q,%q)=%v want %v", c.f, c.topic, got, c.want)
		}
	}
}
