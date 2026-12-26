package kernel

import (
	"bufio"
	"bytes"
	"errors"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

const sampleDef = `bcl { edition 2 strict true }
protocol http1 {
  version "1.1" tier "B" oracle "curl, browsers"
  bearer "tcp | tls" security "none | tls" framing "header_body"
  compliance { max_headers "64kb" unknown_fields "preserve" }
}
map request { wire "request" target "rpc.call" args "" }
map response { wire "response" target "rpc.reply" args "" }
`

func TestParseDefinition(t *testing.T) {
	d, err := ParseDefinition(sampleDef)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "http1" || d.Version != "1.1" || d.Bearer != "tcp | tls" ||
		d.Security != "none | tls" || d.Framing != "header_body" ||
		d.Tier != "B" || d.Oracle != "curl, browsers" || len(d.Maps) != 2 {
		t.Fatalf("parsed %+v", d)
	}
	if issues := d.Validate(); len(issues) != 0 {
		t.Fatalf("validate issues: %v", issues)
	}
	if _, err := ParseDefinition(""); err == nil {
		t.Fatal("empty definition must error")
	}
	if _, err := ParseDefinition("hello world"); err == nil {
		t.Fatal("definition without protocol block must error")
	}
}

func TestValidateAndCheck(t *testing.T) {
	issues := CheckDefinition("bcl { edition 2 strict true }\nprotocol bare { }\n")
	joined := strings.Join(issues, ";")
	for _, want := range []string{"version", "bearer", "framing", "missing map"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("issues %q missing %q", joined, want)
		}
	}
	if got := CheckDefinition(sampleDef); len(got) != 0 {
		t.Fatalf("clean definition flagged: %v", got)
	}
	if got := CheckDefinition(""); len(got) != 1 {
		t.Fatalf("empty check = %v", got)
	}
	bad := &Definition{Name: "x", Version: "1", Bearer: "tcp", Framing: "lines",
		Maps: []string{"request rpc.call"}}
	if issues := bad.Validate(); len(issues) != 1 {
		t.Fatalf("map without -> not flagged: %v", issues)
	}
}

func TestGenerateGoCompiles(t *testing.T) {
	d, _ := ParseDefinition(sampleDef)
	src := GenerateGo(d, "http1")
	if _, err := parser.ParseFile(token.NewFileSet(), "adapter.go", src, parser.AllErrors); err != nil {
		t.Fatalf("generated Go does not parse: %v\n%s", err, src)
	}
	for _, want := range []string{"package http1", "const Definition", "kernel.ErrNativeCore", "TODO"} {
		if !strings.Contains(src, want) {
			t.Fatalf("generated Go missing %q", want)
		}
	}
	// Raw text with backticks/quotes must still generate valid Go.
	d2 := &Definition{Name: "weird", Raw: "protocol weird { `tick` \"quote\" }"}
	src2 := GenerateGo(d2, "")
	if _, err := parser.ParseFile(token.NewFileSet(), "a.go", src2, parser.AllErrors); err != nil {
		t.Fatalf("generated Go with escapes does not parse: %v", err)
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.Register(&Definition{Name: "mqtt"})
	r.Register(&Definition{Name: "http1"})
	r.Register(nil)
	r.Register(&Definition{})
	if d, ok := r.Get("mqtt"); !ok || d.Name != "mqtt" {
		t.Fatal("Get mqtt failed")
	}
	if _, ok := r.Get("nope"); ok {
		t.Fatal("Get unknown succeeded")
	}
	list := r.List()
	if len(list) != 2 || list[0].Name != "http1" || list[1].Name != "mqtt" {
		t.Fatalf("List = %v", list)
	}
}

func TestStateMachine(t *testing.T) {
	sm := NewStateMachine("await_connect")
	sm.Add("await_connect", "CONNECT", "connected")
	sm.Add("connected", "PUBLISH", "connected")
	sm.Add("connected", "DISCONNECT", "closed")
	if _, err := sm.Fire("PUBLISH"); err == nil {
		t.Fatal("illegal transition accepted")
	}
	if sm.State() != "await_connect" {
		t.Fatal("illegal transition moved state")
	}
	if st, err := sm.Fire("CONNECT"); err != nil || st != "connected" {
		t.Fatalf("CONNECT -> %q, %v", st, err)
	}
	if _, err := sm.Fire("PUBLISH"); err != nil {
		t.Fatal(err)
	}
	if st, _ := sm.Fire("DISCONNECT"); st != "closed" {
		t.Fatalf("state = %q", st)
	}
}

func TestFraming(t *testing.T) {
	var buf bytes.Buffer
	for _, msg := range []string{"hello", "", strings.Repeat("x", 1000)} {
		if err := WriteLengthPrefixed(&buf, []byte(msg)); err != nil {
			t.Fatal(err)
		}
		got, err := ReadLengthPrefixed(&buf, 4096)
		if err != nil || string(got) != msg {
			t.Fatalf("round trip %q -> %q, %v", msg, got, err)
		}
	}
	// Oversize declared length rejected before allocation.
	var big bytes.Buffer
	_ = WriteLengthPrefixed(&big, make([]byte, 100))
	if _, err := ReadLengthPrefixed(&big, 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize err = %v", err)
	}
	// Truncated frame errors.
	if _, err := ReadLengthPrefixed(bytes.NewReader([]byte{0, 0, 0, 5, 'a'}), 100); err == nil {
		t.Fatal("truncated frame accepted")
	}

	r := bufio.NewReader(strings.NewReader("PING\r\nsecond\n" + strings.Repeat("y", 100) + "\n"))
	if line, err := ReadLine(r, 1024); err != nil || line != "PING" {
		t.Fatalf("line1 = %q, %v", line, err)
	}
	if line, err := ReadLine(r, 1024); err != nil || line != "second" {
		t.Fatalf("line2 = %q, %v", line, err)
	}
	if _, err := ReadLine(r, 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("long line err = %v", err)
	}
	// Long line spanning the bufio buffer.
	long := strings.Repeat("z", 10000) + "\n"
	r2 := bufio.NewReaderSize(strings.NewReader(long), 64)
	if line, err := ReadLine(r2, 20000); err != nil || len(line) != 10000 {
		t.Fatalf("buffered long line len=%d err=%v", len(line), err)
	}
}

func TestKVStore(t *testing.T) {
	kv := NewKVStore()
	kv.Set("b", []byte("2"))
	kv.Set("a", []byte("1"))
	if v, ok := kv.Get("a"); !ok || string(v) != "1" {
		t.Fatal("Get a failed")
	}
	v, _ := kv.Get("a")
	v[0] = 'X' // mutating the copy must not affect the store
	if v2, _ := kv.Get("a"); string(v2) != "1" {
		t.Fatal("store aliased returned slice")
	}
	if keys := kv.Keys(); len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("Keys = %v", keys)
	}
	if !kv.Del("a") || kv.Del("a") {
		t.Fatal("Del semantics wrong")
	}
	if _, ok := kv.Get("a"); ok {
		t.Fatal("deleted key still present")
	}
}

func TestTopicMatch(t *testing.T) {
	cases := []struct {
		pattern, topic string
		want           bool
	}{
		{"a/b", "a/b", true},
		{"a/b", "a/c", false},
		{"a/+", "a/b", true},
		{"a/+", "a/b/c", false},
		{"a/+", "a", false},
		{"+/+", "a/b", true},
		{"a/#", "a", true},
		{"a/#", "a/b/c", true},
		{"#", "anything/at/all", true},
		{"a/#/c", "a/b/c", false}, // # not final: invalid filter, no match
		{"sensors/+/temp", "sensors/kitchen/temp", true},
		{"sensors/+/temp", "sensors/kitchen/hum", false},
	}
	for _, c := range cases {
		if got := TopicMatch(c.pattern, c.topic); got != c.want {
			t.Errorf("TopicMatch(%q, %q) = %v, want %v", c.pattern, c.topic, got, c.want)
		}
	}
}

func TestBroker(t *testing.T) {
	b := NewBroker()
	ch1, unsub1 := b.Subscribe("sensors/+/temp")
	ch2, _ := b.Subscribe("sensors/#")
	ch3, _ := b.Subscribe("other/#")
	if n := b.Publish("sensors/kitchen/temp", []byte("21.5")); n != 2 {
		t.Fatalf("delivered = %d, want 2", n)
	}
	if got := string(<-ch1); got != "21.5" {
		t.Fatalf("ch1 = %q", got)
	}
	if got := string(<-ch2); got != "21.5" {
		t.Fatalf("ch2 = %q", got)
	}
	select {
	case msg := <-ch3:
		t.Fatalf("non-matching subscriber got %q", msg)
	default:
	}
	unsub1()
	unsub1() // idempotent
	if n := b.Publish("sensors/kitchen/temp", []byte("22")); n != 1 {
		t.Fatalf("after unsub delivered = %d, want 1", n)
	}
}

func TestFuzzBytes(t *testing.T) {
	// A parser that never panics.
	panics := FuzzBytes([]byte("protocol x { version \"1\" }"), 500, func(b []byte) error {
		_, err := ParseDefinition(string(b))
		return err
	})
	if panics != 0 {
		t.Fatalf("ParseDefinition panicked %d times", panics)
	}
	// A panicking fn is counted, not propagated.
	panics = FuzzBytes([]byte("seed"), 50, func(b []byte) error { panic("boom") })
	if panics != 50 {
		t.Fatalf("panics = %d, want 50", panics)
	}
	if FuzzBytes(nil, 0, nil) != 0 {
		t.Fatal("degenerate fuzz must be 0")
	}
}

func BenchmarkParseDefinition(b *testing.B) {
	for i := 0; i < b.N; i++ {
		d, err := ParseDefinition(sampleDef)
		if err != nil || d.Name != "http1" {
			b.Fatal(err)
		}
	}
}

func BenchmarkTopicMatch(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if !TopicMatch("sensors/+/temp", "sensors/kitchen/temp") {
			b.Fatal("no match")
		}
	}
}

func BenchmarkKVStore(b *testing.B) {
	kv := NewKVStore()
	kv.Set("key", []byte("value"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		kv.Set("key", []byte("value"))
		if _, ok := kv.Get("key"); !ok {
			b.Fatal("missing")
		}
	}
}

func BenchmarkBrokerPublish(b *testing.B) {
	br := NewBroker()
	ch, _ := br.Subscribe("sensors/#")
	go func() {
		for range ch {
		}
	}()
	for i := 0; i < b.N; i++ {
		br.Publish("sensors/kitchen/temp", []byte("21.5"))
	}
}
