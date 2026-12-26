package kernel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestASTGrammar(t *testing.T) {
	d, err := ParseDefinition(`
bcl { edition 2 strict true }
protocol acme {
  version "1.0" tier "A" oracle "test"
  bearer "tcp" security "none" framing "lines"
  reliability "delivery=at_most_once" recipe "line_commands"
  compliance { max_line 4096 unknown_fields "reject" }
}
map command { wire "COMMAND" target "rpc.call" args "verb" }
option max_line { type "bytes" default 4096 }
message command {
  field verb { wire "token" }
  field count { wire "u16be" constraint "in 1..125" }
  field payload { wire "bytes" constraint "[length-2]" }
  field tags { wire "string" repeated true }
  field note { wire "string" optional true }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "COMMAND" to "connected" args "" action "reply OK" },
  { from "any" event "QUIT" to "closed" args "" action "" },
] }
errors { entries [{ name "malformed" wire "501 syntax" }] }
`)
	if err != nil {
		t.Fatal(err)
	}
	if d.Recipe != "line_commands" || d.AST == nil {
		t.Fatalf("recipe/AST missing: %+v", d)
	}
	if len(d.AST.Messages) != 1 || len(d.AST.Messages[0].Fields) != 5 {
		t.Fatalf("messages: %+v", d.AST.Messages)
	}
	f := d.AST.Messages[0].Fields
	if f[1].Type != "u16be" || f[1].Constraint != "in 1..125" {
		t.Errorf("constraint field: %+v", f[1])
	}
	if f[2].Type != "bytes" || !strings.Contains(f[2].Constraint, "[length-2]") {
		t.Errorf("bytes field: %+v", f[2])
	}
	if !f[3].Repeated || !f[4].Optional {
		t.Errorf("wrappers: %+v %+v", f[3], f[4])
	}
	if len(d.AST.Session.Transitions) != 2 || d.AST.Session.Transitions[0].Action != "reply OK" {
		t.Errorf("transitions: %+v", d.AST.Session.Transitions)
	}
	if len(d.AST.Errors) != 1 || d.AST.Compliance["max_line"] != "4096" {
		t.Errorf("errors/compliance: %+v %v", d.AST.Errors, d.AST.Compliance)
	}
	if len(d.AST.Knobs) < 2 {
		t.Errorf("knobs: %+v", d.AST.Knobs)
	}
	if issues := d.ValidateFull(); len(issues) != 0 {
		t.Errorf("ValidateFull: %v", issues)
	}
	steps, err := Simulate(d, []string{"COMMAND", "BOGUS", "QUIT"})
	if err != nil || len(steps) != 3 || steps[1].Err == nil || steps[2].To != "closed" {
		t.Errorf("simulate: %+v %v", steps, err)
	}
	if panics, _ := FuzzDefinition(d.Raw, 200); panics != 0 {
		t.Errorf("fuzz panics: %d", panics)
	}
}

func TestRecipesRenderValid(t *testing.T) {
	recipes := Recipes()
	if len(recipes) != 16 {
		t.Fatalf("recipes = %d, want 16", len(recipes))
	}
	for _, r := range recipes {
		text, err := r.Render("acme_proto")
		if err != nil {
			t.Fatalf("%s render: %v", r.Name, err)
		}
		d, err := ParseDefinition(text)
		if err != nil {
			t.Fatalf("%s parse: %v", r.Name, err)
		}
		if issues := d.ValidateFull(); len(issues) != 0 {
			t.Errorf("%s ValidateFull: %v", r.Name, issues)
		}
	}
	if _, err := recipes[0].Render("bad-name!"); err == nil {
		t.Error("invalid protocol name accepted")
	}
}

// TestGeneratedAdaptersWork compiles generated adapters for the three
// generatable shapes in a temp module and runs echo round-trips.
func TestGeneratedAdaptersWork(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	_, thisFile, _, _ := runtime.Caller(0)
	root := filepath.Dir(filepath.Dir(thisFile)) // module root
	cases := []struct{ recipe, client string }{
		{"line_commands", `
	c, _ := net.Dial("tcp", ln.Addr().String())
	fmt.Fprintf(c, "COMMAND hello world\n")
	line, _ := bufio.NewReader(c).ReadString('\n')
	fmt.Print("line:", line)`},
		{"length_prefixed_rpc", `
	c, _ := net.Dial("tcp", ln.Addr().String())
	_ = kernel.WriteLengthPrefixed(c, []byte("REQUEST hello"))
	frame, _ := kernel.ReadLengthPrefixed(c, 0)
	fmt.Printf("frame:%s\n", frame)`},
		{"tlv_datagram", `
	c, _ := net.Dial("tcp", ln.Addr().String())
	c.Write([]byte{7, 0, 5, 'h', 'e', 'l', 'l', 'o'})
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	fmt.Printf("tlv:%d:%s\n", buf[0], buf[3:n])`},
	}
	for _, tc := range cases {
		t.Run(tc.recipe, func(t *testing.T) {
			r, ok := GetRecipe(tc.recipe)
			if !ok || !r.Generatable {
				t.Fatalf("recipe %s missing/not generatable", tc.recipe)
			}
			text, err := r.Render("acme")
			if err != nil {
				t.Fatal(err)
			}
			d, err := ParseDefinition(text)
			if err != nil {
				t.Fatal(err)
			}
			src := GenerateGo(d, "adapter")
			if strings.Contains(src, "ErrNativeCore") {
				t.Fatalf("generated adapter is a stub:\n%s", src)
			}
			dir := t.TempDir()
			os.MkdirAll(filepath.Join(dir, "adapter"), 0o755)
			os.WriteFile(filepath.Join(dir, "adapter", "adapter.go"), []byte(src), 0o644)
			os.WriteFile(filepath.Join(dir, "go.mod"), []byte(
				"module example.com/gen\n\ngo 1.24\n\nrequire github.com/oarkflow/sutra v0.0.0\n\nreplace github.com/oarkflow/sutra => "+root+"\n"), 0o644)
			main := `package main

import (
	"bufio"
	"context"
	"fmt"
	"net"

	"example.com/gen/adapter"
	"github.com/oarkflow/sutra/kernel"
)

func main() {
	var _ *bufio.Reader
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.OKReply(in.Body), nil
	})
	ln, err := adapter.Serve("127.0.0.1:0", h)
	if err != nil { panic(err) }
	defer ln.Close()
` + tc.client + `
}
`
			os.WriteFile(filepath.Join(dir, "main.go"), []byte(main), 0o644)
			cmd := exec.Command("go", "run", ".")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("generated adapter run: %v\n%s\n--- src ---\n%s", err, out, src)
			}
			if !strings.Contains(string(out), "hello") {
				t.Fatalf("echo round-trip missing hello: %s", out)
			}
			t.Logf("output: %s", strings.TrimSpace(string(out)))
		})
	}
}

func TestPersistentStores(t *testing.T) {
	dir := t.TempDir()
	kvPath := filepath.Join(dir, "kv.log")
	kv, err := OpenKVStore(kvPath)
	if err != nil {
		t.Fatal(err)
	}
	kv.Set("a", []byte("1"))
	kv.Set("b", []byte("2"))
	kv.Del("a")
	if err := kv.Err(); err != nil {
		t.Fatal(err)
	}
	if err := kv.Compact(); err != nil {
		t.Fatal(err)
	}
	kv.Set("c", []byte("3"))
	if err := kv.Close(); err != nil {
		t.Fatal(err)
	}
	kv2, err := OpenKVStore(kvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer kv2.Close()
	if _, ok := kv2.Get("a"); ok {
		t.Error("deleted key replayed")
	}
	if v, _ := kv2.Get("b"); string(v) != "2" {
		t.Errorf("b = %q", v)
	}
	if v, _ := kv2.Get("c"); string(v) != "3" {
		t.Errorf("c = %q", v)
	}

	brokerPath := filepath.Join(dir, "broker.log")
	b, err := OpenBroker(brokerPath)
	if err != nil {
		t.Fatal(err)
	}
	b.Publish("sensors/temp", []byte("24"))
	b.Publish("sensors/hum", []byte("40"))
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	b2, err := OpenBroker(brokerPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if hist := b2.History("sensors/+"); len(hist) != 2 {
		t.Fatalf("history = %d", len(hist))
	}
	ch, unsub := b2.Subscribe("sensors/temp")
	defer unsub()
	select {
	case msg := <-ch:
		if string(msg) != "24" {
			t.Errorf("replayed %q", msg)
		}
	default:
		t.Error("no retained replay on subscribe")
	}
}

func TestMetricsAndTracing(t *testing.T) {
	m := NewMetrics()
	traced := 0
	h := Instrument(HandlerFunc(func(ctx context.Context, in *Interaction) (*Reply, error) {
		if in.Operation == "boom" {
			return nil, errors.New("boom")
		}
		return TextReply("ok"), nil
	}), m, TracerFunc(func(ctx context.Context, in *Interaction) (context.Context, func(error)) {
		return ctx, func(error) { traced++ }
	}))
	h.Handle(context.Background(), &Interaction{Protocol: "mqtt", Operation: "pubsub.publish", Body: []byte("x")})
	h.Handle(context.Background(), &Interaction{Protocol: "mqtt", Operation: "boom"})
	snap := m.Snapshot()["mqtt"]
	if snap.Interactions != 2 || snap.Errors != 1 || snap.BytesIn != 1 || traced != 2 {
		t.Fatalf("stats %+v traced %d", snap, traced)
	}
	if got := m.Protocols(); len(got) != 1 || got[0] != "mqtt" {
		t.Fatalf("protocols %v", got)
	}
}
