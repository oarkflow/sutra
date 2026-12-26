package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestHelpVersionNoSideEffects(t *testing.T) {
	for _, args := range [][]string{{}, {"help"}, {"--help"}, {"-h"}} {
		code, out, _ := runCLI(args...)
		if code != 0 || !strings.Contains(out, "Usage:") {
			t.Fatalf("%v -> code %d out %q", args, code, out)
		}
	}
	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, out, _ := runCLI(args...)
		if code != 0 || !strings.Contains(out, "sutra v") {
			t.Fatalf("%v -> code %d out %q", args, code, out)
		}
	}
}

func TestUnknownCommandExits2(t *testing.T) {
	if code, _, _ := runCLI("frobnicate"); code != 2 {
		t.Fatalf("unknown command code = %d, want 2", code)
	}
	if code, _, _ := runCLI("explain"); code != 2 {
		t.Fatalf("explain without arg code = %d, want 2", code)
	}
	if code, _, _ := runCLI("explain", "no_such_protocol"); code != 2 {
		t.Fatalf("explain unknown code = %d, want 2", code)
	}
	if code, _, _ := runCLI("serve", "carrier_pigeon", "127.0.0.1:0"); code != 2 {
		t.Fatalf("serve unknown code = %d, want 2", code)
	}
}

func TestListExplainCheckCompile(t *testing.T) {
	code, out, _ := runCLI("list")
	if code != 0 || !strings.Contains(out, "mqtt") || !strings.Contains(out, "http1") {
		t.Fatalf("list code=%d out=%.200q", code, out)
	}
	code, out, _ = runCLI("explain", "mqtt")
	if code != 0 || !strings.Contains(out, "protocol mqtt") {
		t.Fatalf("explain code=%d out=%.200q", code, out)
	}

	dir := t.TempDir()
	good := filepath.Join(dir, "acme.bcl")
	def := "bcl { edition 2 strict true }\n" +
		"protocol acme { version \"1\" tier \"A\" oracle \"acme clients\" bearer \"tcp\" security \"none\" framing \"lines\" }\n" +
		"map ping { wire \"ping\" target \"rpc.ping\" args \"\" }\n"
	if err := os.WriteFile(good, []byte(def), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("check", good); code != 0 || !strings.Contains(out, "ok") {
		t.Fatalf("check good code=%d out=%q", code, out)
	}
	code, out, _ = runCLI("compile", good)
	if code != 0 || !strings.Contains(out, "package acme") {
		t.Fatalf("compile code=%d out=%.200q", code, out)
	}
	// compile must not create/overwrite files.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("compile left %d files, want 1", len(entries))
	}

	bad := filepath.Join(dir, "bad.bcl")
	if err := os.WriteFile(bad, []byte("bcl { edition 2 strict true }\nprotocol bare { }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("check", bad); code != 1 || !strings.Contains(out, "bearer") {
		t.Fatalf("check bad code=%d out=%q", code, out)
	}
	if code, _, _ := runCLI("check", filepath.Join(dir, "missing.bcl")); code != 1 {
		t.Fatalf("check missing code=%d, want 1", code)
	}
	// Garbage is a BCL syntax error with diagnostic code + position.
	garbage := filepath.Join(dir, "garbage.bcl")
	if err := os.WriteFile(garbage, []byte("bcl { edition 2 strict true }\nprotocol x { version \"1\" garbage !!! }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI("check", garbage); code != 1 ||
		!strings.Contains(out, "BCL") || !strings.Contains(out, ":2:") {
		t.Fatalf("check garbage code=%d out=%q", code, out)
	}
}

func TestDemoHandler(t *testing.T) {
	h := demoHandler()
	ctx := context.Background()
	call := func(op, target string, body string) (*kernel.Reply, error) {
		return h.Handle(ctx, &kernel.Interaction{
			Protocol: "test", Operation: op, Target: target, Body: []byte(body),
		})
	}
	if _, err := call("kv.put", "k", "v"); err != nil {
		t.Fatal(err)
	}
	r, err := call("kv.get", "k", "")
	if err != nil || string(r.Body) != "v" {
		t.Fatalf("kv.get = %q, %v", r.Body, err)
	}
	if _, err := call("kv.get", "missing", ""); err == nil {
		t.Fatal("kv.get missing must error")
	}
	r, err = call("pubsub.publish", "sensors/temp", "21.5")
	if err != nil || !strings.Contains(string(r.Body), "delivered") {
		t.Fatalf("publish = %q, %v", r.Body, err)
	}
	r, err = call("rpc.call", "/echo", "hello")
	if err != nil || string(r.Body) != "hello" {
		t.Fatalf("echo = %q, %v", r.Body, err)
	}
}
