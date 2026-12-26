package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewProtocolScaffoldRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := runCLI("new", "protocol", "acme", "--recipe", "line_commands", "--dir", dir)
	if code != 0 {
		t.Fatalf("new code %d out %s", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "acme.bcl"))
	if err != nil || !strings.Contains(string(raw), "protocol acme") {
		t.Fatalf("scaffold: %v %s", err, raw)
	}
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Fatal("README not scaffolded")
	}
	// Second run must refuse and leave files untouched.
	code, _, errOut := runCLI("new", "protocol", "acme", "--recipe", "line_commands", "--dir", dir)
	if code == 0 || !strings.Contains(errOut, "refusing to overwrite") {
		t.Fatalf("overwrite not refused: code %d err %q", code, errOut)
	}
	raw2, _ := os.ReadFile(filepath.Join(dir, "acme.bcl"))
	if string(raw) != string(raw2) {
		t.Fatal("existing file modified")
	}
	if code, _, _ := runCLI("new", "protocol", "x", "--recipe", "nope", "--dir", dir); code != 2 {
		t.Fatalf("bad recipe code %d", code)
	}
	if code, out, _ := runCLI("recipes"); code != 0 || !strings.Contains(out, "line_commands") ||
		!strings.Contains(out, "document_message") {
		t.Fatalf("recipes: %d %s", code, out)
	}
}

func TestSimulateAndFuzzAndExplainKnobs(t *testing.T) {
	code, out, _ := runCLI("simulate", "mqtt")
	if code != 0 || !strings.Contains(out, "simulate mqtt:") {
		t.Fatalf("simulate mqtt: %d %s", code, out)
	}
	code, out, _ = runCLI("simulate", "mqtt", "PUBLISH", "CLOSE")
	if code != 0 || !strings.Contains(out, "--PUBLISH-->") {
		t.Fatalf("simulate events: %d %s", code, out)
	}
	if code, _, _ := runCLI("simulate", "mqtt", "BOGUS_EVENT"); code != 1 {
		t.Fatalf("illegal event code %d, want 1", code)
	}
	code, out, _ = runCLI("fuzz", "mqtt", "200")
	if code != 0 || !strings.Contains(out, "0 panics") {
		t.Fatalf("fuzz: %d %s", code, out)
	}
	code, out, _ = runCLI("explain", "mqtt")
	if code != 0 || !strings.Contains(out, "knobs") || !strings.Contains(out, "max_packet") ||
		!strings.Contains(out, "messages:") {
		t.Fatalf("explain knobs: %d %s", code, out)
	}
}
