package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDoctorHumanAndJSON(t *testing.T) {
	code, out, _ := runCLI("doctor")
	// Exit 0 unless catalog invalid; either way the report must render.
	if code != 0 && code != 1 {
		t.Fatalf("doctor code %d out %s", code, out)
	}
	for _, want := range []string{
		"sutra doctor", "environment", "go", "os/arch", "udp loopback",
		"catalog", "definitions", "protocol packages",
		"oracle tools", "redis-cli", "mosquitto_pub", "aws", "psql",
		"mysql", "mongosh", "kcat", "grpcurl", "wg", "curl", "dig",
		"openssl", "ssh", "sftp",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}

	code, out, _ = runCLI("doctor", "--json")
	var rep doctorReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor --json does not parse: %v\n%s", err, out)
	}
	if rep.GoVersion == "" || rep.OS == "" || rep.Arch == "" {
		t.Fatalf("doctor json env incomplete: %+v", rep)
	}
	if rep.Catalog.Definitions == 0 ||
		rep.Catalog.Valid+rep.Catalog.Invalid != rep.Catalog.Definitions {
		t.Fatalf("doctor json catalog inconsistent: %+v", rep.Catalog)
	}
	if rep.UDPLoopback != "ok" && rep.UDPLoopback != "blocked" {
		t.Fatalf("udp_loopback = %q, want ok|blocked", rep.UDPLoopback)
	}
	if len(rep.OracleTools) != len(oracleTools) || rep.OracleToolsTotal != len(oracleTools) {
		t.Fatalf("oracle tools = %d/%d, want %d", len(rep.OracleTools), rep.OracleToolsTotal, len(oracleTools))
	}
	for _, tool := range rep.OracleTools {
		if tool.Name == "curl" && tool.Present && !strings.Contains(tool.Detail, "http3:") {
			t.Fatalf("curl present but no http3 detail: %+v", tool)
		}
	}
	// Exit code must agree with catalog validity.
	want := 0
	if !rep.CatalogValid {
		want = 1
	}
	if code != want {
		t.Fatalf("doctor --json code %d, want %d (catalog_valid=%v)", code, want, rep.CatalogValid)
	}

	if code, out, _ := runCLI("doctor", "--help"); code != 0 || !strings.Contains(out, "usage: sutra doctor") {
		t.Fatalf("doctor --help code %d out %q", code, out)
	}
	if code, _, _ := runCLI("doctor", "--nope"); code != 2 {
		t.Fatalf("doctor bad flag code %d, want 2", code)
	}
}

func TestDoctorHelpers(t *testing.T) {
	if !curlHasHTTP3("curl 8.0\nFeatures: HTTP3 HTTP2 SSL") {
		t.Fatal("curlHasHTTP3 missed HTTP3 feature")
	}
	if curlHasHTTP3("curl 8.0\nFeatures: HTTP2 SSL") {
		t.Fatal("curlHasHTTP3 false positive")
	}
	if got := extractVersionLine("mosquitto_pub is a client.\n\nmosquitto_pub version 2.0.18 running\n"); !strings.Contains(got, "2.0.18") {
		t.Fatalf("extractVersionLine = %q", got)
	}
	if status, _ := probeUDPLoopback(); status != "ok" && status != "blocked" {
		t.Fatalf("probeUDPLoopback = %q", status)
	}
}

func TestBenchSmallBudget(t *testing.T) {
	start := time.Now()
	code, out, _ := runCLI("bench", "--budget", "60ms")
	if code != 0 {
		t.Fatalf("bench code %d out %s", code, out)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("bench 60ms budget took %s", elapsed)
	}
	for _, want := range []string{
		"sutra bench", "ns/op", "definition_parse", "topic_match",
		"kv_set_get", "broker_publish_1sub", "adapter_dispatch_map_handler",
		"generate_go_adapter",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("bench output missing %q:\n%s", want, out)
		}
	}

	code, out, _ = runCLI("bench", "--budget=60ms", "--json")
	if code != 0 {
		t.Fatalf("bench --json code %d out %s", code, out)
	}
	var rep benchReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("bench --json does not parse: %v\n%s", err, out)
	}
	if len(rep.Results) < 5 {
		t.Fatalf("bench results = %d, want >= 5", len(rep.Results))
	}
	for _, r := range rep.Results {
		if r.Ops <= 0 || r.NsPerOp <= 0 {
			t.Fatalf("bench result degenerate: %+v", r)
		}
	}

	if code, out, _ := runCLI("bench", "--help"); code != 0 || !strings.Contains(out, "usage: sutra bench") {
		t.Fatalf("bench --help code %d out %q", code, out)
	}
	for _, args := range [][]string{
		{"bench", "--budget", "0s"},
		{"bench", "--budget", "banana"},
		{"bench", "--budget"},
		{"bench", "--nope"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Fatalf("%v code %d, want 2", args, code)
		}
	}
}

func TestDoctorBenchInHelp(t *testing.T) {
	code, out, _ := runCLI("help")
	if code != 0 || !strings.Contains(out, "sutra doctor") || !strings.Contains(out, "sutra bench") {
		t.Fatalf("help missing doctor/bench: code %d\n%s", code, out)
	}
	if code, _, _ := runCLI("doctorx"); code != 2 {
		t.Fatalf("unknown command code %d, want 2", code)
	}
}
