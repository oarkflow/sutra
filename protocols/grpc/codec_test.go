package grpc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestFrameSizeLimits(t *testing.T) {
	if _, err := EncodeFrameChecked(make([]byte, 11), false, 10); !errors.Is(err, kernel.ErrTooLarge) {
		t.Fatalf("encode over limit: %v", err)
	}
	frame, err := EncodeFrameChecked([]byte("0123456789"), false, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecodeFrameLimit(bytes.NewReader(frame), 9); !errors.Is(err, kernel.ErrTooLarge) {
		t.Fatalf("decode over limit: %v", err)
	}
	msg, comp, err := DecodeFrameLimit(bytes.NewReader(frame), 10)
	if err != nil || comp || string(msg) != "0123456789" {
		t.Fatalf("decode at limit: %q %v %v", msg, comp, err)
	}
	// max <= 0 falls back to the package default; Options carries a limit.
	if _, err := EncodeFrameChecked([]byte("x"), false, 0); err != nil {
		t.Fatal(err)
	}
	o := Options{MaxMessageBytes: 4}
	if _, err := o.EncodeFrame([]byte("12345"), false); !errors.Is(err, kernel.ErrTooLarge) {
		t.Fatalf("options encode: %v", err)
	}
	if _, _, err := o.DecodeFrame(bytes.NewReader(EncodeFrame([]byte("12345"), false))); !errors.Is(err, kernel.ErrTooLarge) {
		t.Fatalf("options decode: %v", err)
	}
}

func TestGzipFrameRoundTrip(t *testing.T) {
	payload := []byte(strings.Repeat("hello grpc ", 100))
	frame, err := EncodeGzipFrame(payload)
	if err != nil {
		t.Fatal(err)
	}
	if frame[0] != 1 {
		t.Fatalf("compressed flag not set: %d", frame[0])
	}
	if len(frame) >= len(payload) {
		t.Fatalf("frame not actually compressed: %d >= %d", len(frame), len(payload))
	}
	got, err := DecodeGzipFrame(bytes.NewReader(frame))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round trip: %v %q", err, got)
	}
	// Plain frames pass through DecodeGzipFrame unchanged.
	got, err = DecodeGzipFrame(bytes.NewReader(EncodeFrame([]byte("plain"), false)))
	if err != nil || string(got) != "plain" {
		t.Fatalf("plain passthrough: %q %v", got, err)
	}
	// Decompressed-size cap defeats expansion bombs.
	if _, err := DecodeGzipFrameLimit(bytes.NewReader(frame), 100); !errors.Is(err, kernel.ErrTooLarge) {
		t.Fatalf("decompressed over limit: %v", err)
	}
	// Flag set but body is not gzip: malformed, not a panic.
	if _, err := DecodeGzipFrame(bytes.NewReader(EncodeFrame([]byte("not gzip"), true))); !errors.Is(err, kernel.ErrMalformed) {
		t.Fatalf("bad gzip: %v", err)
	}
	comp, err := CompressMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecompressMessage(comp, 0)
	if err != nil || !bytes.Equal(back, payload) {
		t.Fatalf("compress helpers: %v", err)
	}
}

func TestTimeoutParseFormat(t *testing.T) {
	cases := map[string]time.Duration{
		"1H": time.Hour, "2M": 2 * time.Minute, "90S": 90 * time.Second,
		"1500m": 1500 * time.Millisecond, "250u": 250 * time.Microsecond,
		"999n": 999 * time.Nanosecond, "0S": 0,
	}
	for s, want := range cases {
		got, err := ParseTimeout(s)
		if err != nil || got != want {
			t.Fatalf("ParseTimeout(%q) = %v, %v; want %v", s, got, err, want)
		}
	}
	for _, bad := range []string{"", "S", "10", "10X", "-5S", "1.5S", "123456789S", "5s"} {
		if _, err := ParseTimeout(bad); err == nil {
			t.Fatalf("ParseTimeout(%q) should fail", bad)
		}
	}
	// Huge values saturate instead of overflowing.
	if d, err := ParseTimeout("99999999H"); err != nil || d <= 0 {
		t.Fatalf("saturate: %v %v", d, err)
	}
	format := map[time.Duration]string{
		0: "0n", -time.Second: "0n", time.Hour: "1H", 2 * time.Minute: "2M",
		90 * time.Second: "90S", 1500 * time.Millisecond: "1500m",
		100 * time.Millisecond: "100m", 250 * time.Microsecond: "250u",
		999 * time.Nanosecond: "999n",
	}
	for d, want := range format {
		if got := FormatTimeout(d); got != want {
			t.Fatalf("FormatTimeout(%v) = %q, want %q", d, got, want)
		}
	}
	// Round trip never shortens the deadline, even when rounding up.
	for _, d := range []time.Duration{123456789 * time.Nanosecond, 99999999*time.Second + time.Nanosecond, 3*time.Second + 7*time.Millisecond} {
		back, err := ParseTimeout(FormatTimeout(d))
		if err != nil || back < d {
			t.Fatalf("round trip %v -> %q -> %v (%v)", d, FormatTimeout(d), back, err)
		}
	}
	md := EncodeTimeoutMetadata(5 * time.Second)
	d, ok, err := ParseTimeoutMetadata(md)
	if err != nil || !ok || d != 5*time.Second {
		t.Fatalf("metadata: %v %v %v", d, ok, err)
	}
	if _, ok, err := ParseTimeoutMetadata(map[string]string{}); ok || err != nil {
		t.Fatalf("absent metadata: %v %v", ok, err)
	}
}

func TestRegistryListServices(t *testing.T) {
	r := NewRegistry()
	if err := r.RegisterService("pkg.Beta", "Get", "List", "Get"); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterService("pkg.Alpha", "Ping"); err != nil {
		t.Fatal(err)
	}
	if err := r.RegisterService(""); err == nil {
		t.Fatal("empty service name should fail")
	}
	if err := r.RegisterService("pkg.Bad", "has space"); err == nil {
		t.Fatal("bad method name should fail")
	}
	services := r.ListServices()
	if len(services) != 2 || services[0].Name != "pkg.Alpha" || services[1].Name != "pkg.Beta" {
		t.Fatalf("sorted list: %+v", services)
	}
	if len(services[1].Methods) != 2 { // duplicate deduplicated
		t.Fatalf("methods: %v", services[1].Methods)
	}
	services[1].Methods[0] = "mutated"
	if svc, ok := r.LookupService("pkg.Beta"); !ok || svc.Methods[0] == "mutated" {
		t.Fatalf("registry mutated through copy: %+v %v", svc, ok)
	}
	names, err := DecodeServiceList(r.EncodeListServices())
	if err != nil || len(names) != 2 || names[0] != "pkg.Alpha" || names[1] != "pkg.Beta" {
		t.Fatalf("encoded list: %v %v", names, err)
	}
	if _, err := DecodeServiceList([]byte{0, 0, 0, 5, 'x'}); err == nil {
		t.Fatal("truncated list should fail")
	}
	if names, err := DecodeServiceList(nil); err != nil || len(names) != 0 {
		t.Fatalf("empty list: %v %v", names, err)
	}
}
