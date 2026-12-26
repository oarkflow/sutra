package hl7

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

const adt = "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20261225225300||ADT^A01|MSG123|P|2.5\r" +
	"PID|1||12345^^^HOSP^MR||DOE^JOHN||19800101|M\r"

func TestParseAndACK(t *testing.T) {
	m, err := Parse(adt)
	if err != nil {
		t.Fatal(err)
	}
	if m.Get("MSH", 1) != "|" || m.Get("MSH", 3) != "SENDAPP" || m.MessageType() != "ADT^A01" ||
		m.ControlID() != "MSG123" || m.Get("PID", 3) != "12345^^^HOSP^MR" || m.Get("PID", 5) != "DOE^JOHN" {
		t.Fatalf("parsed fields wrong: MSH-3=%q type=%q PID-3=%q", m.Get("MSH", 3), m.MessageType(), m.Get("PID", 3))
	}
	ack := BuildACK(m, "AA", "")
	if !strings.Contains(ack, "MSA|AA|MSG123") || !strings.Contains(ack, "MSH|^~\\&|RECVAPP|RECVFAC|SENDAPP|SENDFAC|") {
		t.Fatalf("ack = %q", ack)
	}
	if _, err := Parse("PID|1\r"); err == nil {
		t.Fatal("message without MSH accepted")
	}
	if _, err := Parse(""); err == nil {
		t.Fatal("empty message accepted")
	}
}

func TestMLLPServerWire(t *testing.T) {
	var got *kernel.Interaction
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		got = in
		if in.Metadata["control_id"] == "FAIL1" {
			return nil, errors.New("downstream down")
		}
		return kernel.OKReply(nil), nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ack, err := Send(ln.Addr().String(), adt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ack, "MSA|AA|MSG123") {
		t.Fatalf("ack = %q", ack)
	}
	if got == nil || got.Operation != "document.submit" || got.Target != "ADT^A01" {
		t.Fatalf("handler interaction = %+v", got)
	}

	fail := strings.Replace(adt, "MSG123", "FAIL1", 1)
	ack, err = Send(ln.Addr().String(), fail)
	if err != nil || !strings.Contains(ack, "MSA|AE|FAIL1") {
		t.Fatalf("AE ack = %q, %v", ack, err)
	}

	// Malformed payload still gets an AE, connection handled.
	ack, err = Send(ln.Addr().String(), "not hl7 at all")
	if err != nil || !strings.Contains(ack, "MSA|AE") {
		t.Fatalf("malformed ack = %q, %v", ack, err)
	}
}
