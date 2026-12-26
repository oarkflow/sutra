package sip

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func inviteReq(aor string) *Message {
	m := &Message{Method: "INVITE", URI: aor, Version: "SIP/2.0",
		Headers: map[string][]string{}, Body: []byte("v=0\r\n")}
	m.SetHeader("Via", "SIP/2.0/UDP 192.0.2.99;branch=z9hG4bK-orig")
	m.SetHeader("From", "<sip:caller@example.test>;tag=ctag")
	m.SetHeader("To", "<"+aor+">")
	m.SetHeader("Call-ID", "fork-call-1")
	m.SetHeader("CSeq", "1 INVITE")
	m.SetHeader("Max-Forwards", "70")
	m.SetHeader("Contact", "<sip:caller@192.0.2.99>")
	return m
}

func forkRegistrar() *Registrar {
	reg := &Registrar{}
	aor := "sip:alice@example.test"
	reg.HandleRegister(registerReq(aor,
		"<sip:alice@192.0.2.1>;q=0.5, <sip:alice@192.0.2.2>;q=1.0", 1, "3600"))
	return reg
}

func TestForkParallelFirst200WinsCancelsOthers(t *testing.T) {
	reg := forkRegistrar()
	var mu sync.Mutex
	var cancels []*Message
	transport := func(ctx context.Context, req *Message, cancel <-chan struct{}) (*Message, error) {
		if req.URI == "sip:alice@192.0.2.2" {
			// Highest q answers immediately.
			return BuildResponse(req, 200, nil, ""), nil
		}
		<-cancel // loser waits until cancelled
		return BuildResponse(req, 487, nil, ""), nil
	}
	f := &Forker{Registrar: reg, Transport: transport, Mode: ForkParallel,
		OnCancel: func(c *Message) { mu.Lock(); cancels = append(cancels, c); mu.Unlock() }}
	res := f.ForkInvite(context.Background(), inviteReq("sip:alice@example.test"), "")
	if res.Winner == nil || res.WinnerContact != "sip:alice@192.0.2.2" {
		t.Fatalf("winner %+v", res)
	}
	if len(res.Branches) != 2 {
		t.Fatalf("branches %d", len(res.Branches))
	}
	var cancelled int
	for _, br := range res.Branches {
		if br.Cancelled {
			cancelled++
			if br.Contact != "sip:alice@192.0.2.1" || br.Response.StatusCode != 487 {
				t.Fatalf("cancelled branch %+v", br)
			}
		}
		// Each branch got its own Via branch and decremented MF.
		if !strings.Contains(br.Request.Header("Via"), "branch=z9hG4bK-fork-") {
			t.Fatalf("branch via %q", br.Request.Header("Via"))
		}
		if br.Request.Header("Max-Forwards") != "69" {
			t.Fatalf("max-forwards %q", br.Request.Header("Max-Forwards"))
		}
	}
	if cancelled != 1 || len(cancels) != 1 {
		t.Fatalf("cancelled=%d onCancel=%d", cancelled, len(cancels))
	}
	c := cancels[0]
	if c.Method != "CANCEL" || c.URI != "sip:alice@192.0.2.1" ||
		c.Header("CSeq") != "1 CANCEL" || c.Header("Call-ID") != "fork-call-1" {
		t.Fatalf("cancel %+v", c)
	}
}

func TestForkSequentialQOrderAndBestFailure(t *testing.T) {
	reg := forkRegistrar()
	var order []string
	transport := func(ctx context.Context, req *Message, cancel <-chan struct{}) (*Message, error) {
		order = append(order, req.URI)
		if req.URI == "sip:alice@192.0.2.2" {
			return BuildResponse(req, 486, nil, ""), nil // busy, try next
		}
		return BuildResponse(req, 200, nil, ""), nil
	}
	f := &Forker{Registrar: reg, Transport: transport, Mode: ForkSequential}
	res := f.ForkInvite(context.Background(), inviteReq("sip:alice@example.test"), "")
	if res.WinnerContact != "sip:alice@192.0.2.1" {
		t.Fatalf("winner %q", res.WinnerContact)
	}
	if len(order) != 2 || order[0] != "sip:alice@192.0.2.2" {
		t.Fatalf("order %v (want highest q first)", order)
	}

	// All fail: 6xx stops sequential forking and is relayed.
	order = nil
	transport = func(ctx context.Context, req *Message, cancel <-chan struct{}) (*Message, error) {
		order = append(order, req.URI)
		return BuildResponse(req, 603, nil, ""), nil
	}
	f.Transport = transport
	res = f.ForkInvite(context.Background(), inviteReq("sip:alice@example.test"), "")
	if res.Winner != nil || res.Best == nil || res.Best.StatusCode != 603 ||
		len(order) != 1 {
		t.Fatalf("6xx: best=%+v tried=%v", res.Best, order)
	}

	// Unknown AOR: 404, no branches. Max-Forwards 0: 483.
	res = f.ForkInvite(context.Background(), inviteReq("sip:nobody@example.test"), "")
	if res.Best == nil || res.Best.StatusCode != 404 || len(res.Branches) != 0 {
		t.Fatalf("404 case %+v", res)
	}
	inv := inviteReq("sip:alice@example.test")
	inv.SetHeader("Max-Forwards", "0")
	res = f.ForkInvite(context.Background(), inv, "")
	if res.Best == nil || res.Best.StatusCode != 483 {
		t.Fatalf("483 case %+v", res.Best)
	}
}

func TestOutboundAndGRUURegister(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	flows := &FlowTable{Clock: func() time.Time { return now }}
	reg := &Registrar{Clock: func() time.Time { return now },
		PathURI: "sip:edge.example.test", FlowSecret: []byte("test-secret"),
		Flows: flows}
	aor := "sip:alice@example.test"
	inst := "<urn:uuid:12345678-1234-1234-1234-123456789abc>"
	req := registerReq(aor, "<sip:alice@192.0.2.1>;+sip.instance=\""+inst+"\";reg-id=1", 1, "3600")
	req.SetHeader("Supported", "outbound, gruu, path")
	resp := reg.HandleRegister(req)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header("Require") != "outbound" {
		t.Fatalf("Require %q", resp.Header("Require"))
	}
	if !strings.Contains(resp.Header("Path"), "flow-token=") {
		t.Fatalf("Path %q", resp.Header("Path"))
	}
	contact := resp.Headers["Contact"][0]
	for _, want := range []string{"pub-gruu=", "temp-gruu=", "reg-id=1", "+sip.instance="} {
		if !strings.Contains(contact, want) {
			t.Fatalf("contact %q missing %q", contact, want)
		}
	}
	bindings := reg.Lookup(aor)
	if len(bindings) != 1 || bindings[0].InstanceID != inst ||
		bindings[0].PublicGRUU == "" || bindings[0].TempGRUU == "" ||
		bindings[0].FlowToken == "" {
		t.Fatalf("binding %+v", bindings)
	}
	b := bindings[0]
	if !IsGRUU(b.PublicGRUU) || !IsGRUU(b.TempGRUU) {
		t.Fatalf("gruu shape pub=%q temp=%q", b.PublicGRUU, b.TempGRUU)
	}
	// Both GRUUs route to the instance contact.
	for _, gruu := range []string{b.PublicGRUU, b.TempGRUU} {
		if uri, ok := reg.ResolveGRUU(gruu); !ok || uri != "sip:alice@192.0.2.1" {
			t.Fatalf("ResolveGRUU(%q) = %q %v", gruu, uri, ok)
		}
	}
	if got := reg.LookupInstance(aor, inst); len(got) != 1 {
		t.Fatalf("LookupInstance %v", got)
	}
	// Flow token verifies; forged token does not.
	id, contactURI, ok := ParseFlowToken([]byte("test-secret"), b.FlowToken)
	if !ok || id != inst || contactURI != "sip:alice@192.0.2.1" {
		t.Fatalf("flow token %q %q %v", id, contactURI, ok)
	}
	if _, _, ok := ParseFlowToken([]byte("wrong"), b.FlowToken); ok {
		t.Fatal("forged flow token accepted")
	}
	// Flow table recorded it and expires by keepalive timeout.
	if flow, ok := flows.Lookup(inst); !ok || flow.Contact != "sip:alice@192.0.2.1" {
		t.Fatalf("flow %+v %v", flow, ok)
	}
	now = now.Add(121 * time.Second)
	if _, ok := flows.Lookup(inst); ok {
		t.Fatal("flow should have expired")
	}
	// Refresh keeps the same temp GRUU.
	req2 := registerReq(aor, "<sip:alice@192.0.2.1>;+sip.instance=\""+inst+"\";reg-id=1", 2, "3600")
	req2.SetHeader("Supported", "outbound, gruu")
	reg.HandleRegister(req2)
	if got := reg.Lookup(aor)[0].TempGRUU; got != b.TempGRUU {
		t.Fatalf("temp GRUU changed on refresh: %q -> %q", b.TempGRUU, got)
	}
}

func TestKeepalivePayloads(t *testing.T) {
	if got := string(KeepalivePayload("tcp")); got != "\r\n\r\n" {
		t.Fatalf("tcp keepalive %q", got)
	}
	if !IsKeepaliveResponse("tls", []byte("\r\n")) {
		t.Fatal("CRLF response not recognized")
	}
	var id [12]byte
	copy(id[:], "txn-id-12345")
	pkt := KeepalivePayloadWithID("udp", id)
	if len(pkt) != 20 || pkt[0] != 0 || pkt[1] != 1 {
		t.Fatalf("stun keepalive %x", pkt)
	}
	// Binding success response: type 0x0101.
	resp := append([]byte(nil), pkt...)
	resp[0], resp[1] = 0x01, 0x01
	if !IsKeepaliveResponse("udp", resp) {
		t.Fatal("STUN success response not recognized")
	}
	if IsKeepaliveResponse("udp", pkt) {
		t.Fatal("STUN request mistaken for response")
	}
}
