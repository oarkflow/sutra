package webrtc

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fastAgentCfg(controlling bool) ICEAgentConfig {
	return ICEAgentConfig{
		Controlling:     controlling,
		CheckInterval:   50 * time.Millisecond,
		CheckAttempts:   20,
		ConsentInterval: -1, // off unless the test enables it
	}
}

// twoAgents wires two agents over a mem pair and exchanges
// credentials + host candidates (the SDP step, minus SDP).
func twoAgents(t *testing.T, cfgA, cfgB ICEAgentConfig) (*ICEAgent, *ICEAgent) {
	t.Helper()
	connA, connB, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewICEAgent(connA, cfgA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewICEAgent(connB, cfgB)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	candsA, err := a.Gather(ctx)
	if err != nil {
		t.Fatal(err)
	}
	candsB, err := b.Gather(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(candsA) != 1 || candsA[0].Type != "host" || candsA[0].Address != "10.0.0.1" {
		t.Fatalf("A candidates %+v", candsA)
	}
	a.SetRemoteCredentials(b.LocalCredentials())
	b.SetRemoteCredentials(a.LocalCredentials())
	for _, c := range candsB {
		if err := a.AddRemoteCandidate(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range candsA {
		if err := b.AddRemoteCandidate(c); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func waitAgent(t *testing.T, a *ICEAgent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.WaitConnected(ctx); err != nil {
		t.Fatalf("agent state %s pairs %v: %v", a.State(), a.Pairs(), err)
	}
}

func TestICEAgentRegularNomination(t *testing.T) {
	a, b := twoAgents(t, fastAgentCfg(true), fastAgentCfg(false))
	waitAgent(t, a)
	waitAgent(t, b)
	if a.SelectedPair() == nil || b.SelectedPair() == nil {
		t.Fatal("no selected pair")
	}
	if a.State() != ICEStateConnected || b.State() != ICEStateConnected {
		t.Fatalf("states %s %s", a.State(), b.State())
	}
	// Media demux: RTP-shaped datagram A -> B media queue.
	if err := a.Send([]byte{0x80, 0x60, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	_ = b.MediaConn().SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := b.MediaConn().ReadFrom(buf)
	if err != nil || n != 12 {
		t.Fatalf("media demux n=%d err=%v", n, err)
	}
	// DTLS-shaped datagram B -> A dtls queue.
	if err := b.Send([]byte{22, 0xfe, 0xfd, 0, 0}); err != nil {
		t.Fatal(err)
	}
	_ = a.DTLSConn().SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = a.DTLSConn().ReadFrom(buf)
	if err != nil || n != 5 {
		t.Fatalf("dtls demux n=%d err=%v", n, err)
	}
}

func TestICEAgentAggressiveNomination(t *testing.T) {
	cfgA := fastAgentCfg(true)
	cfgA.Nomination = NominationAggressive
	a, b := twoAgents(t, cfgA, fastAgentCfg(false))
	waitAgent(t, a)
	waitAgent(t, b)
}

func TestICEAgentRoleConflict(t *testing.T) {
	// Both controlling: 487 handling must resolve to one each.
	a, b := twoAgents(t, fastAgentCfg(true), fastAgentCfg(true))
	waitAgent(t, a)
	waitAgent(t, b)
	if a.Controlling() == b.Controlling() {
		t.Fatalf("both controlling=%v after conflict resolution", a.Controlling())
	}
}

func TestICEAgentTrickleLateCandidate(t *testing.T) {
	connA, connB, err := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := NewICEAgent(connA, fastAgentCfg(true))
	b, _ := NewICEAgent(connB, fastAgentCfg(false))
	defer a.Close()
	defer b.Close()
	ctx := context.Background()
	_, _ = a.Gather(ctx)
	candsB, _ := b.Gather(ctx)
	a.SetRemoteCredentials(b.LocalCredentials())
	b.SetRemoteCredentials(a.LocalCredentials())
	// No remote candidates yet: no pairs, no selection.
	time.Sleep(150 * time.Millisecond)
	if a.SelectedPair() != nil || len(a.Pairs()) != 0 {
		t.Fatal("A formed pairs before trickle candidate arrived")
	}
	// Trickle B's candidate to A only; B learns A as peer-reflexive
	// from A's connectivity check.
	for _, c := range candsB {
		_ = a.AddRemoteCandidate(c)
	}
	waitAgent(t, a)
	waitAgent(t, b)
	foundPrflx := false
	for _, p := range b.Pairs() {
		if p.Remote.Type == "prflx" {
			foundPrflx = true
		}
	}
	if !foundPrflx {
		t.Fatalf("B did not learn prflx candidate: %v", b.Pairs())
	}
}

func TestICEAgentSrflxGather(t *testing.T) {
	// Fake STUN server on one mem conn; agent on the other.
	agentConn, serverConn, err := NewMemPacketConnPair("192.168.1.10:5000", "203.0.113.1:3478")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := ParseMessage(buf[:n])
			if err != nil || req.Type != BindingRequest {
				continue
			}
			// Observed address differs from host (NAT).
			resp := BuildBindingSuccess(req, net.ParseIP("198.51.100.7"), 62000, "")
			_, _ = serverConn.WriteTo(resp, from)
		}
	}()
	defer serverConn.Close()
	stunAddr, _ := ParseMemAddr("203.0.113.1:3478")
	cfg := fastAgentCfg(true)
	cfg.STUNServer = stunAddr
	a, err := NewICEAgent(agentConn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	cands, err := a.Gather(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var srflx *Candidate
	for _, c := range cands {
		if c.Type == "srflx" {
			srflx = c
		}
	}
	if srflx == nil {
		t.Fatalf("no srflx candidate in %+v", cands)
	}
	if srflx.Address != "198.51.100.7" || srflx.Port != 62000 ||
		srflx.RelatedAddress != "192.168.1.10" {
		t.Fatalf("srflx %+v", srflx)
	}
	if srflx.Priority != ComputePriority("srflx", 65535, 1) {
		t.Fatalf("srflx priority %d", srflx.Priority)
	}
}

func TestICEAgentConsentExpiry(t *testing.T) {
	cfgA := fastAgentCfg(true)
	cfgA.ConsentInterval = 50 * time.Millisecond
	cfgA.ConsentTimeout = 200 * time.Millisecond
	var expired atomic.Int32
	cfgA.OnConsentExpired = func() { expired.Add(1) }
	a, b := twoAgents(t, cfgA, fastAgentCfg(false))
	waitAgent(t, a)
	waitAgent(t, b)
	// Kill the peer: consent must expire.
	b.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if expired.Load() > 0 && a.State() == ICEStateDisconnected {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("consent never expired: expired=%d state=%s", expired.Load(), a.State())
}

func TestICEAgentBadCredentialsFail(t *testing.T) {
	connA, connB, _ := NewMemPacketConnPair("10.0.0.1:5000", "10.0.0.2:5000")
	cfgA := fastAgentCfg(true)
	cfgA.CheckAttempts = 3
	a, _ := NewICEAgent(connA, cfgA)
	b, _ := NewICEAgent(connB, fastAgentCfg(false))
	defer a.Close()
	defer b.Close()
	ctx := context.Background()
	candsA, _ := a.Gather(ctx)
	candsB, _ := b.Gather(ctx)
	// A has wrong password for B: checks must not authenticate.
	a.SetRemoteCredentials(Credentials{Ufrag: b.LocalCredentials().Ufrag, Pwd: "wrong-password-wrong-pass"})
	b.SetRemoteCredentials(a.LocalCredentials())
	for _, c := range candsB {
		_ = a.AddRemoteCandidate(c)
	}
	for _, c := range candsA {
		_ = b.AddRemoteCandidate(c)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.State() == ICEStateFailed {
			if strings.Contains(a.State(), "connected") {
				t.Fatal("connected with bad credentials")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("A state %s, want failed", a.State())
}
