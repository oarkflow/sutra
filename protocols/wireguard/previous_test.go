package wireguard

import (
	"testing"
	"time"
)

// TestPreviousKeypairGrace: packets encrypted under the old session
// are accepted after a rekey demotes it, on both the responder and
// initiator side, until the grace period ends — then dropped, even
// though the old session is younger than RejectAfterTime.
func TestPreviousKeypairGrace(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	grace := func(c *DeviceConfig) { c.PreviousKeypairGrace = 10 * time.Second }
	devA, devB, connA, connB, capA, capB, kpA, kpB := manualPair(t, clock, grace, grace)
	peerB := devA.Peer(kpB.Public) // A's view of B
	peerA := devB.Peer(kpA.Public) // B's view of A

	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)

	// Encrypt packets on the first session but hold them back, as
	// in-flight datagrams would be held by the network.
	devA.SendPacket(ipv4Packet("10.0.0.1", "10.0.0.2", "old one"))
	devA.SendPacket(ipv4Packet("10.0.0.1", "10.0.0.2", "old two"))
	oldFromA := connA.take()
	devB.SendPacket(ipv4Packet("10.0.0.2", "10.0.0.1", "old reply"))
	oldFromB := connB.take()
	if len(oldFromA) != 2 || len(oldFromB) != 1 {
		t.Fatalf("captured %d/%d old-session packets", len(oldFromA), len(oldFromB))
	}

	// Rekey: both sides promote the new session, demoting the old.
	clock.Advance(time.Second)
	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)
	if peerB.Stats().Handshakes != 2 || peerA.Stats().Handshakes != 2 {
		t.Fatal("rekey did not complete")
	}

	// Within grace: old-session packets are accepted both ways.
	if err := devB.HandlePacket(oldFromA[0], connA.addr); err != nil {
		t.Fatal(err)
	}
	if capB.count() != 1 {
		t.Fatal("previous-keypair packet dropped within grace (responder side)")
	}
	if peerA.Stats().PreviousSessionPackets != 1 {
		t.Fatalf("stats %+v", peerA.Stats())
	}
	if err := devA.HandlePacket(oldFromB[0], connB.addr); err != nil {
		t.Fatal(err)
	}
	if capA.count() != 1 || peerB.Stats().PreviousSessionPackets != 1 {
		t.Fatal("previous-keypair packet dropped within grace (initiator side)")
	}
	// Replay protection still applies on the previous keypair.
	devB.HandlePacket(oldFromA[0], connA.addr)
	if capB.count() != 1 {
		t.Fatal("replayed previous-keypair packet accepted")
	}
	// New-session traffic still flows.
	devA.SendPacket(ipv4Packet("10.0.0.1", "10.0.0.2", "new session"))
	shuttle(t, devA, connA, devB, connB)
	if capB.count() != 2 {
		t.Fatal("new-session packet not delivered")
	}

	// Past grace: the remaining old-session packet is dropped and
	// the previous keypair is discarded.
	clock.Advance(11 * time.Second)
	devB.HandlePacket(oldFromA[1], connA.addr)
	if capB.count() != 2 {
		t.Fatal("previous-keypair packet accepted after grace expiry")
	}
	if peerA.prevConn != nil {
		t.Fatal("previous keypair not discarded after grace expiry")
	}

	// Tick also expires the previous keypair without traffic.
	devA.SendPacket(ipv4Packet("10.0.0.1", "10.0.0.2", "second old"))
	secondOld := connA.take()
	clock.Advance(time.Second)
	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)
	if peerA.prevConn == nil {
		t.Fatal("expected a previous keypair after second rekey")
	}
	clock.Advance(11 * time.Second)
	devB.Tick(clock.Now())
	if peerA.prevConn != nil {
		t.Fatal("Tick did not expire previous keypair")
	}
	devB.HandlePacket(secondOld[0], connA.addr)
	if capB.count() != 2 {
		t.Fatal("packet accepted after Tick expired the previous keypair")
	}
}

// TestPreviousKeypairGraceNegativeKeepsUntilReject: a negative
// grace preserves the old behaviour — previous keypair accepted
// until RejectAfterTime from its establishment.
func TestPreviousKeypairGraceNegativeKeepsUntilReject(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	keep := func(c *DeviceConfig) { c.PreviousKeypairGrace = -1 }
	devA, devB, connA, connB, _, capB, _, kpB := manualPair(t, clock, keep, keep)

	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)
	devA.SendPacket(ipv4Packet("10.0.0.1", "10.0.0.2", "very old"))
	old := connA.take()
	clock.Advance(time.Second)
	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)

	clock.Advance(60 * time.Second) // far past the 30s default grace
	devB.HandlePacket(old[0], connA.addr)
	if capB.count() != 1 {
		t.Fatal("negative grace should keep previous keypair until RejectAfterTime")
	}
}

func TestPreviousKeypairGraceDefault(t *testing.T) {
	dev, err := NewDevice(DeviceConfig{Local: mustKeyPair(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if dev.cfg.PreviousKeypairGrace != 30*time.Second {
		t.Fatalf("default grace %v", dev.cfg.PreviousKeypairGrace)
	}
	if dev.cfg.EndpointResolveInterval != 30*time.Second {
		t.Fatalf("default resolve interval %v", dev.cfg.EndpointResolveInterval)
	}
}
