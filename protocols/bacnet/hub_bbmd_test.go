package bacnet

import (
	"testing"
	"time"
)

func mustAddr(t *testing.T, ip string, port uint16) [6]byte {
	t.Helper()
	a, err := BBMDAddr(ip, port)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestBBMDRegisterDistributeAndTables(t *testing.T) {
	peer := mustAddr(t, "10.0.0.2", 47808)
	bbmd := NewBBMD([]BDTEntry{{Address: peer, BroadcastMask: [4]byte{255, 255, 255, 255}}})
	now := time.Unix(1000, 0)
	bbmd.Now = func() time.Time { return now }
	fd := mustAddr(t, "192.168.1.50", 47808)
	fd2 := mustAddr(t, "192.168.1.51", 47808)

	// Unregistered distribute is NAKed.
	actions, err := bbmd.Handle(fd, EncodeDistributeBroadcast([]byte{1, 0}))
	if err != nil || len(actions) != 1 {
		t.Fatalf("unregistered distribute actions=%v err=%v", actions, err)
	}
	if code, _ := DecodeBVLCResult(actions[0].Frame); code != BVLCResultDistributeBroadcastNAK {
		t.Fatalf("result code %#x", code)
	}
	// Register both foreign devices.
	for _, a := range [][6]byte{fd, fd2} {
		actions, err = bbmd.Handle(a, EncodeRegisterForeignDevice(60))
		if err != nil || len(actions) != 1 || actions[0].Dest != a {
			t.Fatalf("register actions=%v err=%v", actions, err)
		}
		if code, _ := DecodeBVLCResult(actions[0].Frame); code != BVLCResultACK {
			t.Fatalf("register code %#x", code)
		}
	}
	if got := bbmd.ForeignDevices(); len(got) != 2 {
		t.Fatalf("FDT size %d", len(got))
	}
	// Read-FDT / Read-BDT.
	actions, _ = bbmd.Handle(fd, EncodeReadFDT())
	fdt, err := DecodeReadFDTAck(actions[0].Frame)
	if err != nil || len(fdt) != 2 {
		t.Fatalf("read-fdt %v err %v", fdt, err)
	}
	actions, _ = bbmd.Handle(fd, EncodeReadBDT())
	bdt, err := DecodeReadBDTAck(actions[0].Frame)
	if err != nil || len(bdt) != 1 || bdt[0].Address != peer {
		t.Fatalf("read-bdt %v err %v", bdt, err)
	}
	// Distribute: forwarded to BDT peer + other FD, local broadcast,
	// not back to sender.
	npdu := []byte{0x01, 0x00, 0x10, 0x08}
	actions, err = bbmd.Handle(fd, EncodeDistributeBroadcast(npdu))
	if err != nil {
		t.Fatal(err)
	}
	sent := map[[6]byte]bool{}
	local := false
	for _, a := range actions {
		switch a.Kind {
		case BBMDActionSend:
			sent[a.Dest] = true
			fn, payload, err := DecodeBVLC(a.Frame)
			if err != nil || fn != BVLCForwardedNPDU || len(payload) != 6+len(npdu) {
				t.Fatalf("forwarded frame fn=%#x payload=%x err=%v", fn, payload, err)
			}
		case BBMDActionLocalBroadcast:
			local = true
		}
	}
	if !sent[peer] || !sent[fd2] || sent[fd] || !local {
		t.Fatalf("distribute sent=%v local=%v", sent, local)
	}
	// Forwarded-NPDU from peer: to FDs + local deliver, NOT to BDT.
	fwdPayload := append(append([]byte(nil), peer[:]...), npdu...)
	fwdFrame, _ := EncodeBVLC(BVLCForwardedNPDU, fwdPayload)
	actions, _ = bbmd.Handle(peer, fwdFrame)
	for _, a := range actions {
		if a.Kind == BBMDActionSend && a.Dest == peer {
			t.Fatal("forwarded NPDU looped back to BDT peer")
		}
	}
	// Write-BDT replaces, bad length NAKs.
	newPeer := mustAddr(t, "10.0.0.3", 47808)
	actions, _ = bbmd.Handle(fd, EncodeWriteBDT([]BDTEntry{{Address: newPeer}}))
	if code, _ := DecodeBVLCResult(actions[0].Frame); code != BVLCResultACK {
		t.Fatalf("write-bdt code %#x", code)
	}
	if got := bbmd.BDT(); len(got) != 1 || got[0].Address != newPeer {
		t.Fatalf("BDT after write %v", got)
	}
	badFrame, _ := EncodeBVLC(BVLCWriteBDT, []byte{1, 2, 3})
	actions, _ = bbmd.Handle(fd, badFrame)
	if code, _ := DecodeBVLCResult(actions[0].Frame); code != BVLCResultWriteBDTNAK {
		t.Fatalf("bad write-bdt code %#x", code)
	}
	// Delete FDT entry, then TTL expiry (60s + 30s grace).
	actions, _ = bbmd.Handle(fd, EncodeDeleteFDTEntry(fd2))
	if code, _ := DecodeBVLCResult(actions[0].Frame); code != BVLCResultACK {
		t.Fatalf("delete-fdt code %#x", code)
	}
	now = now.Add(91 * time.Second)
	if got := bbmd.ForeignDevices(); len(got) != 0 {
		t.Fatalf("FDT after expiry %v", got)
	}
}

func TestSCHubConnectForwardHeartbeatDisconnect(t *testing.T) {
	hubVMAC := VMAC{0x02, 0, 0, 0, 0, 1}
	hub := NewSCHub(hubVMAC, [16]byte{9})
	hub.HubURI = "wss://hub.example/bacnet"
	now := time.Unix(2000, 0)
	hub.Now = func() time.Time { return now }
	hub.HeartbeatInterval = 10 * time.Second
	hub.HeartbeatTimeout = 30 * time.Second

	nodeA := NewSCNode(VMAC{0x02, 0, 0, 0, 0, 2}, [16]byte{1})
	nodeB := NewSCNode(VMAC{0x02, 0, 0, 0, 0, 3}, [16]byte{2})

	// Encapsulated NPDU before connect is NAKed.
	orig := nodeA.VMAC
	early := NewSCEncapsulatedNPDU(1, &orig, &nodeB.VMAC, []byte{1, 0}, false)
	actions := hub.Handle(1, early)
	if len(actions) != 1 || actions[0].Msg.Function != SCResult {
		t.Fatalf("pre-connect actions %+v", actions)
	}
	// Connect both.
	for i, node := range []*SCNode{nodeA, nodeB} {
		connID := uint64(i + 1)
		actions = hub.Handle(connID, node.ConnectRequest(&hubVMAC))
		if len(actions) != 1 || actions[0].Msg.Function != SCConnectAccept {
			t.Fatalf("connect actions %+v", actions)
		}
		ev, err := node.Handle(actions[0].Msg)
		if err != nil || ev.Kind != "connected" || node.State() != SCNodeConnected {
			t.Fatalf("node connect ev=%+v err=%v", ev, err)
		}
		if node.HubVMAC() != hubVMAC {
			t.Fatalf("hub vmac %v", node.HubVMAC())
		}
	}
	if len(hub.Nodes()) != 2 {
		t.Fatalf("hub nodes %v", hub.Nodes())
	}
	// Unicast A -> B forwarded only to B's connection.
	msg, err := nodeA.SendNPDU(nodeB.VMAC, []byte{0x01, 0x20, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	actions = hub.Handle(1, msg)
	if len(actions) != 1 || actions[0].Kind != SCHubSend || actions[0].ConnID != 2 {
		t.Fatalf("unicast actions %+v", actions)
	}
	ev, err := nodeB.Handle(actions[0].Msg)
	if err != nil || ev.Kind != "npdu" || ev.Orig != nodeA.VMAC {
		t.Fatalf("B delivery %+v err %v", ev, err)
	}
	// Broadcast A -> B + local deliver, not back to A.
	msg, _ = nodeA.SendNPDU(BroadcastVMAC, []byte{0x01, 0x00})
	actions = hub.Handle(1, msg)
	kinds := map[SCHubActionKind]int{}
	for _, a := range actions {
		kinds[a.Kind]++
		if a.Kind == SCHubSend && a.ConnID == 1 {
			t.Fatal("broadcast echoed to sender")
		}
	}
	if kinds[SCHubSend] != 1 || kinds[SCHubDeliver] != 1 {
		t.Fatalf("broadcast kinds %v", kinds)
	}
	// Unknown unicast NAKed; spoofed origin NAKed.
	msg, _ = nodeA.SendNPDU(VMAC{0x02, 9, 9, 9, 9, 9}, []byte{1})
	actions = hub.Handle(1, msg)
	if len(actions) != 1 || actions[0].Msg.Function != SCResult {
		t.Fatalf("unknown dest actions %+v", actions)
	}
	spoof := NewSCEncapsulatedNPDU(9, &nodeB.VMAC, &nodeA.VMAC, []byte{1}, false)
	actions = hub.Handle(1, spoof)
	if len(actions) != 1 || actions[0].Msg.Function != SCResult {
		t.Fatalf("spoof actions %+v", actions)
	}
	// Heartbeat request ACKed with same ID.
	hb, _ := nodeA.Heartbeat()
	actions = hub.Handle(1, hb)
	if len(actions) != 1 || actions[0].Msg.Function != SCHeartbeatACK ||
		actions[0].Msg.MessageID != hb.MessageID {
		t.Fatalf("heartbeat actions %+v", actions)
	}
	// Address resolution for hub answered with URI.
	ar := NewSCAddressResolution(5, nodeA.VMAC, hubVMAC)
	actions = hub.Handle(1, ar)
	if len(actions) != 1 {
		t.Fatalf("addr-res actions %+v", actions)
	}
	if uri, err := actions[0].Msg.AddressResolutionURI(); err != nil || uri != hub.HubURI {
		t.Fatalf("addr-res uri %q err %v", uri, err)
	}
	// Tick: after interval, hub heartbeats idle nodes; after
	// timeout, disconnects them.
	now = now.Add(11 * time.Second)
	actions = hub.Tick()
	hbCount := 0
	for _, a := range actions {
		if a.Kind == SCHubSend && a.Msg.Function == SCHeartbeatRequest {
			hbCount++
		}
	}
	if hbCount != 2 {
		t.Fatalf("tick heartbeats %d actions %+v", hbCount, actions)
	}
	now = now.Add(25 * time.Second) // 36s idle > 30s timeout
	actions = hub.Tick()
	closes := 0
	for _, a := range actions {
		if a.Kind == SCHubClose {
			closes++
		}
	}
	if closes != 2 || len(hub.Nodes()) != 0 {
		t.Fatalf("tick timeout closes=%d nodes=%v", closes, hub.Nodes())
	}
	// Graceful disconnect path on a fresh connection.
	nodeC := NewSCNode(VMAC{0x02, 0, 0, 0, 0, 4}, [16]byte{3})
	actions = hub.Handle(3, nodeC.ConnectRequest(&hubVMAC))
	if _, err := nodeC.Handle(actions[0].Msg); err != nil {
		t.Fatal(err)
	}
	disc, err := nodeC.DisconnectRequest()
	if err != nil {
		t.Fatal(err)
	}
	actions = hub.Handle(3, disc)
	if len(actions) != 2 || actions[0].Msg.Function != SCDisconnectACK ||
		actions[1].Kind != SCHubClose {
		t.Fatalf("disconnect actions %+v", actions)
	}
	if _, err := nodeC.Handle(actions[0].Msg); err != nil {
		t.Fatal(err)
	}
	if nodeC.State() != SCNodeDisconnected || len(hub.Nodes()) != 0 {
		t.Fatalf("after disconnect state=%d nodes=%v", nodeC.State(), hub.Nodes())
	}
}
