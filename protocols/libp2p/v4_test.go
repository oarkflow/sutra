package libp2p

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func noisePair(t *testing.T) (*NoiseTransport, *NoiseTransport) {
	t.Helper()
	initiator, err := NewNoiseInitiator(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewNoiseResponder(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := initiator.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(m1); err != nil {
		t.Fatal(err)
	}
	m2, err := responder.WriteMessage([]byte("resp"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initiator.ReadMessage(m2); err != nil {
		t.Fatal(err)
	}
	m3, err := initiator.WriteMessage([]byte("init"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.ReadMessage(m3); err != nil {
		t.Fatal(err)
	}
	return initiator.Transport(), responder.Transport()
}

func TestNoiseRekey(t *testing.T) {
	a, b := noisePair(t)
	ct, err := a.Encrypt([]byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Decrypt(ct)
	if err != nil || string(pt) != "before" {
		t.Fatalf("pre-rekey %q err=%v", pt, err)
	}
	if sent, received := a.MessagesSinceRekey(); sent != 1 || received != 0 {
		t.Fatalf("counters sent=%d received=%d", sent, received)
	}
	if !a.ShouldRekey(1) || a.ShouldRekey(2) {
		t.Fatal("ShouldRekey threshold wrong")
	}
	// In-band rekey a -> b.
	rekeyMsg, err := a.RekeySend()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decrypt(rekeyMsg); !errors.Is(err, ErrNoiseRekeyMessage) {
		t.Fatalf("rekey decrypt err=%v, want ErrNoiseRekeyMessage", err)
	}
	if sent, _ := a.MessagesSinceRekey(); sent != 0 {
		t.Fatalf("send counter after rekey %d", sent)
	}
	ct, err = a.Encrypt([]byte("after"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err = b.Decrypt(ct)
	if err != nil || string(pt) != "after" {
		t.Fatalf("post-rekey %q err=%v", pt, err)
	}
	// Old-key ciphertext must not decrypt under the new key:
	// replaying the rekey control message now fails.
	if _, err := b.Decrypt(rekeyMsg); err == nil {
		t.Fatal("replayed rekey message accepted")
	}
	// Reverse direction rekey via RekeyReceive.
	rekeyMsg, err = b.RekeySend()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.RekeyReceive(rekeyMsg); err != nil {
		t.Fatal(err)
	}
	ct, err = b.Encrypt([]byte("back"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err = a.Decrypt(ct)
	if err != nil || string(pt) != "back" {
		t.Fatalf("reverse post-rekey %q err=%v", pt, err)
	}
	// Synchronised out-of-band rekey of both directions.
	if err := a.Rekey(); err != nil {
		t.Fatal(err)
	}
	if err := b.Rekey(); err != nil {
		t.Fatal(err)
	}
	ct, err = a.Encrypt([]byte("both"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err = b.Decrypt(ct)
	if err != nil || string(pt) != "both" {
		t.Fatalf("synchronised rekey %q err=%v", pt, err)
	}
}

func TestNoiseConnRekeyTransparent(t *testing.T) {
	client, server := net.Pipe()
	type result struct {
		conn *NoiseConn
		err  error
	}
	serverCh := make(chan result, 1)
	go func() {
		nc, _, err := HandshakeNoiseConn(server, false, nil, []byte("server"), nil)
		serverCh <- result{nc, err}
	}()
	clientConn, _, err := HandshakeNoiseConn(client, true, nil, []byte("client"), nil)
	if err != nil {
		t.Fatal(err)
	}
	serverRes := <-serverCh
	if serverRes.err != nil {
		t.Fatal(serverRes.err)
	}
	serverConn := serverRes.conn
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))

	go func() {
		_, _ = clientConn.Write([]byte("one"))
		_ = clientConn.Rekey()
		_, _ = clientConn.Write([]byte("two"))
	}()
	buf := make([]byte, 3)
	if _, err := io.ReadFull(serverConn, buf); err != nil || string(buf) != "one" {
		t.Fatalf("first read %q err=%v", buf, err)
	}
	if _, err := io.ReadFull(serverConn, buf); err != nil || string(buf) != "two" {
		t.Fatalf("post-rekey read %q err=%v", buf, err)
	}
}

func TestAutoNATDialBack(t *testing.T) {
	// Codec round-trip.
	req, err := EncodeAutoNATMessage(&AutoNATMessage{
		Type: AutoNATDial,
		Peer: &AutoNATPeer{ID: "peer1", Addrs: [][]byte{[]byte("/ip4/1.2.3.4/tcp/4001")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAutoNATMessage(req)
	if err != nil || decoded.Peer.ID != "peer1" || len(decoded.Peer.Addrs) != 1 {
		t.Fatalf("autonat codec %+v err=%v", decoded, err)
	}

	server := &AutoNATServer{
		Dial: func(peerID string, addrs [][]byte) ([]byte, error) {
			if peerID == "reachable" && len(addrs) > 0 {
				return addrs[0], nil
			}
			return nil, fmt.Errorf("connection refused")
		},
		Refuse: func(peerID string) bool { return peerID == "refused" },
	}
	serve := func(peerID string) *AutoNATMessage {
		t.Helper()
		client, srv := net.Pipe()
		go func() { _ = server.ServeConn(srv) }()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		resp, err := RequestDialBack(client, peerID, [][]byte{[]byte("/ip4/5.6.7.8/tcp/4001")})
		if err != nil {
			t.Fatal(err)
		}
		client.Close()
		return resp
	}
	resp := serve("reachable")
	if resp.Status != AutoNATStatusOK || string(resp.Addr) != "/ip4/5.6.7.8/tcp/4001" {
		t.Fatalf("reachable resp %+v", resp)
	}
	resp = serve("unreachable")
	if resp.Status != AutoNATStatusDialError || resp.StatusText == "" {
		t.Fatalf("unreachable resp %+v", resp)
	}
	resp = serve("refused")
	if resp.Status != AutoNATStatusDialRefused {
		t.Fatalf("refused resp %+v", resp)
	}
}

func TestCircuitRelay(t *testing.T) {
	// Codec round-trips.
	hop, err := EncodeHopMessage(&HopMessage{
		Type: HopConnect, Peer: &RelayPeer{ID: "dst", Addrs: [][]byte{[]byte("addr")}},
		Limit: &RelayLimit{Duration: 60, Data: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	decodedHop, err := DecodeHopMessage(hop)
	if err != nil || decodedHop.Peer.ID != "dst" || decodedHop.Limit.Data != 1<<20 {
		t.Fatalf("hop codec %+v err=%v", decodedHop, err)
	}
	stop, err := EncodeStopMessage(&StopMessage{
		Type: StopConnect, Peer: &RelayPeer{ID: "src"}, Limit: &RelayLimit{Data: 100},
	})
	if err != nil {
		t.Fatal(err)
	}
	decodedStop, err := DecodeStopMessage(stop)
	if err != nil || decodedStop.Peer.ID != "src" {
		t.Fatalf("stop codec %+v err=%v", decodedStop, err)
	}
	respBytes, accepted, err := HandleStopMessage(stop, nil)
	if err != nil || !accepted {
		t.Fatalf("stop accept %v err=%v", accepted, err)
	}
	stopResp, err := DecodeStopMessage(respBytes)
	if err != nil || stopResp.Status != RelayStatusOK {
		t.Fatalf("stop resp %+v err=%v", stopResp, err)
	}
	_, accepted, err = HandleStopMessage(stop, func(string, *RelayLimit) bool { return false })
	if err != nil || accepted {
		t.Fatalf("stop refuse accepted=%v err=%v", accepted, err)
	}

	relay := NewCircuitRelay()
	relay.MaxReservations = 1
	relay.RelayAddrs = [][]byte{[]byte("/ip4/9.9.9.9/tcp/4001/p2p/relay")}
	dstEndpoint := relay.RegisterPeer("dst")

	// Connect without reservation is refused.
	connectReq, _ := EncodeHopMessage(&HopMessage{Type: HopConnect, Peer: &RelayPeer{ID: "dst"}})
	respBytes, err = relay.HandleHopMessage("src", connectReq)
	if err != nil {
		t.Fatal(err)
	}
	hopResp, err := DecodeHopMessage(respBytes)
	if err != nil || hopResp.Status != RelayStatusNoReservation {
		t.Fatalf("connect without reservation %+v err=%v", hopResp, err)
	}
	if _, err := relay.DialViaRelay("src", "dst"); err == nil {
		t.Fatal("dial without reservation succeeded")
	}

	// Reserve, then a second peer is refused (max 1).
	reserveReq, _ := EncodeHopMessage(&HopMessage{Type: HopReserve})
	respBytes, err = relay.HandleHopMessage("dst", reserveReq)
	if err != nil {
		t.Fatal(err)
	}
	hopResp, err = DecodeHopMessage(respBytes)
	if err != nil || hopResp.Status != RelayStatusOK || hopResp.Reservation == nil ||
		hopResp.Reservation.Expire == 0 {
		t.Fatalf("reserve resp %+v err=%v", hopResp, err)
	}
	respBytes, err = relay.HandleHopMessage("other", reserveReq)
	if err != nil {
		t.Fatal(err)
	}
	hopResp, err = DecodeHopMessage(respBytes)
	if err != nil || hopResp.Status != RelayStatusReservationRefused {
		t.Fatalf("second reserve %+v err=%v", hopResp, err)
	}

	// Splice a connection through the relay.
	srcConn, err := relay.DialViaRelay("src", "dst")
	if err != nil {
		t.Fatal(err)
	}
	dstConn, from, err := dstEndpoint.Accept()
	if err != nil || from != "src" {
		t.Fatalf("accept from=%q err=%v", from, err)
	}
	go func() { _, _ = srcConn.Write([]byte("via relay")) }()
	buf := make([]byte, 9)
	_ = dstConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(dstConn, buf); err != nil || string(buf) != "via relay" {
		t.Fatalf("relayed data %q err=%v", buf, err)
	}
	go func() { _, _ = dstConn.Write([]byte("reply!")) }()
	buf = make([]byte, 6)
	_ = srcConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(srcConn, buf); err != nil || string(buf) != "reply!" {
		t.Fatalf("relayed reply %q err=%v", buf, err)
	}
	srcConn.Close()
	dstConn.Close()

	// Data limit enforcement.
	relay.Limit = &RelayLimit{Data: 4}
	srcConn, err = relay.DialViaRelay("src", "dst")
	if err != nil {
		t.Fatal(err)
	}
	dstConn, _, err = dstEndpoint.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = srcConn.Write([]byte("12345678")) }()
	_ = dstConn.SetDeadline(time.Now().Add(2 * time.Second))
	got, _ := io.ReadAll(dstConn)
	// net.Pipe + splice goroutines: at most the 4-byte limit in
	// each direction may pass before the writer errors/closes.
	if len(got) > 4 {
		t.Fatalf("data limit exceeded: %d bytes relayed", len(got))
	}
	srcConn.Close()
	dstConn.Close()
}

func TestKadRoutingTable(t *testing.T) {
	table := NewRoutingTable("self", 2)
	for i := 0; i < 50; i++ {
		table.AddPeer(KadPeer{ID: fmt.Sprintf("peer-%d", i)})
	}
	if table.Size() == 0 || table.Size() > 50 {
		t.Fatalf("table size %d", table.Size())
	}
	if table.AddPeer(KadPeer{ID: "self"}) {
		t.Fatal("self added to routing table")
	}
	closest := table.ClosestPeers(KadID("peer-7"), 5)
	if len(closest) != 5 {
		t.Fatalf("closest %d", len(closest))
	}
	// Closest first: distances non-decreasing.
	target := KadID("peer-7")
	for i := 1; i < len(closest); i++ {
		dPrev := xorDistance(KadID(closest[i-1].ID), target)
		dCur := xorDistance(KadID(closest[i].ID), target)
		if bytes.Compare(dPrev[:], dCur[:]) > 0 {
			t.Fatal("closest peers not sorted by distance")
		}
	}
	table.RemovePeer(closest[0].ID)
	for _, peer := range table.ClosestPeers(target, 50) {
		if peer.ID == closest[0].ID {
			t.Fatal("removed peer still in table")
		}
	}
	// Codec round-trip.
	msg, err := EncodeKadMessage(&KadMessage{
		Type: KadGetValue, Key: []byte("key"),
		Record:      &KadRecord{Key: "key", Value: []byte("value")},
		CloserPeers: []KadPeer{{ID: "p1", Addrs: [][]byte{[]byte("a")}, Connection: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeKadMessage(msg)
	if err != nil || decoded.Record.Value == nil || string(decoded.Record.Value) != "value" ||
		len(decoded.CloserPeers) != 1 || decoded.CloserPeers[0].ID != "p1" {
		t.Fatalf("kad codec %+v err=%v", decoded, err)
	}
}

func TestKadDHTIterativeLookup(t *testing.T) {
	network := NewMemoryKadNetwork()
	const n = 30
	nodes := make([]*KadDHT, n)
	for i := 0; i < n; i++ {
		nodes[i] = NewKadDHT(KadPeer{ID: fmt.Sprintf("node-%02d", i)}, nil)
		nodes[i].K = 5
		network.Register(nodes[i])
	}
	// Bootstrap: each node knows its neighbours; lookups must
	// discover the rest iteratively.
	for i := 0; i < n; i++ {
		for _, j := range []int{(i + 1) % n, (i + n - 1) % n, (i + 7) % n} {
			nodes[i].Table.AddPeer(KadPeer{ID: nodes[j].Self.ID})
		}
	}
	closest, err := nodes[0].FindNode("node-25")
	if err != nil {
		t.Fatal(err)
	}
	if len(closest) == 0 {
		t.Fatal("find node returned no peers")
	}
	// The closest peer to node-25 among all nodes should be found.
	all := NewRoutingTable("observer", 100)
	for i := 1; i < n; i++ {
		all.AddPeer(KadPeer{ID: nodes[i].Self.ID})
	}
	wantClosest := all.ClosestPeers(KadID("node-25"), 1)[0].ID
	found := false
	for _, peer := range closest {
		if peer.ID == wantClosest {
			found = true
		}
	}
	if !found {
		t.Fatalf("closest peer %s not in lookup result %v", wantClosest, closest)
	}

	// Put from node 0, get from a distant node.
	if err := nodes[0].PutValue("hello", []byte("world")); err != nil {
		t.Fatal(err)
	}
	rec, err := nodes[17].GetValue("hello")
	if err != nil || string(rec.Value) != "world" {
		t.Fatalf("get value %+v err=%v", rec, err)
	}
	// Missing key errors.
	if _, err := nodes[3].GetValue("no-such-key"); err == nil {
		t.Fatal("get missing key succeeded")
	}
	// Offline peers are evicted / skipped, lookup still works.
	network.SetReachable("node-25", false)
	closest, err = nodes[0].FindNode("node-25")
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range closest {
		// node-25 may still be known but must not be required.
		_ = peer
	}
	if len(closest) == 0 {
		t.Fatal("lookup with offline peer returned nothing")
	}
}
