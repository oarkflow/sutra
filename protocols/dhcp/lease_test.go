package dhcp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func clientPacket(mac string, msgType byte, xid uint32) *Packet {
	hw, _ := net.ParseMAC(mac)
	p := &Packet{Op: 1, Htype: 1, Hlen: 6, XID: xid, Flags: 0x8000, Chaddr: hw,
		Ciaddr: net.IPv4zero, Yiaddr: net.IPv4zero, Siaddr: net.IPv4zero, Giaddr: net.IPv4zero}
	p.SetOption(OptMessageType, []byte{msgType})
	return p
}

func TestRelayAgentOption82(t *testing.T) {
	p := clientPacket("00:11:22:33:44:55", Discover, 7)
	p.Giaddr = net.IPv4(10, 0, 0, 1)
	p.Hops = 1
	p.SetRelayAgentInfo(&RelayAgentInfo{
		CircuitID: []byte("eth0/1"), RemoteID: []byte{0xaa, 0xbb},
		SubOptions: map[uint8][]byte{9: {1, 2, 3}},
	})
	if !p.IsRelayed() {
		t.Error("giaddr set should be relayed")
	}
	enc, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Giaddr.Equal(net.IPv4(10, 0, 0, 1)) || dec.Hops != 1 {
		t.Errorf("giaddr/hops %+v", dec)
	}
	info := dec.RelayAgentInfo()
	if info == nil || string(info.CircuitID) != "eth0/1" ||
		!bytes.Equal(info.RemoteID, []byte{0xaa, 0xbb}) ||
		!bytes.Equal(info.SubOptions[9], []byte{1, 2, 3}) {
		t.Errorf("option82 %+v", info)
	}
	// Offer echoes giaddr and option 82 for the relay agent.
	offer := MakeOffer(dec, net.IPv4(10, 0, 0, 50), net.IPv4(10, 0, 0, 2))
	if !offer.Giaddr.Equal(dec.Giaddr) ||
		!bytes.Equal(offer.Options[OptRelayAgent], dec.Options[OptRelayAgent]) {
		t.Errorf("offer relay echo giaddr=%v opt82=% x", offer.Giaddr, offer.Options[OptRelayAgent])
	}
	if _, err := DecodeRelayAgentInfo([]byte{1, 5, 'x'}); err == nil {
		t.Error("truncated suboption should error")
	}
}

func TestLeaseTable(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	table, err := NewLeaseTable(net.IPv4(10, 0, 0, 10), net.IPv4(10, 0, 0, 11), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	table.Clock = func() time.Time { return now }
	a := table.Allocate("mac:a", "host-a", nil)
	b := table.Allocate("mac:b", "", net.IPv4(10, 0, 0, 11))
	if a == nil || !a.IP.Equal(net.IPv4(10, 0, 0, 10)) ||
		b == nil || !b.IP.Equal(net.IPv4(10, 0, 0, 11)) {
		t.Fatalf("allocations %+v %+v", a, b)
	}
	if table.Allocate("mac:c", "", nil) != nil {
		t.Error("exhausted pool should return nil")
	}
	// Same client re-allocates its own address (renewal extends expiry).
	now = now.Add(30 * time.Minute)
	if again := table.Allocate("mac:a", "", nil); again == nil || !again.IP.Equal(a.IP) {
		t.Errorf("re-allocate %+v", again)
	}
	// Expiry frees b (not renewed) but not a.
	now = now.Add(31 * time.Minute)
	if n := table.Expire(); n != 1 {
		t.Errorf("expire removed %d want 1", n)
	}
	c := table.Allocate("mac:c", "", nil)
	if c == nil || !c.IP.Equal(net.IPv4(10, 0, 0, 11)) {
		t.Errorf("after expiry %+v", c)
	}
	// Decline quarantines; release frees.
	table.Decline("mac:c", c.IP)
	if table.Lookup("mac:c") != nil {
		t.Error("declined client should hold no lease")
	}
	if table.Allocate("mac:d", "", net.IPv4(10, 0, 0, 11)) != nil {
		t.Error("declined address must stay quarantined (pool full otherwise)")
	}
	if !table.Release("mac:a") || table.Release("mac:a") {
		t.Error("release semantics")
	}
	if d := table.Allocate("mac:d", "", nil); d == nil || !d.IP.Equal(net.IPv4(10, 0, 0, 10)) {
		t.Errorf("after release %+v", d)
	}
	if _, err := NewLeaseTable(net.IPv4(10, 0, 0, 11), net.IPv4(10, 0, 0, 10), time.Hour); err == nil {
		t.Error("inverted pool should error")
	}
}

func TestServerFlow(t *testing.T) {
	table, _ := NewLeaseTable(net.IPv4(192, 168, 1, 100), net.IPv4(192, 168, 1, 101), time.Hour)
	srv := &Server{Table: table, ServerIP: net.IPv4(192, 168, 1, 1)}

	disc := clientPacket("00:11:22:33:44:01", Discover, 1)
	disc.Giaddr = net.IPv4(192, 168, 1, 254)
	disc.SetRelayAgentInfo(&RelayAgentInfo{CircuitID: []byte("vlan7")})
	offer := srv.HandlePacket(disc)
	if offer == nil || offer.MessageType() != Offer ||
		!offer.Yiaddr.Equal(net.IPv4(192, 168, 1, 100)) ||
		!offer.Giaddr.Equal(disc.Giaddr) || offer.RelayAgentInfo() == nil ||
		string(offer.RelayAgentInfo().CircuitID) != "vlan7" {
		t.Fatalf("offer %+v", offer)
	}
	req := clientPacket("00:11:22:33:44:01", Request, 2)
	req.SetOption(OptRequestedIP, ipBytes(offer.Yiaddr))
	req.SetOption(OptServerID, ipBytes(srv.ServerIP))
	ack := srv.HandlePacket(req)
	if ack == nil || ack.MessageType() != Ack || !ack.Yiaddr.Equal(offer.Yiaddr) {
		t.Fatalf("ack %+v", ack)
	}
	if l := table.Lookup(req.ClientKey()); l == nil || l.Offered {
		t.Errorf("lease should be confirmed: %+v", l)
	}
	// Request for an address the client does not hold and that is taken -> NAK.
	other := clientPacket("00:11:22:33:44:02", Request, 3)
	other.SetOption(OptRequestedIP, ipBytes(offer.Yiaddr))
	if nak := srv.HandlePacket(other); nak == nil || nak.MessageType() != Nak {
		t.Errorf("conflicting request: %+v", nak)
	}
	// INFORM: config only, no yiaddr, no lease time.
	inform := clientPacket("00:11:22:33:44:03", Inform, 4)
	inform.Ciaddr = net.IPv4(192, 168, 1, 55)
	ack = srv.HandlePacket(inform)
	if ack == nil || ack.MessageType() != Ack || !ack.Yiaddr.IsUnspecified() ||
		ack.Options[OptLeaseTime] != nil || ack.Options[OptRouter] == nil {
		t.Errorf("inform ack %+v", ack)
	}
	// RELEASE frees; DECLINE quarantines.
	rel := clientPacket("00:11:22:33:44:01", Release, 5)
	if srv.HandlePacket(rel) != nil || table.Lookup(rel.ClientKey()) != nil {
		t.Error("release should free silently")
	}
	disc2 := clientPacket("00:11:22:33:44:04", Discover, 6)
	offer2 := srv.HandlePacket(disc2)
	dec := clientPacket("00:11:22:33:44:04", Decline, 7)
	dec.SetOption(OptRequestedIP, ipBytes(offer2.Yiaddr))
	if srv.HandlePacket(dec) != nil {
		t.Error("decline has no reply")
	}
	found := false
	for _, l := range table.Leases() {
		if l.IP.Equal(offer2.Yiaddr) && l.Declined {
			found = true
		}
	}
	if !found {
		t.Errorf("declined lease not quarantined: %+v", table.Leases())
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox. The pool
// server is driven through processDatagramServer; ServeUDP bind is checked.
func TestServeUDPPoolMode(t *testing.T) {
	conn, err := ServeUDP("127.0.0.1:0", nil, &Options{
		ServerIP: net.IPv4(10, 0, 0, 1), PoolStart: net.IPv4(10, 0, 0, 10),
		PoolEnd: net.IPv4(10, 0, 0, 10), LeaseDuration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	table, _ := NewLeaseTable(net.IPv4(10, 0, 0, 10), net.IPv4(10, 0, 0, 10), time.Hour)
	srv := &Server{Table: table, ServerIP: net.IPv4(10, 0, 0, 1)}
	enc, _ := Encode(clientPacket("00:11:22:33:44:09", Discover, 99))
	offer, err := Decode(processDatagramServer(enc, nil, srv))
	if err != nil || offer.MessageType() != Offer || !offer.Yiaddr.Equal(net.IPv4(10, 0, 0, 10)) {
		t.Errorf("pool offer %+v %v", offer, err)
	}
	// Legacy single-address path still answers INFORM.
	enc, _ = Encode(clientPacket("00:11:22:33:44:09", Inform, 100))
	ack, err := Decode(processDatagram(enc, nil, net.IPv4(10, 0, 0, 50), net.IPv4(10, 0, 0, 1)))
	if err != nil || ack.MessageType() != Ack || !ack.Yiaddr.IsUnspecified() {
		t.Errorf("legacy inform %+v %v", ack, err)
	}
}
