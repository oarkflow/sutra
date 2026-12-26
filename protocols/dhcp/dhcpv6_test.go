package dhcp

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func v6Server() *V6Server {
	return &V6Server{
		ServerDUID: DUIDLLAddress(1, net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}),
		PoolStart:  net.ParseIP("2001:db8::100"),
		PoolEnd:    net.ParseIP("2001:db8::1ff"),
		Preference: 200,
		DNS:        []net.IP{net.ParseIP("2001:db8::53")},
		DomainList: []string{"example.test"},
	}
}

func TestDUIDBuildersAndParse(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	ll := DUIDLLAddress(1, mac)
	d, err := ParseDUID(ll)
	if err != nil || d.Type != DUIDLL || d.HardwareType != 1 ||
		!bytes.Equal(d.LinkLayerAddr, mac) {
		t.Fatalf("DUID-LL %+v err=%v", d, err)
	}
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	llt := DUIDLLTAddress(1, mac, when)
	d, err = ParseDUID(llt)
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err != nil || d.Type != DUIDLLT ||
		d.Time != uint32(when.Sub(epoch)/time.Second) {
		t.Fatalf("DUID-LLT %+v err=%v", d, err)
	}
	en := DUIDEnterprise(32473, []byte("node-1"))
	d, err = ParseDUID(en)
	if err != nil || d.Enterprise != 32473 || string(d.Identifier) != "node-1" {
		t.Fatalf("DUID-EN %+v err=%v", d, err)
	}
	if _, err := ParseDUID([]byte{0, 99, 1}); err == nil {
		t.Fatal("unknown DUID type accepted")
	}
	if _, err := ParseDUID([]byte{0}); err == nil {
		t.Fatal("short DUID accepted")
	}
}

func TestV6MessageAndIANACodec(t *testing.T) {
	client := DUIDLLAddress(1, net.HardwareAddr{1, 2, 3, 4, 5, 6})
	m := NewV6Solicit(0xabcdef, client, 42, net.ParseIP("2001:db8::150"))
	raw, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != V6Solicit || raw[1] != 0xab || raw[2] != 0xcd || raw[3] != 0xef {
		t.Fatalf("header % x", raw[:4])
	}
	got, err := DecodeV6Message(raw)
	if err != nil || got.TransactionID != 0xabcdef ||
		!bytes.Equal(got.ClientDUID(), client) {
		t.Fatalf("decoded %+v err=%v", got, err)
	}
	ias, err := got.IANAs()
	if err != nil || len(ias) != 1 || ias[0].IAID != 42 ||
		len(ias[0].Addresses) != 1 ||
		!ias[0].Addresses[0].IP.Equal(net.ParseIP("2001:db8::150")) {
		t.Fatalf("IA_NA %+v err=%v", ias, err)
	}
	// IAAddr with status sub-option round trip.
	ia := &IANA{IAID: 7, T1: 1800, T2: 2880, Addresses: []IAAddr{{
		IP: net.ParseIP("2001:db8::9"), PreferredLifetime: 3600,
		ValidLifetime: 7200,
		SubOptions: []V6Option{{Code: V6OptStatusCode,
			Data: V6Status{Code: V6StatusSuccess}.Encode()}},
	}}}
	data, err := ia.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeIANA(data)
	if err != nil || back.T1 != 1800 || back.Addresses[0].ValidLifetime != 7200 {
		t.Fatalf("IA round trip %+v err=%v", back, err)
	}
	if st, ok := back.Addresses[0].Status(); !ok || st.Code != V6StatusSuccess {
		t.Fatalf("IAAddr status %+v %v", st, ok)
	}
	// Malformed inputs.
	if _, err := DecodeV6Message([]byte{1, 0, 0}); err == nil {
		t.Fatal("short message accepted")
	}
	if _, err := DecodeV6Message([]byte{V6RelayForward, 0, 0, 0}); err == nil {
		t.Fatal("relay message accepted")
	}
	if _, err := DecodeV6Options([]byte{0, 1, 0, 5, 1}); err == nil {
		t.Fatal("truncated option accepted")
	}
	if _, err := (&V6Message{Type: 1, TransactionID: 1 << 24}).Encode(); err == nil {
		t.Fatal("oversized xid accepted")
	}
}

func TestV6SolicitAdvertiseRequestReplyFlow(t *testing.T) {
	srv := v6Server()
	client := DUIDLLAddress(1, net.HardwareAddr{1, 2, 3, 4, 5, 6})

	// Full flow over the datagram path (no UDP sockets).
	solicit := NewV6Solicit(0x111111, client, 1, nil)
	raw, _ := solicit.Encode()
	respRaw := srv.HandleDatagram(raw)
	if respRaw == nil {
		t.Fatal("no Advertise")
	}
	adv, err := DecodeV6Message(respRaw)
	if err != nil || adv.Type != V6Advertise || adv.TransactionID != 0x111111 {
		t.Fatalf("advertise %+v err=%v", adv, err)
	}
	if !bytes.Equal(adv.ServerDUID(), srv.ServerDUID) ||
		!bytes.Equal(adv.ClientDUID(), client) {
		t.Fatal("advertise DUIDs wrong")
	}
	if pref, ok := adv.Option(V6OptPreference); !ok || pref.Data[0] != 200 {
		t.Fatal("preference option missing")
	}
	ias, _ := adv.IANAs()
	if len(ias) != 1 || len(ias[0].Addresses) != 1 {
		t.Fatalf("advertise IA %+v", ias)
	}
	offered := ias[0].Addresses[0]
	if !offered.IP.Equal(net.ParseIP("2001:db8::100")) ||
		offered.PreferredLifetime != 3600 || offered.ValidLifetime != 7200 ||
		ias[0].T1 != 1800 || ias[0].T2 != 2880 {
		t.Fatalf("offered %+v T1=%d T2=%d", offered, ias[0].T1, ias[0].T2)
	}
	if dns := adv.DNSAddresses(); len(dns) != 1 ||
		!dns[0].Equal(net.ParseIP("2001:db8::53")) {
		t.Fatalf("dns %v", dns)
	}
	if leases := srv.Leases(); len(leases) != 1 || !leases[0].Offered {
		t.Fatalf("leases after solicit %+v", leases)
	}

	// Request the advertised IA -> Reply, same address, lease confirmed.
	req := NewV6Request(0x222222, client, srv.ServerDUID, ias[0])
	raw, _ = req.Encode()
	respRaw = srv.HandleDatagram(raw)
	reply, err := DecodeV6Message(respRaw)
	if err != nil || reply.Type != V6Reply {
		t.Fatalf("reply %+v err=%v", reply, err)
	}
	rias, _ := reply.IANAs()
	if !rias[0].Addresses[0].IP.Equal(offered.IP) {
		t.Fatalf("reply address %v want %v", rias[0].Addresses[0].IP, offered.IP)
	}
	if leases := srv.Leases(); len(leases) != 1 || leases[0].Offered {
		t.Fatalf("leases after request %+v", leases)
	}

	// Renew keeps the address; Release frees it; a second client then
	// gets the lowest pool address again.
	renew := NewV6Renew(0x333333, client, srv.ServerDUID, rias[0])
	if resp := srv.HandleMessage(renew); resp == nil || resp.Type != V6Reply {
		t.Fatalf("renew resp %+v", resp)
	}
	release := NewV6Release(0x444444, client, srv.ServerDUID, rias[0])
	resp := srv.HandleMessage(release)
	if resp == nil {
		t.Fatal("no release reply")
	}
	if st, ok := resp.Status(); !ok || st.Code != V6StatusSuccess {
		t.Fatalf("release status %+v %v", st, ok)
	}
	if leases := srv.Leases(); len(leases) != 0 {
		t.Fatalf("leases after release %+v", leases)
	}
	// Releasing again reports NoBinding.
	resp = srv.HandleMessage(release)
	if st, _ := resp.Status(); st.Code != V6StatusNoBinding {
		t.Fatalf("second release status %+v", st)
	}
}

func TestV6ServerEdgeCases(t *testing.T) {
	srv := v6Server()
	srv.PoolEnd = srv.PoolStart // one-address pool
	c1 := DUIDLLAddress(1, net.HardwareAddr{1, 1, 1, 1, 1, 1})
	c2 := DUIDLLAddress(1, net.HardwareAddr{2, 2, 2, 2, 2, 2})

	adv := srv.HandleMessage(NewV6Solicit(1, c1, 1, nil))
	ias, _ := adv.IANAs()
	if len(ias[0].Addresses) != 1 {
		t.Fatal("first client got no address")
	}
	// Pool exhausted: second client gets NoAddrsAvail in the IA_NA.
	adv2 := srv.HandleMessage(NewV6Solicit(2, c2, 1, nil))
	ias2, _ := adv2.IANAs()
	if len(ias2[0].Addresses) != 0 {
		t.Fatal("second client got an address from empty pool")
	}
	if st, ok := ias2[0].Status(); !ok || st.Code != V6StatusNoAddrsAvail {
		t.Fatalf("exhausted status %+v %v", st, ok)
	}
	// Request naming another server: silence.
	other := DUIDLLAddress(1, net.HardwareAddr{9, 9, 9, 9, 9, 9})
	if resp := srv.HandleMessage(NewV6Request(3, c1, other, ias[0])); resp != nil {
		t.Fatal("answered request for another server")
	}
	// Missing Client Identifier: silence (except InfoRequest).
	bare := &V6Message{Type: V6Solicit, TransactionID: 4}
	if resp := srv.HandleMessage(bare); resp != nil {
		t.Fatal("answered solicit without client id")
	}
	info := srv.HandleMessage(NewV6InfoRequest(5, nil))
	if info == nil || info.Type != V6Reply || len(info.DNSAddresses()) != 1 {
		t.Fatalf("info reply %+v", info)
	}
	// Confirm: in-pool address succeeds, off-link fails.
	confirm := &V6Message{Type: V6Confirm, TransactionID: 6}
	confirm.AddOption(V6OptClientID, c1)
	_ = confirm.AddIANA(ias[0])
	if st, _ := srv.HandleMessage(confirm).Status(); st.Code != V6StatusSuccess {
		t.Fatalf("confirm in-pool %+v", st)
	}
	offLink := &IANA{IAID: 1, Addresses: []IAAddr{{IP: net.ParseIP("2001:db9::1")}}}
	confirm2 := &V6Message{Type: V6Confirm, TransactionID: 7}
	confirm2.AddOption(V6OptClientID, c1)
	_ = confirm2.AddIANA(offLink)
	if st, _ := srv.HandleMessage(confirm2).Status(); st.Code != V6StatusNotOnLink {
		t.Fatalf("confirm off-link %+v", st)
	}
	// Decline quarantines the only address.
	decline := &V6Message{Type: V6Decline, TransactionID: 8}
	decline.AddOption(V6OptClientID, c1)
	decline.AddOption(V6OptServerID, srv.ServerDUID)
	_ = decline.AddIANA(ias[0])
	if resp := srv.HandleMessage(decline); resp == nil {
		t.Fatal("no decline reply")
	}
	adv3 := srv.HandleMessage(NewV6Solicit(9, c2, 1, nil))
	ias3, _ := adv3.IANAs()
	if len(ias3[0].Addresses) != 0 {
		t.Fatal("declined address re-offered during quarantine")
	}
	// Requested-address hint honored when free.
	srv2 := v6Server()
	adv4 := srv2.HandleMessage(NewV6Solicit(10, c1, 1, net.ParseIP("2001:db8::1ab")))
	ias4, _ := adv4.IANAs()
	if !ias4[0].Addresses[0].IP.Equal(net.ParseIP("2001:db8::1ab")) {
		t.Fatalf("hint ignored: %v", ias4[0].Addresses[0].IP)
	}
	// Lease expiry via injected clock.
	now := time.Unix(1_700_000_000, 0)
	srv2.Clock = func() time.Time { return now }
	_ = srv2.HandleMessage(NewV6Request(11, c1, srv2.ServerDUID, ias4[0]))
	now = now.Add(3 * time.Hour) // past valid lifetime (2h)
	if leases := srv2.Leases(); len(leases) != 0 {
		t.Fatalf("expired lease retained %+v", leases)
	}
	// Garbage datagram dropped.
	if out := srv.HandleDatagram([]byte{0xff, 0x00}); out != nil {
		t.Fatal("garbage datagram answered")
	}
}
