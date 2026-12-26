package dhcp

import (
	"bytes"
	"net"
	"testing"
)

func TestV6RelayForwardReplyRoundTrip(t *testing.T) {
	srv := v6Server()
	client := DUIDLLAddress(1, net.HardwareAddr{1, 2, 3, 4, 5, 6})
	solicit := NewV6Solicit(0x123456, client, 7, nil)
	inner, err := solicit.Encode()
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := WrapRelayForward(inner, 0,
		net.ParseIP("2001:db8:1::1"), net.ParseIP("fe80::1"), []byte("eth0"))
	if err != nil {
		t.Fatal(err)
	}
	reply := srv.HandleDatagram(fwd)
	if reply == nil {
		t.Fatal("no relay reply")
	}
	relayMsg, err := DecodeV6RelayMessage(reply)
	if err != nil {
		t.Fatal(err)
	}
	if relayMsg.Type != V6RelayReply ||
		!relayMsg.LinkAddress.Equal(net.ParseIP("2001:db8:1::1")) ||
		!relayMsg.PeerAddress.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("relay reply header %+v", relayMsg)
	}
	innerReply, peer, iface, err := UnwrapRelayReply(reply)
	if err != nil {
		t.Fatal(err)
	}
	if !peer.Equal(net.ParseIP("fe80::1")) || string(iface) != "eth0" {
		t.Fatalf("peer %v iface %q", peer, iface)
	}
	adv, err := DecodeV6Message(innerReply)
	if err != nil {
		t.Fatal(err)
	}
	if adv.Type != V6Advertise || adv.TransactionID != 0x123456 {
		t.Fatalf("inner reply type %d xid %#x", adv.Type, adv.TransactionID)
	}
	ias, err := adv.IANAs()
	if err != nil || len(ias) != 1 || len(ias[0].Addresses) != 1 {
		t.Fatalf("advertised IA %+v err=%v", ias, err)
	}

	// Chained relays: relay2 wraps relay1's Relay-Forward.
	fwd2, err := WrapRelayForward(fwd, 1,
		net.ParseIP("2001:db8:2::1"), net.ParseIP("2001:db8:1::2"), []byte("eth1"))
	if err != nil {
		t.Fatal(err)
	}
	reply2 := srv.HandleDatagram(fwd2)
	if reply2 == nil {
		t.Fatal("no chained relay reply")
	}
	inner2, peer2, iface2, err := UnwrapRelayReply(reply2)
	if err != nil || !peer2.Equal(net.ParseIP("2001:db8:1::2")) || string(iface2) != "eth1" {
		t.Fatalf("outer unwrap peer=%v iface=%q err=%v", peer2, iface2, err)
	}
	inner1, _, iface1, err := UnwrapRelayReply(inner2)
	if err != nil || string(iface1) != "eth0" {
		t.Fatalf("inner unwrap iface=%q err=%v", iface1, err)
	}
	if adv, err := DecodeV6Message(inner1); err != nil || adv.Type != V6Advertise {
		t.Fatalf("chained inner advertise %+v err=%v", adv, err)
	}

	// Hop limit and missing Relay-Message are dropped.
	hot, _ := WrapRelayForward(inner, MaxRelayHopCount,
		net.ParseIP("2001:db8:1::1"), net.ParseIP("fe80::1"), nil)
	if out := srv.HandleDatagram(hot); out != nil {
		t.Fatal("hop-limit Relay-Forward answered")
	}
	bare := &V6RelayMessage{Type: V6RelayForward,
		LinkAddress: net.ParseIP("2001:db8:1::1"), PeerAddress: net.ParseIP("fe80::1")}
	raw, _ := bare.Encode()
	if out := srv.HandleDatagram(raw); out != nil {
		t.Fatal("Relay-Forward without Relay-Message answered")
	}
	// Relay codec rejects junk.
	if _, err := DecodeV6RelayMessage([]byte{12, 0, 1}); err == nil {
		t.Fatal("short relay message accepted")
	}
	if _, _, _, err := UnwrapRelayReply(fwd); err == nil {
		t.Fatal("Relay-Forward unwrapped as reply")
	}
}

func pdServer() *V6Server {
	srv := v6Server()
	srv.PrefixPool = net.ParseIP("2001:db8:100::")
	srv.PrefixPoolLen = 48
	srv.DelegatedLen = 56
	return srv
}

func solicitWithPD(xid uint32, client []byte, hint *IAPrefix) *V6Message {
	m := NewV6Solicit(xid, client, 1, nil)
	ia := &IAPD{IAID: 99}
	if hint != nil {
		ia.Prefixes = append(ia.Prefixes, *hint)
	}
	_ = m.AddIAPD(ia)
	return m
}

func TestV6PrefixDelegation(t *testing.T) {
	srv := pdServer()
	client1 := DUIDLLAddress(1, net.HardwareAddr{1, 0, 0, 0, 0, 1})
	client2 := DUIDLLAddress(1, net.HardwareAddr{1, 0, 0, 0, 0, 2})

	adv := srv.HandleMessage(solicitWithPD(1, client1, nil))
	pds, err := adv.IAPDs()
	if err != nil || len(pds) != 1 || len(pds[0].Prefixes) != 1 {
		t.Fatalf("advertise IA_PD %+v err=%v", pds, err)
	}
	if got := pds[0].Prefixes[0].String(); got != "2001:db8:100::/56" {
		t.Fatalf("first delegated prefix %s", got)
	}
	if leases := srv.PrefixLeases(); len(leases) != 1 || !leases[0].Offered {
		t.Fatalf("prefix leases %+v", leases)
	}
	// Request commits the same prefix.
	req := NewV6Request(2, client1, srv.ServerDUID, &IANA{IAID: 1})
	_ = req.AddIAPD(&IAPD{IAID: 99, Prefixes: pds[0].Prefixes})
	reply := srv.HandleMessage(req)
	pds, _ = reply.IAPDs()
	if len(pds) != 1 || pds[0].Prefixes[0].String() != "2001:db8:100::/56" {
		t.Fatalf("request IA_PD %+v", pds)
	}
	if leases := srv.PrefixLeases(); len(leases) != 1 || leases[0].Offered {
		t.Fatalf("committed leases %+v", leases)
	}
	// Second client gets the next /56; a hint for a taken prefix is
	// not honored.
	hint := &IAPrefix{PrefixLength: 56, Prefix: net.ParseIP("2001:db8:100::")}
	adv2 := srv.HandleMessage(solicitWithPD(3, client2, hint))
	pds2, _ := adv2.IAPDs()
	if got := pds2[0].Prefixes[0].String(); got != "2001:db8:100:100::/56" {
		t.Fatalf("second delegated prefix %s", got)
	}
	// A free hint is honored.
	client3 := DUIDLLAddress(1, net.HardwareAddr{1, 0, 0, 0, 0, 3})
	hint3 := &IAPrefix{PrefixLength: 56, Prefix: net.ParseIP("2001:db8:100:500::")}
	adv3 := srv.HandleMessage(solicitWithPD(4, client3, hint3))
	pds3, _ := adv3.IAPDs()
	if got := pds3[0].Prefixes[0].String(); got != "2001:db8:100:500::/56" {
		t.Fatalf("hinted prefix %s", got)
	}
	// Release frees the prefix for reuse.
	rel := NewV6Release(5, client1, srv.ServerDUID, &IANA{IAID: 1})
	_ = rel.AddIAPD(&IAPD{IAID: 99})
	srv.HandleMessage(rel)
	for _, l := range srv.PrefixLeases() {
		if bytes.Equal(l.ClientDUID, client1) {
			t.Fatalf("prefix lease not released: %+v", l)
		}
	}
	// PD not configured: NoPrefixAvail status in the IA_PD.
	plain := v6Server()
	adv4 := plain.HandleMessage(solicitWithPD(6, client1, nil))
	pds4, _ := adv4.IAPDs()
	if len(pds4) != 1 || len(pds4[0].Prefixes) != 0 {
		t.Fatalf("unconfigured PD %+v", pds4)
	}
	if st, ok := pds4[0].Status(); !ok || st.Code != V6StatusNoPrefixAvail {
		t.Fatalf("PD status %+v %v", st, ok)
	}
	// IA_PD codec round trip.
	ia := &IAPD{IAID: 5, T1: 100, T2: 200, Prefixes: []IAPrefix{{
		PreferredLifetime: 3600, ValidLifetime: 7200,
		PrefixLength: 56, Prefix: net.ParseIP("2001:db8:100:100::")}}}
	data, err := ia.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeIAPD(data)
	if err != nil || back.IAID != 5 || back.Prefixes[0].String() != "2001:db8:100:100::/56" {
		t.Fatalf("IA_PD round trip %+v err=%v", back, err)
	}
}

func TestV6RapidCommit(t *testing.T) {
	client := DUIDLLAddress(1, net.HardwareAddr{2, 0, 0, 0, 0, 1})

	// Enabled: Solicit+RapidCommit -> Reply+RapidCommit, lease
	// committed (not merely offered). Two-message exchange.
	srv := pdServer()
	srv.RapidCommit = true
	sol := NewV6SolicitRapidCommit(10, client, 1, nil)
	_ = sol.AddIAPD(&IAPD{IAID: 99})
	reply := srv.HandleMessage(sol)
	if reply == nil || reply.Type != V6Reply || !reply.HasRapidCommit() {
		t.Fatalf("rapid reply %+v", reply)
	}
	leases := srv.Leases()
	if len(leases) != 1 || leases[0].Offered {
		t.Fatalf("rapid leases %+v", leases)
	}
	if pds, _ := reply.IAPDs(); len(pds) != 1 || len(pds[0].Prefixes) != 1 {
		t.Fatalf("rapid IA_PD %+v", pds)
	}
	if pls := srv.PrefixLeases(); len(pls) != 1 || pls[0].Offered {
		t.Fatalf("rapid prefix leases %+v", pls)
	}

	// Disabled server: rapid-commit Solicit gets a plain Advertise.
	srv2 := v6Server()
	adv := srv2.HandleMessage(NewV6SolicitRapidCommit(11, client, 1, nil))
	if adv == nil || adv.Type != V6Advertise || adv.HasRapidCommit() {
		t.Fatalf("non-rapid advertise %+v", adv)
	}
	// Enabled server, plain Solicit: still Advertise.
	srv3 := v6Server()
	srv3.RapidCommit = true
	adv = srv3.HandleMessage(NewV6Solicit(12, client, 1, nil))
	if adv == nil || adv.Type != V6Advertise {
		t.Fatalf("plain solicit advertise %+v", adv)
	}
}
