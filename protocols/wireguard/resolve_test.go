package wireguard

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeResolver struct {
	mu    sync.Mutex
	addr  string
	err   error
	calls int
	hosts []string
}

func (f *fakeResolver) resolve(endpoint string) (net.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.hosts = append(f.hosts, endpoint)
	if f.err != nil {
		return nil, f.err
	}
	return MemoryAddr(f.addr), nil
}

func (f *fakeResolver) set(addr string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addr, f.err = addr, err
}

func (f *fakeResolver) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// addrConn records destination addresses on top of manualConn.
type addrConn struct {
	*manualConn
	mu    sync.Mutex
	addrs []string
}

func (c *addrConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.addrs = append(c.addrs, addr.String())
	c.mu.Unlock()
	return c.manualConn.WriteTo(p, addr)
}

func (c *addrConn) takeAddrs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.addrs
	c.addrs = nil
	return out
}

func TestEndpointReResolveInterval(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	resolver := &fakeResolver{addr: "10.255.0.2:51820"}
	conn := newManualConn("10.255.0.1:51820")
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), PacketConn: conn, Now: clock.Now,
		Resolver: resolver.resolve, EndpointResolveInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	peer := mustAddPeer(t, dev, PeerConfig{
		PublicKey: mustKeyPair(t).Public, Endpoint: "peer.example:51820",
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	if resolver.callCount() != 1 || peer.Endpoint().String() != "10.255.0.2:51820" {
		t.Fatalf("initial resolve calls=%d endpoint=%s", resolver.callCount(), peer.Endpoint())
	}
	// Peer moves; before the interval, no re-resolution.
	resolver.set("10.255.0.3:51820", nil)
	clock.Advance(29 * time.Second)
	dev.Tick(clock.Now())
	if resolver.callCount() != 1 {
		t.Fatal("re-resolved before interval")
	}
	clock.Advance(2 * time.Second)
	dev.Tick(clock.Now())
	if resolver.callCount() != 2 || peer.Endpoint().String() != "10.255.0.3:51820" {
		t.Fatalf("after interval calls=%d endpoint=%s", resolver.callCount(), peer.Endpoint())
	}
	if peer.Stats().EndpointResolutions != 1 {
		t.Fatalf("stats %+v", peer.Stats())
	}
	// Periodic while no session: next interval resolves again.
	clock.Advance(31 * time.Second)
	dev.Tick(clock.Now())
	if resolver.callCount() != 3 {
		t.Fatalf("periodic re-resolve calls=%d", resolver.callCount())
	}
	if resolver.hosts[1] != "peer.example:51820" {
		t.Fatalf("resolver asked for %q", resolver.hosts[1])
	}
}

func TestEndpointReResolveOnHandshakeFailure(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	resolver := &fakeResolver{addr: "10.255.0.2:51820"}
	base := newManualConn("10.255.0.1:51820")
	conn := &addrConn{manualConn: base}
	kpB := mustKeyPair(t)
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), PacketConn: conn, Now: clock.Now,
		Resolver: resolver.resolve, EndpointResolveInterval: time.Hour, // interval must not be the trigger
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	peer := mustAddPeer(t, dev, PeerConfig{
		PublicKey: kpB.Public, Endpoint: "peer.example:51820",
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	if err := dev.InitiateHandshake(kpB.Public); err != nil {
		t.Fatal(err)
	}
	base.take()
	if got := conn.takeAddrs(); len(got) != 1 || got[0] != "10.255.0.2:51820" {
		t.Fatalf("first initiation to %v", got)
	}
	// No response (peer moved). Before the retry is due, no resolve.
	resolver.set("10.255.0.9:51820", nil)
	clock.Advance(2 * time.Second)
	dev.Tick(clock.Now())
	if resolver.callCount() != 1 {
		t.Fatal("re-resolved before handshake retry was due")
	}
	// Retry due: re-resolve first, retry goes to the new address.
	clock.Advance(4 * time.Second) // > RekeyTimeout 5s + jitter
	dev.Tick(clock.Now())
	if resolver.callCount() != 2 || peer.Endpoint().String() != "10.255.0.9:51820" {
		t.Fatalf("failure re-resolve calls=%d endpoint=%s", resolver.callCount(), peer.Endpoint())
	}
	if got := conn.takeAddrs(); len(got) != 1 || got[0] != "10.255.0.9:51820" {
		t.Fatalf("retry initiation to %v, want new address", got)
	}
}

func TestEndpointReResolveFailureKeepsOld(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	resolver := &fakeResolver{addr: "10.255.0.2:51820"}
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), PacketConn: newManualConn("10.255.0.1:51820"),
		Now: clock.Now, Resolver: resolver.resolve,
		EndpointResolveInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	kpB := mustKeyPair(t)
	peer := mustAddPeer(t, dev, PeerConfig{
		PublicKey: kpB.Public, Endpoint: "peer.example:51820",
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	resolver.set("", errors.New("dns exploded"))
	clock.Advance(31 * time.Second)
	dev.Tick(clock.Now())
	if peer.Endpoint().String() != "10.255.0.2:51820" {
		t.Fatalf("endpoint changed on DNS failure: %s", peer.Endpoint())
	}
	if peer.Stats().EndpointResolveFailures != 1 {
		t.Fatalf("stats %+v", peer.Stats())
	}
	// Throttled: an immediate second Tick does not retry DNS.
	dev.Tick(clock.Now())
	if resolver.callCount() != 2 {
		t.Fatalf("DNS failure not throttled, calls=%d", resolver.callCount())
	}
	// Forced re-resolution reports the error and counts it.
	if err := dev.ReResolveEndpoint(kpB.Public); err == nil {
		t.Fatal("forced re-resolve should report DNS error")
	}
	if peer.Stats().EndpointResolveFailures != 2 {
		t.Fatalf("stats %+v", peer.Stats())
	}
	// And succeeds once DNS recovers, bypassing the interval.
	resolver.set("10.255.0.4:51820", nil)
	if err := dev.ReResolveEndpoint(kpB.Public); err != nil {
		t.Fatal(err)
	}
	if peer.Endpoint().String() != "10.255.0.4:51820" {
		t.Fatalf("forced re-resolve endpoint %s", peer.Endpoint())
	}
}

func TestEndpointReResolveHealthySessionNotClobbered(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	resolver := &fakeResolver{addr: "10.255.0.2:51820"}
	kpA, kpB := mustKeyPair(t), mustKeyPair(t)
	connA, connB := newManualConn("10.255.0.1:51820"), newManualConn("10.255.0.2:51820")
	capA, capB := &capture{}, &capture{}
	devA, err := NewDevice(DeviceConfig{
		Local: kpA, PacketConn: connA, OnPacket: capA.onPacket, Now: clock.Now,
		Resolver: resolver.resolve, EndpointResolveInterval: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer devA.Close()
	devB, err := NewDevice(DeviceConfig{Local: kpB, PacketConn: connB, OnPacket: capB.onPacket, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer devB.Close()
	peerB := mustAddPeer(t, devA, PeerConfig{
		PublicKey: kpB.Public, Endpoint: "peer.example:51820",
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	mustAddPeer(t, devB, PeerConfig{PublicKey: kpA.Public, EndpointAddr: connA.addr, AllowedIPs: mustPrefixes(t, "10.0.0.1/32")})
	devA.InitiateHandshake(kpB.Public)
	shuttle(t, devA, connA, devB, connB)
	if !peerB.Established() {
		t.Fatal("not established")
	}
	// DNS now points elsewhere, but the session is healthy: roaming
	// owns the endpoint, no re-resolution.
	resolver.set("10.255.0.77:51820", nil)
	clock.Advance(31 * time.Second)
	devA.Tick(clock.Now())
	if resolver.callCount() != 1 || peerB.Endpoint().String() != "10.255.0.2:51820" {
		t.Fatalf("healthy session clobbered: calls=%d endpoint=%s", resolver.callCount(), peerB.Endpoint())
	}
	// Once the session is dead (past RejectAfterTime with no new
	// handshake), DNS gets its say again.
	clock.Advance(160 * time.Second)
	devA.Tick(clock.Now())
	if resolver.callCount() != 2 || peerB.Endpoint().String() != "10.255.0.77:51820" {
		t.Fatalf("dead session not re-resolved: calls=%d endpoint=%s", resolver.callCount(), peerB.Endpoint())
	}
	if peerB.Established() {
		t.Fatal("session should have been rejected")
	}
}

func TestReResolveEndpointErrors(t *testing.T) {
	dev, err := NewDevice(DeviceConfig{Local: mustKeyPair(t), PacketConn: newManualConn("10.255.0.1:51820")})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := dev.ReResolveEndpoint(mustKeyPair(t).Public); !errors.Is(err, ErrNoPeer) {
		t.Fatalf("unknown peer err=%v", err)
	}
	kpB := mustKeyPair(t)
	mustAddPeer(t, dev, PeerConfig{
		PublicKey: kpB.Public, EndpointAddr: MemoryAddr("10.255.0.2:51820"),
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	if err := dev.ReResolveEndpoint(kpB.Public); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("EndpointAddr peer err=%v, want ErrNoEndpoint", err)
	}
}

func TestEndpointIPLiteralNotReResolvedByDefault(t *testing.T) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	dev, err := NewDevice(DeviceConfig{
		Local: mustKeyPair(t), PacketConn: newManualConn("10.255.0.1:51820"),
		Now: clock.Now, EndpointResolveInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	peer := mustAddPeer(t, dev, PeerConfig{
		PublicKey: mustKeyPair(t).Public, Endpoint: "10.255.0.2:51820",
		AllowedIPs: mustPrefixes(t, "10.0.0.2/32"),
	})
	clock.Advance(time.Minute)
	dev.Tick(clock.Now())
	if peer.Stats().EndpointResolutions != 0 || peer.Endpoint().String() != "10.255.0.2:51820" {
		t.Fatalf("IP literal re-resolved: %+v %s", peer.Stats(), peer.Endpoint())
	}
}
