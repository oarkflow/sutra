package dhcp

// Relay-agent fields (giaddr + option 82, RFC 3046), DECLINE/RELEASE/
// INFORM handling, and an in-memory lease-table server subset (RFC 2131
// §4.3). Honest limits: leases are not persisted, no failover, no
// broadcast/relay forwarding (replies still go unicast to the datagram
// sender; when giaddr is set a real deployment must send to giaddr:67),
// one pool, no reservations by hostname, DECLINE quarantine lasts one
// lease duration.

import (
	"encoding/binary"
	"net"
	"sort"
	"sync"
	"time"
)

// Relay agent option and suboptions (RFC 3046).
const (
	OptRelayAgent  = 82
	RelayCircuitID = 1
	RelayRemoteID  = 2
	OptHostname    = 12
	OptDomainName  = 15
	OptBroadcast   = 28
	OptNTPServers  = 42
)

// RelayAgentInfo is option 82: agent circuit/remote IDs plus any other
// suboptions preserved opaquely.
type RelayAgentInfo struct {
	CircuitID  []byte
	RemoteID   []byte
	SubOptions map[uint8][]byte // all suboptions, including 1 and 2
}

// Encode encodes option 82 suboption TLVs (circuit, remote, then others).
func (r *RelayAgentInfo) Encode() []byte {
	var out []byte
	seen := map[uint8]bool{}
	put := func(code uint8, v []byte) {
		if v == nil || seen[code] {
			return
		}
		seen[code] = true
		out = append(out, code, byte(len(v)))
		out = append(out, v...)
	}
	put(RelayCircuitID, r.CircuitID)
	put(RelayRemoteID, r.RemoteID)
	var codes []int
	for c := range r.SubOptions {
		codes = append(codes, int(c))
	}
	sort.Ints(codes)
	for _, c := range codes {
		put(uint8(c), r.SubOptions[uint8(c)])
	}
	return out
}

// DecodeRelayAgentInfo parses option 82 content bytes.
func DecodeRelayAgentInfo(b []byte) (*RelayAgentInfo, error) {
	r := &RelayAgentInfo{SubOptions: map[uint8][]byte{}}
	for i := 0; i < len(b); {
		if i+2 > len(b) {
			return nil, malformed("truncated relay suboption header")
		}
		code, l := b[i], int(b[i+1])
		i += 2
		if i+l > len(b) {
			return nil, malformed("relay suboption %d length %d exceeds option", code, l)
		}
		v := append([]byte(nil), b[i:i+l]...)
		r.SubOptions[code] = v
		switch code {
		case RelayCircuitID:
			r.CircuitID = v
		case RelayRemoteID:
			r.RemoteID = v
		}
		i += l
	}
	return r, nil
}

// SetRelayAgentInfo sets option 82 on the packet.
func (p *Packet) SetRelayAgentInfo(r *RelayAgentInfo) {
	if r != nil {
		p.SetOption(OptRelayAgent, r.Encode())
	}
}

// RelayAgentInfo returns the parsed option 82, or nil if absent/malformed.
func (p *Packet) RelayAgentInfo() *RelayAgentInfo {
	v, ok := p.Options[OptRelayAgent]
	if !ok {
		return nil
	}
	r, err := DecodeRelayAgentInfo(v)
	if err != nil {
		return nil
	}
	return r
}

// IsRelayed reports whether the packet came via a relay agent (giaddr set).
func (p *Packet) IsRelayed() bool {
	return p.Giaddr != nil && !p.Giaddr.IsUnspecified()
}

// RequestedIP returns option 50, or nil.
func (p *Packet) RequestedIP() net.IP {
	if v := p.Options[OptRequestedIP]; len(v) == 4 {
		return net.IPv4(v[0], v[1], v[2], v[3])
	}
	return nil
}

// ClientKey identifies a client for leasing: option 61 client-identifier
// if present, else the hardware address.
func (p *Packet) ClientKey() string {
	if v := p.Options[OptClientID]; len(v) > 0 {
		return "id:" + string(v)
	}
	return "mac:" + p.Chaddr.String()
}

// --- Lease table ---

// Lease is one address allocation. Declined leases quarantine the address
// (RFC 2131: server SHOULD mark declined addresses unavailable).
type Lease struct {
	IP       net.IP
	Client   string // ClientKey
	Hostname string
	Expires  time.Time
	Declined bool
	Offered  bool // offered but not yet ACKed
}

// LeaseTable allocates addresses from one IPv4 pool [start, end].
type LeaseTable struct {
	mu       sync.Mutex
	start    uint32
	end      uint32
	duration time.Duration
	byClient map[string]*Lease
	byIP     map[uint32]*Lease
	// Clock supplies "now"; nil means time.Now. Set before use (tests).
	Clock func() time.Time
}

// NewLeaseTable creates a pool from start to end inclusive.
func NewLeaseTable(start, end net.IP, duration time.Duration) (*LeaseTable, error) {
	s, e := ipToU32(start), ipToU32(end)
	if start.To4() == nil || end.To4() == nil || e < s {
		return nil, malformed("bad lease pool %v-%v", start, end)
	}
	if duration <= 0 {
		duration = time.Hour
	}
	return &LeaseTable{start: s, end: e, duration: duration,
		byClient: map[string]*Lease{}, byIP: map[uint32]*Lease{}}, nil
}

func ipToU32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func (t *LeaseTable) now() time.Time {
	if t.Clock != nil {
		return t.Clock()
	}
	return time.Now()
}

// Duration returns the lease duration.
func (t *LeaseTable) Duration() time.Duration { return t.duration }

func (t *LeaseTable) purgeExpiredLocked(now time.Time) int {
	n := 0
	for ip, l := range t.byIP {
		if !now.Before(l.Expires) {
			delete(t.byIP, ip)
			if t.byClient[l.Client] == l {
				delete(t.byClient, l.Client)
			}
			n++
		}
	}
	return n
}

// Expire removes expired leases and returns how many were removed.
func (t *LeaseTable) Expire() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.purgeExpiredLocked(t.now())
}

// Allocate returns a lease for client, reusing its live lease, honoring
// requested if it is in-pool and free (or already the client's), else the
// lowest free address. It returns nil when the pool is exhausted.
func (t *LeaseTable) Allocate(client, hostname string, requested net.IP) *Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.purgeExpiredLocked(now)
	if l, ok := t.byClient[client]; ok && !l.Declined {
		l.Expires = now.Add(t.duration)
		if hostname != "" {
			l.Hostname = hostname
		}
		cp := *l
		return &cp
	}
	choose := func(v uint32) *Lease {
		l := &Lease{IP: u32ToIP(v), Client: client, Hostname: hostname,
			Expires: now.Add(t.duration), Offered: true}
		t.byClient[client] = l
		t.byIP[v] = l
		cp := *l
		return &cp
	}
	if requested != nil {
		if v := ipToU32(requested); v >= t.start && v <= t.end {
			if _, taken := t.byIP[v]; !taken {
				return choose(v)
			}
		}
	}
	for v := t.start; v <= t.end; v++ {
		if _, taken := t.byIP[v]; !taken {
			return choose(v)
		}
		if v == 0xffffffff {
			break
		}
	}
	return nil
}

// Confirm marks a client's offered lease ACKed and renews it. It returns
// false if the client holds no live lease for ip.
func (t *LeaseTable) Confirm(client string, ip net.IP) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.purgeExpiredLocked(now)
	l, ok := t.byClient[client]
	if !ok || l.Declined || (ip != nil && !l.IP.Equal(ip)) {
		return false
	}
	l.Offered = false
	l.Expires = now.Add(t.duration)
	return true
}

// Release frees the client's lease (DHCPRELEASE). Returns whether one existed.
func (t *LeaseTable) Release(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l, ok := t.byClient[client]
	if !ok {
		return false
	}
	delete(t.byClient, client)
	delete(t.byIP, ipToU32(l.IP))
	return true
}

// Decline quarantines ip for one lease duration (DHCPDECLINE: the client
// found the address in use). The declining client's lease is dropped.
func (t *LeaseTable) Decline(client string, ip net.IP) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if l, ok := t.byClient[client]; ok {
		delete(t.byClient, client)
		if ip == nil {
			ip = l.IP
		}
	}
	if ip == nil {
		return
	}
	v := ipToU32(ip)
	t.byIP[v] = &Lease{IP: u32ToIP(v), Client: client, Declined: true,
		Expires: now.Add(t.duration)}
}

// Lookup returns a copy of the client's live lease, or nil.
func (t *LeaseTable) Lookup(client string) *Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeExpiredLocked(t.now())
	if l, ok := t.byClient[client]; ok {
		cp := *l
		return &cp
	}
	return nil
}

// Leases returns copies of all live leases (incl. declined), sorted by IP.
func (t *LeaseTable) Leases() []Lease {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.purgeExpiredLocked(t.now())
	out := make([]Lease, 0, len(t.byIP))
	for _, l := range t.byIP {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return ipToU32(out[i].IP) < ipToU32(out[j].IP) })
	return out
}

// --- Server logic over a lease table ---

// Server is a DHCP server subset over a LeaseTable.
type Server struct {
	Table      *LeaseTable
	ServerIP   net.IP
	SubnetMask net.IP // default 255.255.255.0
	Router     net.IP // default ServerIP
	DNS        []net.IP
}

// MakeNak builds a DHCPNAK for req.
func MakeNak(req *Packet, serverIP net.IP) *Packet {
	p := &Packet{Op: 2, Htype: req.Htype, Hlen: req.Hlen, XID: req.XID,
		Flags: req.Flags, Giaddr: req.Giaddr, Chaddr: req.Chaddr,
		Ciaddr: net.IPv4zero, Yiaddr: net.IPv4zero, Siaddr: net.IPv4zero}
	p.SetOption(OptMessageType, []byte{Nak})
	p.SetOption(OptServerID, ipBytes(serverIP))
	echoRelay(req, p)
	return p
}

// echoRelay copies option 82 from request to reply: RFC 3046 requires the
// server to echo it so the relay agent can identify the circuit.
func echoRelay(req, resp *Packet) {
	if v, ok := req.Options[OptRelayAgent]; ok {
		resp.SetOption(OptRelayAgent, v)
	}
}

func (s *Server) configPacket(req *Packet, msgType byte, yiaddr net.IP, withLease bool) *Packet {
	p := &Packet{Op: 2, Htype: req.Htype, Hlen: req.Hlen, XID: req.XID,
		Flags: req.Flags, Yiaddr: yiaddr, Siaddr: s.ServerIP, Giaddr: req.Giaddr,
		Chaddr: req.Chaddr, Ciaddr: net.IPv4zero}
	p.SetOption(OptMessageType, []byte{msgType})
	p.SetOption(OptServerID, ipBytes(s.ServerIP))
	if withLease {
		lease := make([]byte, 4)
		binary.BigEndian.PutUint32(lease, uint32(s.Table.Duration()/time.Second))
		p.SetOption(OptLeaseTime, lease)
	}
	mask := s.SubnetMask
	if mask == nil {
		mask = net.IPv4(255, 255, 255, 0)
	}
	p.SetOption(OptSubnetMask, ipBytes(mask))
	router := s.Router
	if router == nil {
		router = s.ServerIP
	}
	p.SetOption(OptRouter, ipBytes(router))
	var dns []byte
	for _, d := range s.DNS {
		dns = append(dns, ipBytes(d)...)
	}
	if len(dns) == 0 {
		dns = ipBytes(s.ServerIP)
	}
	p.SetOption(OptDNS, dns)
	echoRelay(req, p)
	return p
}

// HandlePacket maps one client packet to a reply packet, or nil for no
// reply (DECLINE/RELEASE, pool exhausted, unknown type):
//
//	Discover -> Offer (address reserved), Request -> Ack/Nak,
//	Decline -> quarantine, Release -> free, Inform -> Ack with
//	configuration only (yiaddr zero, no lease time; RFC 2131 §4.3.5).
func (s *Server) HandlePacket(req *Packet) *Packet {
	if req == nil || req.Op != 1 || s.Table == nil {
		return nil
	}
	client := req.ClientKey()
	hostname := string(req.Options[OptHostname])
	switch req.MessageType() {
	case Discover:
		lease := s.Table.Allocate(client, hostname, req.RequestedIP())
		if lease == nil {
			return nil // pool exhausted: stay silent
		}
		return s.configPacket(req, Offer, lease.IP, true)
	case Request:
		want := req.RequestedIP()
		if want == nil && req.Ciaddr != nil && !req.Ciaddr.IsUnspecified() {
			want = req.Ciaddr // renewal
		}
		// Selecting state: client names another server -> withdraw offer.
		if sid := req.Options[OptServerID]; len(sid) == 4 &&
			!net.IPv4(sid[0], sid[1], sid[2], sid[3]).Equal(s.ServerIP) {
			if l := s.Table.Lookup(client); l != nil && l.Offered {
				s.Table.Release(client)
			}
			return nil
		}
		if want == nil {
			if l := s.Table.Lookup(client); l != nil {
				want = l.IP
			}
		}
		if want == nil || !s.Table.Confirm(client, want) {
			// No matching lease: try allocating the requested address
			// (init-reboot), else NAK.
			if want != nil {
				prior := s.Table.Lookup(client)
				if lease := s.Table.Allocate(client, hostname, want); lease != nil {
					if lease.IP.Equal(want) && s.Table.Confirm(client, want) {
						return s.configPacket(req, Ack, want, true)
					}
					if prior == nil {
						s.Table.Release(client) // don't leak a wrong reservation
					}
				}
			}
			return MakeNak(req, s.ServerIP)
		}
		return s.configPacket(req, Ack, want, true)
	case Decline:
		s.Table.Decline(client, req.RequestedIP())
		return nil
	case Release:
		s.Table.Release(client)
		return nil
	case Inform:
		return s.configPacket(req, Ack, net.IPv4zero, false)
	}
	return nil
}
