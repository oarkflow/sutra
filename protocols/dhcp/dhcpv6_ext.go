package dhcp

// DHCPv6 relay agents (RFC 8415 §19), IA_PD prefix delegation
// (RFC 8415 §21.21/§21.22, originally RFC 3633) and rapid-commit
// (RFC 8415 §21.14): the v0.4.0 additions to dhcpv6.go.
//
// Honest limits: one delegated prefix per IA_PD, one prefix pool,
// no relay options beyond Interface-ID/Relay-Message interpretation
// (others are preserved verbatim), no authentication, prefix leases
// are in-memory only like address leases.

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"net"
	"sort"
	"time"
)

// --- Relay messages (RFC 8415 §7.2/§19) ---

// V6RelayMessage is a Relay-Forward (12) or Relay-Reply (13)
// message: type, hop-count, link-address, peer-address, options
// (the encapsulated client/server message rides in a Relay-Message
// option, code 9).
type V6RelayMessage struct {
	Type        uint8 // V6RelayForward or V6RelayReply
	HopCount    uint8
	LinkAddress net.IP // 16 bytes; relay's address on the client link
	PeerAddress net.IP // 16 bytes; client (or previous relay) address
	Options     []V6Option
}

// Encode serializes the relay message.
func (m *V6RelayMessage) Encode() ([]byte, error) {
	if m.Type != V6RelayForward && m.Type != V6RelayReply {
		return nil, malformed("dhcpv6 relay message type %d", m.Type)
	}
	link, peer := m.LinkAddress.To16(), m.PeerAddress.To16()
	if link == nil || peer == nil ||
		m.LinkAddress.To4() != nil || m.PeerAddress.To4() != nil {
		return nil, malformed("dhcpv6 relay addresses must be IPv6")
	}
	out := []byte{m.Type, m.HopCount}
	out = append(out, link...)
	out = append(out, peer...)
	opts, err := EncodeV6Options(m.Options)
	if err != nil {
		return nil, err
	}
	return append(out, opts...), nil
}

// DecodeV6RelayMessage parses a Relay-Forward/Relay-Reply datagram.
func DecodeV6RelayMessage(b []byte) (*V6RelayMessage, error) {
	if len(b) < 34 {
		return nil, malformed("dhcpv6 relay message too short (%d < 34)", len(b))
	}
	if b[0] != V6RelayForward && b[0] != V6RelayReply {
		return nil, malformed("dhcpv6 message type %d is not a relay message", b[0])
	}
	opts, err := DecodeV6Options(b[34:])
	if err != nil {
		return nil, err
	}
	return &V6RelayMessage{
		Type: b[0], HopCount: b[1],
		LinkAddress: append(net.IP(nil), b[2:18]...),
		PeerAddress: append(net.IP(nil), b[18:34]...),
		Options:     opts,
	}, nil
}

// IsRelayMessage reports whether a datagram is Relay-Forward/Reply.
func IsRelayMessage(b []byte) bool {
	return len(b) > 0 && (b[0] == V6RelayForward || b[0] == V6RelayReply)
}

// Inner returns the encapsulated message bytes (Relay-Message
// option), which may itself be a relay message when relays chain.
func (m *V6RelayMessage) Inner() ([]byte, bool) {
	for _, o := range m.Options {
		if o.Code == V6OptRelayMsg {
			return append([]byte(nil), o.Data...), true
		}
	}
	return nil, false
}

// InterfaceID returns the Interface-ID option (code 18), if present.
func (m *V6RelayMessage) InterfaceID() ([]byte, bool) {
	for _, o := range m.Options {
		if o.Code == V6OptInterfaceID {
			return append([]byte(nil), o.Data...), true
		}
	}
	return nil, false
}

// WrapRelayForward encapsulates a client message (or an inner
// Relay-Forward, when relays chain) in a new Relay-Forward header.
// interfaceID may be nil.
func WrapRelayForward(inner []byte, hopCount uint8, link, peer net.IP, interfaceID []byte) ([]byte, error) {
	m := &V6RelayMessage{Type: V6RelayForward, HopCount: hopCount,
		LinkAddress: link, PeerAddress: peer}
	if interfaceID != nil {
		m.Options = append(m.Options,
			V6Option{Code: V6OptInterfaceID, Data: append([]byte(nil), interfaceID...)})
	}
	m.Options = append(m.Options,
		V6Option{Code: V6OptRelayMsg, Data: append([]byte(nil), inner...)})
	return m.Encode()
}

// relayReplyFor wraps a server reply in a Relay-Reply mirroring the
// Relay-Forward it answers (same addresses, Interface-ID copied,
// other relay options dropped per RFC 8415 §19.2).
func relayReplyFor(fwd *V6RelayMessage, innerReply []byte) ([]byte, error) {
	m := &V6RelayMessage{Type: V6RelayReply, HopCount: fwd.HopCount,
		LinkAddress: fwd.LinkAddress, PeerAddress: fwd.PeerAddress}
	if id, ok := fwd.InterfaceID(); ok {
		m.Options = append(m.Options, V6Option{Code: V6OptInterfaceID, Data: id})
	}
	m.Options = append(m.Options,
		V6Option{Code: V6OptRelayMsg, Data: innerReply})
	return m.Encode()
}

// MaxRelayHopCount is the RFC 8415 §19.1.1 discard threshold:
// Relay-Forward messages with hop-count >= 32 are dropped.
const MaxRelayHopCount = 32

// HandleRelayDatagram processes one Relay-Forward datagram: it
// unwraps (recursing through chained relays), runs the inner client
// message through HandleMessage, and wraps the reply in Relay-Reply
// headers mirroring each level. Nil means drop (hop limit, malformed
// encapsulation, or no reply to the inner message).
func (s *V6Server) HandleRelayDatagram(raw []byte) []byte {
	fwd, err := DecodeV6RelayMessage(raw)
	if err != nil || fwd.Type != V6RelayForward {
		return nil
	}
	if fwd.HopCount >= MaxRelayHopCount {
		return nil
	}
	inner, ok := fwd.Inner()
	if !ok {
		return nil
	}
	var innerReply []byte
	if IsRelayMessage(inner) {
		innerReply = s.HandleRelayDatagram(inner)
	} else {
		innerReply = s.HandleDatagram(inner)
	}
	if innerReply == nil {
		return nil
	}
	out, err := relayReplyFor(fwd, innerReply)
	if err != nil {
		return nil
	}
	return out
}

// UnwrapRelayReply is the relay-agent side: given a Relay-Reply
// datagram addressed to this relay, it returns the inner message to
// forward toward PeerAddress and the Interface-ID to send it on
// (nil when absent). Nested Relay-Replies are returned as the inner
// message for the next relay to unwrap.
func UnwrapRelayReply(raw []byte) (inner []byte, peer net.IP, interfaceID []byte, err error) {
	m, err := DecodeV6RelayMessage(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	if m.Type != V6RelayReply {
		return nil, nil, nil, malformed("dhcpv6 message type %d is not Relay-Reply", m.Type)
	}
	inner, ok := m.Inner()
	if !ok {
		return nil, nil, nil, malformed("dhcpv6 Relay-Reply without Relay-Message option")
	}
	id, _ := m.InterfaceID()
	return inner, m.PeerAddress, id, nil
}

// --- Rapid commit (RFC 8415 §21.14) ---

// HasRapidCommit reports whether the message carries the
// Rapid Commit option.
func (m *V6Message) HasRapidCommit() bool {
	_, ok := m.Option(V6OptRapidCommit)
	return ok
}

// AddRapidCommit adds the (empty) Rapid Commit option.
func (m *V6Message) AddRapidCommit() {
	if !m.HasRapidCommit() {
		m.AddOption(V6OptRapidCommit, nil)
	}
}

// NewV6SolicitRapidCommit builds a Solicit requesting the
// two-message rapid-commit exchange.
func NewV6SolicitRapidCommit(xid uint32, clientDUID []byte, iaid uint32, requested net.IP) *V6Message {
	m := NewV6Solicit(xid, clientDUID, iaid, requested)
	m.AddRapidCommit()
	return m
}

// --- IA_PD / IA Prefix (RFC 8415 §21.21/§21.22) ---

// IAPrefix is one delegated prefix inside an IA_PD.
type IAPrefix struct {
	PreferredLifetime uint32
	ValidLifetime     uint32
	PrefixLength      uint8
	Prefix            net.IP // 16 bytes, masked to PrefixLength
	SubOptions        []V6Option
}

// Encode encodes the IA Prefix option data.
func (p *IAPrefix) Encode() ([]byte, error) {
	ip := p.Prefix.To16()
	if ip == nil || p.Prefix.To4() != nil {
		return nil, malformed("IA Prefix needs an IPv6 prefix, got %v", p.Prefix)
	}
	if p.PrefixLength > 128 {
		return nil, malformed("IA Prefix length %d > 128", p.PrefixLength)
	}
	out := binary.BigEndian.AppendUint32(nil, p.PreferredLifetime)
	out = binary.BigEndian.AppendUint32(out, p.ValidLifetime)
	out = append(out, p.PrefixLength)
	out = append(out, ip...)
	sub, err := EncodeV6Options(p.SubOptions)
	if err != nil {
		return nil, err
	}
	return append(out, sub...), nil
}

// DecodeIAPrefix parses IA Prefix option data.
func DecodeIAPrefix(b []byte) (*IAPrefix, error) {
	if len(b) < 25 {
		return nil, malformed("IA Prefix too short (%d < 25)", len(b))
	}
	sub, err := DecodeV6Options(b[25:])
	if err != nil {
		return nil, err
	}
	return &IAPrefix{
		PreferredLifetime: binary.BigEndian.Uint32(b),
		ValidLifetime:     binary.BigEndian.Uint32(b[4:]),
		PrefixLength:      b[8],
		Prefix:            append(net.IP(nil), b[9:25]...),
		SubOptions:        sub,
	}, nil
}

// String renders "2001:db8:1::/56".
func (p *IAPrefix) String() string {
	return (&net.IPNet{IP: p.Prefix, Mask: net.CIDRMask(int(p.PrefixLength), 128)}).String()
}

// IAPD is an Identity Association for Prefix Delegation option.
type IAPD struct {
	IAID       uint32
	T1         uint32
	T2         uint32
	Prefixes   []IAPrefix
	SubOptions []V6Option // e.g. Status Code when no prefix is available
}

// Status returns the IA_PD-level status sub-option, if present.
func (ia *IAPD) Status() (V6Status, bool) {
	for _, o := range ia.SubOptions {
		if o.Code == V6OptStatusCode {
			if s, err := DecodeV6Status(o.Data); err == nil {
				return s, true
			}
		}
	}
	return V6Status{}, false
}

// Encode encodes the IA_PD option data.
func (ia *IAPD) Encode() ([]byte, error) {
	out := binary.BigEndian.AppendUint32(nil, ia.IAID)
	out = binary.BigEndian.AppendUint32(out, ia.T1)
	out = binary.BigEndian.AppendUint32(out, ia.T2)
	for i := range ia.Prefixes {
		data, err := ia.Prefixes[i].Encode()
		if err != nil {
			return nil, err
		}
		enc, err := EncodeV6Options([]V6Option{{Code: V6OptIAPrefix, Data: data}})
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	sub, err := EncodeV6Options(ia.SubOptions)
	if err != nil {
		return nil, err
	}
	return append(out, sub...), nil
}

// DecodeIAPD parses IA_PD option data.
func DecodeIAPD(b []byte) (*IAPD, error) {
	if len(b) < 12 {
		return nil, malformed("IA_PD too short (%d < 12)", len(b))
	}
	ia := &IAPD{IAID: binary.BigEndian.Uint32(b),
		T1: binary.BigEndian.Uint32(b[4:]), T2: binary.BigEndian.Uint32(b[8:])}
	sub, err := DecodeV6Options(b[12:])
	if err != nil {
		return nil, err
	}
	for _, o := range sub {
		if o.Code == V6OptIAPrefix {
			p, err := DecodeIAPrefix(o.Data)
			if err != nil {
				return nil, err
			}
			ia.Prefixes = append(ia.Prefixes, *p)
		} else {
			ia.SubOptions = append(ia.SubOptions, o)
		}
	}
	return ia, nil
}

// IAPDs returns all IA_PD options of the message, decoded.
func (m *V6Message) IAPDs() ([]*IAPD, error) {
	var out []*IAPD
	for _, o := range m.OptionsByCode(V6OptIAPD) {
		ia, err := DecodeIAPD(o.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, ia)
	}
	return out, nil
}

// AddIAPD appends an IA_PD option.
func (m *V6Message) AddIAPD(ia *IAPD) error {
	data, err := ia.Encode()
	if err != nil {
		return err
	}
	m.AddOption(V6OptIAPD, data)
	return nil
}

// V6PrefixLease is one delegated-prefix lease.
type V6PrefixLease struct {
	ClientDUID   []byte
	IAID         uint32
	Prefix       net.IP
	PrefixLength uint8
	Expires      time.Time
	Offered      bool // advertised but not yet requested
}

// PrefixLeases returns a snapshot of prefix leases, sorted by prefix.
func (s *V6Server) PrefixLeases() []V6PrefixLease {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgePDLocked(s.now())
	var out []V6PrefixLease
	for _, l := range s.pdLeases {
		cp := *l
		cp.ClientDUID = append([]byte(nil), l.ClientDUID...)
		cp.Prefix = append(net.IP(nil), l.Prefix...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].Prefix.To16(), out[j].Prefix.To16()) < 0
	})
	return out
}

func (s *V6Server) purgePDLocked(now time.Time) {
	for key, l := range s.pdLeases {
		if !now.Before(l.Expires) {
			delete(s.pdLeases, key)
			if s.byPrefix[l.Prefix.String()] == l {
				delete(s.byPrefix, l.Prefix.String())
			}
		}
	}
}

// allocatePrefixLocked returns a prefix lease for (duid, iaid) from
// the configured pool [PrefixPool/PrefixPoolLen] carved into
// DelegatedLen subnets, honoring a requested hint when it is a free
// in-pool subnet of the delegated length. Nil when PD is not
// configured or the pool is exhausted. Caller holds s.mu.
func (s *V6Server) allocatePrefixLocked(duid []byte, iaid uint32, hint *IAPrefix, offered bool) *V6PrefixLease {
	if s.PrefixPool == nil || s.PrefixPool.To16() == nil ||
		s.PrefixPool.To4() != nil || s.DelegatedLen <= 0 ||
		s.DelegatedLen > 128 || s.PrefixPoolLen < 0 ||
		s.PrefixPoolLen > s.DelegatedLen {
		return nil
	}
	now := s.now()
	if s.pdLeases == nil {
		s.pdLeases = map[string]*V6PrefixLease{}
		s.byPrefix = map[string]*V6PrefixLease{}
	}
	s.purgePDLocked(now)
	key := v6LeaseKey(duid, iaid)
	_, valid, _, _ := s.lifetimes()
	if l, ok := s.pdLeases[key]; ok {
		l.Expires = now.Add(time.Duration(valid) * time.Second)
		if !offered {
			l.Offered = false
		}
		return l
	}
	poolBase := ipToBig(s.PrefixPool.Mask(net.CIDRMask(s.PrefixPoolLen, 128)))
	subnetSize := new(big.Int).Lsh(big.NewInt(1), uint(128-s.DelegatedLen))
	poolSize := new(big.Int).Lsh(big.NewInt(1), uint(128-s.PrefixPoolLen))
	try := func(candidate *big.Int) *V6PrefixLease {
		if candidate.Cmp(poolBase) < 0 ||
			new(big.Int).Add(candidate, subnetSize).Cmp(
				new(big.Int).Add(poolBase, poolSize)) > 0 {
			return nil
		}
		// Candidate must be aligned to the delegated length.
		if new(big.Int).Mod(candidate, subnetSize).Sign() != 0 {
			return nil
		}
		ip := bigToIP(candidate)
		if _, taken := s.byPrefix[ip.String()]; taken {
			return nil
		}
		l := &V6PrefixLease{
			ClientDUID: append([]byte(nil), duid...), IAID: iaid,
			Prefix: ip, PrefixLength: uint8(s.DelegatedLen),
			Expires: now.Add(time.Duration(valid) * time.Second),
			Offered: offered,
		}
		s.pdLeases[key] = l
		s.byPrefix[ip.String()] = l
		return l
	}
	if hint != nil && int(hint.PrefixLength) == s.DelegatedLen &&
		hint.Prefix.To16() != nil && hint.Prefix.To4() == nil {
		if l := try(ipToBig(hint.Prefix)); l != nil {
			return l
		}
	}
	for off := big.NewInt(0); off.Cmp(poolSize) < 0; off.Add(off, subnetSize) {
		if l := try(new(big.Int).Add(poolBase, off)); l != nil {
			return l
		}
	}
	return nil
}

// iaPDForLease builds the IA_PD to return (NoPrefixAvail status when
// lease is nil).
func (s *V6Server) iaPDForLease(iaid uint32, lease *V6PrefixLease) *IAPD {
	preferred, valid, t1, t2 := s.lifetimes()
	ia := &IAPD{IAID: iaid, T1: t1, T2: t2}
	if lease == nil {
		ia.SubOptions = append(ia.SubOptions, V6Option{
			Code: V6OptStatusCode,
			Data: V6Status{Code: V6StatusNoPrefixAvail,
				Message: "no prefix available"}.Encode(),
		})
		return ia
	}
	ia.Prefixes = append(ia.Prefixes, IAPrefix{
		PreferredLifetime: preferred, ValidLifetime: valid,
		PrefixLength: lease.PrefixLength, Prefix: lease.Prefix})
	return ia
}

// addIAPDs allocates/renews prefixes for each requested IA_PD and
// appends the resulting IA_PD options to resp. Caller holds s.mu.
func (s *V6Server) addIAPDs(resp *V6Message, duid []byte, iapds []*IAPD, offered bool) {
	for _, ia := range iapds {
		var hint *IAPrefix
		if len(ia.Prefixes) > 0 {
			hint = &ia.Prefixes[0]
		}
		lease := s.allocatePrefixLocked(duid, ia.IAID, hint, offered)
		_ = resp.AddIAPD(s.iaPDForLease(ia.IAID, lease))
	}
}

// releaseIAPDs drops prefix leases named by a Release. Caller holds s.mu.
func (s *V6Server) releaseIAPDs(duid []byte, iapds []*IAPD) {
	for _, ia := range iapds {
		key := v6LeaseKey(duid, ia.IAID)
		if lease, ok := s.pdLeases[key]; ok {
			delete(s.pdLeases, key)
			delete(s.byPrefix, lease.Prefix.String())
		}
	}
}
