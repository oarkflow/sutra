package dhcp

// DHCPv6 subset (RFC 8415): message + option codec, DUIDs, IA_NA/IAAddr,
// a lease-table server (Solicit/Advertise, Request/Renew/Rebind/Reply,
// Confirm, Release, Decline, Information-Request) and client message
// builders. Relay agents, IA_PD prefix delegation and rapid-commit
// live in dhcpv6_ext.go. Honest limits: no authentication option,
// one address pool and one prefix pool, leases are
// in-memory only, and the server is driven per-datagram
// (HandleDatagram) so tests need no UDP sockets; ServeUDP6 is a thin
// socket wrapper around it.

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"net"
	"sort"
	"sync"
	"time"
)

// DHCPv6 message types (RFC 8415 §7.3). Names are prefixed V6 to avoid
// colliding with the DHCPv4 message-type constants.
const (
	V6Solicit      = 1
	V6Advertise    = 2
	V6Request      = 3
	V6Confirm      = 4
	V6Renew        = 5
	V6Rebind       = 6
	V6Reply        = 7
	V6Release      = 8
	V6Decline      = 9
	V6Reconfigure  = 10
	V6InfoRequest  = 11
	V6RelayForward = 12
	V6RelayReply   = 13
)

// DHCPv6 option codes (RFC 8415 §21, RFC 3646).
const (
	V6OptClientID     = 1
	V6OptServerID     = 2
	V6OptIANA         = 3
	V6OptIATA         = 4
	V6OptIAAddr       = 5
	V6OptORO          = 6 // Option Request Option
	V6OptPreference   = 7
	V6OptElapsedTime  = 8
	V6OptRelayMsg     = 9
	V6OptAuth         = 11
	V6OptUnicast      = 12
	V6OptStatusCode   = 13
	V6OptRapidCommit  = 14
	V6OptUserClass    = 15
	V6OptVendorClass  = 16
	V6OptVendorOpts   = 17
	V6OptInterfaceID  = 18
	V6OptReconfMsg    = 19
	V6OptReconfAccept = 20
	V6OptDNSServers   = 23
	V6OptDomainList   = 24
	V6OptIAPD         = 25
	V6OptIAPrefix     = 26
	V6OptSolMaxRT     = 82
	V6OptInfMaxRT     = 83
)

// DHCPv6 status codes (RFC 8415 §21.13).
const (
	V6StatusSuccess       = 0
	V6StatusUnspecFail    = 1
	V6StatusNoAddrsAvail  = 2
	V6StatusNoBinding     = 3
	V6StatusNotOnLink     = 4
	V6StatusUseMulticast  = 5
	V6StatusNoPrefixAvail = 6
)

// V6Option is one DHCPv6 option (code + opaque data). Sub-options of
// IA_NA/IAAddr use the same shape.
type V6Option struct {
	Code uint16
	Data []byte
}

// EncodeV6Options serializes options in order.
func EncodeV6Options(opts []V6Option) ([]byte, error) {
	var out []byte
	for _, o := range opts {
		if len(o.Data) > 0xffff {
			return nil, malformed("dhcpv6 option %d too long (%d)", o.Code, len(o.Data))
		}
		out = binary.BigEndian.AppendUint16(out, o.Code)
		out = binary.BigEndian.AppendUint16(out, uint16(len(o.Data)))
		out = append(out, o.Data...)
	}
	return out, nil
}

// DecodeV6Options parses an option area, preserving order and duplicates.
func DecodeV6Options(b []byte) ([]V6Option, error) {
	var out []V6Option
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, malformed("truncated dhcpv6 option header")
		}
		code := binary.BigEndian.Uint16(b)
		l := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil, malformed("dhcpv6 option %d length %d exceeds message", code, l)
		}
		out = append(out, V6Option{Code: code,
			Data: append([]byte(nil), b[4:4+l]...)})
		b = b[4+l:]
	}
	return out, nil
}

// V6Message is one DHCPv6 client/server message (relay messages have
// a different header; see V6RelayMessage in dhcpv6_ext.go).
type V6Message struct {
	Type          uint8
	TransactionID uint32 // 24 bits on the wire
	Options       []V6Option
}

// Encode serializes the message: type, 3-byte transaction ID, options.
func (m *V6Message) Encode() ([]byte, error) {
	if m == nil || m.Type == 0 {
		return nil, malformed("dhcpv6 message without type")
	}
	if m.TransactionID > 0xffffff {
		return nil, malformed("dhcpv6 transaction id %#x exceeds 24 bits", m.TransactionID)
	}
	opts, err := EncodeV6Options(m.Options)
	if err != nil {
		return nil, err
	}
	out := []byte{m.Type, byte(m.TransactionID >> 16),
		byte(m.TransactionID >> 8), byte(m.TransactionID)}
	return append(out, opts...), nil
}

// DecodeV6Message parses one DHCPv6 message.
func DecodeV6Message(b []byte) (*V6Message, error) {
	if len(b) < 4 {
		return nil, malformed("dhcpv6 message too short (%d < 4)", len(b))
	}
	if b[0] == V6RelayForward || b[0] == V6RelayReply {
		return nil, malformed("dhcpv6 relay message: use DecodeV6RelayMessage")
	}
	opts, err := DecodeV6Options(b[4:])
	if err != nil {
		return nil, err
	}
	return &V6Message{
		Type:          b[0],
		TransactionID: uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]),
		Options:       opts,
	}, nil
}

// AddOption appends an option (duplicates allowed, as on the wire).
func (m *V6Message) AddOption(code uint16, data []byte) {
	m.Options = append(m.Options, V6Option{Code: code,
		Data: append([]byte(nil), data...)})
}

// SetOption replaces all options with code by a single one.
func (m *V6Message) SetOption(code uint16, data []byte) {
	kept := m.Options[:0]
	for _, o := range m.Options {
		if o.Code != code {
			kept = append(kept, o)
		}
	}
	m.Options = kept
	m.AddOption(code, data)
}

// OptionsByCode returns all options with the given code.
func (m *V6Message) OptionsByCode(code uint16) []V6Option {
	var out []V6Option
	for _, o := range m.Options {
		if o.Code == code {
			out = append(out, o)
		}
	}
	return out
}

// Option returns the first option with code, if any.
func (m *V6Message) Option(code uint16) (V6Option, bool) {
	for _, o := range m.Options {
		if o.Code == code {
			return o, true
		}
	}
	return V6Option{}, false
}

// ClientDUID / ServerDUID return the DUID bytes of the Client/Server
// Identifier option, or nil.
func (m *V6Message) ClientDUID() []byte {
	if o, ok := m.Option(V6OptClientID); ok {
		return o.Data
	}
	return nil
}

// ServerDUID is ClientDUID for the Server Identifier option.
func (m *V6Message) ServerDUID() []byte {
	if o, ok := m.Option(V6OptServerID); ok {
		return o.Data
	}
	return nil
}

// --- DUIDs (RFC 8415 §11) ---

// DUID types.
const (
	DUIDLLT  = 1 // link-layer address + time
	DUIDEN   = 2 // enterprise number + identifier
	DUIDLL   = 3 // link-layer address
	DUIDUUID = 4 // RFC 6355
)

// DUIDLLAddress builds a DUID-LL (type 3) for a hardware address;
// hardwareType 1 = Ethernet.
func DUIDLLAddress(hardwareType uint16, mac net.HardwareAddr) []byte {
	out := binary.BigEndian.AppendUint16(nil, DUIDLL)
	out = binary.BigEndian.AppendUint16(out, hardwareType)
	return append(out, mac...)
}

// DUIDLLTAddress builds a DUID-LLT (type 1): hardware type, seconds
// since 2000-01-01 UTC (mod 2^32), link-layer address.
func DUIDLLTAddress(hardwareType uint16, mac net.HardwareAddr, t time.Time) []byte {
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	secs := uint32(t.UTC().Sub(epoch) / time.Second)
	out := binary.BigEndian.AppendUint16(nil, DUIDLLT)
	out = binary.BigEndian.AppendUint16(out, hardwareType)
	out = binary.BigEndian.AppendUint32(out, secs)
	return append(out, mac...)
}

// DUIDEnterprise builds a DUID-EN (type 2).
func DUIDEnterprise(enterpriseNumber uint32, id []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, DUIDEN)
	out = binary.BigEndian.AppendUint32(out, enterpriseNumber)
	return append(out, id...)
}

// DUID is a parsed DHCP Unique Identifier.
type DUID struct {
	Type          uint16
	HardwareType  uint16 // LLT/LL
	Time          uint32 // LLT: seconds since 2000-01-01 UTC
	Enterprise    uint32 // EN
	LinkLayerAddr []byte // LLT/LL
	Identifier    []byte // EN/UUID payload
}

// ParseDUID parses DUID bytes.
func ParseDUID(b []byte) (*DUID, error) {
	if len(b) < 2 {
		return nil, malformed("DUID too short (%d)", len(b))
	}
	d := &DUID{Type: binary.BigEndian.Uint16(b)}
	switch d.Type {
	case DUIDLLT:
		if len(b) < 8 {
			return nil, malformed("DUID-LLT too short (%d)", len(b))
		}
		d.HardwareType = binary.BigEndian.Uint16(b[2:])
		d.Time = binary.BigEndian.Uint32(b[4:])
		d.LinkLayerAddr = append([]byte(nil), b[8:]...)
	case DUIDEN:
		if len(b) < 6 {
			return nil, malformed("DUID-EN too short (%d)", len(b))
		}
		d.Enterprise = binary.BigEndian.Uint32(b[2:])
		d.Identifier = append([]byte(nil), b[6:]...)
	case DUIDLL:
		if len(b) < 4 {
			return nil, malformed("DUID-LL too short (%d)", len(b))
		}
		d.HardwareType = binary.BigEndian.Uint16(b[2:])
		d.LinkLayerAddr = append([]byte(nil), b[4:]...)
	case DUIDUUID:
		if len(b) != 18 {
			return nil, malformed("DUID-UUID length %d, want 18", len(b))
		}
		d.Identifier = append([]byte(nil), b[2:]...)
	default:
		return nil, malformed("unknown DUID type %d", d.Type)
	}
	return d, nil
}

// --- IA_NA / IAAddr / Status Code ---

// V6Status is a Status Code option value.
type V6Status struct {
	Code    uint16
	Message string
}

// Encode encodes the status-code option data.
func (s V6Status) Encode() []byte {
	return append(binary.BigEndian.AppendUint16(nil, s.Code), s.Message...)
}

// DecodeV6Status parses status-code option data.
func DecodeV6Status(b []byte) (V6Status, error) {
	if len(b) < 2 {
		return V6Status{}, malformed("status code option too short")
	}
	return V6Status{Code: binary.BigEndian.Uint16(b), Message: string(b[2:])}, nil
}

// IAAddr is an IA Address option: one IPv6 address with lifetimes and
// sub-options (a Status Code sub-option may ride here).
type IAAddr struct {
	IP                net.IP // 16 bytes
	PreferredLifetime uint32 // seconds; 0xffffffff = infinity
	ValidLifetime     uint32
	SubOptions        []V6Option
}

// Status returns the IAAddr's status sub-option, if present.
func (a *IAAddr) Status() (V6Status, bool) {
	for _, o := range a.SubOptions {
		if o.Code == V6OptStatusCode {
			if s, err := DecodeV6Status(o.Data); err == nil {
				return s, true
			}
		}
	}
	return V6Status{}, false
}

// Encode encodes the IAAddr option data.
func (a *IAAddr) Encode() ([]byte, error) {
	ip := a.IP.To16()
	if ip == nil || a.IP.To4() != nil {
		return nil, malformed("IAAddr needs an IPv6 address, got %v", a.IP)
	}
	out := append([]byte(nil), ip...)
	out = binary.BigEndian.AppendUint32(out, a.PreferredLifetime)
	out = binary.BigEndian.AppendUint32(out, a.ValidLifetime)
	sub, err := EncodeV6Options(a.SubOptions)
	if err != nil {
		return nil, err
	}
	return append(out, sub...), nil
}

// DecodeIAAddr parses IAAddr option data.
func DecodeIAAddr(b []byte) (*IAAddr, error) {
	if len(b) < 24 {
		return nil, malformed("IAAddr too short (%d < 24)", len(b))
	}
	sub, err := DecodeV6Options(b[24:])
	if err != nil {
		return nil, err
	}
	return &IAAddr{
		IP:                append(net.IP(nil), b[:16]...),
		PreferredLifetime: binary.BigEndian.Uint32(b[16:]),
		ValidLifetime:     binary.BigEndian.Uint32(b[20:]),
		SubOptions:        sub,
	}, nil
}

// IANA is an Identity Association for Non-temporary Addresses option.
type IANA struct {
	IAID      uint32
	T1        uint32 // renew time, seconds (0 = client discretion)
	T2        uint32 // rebind time, seconds
	Addresses []IAAddr
	// Other sub-options (e.g. a Status Code when no address is
	// available), preserved in wire order after the addresses.
	SubOptions []V6Option
}

// Status returns the IA_NA-level status sub-option, if present.
func (ia *IANA) Status() (V6Status, bool) {
	for _, o := range ia.SubOptions {
		if o.Code == V6OptStatusCode {
			if s, err := DecodeV6Status(o.Data); err == nil {
				return s, true
			}
		}
	}
	return V6Status{}, false
}

// Encode encodes the IA_NA option data.
func (ia *IANA) Encode() ([]byte, error) {
	out := binary.BigEndian.AppendUint32(nil, ia.IAID)
	out = binary.BigEndian.AppendUint32(out, ia.T1)
	out = binary.BigEndian.AppendUint32(out, ia.T2)
	for i := range ia.Addresses {
		data, err := ia.Addresses[i].Encode()
		if err != nil {
			return nil, err
		}
		enc, err := EncodeV6Options([]V6Option{{Code: V6OptIAAddr, Data: data}})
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

// DecodeIANA parses IA_NA option data.
func DecodeIANA(b []byte) (*IANA, error) {
	if len(b) < 12 {
		return nil, malformed("IA_NA too short (%d < 12)", len(b))
	}
	ia := &IANA{
		IAID: binary.BigEndian.Uint32(b),
		T1:   binary.BigEndian.Uint32(b[4:]),
		T2:   binary.BigEndian.Uint32(b[8:]),
	}
	sub, err := DecodeV6Options(b[12:])
	if err != nil {
		return nil, err
	}
	for _, o := range sub {
		if o.Code == V6OptIAAddr {
			addr, err := DecodeIAAddr(o.Data)
			if err != nil {
				return nil, err
			}
			ia.Addresses = append(ia.Addresses, *addr)
		} else {
			ia.SubOptions = append(ia.SubOptions, o)
		}
	}
	return ia, nil
}

// IANAs returns all IA_NA options of the message, decoded. A malformed
// IA_NA is an error.
func (m *V6Message) IANAs() ([]*IANA, error) {
	var out []*IANA
	for _, o := range m.OptionsByCode(V6OptIANA) {
		ia, err := DecodeIANA(o.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, ia)
	}
	return out, nil
}

// AddIANA appends an IA_NA option.
func (m *V6Message) AddIANA(ia *IANA) error {
	data, err := ia.Encode()
	if err != nil {
		return err
	}
	m.AddOption(V6OptIANA, data)
	return nil
}

// Status returns the message-level Status Code option, if present.
func (m *V6Message) Status() (V6Status, bool) {
	if o, ok := m.Option(V6OptStatusCode); ok {
		if s, err := DecodeV6Status(o.Data); err == nil {
			return s, true
		}
	}
	return V6Status{}, false
}

// DNSAddresses returns the DNS Recursive Name Server option addresses.
func (m *V6Message) DNSAddresses() []net.IP {
	var out []net.IP
	if o, ok := m.Option(V6OptDNSServers); ok {
		for i := 0; i+16 <= len(o.Data); i += 16 {
			out = append(out, append(net.IP(nil), o.Data[i:i+16]...))
		}
	}
	return out
}

func dnsOptionData(servers []net.IP) []byte {
	var out []byte
	for _, s := range servers {
		if ip := s.To16(); ip != nil && s.To4() == nil {
			out = append(out, ip...)
		}
	}
	return out
}

// --- Client message builders ---

func v6ClientMessage(typ uint8, xid uint32, clientDUID []byte, iaid uint32,
	requested *IAAddr) *V6Message {
	m := &V6Message{Type: typ, TransactionID: xid}
	m.AddOption(V6OptClientID, clientDUID)
	m.AddOption(V6OptElapsedTime, []byte{0, 0})
	ia := &IANA{IAID: iaid}
	if requested != nil {
		ia.Addresses = append(ia.Addresses, *requested)
	}
	_ = m.AddIANA(ia)
	oro := binary.BigEndian.AppendUint16(nil, V6OptDNSServers)
	oro = binary.BigEndian.AppendUint16(oro, V6OptDomainList)
	m.AddOption(V6OptORO, oro)
	return m
}

// NewV6Solicit builds a Solicit asking for one IA_NA (iaid). A non-nil
// requested address is included as a hint (IAAddr with zero lifetimes).
func NewV6Solicit(xid uint32, clientDUID []byte, iaid uint32, requested net.IP) *V6Message {
	var hint *IAAddr
	if requested != nil {
		hint = &IAAddr{IP: requested}
	}
	return v6ClientMessage(V6Solicit, xid, clientDUID, iaid, hint)
}

// NewV6Request builds a Request for the IA_NA as advertised (pass the
// Advertise's IA_NA, or nil for an empty IA_NA with just iaid).
func NewV6Request(xid uint32, clientDUID, serverDUID []byte, ia *IANA) *V6Message {
	m := &V6Message{Type: V6Request, TransactionID: xid}
	m.AddOption(V6OptClientID, clientDUID)
	m.AddOption(V6OptServerID, serverDUID)
	m.AddOption(V6OptElapsedTime, []byte{0, 0})
	if ia != nil {
		_ = m.AddIANA(ia)
	}
	return m
}

// NewV6Renew builds a Renew (to the leasing server) or, with
// serverDUID nil, a Rebind (to any server).
func NewV6Renew(xid uint32, clientDUID, serverDUID []byte, ia *IANA) *V6Message {
	typ := uint8(V6Renew)
	if serverDUID == nil {
		typ = V6Rebind
	}
	m := &V6Message{Type: typ, TransactionID: xid}
	m.AddOption(V6OptClientID, clientDUID)
	if serverDUID != nil {
		m.AddOption(V6OptServerID, serverDUID)
	}
	m.AddOption(V6OptElapsedTime, []byte{0, 0})
	if ia != nil {
		_ = m.AddIANA(ia)
	}
	return m
}

// NewV6Release builds a Release of the given IA_NA addresses.
func NewV6Release(xid uint32, clientDUID, serverDUID []byte, ia *IANA) *V6Message {
	m := &V6Message{Type: V6Release, TransactionID: xid}
	m.AddOption(V6OptClientID, clientDUID)
	m.AddOption(V6OptServerID, serverDUID)
	if ia != nil {
		_ = m.AddIANA(ia)
	}
	return m
}

// NewV6InfoRequest builds an Information-Request (configuration only,
// no address assignment).
func NewV6InfoRequest(xid uint32, clientDUID []byte) *V6Message {
	m := &V6Message{Type: V6InfoRequest, TransactionID: xid}
	if clientDUID != nil {
		m.AddOption(V6OptClientID, clientDUID)
	}
	m.AddOption(V6OptElapsedTime, []byte{0, 0})
	oro := binary.BigEndian.AppendUint16(nil, V6OptDNSServers)
	oro = binary.BigEndian.AppendUint16(oro, V6OptDomainList)
	m.AddOption(V6OptORO, oro)
	return m
}

// --- Server ---

// V6Lease is one address allocation in the server's lease table.
type V6Lease struct {
	ClientDUID []byte
	IAID       uint32
	IP         net.IP
	Expires    time.Time
	Offered    bool // advertised but not yet requested
	Declined   bool // quarantined after Decline
}

// V6Server is a DHCPv6 server subset over one IPv6 pool [PoolStart,
// PoolEnd]. Zero lifetimes default to preferred 1h / valid 2h, T1/T2 to
// half / 80% of preferred. Safe for concurrent use.
type V6Server struct {
	ServerDUID        []byte
	PoolStart         net.IP
	PoolEnd           net.IP
	PreferredLifetime uint32 // seconds
	ValidLifetime     uint32 // seconds
	T1                uint32 // seconds; 0 = preferred/2
	T2                uint32 // seconds; 0 = preferred*4/5
	Preference        uint8  // Advertise preference value; 0 = omit... (see below)
	DNS               []net.IP
	DomainList        []string
	// RapidCommit enables the two-message exchange: a Solicit with
	// the Rapid Commit option gets a Reply committing the lease
	// immediately instead of an Advertise (RFC 8415 §21.14).
	RapidCommit bool
	// Prefix delegation (IA_PD): PrefixPool/PrefixPoolLen is the
	// pool carved into DelegatedLen subnets (e.g. pool
	// 2001:db8::/48, DelegatedLen 56). Zero DelegatedLen or nil
	// PrefixPool disables PD (IA_PD requests get NoPrefixAvail).
	PrefixPool    net.IP
	PrefixPoolLen int
	DelegatedLen  int
	// Clock supplies "now"; nil means time.Now. Set before use (tests).
	Clock func() time.Time

	mu       sync.Mutex
	leases   map[string]*V6Lease // clientDUID|iaid -> lease
	byIP     map[string]*V6Lease
	pdLeases map[string]*V6PrefixLease // clientDUID|iaid -> prefix lease
	byPrefix map[string]*V6PrefixLease
}

func (s *V6Server) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func (s *V6Server) lifetimes() (preferred, valid, t1, t2 uint32) {
	preferred = s.PreferredLifetime
	if preferred == 0 {
		preferred = 3600
	}
	valid = s.ValidLifetime
	if valid == 0 {
		valid = 2 * preferred
	}
	t1 = s.T1
	if t1 == 0 {
		t1 = preferred / 2
	}
	t2 = s.T2
	if t2 == 0 {
		t2 = preferred * 4 / 5
	}
	return preferred, valid, t1, t2
}

func v6LeaseKey(duid []byte, iaid uint32) string {
	return string(duid) + "|" + string(binary.BigEndian.AppendUint32(nil, iaid))
}

func (s *V6Server) purgeLocked(now time.Time) {
	for key, l := range s.leases {
		if !now.Before(l.Expires) {
			delete(s.leases, key)
			if s.byIP[l.IP.String()] == l {
				delete(s.byIP, l.IP.String())
			}
		}
	}
	// Declined quarantines live only in byIP.
	for ip, l := range s.byIP {
		if l.Declined && !now.Before(l.Expires) {
			delete(s.byIP, ip)
		}
	}
}

func ipToBig(ip net.IP) *big.Int {
	return new(big.Int).SetBytes(ip.To16())
}

func bigToIP(v *big.Int) net.IP {
	b := v.Bytes()
	ip := make(net.IP, 16)
	copy(ip[16-len(b):], b)
	return ip
}

// allocateLocked returns a lease for (duid, iaid), reusing a live one,
// honoring requested when in-pool and free, else the lowest free pool
// address; nil when the pool is exhausted or misconfigured.
func (s *V6Server) allocateLocked(duid []byte, iaid uint32, requested net.IP, offered bool) *V6Lease {
	now := s.now()
	s.purgeLocked(now)
	if s.leases == nil {
		s.leases = map[string]*V6Lease{}
		s.byIP = map[string]*V6Lease{}
	}
	key := v6LeaseKey(duid, iaid)
	if l, ok := s.leases[key]; ok && !l.Declined {
		_, valid, _, _ := s.lifetimes()
		l.Expires = now.Add(time.Duration(valid) * time.Second)
		if !offered {
			l.Offered = false
		}
		return l
	}
	if s.PoolStart == nil || s.PoolEnd == nil ||
		s.PoolStart.To16() == nil || s.PoolEnd.To16() == nil ||
		s.PoolStart.To4() != nil || s.PoolEnd.To4() != nil {
		return nil
	}
	start, end := ipToBig(s.PoolStart), ipToBig(s.PoolEnd)
	if end.Cmp(start) < 0 {
		return nil
	}
	choose := func(ip net.IP) *V6Lease {
		_, valid, _, _ := s.lifetimes()
		l := &V6Lease{ClientDUID: append([]byte(nil), duid...), IAID: iaid,
			IP: ip, Expires: now.Add(time.Duration(valid) * time.Second),
			Offered: offered}
		s.leases[key] = l
		s.byIP[ip.String()] = l
		return l
	}
	if requested != nil && requested.To16() != nil && requested.To4() == nil {
		rv := ipToBig(requested)
		if rv.Cmp(start) >= 0 && rv.Cmp(end) <= 0 {
			if _, taken := s.byIP[requested.String()]; !taken {
				return choose(append(net.IP(nil), requested.To16()...))
			}
		}
	}
	for v := new(big.Int).Set(start); v.Cmp(end) <= 0; v.Add(v, big.NewInt(1)) {
		ip := bigToIP(v)
		if _, taken := s.byIP[ip.String()]; !taken {
			return choose(ip)
		}
	}
	return nil
}

// Leases returns copies of live leases sorted by address.
func (s *V6Server) Leases() []V6Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	out := make([]V6Lease, 0, len(s.byIP))
	for _, l := range s.byIP {
		cp := *l
		cp.ClientDUID = append([]byte(nil), l.ClientDUID...)
		cp.IP = append(net.IP(nil), l.IP...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].IP.To16(), out[j].IP.To16()) < 0
	})
	return out
}

func (s *V6Server) replyBase(req *V6Message, typ uint8) *V6Message {
	m := &V6Message{Type: typ, TransactionID: req.TransactionID}
	if duid := req.ClientDUID(); duid != nil {
		m.AddOption(V6OptClientID, duid)
	}
	m.AddOption(V6OptServerID, s.ServerDUID)
	return m
}

func (s *V6Server) addConfigOptions(m *V6Message) {
	if data := dnsOptionData(s.DNS); len(data) > 0 {
		m.AddOption(V6OptDNSServers, data)
	}
	if len(s.DomainList) > 0 {
		var data []byte
		for _, domain := range s.DomainList {
			for _, label := range splitDomainLabels(domain) {
				data = append(data, byte(len(label)))
				data = append(data, label...)
			}
			data = append(data, 0)
		}
		m.AddOption(V6OptDomainList, data)
	}
}

func splitDomainLabels(domain string) []string {
	var out []string
	start := 0
	for i := 0; i < len(domain); i++ {
		if domain[i] == '.' {
			if i > start {
				out = append(out, domain[start:i])
			}
			start = i + 1
		}
	}
	if start < len(domain) {
		out = append(out, domain[start:])
	}
	return out
}

// iaForLease builds the IA_NA to return for a lease (or a NoAddrsAvail
// status IA_NA when lease is nil).
func (s *V6Server) iaForLease(iaid uint32, lease *V6Lease) *IANA {
	preferred, valid, t1, t2 := s.lifetimes()
	ia := &IANA{IAID: iaid, T1: t1, T2: t2}
	if lease == nil {
		ia.SubOptions = append(ia.SubOptions, V6Option{
			Code: V6OptStatusCode,
			Data: V6Status{Code: V6StatusNoAddrsAvail,
				Message: "no addresses available"}.Encode(),
		})
		return ia
	}
	ia.Addresses = append(ia.Addresses, IAAddr{
		IP: lease.IP, PreferredLifetime: preferred, ValidLifetime: valid})
	return ia
}

// HandleMessage maps one client message to a reply message, or nil for
// no reply (unknown type, missing Client Identifier where required,
// Request/Renew naming a different server).
func (s *V6Server) HandleMessage(req *V6Message) *V6Message {
	if req == nil {
		return nil
	}
	duid := req.ClientDUID()
	switch req.Type {
	case V6Solicit, V6Request, V6Renew, V6Rebind, V6Confirm,
		V6Release, V6Decline, V6InfoRequest:
	default:
		return nil
	}
	if duid == nil && req.Type != V6InfoRequest {
		return nil // RFC 8415: these must carry a Client Identifier
	}
	// Messages naming another server are not for us (Rebind/Solicit
	// normally carry no Server Identifier).
	if sid := req.ServerDUID(); sid != nil && !bytes.Equal(sid, s.ServerDUID) {
		return nil
	}
	ias, err := req.IANAs()
	if err != nil {
		return nil
	}
	iapds, err := req.IAPDs()
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Type {
	case V6Solicit:
		// Rapid commit: commit immediately and answer Reply with
		// the Rapid Commit option (two-message exchange).
		rapid := s.RapidCommit && req.HasRapidCommit()
		respType := uint8(V6Advertise)
		if rapid {
			respType = V6Reply
		}
		resp := s.replyBase(req, respType)
		if rapid {
			resp.AddRapidCommit()
		}
		if s.Preference != 0 && !rapid {
			resp.AddOption(V6OptPreference, []byte{s.Preference})
		}
		for _, ia := range ias {
			var requested net.IP
			if len(ia.Addresses) > 0 {
				requested = ia.Addresses[0].IP
			}
			lease := s.allocateLocked(duid, ia.IAID, requested, !rapid)
			_ = resp.AddIANA(s.iaForLease(ia.IAID, lease))
		}
		s.addIAPDs(resp, duid, iapds, !rapid)
		s.addConfigOptions(resp)
		return resp
	case V6Request, V6Renew, V6Rebind:
		resp := s.replyBase(req, V6Reply)
		for _, ia := range ias {
			var requested net.IP
			if len(ia.Addresses) > 0 {
				requested = ia.Addresses[0].IP
			}
			lease := s.allocateLocked(duid, ia.IAID, requested, false)
			_ = resp.AddIANA(s.iaForLease(ia.IAID, lease))
		}
		s.addIAPDs(resp, duid, iapds, false)
		s.addConfigOptions(resp)
		return resp
	case V6Confirm:
		// Success iff every confirmed address is in our pool.
		resp := s.replyBase(req, V6Reply)
		status := V6Status{Code: V6StatusSuccess}
		if s.PoolStart != nil && s.PoolEnd != nil {
			start, end := ipToBig(s.PoolStart), ipToBig(s.PoolEnd)
			for _, ia := range ias {
				for _, addr := range ia.Addresses {
					v := ipToBig(addr.IP)
					if addr.IP.To4() != nil || v.Cmp(start) < 0 || v.Cmp(end) > 0 {
						status = V6Status{Code: V6StatusNotOnLink,
							Message: "address not on this link"}
					}
				}
			}
		}
		resp.AddOption(V6OptStatusCode, status.Encode())
		return resp
	case V6Release:
		resp := s.replyBase(req, V6Reply)
		status := V6Status{Code: V6StatusSuccess}
		for _, ia := range ias {
			key := v6LeaseKey(duid, ia.IAID)
			lease, ok := s.leases[key]
			if !ok {
				status = V6Status{Code: V6StatusNoBinding,
					Message: "no binding for IA"}
				continue
			}
			// Only release when the named addresses match the lease
			// (or none are named).
			match := len(ia.Addresses) == 0
			for _, addr := range ia.Addresses {
				if addr.IP.Equal(lease.IP) {
					match = true
				}
			}
			if match {
				delete(s.leases, key)
				delete(s.byIP, lease.IP.String())
			} else {
				status = V6Status{Code: V6StatusNoBinding,
					Message: "address does not match binding"}
			}
		}
		s.releaseIAPDs(duid, iapds)
		resp.AddOption(V6OptStatusCode, status.Encode())
		return resp
	case V6Decline:
		resp := s.replyBase(req, V6Reply)
		for _, ia := range ias {
			key := v6LeaseKey(duid, ia.IAID)
			if lease, ok := s.leases[key]; ok {
				delete(s.leases, key)
				// Quarantine the declined address for one valid
				// lifetime so it is not immediately re-offered.
				_, valid, _, _ := s.lifetimes()
				s.byIP[lease.IP.String()] = &V6Lease{
					ClientDUID: append([]byte(nil), duid...), IAID: ia.IAID,
					IP: lease.IP, Declined: true,
					Expires: s.now().Add(time.Duration(valid) * time.Second)}
			}
		}
		resp.AddOption(V6OptStatusCode, V6Status{Code: V6StatusSuccess}.Encode())
		return resp
	case V6InfoRequest:
		resp := s.replyBase(req, V6Reply)
		s.addConfigOptions(resp)
		return resp
	}
	return nil
}

// HandleDatagram decodes one datagram, handles it, and returns reply
// bytes (nil = drop). This is the internal datagram processing path
// used by ServeUDP6 and by tests without sockets.
func (s *V6Server) HandleDatagram(raw []byte) []byte {
	if IsRelayMessage(raw) {
		return s.HandleRelayDatagram(raw)
	}
	req, err := DecodeV6Message(raw)
	if err != nil {
		return nil
	}
	resp := s.HandleMessage(req)
	if resp == nil {
		return nil
	}
	out, err := resp.Encode()
	if err != nil {
		return nil
	}
	return out
}

// ServeUDP6 binds addr (e.g. "[::]:547") and answers DHCPv6 datagrams
// unicast to the sender until the conn is closed. Real deployments
// reply to the client's link-local address port 546 (or via relay);
// this subset replies to the datagram source.
func ServeUDP6(addr string, server *V6Server) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if out := server.HandleDatagram(buf[:n]); out != nil {
				_, _ = conn.WriteToUDP(out, src)
			}
		}
	}()
	return conn, nil
}
