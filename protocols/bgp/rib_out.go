package bgp

// Adj-RIB-Out with an export-policy hook, route reflection
// (RFC 4456), and the Graceful Restart capability (RFC 4724, plus the
// RFC 8538 notification bit). Stale-route marking lives on Table
// (rib.go). Honest limits: advertisement is computed as diffs for the
// caller to send (no session writer, no UPDATE packing beyond
// grouping identical attributes, no MRAI pacing), reflection is a
// pure decision function (no client session management).
// End-of-RIB generation/state lives in rib_gr.go.

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// ExportPolicy decides whether route may be advertised to peer, and
// may return a transformed copy (attribute rewriting). Returning
// false filters the route out. The hook runs after split-horizon
// exclusion (see AdjRIBOut.AllowToSource).
type ExportPolicy func(peer PeerInfo, route Route) (Route, bool)

// DefaultExportPolicy honors the well-known communities NO_ADVERTISE
// (never advertise) and NO_EXPORT / NO_EXPORT_SUBCONFED (never to an
// eBGP peer) and otherwise advertises unchanged.
func DefaultExportPolicy(peer PeerInfo, route Route) (Route, bool) {
	if route.Attrs != nil {
		if route.Attrs.HasCommunity(CommunityNoAdvertise) {
			return route, false
		}
		if peer.IsEBGP() && (route.Attrs.HasCommunity(CommunityNoExport) ||
			route.Attrs.HasCommunity(CommunityNoExportSubconf)) {
			return route, false
		}
	}
	return route, true
}

// AdjRIBOut tracks, per peer, the routes currently advertised to that
// peer, and computes advertise/withdraw diffs on each Sync. Safe for
// concurrent use.
type AdjRIBOut struct {
	mu         sync.Mutex
	peers      map[string]PeerInfo
	advertised map[string]map[Prefix]Route
	// Policy is the export hook; nil means DefaultExportPolicy.
	Policy ExportPolicy
	// AllowToSource disables split-horizon exclusion (advertising a
	// route back to the peer it was learned from). Default false.
	AllowToSource bool
}

// NewAdjRIBOut returns an empty Adj-RIB-Out.
func NewAdjRIBOut() *AdjRIBOut {
	return &AdjRIBOut{
		peers:      map[string]PeerInfo{},
		advertised: map[string]map[Prefix]Route{},
	}
}

// RegisterPeer records peer metadata used by policy decisions. Sync
// also accepts unregistered peer names (zero PeerInfo with that name).
func (o *AdjRIBOut) RegisterPeer(peer PeerInfo) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.peers[peer.Name] = peer
}

func routeAdvertisementEqual(a, b Route) bool {
	// Arrival/stale bookkeeping does not change the advertisement.
	a.receivedSeq, b.receivedSeq = 0, 0
	a.ReceivedAt, b.ReceivedAt = b.ReceivedAt, a.ReceivedAt
	a.Stale, b.Stale = false, false
	a.StaleSince, b.StaleSince = b.StaleSince, a.StaleSince
	return reflect.DeepEqual(a, b)
}

// Sync recomputes what should be advertised to peerName from the
// candidate routes (typically Table.BestRoutes), applies split-horizon
// and the export policy, diffs against the previous advertised set,
// stores the new set, and returns the routes to advertise (new or
// changed) and to withdraw (no longer advertised), both sorted.
func (o *AdjRIBOut) Sync(peerName string, candidates []Route) (advertise, withdraw []Route) {
	o.mu.Lock()
	defer o.mu.Unlock()
	peer, ok := o.peers[peerName]
	if !ok {
		peer = PeerInfo{Name: peerName}
	}
	policy := o.Policy
	if policy == nil {
		policy = DefaultExportPolicy
	}
	next := map[Prefix]Route{}
	for _, route := range candidates {
		if !o.AllowToSource && route.Peer == peerName {
			continue // split horizon
		}
		out, allow := policy(peer, route)
		if !allow {
			continue
		}
		out.Prefix = out.Prefix.Masked()
		next[out.Prefix] = out
	}
	prev := o.advertised[peerName]
	for p, route := range next {
		if old, ok := prev[p]; !ok || !routeAdvertisementEqual(old, route) {
			advertise = append(advertise, route)
		}
	}
	for p, route := range prev {
		if _, ok := next[p]; !ok {
			withdraw = append(withdraw, route)
		}
	}
	o.advertised[peerName] = next
	sortRoutes(advertise)
	sortRoutes(withdraw)
	return advertise, withdraw
}

// SyncFromTable syncs peerName from the table's current best routes.
func (o *AdjRIBOut) SyncFromTable(table *Table, peerName string) (advertise, withdraw []Route) {
	return o.Sync(peerName, table.BestRoutes())
}

// Routes returns the routes currently advertised to peerName, sorted.
func (o *AdjRIBOut) Routes(peerName string) []Route {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Route, 0, len(o.advertised[peerName]))
	for _, r := range o.advertised[peerName] {
		out = append(out, r)
	}
	sortRoutes(out)
	return out
}

// WithdrawPeer clears the advertised set for peerName (session down)
// and returns what had been advertised.
func (o *AdjRIBOut) WithdrawPeer(peerName string) []Route {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Route, 0, len(o.advertised[peerName]))
	for _, r := range o.advertised[peerName] {
		out = append(out, r)
	}
	delete(o.advertised, peerName)
	sortRoutes(out)
	return out
}

// BuildUpdates packs the routes currently advertised to peerName into
// UPDATEs, grouping prefixes that share identical attributes.
func (o *AdjRIBOut) BuildUpdates(peerName string, fourByteAS bool) ([]*Update, error) {
	routes := o.Routes(peerName)
	groups := map[string]*struct {
		attrs    *Attributes
		prefixes []Prefix
	}{}
	var order []string
	for _, r := range routes {
		key := fmt.Sprintf("%#v", r.Attrs)
		g, ok := groups[key]
		if !ok {
			g = &struct {
				attrs    *Attributes
				prefixes []Prefix
			}{attrs: r.Attrs}
			groups[key] = g
			order = append(order, key)
		}
		g.prefixes = append(g.prefixes, r.Prefix)
	}
	var out []*Update
	for _, key := range order {
		g := groups[key]
		upd, err := BuildUpdate(nil, g.attrs, g.prefixes, fourByteAS)
		if err != nil {
			return nil, err
		}
		out = append(out, upd)
	}
	return out, nil
}

// BuildWithdrawals packs withdrawn routes into one withdrawal UPDATE.
func BuildWithdrawals(withdrawn []Route) (*Update, error) {
	prefixes := make([]Prefix, len(withdrawn))
	for i, r := range withdrawn {
		prefixes[i] = r.Prefix
	}
	return BuildUpdate(prefixes, nil, nil, false)
}

// --- Route reflection (RFC 4456) ---

// Reflector is a route reflector decision function for one cluster.
type Reflector struct {
	ClusterID [4]byte // usually the reflector's router-id
	RouterID  [4]byte
	LocalAS   uint32
	Clients   map[string]bool // peer names that are RR clients
}

// ReflectedRoute is one advertisement decision: send Route to To.
type ReflectedRoute struct {
	To    PeerInfo
	Route Route
}

// Reflect applies the RFC 4456 reflection rules to a route learned
// from `from`, for each candidate peer in `to`:
//
//   - loop detection: a route whose CLUSTER_LIST already contains our
//     cluster ID, or whose ORIGINATOR_ID is us, is reflected nowhere;
//   - from an eBGP peer: advertise to all iBGP peers (and eBGP peers,
//     as normal advertisement);
//   - from an RR client: reflect to all other iBGP peers (clients and
//     non-clients) and eBGP peers;
//   - from a non-client iBGP peer: reflect to clients only (plus eBGP
//     advertisement);
//   - never back to the source peer.
//
// iBGP advertisements get ORIGINATOR_ID set (if absent, to the source
// router-id) and our cluster ID prepended to CLUSTER_LIST. eBGP
// advertisements have ORIGINATOR_ID/CLUSTER_LIST/LOCAL_PREF stripped
// and LocalAS prepended to AS_PATH. Attributes are cloned; the input
// route is not modified.
func (rr *Reflector) Reflect(route Route, from PeerInfo, to []PeerInfo) []ReflectedRoute {
	if route.Attrs != nil {
		for _, id := range route.Attrs.ClusterList {
			if id == rr.ClusterID {
				return nil // reflection loop
			}
		}
		if route.Attrs.HasOriginatorID && rr.RouterID != ([4]byte{}) &&
			route.Attrs.OriginatorID == rr.RouterID {
			return nil // originated by us, came back around
		}
	}
	fromClient := rr.Clients[from.Name]
	var out []ReflectedRoute
	for _, peer := range to {
		if peer.Name == from.Name {
			continue
		}
		if peer.IsIBGP() && !from.IsEBGP() && !fromClient && !rr.Clients[peer.Name] {
			continue // non-client -> non-client is not reflected
		}
		out = append(out, ReflectedRoute{To: peer, Route: rr.transform(route, from, peer)})
	}
	return out
}

func (rr *Reflector) transform(route Route, from, to PeerInfo) Route {
	out := route
	out.Attrs = route.Attrs.Clone()
	if out.Attrs == nil {
		out.Attrs = &Attributes{}
	}
	if to.IsEBGP() {
		out.Attrs.HasOriginatorID = false
		out.Attrs.OriginatorID = [4]byte{}
		out.Attrs.ClusterList = nil
		out.Attrs.HasLocalPref = false
		out.Attrs.LocalPref = 0
		if rr.LocalAS != 0 {
			out.Attrs.ASPath = append([]ASPathSegment{
				{Type: SegmentASSequence, ASNs: []uint32{rr.LocalAS}}},
				out.Attrs.ASPath...)
		}
		return out
	}
	// iBGP (or unknown type): reflection attributes.
	if !out.Attrs.HasOriginatorID && from.RouterID != ([4]byte{}) {
		out.Attrs.OriginatorID = from.RouterID
		out.Attrs.HasOriginatorID = true
	}
	if rr.ClusterID != ([4]byte{}) {
		out.Attrs.ClusterList = append([][4]byte{rr.ClusterID},
			out.Attrs.ClusterList...)
	}
	return out
}

// --- Capabilities + Graceful Restart (RFC 5492 / 4724 / 8538) ---

// Capability codes.
const (
	CapMultiprotocol     = 1
	CapRouteRefresh      = 2
	CapGracefulRestart   = 64
	CapFourByteAS        = 65
	CapAddPath           = 69
	CapExtendedMessage   = 6
	CapLongLivedGraceful = 71
)

// Capability is one OPEN capability (code + value).
type Capability struct {
	Code  uint8
	Value []byte
}

// ParseCapabilities extracts capabilities from OPEN optional parameters
// (sequence of {type, length, value}; type 2 carries capabilities).
// Non-capability parameters are skipped.
func ParseCapabilities(optParams []byte) ([]Capability, error) {
	var out []Capability
	for len(optParams) > 0 {
		if len(optParams) < 2 {
			return nil, fmt.Errorf("%w: truncated OPEN optional parameter", kernel.ErrMalformed)
		}
		typ, l := optParams[0], int(optParams[1])
		if len(optParams) < 2+l {
			return nil, fmt.Errorf("%w: OPEN optional parameter %d truncated", kernel.ErrMalformed, typ)
		}
		value := optParams[2 : 2+l]
		optParams = optParams[2+l:]
		if typ != 2 {
			continue
		}
		for len(value) > 0 {
			if len(value) < 2 {
				return nil, fmt.Errorf("%w: truncated capability", kernel.ErrMalformed)
			}
			code, cl := value[0], int(value[1])
			if len(value) < 2+cl {
				return nil, fmt.Errorf("%w: capability %d truncated", kernel.ErrMalformed, code)
			}
			out = append(out, Capability{Code: code,
				Value: append([]byte(nil), value[2:2+cl]...)})
			value = value[2+cl:]
		}
	}
	return out, nil
}

// EncodeCapabilitiesParam encodes capabilities as one OPEN optional
// parameter (type 2), suitable for Open.OptParams.
func EncodeCapabilitiesParam(caps []Capability) ([]byte, error) {
	var value []byte
	for _, c := range caps {
		if len(c.Value) > 255 {
			return nil, fmt.Errorf("%w: capability %d value too long", kernel.ErrTooLarge, c.Code)
		}
		value = append(value, c.Code, byte(len(c.Value)))
		value = append(value, c.Value...)
	}
	if len(value) > 255 {
		return nil, fmt.Errorf("%w: capabilities parameter too long", kernel.ErrTooLarge)
	}
	return append([]byte{2, byte(len(value))}, value...), nil
}

// GRFamily is one AFI/SAFI entry of the Graceful Restart capability.
type GRFamily struct {
	AFI             uint16 // 1 = IPv4, 2 = IPv6
	SAFI            uint8  // 1 = unicast
	ForwardingState bool   // forwarding state preserved for this family
}

// GracefulRestart is the RFC 4724 capability value.
type GracefulRestart struct {
	RestartState bool   // R bit: sender is restarting
	Notification bool   // N bit (RFC 8538): GR notification supported
	RestartTime  uint16 // seconds, 12 bits (max 4095)
	Families     []GRFamily
}

// EncodeValue encodes: flags(4 bits: R, N, reserved) + restart time
// (12 bits), then per family AFI(2) SAFI(1) flags(1, F bit 0x80).
func (g *GracefulRestart) EncodeValue() ([]byte, error) {
	if g.RestartTime > 0xfff {
		return nil, fmt.Errorf("%w: restart time %d exceeds 12 bits", kernel.ErrMalformed, g.RestartTime)
	}
	var flags uint16
	if g.RestartState {
		flags |= 0x8
	}
	if g.Notification {
		flags |= 0x4
	}
	out := binary.BigEndian.AppendUint16(nil, flags<<12|g.RestartTime)
	for _, f := range g.Families {
		out = binary.BigEndian.AppendUint16(out, f.AFI)
		out = append(out, f.SAFI)
		var ff byte
		if f.ForwardingState {
			ff = 0x80
		}
		out = append(out, ff)
	}
	return out, nil
}

// DecodeGracefulRestartValue parses a GR capability value.
func DecodeGracefulRestartValue(b []byte) (*GracefulRestart, error) {
	if len(b) < 2 || (len(b)-2)%4 != 0 {
		return nil, fmt.Errorf("%w: graceful restart capability length %d", kernel.ErrMalformed, len(b))
	}
	head := binary.BigEndian.Uint16(b)
	g := &GracefulRestart{
		RestartState: head&0x8000 != 0,
		Notification: head&0x4000 != 0,
		RestartTime:  head & 0x0fff,
	}
	for rest := b[2:]; len(rest) > 0; rest = rest[4:] {
		g.Families = append(g.Families, GRFamily{
			AFI:             binary.BigEndian.Uint16(rest),
			SAFI:            rest[2],
			ForwardingState: rest[3]&0x80 != 0,
		})
	}
	return g, nil
}

// Capability renders the GR value as a Capability.
func (g *GracefulRestart) Capability() (Capability, error) {
	value, err := g.EncodeValue()
	if err != nil {
		return Capability{}, err
	}
	return Capability{Code: CapGracefulRestart, Value: value}, nil
}

// FindGracefulRestart extracts the GR capability from OPEN optional
// parameters, if present.
func FindGracefulRestart(optParams []byte) (*GracefulRestart, bool, error) {
	caps, err := ParseCapabilities(optParams)
	if err != nil {
		return nil, false, err
	}
	for _, c := range caps {
		if c.Code == CapGracefulRestart {
			g, err := DecodeGracefulRestartValue(c.Value)
			if err != nil {
				return nil, true, err
			}
			return g, true, nil
		}
	}
	return nil, false, nil
}
