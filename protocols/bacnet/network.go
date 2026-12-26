package bacnet

// BACnet network-layer routing messages (ASHRAE 135 Clause 6.4):
// Who-Is-Router-To-Network, I-Am-Router-To-Network,
// Reject-Message-To-Network and Initialize-Routing-Table(-Ack)
// codecs, addressed-NPDU parsing, and a router table subset.
//
// Honest limits: no I-Could-Be-Router / Router-Busy/Available /
// Establish-Connection messages, no actual forwarding, and the
// existing application NPDU helpers in bacnet.go keep their minimal
// two-octet form — ParseNPDUHeader here is the full Clause 6.2.2
// header (destination/source addressing, hop count, priority) for
// routed traffic.

import (
	"encoding/binary"
	"fmt"
	"sort"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// Network-layer message types (Clause 6.4). The message type octet
// follows the NPDU header when control bit 7 is set; types >= 0x80
// are vendor-proprietary (followed by a u16 vendor ID).
const (
	NetWhoIsRouter          = 0x00
	NetIAmRouter            = 0x01
	NetICouldBeRouter       = 0x02
	NetRejectMessage        = 0x03
	NetRouterBusy           = 0x04
	NetRouterAvailable      = 0x05
	NetInitializeRouting    = 0x06
	NetInitializeRoutingAck = 0x07
	NetEstablishConnection  = 0x08
	NetDisconnectConnection = 0x09
)

// Reject-Message-To-Network reason codes (Clause 6.4.4).
const (
	RejectOther             = 0
	RejectNoRouterToNetwork = 1
	RejectRouterBusy        = 2
	RejectUnknownMessage    = 3
	RejectMessageTooLong    = 4
)

// BroadcastNetwork is the global broadcast network number.
const BroadcastNetwork = 0xffff

// NPDUHeader is a parsed Clause 6.2.2 NPDU header. Destination /
// source addressing is present per the control bits; a destination
// MAC length of 0 means broadcast on the destination network.
type NPDUHeader struct {
	Version        uint8 // always 1
	NetworkMessage bool  // control bit 7: NSDU is a network-layer message
	ExpectingReply bool  // control bit 2
	Priority       uint8 // control bits 1-0
	HasDestination bool
	DestinationNet uint16
	DestinationMAC []byte // empty = broadcast (when HasDestination)
	HasSource      bool
	SourceNet      uint16
	SourceMAC      []byte
	HopCount       uint8 // present only with destination addressing
}

// Encode serializes the NPDU header (without the NSDU payload).
func (h *NPDUHeader) Encode() ([]byte, error) {
	version := h.Version
	if version == 0 {
		version = 1
	}
	if version != 1 {
		return nil, fmt.Errorf("bacnet: NPDU version %d: %w", version, kernel.ErrMalformed)
	}
	if len(h.DestinationMAC) > 255 || len(h.SourceMAC) > 255 {
		return nil, fmt.Errorf("bacnet: NPDU MAC too long: %w", kernel.ErrTooLarge)
	}
	control := h.Priority & 0x03
	if h.NetworkMessage {
		control |= 0x80
	}
	if h.HasDestination {
		control |= 0x20
	}
	if h.HasSource {
		control |= 0x08
	}
	if h.ExpectingReply {
		control |= 0x04
	}
	out := []byte{version, control}
	if h.HasDestination {
		out = binary.BigEndian.AppendUint16(out, h.DestinationNet)
		out = append(out, byte(len(h.DestinationMAC)))
		out = append(out, h.DestinationMAC...)
	}
	if h.HasSource {
		out = binary.BigEndian.AppendUint16(out, h.SourceNet)
		out = append(out, byte(len(h.SourceMAC)))
		out = append(out, h.SourceMAC...)
	}
	if h.HasDestination {
		out = append(out, h.HopCount)
	}
	return out, nil
}

// ParseNPDUHeader parses an NPDU header, returning it and the NSDU
// payload (APDU or network-layer message) that follows.
func ParseNPDUHeader(b []byte) (*NPDUHeader, []byte, error) {
	if len(b) < 2 {
		return nil, nil, fmt.Errorf("bacnet: NPDU too short: %w", kernel.ErrMalformed)
	}
	if b[0] != 0x01 {
		return nil, nil, fmt.Errorf("bacnet: NPDU version %d: %w", b[0], kernel.ErrMalformed)
	}
	h := &NPDUHeader{
		Version:        b[0],
		NetworkMessage: b[1]&0x80 != 0,
		HasDestination: b[1]&0x20 != 0,
		HasSource:      b[1]&0x08 != 0,
		ExpectingReply: b[1]&0x04 != 0,
		Priority:       b[1] & 0x03,
	}
	rest := b[2:]
	readAddr := func() (uint16, []byte, error) {
		if len(rest) < 3 {
			return 0, nil, fmt.Errorf("bacnet: truncated NPDU address: %w", kernel.ErrMalformed)
		}
		netNum := binary.BigEndian.Uint16(rest)
		macLen := int(rest[2])
		rest = rest[3:]
		if len(rest) < macLen {
			return 0, nil, fmt.Errorf("bacnet: truncated NPDU MAC: %w", kernel.ErrMalformed)
		}
		mac := append([]byte(nil), rest[:macLen]...)
		rest = rest[macLen:]
		return netNum, mac, nil
	}
	var err error
	if h.HasDestination {
		if h.DestinationNet, h.DestinationMAC, err = readAddr(); err != nil {
			return nil, nil, err
		}
	}
	if h.HasSource {
		if h.SourceNet, h.SourceMAC, err = readAddr(); err != nil {
			return nil, nil, err
		}
	}
	if h.HasDestination {
		if len(rest) < 1 {
			return nil, nil, fmt.Errorf("bacnet: missing NPDU hop count: %w", kernel.ErrMalformed)
		}
		h.HopCount = rest[0]
		rest = rest[1:]
	}
	return h, append([]byte(nil), rest...), nil
}

// NetworkMessage is one network-layer protocol message (the NSDU when
// the NPDU network-message bit is set).
type NetworkMessage struct {
	Type uint8
	// Who-Is-Router: optional network being sought.
	Network    uint16
	HasNetwork bool
	// I-Am-Router: networks reachable through the sender.
	Networks []uint16
	// Reject-Message: reason + the destination network rejected.
	RejectReason  uint8
	RejectNetwork uint16
	// Initialize-Routing-Table(-Ack): port mappings; empty = query.
	Ports []RoutingTableEntry
	// Raw payload for message types this subset does not interpret.
	Raw []byte
}

// RoutingTableEntry is one Initialize-Routing-Table port mapping.
type RoutingTableEntry struct {
	Network  uint16
	PortID   uint8
	PortInfo []byte
}

// EncodeNetworkMessage encodes the message type octet + data (the
// NSDU). Wrap it with an NPDU header (NetworkMessage=true) for the
// wire; see WrapNetworkMessage.
func EncodeNetworkMessage(m *NetworkMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("bacnet: nil network message: %w", kernel.ErrMalformed)
	}
	out := []byte{m.Type}
	switch m.Type {
	case NetWhoIsRouter:
		if m.HasNetwork {
			out = binary.BigEndian.AppendUint16(out, m.Network)
		}
	case NetIAmRouter:
		if len(m.Networks) == 0 {
			return nil, fmt.Errorf("bacnet: I-Am-Router needs >= 1 network: %w", kernel.ErrMalformed)
		}
		for _, n := range m.Networks {
			out = binary.BigEndian.AppendUint16(out, n)
		}
	case NetRejectMessage:
		out = append(out, m.RejectReason)
		out = binary.BigEndian.AppendUint16(out, m.RejectNetwork)
	case NetInitializeRouting, NetInitializeRoutingAck:
		if len(m.Ports) > 255 {
			return nil, fmt.Errorf("bacnet: too many routing ports: %w", kernel.ErrTooLarge)
		}
		out = append(out, byte(len(m.Ports)))
		for _, p := range m.Ports {
			if len(p.PortInfo) > 255 {
				return nil, fmt.Errorf("bacnet: port info too long: %w", kernel.ErrTooLarge)
			}
			out = binary.BigEndian.AppendUint16(out, p.Network)
			out = append(out, p.PortID, byte(len(p.PortInfo)))
			out = append(out, p.PortInfo...)
		}
	default:
		out = append(out, m.Raw...)
	}
	return out, nil
}

// DecodeNetworkMessage parses an NSDU network-layer message.
func DecodeNetworkMessage(b []byte) (*NetworkMessage, error) {
	if len(b) < 1 {
		return nil, fmt.Errorf("bacnet: empty network message: %w", kernel.ErrMalformed)
	}
	m := &NetworkMessage{Type: b[0]}
	rest := b[1:]
	switch m.Type {
	case NetWhoIsRouter:
		if len(rest) == 2 {
			m.Network = binary.BigEndian.Uint16(rest)
			m.HasNetwork = true
		} else if len(rest) != 0 {
			return nil, fmt.Errorf("bacnet: Who-Is-Router data %d bytes: %w",
				len(rest), kernel.ErrMalformed)
		}
	case NetIAmRouter:
		if len(rest) == 0 || len(rest)%2 != 0 {
			return nil, fmt.Errorf("bacnet: I-Am-Router data %d bytes: %w",
				len(rest), kernel.ErrMalformed)
		}
		for len(rest) > 0 {
			m.Networks = append(m.Networks, binary.BigEndian.Uint16(rest))
			rest = rest[2:]
		}
	case NetRejectMessage:
		if len(rest) != 3 {
			return nil, fmt.Errorf("bacnet: Reject-Message data %d bytes, want 3: %w",
				len(rest), kernel.ErrMalformed)
		}
		m.RejectReason = rest[0]
		m.RejectNetwork = binary.BigEndian.Uint16(rest[1:])
	case NetInitializeRouting, NetInitializeRoutingAck:
		if len(rest) < 1 {
			return nil, fmt.Errorf("bacnet: Initialize-Routing-Table missing port count: %w",
				kernel.ErrMalformed)
		}
		count := int(rest[0])
		rest = rest[1:]
		for i := 0; i < count; i++ {
			if len(rest) < 4 {
				return nil, fmt.Errorf("bacnet: truncated routing port %d: %w",
					i, kernel.ErrMalformed)
			}
			entry := RoutingTableEntry{
				Network: binary.BigEndian.Uint16(rest),
				PortID:  rest[2],
			}
			infoLen := int(rest[3])
			rest = rest[4:]
			if len(rest) < infoLen {
				return nil, fmt.Errorf("bacnet: truncated port info: %w", kernel.ErrMalformed)
			}
			entry.PortInfo = append([]byte(nil), rest[:infoLen]...)
			rest = rest[infoLen:]
			m.Ports = append(m.Ports, entry)
		}
		if len(rest) != 0 {
			return nil, fmt.Errorf("bacnet: trailing routing-table bytes: %w", kernel.ErrMalformed)
		}
	default:
		m.Raw = append([]byte(nil), rest...)
	}
	return m, nil
}

// WrapNetworkMessage builds a full NPDU (header with the
// network-message bit set, plus any addressing in hdr) carrying m.
func WrapNetworkMessage(hdr *NPDUHeader, m *NetworkMessage) ([]byte, error) {
	body, err := EncodeNetworkMessage(m)
	if err != nil {
		return nil, err
	}
	h := NPDUHeader{}
	if hdr != nil {
		h = *hdr
	}
	h.NetworkMessage = true
	head, err := h.Encode()
	if err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// UnwrapNetworkMessage parses a full NPDU carrying a network-layer
// message.
func UnwrapNetworkMessage(npdu []byte) (*NPDUHeader, *NetworkMessage, error) {
	hdr, payload, err := ParseNPDUHeader(npdu)
	if err != nil {
		return nil, nil, err
	}
	if !hdr.NetworkMessage {
		return nil, nil, fmt.Errorf("bacnet: NPDU is not a network-layer message: %w",
			kernel.ErrMalformed)
	}
	m, err := DecodeNetworkMessage(payload)
	return hdr, m, err
}

// --- Router table subset ---

// RouteEntry is one router-table row: network reachable via a next
// hop (MAC on the local network, or a VMAC for BACnet/SC) / port.
type RouteEntry struct {
	Network  uint16
	NextHop  []byte // MAC/VMAC of the router for this network
	PortID   uint8
	PortInfo []byte
	Direct   bool // directly connected network
}

// RouterTable maps network numbers to next hops, learned from
// I-Am-Router announcements and Initialize-Routing-Table, plus
// directly connected networks. Safe for concurrent use. It does not
// forward packets; it answers "who is the router to network X".
type RouterTable struct {
	mu     sync.RWMutex
	routes map[uint16]RouteEntry
}

// NewRouterTable returns an empty router table.
func NewRouterTable() *RouterTable {
	return &RouterTable{routes: map[uint16]RouteEntry{}}
}

// AddDirect records a directly connected network.
func (t *RouterTable) AddDirect(network uint16, portID uint8) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.routes[network] = RouteEntry{Network: network, PortID: portID, Direct: true}
}

// Learn records networks reachable via nextHop (from an I-Am-Router
// announcement). Directly connected entries are not overwritten.
// Returns how many entries were added or changed.
func (t *RouterTable) Learn(networks []uint16, nextHop []byte) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, network := range networks {
		if existing, ok := t.routes[network]; ok && existing.Direct {
			continue
		}
		entry := RouteEntry{Network: network,
			NextHop: append([]byte(nil), nextHop...)}
		if existing, ok := t.routes[network]; !ok ||
			string(existing.NextHop) != string(entry.NextHop) {
			t.routes[network] = entry
			n++
		}
	}
	return n
}

// ApplyInitializeRoutingTable installs port mappings from an
// Initialize-Routing-Table message. Returns entries installed.
func (t *RouterTable) ApplyInitializeRoutingTable(ports []RoutingTableEntry) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range ports {
		t.routes[p.Network] = RouteEntry{
			Network:  p.Network,
			PortID:   p.PortID,
			PortInfo: append([]byte(nil), p.PortInfo...),
			Direct:   true,
		}
	}
	return len(ports)
}

// Snapshot returns the table as Initialize-Routing-Table port
// mappings (direct entries only carry port info; learned entries are
// included with port 0), sorted by network.
func (t *RouterTable) Snapshot() []RoutingTableEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]RoutingTableEntry, 0, len(t.routes))
	for _, r := range t.routes {
		out = append(out, RoutingTableEntry{
			Network:  r.Network,
			PortID:   r.PortID,
			PortInfo: append([]byte(nil), r.PortInfo...),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Network < out[j].Network })
	return out
}

// Lookup returns the route to network, if known.
func (t *RouterTable) Lookup(network uint16) (RouteEntry, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	r, ok := t.routes[network]
	if ok {
		r.NextHop = append([]byte(nil), r.NextHop...)
		r.PortInfo = append([]byte(nil), r.PortInfo...)
	}
	return r, ok
}

// Remove deletes the route to network; reports whether it existed.
func (t *RouterTable) Remove(network uint16) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.routes[network]; !ok {
		return false
	}
	delete(t.routes, network)
	return true
}

// Networks returns all known network numbers, sorted.
func (t *RouterTable) Networks() []uint16 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]uint16, 0, len(t.routes))
	for n := range t.routes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// AnswerWhoIsRouter answers a Who-Is-Router-To-Network: for a specific
// network, it returns an I-Am-Router listing just that network when a
// route exists; for a general query (HasNetwork=false) it lists all
// known networks. The second result is false when no answer should
// be sent.
func (t *RouterTable) AnswerWhoIsRouter(query *NetworkMessage) (*NetworkMessage, bool) {
	if query == nil || query.Type != NetWhoIsRouter {
		return nil, false
	}
	if query.HasNetwork {
		if _, ok := t.Lookup(query.Network); !ok {
			return nil, false
		}
		return &NetworkMessage{Type: NetIAmRouter,
			Networks: []uint16{query.Network}}, true
	}
	networks := t.Networks()
	if len(networks) == 0 {
		return nil, false
	}
	return &NetworkMessage{Type: NetIAmRouter, Networks: networks}, true
}

// HandleNetworkMessage folds an incoming network-layer message into
// the table and returns a reply message when one is due:
// Who-Is-Router -> I-Am-Router (when known), I-Am-Router -> learn via
// senderMAC, Initialize-Routing-Table with ports -> install + Ack
// echoing the table, with zero ports -> Ack with the current table
// (query). Reject-Message removes the route to the rejected network
// when it points via senderMAC. Other types: no reply.
func (t *RouterTable) HandleNetworkMessage(m *NetworkMessage, senderMAC []byte) *NetworkMessage {
	if m == nil {
		return nil
	}
	switch m.Type {
	case NetWhoIsRouter:
		if reply, ok := t.AnswerWhoIsRouter(m); ok {
			return reply
		}
	case NetIAmRouter:
		t.Learn(m.Networks, senderMAC)
	case NetInitializeRouting:
		if len(m.Ports) > 0 {
			t.ApplyInitializeRoutingTable(m.Ports)
		}
		return &NetworkMessage{Type: NetInitializeRoutingAck, Ports: t.Snapshot()}
	case NetRejectMessage:
		if r, ok := t.Lookup(m.RejectNetwork); ok && !r.Direct &&
			string(r.NextHop) == string(senderMAC) {
			t.Remove(m.RejectNetwork)
		}
	}
	return nil
}
