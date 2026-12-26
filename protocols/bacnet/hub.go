package bacnet

import (
	"fmt"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// BACnet/SC hub + node state machines (ASHRAE 135 Annex AB) over a
// caller-supplied transport: the caller terminates TLS/WebSocket
// (wss) and feeds decoded BVLC-SC messages per connection; the hub
// returns actions (send this message on that connection, deliver
// this NPDU locally, close that connection). This keeps the state
// machine testable without sockets and honest about what it does
// not do: no TLS, no certificate validation, no direct-connect
// connection management beyond forwarding Address-Resolution, no
// Advertisement generation, and heartbeat timing is driven by the
// caller calling Tick (no internal goroutine/timer).

// SCHubActionKind classifies hub outputs.
type SCHubActionKind int

const (
	// SCHubSend: send Msg on connection ConnID.
	SCHubSend SCHubActionKind = iota
	// SCHubDeliver: NPDU addressed to the hub itself (or broadcast);
	// Orig is the sender VMAC. The caller hands it to its stack.
	SCHubDeliver
	// SCHubClose: close connection ConnID (protocol violation,
	// heartbeat timeout, or VMAC takeover by a new connection).
	SCHubClose
)

// SCHubAction is one output of SCHub.Handle / Tick / Disconnect.
type SCHubAction struct {
	Kind   SCHubActionKind
	ConnID uint64
	Msg    *SCMessage // for SCHubSend
	Orig   VMAC       // for SCHubDeliver
	NPDU   []byte     // for SCHubDeliver
	Reason string     // for SCHubClose
}

type scHubNode struct {
	connID   uint64
	vmac     VMAC
	uuid     [16]byte
	maxBVLC  uint16
	maxNPDU  uint16
	lastSeen time.Time
	// lastHeartbeatSent is when the hub last sent this node a
	// Heartbeat-Request (Tick-driven).
	lastHeartbeatSent time.Time
}

// SCHub is the BVLC-SC hub state machine. The zero-value fields
// below must be set before use (VMAC/UUID identify the hub).
type SCHub struct {
	VMAC       VMAC
	UUID       [16]byte
	MaxBVLCLen uint16 // 0 = 1600
	MaxNPDULen uint16 // 0 = 1497
	HubURI     string // answered to Address-Resolution for the hub VMAC
	// HeartbeatInterval: Tick sends Heartbeat-Request to nodes idle
	// (no message received) at least this long. 0 = 60s default;
	// negative disables hub-initiated heartbeats.
	HeartbeatInterval time.Duration
	// HeartbeatTimeout: Tick disconnects nodes with no message for
	// this long. 0 = 180s default; negative disables timeouts.
	HeartbeatTimeout time.Duration
	// Now supplies the clock; nil = time.Now.
	Now func() time.Time

	mu      sync.Mutex
	nodes   map[VMAC]*scHubNode
	conns   map[uint64]*scHubNode
	nextMsg uint16
}

// NewSCHub creates a hub with the given identity.
func NewSCHub(vmac VMAC, uuid [16]byte) *SCHub {
	return &SCHub{VMAC: vmac, UUID: uuid,
		nodes: map[VMAC]*scHubNode{}, conns: map[uint64]*scHubNode{}}
}

func (h *SCHub) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *SCHub) limits() (uint16, uint16) {
	b, n := h.MaxBVLCLen, h.MaxNPDULen
	if b == 0 {
		b = 1600
	}
	if n == 0 {
		n = 1497
	}
	return b, n
}

func (h *SCHub) initLocked() {
	if h.nodes == nil {
		h.nodes = map[VMAC]*scHubNode{}
	}
	if h.conns == nil {
		h.conns = map[uint64]*scHubNode{}
	}
}

// Nodes returns the VMACs of currently connected nodes.
func (h *SCHub) Nodes() []VMAC {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]VMAC, 0, len(h.nodes))
	for v := range h.nodes {
		out = append(out, v)
	}
	return out
}

func nakAction(connID uint64, msgID uint16, forFunction uint8, details string) SCHubAction {
	orig := VMAC{}
	_ = orig
	return SCHubAction{Kind: SCHubSend, ConnID: connID,
		Msg: NewSCResult(msgID, nil, SCResultPayload{
			ForFunction: forFunction, NAK: true,
			ErrorClass: 0, ErrorCode: 0, Details: details})}
}

// Handle consumes one BVLC-SC message received on connID and returns
// actions. A connection must complete Connect-Request/Accept before
// any other function is accepted (others get a BVLC-Result NAK).
func (h *SCHub) Handle(connID uint64, msg *SCMessage) []SCHubAction {
	if msg == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initLocked()
	now := h.now()
	node := h.conns[connID]

	switch msg.Function {
	case SCConnectRequest:
		connect, err := DecodeSCConnect(msg.Payload)
		if err != nil {
			return []SCHubAction{nakAction(connID, msg.MessageID,
				SCConnectRequest, "bad connect payload")}
		}
		if connect.VMAC.IsBroadcast() || connect.VMAC == h.VMAC {
			return []SCHubAction{nakAction(connID, msg.MessageID,
				SCConnectRequest, "invalid VMAC")}
		}
		if msg.OriginatingVMAC != nil && *msg.OriginatingVMAC != connect.VMAC {
			return []SCHubAction{nakAction(connID, msg.MessageID,
				SCConnectRequest, "originating VMAC mismatch")}
		}
		var actions []SCHubAction
		// VMAC takeover: a reconnecting node replaces its old
		// connection (the old one is closed). This matches the
		// common restart/reconnect case; a deployment that must
		// reject duplicates should check Nodes() before feeding
		// the second Connect-Request.
		if old, exists := h.nodes[connect.VMAC]; exists && old.connID != connID {
			actions = append(actions, SCHubAction{Kind: SCHubClose,
				ConnID: old.connID, Reason: "VMAC reconnected on a new connection"})
			delete(h.conns, old.connID)
		}
		if node != nil && node.vmac != connect.VMAC {
			delete(h.nodes, node.vmac)
		}
		n := &scHubNode{connID: connID, vmac: connect.VMAC,
			uuid: connect.DeviceUUID, maxBVLC: connect.MaxBVLCLength,
			maxNPDU: connect.MaxNPDULength, lastSeen: now,
			lastHeartbeatSent: now}
		h.nodes[n.vmac] = n
		h.conns[connID] = n
		maxBVLC, maxNPDU := h.limits()
		accept := NewSCConnectAccept(msg.MessageID, SCConnect{
			VMAC: h.VMAC, DeviceUUID: h.UUID,
			MaxBVLCLength: maxBVLC, MaxNPDULength: maxNPDU}, &n.vmac)
		return append(actions, SCHubAction{Kind: SCHubSend,
			ConnID: connID, Msg: accept})
	}

	if node == nil {
		return []SCHubAction{nakAction(connID, msg.MessageID,
			msg.Function, "not connected: send Connect-Request first")}
	}
	node.lastSeen = now
	// Originating VMAC, when present, must be the connected node's:
	// a node may not spoof another VMAC through the hub.
	if msg.OriginatingVMAC != nil && *msg.OriginatingVMAC != node.vmac {
		return []SCHubAction{nakAction(connID, msg.MessageID,
			msg.Function, "originating VMAC spoofing rejected")}
	}

	switch msg.Function {
	case SCHeartbeatRequest:
		return []SCHubAction{{Kind: SCHubSend, ConnID: connID,
			Msg: NewSCHeartbeat(msg.MessageID, true)}}
	case SCHeartbeatACK:
		return nil // lastSeen updated above
	case SCDisconnectRequest:
		delete(h.nodes, node.vmac)
		delete(h.conns, connID)
		ack := &SCMessage{Function: SCDisconnectACK, MessageID: msg.MessageID,
			OriginatingVMAC: &h.VMAC, DestinationVMAC: &node.vmac}
		return []SCHubAction{
			{Kind: SCHubSend, ConnID: connID, Msg: ack},
			{Kind: SCHubClose, ConnID: connID, Reason: "node disconnected"},
		}
	case SCDisconnectACK:
		delete(h.nodes, node.vmac)
		delete(h.conns, connID)
		return []SCHubAction{{Kind: SCHubClose, ConnID: connID,
			Reason: "disconnect acknowledged"}}
	case SCEncapsulatedNPDU:
		return h.forwardNPDULocked(node, msg)
	case SCAddressResolution, SCAddressResolutionACK:
		if msg.DestinationVMAC == nil {
			return []SCHubAction{nakAction(connID, msg.MessageID,
				msg.Function, "missing destination VMAC")}
		}
		dest := *msg.DestinationVMAC
		if dest == h.VMAC {
			if msg.Function == SCAddressResolution {
				ack := NewSCAddressResolutionACK(msg.MessageID,
					h.VMAC, node.vmac, h.HubURI)
				return []SCHubAction{{Kind: SCHubSend, ConnID: connID, Msg: ack}}
			}
			return nil
		}
		target, ok := h.nodes[dest]
		if !ok {
			return []SCHubAction{nakAction(connID, msg.MessageID,
				msg.Function, "unknown destination VMAC")}
		}
		fwd := *msg
		orig := node.vmac
		fwd.OriginatingVMAC = &orig
		return []SCHubAction{{Kind: SCHubSend, ConnID: target.connID, Msg: &fwd}}
	case SCResult:
		return nil // node acknowledging something; nothing to do
	default:
		return []SCHubAction{nakAction(connID, msg.MessageID,
			msg.Function, "function not supported by hub subset")}
	}
}

// forwardNPDULocked routes an Encapsulated-NPDU: broadcast to all
// other nodes (+ local deliver), unicast to the destination node,
// hub-addressed to local deliver, unknown unicast NAKed.
func (h *SCHub) forwardNPDULocked(from *scHubNode, msg *SCMessage) []SCHubAction {
	if msg.DestinationVMAC == nil {
		return []SCHubAction{nakAction(from.connID, msg.MessageID,
			SCEncapsulatedNPDU, "missing destination VMAC")}
	}
	dest := *msg.DestinationVMAC
	orig := from.vmac
	fwd := *msg
	fwd.OriginatingVMAC = &orig
	fwd.Payload = append([]byte(nil), msg.Payload...)
	if dest.IsBroadcast() {
		var actions []SCHubAction
		for _, n := range h.nodes {
			if n.connID == from.connID {
				continue
			}
			m := fwd
			actions = append(actions, SCHubAction{Kind: SCHubSend,
				ConnID: n.connID, Msg: &m})
		}
		actions = append(actions, SCHubAction{Kind: SCHubDeliver,
			Orig: from.vmac, NPDU: append([]byte(nil), msg.Payload...)})
		return actions
	}
	if dest == h.VMAC {
		return []SCHubAction{{Kind: SCHubDeliver, Orig: from.vmac,
			NPDU: append([]byte(nil), msg.Payload...)}}
	}
	target, ok := h.nodes[dest]
	if !ok {
		return []SCHubAction{nakAction(from.connID, msg.MessageID,
			SCEncapsulatedNPDU, "unknown destination VMAC")}
	}
	return []SCHubAction{{Kind: SCHubSend, ConnID: target.connID, Msg: &fwd}}
}

// Disconnect drops the node on connID (transport closed). Returns
// no actions; present for symmetry with Handle.
func (h *SCHub) Disconnect(connID uint64) []SCHubAction {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initLocked()
	if n, ok := h.conns[connID]; ok {
		delete(h.nodes, n.vmac)
		delete(h.conns, connID)
	}
	return nil
}

// Tick drives heartbeat timers: nodes idle past HeartbeatInterval
// get a Heartbeat-Request; nodes silent past HeartbeatTimeout are
// sent Disconnect-Request and dropped (with a Close action). The
// caller should call Tick periodically (e.g. every few seconds).
func (h *SCHub) Tick() []SCHubAction {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initLocked()
	now := h.now()
	interval := h.HeartbeatInterval
	if interval == 0 {
		interval = 60 * time.Second
	}
	timeout := h.HeartbeatTimeout
	if timeout == 0 {
		timeout = 180 * time.Second
	}
	var actions []SCHubAction
	for _, n := range h.nodes {
		idle := now.Sub(n.lastSeen)
		if timeout > 0 && idle > timeout {
			h.nextMsg++
			disc := &SCMessage{Function: SCDisconnectRequest,
				MessageID: h.nextMsg, OriginatingVMAC: &h.VMAC,
				DestinationVMAC: &n.vmac}
			actions = append(actions,
				SCHubAction{Kind: SCHubSend, ConnID: n.connID, Msg: disc},
				SCHubAction{Kind: SCHubClose, ConnID: n.connID,
					Reason: "heartbeat timeout"})
			delete(h.nodes, n.vmac)
			delete(h.conns, n.connID)
			continue
		}
		if interval > 0 && idle >= interval &&
			now.Sub(n.lastHeartbeatSent) >= interval {
			h.nextMsg++
			n.lastHeartbeatSent = now
			actions = append(actions, SCHubAction{Kind: SCHubSend,
				ConnID: n.connID, Msg: NewSCHeartbeat(h.nextMsg, false)})
		}
	}
	return actions
}

// --- Node side (client) state machine ---

// SCNodeState is the node connection state.
type SCNodeState int

const (
	SCNodeDisconnected SCNodeState = iota
	SCNodeConnecting               // Connect-Request sent, awaiting Accept
	SCNodeConnected
	SCNodeDisconnecting
)

// SCNode is the node-side counterpart: it builds Connect-Request /
// Heartbeat / Encapsulated-NPDU messages and consumes hub replies.
// Deliveries (Encapsulated-NPDU, Address-Resolution) are returned
// from Handle for the caller's stack.
type SCNode struct {
	VMAC       VMAC
	UUID       [16]byte
	MaxBVLCLen uint16 // 0 = 1600
	MaxNPDULen uint16 // 0 = 1497
	DirectURI  string // answered to Address-Resolution

	mu       sync.Mutex
	state    SCNodeState
	hubVMAC  VMAC
	nextMsg  uint16
	lastSeen time.Time
	Now      func() time.Time
}

// NewSCNode creates a disconnected node.
func NewSCNode(vmac VMAC, uuid [16]byte) *SCNode {
	return &SCNode{VMAC: vmac, UUID: uuid}
}

func (n *SCNode) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

// State returns the connection state.
func (n *SCNode) State() SCNodeState {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state
}

// HubVMAC returns the hub VMAC learned from Connect-Accept.
func (n *SCNode) HubVMAC() VMAC {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hubVMAC
}

func (n *SCNode) nextIDLocked() uint16 {
	n.nextMsg++
	return n.nextMsg
}

// ConnectRequest builds the Connect-Request to send to the hub and
// moves to Connecting. hub may be nil (destination VMAC omitted).
func (n *SCNode) ConnectRequest(hub *VMAC) *SCMessage {
	n.mu.Lock()
	defer n.mu.Unlock()
	b, np := n.MaxBVLCLen, n.MaxNPDULen
	if b == 0 {
		b = 1600
	}
	if np == 0 {
		np = 1497
	}
	n.state = SCNodeConnecting
	return NewSCConnectRequest(n.nextIDLocked(), SCConnect{
		VMAC: n.VMAC, DeviceUUID: n.UUID,
		MaxBVLCLength: b, MaxNPDULength: np}, hub)
}

// DisconnectRequest builds a Disconnect-Request (Connected only).
func (n *SCNode) DisconnectRequest() (*SCMessage, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != SCNodeConnected {
		return nil, fmt.Errorf("bacnet: SC node not connected: %w", kernel.ErrMalformed)
	}
	n.state = SCNodeDisconnecting
	hub := n.hubVMAC
	return &SCMessage{Function: SCDisconnectRequest,
		MessageID: n.nextIDLocked(), OriginatingVMAC: &n.VMAC,
		DestinationVMAC: &hub}, nil
}

// Heartbeat builds a Heartbeat-Request (Connected only).
func (n *SCNode) Heartbeat() (*SCMessage, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != SCNodeConnected {
		return nil, fmt.Errorf("bacnet: SC node not connected: %w", kernel.ErrMalformed)
	}
	return NewSCHeartbeat(n.nextIDLocked(), false), nil
}

// SendNPDU builds an Encapsulated-NPDU to dest (BroadcastVMAC for
// broadcast) for the hub to forward.
func (n *SCNode) SendNPDU(dest VMAC, npdu []byte) (*SCMessage, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state != SCNodeConnected {
		return nil, fmt.Errorf("bacnet: SC node not connected: %w", kernel.ErrMalformed)
	}
	orig := n.VMAC
	return NewSCEncapsulatedNPDU(n.nextIDLocked(), &orig, &dest, npdu, true), nil
}

// SCNodeEvent is a delivery from SCNode.Handle.
type SCNodeEvent struct {
	Kind string // "connected", "disconnected", "npdu", "heartbeat-ack", "address-resolution", "result"
	Orig VMAC
	NPDU []byte
	URI  string
	// Reply, if non-nil, must be sent back to the hub (heartbeat
	// ACK, address-resolution ACK, disconnect ACK).
	Reply *SCMessage
}

// Handle consumes one message from the hub.
func (n *SCNode) Handle(msg *SCMessage) (*SCNodeEvent, error) {
	if msg == nil {
		return nil, fmt.Errorf("bacnet: nil SC message: %w", kernel.ErrMalformed)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lastSeen = n.now()
	switch msg.Function {
	case SCConnectAccept:
		if n.state != SCNodeConnecting {
			return nil, fmt.Errorf("bacnet: unexpected Connect-Accept: %w", kernel.ErrMalformed)
		}
		connect, err := DecodeSCConnect(msg.Payload)
		if err != nil {
			return nil, err
		}
		n.hubVMAC = connect.VMAC
		n.state = SCNodeConnected
		return &SCNodeEvent{Kind: "connected", Orig: connect.VMAC}, nil
	case SCHeartbeatRequest:
		return &SCNodeEvent{Kind: "heartbeat",
			Reply: NewSCHeartbeat(msg.MessageID, true)}, nil
	case SCHeartbeatACK:
		return &SCNodeEvent{Kind: "heartbeat-ack"}, nil
	case SCDisconnectRequest:
		n.state = SCNodeDisconnected
		ack := &SCMessage{Function: SCDisconnectACK, MessageID: msg.MessageID,
			OriginatingVMAC: &n.VMAC, DestinationVMAC: &n.hubVMAC}
		return &SCNodeEvent{Kind: "disconnected", Reply: ack}, nil
	case SCDisconnectACK:
		n.state = SCNodeDisconnected
		return &SCNodeEvent{Kind: "disconnected"}, nil
	case SCEncapsulatedNPDU:
		ev := &SCNodeEvent{Kind: "npdu", NPDU: append([]byte(nil), msg.Payload...)}
		if msg.OriginatingVMAC != nil {
			ev.Orig = *msg.OriginatingVMAC
		}
		return ev, nil
	case SCAddressResolution:
		if msg.OriginatingVMAC == nil {
			return nil, fmt.Errorf("bacnet: address resolution without origin: %w", kernel.ErrMalformed)
		}
		ack := NewSCAddressResolutionACK(msg.MessageID, n.VMAC,
			*msg.OriginatingVMAC, n.DirectURI)
		return &SCNodeEvent{Kind: "address-resolution",
			Orig: *msg.OriginatingVMAC, Reply: ack}, nil
	case SCAddressResolutionACK:
		uri, err := msg.AddressResolutionURI()
		if err != nil {
			return nil, err
		}
		ev := &SCNodeEvent{Kind: "address-resolution-ack", URI: uri}
		if msg.OriginatingVMAC != nil {
			ev.Orig = *msg.OriginatingVMAC
		}
		return ev, nil
	case SCResult:
		res, err := DecodeSCResult(msg.Payload)
		if err != nil {
			return nil, err
		}
		if res.NAK && n.state == SCNodeConnecting {
			n.state = SCNodeDisconnected
		}
		return &SCNodeEvent{Kind: "result"}, nil
	}
	return nil, fmt.Errorf("bacnet: unsupported SC function 0x%02x: %w",
		msg.Function, kernel.ErrMalformed)
}
