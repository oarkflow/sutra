package bittorrent

// DHT KRPC codec (BEP 5) subset: ping, find_node and get_peers
// queries/responses plus error messages, over bencode.
// announce_peer, token issuance/validation, a single-node DHT
// server and the client flow are in pex.go; the Kademlia routing
// table (k-buckets) is in routing.go (v0.4.0).

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/oarkflow/sutra/kernel"
)

// KRPC message types (the "y" key).
const (
	KRPCQuery    = "q"
	KRPCResponse = "r"
	KRPCError    = "e"
)

// KRPC query names (the "q" key).
const (
	DHTPing     = "ping"
	DHTFindNode = "find_node"
	DHTGetPeers = "get_peers"
	DHTAnnounce = "announce_peer" // recognised, no constructor
)

// KRPC error codes (BEP 5).
const (
	KRPCErrorGeneric  = 201
	KRPCErrorServer   = 202
	KRPCErrorProtocol = 203
	KRPCErrorMethod   = 204
)

// KRPCMessage is one DHT message. Args holds query arguments ("a"),
// Response holds response values ("r"); values use the bencode Go
// representation (int64/string/[]any/map[string]any).
type KRPCMessage struct {
	TransactionID string
	Type          string // q, r or e
	Query         string // for Type q
	Args          map[string]any
	Response      map[string]any
	ErrorCode     int64 // for Type e
	ErrorMessage  string
	Version       string // optional "v" client version string
}

// EncodeKRPC bencodes m.
func EncodeKRPC(m *KRPCMessage) ([]byte, error) {
	if m == nil || m.TransactionID == "" {
		return nil, fmt.Errorf("%w: KRPC message needs a transaction id", kernel.ErrMalformed)
	}
	d := map[string]any{"t": m.TransactionID, "y": m.Type}
	if m.Version != "" {
		d["v"] = m.Version
	}
	switch m.Type {
	case KRPCQuery:
		if m.Query == "" {
			return nil, fmt.Errorf("%w: KRPC query without method", kernel.ErrMalformed)
		}
		d["q"] = m.Query
		args := m.Args
		if args == nil {
			args = map[string]any{}
		}
		d["a"] = args
	case KRPCResponse:
		resp := m.Response
		if resp == nil {
			resp = map[string]any{}
		}
		d["r"] = resp
	case KRPCError:
		d["e"] = []any{m.ErrorCode, m.ErrorMessage}
	default:
		return nil, fmt.Errorf("%w: KRPC type %q", kernel.ErrMalformed, m.Type)
	}
	return EncodeBencode(d)
}

// DecodeKRPC parses one KRPC message.
func DecodeKRPC(b []byte) (*KRPCMessage, error) {
	v, err := DecodeBencode(b)
	if err != nil {
		return nil, err
	}
	d, ok := bDict(v)
	if !ok {
		return nil, fmt.Errorf("%w: KRPC message is not a dict", kernel.ErrMalformed)
	}
	m := &KRPCMessage{}
	var okT, okY bool
	m.TransactionID, okT = bString(d, "t")
	m.Type, okY = bString(d, "y")
	if !okT || !okY {
		return nil, fmt.Errorf("%w: KRPC message missing t/y", kernel.ErrMalformed)
	}
	m.Version, _ = bString(d, "v")
	switch m.Type {
	case KRPCQuery:
		q, ok := bString(d, "q")
		if !ok {
			return nil, fmt.Errorf("%w: KRPC query missing q", kernel.ErrMalformed)
		}
		m.Query = q
		args, ok := bDict(d["a"])
		if !ok {
			return nil, fmt.Errorf("%w: KRPC query missing a dict", kernel.ErrMalformed)
		}
		m.Args = args
	case KRPCResponse:
		resp, ok := bDict(d["r"])
		if !ok {
			return nil, fmt.Errorf("%w: KRPC response missing r dict", kernel.ErrMalformed)
		}
		m.Response = resp
	case KRPCError:
		list, ok := d["e"].([]any)
		if !ok || len(list) != 2 {
			return nil, fmt.Errorf("%w: KRPC error is not [code, message]", kernel.ErrMalformed)
		}
		code, ok1 := list[0].(int64)
		msg, ok2 := list[1].(string)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%w: KRPC error is not [code, message]", kernel.ErrMalformed)
		}
		m.ErrorCode, m.ErrorMessage = code, msg
	default:
		return nil, fmt.Errorf("%w: KRPC type %q", kernel.ErrMalformed, m.Type)
	}
	return m, nil
}

func idArg(id [20]byte) string { return string(id[:]) }

func parseIDArg(s string, what string) ([20]byte, error) {
	var id [20]byte
	if len(s) != 20 {
		return id, fmt.Errorf("%w: DHT %s is %d bytes, want 20", kernel.ErrMalformed, what, len(s))
	}
	copy(id[:], s)
	return id, nil
}

// PingQuery builds {"q":"ping","a":{"id":...}}.
func PingQuery(tid string, id [20]byte) *KRPCMessage {
	return &KRPCMessage{TransactionID: tid, Type: KRPCQuery, Query: DHTPing,
		Args: map[string]any{"id": idArg(id)}}
}

// FindNodeQuery builds a find_node query for target.
func FindNodeQuery(tid string, id, target [20]byte) *KRPCMessage {
	return &KRPCMessage{TransactionID: tid, Type: KRPCQuery, Query: DHTFindNode,
		Args: map[string]any{"id": idArg(id), "target": idArg(target)}}
}

// GetPeersQuery builds a get_peers query for infoHash.
func GetPeersQuery(tid string, id, infoHash [20]byte) *KRPCMessage {
	return &KRPCMessage{TransactionID: tid, Type: KRPCQuery, Query: DHTGetPeers,
		Args: map[string]any{"id": idArg(id), "info_hash": idArg(infoHash)}}
}

// PingResponse builds a ping/find_node-style response carrying id
// (and, for find_node, the compact nodes string).
func PingResponse(tid string, id [20]byte) *KRPCMessage {
	return &KRPCMessage{TransactionID: tid, Type: KRPCResponse,
		Response: map[string]any{"id": idArg(id)}}
}

// FindNodeResponse builds a find_node response with compact nodes.
func FindNodeResponse(tid string, id [20]byte, nodes []DHTNode) (*KRPCMessage, error) {
	compact, err := EncodeCompactNodes(nodes)
	if err != nil {
		return nil, err
	}
	return &KRPCMessage{TransactionID: tid, Type: KRPCResponse,
		Response: map[string]any{"id": idArg(id), "nodes": string(compact)}}, nil
}

// GetPeersResponse builds a get_peers response. Exactly one of
// values (compact peer strings, when peers are known) or nodes
// (closest nodes) is normally present; token is always required by
// BEP 5 for a later announce_peer.
func GetPeersResponse(tid string, id [20]byte, token string, values []TrackerPeer, nodes []DHTNode) (*KRPCMessage, error) {
	resp := map[string]any{"id": idArg(id), "token": token}
	if len(values) > 0 {
		var list []any
		for _, p := range values {
			compact, err := EncodeCompactPeers([]TrackerPeer{p})
			if err != nil {
				return nil, err
			}
			list = append(list, string(compact))
		}
		resp["values"] = list
	}
	if len(nodes) > 0 {
		compact, err := EncodeCompactNodes(nodes)
		if err != nil {
			return nil, err
		}
		resp["nodes"] = string(compact)
	}
	return &KRPCMessage{TransactionID: tid, Type: KRPCResponse, Response: resp}, nil
}

// KRPCErrorMessage builds an error response.
func KRPCErrorMessage(tid string, code int64, msg string) *KRPCMessage {
	return &KRPCMessage{TransactionID: tid, Type: KRPCError, ErrorCode: code, ErrorMessage: msg}
}

// QueryID extracts the sender node id from a query's args, or a
// response's id.
func (m *KRPCMessage) QueryID() ([20]byte, error) {
	d := m.Args
	if m.Type == KRPCResponse {
		d = m.Response
	}
	s, ok := bString(d, "id")
	if !ok {
		return [20]byte{}, fmt.Errorf("%w: KRPC message without id", kernel.ErrMalformed)
	}
	return parseIDArg(s, "id")
}

// DHTNode is one compact node record: 20-byte id + IPv4 + port (26
// bytes on the wire).
type DHTNode struct {
	ID   [20]byte
	IP   net.IP
	Port uint16
}

// EncodeCompactNodes packs nodes as 26-byte records.
func EncodeCompactNodes(nodes []DHTNode) ([]byte, error) {
	out := make([]byte, 0, 26*len(nodes))
	for _, n := range nodes {
		ip4 := n.IP.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%w: DHT node %v is not IPv4", kernel.ErrMalformed, n.IP)
		}
		out = append(out, n.ID[:]...)
		out = append(out, ip4...)
		out = binary.BigEndian.AppendUint16(out, n.Port)
	}
	return out, nil
}

// DecodeCompactNodes unpacks 26-byte node records.
func DecodeCompactNodes(b []byte) ([]DHTNode, error) {
	if len(b)%26 != 0 {
		return nil, fmt.Errorf("%w: compact nodes length %d not multiple of 26", kernel.ErrMalformed, len(b))
	}
	var nodes []DHTNode
	for len(b) > 0 {
		var n DHTNode
		copy(n.ID[:], b[:20])
		n.IP = net.IPv4(b[20], b[21], b[22], b[23])
		n.Port = binary.BigEndian.Uint16(b[24:26])
		nodes = append(nodes, n)
		b = b[26:]
	}
	return nodes, nil
}

// ResponseNodes extracts and decodes the "nodes" value of a
// find_node/get_peers response (nil when absent).
func (m *KRPCMessage) ResponseNodes() ([]DHTNode, error) {
	s, ok := bString(m.Response, "nodes")
	if !ok {
		return nil, nil
	}
	return DecodeCompactNodes([]byte(s))
}

// ResponseValues extracts the "values" compact peers of a get_peers
// response (nil when absent).
func (m *KRPCMessage) ResponseValues() ([]TrackerPeer, error) {
	list, ok := m.Response["values"].([]any)
	if !ok {
		return nil, nil
	}
	var peers []TrackerPeer
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%w: DHT values entry is not a string", kernel.ErrMalformed)
		}
		p, err := DecodeCompactPeers([]byte(s))
		if err != nil {
			return nil, err
		}
		peers = append(peers, p...)
	}
	return peers, nil
}

// ResponseToken returns the get_peers token ("" when absent).
func (m *KRPCMessage) ResponseToken() string {
	s, _ := bString(m.Response, "token")
	return s
}
