package libp2p

// Kademlia DHT subset (/ipfs/kad/1.0.0): the DHT protobuf message
// (PUT_VALUE / GET_VALUE / FIND_NODE / PING, records, closer
// peers), a k-bucket routing table over SHA-256(peer id) keyspace
// ids, and iterative lookup / value retrieval / value publication
// over a caller-supplied transport, with an in-memory network for
// tests and embedding.
//
// Honest limits: no provider records (ADD_PROVIDER/GET_PROVIDERS
// codecs only via the message fields), no record signing/validation
// (author/signature carried opaquely), no bucket refresh/ping
// eviction policy beyond LRU ordering, no WAN/LAN protocol split,
// and peer ids/addrs are opaque strings/bytes.

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// KadProtocolID is the kad-dht protocol id.
const KadProtocolID = "/ipfs/kad/1.0.0"

// Kad message types.
const (
	KadPutValue     = 0
	KadGetValue     = 1
	KadAddProvider  = 2
	KadGetProviders = 3
	KadFindNode     = 4
	KadPing         = 5
)

// KadPeer is a peer entry in DHT messages / routing table.
type KadPeer struct {
	ID         string
	Addrs      [][]byte
	Connection int // 0=not connected, 1=connected, 2=can connect, 3=cannot connect
}

// KadRecord is a stored value record.
type KadRecord struct {
	Key          string
	Value        []byte
	TimeReceived string
	Author       []byte
	Signature    []byte
}

// KadMessage is the DHT protobuf message.
type KadMessage struct {
	Type          int
	Key           []byte
	Record        *KadRecord
	CloserPeers   []KadPeer
	ProviderPeers []KadPeer
}

func encodeKadPeer(p KadPeer) []byte {
	var out []byte
	out = appendProtoString(out, 1, p.ID)
	for _, addr := range p.Addrs {
		out = appendProtoBytes(out, 2, addr)
	}
	if p.Connection != 0 {
		out = appendProtoVarintField(out, 3, uint64(p.Connection))
	}
	return out
}

func decodeKadPeer(data []byte) (KadPeer, error) {
	var peer KadPeer
	err := scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			peer.ID = string(data)
		case 2:
			peer.Addrs = append(peer.Addrs, append([]byte(nil), data...))
		case 3:
			peer.Connection = int(varint)
		}
		return nil
	})
	return peer, err
}

func encodeKadRecord(r *KadRecord) []byte {
	var out []byte
	out = appendProtoString(out, 1, r.Key)
	out = appendProtoBytes(out, 2, r.Value)
	if r.TimeReceived != "" {
		out = appendProtoString(out, 5, r.TimeReceived)
	}
	if len(r.Author) > 0 {
		out = appendProtoBytes(out, 3, r.Author)
	}
	if len(r.Signature) > 0 {
		out = appendProtoBytes(out, 4, r.Signature)
	}
	return out
}

func decodeKadRecord(data []byte) (*KadRecord, error) {
	rec := &KadRecord{}
	err := scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			rec.Key = string(data)
		case 2:
			rec.Value = append([]byte(nil), data...)
		case 3:
			rec.Author = append([]byte(nil), data...)
		case 4:
			rec.Signature = append([]byte(nil), data...)
		case 5:
			rec.TimeReceived = string(data)
		}
		return nil
	})
	return rec, err
}

// EncodeKadMessage marshals a DHT message:
// {1: type, 2: key, 3: record, 8: closerPeers, 9: providerPeers}.
func EncodeKadMessage(m *KadMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil kad message", kernel.ErrMalformed)
	}
	var out []byte
	out = appendProtoVarintField(out, 1, uint64(m.Type))
	if len(m.Key) > 0 {
		out = appendProtoBytes(out, 2, m.Key)
	}
	if m.Record != nil {
		out = appendProtoBytes(out, 3, encodeKadRecord(m.Record))
	}
	for _, peer := range m.CloserPeers {
		out = appendProtoBytes(out, 8, encodeKadPeer(peer))
	}
	for _, peer := range m.ProviderPeers {
		out = appendProtoBytes(out, 9, encodeKadPeer(peer))
	}
	return out, nil
}

// DecodeKadMessage parses a DHT message.
func DecodeKadMessage(b []byte) (*KadMessage, error) {
	m := &KadMessage{}
	err := scanProtoFields(b, func(field, wireType int, varint uint64, data []byte) error {
		var err error
		switch field {
		case 1:
			m.Type = int(varint)
		case 2:
			m.Key = append([]byte(nil), data...)
		case 3:
			m.Record, err = decodeKadRecord(data)
		case 8:
			var peer KadPeer
			peer, err = decodeKadPeer(data)
			m.CloserPeers = append(m.CloserPeers, peer)
		case 9:
			var peer KadPeer
			peer, err = decodeKadPeer(data)
			m.ProviderPeers = append(m.ProviderPeers, peer)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// --- k-bucket routing table --------------------------------------------

// KadID maps a peer id (or value key) into the 256-bit keyspace.
func KadID(id string) [32]byte { return sha256.Sum256([]byte(id)) }

func xorDistance(a, b [32]byte) [32]byte {
	var out [32]byte
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// bucketIndex is the common-prefix length of self and other ids
// (0..255; 256 for identical).
func bucketIndex(self, other [32]byte) int {
	for i := 0; i < 32; i++ {
		x := self[i] ^ other[i]
		if x != 0 {
			bit := 0
			for x&0x80 == 0 {
				x <<= 1
				bit++
			}
			return i*8 + bit
		}
	}
	return 256
}

// RoutingTable is a Kademlia k-bucket table (k peers per bucket,
// least-recently-seen first).
type RoutingTable struct {
	mu      sync.Mutex
	selfID  string
	selfKad [32]byte
	k       int
	buckets [256][]KadPeer
}

// NewRoutingTable returns a table for selfID with bucket size k
// (0 = 20, the libp2p default).
func NewRoutingTable(selfID string, k int) *RoutingTable {
	if k <= 0 {
		k = 20
	}
	return &RoutingTable{selfID: selfID, selfKad: KadID(selfID), k: k}
}

// AddPeer inserts or refreshes a peer. It reports false when the
// peer is self or its bucket is full of other peers (the new peer
// is dropped in this subset; no ping-eviction).
func (t *RoutingTable) AddPeer(peer KadPeer) bool {
	if peer.ID == "" || peer.ID == t.selfID {
		return false
	}
	idx := bucketIndex(t.selfKad, KadID(peer.ID))
	if idx >= 256 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	bucket := t.buckets[idx]
	for i, existing := range bucket {
		if existing.ID == peer.ID {
			// Refresh: move to most-recently-seen end.
			bucket = append(append(bucket[:i:i], bucket[i+1:]...), peer)
			t.buckets[idx] = bucket
			return true
		}
	}
	if len(bucket) >= t.k {
		return false
	}
	t.buckets[idx] = append(bucket, peer)
	return true
}

// RemovePeer deletes a peer from the table.
func (t *RoutingTable) RemovePeer(peerID string) {
	idx := bucketIndex(t.selfKad, KadID(peerID))
	if idx >= 256 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	bucket := t.buckets[idx]
	for i, existing := range bucket {
		if existing.ID == peerID {
			t.buckets[idx] = append(bucket[:i:i], bucket[i+1:]...)
			return
		}
	}
}

// Size reports the total peer count.
func (t *RoutingTable) Size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, bucket := range t.buckets {
		n += len(bucket)
	}
	return n
}

// ClosestPeers returns up to count peers closest (XOR distance) to
// the target keyspace id, closest first.
func (t *RoutingTable) ClosestPeers(target [32]byte, count int) []KadPeer {
	t.mu.Lock()
	var all []KadPeer
	for _, bucket := range t.buckets {
		all = append(all, bucket...)
	}
	t.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		di := xorDistance(KadID(all[i].ID), target)
		dj := xorDistance(KadID(all[j].ID), target)
		return bytes.Compare(di[:], dj[:]) < 0
	})
	if count > 0 && len(all) > count {
		all = all[:count]
	}
	return all
}

// --- DHT node ------------------------------------------------------------

// KadTransport sends one DHT message to a peer and returns the
// response message bytes.
type KadTransport interface {
	Send(peerID string, msg []byte) ([]byte, error)
}

// KadDHT is one DHT node.
type KadDHT struct {
	Self      KadPeer
	Table     *RoutingTable
	Transport KadTransport
	Alpha     int // lookup parallelism (0 = 3)
	K         int // replication factor (0 = 20)

	mu    sync.Mutex
	store map[string]*KadRecord
}

// NewKadDHT returns a node with an empty routing table and store.
func NewKadDHT(self KadPeer, transport KadTransport) *KadDHT {
	return &KadDHT{
		Self: self, Table: NewRoutingTable(self.ID, 20),
		Transport: transport, store: map[string]*KadRecord{},
	}
}

func (d *KadDHT) alpha() int {
	if d.Alpha > 0 {
		return d.Alpha
	}
	return 3
}

func (d *KadDHT) k() int {
	if d.K > 0 {
		return d.K
	}
	return 20
}

// StoreLocal stores a record locally.
func (d *KadDHT) StoreLocal(rec *KadRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()
	clone := *rec
	d.store[rec.Key] = &clone
}

// GetLocal returns a locally stored record.
func (d *KadDHT) GetLocal(key string) (*KadRecord, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec, ok := d.store[key]
	return rec, ok
}

// HandleMessage serves one DHT request from fromPeer.
func (d *KadDHT) HandleMessage(fromPeer string, msgBytes []byte) ([]byte, error) {
	msg, err := DecodeKadMessage(msgBytes)
	if err != nil {
		return nil, err
	}
	if fromPeer != "" {
		d.Table.AddPeer(KadPeer{ID: fromPeer, Connection: 1})
	}
	resp := &KadMessage{Type: msg.Type, Key: msg.Key}
	switch msg.Type {
	case KadPing:
		// Empty response of same type.
	case KadFindNode:
		target := KadID(string(msg.Key))
		resp.CloserPeers = d.Table.ClosestPeers(target, d.k())
	case KadGetValue:
		if rec, ok := d.GetLocal(string(msg.Key)); ok {
			resp.Record = rec
		} else {
			resp.CloserPeers = d.Table.ClosestPeers(KadID(string(msg.Key)), d.k())
		}
	case KadPutValue:
		if msg.Record == nil {
			return nil, fmt.Errorf("%w: PUT_VALUE without record", kernel.ErrMalformed)
		}
		d.StoreLocal(msg.Record)
		resp.Record = msg.Record
	default:
		return nil, fmt.Errorf("%w: kad message type %d not in subset", kernel.ErrMalformed, msg.Type)
	}
	return EncodeKadMessage(resp)
}

type lookupState struct {
	target  [32]byte
	known   map[string]KadPeer
	queried map[string]bool
}

// iterativeLookup queries alpha peers at a time until the k
// closest known peers have all been queried or onResponse stops
// it (returns true). query builds the request for a peer.
func (d *KadDHT) iterativeLookup(targetKey string, msgType int,
	onResponse func(resp *KadMessage) bool) ([]KadPeer, error) {
	if d.Transport == nil {
		return nil, fmt.Errorf("%w: kad node without transport", kernel.ErrMalformed)
	}
	target := KadID(targetKey)
	state := &lookupState{target: target, known: map[string]KadPeer{}, queried: map[string]bool{}}
	for _, peer := range d.Table.ClosestPeers(target, d.k()) {
		state.known[peer.ID] = peer
	}
	addedNew := true
	for {
		// Pick the alpha closest unqueried peers.
		var candidates []KadPeer
		for _, peer := range state.known {
			if !state.queried[peer.ID] {
				candidates = append(candidates, peer)
			}
		}
		if len(candidates) == 0 {
			break
		}
		sort.Slice(candidates, func(i, j int) bool {
			di := xorDistance(KadID(candidates[i].ID), target)
			dj := xorDistance(KadID(candidates[j].ID), target)
			return bytes.Compare(di[:], dj[:]) < 0
		})
		// Stop when the k closest known are all queried.
		closest := d.closestKnown(state, d.k())
		allQueried := len(closest) > 0
		for _, peer := range closest {
			if !state.queried[peer.ID] {
				allQueried = false
			}
		}
		if allQueried && !addedNew {
			break
		}
		if len(candidates) > d.alpha() {
			candidates = candidates[:d.alpha()]
		}
		type result struct {
			peer KadPeer
			resp *KadMessage
			err  error
		}
		results := make(chan result, len(candidates))
		for _, peer := range candidates {
			state.queried[peer.ID] = true
			go func(peer KadPeer) {
				req, err := EncodeKadMessage(&KadMessage{Type: msgType, Key: []byte(targetKey)})
				if err != nil {
					results <- result{peer, nil, err}
					return
				}
				respBytes, err := d.Transport.Send(peer.ID, req)
				if err != nil {
					results <- result{peer, nil, err}
					return
				}
				resp, err := DecodeKadMessage(respBytes)
				results <- result{peer, resp, err}
			}(peer)
		}
		stop := false
		addedNew = false
		for range candidates {
			res := <-results
			if res.err != nil {
				d.Table.RemovePeer(res.peer.ID)
				delete(state.known, res.peer.ID)
				continue
			}
			d.Table.AddPeer(res.peer)
			for _, closer := range res.resp.CloserPeers {
				if closer.ID == d.Self.ID || closer.ID == "" {
					continue
				}
				if _, ok := state.known[closer.ID]; !ok {
					state.known[closer.ID] = closer
					addedNew = true
				}
			}
			if onResponse != nil && onResponse(res.resp) {
				stop = true
			}
		}
		if stop {
			break
		}
	}
	return d.closestKnown(state, d.k()), nil
}

func (d *KadDHT) closestKnown(state *lookupState, count int) []KadPeer {
	all := make([]KadPeer, 0, len(state.known))
	for _, peer := range state.known {
		all = append(all, peer)
	}
	sort.Slice(all, func(i, j int) bool {
		di := xorDistance(KadID(all[i].ID), state.target)
		dj := xorDistance(KadID(all[j].ID), state.target)
		return bytes.Compare(di[:], dj[:]) < 0
	})
	if count > 0 && len(all) > count {
		all = all[:count]
	}
	return all
}

// FindNode iteratively looks up the k closest peers to targetID.
func (d *KadDHT) FindNode(targetID string) ([]KadPeer, error) {
	return d.iterativeLookup(targetID, KadFindNode, nil)
}

// GetValue returns the record for key, checking the local store
// first, then iteratively querying closer peers.
func (d *KadDHT) GetValue(key string) (*KadRecord, error) {
	if rec, ok := d.GetLocal(key); ok {
		return rec, nil
	}
	var found *KadRecord
	_, err := d.iterativeLookup(key, KadGetValue, func(resp *KadMessage) bool {
		if resp.Record != nil && resp.Record.Key == key {
			found = resp.Record
			return true
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, fmt.Errorf("%w: kad value for key %q not found", kernel.ErrMalformed, key)
	}
	d.StoreLocal(found)
	return found, nil
}

// PutValue stores the record locally and on the k closest peers
// found by iterative lookup.
func (d *KadDHT) PutValue(key string, value []byte) error {
	rec := &KadRecord{Key: key, Value: value}
	d.StoreLocal(rec)
	closest, err := d.iterativeLookup(key, KadFindNode, nil)
	if err != nil {
		return err
	}
	req, err := EncodeKadMessage(&KadMessage{Type: KadPutValue, Key: []byte(key), Record: rec})
	if err != nil {
		return err
	}
	var firstErr error
	for _, peer := range closest {
		if _, err := d.Transport.Send(peer.ID, req); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- in-memory network ---------------------------------------------------

// MemoryKadNetwork routes DHT messages between registered nodes
// in-process. It implements KadTransport per node via TransportFor.
type MemoryKadNetwork struct {
	mu        sync.Mutex
	nodes     map[string]*KadDHT
	reachable map[string]bool
}

// NewMemoryKadNetwork returns an empty network.
func NewMemoryKadNetwork() *MemoryKadNetwork {
	return &MemoryKadNetwork{nodes: map[string]*KadDHT{}, reachable: map[string]bool{}}
}

// Register adds a node and wires its transport to the network.
func (n *MemoryKadNetwork) Register(node *KadDHT) {
	n.mu.Lock()
	n.nodes[node.Self.ID] = node
	n.reachable[node.Self.ID] = true
	n.mu.Unlock()
	node.Transport = &memoryKadTransport{network: n, from: node.Self.ID}
}

// SetReachable simulates a peer going offline/online.
func (n *MemoryKadNetwork) SetReachable(peerID string, reachable bool) {
	n.mu.Lock()
	n.reachable[peerID] = reachable
	n.mu.Unlock()
}

type memoryKadTransport struct {
	network *MemoryKadNetwork
	from    string
}

func (t *memoryKadTransport) Send(peerID string, msg []byte) ([]byte, error) {
	t.network.mu.Lock()
	node, ok := t.network.nodes[peerID]
	reachable := t.network.reachable[peerID]
	t.network.mu.Unlock()
	if !ok || !reachable {
		return nil, fmt.Errorf("libp2p: kad peer %q unreachable", peerID)
	}
	return node.HandleMessage(t.from, msg)
}
