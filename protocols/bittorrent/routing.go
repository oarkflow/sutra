package bittorrent

// DHT routing table (BEP 5 Kademlia) — v0.4.0.
//
// 160 k-buckets keyed by the position of the highest set bit in
// XOR(ownID, nodeID). Each bucket holds up to K entries ordered
// least- to most-recently seen. Insertion of a known node refreshes
// it to the tail; insertion into a full bucket evicts the head only
// when the head is stale (not seen within StaleAfter) or has
// accumulated failures — otherwise the new node is rejected, which
// is the BEP 5 preference for long-lived nodes (the ping-the-head
// step of full Kademlia is the caller's: see EvictionCandidate and
// MarkFailure). Closest returns nodes sorted by XOR distance to a
// target. Bucket refresh: buckets with no insertion/touch within an
// interval are reported with a target ID inside the bucket's range
// for a find_node refresh query.
//
// Honest limits: no iterative lookup driver (Closest is the local
// step), no node-ID generation/validation (BEP 42), IPv4 compact
// node records only (existing DHTNode codec).

import (
	"bytes"
	"math/bits"
	"sort"
	"sync"
	"time"
)

// DefaultBucketSize is the BEP 5 k value.
const DefaultBucketSize = 8

// RoutingEntry is one node in a k-bucket.
type RoutingEntry struct {
	Node     DHTNode
	LastSeen time.Time
	Failures int
}

// RoutingTable is a thread-safe Kademlia routing table.
type RoutingTable struct {
	OwnID [20]byte
	K     int
	// StaleAfter is how long a bucket head may go unseen before a
	// new node may evict it (default 15 minutes).
	StaleAfter time.Duration
	// MaxFailures evicts a node after this many MarkFailure calls
	// (default 3).
	MaxFailures int

	mu        sync.Mutex
	buckets   [160][]RoutingEntry
	refreshed [160]time.Time
}

// NewRoutingTable returns a table for ownID with bucket size k
// (<=0 means DefaultBucketSize).
func NewRoutingTable(ownID [20]byte, k int) *RoutingTable {
	if k <= 0 {
		k = DefaultBucketSize
	}
	return &RoutingTable{
		OwnID: ownID, K: k,
		StaleAfter: 15 * time.Minute, MaxFailures: 3,
	}
}

// XOR distance helpers. BucketIndex returns the bucket for id
// relative to own: the bit position (0 = lowest) of the highest set
// bit of XOR(own, id), or -1 when id == own.
func BucketIndex(own, id [20]byte) int {
	for i := 0; i < 20; i++ {
		if d := own[i] ^ id[i]; d != 0 {
			// Byte i from the top: bits 159-8i .. 152-8i.
			return 159 - 8*i - bits.LeadingZeros8(d)
		}
	}
	return -1
}

// xorLess reports whether XOR(a,target) < XOR(b,target).
func xorLess(a, b, target [20]byte) bool {
	for i := 0; i < 20; i++ {
		da, db := a[i]^target[i], b[i]^target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

// Insert adds or refreshes a node. It returns false when the node is
// our own ID or its bucket is full of live nodes (see file header).
func (t *RoutingTable) Insert(node DHTNode, now time.Time) bool {
	idx := BucketIndex(t.OwnID, node.ID)
	if idx < 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	bucket := t.buckets[idx]
	for i, e := range bucket {
		if e.Node.ID == node.ID {
			// Refresh: move to tail with new address/seen time.
			bucket = append(bucket[:i], bucket[i+1:]...)
			bucket = append(bucket, RoutingEntry{Node: node, LastSeen: now})
			t.buckets[idx] = bucket
			t.refreshed[idx] = now
			return true
		}
	}
	if len(bucket) < t.K {
		t.buckets[idx] = append(bucket, RoutingEntry{Node: node, LastSeen: now})
		t.refreshed[idx] = now
		return true
	}
	head := bucket[0]
	stale := t.StaleAfter > 0 && now.Sub(head.LastSeen) > t.StaleAfter
	if stale || head.Failures >= t.maxFailures() {
		t.buckets[idx] = append(append([]RoutingEntry(nil), bucket[1:]...),
			RoutingEntry{Node: node, LastSeen: now})
		t.refreshed[idx] = now
		return true
	}
	return false
}

func (t *RoutingTable) maxFailures() int {
	if t.MaxFailures <= 0 {
		return 3
	}
	return t.MaxFailures
}

// EvictionCandidate returns the least-recently-seen node in id's
// bucket when that bucket is full — the node a full Kademlia
// implementation would ping before deciding on eviction.
func (t *RoutingTable) EvictionCandidate(id [20]byte) (DHTNode, bool) {
	idx := BucketIndex(t.OwnID, id)
	if idx < 0 {
		return DHTNode{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.buckets[idx]) < t.K {
		return DHTNode{}, false
	}
	return t.buckets[idx][0].Node, true
}

// MarkFailure records a failed contact; the node is evicted once it
// reaches MaxFailures. Returns true when evicted.
func (t *RoutingTable) MarkFailure(id [20]byte) bool {
	idx := BucketIndex(t.OwnID, id)
	if idx < 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	bucket := t.buckets[idx]
	for i, e := range bucket {
		if e.Node.ID == id {
			bucket[i].Failures++
			if bucket[i].Failures >= t.maxFailures() {
				t.buckets[idx] = append(bucket[:i], bucket[i+1:]...)
				return true
			}
			t.buckets[idx] = bucket
			return false
		}
	}
	return false
}

// Remove deletes a node if present.
func (t *RoutingTable) Remove(id [20]byte) bool {
	idx := BucketIndex(t.OwnID, id)
	if idx < 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	bucket := t.buckets[idx]
	for i, e := range bucket {
		if e.Node.ID == id {
			t.buckets[idx] = append(bucket[:i], bucket[i+1:]...)
			return true
		}
	}
	return false
}

// Contains reports whether id is in the table.
func (t *RoutingTable) Contains(id [20]byte) bool {
	idx := BucketIndex(t.OwnID, id)
	if idx < 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.buckets[idx] {
		if e.Node.ID == id {
			return true
		}
	}
	return false
}

// Len returns the total number of nodes.
func (t *RoutingTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, b := range t.buckets {
		n += len(b)
	}
	return n
}

// BucketSizes returns per-bucket entry counts (index = bucket).
func (t *RoutingTable) BucketSizes() [160]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out [160]int
	for i, b := range t.buckets {
		out[i] = len(b)
	}
	return out
}

// Closest returns up to n nodes nearest to target by XOR distance,
// nearest first. n <= 0 means K.
func (t *RoutingTable) Closest(target [20]byte, n int) []DHTNode {
	if n <= 0 {
		n = t.K
	}
	t.mu.Lock()
	var all []DHTNode
	for _, b := range t.buckets {
		for _, e := range b {
			all = append(all, e.Node)
		}
	}
	t.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		return xorLess(all[i].ID, all[j].ID, target)
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// BucketsNeedingRefresh returns bucket indexes with no
// insertion/touch within interval before now (never-refreshed
// buckets included once the table is older than the interval is the
// caller's concern; zero refreshed time always counts as stale).
func (t *RoutingTable) BucketsNeedingRefresh(now time.Time, interval time.Duration) []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []int
	for i := 0; i < 160; i++ {
		if t.refreshed[i].IsZero() || now.Sub(t.refreshed[i]) > interval {
			out = append(out, i)
		}
	}
	return out
}

// RefreshTarget returns a target ID inside bucket idx's range:
// ownID with the bucket bit flipped (lower bits zero), suitable as
// a find_node target to refresh that bucket.
func (t *RoutingTable) RefreshTarget(idx int) [20]byte {
	target := t.OwnID
	if idx < 0 || idx > 159 {
		return target
	}
	bytePos := 19 - idx/8
	target[bytePos] ^= 1 << (uint(idx) % 8)
	// Zero bits below idx so the highest differing bit is exactly idx.
	for i := bytePos + 1; i < 20; i++ {
		target[i] = t.OwnID[i]
	}
	if idx%8 > 0 {
		mask := byte(1<<(uint(idx)%8)) - 1
		target[bytePos] &^= mask
		target[bytePos] |= t.OwnID[bytePos] & mask
	}
	return target
}

// MarkRefreshed records a bucket refresh at now (after a refresh
// find_node completes, whether or not it inserted nodes).
func (t *RoutingTable) MarkRefreshed(idx int, now time.Time) {
	if idx < 0 || idx > 159 {
		return
	}
	t.mu.Lock()
	t.refreshed[idx] = now
	t.mu.Unlock()
}

// EqualID is a small helper for tests/callers comparing node IDs.
func EqualID(a, b [20]byte) bool { return bytes.Equal(a[:], b[:]) }
