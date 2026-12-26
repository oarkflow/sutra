package amqp

import (
	"fmt"
	"sort"
	"strings"
)

// Clustering subset: in-process nodes only (no network replication
// protocol, no consensus/election). Brokers JoinCluster under node
// names; MirrorQueue marks a queue primary on this node and creates
// synchronized mirror copies (queue + bindings + ready/unacked
// persistent-and-transient messages) on every peer. Mirrors are not
// served (no deliveries, publishes to them are unroutable) until
// PromoteQueue/FailoverQueue makes a mirror the primary, after which
// it serves and mirrors back to the remaining peers. Synchronization
// is whole-queue state copy on every mutation of the primary
// (persistLocked hook), best-effort under contention: if a peer's
// lock is busy the sync is skipped and retried on the next mutation
// or SyncMirrors call. This is a failover-promotion subset, not
// RabbitMQ HA/quorum queues: no split-brain protection beyond the
// demotion in FailoverQueue, no consumer failover.

type clusterState struct {
	nodes map[string]*Broker // node name -> root broker
}

// JoinCluster joins this broker and peers into one in-process
// cluster under the given node name for this broker; peers keep
// their existing names or get node-2, node-3, ... in argument order.
// Joining an already-clustered broker merges the clusters.
func (b *Broker) JoinCluster(name string, peers ...*Broker) error {
	if name == "" {
		return fmt.Errorf("amqp: cluster node name must not be empty")
	}
	root := b.root
	root.mu.Lock()
	if root.cluster == nil {
		root.cluster = &clusterState{nodes: map[string]*Broker{}}
	}
	cluster := root.cluster
	if existing, ok := cluster.nodes[name]; ok && existing != root {
		root.mu.Unlock()
		return fmt.Errorf("amqp: cluster node name %q already in use", name)
	}
	root.nodeName = name
	cluster.nodes[name] = root
	root.mu.Unlock()

	for i, peer := range peers {
		if peer == nil {
			continue
		}
		proot := peer.root
		if proot == root {
			continue
		}
		proot.mu.Lock()
		if proot.cluster != nil && proot.cluster != cluster {
			// Merge the peer's cluster into ours.
			for n, node := range proot.cluster.nodes {
				if _, taken := cluster.nodes[n]; !taken {
					cluster.nodes[n] = node
					node.cluster = cluster
				}
			}
		}
		if proot.nodeName == "" {
			proot.nodeName = fmt.Sprintf("node-%d", i+2)
			for {
				if _, taken := cluster.nodes[proot.nodeName]; !taken {
					break
				}
				proot.nodeName += "x"
			}
		}
		proot.cluster = cluster
		cluster.nodes[proot.nodeName] = proot
		proot.mu.Unlock()
	}
	return nil
}

// ClusterNodes returns the sorted node names in this broker's
// cluster (just itself, possibly unnamed, when not clustered).
func (b *Broker) ClusterNodes() []string {
	root := b.root
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.cluster == nil {
		if root.nodeName == "" {
			return nil
		}
		return []string{root.nodeName}
	}
	names := make([]string, 0, len(root.cluster.nodes))
	for name := range root.cluster.nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// NodeName returns this broker's cluster node name ("" if none).
func (b *Broker) NodeName() string {
	root := b.root
	root.mu.Lock()
	defer root.mu.Unlock()
	return root.nodeName
}

func (b *Broker) peersLocked() []*Broker {
	root := b.root
	if root.cluster == nil {
		return nil
	}
	var peers []*Broker
	for _, node := range root.cluster.nodes {
		if node != root {
			peers = append(peers, node)
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].nodeName < peers[j].nodeName })
	return peers
}

// MirrorQueue makes queue (in this broker's vhost) a mirrored queue:
// this node is primary, every cluster peer gets a synchronized
// mirror copy. The queue must exist and this broker must be
// clustered. Mirroring an already-mirrored queue re-syncs it.
func (b *Broker) MirrorQueue(queue string) error {
	b.mu.Lock()
	q, ok := b.queues[queue]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("amqp: no queue %q to mirror", queue)
	}
	if b.root.cluster == nil {
		b.mu.Unlock()
		return fmt.Errorf("amqp: broker is not in a cluster; call JoinCluster first")
	}
	q.mirrored = false
	// Record the mirror intent on the root so syncMirrorsLocked
	// knows which queues to copy (primary side).
	if b.root.mirroredQueues == nil {
		b.root.mirroredQueues = map[string]bool{}
	}
	b.root.mirroredQueues[b.vhost+"\x00"+queue] = true
	b.persistLocked() // syncs mirrors
	b.mu.Unlock()
	return nil
}

// SyncMirrors forces a mirror synchronization pass for queues this
// node is primary for.
func (b *Broker) SyncMirrors() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.root.syncMirrorsLocked()
}

// IsMirrored reports whether queue exists here as a non-primary
// mirror copy.
func (b *Broker) IsMirrored(queue string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	q, ok := b.queues[queue]
	return ok && q.mirrored
}

// PromoteQueue promotes this node's mirror copy of queue to primary
// (failover promotion): it starts serving deliveries/publishes and
// mirrors back to peers. Other nodes' copies are demoted to mirrors
// when reachable (best-effort; an unreachable old primary keeps
// serving, which is the documented split-brain limit).
func (b *Broker) PromoteQueue(queue string) error {
	b.mu.Lock()
	q, ok := b.queues[queue]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("amqp: no queue %q to promote", queue)
	}
	wasMirrored := q.mirrored
	q.mirrored = false
	if b.root.mirroredQueues == nil {
		b.root.mirroredQueues = map[string]bool{}
	}
	b.root.mirroredQueues[b.vhost+"\x00"+queue] = true
	peers := b.peersLocked()
	b.persistLocked()
	b.mu.Unlock()
	if wasMirrored {
		for _, peer := range peers {
			peer.demoteQueue(b.vhost, queue)
		}
	}
	b.pump()
	return nil
}

// FailoverQueue promotes the mirror of queue on node `to` (a peer
// broker) and demotes this node's copy.
func (b *Broker) FailoverQueue(queue string, to *Broker) error {
	if to == nil {
		return fmt.Errorf("amqp: failover target is nil")
	}
	target := to.root
	if b.vhost != "/" {
		target = target.vhostBroker(b.vhost)
	}
	if err := target.PromoteQueue(queue); err != nil {
		return err
	}
	b.demoteQueue(b.vhost, queue)
	return nil
}

func (b *Broker) demoteQueue(vhost, queue string) {
	root := b.root
	child := root
	if vhost != "" && vhost != "/" {
		root.mu.Lock()
		child = root.children[vhost]
		root.mu.Unlock()
		if child == nil {
			return
		}
	}
	child.mu.Lock()
	if q, ok := child.queues[queue]; ok {
		q.mirrored = true
	}
	delete(root.mirroredQueues, child.vhost+"\x00"+queue)
	child.mu.Unlock()
}

// syncMirrorsLocked copies every primary mirrored queue's state to
// peers. Caller holds root.mu. Peer locks are TryLock-ed to avoid
// lock-order deadlock with a peer concurrently syncing back; a
// skipped peer catches up on the next sync.
func (b *Broker) syncMirrorsLocked() {
	root := b.root
	if root.cluster == nil || len(root.mirroredQueues) == 0 {
		return
	}
	peers := root.peersLocked()
	if len(peers) == 0 {
		return
	}
	type queueSnapshot struct {
		vhost    string
		queue    *queueState
		msgs     []*message
		bindings []mirrorBinding
	}
	var snaps []queueSnapshot
	brokers := []*Broker{root}
	for _, child := range root.children {
		brokers = append(brokers, child)
	}
	for _, child := range brokers {
		for _, q := range child.queueOrder {
			if q.mirrored || !root.mirroredQueues[child.vhost+"\x00"+q.name] {
				continue
			}
			snap := queueSnapshot{vhost: child.vhost, queue: q}
			for _, msg := range q.msgs {
				snap.msgs = append(snap.msgs, cloneMessage(msg))
			}
			// Unacked messages mirror as ready+redelivered, matching
			// restart recovery semantics.
			for ch, chBroker := range root.channels {
				if chBroker != child {
					continue
				}
				for _, u := range ch.unacked {
					if u.queue == q {
						cp := cloneMessage(u.msg)
						cp.redelivered = true
						snap.msgs = append([]*message{cp}, snap.msgs...)
					}
				}
			}
			for _, ex := range child.exchanges {
				for _, bind := range ex.bindings {
					if bind.queue == q {
						snap.bindings = append(snap.bindings, mirrorBinding{
							exchange: ex.name, typ: ex.typ, durable: ex.durable,
							alternate: ex.alternate, key: bind.key, args: bind.args})
					}
				}
			}
			snaps = append(snaps, snap)
		}
	}
	// Queues deleted on the primary: propagate the deletion.
	present := map[string]bool{}
	for _, snap := range snaps {
		present[snap.vhost+"\x00"+snap.queue.name] = true
	}
	var deleted []string
	for key := range root.mirroredQueues {
		if !present[key] {
			deleted = append(deleted, key)
		}
	}
	for _, peer := range peers {
		if !peer.mu.TryLock() {
			continue
		}
		for _, snap := range snaps {
			peer.applyMirrorLocked(snap.vhost, snap.queue, snap.msgs, snap.bindings)
		}
		for _, key := range deleted {
			vhost, name, _ := strings.Cut(key, "\x00")
			child := peer
			if vhost != "/" {
				child = peer.children[vhost]
			}
			if child != nil {
				if q, ok := child.queues[name]; ok && q.mirrored {
					child.deleteQueueLocked(q)
				}
			}
		}
		peer.mu.Unlock()
	}
	for _, key := range deleted {
		delete(root.mirroredQueues, key)
	}
}

type mirrorBinding struct {
	exchange  string
	typ       string
	durable   bool
	alternate string
	key       string
	args      map[string]any
}

// applyMirrorLocked installs/updates the mirror copy of q on this
// (peer) broker. Caller holds this broker's root.mu. It does not
// persist or re-sync (the copy is marked mirrored).
func (b *Broker) applyMirrorLocked(vhost string, src *queueState, msgs []*message, bindings []mirrorBinding) {
	root := b.root
	child := root
	if vhost != "" && vhost != "/" {
		var ok bool
		child, ok = root.children[vhost]
		if !ok {
			child = &Broker{
				mu: root.mu, dispatchMu: root.dispatchMu,
				exchanges: make(map[string]*exchangeState),
				queues:    make(map[string]*queueState),
				root:      root, vhost: vhost,
			}
			child.initExchanges()
			if root.children == nil {
				root.children = make(map[string]*Broker)
			}
			root.children[vhost] = child
		}
	}
	q, ok := child.queues[src.name]
	if !ok {
		q = &queueState{name: src.name}
		child.queues[src.name] = q
		child.queueOrder = append(child.queueOrder, q)
	}
	if !q.mirrored && root.mirroredQueues[vhost+"\x00"+src.name] {
		return // we are primary for this queue; do not overwrite
	}
	q.durable = src.durable
	q.autoDelete = src.autoDelete
	q.args = src.args
	applyQueueArgs(q, src.args)
	q.mirrored = true
	q.msgs = nil
	for _, msg := range msgs {
		q.msgs = append(q.msgs, cloneMessage(msg))
	}
	// Ensure exchanges + bindings exist so promotion can serve
	// publishes immediately.
	for _, mb := range bindings {
		ex, exists := child.exchanges[mb.exchange]
		if !exists {
			ex = &exchangeState{name: mb.exchange, typ: mb.typ,
				durable: mb.durable, alternate: mb.alternate}
			child.exchanges[mb.exchange] = ex
		}
		found := false
		for i, bind := range ex.bindings {
			if bind.queue == q && bind.key == mb.key {
				ex.bindings[i].args = mb.args
				found = true
			}
		}
		if !found {
			ex.bindings = append(ex.bindings, binding{queue: q, key: mb.key, args: mb.args})
		}
	}
}

func cloneMessage(msg *message) *message {
	cp := *msg
	cp.body = append([]byte(nil), msg.body...)
	if msg.props.Headers != nil {
		headers := make(map[string]any, len(msg.props.Headers))
		for k, v := range msg.props.Headers {
			headers[k] = v
		}
		cp.props.Headers = headers
	}
	return &cp
}
