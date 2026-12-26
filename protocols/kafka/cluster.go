package kafka

import (
	"fmt"
	"sort"
)

// Replication subset: a multi-broker in-process cluster. Brokers
// JoinCluster with node ids; CreateTopicReplicated assigns each
// partition a leader and replica set round-robin across nodes.
// Produce to a non-leader partition is rejected
// NOT_LEADER_OR_FOLLOWER (6); produce to the leader synchronously
// replicates to followers via follower-fetch (followers copy batches
// from their log end offset), then the leader recomputes the ISR
// (replicas caught up to the leader LEO and available) and the high
// watermark (min LEO over the ISR). Fetch only exposes records below
// the HW, on leader or follower. Metadata advertises all brokers and
// per-partition leader/replicas/ISR/offline replicas.
//
// Honest limits: in-process only (no inter-broker wire protocol, no
// controller/KRaft, no leader election on failure — PromoteLeader is
// a manual subset), replication is synchronous on produce (no
// replica.lag timing: a follower that is available always catches up
// immediately, so ISR shrink happens only via SetAvailable(false)),
// and acks levels are not distinguished (every produce waits for the
// synchronous replication pass).

type kafkaCluster struct {
	nodes map[int32]*Broker
}

type clusterNodeInfo struct {
	id   int32
	host string
	port int32
}

// JoinCluster joins this broker (as nodeID) and peers into one
// in-process cluster. Peers keep their node ids (set via Options or
// a previous JoinCluster/SetNodeID); peers with unset/duplicate ids
// get the next free ids. Host/port for metadata come from each
// broker's Options when served, or SetNodeAddress.
func (b *Broker) JoinCluster(nodeID int32, peers ...*Broker) error {
	b.mu.Lock()
	if b.cluster == nil {
		b.cluster = &kafkaCluster{nodes: map[int32]*Broker{}}
	}
	cluster := b.cluster
	if existing, ok := cluster.nodes[nodeID]; ok && existing != b {
		b.mu.Unlock()
		return fmt.Errorf("kafka: cluster node id %d already in use", nodeID)
	}
	delete(cluster.nodes, b.nodeID)
	b.nodeID = nodeID
	cluster.nodes[nodeID] = b
	b.mu.Unlock()

	for _, peer := range peers {
		if peer == nil || peer == b {
			continue
		}
		peer.mu.Lock()
		if peer.cluster != nil && peer.cluster != cluster {
			for id, node := range peer.cluster.nodes {
				if _, taken := cluster.nodes[id]; !taken {
					cluster.nodes[id] = node
					node.cluster = cluster
				}
			}
		}
		if _, taken := cluster.nodes[peer.nodeID]; taken && cluster.nodes[peer.nodeID] != peer {
			// Assign next free id.
			next := int32(0)
			for {
				if _, taken := cluster.nodes[next]; !taken {
					break
				}
				next++
			}
			peer.nodeID = next
		}
		peer.cluster = cluster
		cluster.nodes[peer.nodeID] = peer
		peer.mu.Unlock()
	}
	return nil
}

// SetNodeAddress sets the advertised host/port for metadata (Serve
// options normally provide these).
func (b *Broker) SetNodeAddress(host string, port int32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.host, b.port = host, port
}

// NodeID returns this broker's cluster node id.
func (b *Broker) NodeID() int32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.nodeID
}

// SetAvailable simulates a broker going down/up for replication: an
// unavailable follower is skipped by replication and drops out of
// the ISR (listed as offline in metadata) until it returns and
// catches up via ReplicateOnce or the next produce.
func (b *Broker) SetAvailable(available bool) {
	b.mu.Lock()
	b.available = available
	cluster := b.cluster
	b.mu.Unlock()
	if available && cluster != nil {
		// Catch up everything we follow, then refresh ISRs.
		for _, node := range cluster.sortedNodes() {
			node.ReplicateOnce()
		}
	}
}

// clusterBrokers lists metadata broker entries: all cluster nodes,
// or just this broker (with the server's advertised address) when
// standalone.
func (b *Broker) clusterBrokers(selfID int32, selfHost string, selfPort int32) []clusterNodeInfo {
	b.mu.Lock()
	cluster := b.cluster
	b.mu.Unlock()
	if cluster == nil {
		return []clusterNodeInfo{{id: selfID, host: selfHost, port: selfPort}}
	}
	var out []clusterNodeInfo
	for _, node := range cluster.sortedNodes() {
		node.mu.Lock()
		info := clusterNodeInfo{id: node.nodeID, host: node.host, port: node.port}
		node.mu.Unlock()
		if info.id == selfID {
			if info.host == "" {
				info.host = selfHost
			}
			if info.port == 0 {
				info.port = selfPort
			}
		}
		if info.host == "" {
			info.host = "127.0.0.1"
		}
		out = append(out, info)
	}
	return out
}

func (c *kafkaCluster) sortedNodes() []*Broker {
	ids := make([]int, 0, len(c.nodes))
	for id := range c.nodes {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	nodes := make([]*Broker, 0, len(ids))
	for _, id := range ids {
		nodes = append(nodes, c.nodes[int32(id)])
	}
	return nodes
}

func (c *kafkaCluster) sortedIDs() []int32 {
	nodes := c.sortedNodes()
	ids := make([]int32, len(nodes))
	for i, node := range nodes {
		node.mu.Lock()
		ids[i] = node.nodeID
		node.mu.Unlock()
	}
	return ids
}

// CreateTopicReplicated creates a topic with partition assignments
// across the cluster: partition i is led by nodes[i%n] with replicas
// rotating from there. replicationFactor <=0 means cluster size;
// values above cluster size are capped. On a standalone broker it is
// CreateTopic. Existing topics keep their data; assignments are
// (re)installed and replication is kicked.
func (b *Broker) CreateTopicReplicated(name string, numPartitions, replicationFactor int) error {
	if !validTopicName(name) {
		return fmt.Errorf("kafka: invalid topic name %q", name)
	}
	if numPartitions <= 0 {
		numPartitions = 1
	}
	b.mu.Lock()
	cluster := b.cluster
	b.mu.Unlock()
	if cluster == nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.ensureTopicLocked(name, numPartitions)
		return nil
	}
	ids := cluster.sortedIDs()
	if replicationFactor <= 0 || replicationFactor > len(ids) {
		replicationFactor = len(ids)
	}
	for partition := 0; partition < numPartitions; partition++ {
		replicas := make([]int32, replicationFactor)
		for r := 0; r < replicationFactor; r++ {
			replicas[r] = ids[(partition+r)%len(ids)]
		}
		leader := replicas[0]
		for _, node := range cluster.sortedNodes() {
			node.mu.Lock()
			topic := node.ensureTopicLocked(name, numPartitions)
			part := topic.partitions[partition]
			part.leader = leader
			part.hasLeader = true
			part.replicas = append([]int32(nil), replicas...)
			if len(part.isr) == 0 {
				part.isr = append([]int32(nil), replicas...)
			}
			if node.nodeID == leader && part.followerLEO == nil {
				part.followerLEO = map[int32]int64{}
			}
			node.mu.Unlock()
		}
	}
	for partition := 0; partition < numPartitions; partition++ {
		b.replicatePartition(name, int32(partition))
	}
	return nil
}

// ISR returns the in-sync replica set for a partition as this broker
// knows it.
func (b *Broker) ISR(topic string, partition int32) ([]int32, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	part := b.partitionLocked(topic, partition)
	if part == nil {
		return nil, false
	}
	if !part.hasLeader {
		return []int32{b.nodeID}, true
	}
	return append([]int32(nil), part.isr...), true
}

// Leader returns the partition leader node id as this broker knows it.
func (b *Broker) Leader(topic string, partition int32) (int32, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	part := b.partitionLocked(topic, partition)
	if part == nil {
		return 0, false
	}
	if !part.hasLeader {
		return b.nodeID, true
	}
	return part.leader, true
}

// PromoteLeader manually moves partition leadership to newLeader
// (which must be a replica): it first replicates from the old
// leader, then installs the new leader on every node. Manual subset
// only — no automatic election.
func (b *Broker) PromoteLeader(topic string, partition int32, newLeader int32) error {
	b.mu.Lock()
	cluster := b.cluster
	part := b.partitionLocked(topic, partition)
	if part == nil || !part.hasLeader {
		b.mu.Unlock()
		return fmt.Errorf("kafka: no replicated partition %s/%d", topic, partition)
	}
	isReplica := false
	for _, id := range part.replicas {
		if id == newLeader {
			isReplica = true
		}
	}
	b.mu.Unlock()
	if !isReplica {
		return fmt.Errorf("kafka: node %d is not a replica of %s/%d", newLeader, topic, partition)
	}
	if cluster == nil {
		return fmt.Errorf("kafka: broker is not in a cluster")
	}
	// Catch the new leader up from the old leader first.
	for _, node := range cluster.sortedNodes() {
		node.replicatePartition(topic, partition)
	}
	for _, node := range cluster.sortedNodes() {
		node.mu.Lock()
		if p := node.partitionLocked(topic, partition); p != nil {
			p.leader = newLeader
			if node.nodeID == newLeader {
				p.followerLEO = map[int32]int64{}
				for _, id := range p.replicas {
					p.followerLEO[id] = p.nextOffset
				}
				p.hw = p.nextOffset
				p.isr = append([]int32(nil), p.replicas...)
			}
		}
		node.mu.Unlock()
	}
	return nil
}

// ReplicateOnce runs one follower-fetch replication pass for every
// partition this broker leads, returning how many batches were
// copied to followers.
func (b *Broker) ReplicateOnce() int {
	b.mu.Lock()
	type tp struct {
		topic     string
		partition int32
	}
	var led []tp
	for name, topic := range b.topics {
		for i, part := range topic.partitions {
			if part.hasLeader && part.leader == b.nodeID && len(part.replicas) > 1 {
				led = append(led, tp{name, int32(i)})
			}
		}
	}
	b.mu.Unlock()
	total := 0
	for _, item := range led {
		total += b.replicatePartition(item.topic, item.partition)
	}
	return total
}

// replicatePartition copies missing batches from the leader (this
// broker, if it leads; otherwise it asks the leader) to each
// follower, then recomputes ISR/HW on the leader and pushes HW/ISR
// to followers. Returns batches copied.
func (b *Broker) replicatePartition(topic string, partition int32) int {
	b.mu.Lock()
	cluster := b.cluster
	part := b.partitionLocked(topic, partition)
	if cluster == nil || part == nil || !part.hasLeader || len(part.replicas) <= 1 {
		b.mu.Unlock()
		return 0
	}
	leaderID := part.leader
	b.mu.Unlock()
	if leaderID != b.nodeID {
		leader := cluster.nodes[leaderID]
		if leader == nil {
			return 0
		}
		return leader.replicatePartition(topic, partition)
	}

	copied := 0
	// Snapshot leader state.
	b.mu.Lock()
	part = b.partitionLocked(topic, partition)
	if part == nil {
		b.mu.Unlock()
		return 0
	}
	replicas := append([]int32(nil), part.replicas...)
	leaderBatches := append([]storedBatch(nil), part.batches...)
	leaderLEO := part.nextOffset
	if part.followerLEO == nil {
		part.followerLEO = map[int32]int64{}
	}
	part.followerLEO[b.nodeID] = leaderLEO
	b.mu.Unlock()

	followerLEOs := map[int32]int64{b.nodeID: leaderLEO}
	available := map[int32]bool{b.nodeID: true}
	for _, replicaID := range replicas {
		if replicaID == b.nodeID {
			continue
		}
		follower := cluster.nodes[replicaID]
		if follower == nil {
			continue
		}
		follower.mu.Lock()
		if !follower.available {
			follower.mu.Unlock()
			available[replicaID] = false
			continue
		}
		available[replicaID] = true
		// Ensure the follower has the topic/assignment (auto-create
		// races, late join).
		ftopic := follower.ensureTopicLocked(topic, int(partition)+1)
		fpart := ftopic.partitions[partition]
		fpart.leader = leaderID
		fpart.hasLeader = true
		fpart.replicas = append([]int32(nil), replicas...)
		// Follower fetch: append leader batches past our LEO.
		for _, batch := range leaderBatches {
			if batch.lastOffset < fpart.nextOffset {
				continue
			}
			cp := batch
			cp.raw = append([]byte(nil), batch.raw...)
			fpart.batches = append(fpart.batches, cp)
			fpart.nextOffset = batch.lastOffset + 1
			copied++
		}
		followerLEOs[replicaID] = fpart.nextOffset
		close(follower.notify)
		follower.notify = make(chan struct{})
		follower.mu.Unlock()
	}

	// Recompute ISR (available replicas caught up to leader LEO) and
	// HW (min LEO over ISR) on the leader.
	b.mu.Lock()
	part = b.partitionLocked(topic, partition)
	if part == nil {
		b.mu.Unlock()
		return copied
	}
	for id, leo := range followerLEOs {
		part.followerLEO[id] = leo
	}
	var isr []int32
	hw := leaderLEO
	for _, replicaID := range replicas {
		leo, known := followerLEOs[replicaID]
		if !known {
			leo = part.followerLEO[replicaID]
		}
		if available[replicaID] && leo >= leaderLEO {
			isr = append(isr, replicaID)
		}
	}
	if len(isr) == 0 {
		isr = []int32{b.nodeID}
	}
	for _, replicaID := range isr {
		leo := followerLEOs[replicaID]
		if replicaID == b.nodeID {
			leo = leaderLEO
		}
		if leo < hw {
			hw = leo
		}
	}
	part.isr = isr
	part.hw = hw
	close(b.notify)
	b.notify = make(chan struct{})
	b.mu.Unlock()

	// Push HW/ISR to followers so their fetch/metadata agree.
	for _, replicaID := range replicas {
		if replicaID == b.nodeID {
			continue
		}
		follower := cluster.nodes[replicaID]
		if follower == nil {
			continue
		}
		follower.mu.Lock()
		if fpart := follower.partitionLocked(topic, partition); fpart != nil {
			fpart.isr = append([]int32(nil), isr...)
			if hw < fpart.nextOffset {
				fpart.hw = hw
			} else {
				fpart.hw = fpart.nextOffset
			}
		}
		follower.mu.Unlock()
	}
	return copied
}
