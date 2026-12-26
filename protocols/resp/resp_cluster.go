package resp

// Cluster subset, AOF persistence, and snapshot SCAN.
//
// Cluster: CRC16 (XMODEM) hash slots with {hash-tag} support.
// Single-node mode (Options.ClusterSlots) serves the given ranges and
// MOVED-redirects the rest, as before. In-process cluster mode: nodes
// sharing one Options.ClusterRegistry gossip slot ownership, roles and
// migration state through the registry (shared memory stands in for the
// cluster bus; there is no wire gossip, quorum, or failure detection).
// Each gossip round (100ms ticker, and forced on CLUSTER commands)
// copies the full registry state into every node's view, which
// CLUSTER NODES/SLOTS/INFO report; command routing reads the registry
// directly so MOVED/ASK targets are never stale. Supported:
// CLUSTER SLOTS/NODES/INFO/MYID/KEYSLOT/SHARDS, SETSLOT
// MIGRATING/IMPORTING/NODE/STABLE with ASK redirection (ASKING command;
// a migrating slot serves existing keys locally and ASK-redirects
// missing ones, an importing slot serves only after ASKING),
// ADDSLOTS/DELSLOTS, COUNTKEYSINSLOT/GETKEYSINSLOT, REPLICATE,
// FAILOVER (manual, on a replica or its master; promotes the replica
// without waiting for catch-up, transfers slots, and re-points
// replication), MEET/FORGET for registry
// nodes, RESET, BUMPEPOCH. No automatic failover, resharding data
// movement (SETSLOT NODE moves ownership, not keys), or replica reads.
//
// AOF: Options.AOFPath appends every successful mutating command as a
// RESP array (with SELECT markers on DB change) and fsyncs each append;
// on start the file is replayed before accepting connections. Relative
// expiries replay as durations from replay time. XREADGROUP is logged
// without BLOCK so pending state is rebuilt. EVAL/FCALL are logged as
// issued (inner redis.call mutations are not double-logged); FCALL of a
// Go-registered function needs Options.Functions re-registered on
// restart. BGREWRITEAOF rewrites to a minimal command log and
// SAVE/BGSAVE write Sutra-format snapshots (resp_persist.go).
//
// SCAN: cursor 0 takes a snapshot of the matching keys (MATCH/TYPE
// applied then); the returned cursor encodes snapshot+offset. Pages walk
// the snapshot: keys present for the whole scan appear exactly once,
// keys added later never appear, keys deleted later may still appear.
// Snapshots expire after 5 minutes; at most 1024 are kept (oldest
// evicted). An unknown/expired cursor is an error.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SlotRange is an inclusive hash-slot range this node serves.
type SlotRange struct{ Min, Max int }

// CRC16 XMODEM table (Redis cluster hash function).
var crc16Table [256]uint16

func init() {
	for i := 0; i < 256; i++ {
		crc := uint16(i) << 8
		for j := 0; j < 8; j++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
		crc16Table[i] = crc
	}
}

func crc16(data string) uint16 {
	var crc uint16
	for i := 0; i < len(data); i++ {
		crc = crc<<8 ^ crc16Table[byte(crc>>8)^data[i]]
	}
	return crc
}

// keySlot computes the Redis cluster hash slot for a key.
func keySlot(key string) int {
	if i := strings.IndexByte(key, '{'); i >= 0 {
		if j := strings.IndexByte(key[i+1:], '}'); j > 0 {
			key = key[i+1 : i+1+j]
		}
	}
	return int(crc16(key) & 16383)
}

// ---- in-process cluster registry ----

// ClusterRegistry is the shared gossip medium for in-process cluster
// nodes. Create one with NewClusterRegistry and pass it as
// Options.ClusterRegistry to each node; nodes register on serve and
// unregister when their listener closes.
type ClusterRegistry struct {
	mu    sync.Mutex
	nodes map[string]*clusterNode
	epoch int64
}

func NewClusterRegistry() *ClusterRegistry {
	return &ClusterRegistry{nodes: map[string]*clusterNode{}}
}

type clusterNode struct {
	id        string
	addr      string
	slots     []SlotRange
	role      string // master|replica
	masterID  string
	migrating map[int]string // slot -> target node id
	importing map[int]string // slot -> source node id
	epoch     int64
	srv       *server
	view      map[string]*clusterNode // last gossip snapshot (no srv/view)
}

func (n *clusterNode) snapshot() *clusterNode {
	cp := *n
	cp.slots = append([]SlotRange(nil), n.slots...)
	cp.migrating = map[int]string{}
	for k, v := range n.migrating {
		cp.migrating[k] = v
	}
	cp.importing = map[int]string{}
	for k, v := range n.importing {
		cp.importing[k] = v
	}
	cp.srv = nil
	cp.view = nil
	return &cp
}

func (r *ClusterRegistry) register(s *server) {
	r.mu.Lock()
	defer r.mu.Unlock()
	role, masterID := "master", ""
	if s.opts.ClusterMasterID != "" {
		role, masterID = "replica", s.opts.ClusterMasterID
	}
	r.nodes[s.clusterID] = &clusterNode{
		id: s.clusterID, addr: s.clusterAddr,
		slots: append([]SlotRange(nil), s.opts.ClusterSlots...),
		role:  role, masterID: masterID,
		migrating: map[int]string{}, importing: map[int]string{},
		srv: s,
	}
	r.gossipLocked()
}

func (r *ClusterRegistry) unregister(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.nodes, id)
	r.gossipLocked()
}

func (r *ClusterRegistry) nodeAddr(id string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := r.nodes[id]; n != nil {
		return n.addr, true
	}
	return "", false
}

// gossipLocked copies full state into every node's view.
func (r *ClusterRegistry) gossipLocked() {
	view := map[string]*clusterNode{}
	for id, n := range r.nodes {
		view[id] = n.snapshot()
	}
	for _, n := range r.nodes {
		n.view = view
	}
}

// gossip forces one gossip round.
func (r *ClusterRegistry) gossip() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gossipLocked()
}

// viewOf returns the node's gossip view (after a fresh round).
func (r *ClusterRegistry) viewOf(id string) map[string]*clusterNode {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gossipLocked()
	if n := r.nodes[id]; n != nil {
		return n.view
	}
	return map[string]*clusterNode{}
}

func (s *server) gossipLoop(stop chan struct{}) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.opts.ClusterRegistry.gossip()
		}
	}
}

func (s *server) nodeID() string {
	if s.opts.ClusterRegistry == nil && s.opts.ClusterID == "" {
		return "sutra-node-0"
	}
	return s.clusterID
}

func rangesContain(ranges []SlotRange, slot int) bool {
	for _, r := range ranges {
		if slot >= r.Min && slot <= r.Max {
			return true
		}
	}
	return false
}

func (s *server) servedRanges() []SlotRange {
	if reg := s.opts.ClusterRegistry; reg != nil {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		if n := reg.nodes[s.clusterID]; n != nil {
			return append([]SlotRange(nil), n.slots...)
		}
		return nil
	}
	if len(s.opts.ClusterSlots) == 0 {
		return []SlotRange{{0, 16383}}
	}
	return s.opts.ClusterSlots
}

func (s *server) servesSlot(slot int) bool {
	return rangesContain(s.servedRanges(), slot)
}

// slotRouting resolves ownership/migration for one slot.
type slotRouting struct {
	ownerID, ownerAddr string
	isSelf             bool
	migratingTo        string // addr, when owner is migrating the slot away
	importing          bool   // this node is importing the slot
}

func (s *server) routeSlot(slot int) slotRouting {
	if reg := s.opts.ClusterRegistry; reg != nil {
		reg.mu.Lock()
		defer reg.mu.Unlock()
		var out slotRouting
		for _, n := range reg.nodes {
			if n.role == "master" && rangesContain(n.slots, slot) {
				out.ownerID, out.ownerAddr = n.id, n.addr
				out.isSelf = n.id == s.clusterID
				if target, ok := n.migrating[slot]; ok {
					if tn := reg.nodes[target]; tn != nil {
						out.migratingTo = tn.addr
					} else {
						out.migratingTo = target
					}
				}
			}
		}
		if self := reg.nodes[s.clusterID]; self != nil {
			_, out.importing = self.importing[slot]
		}
		return out
	}
	out := slotRouting{ownerID: s.nodeID(), ownerAddr: s.clusterAddr,
		isSelf: s.servesSlot(slot)}
	if target, ok := s.migrating[slot]; ok && out.isSelf {
		out.migratingTo = target
	}
	_, out.importing = s.importing[slot]
	if out.importing {
		out.isSelf = false
	}
	return out
}

// clusterCheck writes MOVED/ASK/CROSSSLOT/CLUSTERDOWN and returns true
// if the command must not execute here.
func (s *server) clusterCheck(cn *conn, w io.Writer, cmd string, args []string) bool {
	if s.opts.ClusterRegistry == nil && len(s.opts.ClusterSlots) == 0 &&
		len(s.migrating) == 0 && len(s.importing) == 0 {
		return false
	}
	keys := commandKeys(cmd, args)
	if len(keys) == 0 {
		return false
	}
	slot := keySlot(keys[0])
	for _, k := range keys[1:] {
		if keySlot(k) != slot {
			errCode(w, "CROSSSLOT", "Keys in request don't hash to the same slot")
			return true
		}
	}
	r := s.routeSlot(slot)
	switch {
	case r.isSelf:
		if r.migratingTo != "" && !s.existsKey(cn.db, keys[0]) {
			fmt.Fprintf(w, "-ASK %d %s\r\n", slot, r.migratingTo)
			return true
		}
		return false
	case r.importing && cn.asking:
		return false
	case r.ownerAddr != "":
		fmt.Fprintf(w, "-MOVED %d %s\r\n", slot, r.ownerAddr)
		return true
	default:
		errCode(w, "CLUSTERDOWN", "Hash slot not served")
		return true
	}
}

// range helpers
func removeSlot(ranges []SlotRange, slot int) []SlotRange {
	var out []SlotRange
	for _, r := range ranges {
		switch {
		case slot < r.Min || slot > r.Max:
			out = append(out, r)
		case r.Min == r.Max:
			// dropped
		case slot == r.Min:
			out = append(out, SlotRange{r.Min + 1, r.Max})
		case slot == r.Max:
			out = append(out, SlotRange{r.Min, r.Max - 1})
		default:
			out = append(out, SlotRange{r.Min, slot - 1}, SlotRange{slot + 1, r.Max})
		}
	}
	return out
}

func addSlot(ranges []SlotRange, slot int) []SlotRange {
	ranges = append(ranges, SlotRange{slot, slot})
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].Min < ranges[j].Min })
	var out []SlotRange
	for _, r := range ranges {
		if len(out) > 0 && r.Min <= out[len(out)-1].Max+1 {
			if r.Max > out[len(out)-1].Max {
				out[len(out)-1].Max = r.Max
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func parseSlotArg(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 16383 {
		return 0, fmt.Errorf("invalid slot")
	}
	return n, nil
}

func splitAddr(addr string) (string, int) {
	host, port := addr, 6379
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
		if p, err := strconv.Atoi(addr[i+1:]); err == nil {
			port = p
		}
	}
	return host, port
}

// clusterViewNodes returns node snapshots for reporting: registry view,
// or a synthetic single node.
func (s *server) clusterViewNodes() []*clusterNode {
	if reg := s.opts.ClusterRegistry; reg != nil {
		view := reg.viewOf(s.clusterID)
		out := make([]*clusterNode, 0, len(view))
		for _, n := range view {
			out = append(out, n)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
		return out
	}
	role := "master"
	if s.isReplica {
		role = "replica"
	}
	return []*clusterNode{{
		id: s.nodeID(), addr: s.clusterAddr, slots: s.servedRanges(),
		role: role, migrating: s.migrating, importing: s.importing,
	}}
}

func (s *server) cmdCluster(cn *conn, w io.Writer, args []string) {
	sub := strings.ToUpper(args[1])
	reg := s.opts.ClusterRegistry
	switch sub {
	case "KEYSLOT":
		if len(args) != 3 {
			arity(w, "CLUSTER KEYSLOT")
			return
		}
		intReply(w, int64(keySlot(args[2])))
	case "MYID":
		bulk(w, s.nodeID())
	case "SLOTS":
		nodes := s.clusterViewNodes()
		type slotEntry struct {
			r     SlotRange
			owner *clusterNode
		}
		var entries []slotEntry
		for _, n := range nodes {
			if n.role != "master" {
				continue
			}
			for _, r := range n.slots {
				entries = append(entries, slotEntry{r, n})
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].r.Min < entries[j].r.Min })
		arrayHdr(w, len(entries))
		for _, e := range entries {
			var replicas []*clusterNode
			for _, n := range nodes {
				if n.role == "replica" && n.masterID == e.owner.id {
					replicas = append(replicas, n)
				}
			}
			arrayHdr(w, 3+len(replicas))
			intReply(w, int64(e.r.Min))
			intReply(w, int64(e.r.Max))
			for _, n := range append([]*clusterNode{e.owner}, replicas...) {
				host, port := splitAddr(n.addr)
				arrayHdr(w, 3)
				bulk(w, host)
				intReply(w, int64(port))
				bulk(w, n.id)
			}
		}
	case "SHARDS":
		nodes := s.clusterViewNodes()
		var masters []*clusterNode
		for _, n := range nodes {
			if n.role == "master" && len(n.slots) > 0 {
				masters = append(masters, n)
			}
		}
		arrayHdr(w, len(masters))
		for _, m := range masters {
			arrayHdr(w, 4)
			bulk(w, "slots")
			var flat []int
			for _, r := range m.slots {
				flat = append(flat, r.Min, r.Max)
			}
			arrayHdr(w, len(flat))
			for _, v := range flat {
				intReply(w, int64(v))
			}
			bulk(w, "nodes")
			var members []*clusterNode
			members = append(members, m)
			for _, n := range nodes {
				if n.role == "replica" && n.masterID == m.id {
					members = append(members, n)
				}
			}
			arrayHdr(w, len(members))
			for _, n := range members {
				host, port := splitAddr(n.addr)
				arrayHdr(w, 8)
				bulk(w, "id")
				bulk(w, n.id)
				bulk(w, "endpoint")
				bulk(w, host)
				bulk(w, "port")
				intReply(w, int64(port))
				bulk(w, "role")
				bulk(w, n.role)
			}
		}
	case "NODES":
		nodes := s.clusterViewNodes()
		var b strings.Builder
		for _, n := range nodes {
			_, port := splitAddr(n.addr)
			flags := n.role
			if n.role == "replica" {
				flags = "slave"
			}
			if n.id == s.nodeID() {
				flags = "myself," + flags
			}
			master := "-"
			if n.role == "replica" && n.masterID != "" {
				master = n.masterID
			}
			var slots []string
			for _, r := range n.slots {
				if r.Min == r.Max {
					slots = append(slots, strconv.Itoa(r.Min))
				} else {
					slots = append(slots, fmt.Sprintf("%d-%d", r.Min, r.Max))
				}
			}
			for slot, target := range n.migrating {
				slots = append(slots, fmt.Sprintf("[%d->-%s]", slot, target))
			}
			for slot, source := range n.importing {
				slots = append(slots, fmt.Sprintf("[%d-<-%s]", slot, source))
			}
			sort.Strings(slots)
			fmt.Fprintf(&b, "%s %s@%d %s %s 0 0 %d connected %s\n",
				n.id, n.addr, port+10000, flags, master, n.epoch,
				strings.Join(slots, " "))
		}
		bulk(w, b.String())
	case "INFO":
		nodes := s.clusterViewNodes()
		assigned, masters := 0, 0
		for _, n := range nodes {
			if n.role == "master" {
				masters++
				for _, r := range n.slots {
					assigned += r.Max - r.Min + 1
				}
			}
		}
		state := "ok"
		if assigned < 16384 {
			state = "fail"
		}
		epoch := int64(0)
		if reg != nil {
			reg.mu.Lock()
			epoch = reg.epoch
			reg.mu.Unlock()
		}
		bulk(w, fmt.Sprintf("cluster_state:%s\r\ncluster_slots_assigned:%d\r\ncluster_slots_ok:%d\r\ncluster_slots_pfail:0\r\ncluster_slots_fail:0\r\ncluster_known_nodes:%d\r\ncluster_size:%d\r\ncluster_current_epoch:%d\r\ncluster_my_epoch:%d\r\n",
			state, assigned, assigned, len(nodes), masters, epoch, epoch))
	case "SETSLOT":
		if len(args) < 4 {
			arity(w, "CLUSTER SETSLOT")
			return
		}
		slot, err := parseSlotArg(args[2])
		if err != nil {
			errReply(w, "Invalid slot or number of slots")
			return
		}
		mode := strings.ToUpper(args[3])
		target := ""
		if len(args) > 4 {
			target = args[4]
		}
		if reg == nil {
			// Local migration state only.
			switch mode {
			case "MIGRATING":
				s.migrating[slot] = target
			case "IMPORTING":
				s.importing[slot] = target
			case "STABLE":
				delete(s.migrating, slot)
				delete(s.importing, slot)
			case "NODE":
				delete(s.migrating, slot)
				delete(s.importing, slot)
			default:
				syntaxErr(w)
				return
			}
			simple(w, "OK")
			return
		}
		reg.mu.Lock()
		self := reg.nodes[s.clusterID]
		switch mode {
		case "MIGRATING":
			if reg.nodes[target] == nil {
				reg.mu.Unlock()
				errReply(w, "Unknown node "+target)
				return
			}
			self.migrating[slot] = target
		case "IMPORTING":
			if reg.nodes[target] == nil {
				reg.mu.Unlock()
				errReply(w, "Unknown node "+target)
				return
			}
			self.importing[slot] = target
		case "STABLE":
			delete(self.migrating, slot)
			delete(self.importing, slot)
		case "NODE":
			tn := reg.nodes[target]
			if tn == nil {
				reg.mu.Unlock()
				errReply(w, "Unknown node "+target)
				return
			}
			for _, n := range reg.nodes {
				n.slots = removeSlot(n.slots, slot)
				delete(n.migrating, slot)
				delete(n.importing, slot)
			}
			tn.slots = addSlot(tn.slots, slot)
			tn.role, tn.masterID = "master", ""
			reg.epoch++
			tn.epoch = reg.epoch
		default:
			reg.mu.Unlock()
			syntaxErr(w)
			return
		}
		reg.gossipLocked()
		reg.mu.Unlock()
		simple(w, "OK")
	case "ADDSLOTS", "DELSLOTS":
		if reg == nil {
			errReply(w, "CLUSTER "+sub+" requires an in-process cluster registry")
			return
		}
		var slots []int
		for _, a := range args[2:] {
			if strings.Contains(a, "-") {
				parts := strings.SplitN(a, "-", 2)
				lo, e1 := parseSlotArg(parts[0])
				hi, e2 := parseSlotArg(parts[1])
				if e1 != nil || e2 != nil || hi < lo {
					errReply(w, "Invalid slot or number of slots")
					return
				}
				for i := lo; i <= hi; i++ {
					slots = append(slots, i)
				}
			} else {
				n, err := parseSlotArg(a)
				if err != nil {
					errReply(w, "Invalid slot or number of slots")
					return
				}
				slots = append(slots, n)
			}
		}
		reg.mu.Lock()
		self := reg.nodes[s.clusterID]
		for _, slot := range slots {
			if sub == "ADDSLOTS" {
				for _, n := range reg.nodes {
					if n.id != s.clusterID {
						n.slots = removeSlot(n.slots, slot)
					}
				}
				self.slots = addSlot(self.slots, slot)
			} else {
				self.slots = removeSlot(self.slots, slot)
			}
		}
		reg.epoch++
		self.epoch = reg.epoch
		reg.gossipLocked()
		reg.mu.Unlock()
		simple(w, "OK")
	case "COUNTKEYSINSLOT", "GETKEYSINSLOT":
		if len(args) < 3 {
			arity(w, "CLUSTER "+sub)
			return
		}
		slot, err := parseSlotArg(args[2])
		if err != nil {
			errReply(w, "Invalid slot or number of slots")
			return
		}
		var keys []string
		for _, k := range s.allKeys(cn.db, "*") {
			if keySlot(k) == slot {
				keys = append(keys, k)
			}
		}
		if sub == "COUNTKEYSINSLOT" {
			intReply(w, int64(len(keys)))
			return
		}
		count := len(keys)
		if len(args) > 3 {
			if n, err := strconv.Atoi(args[3]); err == nil && n < count {
				count = n
			}
		}
		arrayHdr(w, count)
		for _, k := range keys[:count] {
			bulk(w, k)
		}
	case "REPLICATE":
		if len(args) != 3 || reg == nil {
			errReply(w, "CLUSTER REPLICATE requires a node id in the in-process registry")
			return
		}
		if args[2] == s.clusterID {
			errReply(w, "Can't replicate myself")
			return
		}
		addr, ok := reg.nodeAddr(args[2])
		if !ok {
			errReply(w, "Unknown node "+args[2])
			return
		}
		reg.mu.Lock()
		self := reg.nodes[s.clusterID]
		self.role, self.masterID, self.slots = "replica", args[2], nil
		reg.epoch++
		reg.gossipLocked()
		reg.mu.Unlock()
		s.startReplicationLocked(addr)
		simple(w, "OK")
	case "FAILOVER":
		s.clusterFailover(w, args)
	case "MEET":
		if reg == nil {
			errReply(w, "CLUSTER MEET requires an in-process cluster registry (no cluster bus)")
			return
		}
		target := args[2]
		if len(args) > 3 {
			target = args[2] + ":" + args[3]
		}
		found := false
		reg.mu.Lock()
		for _, n := range reg.nodes {
			if n.id == target || n.addr == target {
				found = true
			}
		}
		reg.gossipLocked()
		reg.mu.Unlock()
		if !found {
			errReply(w, "Unknown node "+target+" (in-process registry only, no cluster bus)")
			return
		}
		simple(w, "OK")
	case "FORGET":
		if len(args) != 3 || reg == nil {
			errReply(w, "CLUSTER FORGET requires a node id in the in-process registry")
			return
		}
		if args[2] == s.clusterID {
			errReply(w, "I tried hard but I can't forget myself...")
			return
		}
		reg.mu.Lock()
		if reg.nodes[args[2]] == nil {
			reg.mu.Unlock()
			errReply(w, "Unknown node "+args[2])
			return
		}
		delete(reg.nodes, args[2])
		reg.gossipLocked()
		reg.mu.Unlock()
		simple(w, "OK")
	case "RESET":
		hard := len(args) > 2 && strings.EqualFold(args[2], "HARD")
		if reg != nil {
			reg.mu.Lock()
			self := reg.nodes[s.clusterID]
			self.migrating = map[int]string{}
			self.importing = map[int]string{}
			if hard {
				self.slots = nil
				self.role, self.masterID = "master", ""
			}
			reg.gossipLocked()
			reg.mu.Unlock()
		} else {
			s.migrating = map[int]string{}
			s.importing = map[int]string{}
		}
		if hard && s.isReplica {
			s.stopReplicationLocked()
		}
		simple(w, "OK")
	case "BUMPEPOCH":
		if reg != nil {
			reg.mu.Lock()
			reg.epoch++
			if self := reg.nodes[s.clusterID]; self != nil {
				self.epoch = reg.epoch
			}
			epoch := reg.epoch
			reg.gossipLocked()
			reg.mu.Unlock()
			simple(w, fmt.Sprintf("BUMPED %d", epoch))
			return
		}
		simple(w, "BUMPED 0")
	case "HELP":
		arrayHdr(w, 1)
		bulk(w, "CLUSTER <subcommand> ... SLOTS, KEYSLOT, NODES, INFO, MYID, SHARDS, SETSLOT, ADDSLOTS, DELSLOTS, COUNTKEYSINSLOT, GETKEYSINSLOT, REPLICATE, FAILOVER, MEET, FORGET, RESET, BUMPEPOCH")
	default:
		errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try CLUSTER HELP.", args[1]))
	}
}

// clusterFailover promotes a replica to master (manual failover subset:
// no quorum/election; FORCE/TAKEOVER accepted and equivalent).
func (s *server) clusterFailover(w io.Writer, args []string) {
	reg := s.opts.ClusterRegistry
	if reg == nil {
		if s.isReplica {
			s.stopReplicationLocked()
			simple(w, "OK")
			return
		}
		errReply(w, "CLUSTER FAILOVER requires a replica or an in-process cluster registry")
		return
	}
	reg.mu.Lock()
	self := reg.nodes[s.clusterID]
	var replica, master *clusterNode
	if self.role == "replica" {
		replica, master = self, reg.nodes[self.masterID]
	} else {
		master = self
		for _, n := range reg.nodes {
			if n.role == "replica" && n.masterID == self.id {
				replica = n
				break
			}
		}
	}
	if replica == nil {
		reg.mu.Unlock()
		errReply(w, "No replica to fail over to")
		return
	}
	if master == nil {
		// Master already gone: replica just takes over.
		replica.role, replica.masterID = "master", ""
		reg.epoch++
		replica.epoch = reg.epoch
		reg.gossipLocked()
		newSrv := replica.srv
		reg.mu.Unlock()
		if newSrv == s {
			s.stopReplicationLocked()
		} else if newSrv != nil {
			newSrv.execMu.Lock()
			newSrv.stopReplicationLocked()
			newSrv.execMu.Unlock()
		}
		simple(w, "OK")
		return
	}
	replica.slots = master.slots
	master.slots = nil
	replica.role, replica.masterID = "master", ""
	master.role, master.masterID = "replica", replica.id
	for _, n := range reg.nodes {
		if n.id != replica.id && n.id != master.id && n.role == "replica" {
			// other replicas of the old master follow the new one
			n.masterID = replica.id
		}
		delete(n.migrating, -1) // no-op, keeps maps non-nil
	}
	reg.epoch++
	replica.epoch = reg.epoch
	reg.gossipLocked()
	newSrv, oldSrv, newAddr := replica.srv, master.srv, replica.addr
	reg.mu.Unlock()
	// Re-point replication: new master promotes, old master replicates.
	if newSrv == s {
		s.stopReplicationLocked()
	} else if newSrv != nil {
		newSrv.execMu.Lock()
		newSrv.stopReplicationLocked()
		newSrv.execMu.Unlock()
	}
	if oldSrv == s {
		s.startReplicationLocked(newAddr)
	} else if oldSrv != nil {
		oldSrv.execMu.Lock()
		oldSrv.startReplicationLocked(newAddr)
		oldSrv.execMu.Unlock()
	}
	simple(w, "OK")
}

// ---- AOF ----

var aofCommands = map[string]bool{
	"SET": true, "SETNX": true, "SETEX": true, "PSETEX": true, "DEL": true,
	"INCR": true, "DECR": true, "INCRBY": true, "DECRBY": true,
	"INCRBYFLOAT": true, "APPEND": true, "FLUSHDB": true, "FLUSHALL": true,
	"EXPIRE": true, "PEXPIRE": true, "EXPIREAT": true, "PEXPIREAT": true,
	"PERSIST": true,
	"HSET":    true, "HDEL": true, "LPUSH": true, "RPUSH": true, "LPOP": true,
	"RPOP": true, "SADD": true, "SREM": true, "ZADD": true, "ZREM": true,
	"XADD": true, "XGROUP": true, "XACK": true, "XDEL": true, "XTRIM": true,
	"XAUTOCLAIM": true, "XCLAIM": true, "XSETID": true,
	"XREADGROUP": true, "EVAL": true, "EVALSHA": true, "FCALL": true,
	"FUNCTION": true, "SCRIPT": true, "ACL": true,
}

func writeRESPCommand(w io.Writer, args []string) {
	fmt.Fprintf(w, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a)
	}
}

// appendAOF logs one mutating command. Caller holds execMu.
func (s *server) appendAOF(cn *conn, cmd string, args []string) {
	if cmd == "XREADGROUP" {
		// Strip BLOCK so replay never waits.
		var out []string
		for i := 0; i < len(args); i++ {
			if strings.EqualFold(args[i], "BLOCK") {
				i++
				continue
			}
			out = append(out, args[i])
		}
		args = out
	}
	if cn.db != s.aofDB {
		writeRESPCommand(s.aof, []string{"SELECT", strconv.Itoa(cn.db)})
		s.aofDB = cn.db
	}
	writeRESPCommand(s.aof, args)
	s.aof.Sync()
}

// openAOF replays an existing AOF, then opens it for appending.
func (s *server) openAOF(path string) error {
	if f, err := os.Open(path); err == nil {
		r := bufio.NewReader(f)
		cn := &conn{s: s, authed: true, user: "default",
			subs: map[string]bool{}, psubs: map[string]bool{},
			watch: map[watchKey]uint64{}, watchFlush: map[int]uint64{}}
		s.replaying = true
		var discard strings.Builder
		for {
			args, err := readCommand(r, s.opts.MaxBulk)
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				s.replaying = false
				return fmt.Errorf("resp: AOF replay %s: %w", path, err)
			}
			if len(args) == 0 {
				continue
			}
			discard.Reset()
			s.dispatch(cn, &discard, args)
			s.aofDB = cn.db
		}
		s.replaying = false
		f.Close()
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	s.aof = f
	return nil
}

// ---- snapshot SCAN ----

type scanSnapshot struct {
	keys    []string
	created time.Time
}

func (s *server) cmdScan(cn *conn, w io.Writer, args []string) {
	cursor, err := strconv.ParseUint(args[1], 10, 64)
	if err != nil {
		errReply(w, "invalid cursor")
		return
	}
	pattern, count, typ := "*", 10, ""
	hasMatch := false
	for i := 2; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "MATCH":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			pattern, hasMatch = args[i+1], true
			i++
		case "COUNT":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n <= 0 {
				errReply(w, "value is not an integer or out of range")
				return
			}
			count = n
			i++
		case "TYPE":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			typ = strings.ToLower(args[i+1])
			i++
		default:
			syntaxErr(w)
			return
		}
	}
	_ = hasMatch

	var snap *scanSnapshot
	var snapID uint64
	offset := 0
	if cursor == 0 {
		keys := s.allKeys(cn.db, pattern)
		if typ != "" {
			var filtered []string
			for _, k := range keys {
				kt := "string"
				if e := s.liveEntry(cn.db, k); e != nil {
					kt = e.kind
				}
				if kt == typ {
					filtered = append(filtered, k)
				}
			}
			keys = filtered
		}
		snap = &scanSnapshot{keys: keys, created: time.Now()}
		if len(keys) > count {
			// Keep a snapshot only when more pages follow.
			s.pruneScans()
			s.scanSeq++
			snapID = s.scanSeq
			s.scans[snapID] = snap
		}
	} else {
		snapID = cursor >> 32
		offset = int(cursor & 0xffffffff)
		var ok bool
		snap, ok = s.scans[snapID]
		if !ok || time.Since(snap.created) > 5*time.Minute {
			delete(s.scans, snapID)
			errReply(w, "invalid cursor")
			return
		}
	}
	if offset > len(snap.keys) {
		offset = len(snap.keys)
	}
	end := offset + count
	next := uint64(0)
	if end < len(snap.keys) {
		next = snapID<<32 | uint64(end)
	} else {
		end = len(snap.keys)
		delete(s.scans, snapID)
	}
	arrayHdr(w, 2)
	bulk(w, strconv.FormatUint(next, 10))
	arrayHdr(w, end-offset)
	for _, k := range snap.keys[offset:end] {
		bulk(w, k)
	}
}

func (s *server) pruneScans() {
	now := time.Now()
	for id, snap := range s.scans {
		if now.Sub(snap.created) > 5*time.Minute {
			delete(s.scans, id)
		}
	}
	for len(s.scans) >= 1024 {
		ids := make([]uint64, 0, len(s.scans))
		for id := range s.scans {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		delete(s.scans, ids[0])
	}
}
