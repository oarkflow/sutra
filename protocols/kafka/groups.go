package kafka

import (
	"fmt"
	"sort"
	"time"
)

// Consumer groups and offset storage (in-memory subset), including
// static membership (group.instance.id, JoinGroup v5 / Heartbeat v3 /
// SyncGroup v3 / LeaveGroup v3): a static member rejoining with a
// known instance id reuses its member entry and assignment without a
// generation bump; a mismatched instance id is FENCED_INSTANCE_ID.
//
// Join/sync do not block for a rebalance window: JoinGroup answers
// immediately with the current membership, generation increments when
// membership changes, a stale member learns of it via
// REBALANCE_IN_PROGRESS on Heartbeat and rejoins, and a non-leader
// SyncGroup before the leader has synced gets REBALANCE_IN_PROGRESS
// to retry. The leader's assignments pass through verbatim.

type groupState struct {
	id         string
	generation int32
	leader     string
	protocol   string
	members    map[string]*groupMember
	order      []string // member ids in join order
	offsets    map[string]map[int32]committedOffset
	nextMember int
}

type groupMember struct {
	id             string
	instanceID     string            // static membership group.instance.id, "" = dynamic
	protocols      map[string][]byte // protocol name -> metadata
	generation     int32             // generation at last join
	assignment     []byte
	hasAssignment  bool
	sessionTimeout time.Duration
	lastSeen       time.Time
}

type committedOffset struct {
	offset   int64
	metadata string
}

func (b *Broker) groupLocked(id string) *groupState {
	g, ok := b.groups[id]
	if !ok {
		g = &groupState{
			id: id, members: make(map[string]*groupMember),
			offsets: make(map[string]map[int32]committedOffset)}
		b.groups[id] = g
	}
	return g
}

// expireMembersLocked drops members idle past their session timeout.
func (g *groupState) expireMembersLocked(now time.Time) {
	changed := false
	for id, m := range g.members {
		if m.sessionTimeout > 0 && now.Sub(m.lastSeen) > m.sessionTimeout {
			delete(g.members, id)
			changed = true
		}
	}
	if changed {
		g.rebuildOrderLocked()
		g.generation++
	}
}

func (g *groupState) rebuildOrderLocked() {
	kept := g.order[:0]
	seen := make(map[string]bool)
	for _, id := range g.order {
		if _, ok := g.members[id]; ok && !seen[id] {
			kept = append(kept, id)
			seen[id] = true
		}
	}
	g.order = kept
	if len(g.order) > 0 {
		g.leader = g.order[0]
	} else {
		g.leader = ""
	}
}

// --- FindCoordinator --------------------------------------------------------

func (s *server) handleFindCoordinator(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	_ = r.str() // coordinator key (group or transactional id)
	coordinatorType := int8(0)
	if hdr.APIVersion >= 1 {
		coordinatorType = r.i8()
	}
	r.tagged()
	if r.err != nil {
		return nil
	}
	errCode := int16(ErrNone)
	if coordinatorType != 0 && coordinatorType != 1 {
		errCode = ErrInvalidRequest
	}
	w := &kwriter{}
	if hdr.APIVersion >= 1 {
		w.i32(0) // throttle
	}
	w.i16(errCode)
	w.i32(s.opts.NodeID)
	w.str(s.opts.Host)
	w.i32(s.opts.Port)
	return w.b
}

// --- JoinGroup --------------------------------------------------------------

type joinProtocol struct {
	name     string
	metadata []byte
}

func (s *server) handleJoinGroup(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	groupID := r.str()
	sessionTimeout := r.i32()
	if hdr.APIVersion >= 1 {
		_ = r.i32() // rebalance_timeout_ms; joins do not block here
	}
	memberID := r.str()
	instanceID := ""
	if hdr.APIVersion >= 5 {
		id, null := r.nullableStr()
		if !null {
			instanceID = id
		}
	}
	_ = r.str() // protocol_type (consumer)
	n := r.arrayLen(false)
	var protocols []joinProtocol
	for i := 0; i < n && r.err == nil; i++ {
		name := r.str()
		metadata := r.bytes()
		protocols = append(protocols, joinProtocol{name, metadata})
	}
	if r.err != nil {
		return nil
	}

	b := s.broker
	b.mu.Lock()
	g := b.groupLocked(groupID)
	g.expireMembersLocked(time.Now())
	// Static membership: a known instance id maps back to its member.
	fenced := false
	if instanceID != "" {
		for id, m := range g.members {
			if m.instanceID == instanceID {
				if memberID != "" && memberID != id {
					fenced = true
				}
				memberID = id
				break
			}
		}
	}
	isNew := false
	if memberID == "" {
		g.nextMember++
		memberID = fmt.Sprintf("%s-%d", groupID, g.nextMember)
		isNew = true
	} else if _, ok := g.members[memberID]; !ok {
		isNew = true
	}
	member := g.members[memberID]
	if member == nil {
		member = &groupMember{id: memberID}
		g.members[memberID] = member
		g.order = append(g.order, memberID)
	}
	member.protocols = make(map[string][]byte, len(protocols))
	for _, p := range protocols {
		member.protocols[p.name] = p.metadata
	}
	if instanceID != "" {
		member.instanceID = instanceID
	}
	member.sessionTimeout = time.Duration(sessionTimeout) * time.Millisecond
	member.lastSeen = time.Now()
	if isNew {
		g.generation++
		// New membership invalidates prior assignments.
		for _, m := range g.members {
			m.hasAssignment = false
			m.assignment = nil
		}
	}
	if g.generation == 0 {
		g.generation = 1
	}
	g.rebuildOrderLocked()
	member.generation = g.generation

	// Choose a protocol every member supports (smallest name, for
	// determinism; leader preference order is not tracked).
	leader := g.members[g.leader]
	chosen := ""
	errCode := int16(ErrNone)
	if leader != nil {
		for name := range leader.protocols {
			common := true
			for _, m := range g.members {
				if _, ok := m.protocols[name]; !ok {
					common = false
					break
				}
			}
			if common && (chosen == "" || name < chosen) {
				chosen = name
			}
		}
	}
	if chosen == "" && len(g.members) > 0 {
		errCode = ErrInconsistentGroupProtocol
	}
	if fenced {
		errCode = ErrFencedInstanceID
	}
	g.protocol = chosen
	generation, leaderID := g.generation, g.leader
	var members []joinProtocol // member_id -> metadata for chosen protocol
	if memberID == leaderID && errCode == ErrNone {
		for _, id := range g.order {
			members = append(members, joinProtocol{id, g.members[id].protocols[chosen]})
		}
	}
	b.mu.Unlock()
	s.notify("control.describe", groupID, hdr, map[string]string{"member_id": memberID})

	w := &kwriter{}
	if hdr.APIVersion >= 1 {
		w.i32(0) // throttle
	}
	w.i16(errCode)
	w.i32(generation)
	if hdr.APIVersion >= 5 {
		w.nullableStr("consumer", false) // protocol_type
	}
	w.str(chosen)
	w.str(leaderID)
	w.str(memberID)
	w.arrayLen(len(members), false)
	for _, m := range members {
		w.str(m.name)
		if hdr.APIVersion >= 5 {
			inst := ""
			b.mu.Lock()
			if gm, ok := g.members[m.name]; ok {
				inst = gm.instanceID
			}
			b.mu.Unlock()
			w.nullableStr(inst, inst == "")
		}
		w.bytes(m.metadata)
	}
	return w.b
}

// --- SyncGroup --------------------------------------------------------------

func (s *server) handleSyncGroup(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	groupID := r.str()
	generation := r.i32()
	memberID := r.str()
	instanceID := ""
	if hdr.APIVersion >= 3 {
		id, null := r.nullableStr()
		if !null {
			instanceID = id
		}
	}
	n := r.arrayLen(false)
	assignments := make(map[string][]byte)
	for i := 0; i < n && r.err == nil; i++ {
		id := r.str()
		assignments[id] = r.bytes()
	}
	if r.err != nil {
		return nil
	}

	b := s.broker
	b.mu.Lock()
	g, ok := b.groups[groupID]
	errCode := int16(ErrNone)
	var assignment []byte
	switch {
	case !ok:
		errCode = ErrUnknownMemberID
	default:
		member, memberOK := g.members[memberID]
		switch {
		case !memberOK:
			errCode = ErrUnknownMemberID
		case instanceID != "" && member.instanceID != "" && instanceID != member.instanceID:
			errCode = ErrFencedInstanceID
		case generation != g.generation:
			errCode = ErrIllegalGeneration
		default:
			member.lastSeen = time.Now()
			if memberID == g.leader {
				for id, data := range assignments {
					if m, ok := g.members[id]; ok {
						m.assignment = data
						m.hasAssignment = true
					}
				}
				if !member.hasAssignment {
					member.assignment = assignments[memberID]
					member.hasAssignment = true
				}
			}
			if member.hasAssignment {
				assignment = member.assignment
			} else {
				// Leader has not synced yet; retry.
				errCode = ErrRebalanceInProgress
			}
		}
	}
	b.mu.Unlock()

	w := &kwriter{}
	if hdr.APIVersion >= 1 {
		w.i32(0)
	}
	w.i16(errCode)
	w.bytes(assignment)
	return w.b
}

// --- Heartbeat / LeaveGroup ---------------------------------------------------

func (s *server) handleHeartbeat(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	groupID := r.str()
	generation := r.i32()
	memberID := r.str()
	instanceID := ""
	if hdr.APIVersion >= 3 {
		id, null := r.nullableStr()
		if !null {
			instanceID = id
		}
	}
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	errCode := int16(ErrNone)
	g, ok := b.groups[groupID]
	if ok {
		g.expireMembersLocked(time.Now())
	}
	switch {
	case !ok:
		errCode = ErrUnknownMemberID
	default:
		member, memberOK := g.members[memberID]
		switch {
		case !memberOK:
			errCode = ErrUnknownMemberID
		case instanceID != "" && member.instanceID != "" && instanceID != member.instanceID:
			errCode = ErrFencedInstanceID
		case generation != g.generation || member.generation != g.generation:
			errCode = ErrRebalanceInProgress
		default:
			member.lastSeen = time.Now()
		}
	}
	b.mu.Unlock()
	w := &kwriter{}
	if hdr.APIVersion >= 1 {
		w.i32(0)
	}
	w.i16(errCode)
	return w.b
}

func (s *server) handleLeaveGroup(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	groupID := r.str()
	type leaving struct {
		memberID   string
		instanceID string
	}
	var members []leaving
	if hdr.APIVersion >= 3 {
		n := r.arrayLen(false)
		for i := 0; i < n && r.err == nil; i++ {
			m := leaving{memberID: r.str()}
			id, null := r.nullableStr()
			if !null {
				m.instanceID = id
			}
			members = append(members, m)
		}
	} else {
		members = append(members, leaving{memberID: r.str()})
	}
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	results := make([]int16, len(members))
	changed := false
	if g, ok := b.groups[groupID]; ok {
		for i, m := range members {
			memberID := m.memberID
			// Static members may leave by instance id alone.
			if memberID == "" && m.instanceID != "" {
				for id, gm := range g.members {
					if gm.instanceID == m.instanceID {
						memberID = id
						break
					}
				}
			}
			if gm, memberOK := g.members[memberID]; memberOK {
				if m.instanceID != "" && gm.instanceID != "" && m.instanceID != gm.instanceID {
					results[i] = ErrFencedInstanceID
					continue
				}
				delete(g.members, memberID)
				changed = true
			} else {
				results[i] = ErrUnknownMemberID
			}
		}
		if changed {
			g.rebuildOrderLocked()
			g.generation++
			for _, m := range g.members {
				m.hasAssignment = false
				m.assignment = nil
			}
		}
	} else {
		for i := range results {
			results[i] = ErrUnknownMemberID
		}
	}
	b.mu.Unlock()
	w := &kwriter{}
	if hdr.APIVersion >= 1 {
		w.i32(0)
	}
	errCode := int16(ErrNone)
	if len(results) > 0 {
		errCode = results[0]
	}
	w.i16(errCode)
	if hdr.APIVersion >= 3 {
		w.arrayLen(len(members), false)
		for i, m := range members {
			w.str(m.memberID)
			w.nullableStr(m.instanceID, m.instanceID == "")
			w.i16(results[i])
		}
	}
	return w.b
}

// --- OffsetCommit / OffsetFetch ---------------------------------------------

type offsetCommitPartition struct {
	index    int32
	offset   int64
	metadata string
}

func (s *server) handleOffsetCommit(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body}
	groupID := r.str()
	generation := r.i32()
	memberID := r.str()
	if version <= 4 {
		_ = r.i64() // retention_time_ms (removed in v5)
	}
	type topicCommits struct {
		name       string
		partitions []offsetCommitPartition
	}
	var topics []topicCommits
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := topicCommits{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			p := offsetCommitPartition{index: r.i32(), offset: r.i64()}
			if version == 2 {
				_ = r.i64() // commit_timestamp (v2 only)
			}
			metadata, _ := r.nullableStr()
			p.metadata = metadata
			t.partitions = append(t.partitions, p)
		}
		topics = append(topics, t)
	}
	if r.err != nil {
		return nil
	}

	b := s.broker
	b.mu.Lock()
	g := b.groupLocked(groupID)
	// Validate membership when the commit carries a generation.
	errCode := int16(ErrNone)
	if generation >= 0 && memberID != "" {
		if _, ok := g.members[memberID]; !ok {
			errCode = ErrUnknownMemberID
		} else if generation != g.generation {
			errCode = ErrIllegalGeneration
		}
	}
	if errCode == ErrNone {
		// Stage into an open transaction that registered this group
		// via AddOffsetsToTxn; otherwise apply immediately.
		var staging *producerState
		for _, producer := range b.producers {
			if producer.txnOpen && producer.groups[groupID] {
				staging = producer
				break
			}
		}
		for _, t := range topics {
			for _, p := range t.partitions {
				if staging != nil {
					staging.stagedOffsets = append(staging.stagedOffsets, stagedOffset{
						group: groupID, topic: t.name, partition: p.index,
						offset: p.offset, metadata: p.metadata})
				} else {
					applyOffsetLocked(g, t.name, p.index, p.offset, p.metadata)
				}
			}
		}
	}
	b.mu.Unlock()

	w := &kwriter{}
	w.i32(0) // throttle (v2+)
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, p := range t.partitions {
			w.i32(p.index)
			w.i16(errCode)
		}
	}
	return w.b
}

func applyOffsetLocked(g *groupState, topic string, partition int32, offset int64, metadata string) {
	if g.offsets[topic] == nil {
		g.offsets[topic] = make(map[int32]committedOffset)
	}
	g.offsets[topic][partition] = committedOffset{offset: offset, metadata: metadata}
}

func (s *server) handleOffsetFetch(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body}
	groupID := r.str()
	type topicFetch struct {
		name       string
		partitions []int32
	}
	var topics []topicFetch
	n := r.arrayLen(true) // nullable: null = all committed offsets
	topicsSet := n >= 0
	for i := 0; i < n && r.err == nil; i++ {
		t := topicFetch{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			t.partitions = append(t.partitions, r.i32())
		}
		topics = append(topics, t)
	}
	if r.err != nil {
		return nil
	}

	b := s.broker
	b.mu.Lock()
	g := b.groups[groupID]
	if !topicsSet && g != nil {
		names := make([]string, 0, len(g.offsets))
		for name := range g.offsets {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			t := topicFetch{name: name}
			for partition := range g.offsets[name] {
				t.partitions = append(t.partitions, partition)
			}
			sort.Slice(t.partitions, func(i, j int) bool { return t.partitions[i] < t.partitions[j] })
			topics = append(topics, t)
		}
	}
	type partitionResult struct {
		index    int32
		offset   int64
		metadata string
	}
	results := make([][]partitionResult, len(topics))
	for i, t := range topics {
		for _, partition := range t.partitions {
			res := partitionResult{index: partition, offset: -1}
			if g != nil {
				if committed, ok := g.offsets[t.name][partition]; ok {
					res.offset = committed.offset
					res.metadata = committed.metadata
				}
			}
			results[i] = append(results[i], res)
		}
	}
	b.mu.Unlock()

	w := &kwriter{}
	if version >= 2 {
		w.i32(0) // throttle
	}
	w.arrayLen(len(topics), false)
	for i, t := range topics {
		w.str(t.name)
		w.arrayLen(len(results[i]), false)
		for _, res := range results[i] {
			w.i32(res.index)
			w.i64(res.offset)
			if version >= 5 {
				w.i32(-1) // committed_leader_epoch
			}
			w.nullableStr(res.metadata, res.metadata == "")
			w.i16(ErrNone)
		}
	}
	return w.b
}
