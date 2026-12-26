package mqtt

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Store is the persistence hook for broker state that must survive a
// restart: persistent sessions (subscriptions, queued/unacked QoS 1/2
// deliveries, inbound QoS 2 packet ids with their messages, and
// inbound topic-alias mappings), retained messages, and wills
// (connected clients' wills and delayed wills awaiting publication).
// The broker loads state once at startup and saves a full snapshot
// whenever that state changes (retained publish, subscribe/
// unsubscribe, queued delivery, ack, QoS 2 receipt/completion, alias
// registration, connect/disconnect, session expiry). Save errors are
// best-effort: the broker keeps serving from memory, so a failing
// store degrades to in-memory behaviour rather than dropping clients
// — check the store implementation's own error reporting if
// durability matters.
//
// Restored wills: a will whose owner was connected at snapshot time
// is treated as an ungraceful disconnect at restart — published
// after its (session-expiry-capped) delay unless the client
// reconnects first and cancels it; a delayed will already pending
// keeps its original publication deadline. Inbound aliases are
// restored on session resume even though MQTT 5 scopes aliases to a
// connection: a client that re-registers simply overwrites them, and
// one that assumes resume keeps working. Outbound aliases are NOT
// restored — the reconnected client cannot know the old mapping, so
// alias-only deliveries would be undecodable; the broker re-registers
// outbound aliases from scratch. Clean/discard sessions are not
// persisted. Unacked inflight deliveries are saved as queued, so
// after a restart they are redelivered (at-least-once; a QoS 2
// delivery may therefore repeat once across a restart).
type Store interface {
	Load() (*StoredState, error)
	Save(*StoredState) error
}

// StoredState is one broker snapshot.
type StoredState struct {
	Sessions []StoredSession `json:"sessions,omitempty"`
	Retained []StoredMessage `json:"retained,omitempty"`
	Wills    []StoredWill    `json:"wills,omitempty"`
}

// StoredWill is one last-will awaiting (or liable to) publication.
// PublishAt is set for a delayed will already counting down; it is
// zero for a will whose owner was still connected at snapshot time.
type StoredWill struct {
	ClientID      string        `json:"client_id"`
	Username      string        `json:"username,omitempty"`
	DelaySeconds  uint32        `json:"delay_seconds,omitempty"`
	PublishAt     time.Time     `json:"publish_at,omitempty"`
	Discard       bool          `json:"discard_session,omitempty"`
	SessionExpiry uint32        `json:"session_expiry_seconds,omitempty"`
	Message       StoredMessage `json:"message"`
}

// StoredInboundQoS2 is one inbound QoS 2 publish received (PUBREC
// sent) but not yet completed by PUBREL.
type StoredInboundQoS2 struct {
	PacketID uint16        `json:"packet_id"`
	Message  StoredMessage `json:"message"`
}

// StoredTopicAlias is one inbound topic-alias mapping.
type StoredTopicAlias struct {
	Alias uint16 `json:"alias"`
	Topic string `json:"topic"`
}

// StoredSession is one persistent session.
type StoredSession struct {
	ClientID      string               `json:"client_id"`
	Subscriptions []StoredSubscription `json:"subscriptions,omitempty"`
	Queued        []StoredMessage      `json:"queued,omitempty"`
	InboundQoS2   []StoredInboundQoS2  `json:"inbound_qos2,omitempty"`
	TopicAliases  []StoredTopicAlias   `json:"topic_aliases,omitempty"`
	NeverExpires  bool                 `json:"never_expires,omitempty"`
	ExpirySeconds uint32               `json:"expiry_seconds,omitempty"`
	ExpiresAt     time.Time            `json:"expires_at,omitempty"`
}

// StoredSubscription is one subscription (filter as subscribed,
// including any $share/group/ prefix).
type StoredSubscription struct {
	Filter         string `json:"filter"`
	QoS            byte   `json:"qos"`
	NoLocal        bool   `json:"no_local,omitempty"`
	RetainAsPub    bool   `json:"retain_as_published,omitempty"`
	RetainHandling byte   `json:"retain_handling,omitempty"`
	SubscriptionID uint32 `json:"subscription_id,omitempty"`
}

// StoredMessage is one retained or queued message.
type StoredMessage struct {
	Topic           string           `json:"topic"`
	Payload         []byte           `json:"payload,omitempty"`
	QoS             byte             `json:"qos"`
	Retain          bool             `json:"retain,omitempty"`
	ExpiryAt        time.Time        `json:"expiry_at,omitempty"`
	UserProperties  []StoredUserProp `json:"user_properties,omitempty"`
	ContentType     string           `json:"content_type,omitempty"`
	HasContentType  bool             `json:"has_content_type,omitempty"`
	ResponseTopic   string           `json:"response_topic,omitempty"`
	HasResponse     bool             `json:"has_response,omitempty"`
	CorrelationData []byte           `json:"correlation_data,omitempty"`
	PayloadFormat   *byte            `json:"payload_format,omitempty"`
	SubscriptionIDs []uint32         `json:"subscription_ids,omitempty"`
	// ExpiryInterval is the unresolved message-expiry interval of a
	// will message, resolved into ExpiryAt at publication time.
	ExpiryInterval    uint32 `json:"expiry_interval,omitempty"`
	HasExpiryInterval bool   `json:"has_expiry_interval,omitempty"`
}

// StoredUserProp is one MQTT 5 user property.
type StoredUserProp struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// MemoryStore is the default Store: state lives in memory only, so it
// survives nothing beyond the broker process — but handing the same
// MemoryStore to a new Serve call carries sessions/retained across
// (useful in tests and embedded restarts).
type MemoryStore struct {
	mu    sync.Mutex
	state *StoredState
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

func (s *MemoryStore) Load() (*StoredState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, nil
}

func (s *MemoryStore) Save(state *StoredState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
	return nil
}

// FileStore persists snapshots as JSON in one file, written atomically
// (temporary file in the same directory, fsync, rename) so a crash
// mid-save leaves either the old or the new snapshot, never a torn one.
type FileStore struct {
	Path string
	mu   sync.Mutex
	// LastErr records the most recent Save error (Save itself is
	// best-effort from the broker's point of view).
	LastErr error
}

func NewFileStore(path string) *FileStore { return &FileStore{Path: path} }

func (s *FileStore) Load() (*StoredState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return &StoredState{}, nil
	}
	if err != nil {
		return nil, err
	}
	var state StoredState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

func (s *FileStore) Save(state *StoredState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.saveLocked(state)
	s.LastErr = err
	return err
}

func (s *FileStore) saveLocked(state *StoredState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.Path)
	tmp, err := os.CreateTemp(dir, ".mqtt-store-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.Path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort directory durability
		d.Close()
	}
	return nil
}

// ---- snapshot / restore (broker.mu held by caller) ----

func msgToStored(m *msg, qos byte, retain bool, subIDs []uint32) StoredMessage {
	sm := StoredMessage{
		Topic: m.topic, Payload: append([]byte(nil), m.payload...),
		QoS: qos, Retain: retain, ExpiryAt: m.expiryAt,
		ContentType: m.contentType, HasContentType: m.hasContent,
		ResponseTopic: m.responseTopic, HasResponse: m.hasResponse,
		CorrelationData: append([]byte(nil), m.correlation...),
		PayloadFormat:   m.payloadFormat,
		SubscriptionIDs: append([]uint32(nil), subIDs...),
		ExpiryInterval:  m.expiryInterval, HasExpiryInterval: m.hasExpiryInterval,
	}
	for _, u := range m.user {
		sm.UserProperties = append(sm.UserProperties, StoredUserProp{u.key, u.value})
	}
	return sm
}

func storedToMsg(sm StoredMessage) *msg {
	m := &msg{
		topic: sm.Topic, payload: append([]byte(nil), sm.Payload...),
		qos: sm.QoS, retain: sm.Retain, expiryAt: sm.ExpiryAt,
		contentType: sm.ContentType, hasContent: sm.HasContentType,
		responseTopic: sm.ResponseTopic, hasResponse: sm.HasResponse,
		correlation:    append([]byte(nil), sm.CorrelationData...),
		payloadFormat:  sm.PayloadFormat,
		expiryInterval: sm.ExpiryInterval, hasExpiryInterval: sm.HasExpiryInterval,
	}
	for _, u := range sm.UserProperties {
		m.user = append(m.user, userProp{u.Key, u.Value})
	}
	return m
}

func (b *broker) snapshotLocked() *StoredState {
	state := &StoredState{}
	for _, topic := range sortedKeysOf(b.retained) {
		m := b.retained[topic]
		state.Retained = append(state.Retained, msgToStored(m, m.qos, true, nil))
	}
	for _, id := range sortedKeysOf(b.sessions) {
		s := b.sessions[id]
		if s.discard {
			continue
		}
		ss := StoredSession{
			ClientID: s.id, NeverExpires: s.never,
			ExpirySeconds: s.expiry, ExpiresAt: s.expiresAt,
		}
		for _, filter := range sortedKeysOf(s.subs) {
			sb := s.subs[filter]
			ss.Subscriptions = append(ss.Subscriptions, StoredSubscription{
				Filter: sb.filter, QoS: sb.qos, NoLocal: sb.noLocal,
				RetainAsPub: sb.rap, RetainHandling: sb.retainHandling,
				SubscriptionID: sb.subID,
			})
		}
		for _, ob := range s.queue {
			ss.Queued = append(ss.Queued, msgToStored(ob.m, ob.qos, ob.retainFlag, ob.subIDs))
		}
		var pids []int
		for pid := range s.inflight {
			pids = append(pids, int(pid))
		}
		sort.Ints(pids)
		for _, pid := range pids {
			ob := s.inflight[uint16(pid)]
			ss.Queued = append(ss.Queued, msgToStored(ob.m, ob.qos, ob.retainFlag, ob.subIDs))
		}
		pids = pids[:0]
		for pid := range s.inbound2 {
			pids = append(pids, int(pid))
		}
		sort.Ints(pids)
		for _, pid := range pids {
			m := s.inbound2[uint16(pid)]
			ss.InboundQoS2 = append(ss.InboundQoS2, StoredInboundQoS2{
				PacketID: uint16(pid), Message: msgToStored(m, m.qos, m.retain, nil),
			})
		}
		var aliases []int
		for alias := range s.aliasesIn {
			aliases = append(aliases, int(alias))
		}
		sort.Ints(aliases)
		for _, alias := range aliases {
			ss.TopicAliases = append(ss.TopicAliases, StoredTopicAlias{
				Alias: uint16(alias), Topic: s.aliasesIn[uint16(alias)],
			})
		}
		state.Sessions = append(state.Sessions, ss)
	}
	// Wills: delayed wills already counting down, plus connected
	// clients' wills (a restart then looks like an ungraceful
	// disconnect). Graceful/superseded connections are excluded, so
	// their cleanup snapshot removes the will from the store.
	wills := map[string]StoredWill{}
	for id, pw := range b.pendingWills {
		wills[id] = StoredWill{
			ClientID: id, Username: pw.username, DelaySeconds: pw.w.delay,
			PublishAt: pw.publishAt,
			Message:   msgToStored(pw.w.m, pw.w.m.qos, pw.w.m.retain, nil),
		}
	}
	for c := range b.clients {
		if !c.connected || c.will == nil || c.graceful || c.superseded || c.id == "" {
			continue
		}
		if _, pending := wills[c.id]; pending {
			continue
		}
		sw := StoredWill{
			ClientID: c.id, Username: c.username, DelaySeconds: c.will.delay,
			Message: msgToStored(c.will.m, c.will.m.qos, c.will.m.retain, nil),
		}
		if c.session != nil {
			sw.Discard = c.session.discard
			if !c.session.never {
				sw.SessionExpiry = c.session.expiry
			}
		}
		wills[c.id] = sw
	}
	for _, id := range sortedKeysOf(wills) {
		state.Wills = append(state.Wills, wills[id])
	}
	return state
}

func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// persistLocked saves a snapshot; errors are swallowed by design (see
// Store). Caller holds b.mu; the store must not call back into the
// broker.
func (b *broker) persistLocked() {
	if b.store != nil {
		_ = b.store.Save(b.snapshotLocked())
	}
}

// loadState restores sessions/retained from a snapshot at startup.
// Expired sessions and messages are dropped.
func (b *broker) loadState(state *StoredState) {
	if state == nil {
		return
	}
	now := time.Now()
	for _, sm := range state.Retained {
		m := storedToMsg(sm)
		if !m.expired(now) && validTopicName(m.topic) {
			b.retained[m.topic] = m
		}
	}
	for _, ss := range state.Sessions {
		if ss.ClientID == "" {
			continue
		}
		if !ss.NeverExpires && !ss.ExpiresAt.IsZero() && now.After(ss.ExpiresAt) {
			continue
		}
		s := &session{
			id: ss.ClientID, subs: map[string]*sub{},
			inflight: map[uint16]*outbound{}, inbound2: map[uint16]*msg{},
			aliasesIn: map[uint16]string{},
			never:     ss.NeverExpires, expiry: ss.ExpirySeconds,
			expiresAt: ss.ExpiresAt,
		}
		for _, in := range ss.InboundQoS2 {
			m := storedToMsg(in.Message)
			if in.PacketID == 0 || !validTopicName(m.topic) || m.expired(now) {
				continue
			}
			m.qos = 2
			s.inbound2[in.PacketID] = m
		}
		for _, ta := range ss.TopicAliases {
			if ta.Alias != 0 && validTopicName(ta.Topic) {
				s.aliasesIn[ta.Alias] = ta.Topic
			}
		}
		for _, ssub := range ss.Subscriptions {
			sb := &sub{
				filter: ssub.Filter, qos: ssub.QoS, noLocal: ssub.NoLocal,
				rap: ssub.RetainAsPub, retainHandling: ssub.RetainHandling,
				subID: ssub.SubscriptionID,
			}
			sb.sharedGroup, sb.realFilter = parseSharedFilter(sb.filter)
			s.subs[sb.filter] = sb
		}
		for _, sm := range ss.Queued {
			m := storedToMsg(sm)
			if m.expired(now) {
				continue
			}
			s.queue = append(s.queue, &outbound{
				m: m, qos: sm.QoS, retainFlag: sm.Retain, subIDs: sm.SubscriptionIDs,
			})
		}
		b.sessions[s.id] = s
		// Arm expiry for offline sessions restored with a deadline.
		if !s.never && s.expiry > 0 && !s.expiresAt.IsZero() {
			remaining := time.Until(s.expiresAt)
			if remaining < 0 {
				remaining = 0
			}
			sess := s
			s.timer = time.AfterFunc(remaining, func() {
				b.mu.Lock()
				if cur, ok := b.sessions[sess.id]; ok && cur == sess && sess.conn == nil {
					delete(b.sessions, sess.id)
					b.persistLocked()
				}
				b.mu.Unlock()
			})
		}
	}
	b.restoreWills(state.Wills)
}

// restoreWills re-arms persisted wills at startup (see Store docs).
// Called by loadState after sessions are restored.
func (b *broker) restoreWills(wills []StoredWill) {
	now := time.Now()
	for _, sw := range wills {
		m := storedToMsg(sw.Message)
		if sw.ClientID == "" || !validTopicName(m.topic) {
			continue
		}
		m.isWill = true
		m.fromID = sw.ClientID
		m.fromUsername = sw.Username
		w := &will{m: m, delay: sw.DelaySeconds}
		publishAt := sw.PublishAt
		if publishAt.IsZero() {
			delay := sw.DelaySeconds
			if sw.Discard {
				delay = 0
			} else if sw.SessionExpiry > 0 && sw.SessionExpiry < delay {
				delay = sw.SessionExpiry
			}
			publishAt = now.Add(time.Duration(delay) * time.Second)
		}
		b.scheduleWillLocked(sw.ClientID, sw.Username, w, publishAt)
	}
}

// parseSharedFilter splits "$share/<group>/<filter>"; group is "" for
// ordinary filters, in which case realFilter is the filter itself.
func parseSharedFilter(filter string) (group, realFilter string) {
	rest, ok := cutPrefix(filter, "$share/")
	if !ok {
		return "", filter
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' {
			return rest[:i], rest[i+1:]
		}
	}
	return rest, ""
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):], true
	}
	return s, false
}
