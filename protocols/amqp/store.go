package amqp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Store is the persistence hook for durable broker state. The broker
// computes the whole durable state (durable exchanges/queues/
// bindings plus persistent delivery-mode-2 messages in durable
// queues, ready or delivered-but-unacked) on every mutation. Plain
// Stores receive it as a snapshot (Save); a WALStore additionally
// implements walAppender and receives only the diff as append-log
// records (see wal.go).
type Store interface {
	Load() (*StoredState, error)
	Save(*StoredState) error
}

// StoredState is the durable snapshot exchanged with a Store.
type StoredState struct {
	Exchanges []StoredExchange `json:"exchanges,omitempty"`
	Queues    []StoredQueue    `json:"queues,omitempty"`
	Bindings  []StoredBinding  `json:"bindings,omitempty"`
	Messages  []StoredMessage  `json:"messages,omitempty"`
}

// StoredExchange is one durable exchange.
type StoredExchange struct {
	Vhost      string `json:"vhost"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	AutoDelete bool   `json:"auto_delete,omitempty"`
	Internal   bool   `json:"internal,omitempty"`
	Alternate  string `json:"alternate,omitempty"` // x-alternate-exchange
}

// StoredQueue is one durable queue with its declare arguments.
type StoredQueue struct {
	Vhost      string         `json:"vhost"`
	Name       string         `json:"name"`
	AutoDelete bool           `json:"auto_delete,omitempty"`
	Args       map[string]any `json:"args,omitempty"`
}

// StoredBinding is one binding between a durable queue and exchange.
type StoredBinding struct {
	Vhost    string         `json:"vhost"`
	Exchange string         `json:"exchange"`
	Queue    string         `json:"queue"`
	Key      string         `json:"key"`
	Args     map[string]any `json:"args,omitempty"`
}

// StoredMessage is one persistent message in a durable queue. Header
// is the encoded content-header payload, preserving all properties.
type StoredMessage struct {
	ID          uint64 `json:"id,omitempty"` // stable identity for WAL diffing
	Vhost       string `json:"vhost"`
	Queue       string `json:"queue"`
	Exchange    string `json:"exchange"`
	RoutingKey  string `json:"routing_key"`
	Header      []byte `json:"header"`
	Body        []byte `json:"body"`
	Redelivered bool   `json:"redelivered,omitempty"`
	Unacked     bool   `json:"unacked,omitempty"` // delivered, awaiting ack at snapshot time
}

// MemoryStore is the default in-memory Store: state survives only as
// long as the store object (e.g. across listeners sharing it), not a
// process restart.
type MemoryStore struct {
	mu    sync.Mutex
	state *StoredState
}

// NewMemoryStore creates an empty in-memory store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

func (m *MemoryStore) Load() (*StoredState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneState(m.state)
}

func (m *MemoryStore) Save(state *StoredState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cloned, err := cloneState(state)
	if err != nil {
		return err
	}
	m.state = cloned
	return nil
}

func cloneState(state *StoredState) (*StoredState, error) {
	if state == nil {
		return &StoredState{}, nil
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	var out StoredState
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FileStore is a JSON file-backed Store. Saves are atomic
// (write-temp-then-rename, fsynced) so a crash mid-save keeps the
// previous snapshot.
type FileStore struct {
	mu   sync.Mutex
	path string
}

// NewFileStore opens (creating directories as needed) a file store
// at path. The file itself is created on first Save.
func NewFileStore(path string) (*FileStore, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	return &FileStore{path: path}, nil
}

func (f *FileStore) Load() (*StoredState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := os.ReadFile(f.path)
	if os.IsNotExist(err) {
		return &StoredState{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return &StoredState{}, nil
	}
	var state StoredState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("amqp: corrupt store file %s: %w", f.path, err)
	}
	return &state, nil
}

func (f *FileStore) Save(state *StoredState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// attachStore loads saved durable state into the broker (once per
// store identity; re-attaching the same store is a no-op).
func (b *Broker) attachStore(store Store) {
	root := b.root
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.store == store {
		return
	}
	root.store = store
	state, err := store.Load()
	if err != nil || state == nil {
		root.storeErr = err
		return
	}
	if cloned, cerr := cloneState(state); cerr == nil {
		root.lastSnapshot = cloned
	}
	root.loadStateLocked(state)
}

// loadStateLocked materializes a snapshot. Caller holds root.mu
// (shared by all vhost brokers).
func (b *Broker) loadStateLocked(state *StoredState) {
	b.root.loading = true
	defer func() { b.root.loading = false }()
	vhost := func(name string) *Broker {
		if name == "" || name == "/" {
			return b
		}
		if child, ok := b.children[name]; ok {
			return child
		}
		child := &Broker{
			mu: b.mu, dispatchMu: b.dispatchMu,
			exchanges: make(map[string]*exchangeState),
			queues:    make(map[string]*queueState),
			root:      b, vhost: name,
		}
		child.initExchanges()
		b.children[name] = child
		return child
	}
	for _, ex := range state.Exchanges {
		child := vhost(ex.Vhost)
		if _, exists := child.exchanges[ex.Name]; !exists {
			child.exchanges[ex.Name] = &exchangeState{
				name: ex.Name, typ: ex.Type, durable: true,
				autoDelete: ex.AutoDelete, internal: ex.Internal,
				alternate: ex.Alternate}
		}
	}
	for _, sq := range state.Queues {
		child := vhost(sq.Vhost)
		if _, exists := child.queues[sq.Name]; exists {
			continue
		}
		q := &queueState{name: sq.Name, durable: true, autoDelete: sq.AutoDelete, args: sq.Args}
		applyQueueArgs(q, sq.Args)
		child.queues[sq.Name] = q
		child.queueOrder = append(child.queueOrder, q)
	}
	for _, bind := range state.Bindings {
		child := vhost(bind.Vhost)
		q, qok := child.queues[bind.Queue]
		ex, eok := child.exchanges[bind.Exchange]
		if qok && eok {
			ex.bindings = append(ex.bindings, binding{queue: q, key: bind.Key, args: bind.Args})
		}
	}
	for _, sm := range state.Messages {
		child := vhost(sm.Vhost)
		q, ok := child.queues[sm.Queue]
		if !ok {
			continue
		}
		_, props, _, err := DecodeContentHeader(sm.Header)
		if err != nil {
			continue
		}
		msg := &message{id: sm.ID, body: append([]byte(nil), sm.Body...), props: props,
			exchange: sm.Exchange, routingKey: sm.RoutingKey,
			redelivered: sm.Redelivered || sm.Unacked}
		// TTL timers re-arm from load time (subset simplification).
		child.enqueueLocked(q, msg)
	}
}

// persistLocked durably records state after a mutation. Caller holds
// the shared broker mutex. With a WAL store only the diff against the
// previous snapshot is appended; plain stores get the whole snapshot.
// Save/append errors are recorded for confirm-nack reporting, not
// returned, so routing never blocks on the store. Cluster mirrors
// sync here too (every mutation path persists).
func (b *Broker) persistLocked() {
	root := b.root
	if root.store != nil {
		state := root.snapshotLocked()
		if wal, ok := root.store.(walAppender); ok {
			records := diffStates(root.lastSnapshot, state)
			if len(records) > 0 {
				root.storeErr = wal.AppendWAL(records, state)
			} else {
				root.storeErr = nil
			}
		} else {
			root.storeErr = root.store.Save(state)
		}
		if root.storeErr == nil {
			if cloned, err := cloneState(state); err == nil {
				root.lastSnapshot = cloned
			}
		}
	}
	root.syncMirrorsLocked()
}

// snapshotLocked builds the durable state: durable exchanges/queues/
// bindings plus persistent messages in durable queues, including
// delivered-but-unacked ones (recovered as ready+redelivered on
// restart). Ordering is deterministic for WAL diffing.
func (b *Broker) snapshotLocked() *StoredState {
	root := b.root
	state := &StoredState{}
	brokers := []*Broker{root}
	var vhosts []string
	for name := range root.children {
		vhosts = append(vhosts, name)
	}
	sort.Strings(vhosts)
	for _, name := range vhosts {
		brokers = append(brokers, root.children[name])
	}
	for _, child := range brokers {
		var exNames []string
		for name := range child.exchanges {
			exNames = append(exNames, name)
		}
		sort.Strings(exNames)
		for _, name := range exNames {
			ex := child.exchanges[name]
			if ex.durable && ex.name != "" && !strings.HasPrefix(ex.name, "amq.") {
				state.Exchanges = append(state.Exchanges, StoredExchange{
					Vhost: child.vhost, Name: ex.name, Type: ex.typ,
					AutoDelete: ex.autoDelete, Internal: ex.internal,
					Alternate: ex.alternate})
			}
			for _, bind := range ex.bindings {
				if bind.queue.durable && (ex.durable || ex.name == "") {
					state.Bindings = append(state.Bindings, StoredBinding{
						Vhost: child.vhost, Exchange: ex.name,
						Queue: bind.queue.name, Key: bind.key, Args: bind.args})
				}
			}
		}
		for _, q := range child.queueOrder {
			if !q.durable {
				continue
			}
			state.Queues = append(state.Queues, StoredQueue{
				Vhost: child.vhost, Name: q.name, AutoDelete: q.autoDelete, Args: q.args})
			for _, msg := range q.msgs {
				if msg.props.DeliveryMode == 2 {
					state.Messages = append(state.Messages, storedMessage(child.vhost, q.name, msg, false))
				}
			}
		}
	}
	// Unacked persistent messages in durable queues: without these a
	// restart would lose delivered-but-unacked messages.
	for ch, child := range root.channels {
		for _, u := range ch.unacked {
			if u.queue.durable && u.msg.props.DeliveryMode == 2 &&
				child.queues[u.queue.name] == u.queue {
				state.Messages = append(state.Messages,
					storedMessage(child.vhost, u.queue.name, u.msg, true))
			}
		}
	}
	sort.SliceStable(state.Messages, func(i, j int) bool {
		return state.Messages[i].ID < state.Messages[j].ID
	})
	return state
}

func storedMessage(vhost, queue string, msg *message, unacked bool) StoredMessage {
	return StoredMessage{
		ID: msg.id, Vhost: vhost, Queue: queue,
		Exchange: msg.exchange, RoutingKey: msg.routingKey,
		Header:      EncodeContentHeader(ClassBasic, msg.props, uint64(len(msg.body))),
		Body:        append([]byte(nil), msg.body...),
		Redelivered: msg.redelivered, Unacked: unacked}
}
