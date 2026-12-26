package amqp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// WAL persistence: an append-only log of granular state-change
// records (exchange/queue/binding declare+delete, message
// enqueue+remove), replayed on startup. The broker diffs each new
// durable snapshot against the previous one and appends only the
// changes, so a publish/ack costs one small record instead of a
// whole-state snapshot rewrite. Records are JSON lines framed with a
// CRC-32; a torn final record (crash mid-append) is detected and
// ignored on replay. Compaction rewrites the log as a single
// snapshot record (atomically, write-temp-then-rename) once the entry
// count passes CompactAfter, or on demand via Compact.
//
// Durability: every append is fsynced before the mutation is
// acknowledged (publisher confirm), matching FileStore. There is no
// group-commit batching in this subset.

type walOp string

const (
	walSnapshot       walOp = "snapshot"
	walExchange       walOp = "exchange"
	walExchangeDelete walOp = "exchange-delete"
	walQueue          walOp = "queue"
	walQueueDelete    walOp = "queue-delete"
	walBinding        walOp = "binding"
	walBindingDelete  walOp = "binding-delete"
	walMessage        walOp = "message"
	walMessageDelete  walOp = "message-delete"
)

// walRecord is one log entry. Exactly one payload field is set,
// selected by Op. Deletes carry only the identity fields.
type walRecord struct {
	Op       walOp           `json:"op"`
	State    *StoredState    `json:"state,omitempty"`
	Exchange *StoredExchange `json:"exchange,omitempty"`
	Queue    *StoredQueue    `json:"queue,omitempty"`
	Binding  *StoredBinding  `json:"binding,omitempty"`
	Message  *StoredMessage  `json:"message,omitempty"`
}

type walLine struct {
	CRC    uint32    `json:"crc"`
	Record walRecord `json:"record"`
}

// walAppender is implemented by WALStore; persistLocked prefers it
// over whole-snapshot Save. state is the full new snapshot, used if
// the append triggers compaction.
type walAppender interface {
	AppendWAL(records []walRecord, state *StoredState) error
}

// WALStore is a Store backed by an append-only write-ahead log at
// path. Use it via Options.Store exactly like FileStore; Load
// replays the log. Safe for concurrent use.
type WALStore struct {
	mu   sync.Mutex
	path string
	f    *os.File

	// CompactAfter triggers automatic compaction when the number of
	// log entries exceeds it. Default 1024; <=0 disables automatic
	// compaction (manual Compact still works).
	CompactAfter int

	entries int // entries currently in the log file
}

// NewWALStore opens (creating directories and the file as needed) a
// WAL store at path and counts existing entries for compaction.
func NewWALStore(path string) (*WALStore, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	w := &WALStore{path: path, f: f, CompactAfter: 1024}
	records, err := w.readRecordsLocked()
	if err != nil {
		f.Close()
		return nil, err
	}
	w.entries = len(records)
	return w, nil
}

// Entries reports the number of records currently in the log.
func (w *WALStore) Entries() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.entries
}

// Close closes the log file. The store must not be used afterwards.
func (w *WALStore) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// readRecordsLocked parses the whole log, stopping at the first
// corrupt/torn line (everything after a torn append is unusable).
// Caller holds w.mu (or the store is not yet shared).
func (w *WALStore) readRecordsLocked() ([]walRecord, error) {
	if _, err := w.f.Seek(0, 0); err != nil {
		return nil, err
	}
	var records []walRecord
	scanner := bufio.NewScanner(w.f)
	// Messages can be large; allow lines up to the message cap + slack.
	scanner.Buffer(make([]byte, 0, 64<<10), MaxMessageSize+1<<20)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var wl walLine
		if err := json.Unmarshal(line, &wl); err != nil {
			break // torn tail
		}
		raw, err := json.Marshal(wl.Record)
		if err != nil || crc32.ChecksumIEEE(raw) != wl.CRC {
			break // torn/corrupt tail
		}
		records = append(records, wl.Record)
	}
	return records, nil
}

// Load replays the log and returns the reconstructed durable state.
func (w *WALStore) Load() (*StoredState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	records, err := w.readRecordsLocked()
	if err != nil {
		return nil, err
	}
	w.entries = len(records)
	return replayWAL(records), nil
}

// Save satisfies Store by compacting the log to a single snapshot
// record. The broker normally uses AppendWAL instead.
func (w *WALStore) Save(state *StoredState) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.compactLocked(state)
}

// AppendWAL appends records and fsyncs, compacting first when the
// log has grown past CompactAfter (state is the post-append state).
func (w *WALStore) AppendWAL(records []walRecord, state *StoredState) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return fmt.Errorf("amqp: WAL store %s is closed", w.path)
	}
	enc := json.NewEncoder(w.f)
	for _, rec := range records {
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := enc.Encode(walLine{CRC: crc32.ChecksumIEEE(raw), Record: rec}); err != nil {
			return err
		}
		w.entries++
	}
	if err := w.f.Sync(); err != nil {
		return err
	}
	if w.CompactAfter > 0 && w.entries > w.CompactAfter && state != nil {
		return w.compactLocked(state)
	}
	return nil
}

// Compact rewrites the log as one snapshot record of the replayed
// current state.
func (w *WALStore) Compact() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	records, err := w.readRecordsLocked()
	if err != nil {
		return err
	}
	return w.compactLocked(replayWAL(records))
}

func (w *WALStore) compactLocked(state *StoredState) error {
	if w.f == nil {
		return fmt.Errorf("amqp: WAL store %s is closed", w.path)
	}
	if state == nil {
		state = &StoredState{}
	}
	rec := walRecord{Op: walSnapshot, State: state}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line, err := json.Marshal(walLine{CRC: crc32.ChecksumIEEE(raw), Record: rec})
	if err != nil {
		return err
	}
	tmp := w.path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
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
	if err := os.Rename(tmp, w.path); err != nil {
		return err
	}
	// Reopen for appending (the old handle points at the replaced inode).
	w.f.Close()
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		w.f = nil
		return err
	}
	w.f = f
	w.entries = 1
	return nil
}

// replayWAL folds records into a StoredState. Message order is by
// message ID (enqueue order), so unacked messages recovered alongside
// ready ones return to the front of their queue.
func replayWAL(records []walRecord) *StoredState {
	exchanges := map[string]StoredExchange{}
	queues := map[string]StoredQueue{}
	bindings := map[string]StoredBinding{}
	messages := map[uint64]StoredMessage{}
	var anonMessages []StoredMessage // legacy ID-less messages, kept in order
	applySnapshot := func(state *StoredState) {
		exchanges = map[string]StoredExchange{}
		queues = map[string]StoredQueue{}
		bindings = map[string]StoredBinding{}
		messages = map[uint64]StoredMessage{}
		anonMessages = nil
		if state == nil {
			return
		}
		for _, ex := range state.Exchanges {
			exchanges[ex.Vhost+"\x00"+ex.Name] = ex
		}
		for _, q := range state.Queues {
			queues[q.Vhost+"\x00"+q.Name] = q
		}
		for _, b := range state.Bindings {
			bindings[bindingKey(b)] = b
		}
		for _, m := range state.Messages {
			if m.ID == 0 {
				anonMessages = append(anonMessages, m)
			} else {
				messages[m.ID] = m
			}
		}
	}
	for _, rec := range records {
		switch rec.Op {
		case walSnapshot:
			applySnapshot(rec.State)
		case walExchange:
			if rec.Exchange != nil {
				exchanges[rec.Exchange.Vhost+"\x00"+rec.Exchange.Name] = *rec.Exchange
			}
		case walExchangeDelete:
			if rec.Exchange != nil {
				delete(exchanges, rec.Exchange.Vhost+"\x00"+rec.Exchange.Name)
			}
		case walQueue:
			if rec.Queue != nil {
				queues[rec.Queue.Vhost+"\x00"+rec.Queue.Name] = *rec.Queue
			}
		case walQueueDelete:
			if rec.Queue != nil {
				delete(queues, rec.Queue.Vhost+"\x00"+rec.Queue.Name)
			}
		case walBinding:
			if rec.Binding != nil {
				bindings[bindingKey(*rec.Binding)] = *rec.Binding
			}
		case walBindingDelete:
			if rec.Binding != nil {
				delete(bindings, bindingKey(*rec.Binding))
			}
		case walMessage:
			if rec.Message != nil {
				if rec.Message.ID == 0 {
					anonMessages = append(anonMessages, *rec.Message)
				} else {
					messages[rec.Message.ID] = *rec.Message
				}
			}
		case walMessageDelete:
			if rec.Message != nil {
				delete(messages, rec.Message.ID)
			}
		}
	}
	state := &StoredState{}
	for _, ex := range exchanges {
		state.Exchanges = append(state.Exchanges, ex)
	}
	sort.Slice(state.Exchanges, func(i, j int) bool {
		if state.Exchanges[i].Vhost != state.Exchanges[j].Vhost {
			return state.Exchanges[i].Vhost < state.Exchanges[j].Vhost
		}
		return state.Exchanges[i].Name < state.Exchanges[j].Name
	})
	for _, q := range queues {
		state.Queues = append(state.Queues, q)
	}
	sort.Slice(state.Queues, func(i, j int) bool {
		if state.Queues[i].Vhost != state.Queues[j].Vhost {
			return state.Queues[i].Vhost < state.Queues[j].Vhost
		}
		return state.Queues[i].Name < state.Queues[j].Name
	})
	for _, b := range bindings {
		state.Bindings = append(state.Bindings, b)
	}
	sort.Slice(state.Bindings, func(i, j int) bool {
		return bindingKey(state.Bindings[i]) < bindingKey(state.Bindings[j])
	})
	for _, m := range messages {
		state.Messages = append(state.Messages, m)
	}
	sort.Slice(state.Messages, func(i, j int) bool {
		return state.Messages[i].ID < state.Messages[j].ID
	})
	state.Messages = append(state.Messages, anonMessages...)
	return state
}

func bindingKey(b StoredBinding) string {
	args, _ := json.Marshal(b.Args)
	return b.Vhost + "\x00" + b.Exchange + "\x00" + b.Queue + "\x00" + b.Key + "\x00" + string(args)
}

func jsonEqual(a, b any) bool {
	ra, errA := json.Marshal(a)
	rb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ra) == string(rb)
}

// diffStates computes the WAL records transforming old into new:
// deletes first (messages, bindings, queues, exchanges), then upserts
// (exchanges, queues, bindings, messages), so replay never references
// a not-yet-declared queue/exchange for a binding/message it keeps.
func diffStates(old, new *StoredState) []walRecord {
	if old == nil {
		old = &StoredState{}
	}
	if new == nil {
		new = &StoredState{}
	}
	var records []walRecord

	oldMsgs := map[uint64]StoredMessage{}
	for _, m := range old.Messages {
		if m.ID != 0 {
			oldMsgs[m.ID] = m
		}
	}
	newMsgs := map[uint64]StoredMessage{}
	for _, m := range new.Messages {
		if m.ID != 0 {
			newMsgs[m.ID] = m
		}
	}
	for id, m := range oldMsgs {
		if _, ok := newMsgs[id]; !ok {
			mm := m
			records = append(records, walRecord{Op: walMessageDelete, Message: &mm})
		}
	}
	oldBind := map[string]StoredBinding{}
	for _, b := range old.Bindings {
		oldBind[bindingKey(b)] = b
	}
	newBind := map[string]StoredBinding{}
	for _, b := range new.Bindings {
		newBind[bindingKey(b)] = b
	}
	for key, b := range oldBind {
		if _, ok := newBind[key]; !ok {
			bb := b
			records = append(records, walRecord{Op: walBindingDelete, Binding: &bb})
		}
	}
	oldQueues := map[string]StoredQueue{}
	for _, q := range old.Queues {
		oldQueues[q.Vhost+"\x00"+q.Name] = q
	}
	newQueues := map[string]StoredQueue{}
	for _, q := range new.Queues {
		newQueues[q.Vhost+"\x00"+q.Name] = q
	}
	for key, q := range oldQueues {
		if _, ok := newQueues[key]; !ok {
			qq := q
			records = append(records, walRecord{Op: walQueueDelete, Queue: &qq})
		}
	}
	oldEx := map[string]StoredExchange{}
	for _, ex := range old.Exchanges {
		oldEx[ex.Vhost+"\x00"+ex.Name] = ex
	}
	newEx := map[string]StoredExchange{}
	for _, ex := range new.Exchanges {
		newEx[ex.Vhost+"\x00"+ex.Name] = ex
	}
	for key, ex := range oldEx {
		if _, ok := newEx[key]; !ok {
			ee := ex
			records = append(records, walRecord{Op: walExchangeDelete, Exchange: &ee})
		}
	}
	for _, ex := range new.Exchanges {
		if prev, ok := oldEx[ex.Vhost+"\x00"+ex.Name]; !ok || !jsonEqual(prev, ex) {
			ee := ex
			records = append(records, walRecord{Op: walExchange, Exchange: &ee})
		}
	}
	for _, q := range new.Queues {
		if prev, ok := oldQueues[q.Vhost+"\x00"+q.Name]; !ok || !jsonEqual(prev, q) {
			qq := q
			records = append(records, walRecord{Op: walQueue, Queue: &qq})
		}
	}
	for _, b := range new.Bindings {
		if _, ok := oldBind[bindingKey(b)]; !ok {
			bb := b
			records = append(records, walRecord{Op: walBinding, Binding: &bb})
		}
	}
	for _, m := range new.Messages {
		if m.ID == 0 {
			continue // identity-less messages cannot be diffed; broker always assigns IDs
		}
		if prev, ok := oldMsgs[m.ID]; !ok || !jsonEqual(prev, m) {
			mm := m
			records = append(records, walRecord{Op: walMessage, Message: &mm})
		}
	}
	return records
}
