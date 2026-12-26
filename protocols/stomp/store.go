package stomp

// Persistence hook for queued (/queue/) messages.
//
// A queued message is Put when published and Deleted when acked
// (immediately for ack:auto deliveries). Messages published with no
// subscriber, or left unacked, remain in the store and are delivered
// to the next subscriber of the destination — including after a
// server restart when a FileStore (or other durable Store) is used.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
)

// StoredMessage is one persisted queued message. ID is assigned by
// the Store on Put when empty.
type StoredMessage struct {
	ID          string            `json:"id"`
	Destination string            `json:"destination"`
	Body        []byte            `json:"body"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// Store is the persistence hook for queued messages. Implementations
// must be safe for concurrent use.
type Store interface {
	// Put stores msg and returns its id.
	Put(msg StoredMessage) (string, error)
	// List returns stored messages for destination in Put order.
	List(destination string) ([]StoredMessage, error)
	// Delete removes id (unknown ids are not an error).
	Delete(id string) error
}

func newStoreID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// MemoryStore is the default in-memory Store.
type MemoryStore struct {
	mu    sync.Mutex
	order []string
	msgs  map[string]StoredMessage
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{msgs: map[string]StoredMessage{}}
}

func (m *MemoryStore) Put(msg StoredMessage) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if msg.ID == "" {
		msg.ID = newStoreID()
	}
	if _, exists := m.msgs[msg.ID]; !exists {
		m.order = append(m.order, msg.ID)
	}
	m.msgs[msg.ID] = msg
	return msg.ID, nil
}

func (m *MemoryStore) List(destination string) ([]StoredMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StoredMessage
	for _, id := range m.order {
		if msg, ok := m.msgs[id]; ok && msg.Destination == destination {
			out = append(out, msg)
		}
	}
	return out, nil
}

func (m *MemoryStore) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.msgs, id)
	return nil
}

// FileStore is a JSON-lines append/rewrite Store. Put appends one
// line; Delete rewrites the file without the deleted record. It is
// a simple durability subset, not a transactional queue: a crash
// mid-rewrite can lose records, and there is no fsync tuning.
type FileStore struct {
	mu   sync.Mutex
	path string
}

// NewFileStore opens (creating if needed) a file-backed store.
func NewFileStore(path string) (*FileStore, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	return &FileStore{path: path}, nil
}

func (s *FileStore) readAll() ([]StoredMessage, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []StoredMessage
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 32<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg StoredMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			continue // skip torn final line
		}
		out = append(out, msg)
	}
	return out, sc.Err()
}

func (s *FileStore) Put(msg StoredMessage) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if msg.ID == "" {
		msg.ID = newStoreID()
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return "", err
	}
	return msg.ID, f.Sync()
}

func (s *FileStore) List(destination string) ([]StoredMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.readAll()
	if err != nil {
		return nil, err
	}
	// Later Put of same ID wins; keep first-seen order.
	seen := map[string]int{}
	var out []StoredMessage
	for _, msg := range all {
		if msg.Destination != destination {
			continue
		}
		if i, ok := seen[msg.ID]; ok {
			out[i] = msg
			continue
		}
		seen[msg.ID] = len(out)
		out = append(out, msg)
	}
	return out, nil
}

func (s *FileStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.readAll()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, msg := range all {
		if msg.ID == id {
			continue
		}
		if err := enc.Encode(msg); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
