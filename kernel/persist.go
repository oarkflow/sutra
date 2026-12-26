package kernel

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// logRecord is one append-log entry (JSON line; Value is base64 via
// encoding/json's []byte handling).
type logRecord struct {
	Op    string `json:"op"` // set | del | pub
	Key   string `json:"key"`
	Value []byte `json:"value,omitempty"`
}

// appendLog is a fsync-on-append JSON-lines log with replay.
type appendLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
	w    *bufio.Writer
}

func openAppendLog(path string) (*appendLog, []logRecord, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, nil, err
		}
	}
	var records []logRecord
	if raw, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(raw)
		sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var rec logRecord
			if err := json.Unmarshal(line, &rec); err != nil {
				raw.Close()
				return nil, nil, fmt.Errorf("sutra: corrupt log %s: %w", path, err)
			}
			records = append(records, rec)
		}
		raw.Close()
		if err := sc.Err(); err != nil {
			return nil, nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, nil, err
	}
	return &appendLog{path: path, f: f, w: bufio.NewWriter(f)}, records, nil
}

func (l *appendLog) append(rec logRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := l.w.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := l.w.Flush(); err != nil {
		return err
	}
	return l.f.Sync()
}

func (l *appendLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.w.Flush(); err != nil {
		return err
	}
	return l.f.Close()
}

// rewrite atomically replaces the log with the given records (compaction).
func (l *appendLog) rewrite(records []logRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, rec := range records {
		raw, err := json.Marshal(rec)
		if err != nil {
			f.Close()
			return err
		}
		if _, err := w.Write(append(raw, '\n')); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := l.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return err
	}
	nf, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	l.f, l.w = nf, bufio.NewWriter(nf)
	return nil
}

// OpenKVStore opens (creating if needed) a file-backed KVStore: existing
// log records are replayed, later Set/Del append + fsync. Close flushes.
func OpenKVStore(path string) (*KVStore, error) {
	log, records, err := openAppendLog(path)
	if err != nil {
		return nil, err
	}
	s := NewKVStore()
	for _, rec := range records {
		switch rec.Op {
		case "set":
			s.m[rec.Key] = append([]byte(nil), rec.Value...)
		case "del":
			delete(s.m, rec.Key)
		}
	}
	s.log = log
	return s, nil
}

// Close flushes and closes the persistence log (no-op if in-memory).
func (s *KVStore) Close() error {
	if s.log == nil {
		return nil
	}
	return s.log.close()
}

// Err returns the last persistence error, if any (Set/Del keep their
// no-error signatures for API compatibility).
func (s *KVStore) Err() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastErr
}

// Compact rewrites the log to one record per live key.
func (s *KVStore) Compact() error {
	if s.log == nil {
		return nil
	}
	s.mu.RLock()
	records := make([]logRecord, 0, len(s.m))
	for _, k := range s.Keys() {
		records = append(records, logRecord{Op: "set", Key: k, Value: s.m[k]})
	}
	s.mu.RUnlock()
	return s.log.rewrite(records)
}

// OpenBroker opens a file-backed Broker: published messages are appended
// to the log and replayed as retained history to new subscribers.
func OpenBroker(path string) (*Broker, error) {
	log, records, err := openAppendLog(path)
	if err != nil {
		return nil, err
	}
	b := NewBroker()
	for _, rec := range records {
		if rec.Op == "pub" {
			b.history = append(b.history, rec)
		}
	}
	b.log = log
	return b, nil
}

// Close flushes and closes the persistence log (no-op if in-memory).
func (b *Broker) Close() error {
	if b.log == nil {
		return nil
	}
	return b.log.close()
}

// Err returns the last persistence error, if any.
func (b *Broker) Err() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.lastErr
}

// History returns persisted messages matching pattern, oldest first.
func (b *Broker) History(pattern string) [][]byte {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out [][]byte
	for _, rec := range b.history {
		if TopicMatch(pattern, rec.Key) {
			out = append(out, append([]byte(nil), rec.Value...))
		}
	}
	return out
}
