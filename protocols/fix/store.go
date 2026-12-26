package fix

// File-backed message store and daily sequence-reset schedule
// (v0.3.0 subset).
//
// FileMessageStore is an append-only file of outbound messages with
// an in-memory sequence index (seq -> file offset/length). Message
// bytes are read back from disk on Get, so ResendRequests are served
// from the file, and reopening the store (process restart) reloads
// the index so resends survive restarts. Record format, repeated:
//
//	seq u32be | length u32be | raw message | crc32(raw) u32be
//
// A torn/corrupt tail (crash mid-append) is truncated on open at the
// last intact record. Clear (sequence reset) truncates the file —
// that is the one non-append operation. There is no compaction of
// superseded sequence numbers beyond Compact(); no encryption, no
// multi-process locking (one process must own the file).
//
// SessionSchedule models the common "reset sequence numbers daily at
// HH:MM" arrangement. FIX does this via Logon ResetSeqNumFlag (141=Y)
// at the start of the session day, not via a mid-session
// SequenceReset to 1 (NewSeqNo must exceed the SequenceReset's own
// MsgSeqNum). So: when the reset time passes mid-session the server
// initiates Logout and clears the store; on the next Logon, if the
// store's last write predates the most recent scheduled reset, the
// server treats it as a reset (clears the store, restarts outbound
// sequence at 1, echoes 141=Y in the Logon ack) even if the client
// did not set 141. Timezone handling is the caller's Location;
// DST transitions follow time.Date normalisation.

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// storeIface is what serveConn/resendResponses need from a store;
// both MessageStore and FileMessageStore satisfy it.
type storeIface interface {
	Put(seq int, raw []byte)
	Get(seq int) ([]byte, bool)
	Highest() int
	Clear()
}

// lastWriter is optionally implemented by stores that know when they
// were last written (for schedule reset-on-logon).
type lastWriter interface {
	LastWrite() time.Time
}

type fileIndexEntry struct {
	offset int64 // offset of the raw message bytes
	length int
}

// FileMessageStore is an append-only, file-backed outbound message
// store. Safe for concurrent use.
type FileMessageStore struct {
	mu       sync.Mutex
	f        *os.File
	path     string
	capacity int  // <=0 unbounded; eviction is index-only until Compact
	sync     bool // fsync after every Put
	index    map[int]fileIndexEntry
	end      int64 // append offset (end of last intact record)
	lastPut  time.Time
	closed   bool
}

// FileStoreOptions tunes OpenFileMessageStore.
type FileStoreOptions struct {
	// Capacity bounds indexed messages (lowest seqs evicted from the
	// index; bytes remain in the file until Compact/Clear).
	Capacity int
	// Sync fsyncs after every Put (durable, slower).
	Sync bool
}

// OpenFileMessageStore opens (creating if needed) the store file at
// path and reloads the sequence index from disk.
func OpenFileMessageStore(path string, opts FileStoreOptions) (*FileMessageStore, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s := &FileMessageStore{
		f: f, path: path, capacity: opts.Capacity, sync: opts.Sync,
		index: map[int]fileIndexEntry{},
	}
	if err := s.reload(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

// reload scans records, rebuilding the index (last record per seq
// wins). A truncated or CRC-mismatching tail is truncated away.
func (s *FileMessageStore) reload() error {
	st, err := s.f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > 0 {
		s.lastPut = st.ModTime()
	}
	var off int64
	hdr := make([]byte, 8)
	for {
		if _, err := s.f.ReadAt(hdr, off); err != nil {
			break // clean EOF or torn header: truncate at off
		}
		seq := int(binary.BigEndian.Uint32(hdr[0:4]))
		length := int(binary.BigEndian.Uint32(hdr[4:8]))
		if seq < 1 || length < 1 || length > 64<<20 {
			break // corrupt tail
		}
		raw := make([]byte, length+4)
		if _, err := s.f.ReadAt(raw, off+8); err != nil {
			break // torn record
		}
		if crc32.ChecksumIEEE(raw[:length]) != binary.BigEndian.Uint32(raw[length:]) {
			break // corrupt tail
		}
		s.index[seq] = fileIndexEntry{offset: off + 8, length: length}
		off += int64(8 + length + 4)
	}
	if off < st.Size() {
		if err := s.f.Truncate(off); err != nil {
			return err
		}
	}
	s.end = off
	s.evictLocked()
	return nil
}

func (s *FileMessageStore) evictLocked() {
	for s.capacity > 0 && len(s.index) > s.capacity {
		lowest := -1
		for k := range s.index {
			if lowest < 0 || k < lowest {
				lowest = k
			}
		}
		delete(s.index, lowest)
	}
}

// Put appends raw under seq. Errors are swallowed to match the
// in-memory store's signature; use PutErr to observe them.
func (s *FileMessageStore) Put(seq int, raw []byte) { _ = s.PutErr(seq, raw) }

// PutErr is Put with the append error returned.
func (s *FileMessageStore) PutErr(seq int, raw []byte) error {
	if seq < 1 || len(raw) == 0 {
		return fmt.Errorf("fix: file store Put seq %d len %d: %w", seq, len(raw), kernel.ErrMalformed)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("fix: file store %s closed", s.path)
	}
	rec := make([]byte, 8, 8+len(raw)+4)
	binary.BigEndian.PutUint32(rec[0:4], uint32(seq))
	binary.BigEndian.PutUint32(rec[4:8], uint32(len(raw)))
	rec = append(rec, raw...)
	rec = binary.BigEndian.AppendUint32(rec, crc32.ChecksumIEEE(raw))
	if _, err := s.f.WriteAt(rec, s.end); err != nil {
		return err
	}
	if s.sync {
		if err := s.f.Sync(); err != nil {
			return err
		}
	}
	s.index[seq] = fileIndexEntry{offset: s.end + 8, length: len(raw)}
	s.end += int64(len(rec))
	s.lastPut = time.Now()
	s.evictLocked()
	return nil
}

// Get reads the stored message for seq back from disk.
func (s *FileMessageStore) Get(seq int) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.index[seq]
	if !ok || s.closed {
		return nil, false
	}
	raw := make([]byte, e.length)
	if _, err := s.f.ReadAt(raw, e.offset); err != nil {
		return nil, false
	}
	return raw, true
}

// Len returns the number of indexed messages.
func (s *FileMessageStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.index)
}

// Highest returns the highest indexed sequence number, or 0.
func (s *FileMessageStore) Highest() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	hi := 0
	for k := range s.index {
		if k > hi {
			hi = k
		}
	}
	return hi
}

// LastWrite returns when the store was last appended to (file mtime
// after a reload), or the zero time for an empty store.
func (s *FileMessageStore) LastWrite() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPut
}

// Clear truncates the store file and drops the index (sequence reset).
func (s *FileMessageStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	_ = s.f.Truncate(0)
	s.index = map[int]fileIndexEntry{}
	s.end = 0
	s.lastPut = time.Time{}
}

// Compact rewrites the file keeping only currently indexed records,
// reclaiming space from evicted/superseded entries.
func (s *FileMessageStore) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("fix: file store %s closed", s.path)
	}
	tmp := s.path + ".compact"
	tf, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	seqs := make([]int, 0, len(s.index))
	for seq := range s.index {
		seqs = append(seqs, seq)
	}
	for i := 0; i < len(seqs); i++ { // insertion sort; seq counts are modest
		for j := i; j > 0 && seqs[j] < seqs[j-1]; j-- {
			seqs[j], seqs[j-1] = seqs[j-1], seqs[j]
		}
	}
	newIndex := map[int]fileIndexEntry{}
	var off int64
	for _, seq := range seqs {
		e := s.index[seq]
		raw := make([]byte, e.length)
		if _, err := s.f.ReadAt(raw, e.offset); err != nil {
			tf.Close()
			os.Remove(tmp)
			return err
		}
		rec := make([]byte, 8, 8+len(raw)+4)
		binary.BigEndian.PutUint32(rec[0:4], uint32(seq))
		binary.BigEndian.PutUint32(rec[4:8], uint32(len(raw)))
		rec = append(rec, raw...)
		rec = binary.BigEndian.AppendUint32(rec, crc32.ChecksumIEEE(raw))
		if _, err := tf.WriteAt(rec, off); err != nil {
			tf.Close()
			os.Remove(tmp)
			return err
		}
		newIndex[seq] = fileIndexEntry{offset: off + 8, length: len(raw)}
		off += int64(len(rec))
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		os.Remove(tmp)
		return err
	}
	s.f.Close()
	if err := os.Rename(tmp, s.path); err != nil {
		tf.Close()
		return err
	}
	s.f = tf
	s.index = newIndex
	s.end = off
	return nil
}

// Close closes the store file.
func (s *FileMessageStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.f.Close()
}

// SessionSchedule is a daily sequence-reset time (local wall clock).
type SessionSchedule struct {
	ResetHour   int            // 0-23
	ResetMinute int            // 0-59
	Location    *time.Location // nil = time.Local
}

func (s *SessionSchedule) location() *time.Location {
	if s != nil && s.Location != nil {
		return s.Location
	}
	return time.Local
}

// Validate reports whether the schedule time is in range.
func (s *SessionSchedule) Validate() error {
	if s == nil || s.ResetHour < 0 || s.ResetHour > 23 || s.ResetMinute < 0 || s.ResetMinute > 59 {
		return fmt.Errorf("fix: bad session schedule %+v: %w", s, kernel.ErrMalformed)
	}
	return nil
}

func (s *SessionSchedule) at(day time.Time) time.Time {
	d := day.In(s.location())
	return time.Date(d.Year(), d.Month(), d.Day(), s.ResetHour, s.ResetMinute, 0, 0, s.location())
}

// LastReset returns the most recent scheduled reset instant at or
// before now.
func (s *SessionSchedule) LastReset(now time.Time) time.Time {
	t := s.at(now)
	if t.After(now) {
		t = s.at(now.AddDate(0, 0, -1))
	}
	return t
}

// NextReset returns the first scheduled reset instant after now.
func (s *SessionSchedule) NextReset(now time.Time) time.Time {
	t := s.at(now)
	if !t.After(now) {
		t = s.at(now.AddDate(0, 0, 1))
	}
	return t
}

// DueSince reports whether a scheduled reset instant falls in
// (since, now] — i.e. the reset time passed while a session was up,
// or the store was last written before the latest reset.
func (s *SessionSchedule) DueSince(since, now time.Time) bool {
	if s == nil || since.IsZero() {
		return false
	}
	return s.LastReset(now).After(since)
}
