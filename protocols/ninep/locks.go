package ninep

// POSIX byte-range locks for 9P2000.L Tlock/Tgetlock.
//
// Semantics subset: F_RDLCK(0)/F_WRLCK(1)/F_UNLCK(2); length 0 means
// "to EOF" (unbounded). A write lock conflicts with any overlapping
// lock of another owner; a read lock conflicts only with an
// overlapping write lock. Owner identity is client_id+proc_id when
// supplied, else the connection. Re-locking an overlapping range by
// the same owner converts it (non-overlapping remainders of the old
// lock are kept). F_UNLCK removes/splits the owner's overlapping
// locks. P9_LOCK_FLAGS_BLOCK waits (bounded, 10s) for conflicts to
// clear instead of returning P9_LOCK_BLOCKED immediately. Locks are
// released when the connection that took them closes (POSIX close
// semantics per-fid are not modeled). Lock state is keyed by path,
// so hardlinked names lock independently (subset limit).

import (
	"fmt"
	"time"
)

const (
	lockRead  = 0 // F_RDLCK
	lockWrite = 1 // F_WRLCK
	lockUnlck = 2 // F_UNLCK

	lockSuccess = 0 // P9_LOCK_SUCCESS
	lockBlocked = 1 // P9_LOCK_BLOCKED
	lockError   = 2 // P9_LOCK_ERROR

	lockFlagsBlock = 1 // P9_LOCK_FLAGS_BLOCK
)

type posixLock struct {
	path     string
	typ      uint8
	start    uint64
	length   uint64 // 0 = to EOF
	procID   uint32
	clientID string
	owner    string
	connID   uint64
}

func (l posixLock) end() uint64 {
	if l.length == 0 {
		return ^uint64(0)
	}
	if e := l.start + l.length; e >= l.start {
		return e
	}
	return ^uint64(0)
}

func lockOwner(procID uint32, clientID string, connID uint64) string {
	if clientID != "" || procID != 0 {
		return fmt.Sprintf("%s/%d", clientID, procID)
	}
	return fmt.Sprintf("conn/%d", connID)
}

func rangesOverlap(aStart, aEnd, bStart, bEnd uint64) bool {
	return aStart < bEnd && bStart < aEnd
}

// conflictLocked returns the first lock conflicting with the proposed
// lock, or nil. Caller holds s.mu.
func (s *server) conflictLocked(path string, typ uint8, start, length uint64, owner string) *posixLock {
	end := posixLock{start: start, length: length}.end()
	for i := range s.locks {
		l := &s.locks[i]
		if l.path != path || l.owner == owner {
			continue
		}
		if !rangesOverlap(start, end, l.start, l.end()) {
			continue
		}
		if typ == lockWrite || l.typ == lockWrite {
			return l
		}
	}
	return nil
}

// subtractLocked removes [start,end) from owner's locks on path,
// keeping non-overlapping remainders (splitting where needed).
// Caller holds s.mu.
func (s *server) subtractLocked(path, owner string, start, end uint64) {
	var kept []posixLock
	for _, l := range s.locks {
		if l.path != path || l.owner != owner || !rangesOverlap(start, end, l.start, l.end()) {
			kept = append(kept, l)
			continue
		}
		if l.start < start {
			left := l
			left.length = start - l.start
			kept = append(kept, left)
		}
		if l.end() > end && end != ^uint64(0) {
			right := l
			right.start = end
			if l.length == 0 {
				right.length = 0
			} else {
				right.length = l.end() - end
			}
			kept = append(kept, right)
		}
	}
	s.locks = kept
}

// wakeLockWaitersLocked broadcasts a lock-table change. Caller holds s.mu.
func (s *server) wakeLockWaitersLocked() {
	close(s.lockWake)
	s.lockWake = make(chan struct{})
}

// posixLock applies a Tlock and returns the Rlock status.
func (s *server) posixLock(path string, typ uint8, flags uint32, start, length uint64,
	procID uint32, clientID string, connID uint64) uint8 {
	owner := lockOwner(procID, clientID, connID)
	end := posixLock{start: start, length: length}.end()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		if typ == lockUnlck {
			s.subtractLocked(path, owner, start, end)
			s.wakeLockWaitersLocked()
			s.mu.Unlock()
			return lockSuccess
		}
		if s.conflictLocked(path, typ, start, length, owner) == nil {
			// Convert: drop own overlapping locks, then take the new one.
			s.subtractLocked(path, owner, start, end)
			s.locks = append(s.locks, posixLock{
				path: path, typ: typ, start: start, length: length,
				procID: procID, clientID: clientID, owner: owner, connID: connID,
			})
			s.mu.Unlock()
			return lockSuccess
		}
		if flags&lockFlagsBlock == 0 || time.Now().After(deadline) {
			s.mu.Unlock()
			return lockBlocked
		}
		wake := s.lockWake
		s.mu.Unlock()
		select {
		case <-wake:
		case <-time.After(time.Until(deadline)):
			return lockBlocked
		}
	}
}

// posixGetlock returns the first conflicting lock for a proposed lock.
func (s *server) posixGetlock(path string, typ uint8, start, length uint64,
	procID uint32, clientID string, connID uint64) (posixLock, bool) {
	owner := lockOwner(procID, clientID, connID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.conflictLocked(path, typ, start, length, owner); l != nil {
		return *l, true
	}
	return posixLock{}, false
}

// releaseConnLocks drops every lock taken on a closing connection.
func (s *server) releaseConnLocks(connID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.locks[:0]
	removed := false
	for _, l := range s.locks {
		if l.connID == connID {
			removed = true
			continue
		}
		kept = append(kept, l)
	}
	s.locks = kept
	if removed {
		s.wakeLockWaitersLocked()
	}
}

// nlink counts paths sharing p's fileNode (hardlinks).
func (s *server) nlink(p string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	node := s.data[p]
	if node == nil {
		return 1
	}
	var n uint64
	for _, other := range s.data {
		if other == node {
			n++
		}
	}
	if n == 0 {
		return 1
	}
	return n
}
