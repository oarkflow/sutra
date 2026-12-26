package nfs

import "bytes"

// NLM (Network Lock Manager) subset, program 100021 version 4
// (NLM4, as used with NFSv3): NULL, TEST, LOCK, UNLOCK, CANCEL,
// FREE_ALL over the same RPC transport (TCP or UDP). Byte-range locks
// keyed by file handle; conflicts are reported with the holder.
//
// Blocking locks + GRANTED callbacks and NSM live in nlm_cb.go
// (Options.NLMBlocking; default off = DENIED with holder). Honest
// limits: no
// grace period/reclaim enforcement (reclaim flag accepted, locks are
// simply granted), no SHARE/UNSHARE/NM_LOCK, locks are not tied to
// NFS open state and survive until UNLOCK/FREE_ALL/server restart
// (a crashed client leaks its locks), lock owner identity is the
// claimed caller_name+owner+svid (AUTH_SYS unverified), and there is
// no deadlock detection beyond reporting the conflicting holder.
// File handles are validated against the in-memory FS (STALE_FH for
// unknown handles); permission bits are not checked for locking.

// ProgNLM is the NLM RPC program number.
const ProgNLM = 100021

// NLM4 procedure numbers.
const (
	NLMProcNull    = 0
	NLMProcTest    = 1
	NLMProcLock    = 2
	NLMProcCancel  = 3
	NLMProcUnlock  = 4
	NLMProcGranted = 5
	NLMProcShare   = 11
	NLMProcUnshare = 12
	NLMProcFreeAll = 14
)

// nlm4_stats values.
const (
	NLMGranted       = 0
	NLMDenied        = 1
	NLMDeniedNoLocks = 2
	NLMBlocked       = 3
	NLMDeniedGrace   = 4
	NLMDeadlock      = 5
	NLMRoFS          = 6
	NLMStaleFH       = 7
	NLMFBig          = 8
	NLMFailed        = 9
)

type nlmLock struct {
	caller    string
	fh        []byte
	owner     []byte
	svid      int32
	offset    uint64
	length    uint64 // 0 = to EOF
	exclusive bool
}

// sameOwner: lock owner identity for conflict purposes.
func (l *nlmLock) sameOwner(o *nlmLock) bool {
	return l.caller == o.caller && l.svid == o.svid && bytes.Equal(l.owner, o.owner)
}

func (l *nlmLock) overlaps(o *nlmLock) bool {
	if !bytes.Equal(l.fh, o.fh) {
		return false
	}
	lEnd, oEnd := l.offset+l.length, o.offset+o.length
	if l.length == 0 {
		lEnd = ^uint64(0)
	}
	if o.length == 0 {
		oEnd = ^uint64(0)
	}
	return l.offset < oEnd && o.offset < lEnd
}

// conflictsWith: different owner, overlapping range, either exclusive.
func (l *nlmLock) conflictsWith(o *nlmLock) bool {
	return !l.sameOwner(o) && l.overlaps(o) && (l.exclusive || o.exclusive)
}

// parseNLMLock reads an nlm4_lock {caller_name, fh, owner, svid,
// l_offset, l_len}.
func parseNLMLock(d *Decoder) *nlmLock {
	l := &nlmLock{}
	l.caller = d.String()
	l.fh = d.OpaqueVar()
	l.owner = d.OpaqueVar()
	l.svid = d.I32()
	l.offset = d.U64()
	l.length = d.U64()
	return l
}

func (srv *nfsServer) nlmProc(call *Call) ([]byte, bool) {
	return srv.nlmProcRemote("", call)
}

func (srv *nfsServer) nlmProcRemote(remote string, call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	switch call.Proc {
	case NLMProcNull:
		return []byte{}, false
	case NLMProcTest:
		cookie := d.OpaqueVar()
		exclusive := d.Bool()
		lock := parseNLMLock(d)
		lock.exclusive = exclusive
		if d.Err() != nil {
			return nil, true
		}
		holder, status := srv.nlmTest(lock)
		return nlmResult(cookie, status, holder), false
	case NLMProcLock:
		cookie := d.OpaqueVar()
		block := d.Bool()
		exclusive := d.Bool()
		lock := parseNLMLock(d)
		lock.exclusive = exclusive
		_ = d.Bool() // reclaim
		_ = d.I32()  // state
		if d.Err() != nil {
			return nil, true
		}
		holder, status := srv.nlmLock(lock)
		if status == NLMDenied && block && srv.opts.NLMBlocking {
			srv.nlmMu.Lock()
			srv.nlmQueue = append(srv.nlmQueue, &nlmQueued{
				lock: lock, cookie: append([]byte(nil), cookie...),
				remote: remote})
			srv.nlmMu.Unlock()
			return nlmResult(cookie, NLMBlocked, nil), false
		}
		return nlmResult(cookie, status, holder), false
	case NLMProcUnlock:
		cookie := d.OpaqueVar()
		lock := parseNLMLock(d)
		if d.Err() != nil {
			return nil, true
		}
		status := srv.nlmUnlock(lock)
		return nlmResult(cookie, status, nil), false
	case NLMProcCancel:
		// nlm4_cancargs: cookie, block, exclusive, alock.
		cookie := d.OpaqueVar()
		_ = d.Bool()
		exclusive := d.Bool()
		lock := parseNLMLock(d)
		lock.exclusive = exclusive
		if d.Err() != nil {
			return nil, true
		}
		// Remove a matching queued blocking request (nlm_cb.go)
		// and/or held lock; cancel always succeeds in this subset.
		srv.nlmMu.Lock()
		qkept := srv.nlmQueue[:0]
		for _, q := range srv.nlmQueue {
			if !(q.lock.sameOwner(lock) && q.lock.overlaps(lock)) {
				qkept = append(qkept, q)
			}
		}
		srv.nlmQueue = qkept
		srv.nlmMu.Unlock()
		srv.nlmUnlock(lock)
		return nlmResult(cookie, NLMGranted, nil), false
	case NLMProcGranted:
		// GRANTED callback received (this server acting as lock
		// client): cookie, exclusive, alock. Acknowledge granted.
		cookie := d.OpaqueVar()
		_ = d.Bool()
		_ = parseNLMLock(d)
		if d.Err() != nil {
			return nil, true
		}
		return nlmResult(cookie, NLMGranted, nil), false
	case NLMProcFreeAll:
		// nlm4_notify: name string, state i32. Drop all locks whose
		// caller name matches (client reboot notification).
		name := d.String()
		_ = d.I32()
		if d.Err() != nil {
			return nil, true
		}
		srv.dropCallerLocks(name)
		return []byte{}, false // FREE_ALL has no reply body in NLM4
	}
	return nil, false
}

// nlmResult encodes nlm4_res {cookie, stat}; on DENIED the holder
// follows (exclusive, svid, oh, l_offset, l_len).
func nlmResult(cookie []byte, status uint32, holder *nlmLock) []byte {
	e := &Encoder{}
	e.OpaqueVar(cookie).U32(status)
	if status == NLMDenied && holder != nil {
		e.Bool(holder.exclusive).I32(holder.svid).OpaqueVar(holder.owner)
		e.U64(holder.offset).U64(holder.length)
	}
	return e.B
}

func (srv *nfsServer) nlmFHValid(fh []byte) bool {
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	_, status := srv.fs.byHandleLocked(fh)
	return status == NFS3OK
}

func (srv *nfsServer) nlmTest(lock *nlmLock) (*nlmLock, uint32) {
	if !srv.nlmFHValid(lock.fh) {
		return nil, NLMStaleFH
	}
	srv.nlmMu.Lock()
	defer srv.nlmMu.Unlock()
	for _, held := range srv.nlmLocks {
		if held.conflictsWith(lock) {
			return held, NLMDenied
		}
	}
	return nil, NLMGranted
}

func (srv *nfsServer) nlmLock(lock *nlmLock) (*nlmLock, uint32) {
	if srv.opts.ReadOnly {
		return nil, NLMRoFS
	}
	if !srv.nlmFHValid(lock.fh) {
		return nil, NLMStaleFH
	}
	srv.nlmMu.Lock()
	defer srv.nlmMu.Unlock()
	for _, held := range srv.nlmLocks {
		if held.conflictsWith(lock) {
			return held, NLMDenied
		}
	}
	// Same-owner overlapping locks are replaced (upgrade/downgrade /
	// range change in one step; subset simplification).
	kept := srv.nlmLocks[:0]
	for _, held := range srv.nlmLocks {
		if !(held.sameOwner(lock) && held.overlaps(lock)) {
			kept = append(kept, held)
		}
	}
	srv.nlmLocks = append(kept, lock)
	return nil, NLMGranted
}

func (srv *nfsServer) nlmUnlock(lock *nlmLock) uint32 {
	if !srv.nlmFHValid(lock.fh) {
		return NLMStaleFH
	}
	srv.nlmMu.Lock()
	kept := srv.nlmLocks[:0]
	for _, held := range srv.nlmLocks {
		if !(held.sameOwner(lock) && held.overlaps(lock)) {
			kept = append(kept, held)
		}
	}
	srv.nlmLocks = kept
	granted := srv.grantQueuedLocked()
	srv.nlmMu.Unlock()
	srv.notifyGranted(granted)
	return NLMGranted
}
