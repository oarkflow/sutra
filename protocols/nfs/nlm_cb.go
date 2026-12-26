package nfs

import (
	"net"
	"strconv"
	"strings"
	"time"
)

// NLM blocking-lock callbacks + NSM (Network Status Monitor,
// program 100024 v1) subset.
//
// Blocking locks (Options.NLMBlocking): a conflicting LOCK with
// block=true is queued and answered NLMBlocked; when the holder
// UNLOCKs / FREE_ALLs / is NSM-notified as crashed, queued locks
// that no longer conflict are granted in FIFO order and the client
// is notified by (a) the OnNLMGranted hook and/or (b) a wire NLM
// GRANTED callback RPC (program 100021 v4 proc 5) sent by UDP to
// the client's host at Options.NLMCallbackPort. CANCEL removes a
// queued request.
//
// NSM subset: NULL, STAT, MON, UNMON, UNMON_ALL, SIMU_CRASH,
// NOTIFY. NOTIFY (a monitored host rebooted) drops that host's NLM
// locks (granting queued waiters) and notifies monitors via the
// OnNSMNotify hook and/or a wire callback to the monitor's
// registered prog/vers/proc over UDP.
//
// Honest limits: no grace period/reclaim window enforcement, no
// SHARE/UNSHARE/NM_LOCK, callback delivery is best-effort UDP with
// no retransmission or portmapper lookup (the callback port is
// configured, not discovered), and monitor identity is the claimed
// hostname (AUTH_SYS unverified, as everywhere here).

// ProgNSM is the NSM (statd) RPC program number.
const ProgNSM = 100024

// NSM procedure numbers (sm_prog_1).
const (
	NSMProcNull      = 0
	NSMProcStat      = 1
	NSMProcMon       = 2
	NSMProcUnmon     = 3
	NSMProcUnmonAll  = 4
	NSMProcSimuCrash = 5
	NSMProcNotify    = 6
)

// NSM status values (stat_res.stat).
const (
	NSMStatSucc = 0
	NSMStatFail = 1
)

type nlmQueued struct {
	lock   *nlmLock
	cookie []byte
	remote string // client host:port as seen by the server
}

type nsmMonitor struct {
	monitored  string // host being watched
	notifyHost string
	prog       uint32
	vers       uint32
	proc       uint32
}

// grantQueuedLocked grants queued blocking locks that no longer
// conflict, in FIFO order, returning those granted. Caller holds
// nlmMu. A queued lock that conflicts with an earlier still-queued
// lock is not granted ahead of it (fairness subset).
func (srv *nfsServer) grantQueuedLocked() []*nlmQueued {
	var granted []*nlmQueued
	var remaining []*nlmQueued
	for _, q := range srv.nlmQueue {
		conflict := false
		for _, held := range srv.nlmLocks {
			if held.conflictsWith(q.lock) {
				conflict = true
				break
			}
		}
		if !conflict {
			for _, earlier := range remaining {
				if earlier.lock.conflictsWith(q.lock) {
					conflict = true
					break
				}
			}
		}
		if conflict {
			remaining = append(remaining, q)
			continue
		}
		// Replace same-owner overlapping locks, as in nlmLock.
		kept := srv.nlmLocks[:0]
		for _, held := range srv.nlmLocks {
			if !(held.sameOwner(q.lock) && held.overlaps(q.lock)) {
				kept = append(kept, held)
			}
		}
		srv.nlmLocks = append(kept, q.lock)
		granted = append(granted, q)
	}
	srv.nlmQueue = remaining
	return granted
}

// notifyGranted delivers grant notifications (hook + wire callback)
// outside nlmMu.
func (srv *nfsServer) notifyGranted(granted []*nlmQueued) {
	for _, q := range granted {
		if srv.opts.OnNLMGranted != nil {
			srv.opts.OnNLMGranted(q.lock.caller, append([]byte(nil), q.cookie...))
		}
		if srv.opts.NLMCallbackPort > 0 {
			host := q.remote
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			addr := net.JoinHostPort(host, strconv.Itoa(srv.opts.NLMCallbackPort))
			_ = SendNLMGranted(addr, q.cookie, q.lock)
		}
	}
}

// SendNLMGranted sends one NLM GRANTED callback RPC (UDP) to addr:
// args are cookie, exclusive, alock{caller_name, fh, owner, svid,
// offset, length} per nlm4 GRANTED. Best-effort: success means the
// datagram was written.
func SendNLMGranted(addr string, cookie []byte, lock *nlmLock) error {
	e := &Encoder{}
	e.OpaqueVar(cookie).Bool(lock.exclusive)
	e.String(lock.caller).OpaqueVar(lock.fh).OpaqueVar(lock.owner).
		I32(lock.svid).U64(lock.offset).U64(lock.length)
	call := EncodeCall(Call{XID: uint32(time.Now().UnixNano()),
		Prog: ProgNLM, Vers: 4, Proc: NLMProcGranted, Args: e.B})
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(call)
	return err
}

// dropCallerLocks removes all locks (and queued requests) of caller
// and grants newly-unblocked waiters. Used by FREE_ALL and NSM
// NOTIFY.
func (srv *nfsServer) dropCallerLocks(caller string) {
	srv.nlmMu.Lock()
	kept := srv.nlmLocks[:0]
	for _, l := range srv.nlmLocks {
		if l.caller != caller {
			kept = append(kept, l)
		}
	}
	srv.nlmLocks = kept
	qkept := srv.nlmQueue[:0]
	for _, q := range srv.nlmQueue {
		if q.lock.caller != caller {
			qkept = append(qkept, q)
		}
	}
	srv.nlmQueue = qkept
	granted := srv.grantQueuedLocked()
	srv.nlmMu.Unlock()
	srv.notifyGranted(granted)
}

// --- NSM ---

// nsmProc handles NSM v1. Wire shapes (rpcsvc sm.x):
//
//	STAT:  mon_name string -> stat_res{stat u32, state i32}
//	MON:   mon{mon_id{name string, my_id{name string, prog, vers,
//	       proc u32}}, state i32} -> stat_res
//	UNMON: mon_id -> stat_res
//	UNMON_ALL: my_id -> void
//	SIMU_CRASH: void -> void
//	NOTIFY: {name string, state i32} -> void
func (srv *nfsServer) nsmProc(remote string, call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	statRes := func(stat uint32) []byte {
		e := &Encoder{}
		srv.nlmMu.Lock()
		state := srv.nsmState
		srv.nlmMu.Unlock()
		e.U32(stat).I32(state)
		return e.B
	}
	switch call.Proc {
	case NSMProcNull:
		return []byte{}, false
	case NSMProcStat:
		_ = d.String()
		if d.Err() != nil {
			return nil, true
		}
		return statRes(NSMStatSucc), false
	case NSMProcMon:
		monitored := d.String()
		myName := d.String()
		prog, vers, proc := d.U32(), d.U32(), d.U32()
		_ = d.I32() // state
		if d.Err() != nil {
			return nil, true
		}
		srv.nlmMu.Lock()
		if srv.nsmMonitors == nil {
			srv.nsmMonitors = map[string][]nsmMonitor{}
		}
		mon := nsmMonitor{monitored: monitored, notifyHost: myName,
			prog: prog, vers: vers, proc: proc}
		exists := false
		for _, m := range srv.nsmMonitors[monitored] {
			if m == mon {
				exists = true
			}
		}
		if !exists {
			srv.nsmMonitors[monitored] = append(srv.nsmMonitors[monitored], mon)
		}
		srv.nlmMu.Unlock()
		return statRes(NSMStatSucc), false
	case NSMProcUnmon:
		monitored := d.String()
		myName := d.String()
		prog, vers, proc := d.U32(), d.U32(), d.U32()
		if d.Err() != nil {
			return nil, true
		}
		srv.nlmMu.Lock()
		kept := srv.nsmMonitors[monitored][:0]
		for _, m := range srv.nsmMonitors[monitored] {
			if !(m.notifyHost == myName && m.prog == prog &&
				m.vers == vers && m.proc == proc) {
				kept = append(kept, m)
			}
		}
		srv.nsmMonitors[monitored] = kept
		srv.nlmMu.Unlock()
		return statRes(NSMStatSucc), false
	case NSMProcUnmonAll:
		myName := d.String()
		_ = d.U32()
		_ = d.U32()
		_ = d.U32()
		if d.Err() != nil {
			return nil, true
		}
		srv.nlmMu.Lock()
		for monitored, mons := range srv.nsmMonitors {
			kept := mons[:0]
			for _, m := range mons {
				if m.notifyHost != myName {
					kept = append(kept, m)
				}
			}
			srv.nsmMonitors[monitored] = kept
		}
		srv.nlmMu.Unlock()
		return []byte{}, false
	case NSMProcSimuCrash:
		srv.nlmMu.Lock()
		srv.nsmState++
		state := srv.nsmState
		var mons []nsmMonitor
		for _, list := range srv.nsmMonitors {
			mons = append(mons, list...)
		}
		srv.nlmMu.Unlock()
		srv.notifyMonitors(mons, "", state)
		return []byte{}, false
	case NSMProcNotify:
		name := d.String()
		state := d.I32()
		if d.Err() != nil {
			return nil, true
		}
		// Host rebooted: its locks are gone; grant waiters, then
		// tell everyone monitoring it.
		srv.dropCallerLocks(name)
		srv.nlmMu.Lock()
		mons := append([]nsmMonitor(nil), srv.nsmMonitors[name]...)
		srv.nlmMu.Unlock()
		srv.notifyMonitors(mons, name, state)
		return []byte{}, false
	}
	return nil, false
}

// notifyMonitors fires the hook and wire callbacks (UDP to the
// monitor host at NLMCallbackPort if configured; the registered
// prog/vers/proc are used, args are nlm4_notify{name, state}).
func (srv *nfsServer) notifyMonitors(mons []nsmMonitor, name string, state int32) {
	if srv.opts.OnNSMNotify != nil && name != "" {
		srv.opts.OnNSMNotify(name, state)
	}
	if srv.opts.NLMCallbackPort <= 0 {
		return
	}
	for _, m := range mons {
		host := m.notifyHost
		if strings.Contains(host, ":") {
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
		}
		addr := net.JoinHostPort(host, strconv.Itoa(srv.opts.NLMCallbackPort))
		e := &Encoder{}
		e.String(name).I32(state)
		call := EncodeCall(Call{XID: uint32(time.Now().UnixNano()),
			Prog: m.prog, Vers: m.vers, Proc: m.proc, Args: e.B})
		conn, err := net.DialTimeout("udp", addr, 2*time.Second)
		if err != nil {
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(call)
		conn.Close()
	}
}
