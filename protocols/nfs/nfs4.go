package nfs

import (
	"encoding/binary"
	"fmt"
	"path"
	"strconv"
	"time"
)

// NFSv4 subset (RFC 7530 / 8881): COMPOUND (procedure 1) with
// PUTROOTFH, PUTFH, GETFH, SAVEFH, RESTOREFH, LOOKUP, LOOKUPP, OPEN,
// OPEN_CONFIRM, CLOSE, READ, WRITE, GETATTR, ACCESS, CREATE, REMOVE,
// SETCLIENTID, SETCLIENTID_CONFIRM, RENEW over the same in-memory
// filesystem as NFSv3 (file handles are shared: an NFSv3 handle and an
// NFSv4 handle for the same node are the same bytes).
//
// Stateid handling subset: OPEN returns a server-issued stateid
// (seqid + 12-byte "other"); READ/WRITE/CLOSE validate it against the
// open table and the current filehandle; share access/deny conflicts
// between different owners yield NFS4ERR_SHARE_DENIED; CLOSE removes
// the state. The all-zero stateid is accepted for READ/WRITE as the
// anonymous stateid (permission checks still apply).
//
// NFSv4.1 sessions/SEQUENCE/delegations/READDIR live in nfs41.go
// (delegations only when Options.EnableDelegations; otherwise OPEN
// returns DELEGATE_NONE). Honest limits: minor versions 0 and 1
// only (no 4.2), no LOCK/LOCKU in
// COMPOUND (use NLM), no READLINK/RENAME/SETATTR/VERIFY/
// SECINFO (NFS4ERR_NOTSUPP, which stops the compound), GETATTR serves
// a subset of attributes and silently omits unsupported requested
// ones from the returned bitmap, lease/clientid expiry is not
// enforced (state lives until CLOSE or server restart), seqid
// checking is exact-match on CLOSE/OPEN_CONFIRM only (no replay
// cache), and AUTH_SYS remains unverified (see package doc).

// NFSv4 procedure numbers (program 100003, version 4).
const (
	Proc4Null     = 0
	Proc4Compound = 1
)

// NFSv4 operation numbers (nfs_opnum4).
const (
	Op4Access             = 3
	Op4Close              = 4
	Op4Create             = 6
	Op4GetAttr            = 9
	Op4GetFH              = 10
	Op4Lookup             = 15
	Op4LookupP            = 16
	Op4Open               = 18
	Op4OpenConfirm        = 20
	Op4PutFH              = 22
	Op4PutPubFH           = 23
	Op4PutRootFH          = 24
	Op4Read               = 25
	Op4Remove             = 28
	Op4Renew              = 30
	Op4RestoreFH          = 31
	Op4SaveFH             = 32
	Op4SetClientID        = 35
	Op4SetClientIDConfirm = 36
	Op4Write              = 38
)

// NFS4 status codes (nfsstat4) used here.
const (
	NFS4OK                   = 0
	NFS4ErrPerm              = 1
	NFS4ErrNoEnt             = 2
	NFS4ErrIO                = 5
	NFS4ErrAcces             = 13
	NFS4ErrExist             = 17
	NFS4ErrNotDir            = 20
	NFS4ErrIsDir             = 21
	NFS4ErrInval             = 22
	NFS4ErrROFS              = 30
	NFS4ErrNameTooLong       = 63
	NFS4ErrNotEmpty          = 66
	NFS4ErrStale             = 70
	NFS4ErrBadHandle         = 10001
	NFS4ErrNotSupp           = 10004
	NFS4ErrServerFault       = 10006
	NFS4ErrBadType           = 10007
	NFS4ErrShareDenied       = 10015
	NFS4ErrNoFileHandle      = 10020
	NFS4ErrMinorVersMismatch = 10021
	NFS4ErrStaleClientID     = 10022
	NFS4ErrStaleStateID      = 10023
	NFS4ErrBadStateID        = 10025
	NFS4ErrBadSeqID          = 10026
	NFS4ErrAttrNotSupp       = 10032
	NFS4ErrBadXDR            = 10036
	NFS4ErrOpenMode          = 10038
	NFS4ErrBadName           = 10041
	NFS4ErrOpIllegal         = 10044
)

// OPEN share access/deny bits.
const (
	Open4ShareAccessRead  = 1
	Open4ShareAccessWrite = 2
	Open4ShareAccessBoth  = 3
	Open4ShareDenyNone    = 0
	Open4ShareDenyRead    = 1
	Open4ShareDenyWrite   = 2
	Open4ShareDenyBoth    = 3
)

// ACCESS4 mask bits.
const (
	Access4Read    = 0x00000001
	Access4Lookup  = 0x00000002
	Access4Modify  = 0x00000004
	Access4Extend  = 0x00000008
	Access4Delete  = 0x00000010
	Access4Execute = 0x00000020
)

// File types (nfs_ftype4).
const (
	NF4Reg = 1
	NF4Dir = 2
	NF4Lnk = 5
)

// Attribute ids (fattr4) served by GETATTR.
const (
	Attr4SupportedAttrs = 0
	Attr4Type           = 1
	Attr4Change         = 3
	Attr4Size           = 4
	Attr4FSID           = 8
	Attr4FileID         = 20
	Attr4Mode           = 33
	Attr4NumLinks       = 35
	Attr4Owner          = 36
	Attr4OwnerGroup     = 37
	Attr4TimeAccess     = 49
	Attr4TimeModify     = 55
)

type v4Open struct {
	id          uint64
	nodeID      uint64
	path        string
	owner       string // clientid + owner bytes, for share conflicts
	shareAccess uint32
	shareDeny   uint32
	seqid       uint32
}

type v4Client struct {
	id       uint64
	verifier [8]byte
	confirm  [8]byte
	name     string
}

// stateid encodes an open id as seqid + 12-byte other.
func (o *v4Open) stateid(e *Encoder) {
	e.U32(o.seqid)
	other := make([]byte, 12)
	copy(other, "sutra4")
	binary.BigEndian.PutUint64(other[4:], o.id)
	e.OpaqueFixed(other)
}

// parseStateID reads a stateid4, returning seqid and open id (0 for
// the anonymous all-zero / all-ones stateids).
func parseStateID(d *Decoder) (seqid uint32, openID uint64, anonymous bool) {
	seqid = d.U32()
	other := d.OpaqueFixed(12)
	if d.Err() != nil {
		return seqid, 0, false
	}
	allZero, allOnes := true, true
	for _, b := range other {
		if b != 0 {
			allZero = false
		}
		if b != 0xff {
			allOnes = false
		}
	}
	if allZero || allOnes {
		return seqid, 0, true
	}
	return seqid, binary.BigEndian.Uint64(other[4:12]), false
}

// nfs4Proc dispatches NFS program version 4: NULL and COMPOUND.
func (srv *nfsServer) nfs4Proc(call *Call) ([]byte, bool) {
	switch call.Proc {
	case Proc4Null:
		return []byte{}, false
	case Proc4Compound:
		return srv.compound(call)
	}
	return nil, false
}

// compoundState is the per-COMPOUND current/saved filehandle state.
type compoundState struct {
	srv     *nfsServer
	call    *Call
	current *node
	saved   *node
	// 4.1 session state (nfs41.go), set by SEQUENCE.
	minor        uint32
	session      *v41Session
	seqSlot      uint32
	seqCacheThis bool
	seqDone      bool
}

func (srv *nfsServer) compound(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	tag := d.String()
	minor := d.U32()
	count := d.U32()
	if d.Err() != nil || count > 1024 {
		return nil, true
	}
	e := &Encoder{}
	if minor > 1 {
		e.U32(NFS4ErrMinorVersMismatch).String(tag).U32(0)
		return e.B, false
	}
	// The whole compound runs under fs.mu: operations are short and
	// this keeps current-FH/open-table state consistent. (A real
	// server would lock per-object; documented subset choice.)
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	// NFSv4.1: SEQUENCE must be first (except session-establishment
	// ops); a replayed SEQUENCE with a cached reply returns it
	// verbatim without re-executing (exactly-once semantics).
	if minor == 1 && count > 0 {
		save := d.off
		firstOp := d.U32()
		if d.Err() != nil {
			return nil, true
		}
		switch firstOp {
		case Op4Sequence:
			if cached, ok := srv.sequencePrecheck(d.Remaining()); ok {
				return cached, false
			}
		case Op4ExchangeID, Op4CreateSession, Op4DestroySession,
			Op4DestroyClientID:
			// Session establishment: no SEQUENCE required.
		default:
			e.U32(NFS4ErrConnNotBound).String(tag).U32(0)
			return e.B, false
		}
		d.off = save
	}
	cs := &compoundState{srv: srv, call: call, minor: minor}
	results := &Encoder{}
	var overall uint32
	var executed uint32
	for i := uint32(0); i < count; i++ {
		op := d.U32()
		if d.Err() != nil {
			return nil, true
		}
		if op == Op4Sequence && i != 0 {
			// SEQUENCE out of position: consume nothing further.
			results.U32(op).U32(NFS4ErrSequencePos)
			executed++
			overall = NFS4ErrSequencePos
			break
		}
		status := cs.execOp(op, d, results)
		executed++
		if status != NFS4OK {
			overall = status
			break // RFC 7530: stop at the first error
		}
	}
	e.U32(overall).String(tag).U32(executed)
	e.B = append(e.B, results.B...)
	if cs.session != nil && cs.seqCacheThis && cs.seqDone {
		if int(cs.seqSlot) < len(cs.session.slots) {
			cs.session.slots[cs.seqSlot].cached = append([]byte(nil), e.B...)
		}
	}
	return e.B, false
}

// execOp executes one operation, appending "opnum, status, result" to
// results and returning the status. Argument decode errors yield
// NFS4ERR_BADXDR (and stop the compound).
func (cs *compoundState) execOp(op uint32, d *Decoder, results *Encoder) uint32 {
	body := &Encoder{}
	status := cs.dispatchOp(op, d, body)
	if d.Err() != nil && status == NFS4OK {
		status = NFS4ErrBadXDR
		body = &Encoder{}
	}
	results.U32(op).U32(status)
	results.B = append(results.B, body.B...)
	return status
}

func (cs *compoundState) needCurrent() uint32 {
	if cs.current == nil {
		return NFS4ErrNoFileHandle
	}
	return NFS4OK
}

func (cs *compoundState) dispatchOp(op uint32, d *Decoder, out *Encoder) uint32 {
	srv := cs.srv
	switch op {
	case Op4PutRootFH, Op4PutPubFH:
		cs.current = srv.fs.nodes["/"]
		return NFS4OK
	case Op4PutFH:
		fh := d.OpaqueVar()
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		n, status := srv.fs.byHandleLocked(fh)
		if status != NFS3OK {
			if status == NFS3ErrStale {
				return NFS4ErrStale
			}
			return NFS4ErrBadHandle
		}
		cs.current = n
		return NFS4OK
	case Op4GetFH:
		if st := cs.needCurrent(); st != NFS4OK {
			return st
		}
		out.OpaqueVar(cs.current.handle())
		return NFS4OK
	case Op4SaveFH:
		if st := cs.needCurrent(); st != NFS4OK {
			return st
		}
		cs.saved = cs.current
		return NFS4OK
	case Op4RestoreFH:
		if cs.saved == nil {
			return NFS4ErrNoFileHandle
		}
		cs.current = cs.saved
		return NFS4OK
	case Op4Lookup:
		name := d.String()
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		return cs.lookup(name)
	case Op4LookupP:
		if st := cs.needCurrent(); st != NFS4OK {
			return st
		}
		parent := srv.fs.nodes[path.Dir(cs.current.path)]
		if parent == nil {
			return NFS4ErrNoEnt
		}
		cs.current = parent
		return NFS4OK
	case Op4GetAttr:
		bitmap := parseBitmap(d)
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		if st := cs.needCurrent(); st != NFS4OK {
			return st
		}
		encodeFattr4(out, cs.current, bitmap)
		return NFS4OK
	case Op4Access:
		want := d.U32()
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		if st := cs.needCurrent(); st != NFS4OK {
			return st
		}
		supported := uint32(Access4Read | Access4Lookup | Access4Modify |
			Access4Extend | Access4Delete | Access4Execute)
		granted := want & supported
		if srv.opts.ReadOnly {
			granted &^= Access4Modify | Access4Extend | Access4Delete
		}
		if !srv.opts.NoPermissionEnforcement {
			c := callerOf(cs.call)
			if !c.can(cs.current, permRead) {
				granted &^= Access4Read
			}
			if !c.can(cs.current, permWrite) {
				granted &^= Access4Modify | Access4Extend | Access4Delete
			}
			if !c.can(cs.current, permExecute) {
				granted &^= Access4Execute | Access4Lookup
			}
		}
		out.U32(supported).U32(granted)
		return NFS4OK
	case Op4Open:
		return cs.open(d, out)
	case Op4OpenConfirm:
		seqid, openID, anon := parseStateID(d)
		_ = d.U32() // open-owner seqid (not tracked; see limits)
		if d.Err() != nil || anon {
			return NFS4ErrBadStateID
		}
		o := srv.v4Opens[openID]
		if o == nil {
			return NFS4ErrBadStateID
		}
		if seqid != o.seqid {
			return NFS4ErrBadSeqID
		}
		o.seqid++
		o.stateid(out)
		return NFS4OK
	case Op4Close:
		return cs.closeOp(d, out)
	case Op4Read:
		return cs.read(d, out)
	case Op4Write:
		return cs.write(d, out)
	case Op4Create:
		return cs.create(d, out)
	case Op4Remove:
		name := d.String()
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		return cs.remove(name, out)
	case Op4SetClientID:
		return cs.setClientID(d, out)
	case Op4SetClientIDConfirm:
		clientID := d.U64()
		verifier := d.OpaqueFixed(8)
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		cl := srv.v4Clients[clientID]
		if cl == nil || string(cl.confirm[:]) != string(verifier) {
			return NFS4ErrStaleClientID
		}
		return NFS4OK
	case Op4ExchangeID:
		return cs.exchangeID(d, out)
	case Op4CreateSession:
		return cs.createSession(d, out)
	case Op4DestroySession:
		return cs.destroySession(d, out)
	case Op4DestroyClientID:
		return cs.destroyClientID(d, out)
	case Op4Sequence:
		st := cs.sequence(d, out)
		if st == NFS4OK {
			cs.seqDone = true
		}
		return st
	case Op4BindConnToSession:
		raw := d.OpaqueFixed(16)
		dir := d.U32()
		_ = d.Bool() // use_conn_in_rdma
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		var id [16]byte
		copy(id[:], raw)
		if _, ok := srv.v41Sessions[id]; !ok {
			return NFS4ErrBadSession
		}
		out.OpaqueFixed(id[:]).U32(dir).Bool(false)
		return NFS4OK
	case Op4BackchannelCtl:
		_ = d.U32() // cb_program
		n := d.U32()
		if n > 16 {
			return NFS4ErrBadXDR
		}
		for i := uint32(0); i < n; i++ {
			flavor := d.U32()
			if flavor == 1 { // AUTH_SYS cred
				_ = d.U32()
				_ = d.String()
				_ = d.U32()
				_ = d.U32()
				gn := d.U32()
				for j := uint32(0); j < gn && gn <= 64; j++ {
					_ = d.U32()
				}
			} else if flavor != 0 {
				return NFS4ErrNotSupp
			}
		}
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		return NFS4OK // acknowledged; no backchannel transport (nfs41.go limits)
	case Op4ReclaimComplete:
		_ = d.Bool() // one_fs
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		return NFS4OK
	case Op4DelegReturn:
		return cs.delegReturn(d, out)
	case Op4WantDelegation:
		return cs.wantDelegation(d, out)
	case Op4ReadDir:
		return cs.readDir4(d, out)
	case Op4TestStateID:
		return cs.testStateID(d, out)
	case Op4FreeStateID:
		return cs.freeStateID(d, out)
	case Op4Renew:
		clientID := d.U64()
		if d.Err() != nil {
			return NFS4ErrBadXDR
		}
		if srv.v4Clients[clientID] == nil {
			return NFS4ErrStaleClientID
		}
		return NFS4OK
	}
	return NFS4ErrOpIllegal
}

func (cs *compoundState) lookup(name string) uint32 {
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	dir := cs.current
	if !dir.isDir {
		return NFS4ErrNotDir
	}
	if !cs.srv.permOK(cs.call, dir, permExecute) {
		return NFS4ErrAcces
	}
	if !validName(name) || name == "." || name == ".." {
		return NFS4ErrBadName
	}
	target := cs.srv.fs.nodes[path.Join(dir.path, name)]
	if target == nil {
		return NFS4ErrNoEnt
	}
	cs.current = target
	return NFS4OK
}

// changeInfo writes a change_info4 (atomic=false, before=after=mtime).
func changeInfo(out *Encoder, dir *node) {
	var v uint64
	if dir != nil {
		v = uint64(dir.mtime.UnixNano())
	}
	out.Bool(false).U64(v).U64(v)
}

func (cs *compoundState) open(d *Decoder, out *Encoder) uint32 {
	srv := cs.srv
	_ = d.U32() // owner seqid (not tracked; see limits)
	shareAccess := d.U32()
	shareDeny := d.U32()
	clientID := d.U64()
	owner := d.OpaqueVar()
	openType := d.U32() // 0 = NO_CREATE, 1 = CREATE
	var createMode uint32
	var attrs fattr4Attrs
	if openType == 1 {
		createMode = d.U32()
		switch createMode {
		case 0, 1: // UNCHECKED / GUARDED: createattrs
			attrs = parseFattr4(d)
		case 2: // EXCLUSIVE: createverf
			d.OpaqueFixed(8)
		default:
			return NFS4ErrNotSupp
		}
	} else if openType != 0 {
		return NFS4ErrBadXDR
	}
	claimType := d.U32()
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	var claimDelegID uint64
	switch claimType {
	case 0, 2: // CLAIM_NULL, CLAIM_DELEGATE_PREV: name follows
	case 1: // CLAIM_DELEGATE_CUR: delegation stateid, then name
		_, id, ok := parseDelegStateID(d)
		if d.Err() != nil || !ok {
			return NFS4ErrBadStateID
		}
		claimDelegID = id
	default: // CLAIM_FH / CLAIM_DELEG_CUR_FH / PREV_FH: not in subset
		return NFS4ErrNotSupp
	}
	name := d.String()
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	dir := cs.current
	if !dir.isDir {
		return NFS4ErrNotDir
	}
	if !srv.permOK(cs.call, dir, permExecute) {
		return NFS4ErrAcces
	}
	if !validName(name) || name == "." || name == ".." {
		return NFS4ErrBadName
	}
	targetPath := path.Join(dir.path, name)
	target := srv.fs.nodes[targetPath]
	created := false
	if target == nil {
		if openType != 1 {
			return NFS4ErrNoEnt
		}
		if srv.opts.ReadOnly {
			return NFS4ErrROFS
		}
		if !srv.permOK(cs.call, dir, permWrite|permExecute) {
			return NFS4ErrAcces
		}
		target = srv.fs.newNodeLocked(targetPath, false, time.Now())
		c := callerOf(cs.call)
		target.uid, target.gid = c.uid, c.gid
		attrs.apply(target)
		if c.uid != 0 {
			target.uid, target.gid = c.uid, c.gid
		}
		dir.mtime = time.Now()
		created = true
	} else {
		if target.isDir {
			return NFS4ErrIsDir
		}
		if openType == 1 && createMode != 0 {
			return NFS4ErrExist // GUARDED/EXCLUSIVE on existing
		}
		if openType == 1 && createMode == 0 && attrs.size != nil {
			// UNCHECKED with size attr truncates (typical open(O_TRUNC)).
			if !srv.permOK(cs.call, target, permWrite) {
				return NFS4ErrAcces
			}
			attrs.apply(target)
		}
	}
	// Permission checks for the requested share access.
	if shareAccess&Open4ShareAccessRead != 0 && !srv.permOK(cs.call, target, permRead) {
		return NFS4ErrAcces
	}
	if shareAccess&Open4ShareAccessWrite != 0 {
		if srv.opts.ReadOnly {
			return NFS4ErrROFS
		}
		if !srv.permOK(cs.call, target, permWrite) {
			return NFS4ErrAcces
		}
	}
	ownerKey := fmt.Sprintf("%d\x00%s", clientID, owner)
	if claimType == 1 {
		dg := srv.v4Delegs[claimDelegID]
		if dg == nil || dg.nodeID != target.id {
			return NFS4ErrBadStateID
		}
	}
	// Recall conflicting delegations held by other owners (hook
	// delivery; does not wait for DELEGRETURN — see nfs41.go).
	srv.recallConflictingLocked(target.id, ownerKey, shareAccess)
	for _, o := range srv.v4Opens {
		if o.nodeID != target.id || o.owner == ownerKey {
			continue
		}
		if o.shareDeny&shareAccess != 0 || shareDeny&o.shareAccess != 0 {
			return NFS4ErrShareDenied
		}
	}
	srv.v4NextID++
	o := &v4Open{id: srv.v4NextID, nodeID: target.id, path: targetPath,
		owner: ownerKey, shareAccess: shareAccess, shareDeny: shareDeny, seqid: 1}
	srv.v4Opens[o.id] = o
	cs.current = target
	_ = created
	o.stateid(out)
	changeInfo(out, dir)
	out.U32(0)             // rflags: no OPEN_CONFIRM required
	encodeBitmap(out, nil) // attrset: empty (no attrs set reported)
	dg := srv.maybeGrantDelegation(target, targetPath, ownerKey, clientID,
		shareAccess, shareDeny)
	encodeDelegation(out, dg)
	return NFS4OK
}

func (cs *compoundState) closeOp(d *Decoder, out *Encoder) uint32 {
	_ = d.U32() // owner seqid
	seqid, openID, anon := parseStateID(d)
	if d.Err() != nil || anon {
		return NFS4ErrBadStateID
	}
	o := cs.srv.v4Opens[openID]
	if o == nil {
		return NFS4ErrBadStateID
	}
	if seqid != o.seqid {
		return NFS4ErrBadSeqID
	}
	delete(cs.srv.v4Opens, openID)
	o.seqid++
	o.stateid(out)
	return NFS4OK
}

// resolveState validates a READ/WRITE stateid against the current FH
// and required share access. Anonymous stateids skip the open check.
func (cs *compoundState) resolveState(seqid uint32, openID uint64, anon bool, wantAccess uint32) uint32 {
	if anon {
		return NFS4OK
	}
	o := cs.srv.v4Opens[openID]
	if o == nil {
		return NFS4ErrBadStateID
	}
	if cs.current == nil || o.nodeID != cs.current.id {
		return NFS4ErrBadStateID
	}
	if o.shareAccess&wantAccess == 0 {
		return NFS4ErrOpenMode
	}
	_ = seqid // seqid not enforced on READ/WRITE in this subset
	return NFS4OK
}

func (cs *compoundState) read(d *Decoder, out *Encoder) uint32 {
	seqid, openID, anon := parseStateID(d)
	offset := d.U64()
	count := d.U32()
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	if cs.current.isDir {
		return NFS4ErrIsDir
	}
	if st := cs.resolveState(seqid, openID, anon, Open4ShareAccessRead); st != NFS4OK {
		return st
	}
	if !cs.srv.permOK(cs.call, cs.current, permRead) {
		return NFS4ErrAcces
	}
	var data []byte
	eof := true
	if offset < uint64(len(cs.current.data)) {
		end := offset + uint64(count)
		if end > uint64(len(cs.current.data)) {
			end = uint64(len(cs.current.data))
		}
		data = cs.current.data[offset:end]
		eof = end == uint64(len(cs.current.data))
	}
	out.Bool(eof).OpaqueVar(data)
	return NFS4OK
}

func (cs *compoundState) write(d *Decoder, out *Encoder) uint32 {
	seqid, openID, anon := parseStateID(d)
	offset := d.U64()
	_ = d.U32() // stable_how: always FILE_SYNC4 (memory-only)
	data := d.OpaqueVar()
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	if cs.current.isDir {
		return NFS4ErrIsDir
	}
	if cs.srv.opts.ReadOnly {
		return NFS4ErrROFS
	}
	if st := cs.resolveState(seqid, openID, anon, Open4ShareAccessWrite); st != NFS4OK {
		return st
	}
	if !cs.srv.permOK(cs.call, cs.current, permWrite) {
		return NFS4ErrAcces
	}
	// A write recalls read delegations held by other owners.
	for _, dg := range cs.srv.v4Delegs {
		if dg.nodeID == cs.current.id {
			if o := cs.srv.v4Opens[openID]; anon || o == nil || dg.owner != o.owner {
				cs.srv.recallDelegLocked(dg)
			}
		}
	}
	if err := cs.srv.notify(cs.call, "file.write", cs.current.path, data); err != nil {
		return NFS4ErrPerm
	}
	end := offset + uint64(len(data))
	if end > uint64(len(cs.current.data)) {
		grown := make([]byte, end)
		copy(grown, cs.current.data)
		cs.current.data = grown
	}
	copy(cs.current.data[offset:], data)
	cs.current.mtime = time.Now()
	out.U32(uint32(len(data))).U32(2) // count, committed=FILE_SYNC4
	out.OpaqueFixed(cs.srv.verf[:])
	return NFS4OK
}

func (cs *compoundState) create(d *Decoder, out *Encoder) uint32 {
	srv := cs.srv
	objType := d.U32()
	switch objType {
	case NF4Lnk:
		_ = d.String() // linkdata, parsed then rejected below
	case 3, 4: // NF4BLK / NF4CHR specdata
		_ = d.U32()
		_ = d.U32()
	}
	name := d.String()
	attrs := parseFattr4(d)
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if objType != NF4Reg && objType != NF4Dir {
		return NFS4ErrNotSupp
	}
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	dir := cs.current
	if !dir.isDir {
		return NFS4ErrNotDir
	}
	if srv.opts.ReadOnly {
		return NFS4ErrROFS
	}
	if !srv.permOK(cs.call, dir, permWrite|permExecute) {
		return NFS4ErrAcces
	}
	if !validName(name) || name == "." || name == ".." {
		return NFS4ErrBadName
	}
	targetPath := path.Join(dir.path, name)
	if srv.fs.nodes[targetPath] != nil {
		return NFS4ErrExist
	}
	n := srv.fs.newNodeLocked(targetPath, objType == NF4Dir, time.Now())
	c := callerOf(cs.call)
	n.uid, n.gid = c.uid, c.gid
	attrs.apply(n)
	if c.uid != 0 {
		n.uid, n.gid = c.uid, c.gid
	}
	dir.mtime = time.Now()
	cs.current = n
	changeInfo(out, dir)
	encodeBitmap(out, nil) // attrset
	return NFS4OK
}

func (cs *compoundState) remove(name string, out *Encoder) uint32 {
	srv := cs.srv
	if st := cs.needCurrent(); st != NFS4OK {
		return st
	}
	dir := cs.current
	if !dir.isDir {
		return NFS4ErrNotDir
	}
	if srv.opts.ReadOnly {
		return NFS4ErrROFS
	}
	if !srv.permOK(cs.call, dir, permWrite|permExecute) {
		return NFS4ErrAcces
	}
	if !validName(name) || name == "." || name == ".." {
		return NFS4ErrBadName
	}
	targetPath := path.Join(dir.path, name)
	target := srv.fs.nodes[targetPath]
	if target == nil {
		return NFS4ErrNoEnt
	}
	if target.isDir && len(srv.fs.childrenLocked(targetPath)) > 0 {
		return NFS4ErrNotEmpty
	}
	if err := srv.notify(cs.call, "file.remove", targetPath, nil); err != nil {
		return NFS4ErrPerm
	}
	delete(srv.fs.nodes, targetPath)
	delete(srv.fs.byID, target.id)
	// Drop opens of the removed node; their stateids go stale.
	for id, o := range srv.v4Opens {
		if o.nodeID == target.id {
			delete(srv.v4Opens, id)
		}
	}
	for id, dg := range srv.v4Delegs {
		if dg.nodeID == target.id {
			srv.recallDelegLocked(dg)
			delete(srv.v4Delegs, id)
		}
	}
	dir.mtime = time.Now()
	changeInfo(out, dir)
	return NFS4OK
}

func (cs *compoundState) setClientID(d *Decoder, out *Encoder) uint32 {
	verifier := d.OpaqueFixed(8)
	name := d.String() // client id string (opaque, treated as string)
	_ = d.U32()        // callback program
	_ = d.String()     // callback netid
	_ = d.String()     // callback addr
	_ = d.U32()        // callback ident
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	srv := cs.srv
	srv.v4NextID++
	cl := &v4Client{id: srv.v4NextID, name: name}
	copy(cl.verifier[:], verifier)
	copy(cl.confirm[:], srv.verf[:])
	binary.BigEndian.PutUint64(cl.confirm[:], cl.id^0x5eed)
	srv.v4Clients[cl.id] = cl
	out.U64(cl.id).OpaqueFixed(cl.confirm[:])
	return NFS4OK
}

// --- bitmap4 / fattr4 ---

func parseBitmap(d *Decoder) []uint32 {
	n := d.U32()
	if d.Err() == nil && n > 16 {
		d.err = fmt.Errorf("bitmap too large")
		return nil
	}
	words := make([]uint32, n)
	for i := range words {
		words[i] = d.U32()
	}
	return words
}

func bitmapHas(words []uint32, attr uint32) bool {
	word := attr / 32
	if int(word) >= len(words) {
		return false
	}
	return words[word]&(1<<(attr%32)) != 0
}

func encodeBitmap(e *Encoder, attrs []uint32) {
	max := -1
	for _, a := range attrs {
		if int(a/32) > max {
			max = int(a / 32)
		}
	}
	words := make([]uint32, max+1)
	for _, a := range attrs {
		words[a/32] |= 1 << (a % 32)
	}
	e.U32(uint32(len(words)))
	for _, w := range words {
		e.U32(w)
	}
}

var supportedAttrs4 = []uint32{
	Attr4SupportedAttrs, Attr4Type, Attr4Change, Attr4Size, Attr4FSID,
	Attr4FileID, Attr4Mode, Attr4NumLinks, Attr4Owner, Attr4OwnerGroup,
	Attr4TimeAccess, Attr4TimeModify,
}

// encodeFattr4 writes fattr4 {bitmap, attrlist} for the requested
// attributes this subset supports; unsupported requested attributes
// are omitted from the returned bitmap.
func encodeFattr4(out *Encoder, n *node, requested []uint32) {
	var present []uint32
	vals := &Encoder{}
	for _, attr := range supportedAttrs4 {
		if !bitmapHas(requested, attr) {
			continue
		}
		present = append(present, attr)
		switch attr {
		case Attr4SupportedAttrs:
			encodeBitmap(vals, supportedAttrs4)
		case Attr4Type:
			if n.isDir {
				vals.U32(NF4Dir)
			} else {
				vals.U32(NF4Reg)
			}
		case Attr4Change:
			vals.U64(uint64(n.mtime.UnixNano()))
		case Attr4Size:
			vals.U64(uint64(len(n.data)))
		case Attr4FSID:
			vals.U64(0).U64(1) // major, minor
		case Attr4FileID:
			vals.U64(n.id)
		case Attr4Mode:
			vals.U32(n.mode)
		case Attr4NumLinks:
			vals.U32(1)
		case Attr4Owner:
			vals.String(strconv.FormatUint(uint64(n.uid), 10))
		case Attr4OwnerGroup:
			vals.String(strconv.FormatUint(uint64(n.gid), 10))
		case Attr4TimeAccess, Attr4TimeModify:
			vals.Hyper(n.mtime.Unix()).U32(0) // seconds, nseconds
		}
	}
	encodeBitmap(out, present)
	out.OpaqueVar(vals.B)
}

type fattr4Attrs struct {
	mode *uint32
	size *uint64
}

func (a fattr4Attrs) apply(n *node) {
	if a.mode != nil {
		n.mode = *a.mode & 0o7777
	}
	if a.size != nil && !n.isDir {
		if *a.size < uint64(len(n.data)) {
			n.data = n.data[:*a.size]
		} else if *a.size > uint64(len(n.data)) {
			grown := make([]byte, *a.size)
			copy(grown, n.data)
			n.data = grown
		}
	}
}

// parseFattr4 parses createattrs, extracting mode/size and skipping
// other known attributes. Unknown attributes set a decode error
// (compound stops with BADXDR) rather than desynchronizing.
func parseFattr4(d *Decoder) fattr4Attrs {
	var attrs fattr4Attrs
	bitmap := parseBitmap(d)
	raw := d.OpaqueVar()
	if d.Err() != nil {
		return attrs
	}
	vd := NewDecoder(raw)
	for attr := uint32(0); attr < 64; attr++ {
		if !bitmapHas(bitmap, attr) {
			continue
		}
		switch attr {
		case Attr4Mode:
			v := vd.U32()
			attrs.mode = &v
		case Attr4Size:
			v := vd.U64()
			attrs.size = &v
		case Attr4Owner, Attr4OwnerGroup:
			_ = vd.String()
		case Attr4TimeAccess, Attr4TimeModify:
			_ = vd.Hyper()
			_ = vd.U32()
		case Attr4Type, Attr4NumLinks:
			_ = vd.U32()
		default:
			d.err = fmt.Errorf("unsupported createattr %d", attr)
			return attrs
		}
		if vd.Err() != nil {
			d.err = vd.Err()
			return attrs
		}
	}
	return attrs
}
