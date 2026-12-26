package nfs

import (
	"encoding/binary"
	"path"
	"time"
)

// NFSv4.1 sessions + delegations + READDIR subset (RFC 8881):
// EXCHANGE_ID, CREATE_SESSION, SEQUENCE (slot table with replay
// cache), DESTROY_SESSION, DESTROY_CLIENTID, BIND_CONN_TO_SESSION,
// BACKCHANNEL_CTL (acknowledged only), RECLAIM_COMPLETE,
// TEST_STATEID, FREE_STATEID, WANT_DELEGATION, DELEGRETURN, and
// READDIR with cookie/verifier + requested attrs. Delegations are
// granted on OPEN when Options.EnableDelegations is set.
//
// Honest limits: no pNFS layouts, no backchannel transport (delegation
// recall is a hook, Options.OnDelegationRecall, and the conflicting
// operation does not wait for DELEGRETURN), no session lease expiry
// or connection binding enforcement beyond BIND_CONN_TO_SESSION
// acknowledgement, channel attributes are capped not honored for
// flow control, state protection is SP4_NONE only (SP4_MACH_CRED is
// parsed and answered as none — documented, not secure), and
// SEQUENCE replay caching stores the whole compound reply per slot
// (bounded by slot count, not response size).

// Additional NFSv4 operation numbers (RFC 8881 §15.1 / nfs_opnum4).
const (
	Op4DelegReturn       = 8
	Op4ReadDir           = 26
	Op4BackchannelCtl    = 40
	Op4BindConnToSession = 41
	Op4ExchangeID        = 42
	Op4CreateSession     = 43
	Op4DestroySession    = 44
	Op4FreeStateID       = 45
	Op4Sequence          = 53
	Op4TestStateID       = 55
	Op4WantDelegation    = 56
	Op4DestroyClientID   = 57
	Op4ReclaimComplete   = 58
)

// Additional nfsstat4 values (RFC 8881).
const (
	NFS4ErrBadCookie          = 10003
	NFS4ErrBadSession         = 10052
	NFS4ErrBadSlot            = 10053
	NFS4ErrConnNotBound       = 10054
	NFS4ErrDelegAlreadyWanted = 10055
	NFS4ErrSeqMisordered      = 10063
	NFS4ErrSequencePos        = 10064
	NFS4ErrSeqFalseRetry      = 10065
	NFS4ErrBadHighSlot        = 10066
	NFS4ErrDeadSession        = 10067
	NFS4ErrSeqRetryUncached   = 10070
)

// Delegation types (open_delegation_type4).
const (
	DelegNone  = 0
	DelegRead  = 1
	DelegWrite = 2
)

// EXCHANGE_ID flags (subset).
const (
	ExchgIDFlagUseNonPNFS   = 0x00010000
	ExchgIDFlagConfirmedR   = 0x80000000
	ExchgIDFlagBindPrincSID = 0x00000100
)

type channelAttrs struct {
	headerPadSize  uint32
	maxRequestSize uint32
	maxRespSize    uint32
	maxRespCached  uint32
	maxOperations  uint32
	maxRequests    uint32
}

func parseChannelAttrs(d *Decoder) channelAttrs {
	a := channelAttrs{
		headerPadSize:  d.U32(),
		maxRequestSize: d.U32(),
		maxRespSize:    d.U32(),
		maxRespCached:  d.U32(),
		maxOperations:  d.U32(),
		maxRequests:    d.U32(),
	}
	n := d.U32() // rdma_ird array
	if n > 16 {
		d.err = errBadXDR()
		return a
	}
	for i := uint32(0); i < n; i++ {
		_ = d.U32()
	}
	return a
}

func (a channelAttrs) encode(e *Encoder) {
	e.U32(a.headerPadSize).U32(a.maxRequestSize).U32(a.maxRespSize).
		U32(a.maxRespCached).U32(a.maxOperations).U32(a.maxRequests)
	e.U32(0) // no RDMA IRD
}

// negotiate caps client channel attributes to subset limits.
func (a channelAttrs) negotiate() channelAttrs {
	cap32 := func(v, max, def uint32) uint32 {
		if v == 0 || v > max {
			if def != 0 {
				return def
			}
			return max
		}
		return v
	}
	a.maxRequestSize = cap32(a.maxRequestSize, 1<<20, 1<<20)
	a.maxRespSize = cap32(a.maxRespSize, 1<<20, 1<<20)
	a.maxRespCached = cap32(a.maxRespCached, 1<<20, 1<<20)
	a.maxOperations = cap32(a.maxOperations, 64, 64)
	a.maxRequests = cap32(a.maxRequests, 64, 16)
	return a
}

type v41Client struct {
	id        uint64
	ownerID   string
	verifier  [8]byte
	seq       uint32
	confirmed bool
}

type v41Slot struct {
	seq    uint32
	seen   bool
	cached []byte // full compound reply for replay, if cachethis
}

type v41Session struct {
	id         [16]byte
	clientID   uint64
	slots      []*v41Slot
	highest    uint32
	fore, back channelAttrs
	cbProgram  uint32
}

type v4Delegation struct {
	id       uint64
	nodeID   uint64
	path     string
	owner    string // open-owner key (clientid + owner bytes)
	clientID uint64
	typ      uint32 // DelegRead / DelegWrite
	seqid    uint32
	recalled bool
}

func (dg *v4Delegation) stateid(e *Encoder) {
	e.U32(dg.seqid)
	other := make([]byte, 12)
	copy(other, "sutD")
	binary.BigEndian.PutUint64(other[4:], dg.id)
	e.OpaqueFixed(other)
}

// parseDelegStateID reads a stateid and reports the delegation id
// if it carries the delegation prefix.
func parseDelegStateID(d *Decoder) (seqid uint32, delegID uint64, ok bool) {
	seqid = d.U32()
	other := d.OpaqueFixed(12)
	if d.Err() != nil || string(other[:4]) != "sutD" {
		return seqid, 0, false
	}
	return seqid, binary.BigEndian.Uint64(other[4:12]), true
}

func errBadXDR() error { return &xdrError{} }

type xdrError struct{}

func (*xdrError) Error() string { return "nfs: bad xdr" }

// --- EXCHANGE_ID / CREATE_SESSION / DESTROY_* ---

func (cs *compoundState) exchangeID(d *Decoder, out *Encoder) uint32 {
	srv := cs.srv
	verifier := d.OpaqueFixed(8)
	ownerID := d.OpaqueVar()
	_ = d.U32() // flags
	how := d.U32()
	switch how {
	case 0: // SP4_NONE
	case 1: // SP4_MACH_CRED: mach ops bitmap
		_ = parseBitmap(d)
	case 2: // SP4_SSV: not supported in subset
		return NFS4ErrNotSupp
	default:
		return NFS4ErrBadXDR
	}
	implCount := d.U32()
	if implCount > 16 {
		return NFS4ErrBadXDR
	}
	for i := uint32(0); i < implCount; i++ {
		_ = d.String() // domain
		_ = d.String() // name
		_ = d.Hyper()  // date seconds
		_ = d.U32()    // date nseconds
	}
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if srv.v41Clients == nil {
		srv.v41Clients = map[uint64]*v41Client{}
	}
	var cl *v41Client
	for _, c := range srv.v41Clients {
		if c.ownerID == string(ownerID) {
			cl = c
			break
		}
	}
	if cl == nil {
		srv.v4NextID++
		cl = &v41Client{id: srv.v4NextID, ownerID: string(ownerID), seq: 1}
		copy(cl.verifier[:], verifier)
		srv.v41Clients[cl.id] = cl
	} else {
		// Same owner: new incarnation if verifier changed.
		if string(cl.verifier[:]) != string(verifier) {
			copy(cl.verifier[:], verifier)
			cl.confirmed = false
			// Drop sessions of the old incarnation.
			for id, sess := range srv.v41Sessions {
				if sess.clientID == cl.id {
					delete(srv.v41Sessions, id)
				}
			}
		}
		cl.seq++
	}
	flags := uint32(ExchgIDFlagUseNonPNFS)
	if cl.confirmed {
		flags |= ExchgIDFlagConfirmedR
	}
	out.U64(cl.id).U32(cl.seq).U32(flags)
	out.U32(0) // state_protect: SP4_NONE (see limits)
	// server_owner4: minor_id + major_id
	out.U64(0).OpaqueVar([]byte("sutra-nfs"))
	// server_scope
	out.OpaqueVar([]byte("sutra"))
	// server_impl_id array: one entry
	out.U32(1).String("sutra").String("sutra-nfs")
	out.Hyper(time.Now().Unix()).U32(0)
	return NFS4OK
}

func (cs *compoundState) createSession(d *Decoder, out *Encoder) uint32 {
	srv := cs.srv
	clientID := d.U64()
	seq := d.U32()
	flags := d.U32()
	fore := parseChannelAttrs(d)
	back := parseChannelAttrs(d)
	cbProgram := d.U32()
	secCount := d.U32()
	if secCount > 16 {
		return NFS4ErrBadXDR
	}
	for i := uint32(0); i < secCount; i++ {
		flavor := d.U32()
		switch flavor {
		case 0: // AUTH_NONE
		case 1: // AUTH_SYS: stamp, machinename, uid, gid, gids
			_ = d.U32()
			_ = d.String()
			_ = d.U32()
			_ = d.U32()
			n := d.U32()
			if n > 64 {
				return NFS4ErrBadXDR
			}
			for j := uint32(0); j < n; j++ {
				_ = d.U32()
			}
		default:
			return NFS4ErrNotSupp // RPCSEC_GSS etc. not in subset
		}
	}
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	cl := srv.v41Clients[clientID]
	if cl == nil {
		return NFS4ErrStaleClientID
	}
	if seq != cl.seq {
		return NFS4ErrBadSeqID
	}
	cl.seq++
	cl.confirmed = true
	if srv.v41Sessions == nil {
		srv.v41Sessions = map[[16]byte]*v41Session{}
	}
	fore = fore.negotiate()
	back = back.negotiate()
	srv.v4NextID++
	var id [16]byte
	copy(id[0:8], srv.verf[:])
	binary.BigEndian.PutUint64(id[8:16], srv.v4NextID^0x5e5510)
	sess := &v41Session{id: id, clientID: clientID, fore: fore, back: back,
		cbProgram: cbProgram, slots: make([]*v41Slot, fore.maxRequests)}
	for i := range sess.slots {
		sess.slots[i] = &v41Slot{}
	}
	srv.v41Sessions[id] = sess
	out.OpaqueFixed(id[:]).U32(seq).U32(flags & 0x3) // persist/conn flags echoed subset
	fore.encode(out)
	back.encode(out)
	return NFS4OK
}

func (cs *compoundState) destroySession(d *Decoder, out *Encoder) uint32 {
	raw := d.OpaqueFixed(16)
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	var id [16]byte
	copy(id[:], raw)
	if _, ok := cs.srv.v41Sessions[id]; !ok {
		return NFS4ErrBadSession
	}
	delete(cs.srv.v41Sessions, id)
	return NFS4OK
}

func (cs *compoundState) destroyClientID(d *Decoder, out *Encoder) uint32 {
	clientID := d.U64()
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	if _, ok := cs.srv.v41Clients[clientID]; !ok {
		return NFS4ErrStaleClientID
	}
	for _, sess := range cs.srv.v41Sessions {
		if sess.clientID == clientID {
			return NFS4ErrClientIDBusy
		}
	}
	delete(cs.srv.v41Clients, clientID)
	return NFS4OK
}

// NFS4ErrClientIDBusy is NFS4ERR_CLIENTID_BUSY.
const NFS4ErrClientIDBusy = 10018

// --- SEQUENCE ---

type sequenceArgs struct {
	sessionID [16]byte
	seqID     uint32
	slotID    uint32
	highest   uint32
	cacheThis bool
}

func parseSequenceArgs(d *Decoder) sequenceArgs {
	var a sequenceArgs
	raw := d.OpaqueFixed(16)
	copy(a.sessionID[:], raw)
	a.seqID = d.U32()
	a.slotID = d.U32()
	a.highest = d.U32()
	a.cacheThis = d.Bool()
	return a
}

// sequencePrecheck reports a cached replay reply for a SEQUENCE-first
// compound, if this exact (session, slot, seqid) was already executed
// with cachethis. Caller holds fs.mu.
func (srv *nfsServer) sequencePrecheck(args []byte) ([]byte, bool) {
	d := NewDecoder(args)
	a := parseSequenceArgs(d)
	if d.Err() != nil {
		return nil, false
	}
	sess := srv.v41Sessions[a.sessionID]
	if sess == nil || int(a.slotID) >= len(sess.slots) {
		return nil, false
	}
	slot := sess.slots[a.slotID]
	if slot.seen && slot.seq == a.seqID && slot.cached != nil {
		return append([]byte(nil), slot.cached...), true
	}
	return nil, false
}

func (cs *compoundState) sequence(d *Decoder, out *Encoder) uint32 {
	a := parseSequenceArgs(d)
	if d.Err() != nil {
		return NFS4ErrBadXDR
	}
	sess := cs.srv.v41Sessions[a.sessionID]
	if sess == nil {
		return NFS4ErrBadSession
	}
	if int(a.slotID) >= len(sess.slots) || a.highest >= uint32(len(sess.slots)) {
		if a.highest >= uint32(len(sess.slots)) && int(a.slotID) < len(sess.slots) {
			return NFS4ErrBadHighSlot
		}
		return NFS4ErrBadSlot
	}
	slot := sess.slots[a.slotID]
	if slot.seen {
		switch {
		case a.seqID == slot.seq:
			// Replay without a cached reply (cachethis was false,
			// or precheck would have returned it).
			return NFS4ErrSeqFalseRetry
		case a.seqID != slot.seq+1:
			return NFS4ErrSeqMisordered
		}
	}
	slot.seq = a.seqID
	slot.seen = true
	slot.cached = nil
	if a.highest > sess.highest {
		sess.highest = a.highest
	}
	cs.session = sess
	cs.seqSlot = a.slotID
	cs.seqCacheThis = a.cacheThis
	out.OpaqueFixed(sess.id[:]).U32(a.seqID).U32(a.slotID).
		U32(sess.highest).U32(uint32(len(sess.slots) - 1)).
		U32(0) // status_flags: no CB path down etc. in subset
	return NFS4OK
}

// --- delegations ---

// recallDelegLocked marks a delegation recalled and fires the hook.
// Caller holds fs.mu (hook must not block).
func (srv *nfsServer) recallDelegLocked(dg *v4Delegation) {
	if dg.recalled {
		return
	}
	dg.recalled = true
	if srv.opts.OnDelegationRecall != nil {
		srv.opts.OnDelegationRecall(dg.path, dg.typ)
	}
}

// recallConflictingLocked recalls delegations on nodeID held by
// owners other than ownerKey that conflict with a new open of
// shareAccess (write deleg conflicts with any open; read deleg
// conflicts with a write open).
func (srv *nfsServer) recallConflictingLocked(nodeID uint64, ownerKey string, shareAccess uint32) {
	for _, dg := range srv.v4Delegs {
		if dg.nodeID != nodeID || dg.owner == ownerKey {
			continue
		}
		if dg.typ == DelegWrite || shareAccess&Open4ShareAccessWrite != 0 {
			srv.recallDelegLocked(dg)
		}
	}
}

// maybeGrantDelegation decides and records a delegation for a fresh
// open, returning it or nil. Caller holds fs.mu.
func (srv *nfsServer) maybeGrantDelegation(target *node, targetPath, ownerKey string, clientID uint64, shareAccess, shareDeny uint32) *v4Delegation {
	if !srv.opts.EnableDelegations {
		return nil
	}
	if srv.v4Delegs == nil {
		srv.v4Delegs = map[uint64]*v4Delegation{}
	}
	// Existing delegation for same owner+file: reuse (upgrade read
	// -> write only if now exclusive, handled by fresh grant below
	// after dropping the old one).
	for _, dg := range srv.v4Delegs {
		if dg.nodeID == target.id && dg.owner == ownerKey && !dg.recalled {
			if dg.typ == DelegWrite || shareAccess&Open4ShareAccessWrite == 0 {
				return dg
			}
			delete(srv.v4Delegs, dg.id)
			break
		}
	}
	otherOpen, otherWriteOpen := false, false
	for _, o := range srv.v4Opens {
		if o.nodeID == target.id && o.owner != ownerKey {
			otherOpen = true
			if o.shareAccess&Open4ShareAccessWrite != 0 {
				otherWriteOpen = true
			}
		}
	}
	otherDeleg := false
	for _, dg := range srv.v4Delegs {
		if dg.nodeID == target.id && dg.owner != ownerKey && !dg.recalled {
			otherDeleg = true
		}
	}
	var typ uint32
	switch {
	case shareAccess&Open4ShareAccessWrite != 0:
		// Write delegation only when exclusive and uncontended.
		if shareDeny == Open4ShareDenyBoth && !otherOpen && !otherDeleg {
			typ = DelegWrite
		}
	case shareAccess&Open4ShareAccessRead != 0:
		if !otherWriteOpen && !otherDeleg {
			typ = DelegRead
		}
	}
	if typ == DelegNone {
		return nil
	}
	srv.v4NextID++
	dg := &v4Delegation{id: srv.v4NextID, nodeID: target.id, path: targetPath,
		owner: ownerKey, clientID: clientID, typ: typ, seqid: 1}
	srv.v4Delegs[dg.id] = dg
	return dg
}

// encodeDelegation writes the open_delegation4 union.
func encodeDelegation(out *Encoder, dg *v4Delegation) {
	if dg == nil {
		out.U32(DelegNone)
		return
	}
	out.U32(dg.typ)
	dg.stateid(out)
	out.Bool(dg.recalled) // recall flag
	if dg.typ == DelegWrite {
		// space_limit: limitby=FILESIZE(1), filesize = huge
		out.U32(1).U64(1 << 62)
	}
	// permissions nfsace4: type=allow(0), flag=0, mask=all, who="EVERYONE@"
	out.U32(0).U32(0).U32(0x001f01ff).String("EVERYONE@")
}

func (cs *compoundState) delegReturn(d *Decoder, out *Encoder) uint32 {
	_, delegID, ok := parseDelegStateID(d)
	if d.Err() != nil || !ok {
		return NFS4ErrBadStateID
	}
	if _, exists := cs.srv.v4Delegs[delegID]; !exists {
		return NFS4ErrBadStateID
	}
	delete(cs.srv.v4Delegs, delegID)
	return NFS4OK
}

func (cs *compoundState) wantDelegation(d *Decoder, out *Encoder) uint32 {
	want := d.U32() // 0 none, 1 read, 2 write, 3 any
	claimType := d.U32()
	var name string
	switch claimType {
	case 0, 2: // CLAIM_NULL / CLAIM_DELEGATE_PREV: name
		name = d.String()
	case 1: // CLAIM_DELEGATE_CUR: stateid + name
		_, _, _ = parseDelegStateID(d)
		name = d.String()
	default:
		return NFS4ErrNotSupp
	}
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
	targetPath := path.Join(dir.path, name)
	target := cs.srv.fs.nodes[targetPath]
	if target == nil {
		return NFS4ErrNoEnt
	}
	if want == 0 || !cs.srv.opts.EnableDelegations {
		encodeDelegation(out, nil)
		return NFS4OK
	}
	access := uint32(Open4ShareAccessRead)
	deny := uint32(Open4ShareDenyNone)
	if want == DelegWrite {
		access = Open4ShareAccessBoth
		deny = Open4ShareDenyBoth
	}
	ownerKey := "want-delegation"
	if cs.session != nil {
		ownerKey = "session-client"
	}
	dg := cs.srv.maybeGrantDelegation(target, targetPath, ownerKey, 0, access, deny)
	if dg != nil && want == DelegRead && dg.typ != DelegRead {
		encodeDelegation(out, nil)
		return NFS4OK
	}
	encodeDelegation(out, dg)
	return NFS4OK
}

// --- READDIR (v4) ---

func (cs *compoundState) readDir4(d *Decoder, out *Encoder) uint32 {
	cookie := d.U64()
	verf := d.OpaqueFixed(8)
	dircount := d.U32()
	maxcount := d.U32()
	bitmap := parseBitmap(d)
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
	if !cs.srv.permOK(cs.call, dir, permRead|permExecute) {
		return NFS4ErrAcces
	}
	if cookie != 0 && string(verf) != string(cs.srv.verf[:]) {
		return NFS4ErrBadCookie
	}
	children := cs.srv.fs.childrenLocked(dir.path)
	start := int(cookie)
	if start < 0 || start > len(children) {
		return NFS4ErrBadCookie
	}
	// Entries are built first so dircount/maxcount can bound them;
	// at least one entry is always returned if any remain (subset
	// choice so tiny maxcount cannot livelock a client).
	type entry struct {
		cookie uint64
		name   string
		attrs  []byte
	}
	var entries []entry
	size := 0
	for i := start; i < len(children); i++ {
		child := children[i]
		name := path.Base(child.path)
		attrEnc := &Encoder{}
		encodeFattr4(attrEnc, child, bitmap)
		est := 8 + 4 + len(name) + len(attrEnc.B) + 4
		if len(entries) > 0 && (uint32(size+est) > maxcount && maxcount > 0 ||
			uint32(size+est) > dircount && dircount > 0) {
			break
		}
		entries = append(entries, entry{cookie: uint64(i + 1), name: name, attrs: attrEnc.B})
		size += est
	}
	out.OpaqueFixed(cs.srv.verf[:])
	for _, e := range entries {
		out.Bool(true).U64(e.cookie).String(e.name)
		out.B = append(out.B, e.attrs...)
	}
	out.Bool(false) // end of entry list
	out.Bool(start+len(entries) >= len(children))
	return NFS4OK
}

// --- misc 4.1 ops ---

func (cs *compoundState) testStateID(d *Decoder, out *Encoder) uint32 {
	count := d.U32()
	if count > 64 {
		return NFS4ErrBadXDR
	}
	statuses := make([]uint32, 0, count)
	for i := uint32(0); i < count; i++ {
		seqid, openID, anon := parseStateID(d)
		_ = seqid
		switch {
		case d.Err() != nil:
			return NFS4ErrBadXDR
		case anon:
			statuses = append(statuses, NFS4ErrBadStateID)
		case cs.srv.v4Opens[openID] != nil:
			statuses = append(statuses, NFS4OK)
		case cs.srv.v4Delegs[openID] != nil:
			statuses = append(statuses, NFS4OK)
		default:
			statuses = append(statuses, NFS4ErrBadStateID)
		}
	}
	out.U32(uint32(len(statuses)))
	for _, s := range statuses {
		out.U32(s)
	}
	return NFS4OK
}

func (cs *compoundState) freeStateID(d *Decoder, out *Encoder) uint32 {
	_, openID, anon := parseStateID(d)
	if d.Err() != nil || anon {
		return NFS4ErrBadStateID
	}
	if _, ok := cs.srv.v4Opens[openID]; ok {
		delete(cs.srv.v4Opens, openID)
		return NFS4OK
	}
	if _, ok := cs.srv.v4Delegs[openID]; ok {
		delete(cs.srv.v4Delegs, openID)
		return NFS4OK
	}
	return NFS4ErrBadStateID
}
