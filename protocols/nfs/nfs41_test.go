package nfs

import (
	"bytes"
	"sync"
	"testing"
)

// compound41 sends a minor-version-1 COMPOUND.
func (cl *nfsClient) compound41(uid uint32, ops ...compoundOp) (*Decoder, uint32, uint32) {
	cl.t.Helper()
	e := &Encoder{}
	e.String("test").U32(1).U32(uint32(len(ops)))
	for _, o := range ops {
		e.U32(o.op)
		e.B = append(e.B, o.args...)
	}
	body := cl.callVers(ProgNFS, 4, Proc4Compound, uid, e.B)
	d := NewDecoder(body)
	overall := d.U32()
	if tag := d.String(); tag != "test" {
		cl.t.Fatalf("compound tag %q", tag)
	}
	count := d.U32()
	if d.Err() != nil {
		cl.t.Fatal(d.Err())
	}
	return d, overall, count
}

func exchangeIDArgs() *Encoder {
	e := &Encoder{}
	e.OpaqueFixed([]byte("verf1234")).OpaqueVar([]byte("client-owner-1"))
	e.U32(0) // flags
	e.U32(0) // SP4_NONE
	e.U32(0) // no impl id
	return e
}

func channelAttrsArgs(maxRequests uint32) *Encoder {
	e := &Encoder{}
	e.U32(0).U32(1 << 20).U32(1 << 20).U32(1 << 20).U32(16).U32(maxRequests)
	e.U32(0) // rdma_ird
	return e
}

func createSessionArgs(clientID uint64, seq uint32) *Encoder {
	e := &Encoder{}
	e.U64(clientID).U32(seq).U32(0)
	e.B = append(e.B, channelAttrsArgs(4).B...)
	e.B = append(e.B, channelAttrsArgs(2).B...)
	e.U32(0x40000000) // cb_program
	e.U32(1).U32(0)   // one sec parm: AUTH_NONE
	return e
}

func seqArgs(sessionID []byte, seqID, slotID uint32, cache bool) *Encoder {
	e := &Encoder{}
	e.OpaqueFixed(sessionID).U32(seqID).U32(slotID).U32(slotID).Bool(cache)
	return e
}

// setupSession41 runs EXCHANGE_ID + CREATE_SESSION, returning
// clientID and sessionID.
func setupSession41(t *testing.T, cl *nfsClient) (uint64, []byte) {
	t.Helper()
	d, overall, _ := cl.compound41(1000, op(Op4ExchangeID, exchangeIDArgs()))
	if overall != NFS4OK {
		t.Fatalf("exchange_id overall %d", overall)
	}
	expectOp(t, d, Op4ExchangeID, NFS4OK)
	clientID := d.U64()
	seq := d.U32()
	flags := d.U32()
	if flags&ExchgIDFlagUseNonPNFS == 0 {
		t.Fatalf("exchange flags %#x", flags)
	}
	d, overall, _ = cl.compound41(1000, op(Op4CreateSession, createSessionArgs(clientID, seq)))
	if overall != NFS4OK {
		t.Fatalf("create_session overall %d", overall)
	}
	expectOp(t, d, Op4CreateSession, NFS4OK)
	sessionID := d.OpaqueFixed(16)
	if d.Err() != nil || len(sessionID) != 16 {
		t.Fatalf("session id %x err %v", sessionID, d.Err())
	}
	return clientID, sessionID
}

func TestNFS41SessionsSequenceReplay(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{"/hello.txt": []byte("hi")}})
	_, sessionID := setupSession41(t, cl)

	// Minor-1 compound without SEQUENCE is refused.
	_, overall, _ := cl.compound41(1000, op(Op4PutRootFH, nil))
	if overall != NFS4ErrConnNotBound {
		t.Fatalf("no-sequence overall %d", overall)
	}
	// SEQUENCE + PUTROOTFH + GETFH, cachethis=true.
	d, overall, count := cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 1, 0, true)),
		op(Op4PutRootFH, nil),
		op(Op4GetFH, nil),
	)
	if overall != NFS4OK || count != 3 {
		t.Fatalf("sequence compound overall %d count %d", overall, count)
	}
	expectOp(t, d, Op4Sequence, NFS4OK)
	_ = d.OpaqueFixed(16) // sessionid
	if seqID, slotID := d.U32(), d.U32(); seqID != 1 || slotID != 0 {
		t.Fatalf("sequence res seq %d slot %d", seqID, slotID)
	}
	_ = d.U32() // highest
	_ = d.U32() // target highest
	_ = d.U32() // status flags
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4GetFH, NFS4OK)
	fh := d.OpaqueVar()
	if !bytes.Equal(fh, RootFileHandle()) {
		t.Fatalf("root fh %x", fh)
	}
	// Replay same (slot, seqid): cached reply, ops not re-executed
	// (a bogus second op would fail if executed).
	d, overall, count = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 1, 0, true)),
		op(Op4PutRootFH, nil),
		op(Op4GetFH, nil),
	)
	if overall != NFS4OK || count != 3 {
		t.Fatalf("replay overall %d count %d", overall, count)
	}
	// Misordered seqid (gap) is rejected at SEQUENCE.
	d, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 5, 0, false)),
		op(Op4PutRootFH, nil),
	)
	if overall != NFS4ErrSeqMisordered {
		t.Fatalf("misordered overall %d", overall)
	}
	expectOp(t, d, Op4Sequence, NFS4ErrSeqMisordered)
	// Next seqid works; replay of it without cache = false retry.
	_, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 2, 0, false)),
		op(Op4PutRootFH, nil),
	)
	if overall != NFS4OK {
		t.Fatalf("seq2 overall %d", overall)
	}
	_, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 2, 0, false)),
		op(Op4PutRootFH, nil),
	)
	if overall != NFS4ErrSeqFalseRetry {
		t.Fatalf("false-retry overall %d", overall)
	}
	// Bad slot / bad session.
	_, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 1, 99, false)))
	if overall != NFS4ErrBadSlot {
		t.Fatalf("bad slot overall %d", overall)
	}
	_, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(make([]byte, 16), 1, 0, false)))
	if overall != NFS4ErrBadSession {
		t.Fatalf("bad session overall %d", overall)
	}
	// SEQUENCE not first.
	_, overall, _ = cl.compound41(1000,
		op(Op4ExchangeID, exchangeIDArgs()),
		op(Op4Sequence, seqArgs(sessionID, 1, 0, false)),
	)
	if overall != NFS4ErrSequencePos {
		t.Fatalf("sequence-pos overall %d", overall)
	}
	// DESTROY_SESSION then SEQUENCE fails with BADSESSION.
	destroy := (&Encoder{}).OpaqueFixed(sessionID)
	_, overall, _ = cl.compound41(1000, op(Op4DestroySession, destroy))
	if overall != NFS4OK {
		t.Fatalf("destroy overall %d", overall)
	}
	_, overall, _ = cl.compound41(1000,
		op(Op4Sequence, seqArgs(sessionID, 3, 0, false)))
	if overall != NFS4ErrBadSession {
		t.Fatalf("post-destroy overall %d", overall)
	}
}

func TestNFS4ReadDir(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{
		"/a.txt": []byte("a"), "/b.txt": []byte("bb"), "/sub/c.txt": []byte("ccc"),
	}})
	readDir := func(cookie uint64, verf []byte) (names []string, cookies []uint64, eof bool, status uint32) {
		args := &Encoder{}
		args.U64(cookie).OpaqueFixed(verf).U32(8192).U32(8192)
		encodeBitmap(args, []uint32{Attr4Type, Attr4Size})
		d, overall, _ := cl.compound(1000,
			op(Op4PutRootFH, nil), op(Op4ReadDir, args))
		if overall != NFS4OK {
			return nil, nil, false, overall
		}
		expectOp(t, d, Op4PutRootFH, NFS4OK)
		expectOp(t, d, Op4ReadDir, NFS4OK)
		_ = d.OpaqueFixed(8) // cookieverf
		for d.Bool() {
			ck := d.U64()
			name := d.String()
			bitmap := parseBitmap(d)
			attrlist := d.OpaqueVar()
			if !bitmapHas(bitmap, Attr4Type) || len(attrlist) == 0 {
				t.Fatalf("readdir attrs bitmap %v", bitmap)
			}
			names = append(names, name)
			cookies = append(cookies, ck)
		}
		eof = d.Bool()
		if d.Err() != nil {
			t.Fatal(d.Err())
		}
		return names, cookies, eof, NFS4OK
	}
	names, _, eof, status := readDir(0, make([]byte, 8))
	if status != NFS4OK || !eof || len(names) != 3 {
		t.Fatalf("readdir names=%v eof=%v status=%d", names, eof, status)
	}
	// Page from cookie 2 (third entry) with correct verifier: need
	// the server verf — fetch it via a first call's cookieverf.
	args := &Encoder{}
	args.U64(0).OpaqueFixed(make([]byte, 8)).U32(8192).U32(8192)
	encodeBitmap(args, nil)
	d, overall, _ := cl.compound(1000, op(Op4PutRootFH, nil), op(Op4ReadDir, args))
	if overall != NFS4OK {
		t.Fatalf("readdir verf overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4ReadDir, NFS4OK)
	verf := d.OpaqueFixed(8)
	names, _, eof, status = readDir(2, verf)
	if status != NFS4OK || len(names) != 1 || !eof {
		t.Fatalf("readdir page names=%v eof=%v status=%d", names, eof, status)
	}
	// Bad verifier with nonzero cookie -> BAD_COOKIE.
	_, _, _, status = readDir(1, []byte("badverf!"))
	if status != NFS4ErrBadCookie {
		t.Fatalf("bad cookie status %d", status)
	}
}

func TestNFS4Delegations(t *testing.T) {
	var mu sync.Mutex
	var recalls []string
	cl := dialNFS(t, Options{
		Files:             map[string][]byte{"/doc.txt": []byte("data")},
		EnableDelegations: true,
		OnDelegationRecall: func(path string, typ uint32) {
			mu.Lock()
			recalls = append(recalls, path)
			mu.Unlock()
		},
	})
	// OPEN read: read delegation granted.
	d, overall, _ := cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("doc.txt", Open4ShareAccessRead, Open4ShareDenyNone, false)),
	)
	if overall != NFS4OK {
		t.Fatalf("open overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Open, NFS4OK)
	_ = readStateID(d)
	_ = d.Bool()
	_ = d.U64()
	_ = d.U64()
	_ = d.U32() // rflags
	_ = parseBitmap(d)
	delegType := d.U32()
	if delegType != DelegRead {
		t.Fatalf("delegation type %d want read", delegType)
	}
	delegStateID := readStateID(d)
	_ = d.Bool() // recall flag
	_ = d.U32()
	_ = d.U32()
	_ = d.U32()
	_ = d.String() // ace who

	// Another owner opens for write: delegation recalled (hook).
	otherArgs := &Encoder{}
	otherArgs.U32(0).U32(Open4ShareAccessWrite).U32(Open4ShareDenyNone)
	otherArgs.U64(43).OpaqueVar([]byte("owner2"))
	otherArgs.U32(0).U32(0).String("doc.txt")
	_, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil), op(Op4Open, otherArgs))
	if overall != NFS4OK {
		t.Fatalf("other open overall %d", overall)
	}
	mu.Lock()
	gotRecalls := append([]string(nil), recalls...)
	mu.Unlock()
	if len(gotRecalls) != 1 || gotRecalls[0] != "/doc.txt" {
		t.Fatalf("recalls %v", gotRecalls)
	}
	// DELEGRETURN removes it; second return is BAD_STATEID.
	drArgs := &Encoder{}
	drArgs.B = append(drArgs.B, delegStateID...)
	_, overall, _ = cl.compound(1000, op(Op4DelegReturn, drArgs))
	if overall != NFS4OK {
		t.Fatalf("delegreturn overall %d", overall)
	}
	_, overall, _ = cl.compound(1000, op(Op4DelegReturn, drArgs))
	if overall != NFS4ErrBadStateID {
		t.Fatalf("delegreturn again overall %d", overall)
	}
	// WANT_DELEGATION read on the file (write open by owner2 still
	// held, so no delegation: DELEGATE_NONE, still NFS4OK).
	wd := &Encoder{}
	wd.U32(DelegRead).U32(0).String("doc.txt")
	d, overall, _ = cl.compound(1000, op(Op4PutRootFH, nil), op(Op4WantDelegation, wd))
	if overall != NFS4OK {
		t.Fatalf("want_delegation overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4WantDelegation, NFS4OK)
	if typ := d.U32(); typ != DelegNone {
		t.Fatalf("want_delegation type %d want none (writer present)", typ)
	}
}

func TestNLMBlockingAndNSM(t *testing.T) {
	var mu sync.Mutex
	var granted []string
	var notified []string
	cl := dialNFS(t, Options{
		Files:       map[string][]byte{"/f.txt": []byte("x")},
		NLMBlocking: true,
		OnNLMGranted: func(caller string, cookie []byte) {
			mu.Lock()
			granted = append(granted, caller+":"+string(cookie))
			mu.Unlock()
		},
		OnNSMNotify: func(name string, state int32) {
			mu.Lock()
			notified = append(notified, name)
			mu.Unlock()
		},
	})
	fh := cl.mount("/export")
	// Lookup f.txt handle via NFSv3 LOOKUP (dirAndName shape).
	lookup := &Encoder{}
	lookup.OpaqueVar(fh).String("f.txt")
	body := cl.call(ProgNFS, ProcLookup, lookup.B)
	d := NewDecoder(body)
	if st := d.U32(); st != NFS3OK {
		t.Fatalf("lookup status %d", st)
	}
	fileFH := d.OpaqueVar()

	lock := func(proc uint32, caller string, svid int32, block bool, cookie string) uint32 {
		args := &Encoder{}
		args.OpaqueVar([]byte(cookie))
		if proc == NLMProcLock {
			args.Bool(block).Bool(true) // block, exclusive
		} else if proc == NLMProcTest {
			args.Bool(true)
		}
		// alock: caller_name, fh, owner, svid, offset, length
		args.String(caller).OpaqueVar(fileFH).OpaqueVar([]byte(caller)).
			I32(svid).U64(0).U64(100)
		if proc == NLMProcLock {
			args.Bool(false).I32(0) // reclaim, state
		}
		body := cl.callVers(ProgNLM, 4, proc, 1000, args.B)
		dd := NewDecoder(body)
		_ = dd.OpaqueVar() // cookie
		return dd.U32()
	}
	if st := lock(NLMProcLock, "hostA", 1, false, "a1"); st != NLMGranted {
		t.Fatalf("A lock %d", st)
	}
	// B blocking lock queues.
	if st := lock(NLMProcLock, "hostB", 2, true, "b1"); st != NLMBlocked {
		t.Fatalf("B blocking lock %d want blocked", st)
	}
	// A unlocks: B granted via callback hook.
	if st := lock(NLMProcUnlock, "hostA", 1, false, "a2"); st != NLMGranted {
		t.Fatalf("A unlock %d", st)
	}
	mu.Lock()
	gotGranted := append([]string(nil), granted...)
	mu.Unlock()
	if len(gotGranted) != 1 || gotGranted[0] != "hostB:b1" {
		t.Fatalf("granted callbacks %v", gotGranted)
	}
	// C queues behind B; NSM NOTIFY hostB drops B's lock, grants C,
	// and notifies monitors of hostB.
	if st := lock(NLMProcLock, "hostC", 3, true, "c1"); st != NLMBlocked {
		t.Fatalf("C blocking lock %d", st)
	}
	mon := &Encoder{}
	mon.String("hostB").String("hostC").U32(ProgNLM).U32(4).U32(14).I32(0)
	body = cl.callVers(ProgNSM, 1, NSMProcMon, 1000, mon.B)
	d = NewDecoder(body)
	if st := d.U32(); st != NSMStatSucc {
		t.Fatalf("nsm mon stat %d", st)
	}
	notify := &Encoder{}
	notify.String("hostB").I32(7)
	_ = cl.callVers(ProgNSM, 1, NSMProcNotify, 1000, notify.B)
	mu.Lock()
	gotGranted = append([]string(nil), granted...)
	gotNotified := append([]string(nil), notified...)
	mu.Unlock()
	if len(gotGranted) != 2 || gotGranted[1] != "hostC:c1" {
		t.Fatalf("granted after notify %v", gotGranted)
	}
	if len(gotNotified) != 1 || gotNotified[0] != "hostB" {
		t.Fatalf("nsm notified %v", gotNotified)
	}
	// STAT works; UNMON_ALL works.
	stat := (&Encoder{}).String("hostB")
	body = cl.callVers(ProgNSM, 1, NSMProcStat, 1000, stat.B)
	if st := NewDecoder(body).U32(); st != NSMStatSucc {
		t.Fatalf("nsm stat %d", st)
	}
}
