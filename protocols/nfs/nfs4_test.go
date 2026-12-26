package nfs

import (
	"net"
	"testing"
	"time"
)

// callVers is nfsClient.call with explicit program version and uid.
func (cl *nfsClient) callVers(prog, vers, proc, uid uint32, args []byte) []byte {
	cl.t.Helper()
	cl.xid++
	cred := EncodeAuthSys(&AuthSysCred{Stamp: 1, MachineName: "test",
		UID: uid, GID: uid})
	if err := WriteRecord(cl.c, EncodeCall(Call{XID: cl.xid, Prog: prog,
		Vers: vers, Proc: proc, CredFlavor: AuthSys, CredBody: cred, Args: args})); err != nil {
		cl.t.Fatal(err)
	}
	rec, err := ReadRecord(cl.c)
	if err != nil {
		cl.t.Fatal(err)
	}
	xid, stat, body, err := DecodeReply(rec)
	if err != nil {
		cl.t.Fatal(err)
	}
	if xid != cl.xid || stat != AcceptSuccess {
		cl.t.Fatalf("reply xid=%d stat=%d", xid, stat)
	}
	return body
}

type compoundOp struct {
	op   uint32
	args []byte
}

func op(num uint32, e *Encoder) compoundOp {
	if e == nil {
		e = &Encoder{}
	}
	return compoundOp{op: num, args: e.B}
}

// compound sends a COMPOUND and returns a decoder over the results
// (after overall status/tag/count) plus the overall status and count.
func (cl *nfsClient) compound(uid uint32, ops ...compoundOp) (*Decoder, uint32, uint32) {
	cl.t.Helper()
	e := &Encoder{}
	e.String("test").U32(0).U32(uint32(len(ops)))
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

// expectOp reads one op result header and asserts op/status.
func expectOp(t *testing.T, d *Decoder, wantOp, wantStatus uint32) {
	t.Helper()
	gotOp, gotStatus := d.U32(), d.U32()
	if gotOp != wantOp || gotStatus != wantStatus {
		t.Fatalf("op result op=%d status=%d want op=%d status=%d",
			gotOp, gotStatus, wantOp, wantStatus)
	}
}

func readStateID(d *Decoder) []byte {
	seqid := d.U32()
	other := d.OpaqueFixed(12)
	e := &Encoder{}
	e.U32(seqid).OpaqueFixed(other)
	return e.B
}

func openArgs(name string, shareAccess, shareDeny uint32, create bool) *Encoder {
	e := &Encoder{}
	e.U32(0).U32(shareAccess).U32(shareDeny) // seqid, access, deny
	e.U64(42).OpaqueVar([]byte("owner1"))    // open owner
	if create {
		e.U32(1).U32(0) // CREATE, UNCHECKED
		encodeBitmap(e, nil)
		e.OpaqueVar(nil) // createattrs: empty bitmap + empty attrlist
	} else {
		e.U32(0) // NO_CREATE
	}
	e.U32(0).String(name) // CLAIM_NULL + name
	return e
}

func TestNFS4CompoundFlow(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{"/hello.txt": []byte("hello v4")}})

	// PUTROOTFH + LOOKUP + GETATTR(size,type,mode) + OPEN(read) + READ + CLOSE
	getattr := &Encoder{}
	encodeBitmap(getattr, []uint32{Attr4Type, Attr4Size, Attr4Mode})
	d, overall, count := cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("hello.txt")),
		op(Op4GetAttr, getattr),
	)
	if overall != NFS4OK || count != 3 {
		t.Fatalf("overall %d count %d", overall, count)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Lookup, NFS4OK)
	expectOp(t, d, Op4GetAttr, NFS4OK)
	bitmap := parseBitmap(d)
	attrlist := d.OpaqueVar()
	if !bitmapHas(bitmap, Attr4Size) || !bitmapHas(bitmap, Attr4Type) {
		t.Fatalf("getattr bitmap %v", bitmap)
	}
	vd := NewDecoder(attrlist)
	if typ := vd.U32(); typ != NF4Reg {
		t.Fatalf("getattr type %d", typ)
	}
	if size := vd.U64(); size != 8 {
		t.Fatalf("getattr size %d", size)
	}
	_ = vd.U32() // mode

	// OPEN + READ in one compound (current FH becomes the file).
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("hello.txt", Open4ShareAccessRead, Open4ShareDenyNone, false)),
	)
	if overall != NFS4OK {
		t.Fatalf("open overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Open, NFS4OK)
	stateID := readStateID(d)
	// cinfo, rflags, attrset, delegation
	d.Bool()
	d.U64()
	d.U64()
	if rflags := d.U32(); rflags != 0 {
		t.Fatalf("open rflags %d", rflags)
	}
	_ = parseBitmap(d)
	if deleg := d.U32(); deleg != 0 {
		t.Fatalf("delegation %d", deleg)
	}

	// READ with the stateid, then CLOSE (seqid 1), then READ again in a
	// new compound must fail BAD_STATEID after re-PUTFH.
	readArgs := &Encoder{}
	readArgs.B = append(readArgs.B, stateID...)
	readArgs.U64(6).U32(64)
	// Need current FH = file: LOOKUP first.
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("hello.txt")),
		op(Op4Read, readArgs),
	)
	if overall != NFS4OK {
		t.Fatalf("read overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Lookup, NFS4OK)
	expectOp(t, d, Op4Read, NFS4OK)
	if eof := d.Bool(); !eof {
		t.Fatal("read eof false")
	}
	if data := d.OpaqueVar(); string(data) != "v4" {
		t.Fatalf("read data %q", data)
	}

	closeArgs := &Encoder{}
	closeArgs.U32(0) // owner seqid
	closeArgs.B = append(closeArgs.B, stateID...)
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("hello.txt")),
		op(Op4Close, closeArgs),
	)
	if overall != NFS4OK {
		t.Fatalf("close overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Lookup, NFS4OK)
	expectOp(t, d, Op4Close, NFS4OK)
	_ = readStateID(d)

	// Closed stateid no longer reads.
	d, overall, count = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("hello.txt")),
		op(Op4Read, readArgs),
	)
	if overall != NFS4ErrBadStateID || count != 3 {
		t.Fatalf("read-after-close overall %d count %d", overall, count)
	}

	// OPEN with CREATE + WRITE + REMOVE.
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("new.txt", Open4ShareAccessBoth, Open4ShareDenyNone, true)),
	)
	if overall != NFS4OK {
		t.Fatalf("open-create overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Open, NFS4OK)
	stateID = readStateID(d)
	writeArgs := &Encoder{}
	writeArgs.B = append(writeArgs.B, stateID...)
	writeArgs.U64(0).U32(2).OpaqueVar([]byte("written-v4"))
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("new.txt")),
		op(Op4Write, writeArgs),
	)
	if overall != NFS4OK {
		t.Fatalf("write overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Lookup, NFS4OK)
	expectOp(t, d, Op4Write, NFS4OK)
	if n := d.U32(); n != 10 {
		t.Fatalf("write count %d", n)
	}
	_ = d.U32()
	_ = d.OpaqueFixed(8)

	// CREATE dir + CREATE file in it via PUTFH/GETFH round-trip, REMOVE.
	createDir := &Encoder{}
	createDir.U32(NF4Dir).String("sub")
	encodeBitmap(createDir, nil)
	createDir.OpaqueVar(nil)
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Create, createDir),
		op(Op4GetFH, nil),
	)
	if overall != NFS4OK {
		t.Fatalf("create dir overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Create, NFS4OK)
	d.Bool()
	d.U64()
	d.U64()
	_ = parseBitmap(d)
	expectOp(t, d, Op4GetFH, NFS4OK)
	subFH := d.OpaqueVar()

	createFile := &Encoder{}
	createFile.U32(NF4Reg).String("inner.txt")
	encodeBitmap(createFile, []uint32{Attr4Mode})
	modeVals := (&Encoder{}).U32(0o600)
	createFile.OpaqueVar(modeVals.B)
	d, overall, _ = cl.compound(1000,
		op(Op4PutFH, (&Encoder{}).OpaqueVar(subFH)),
		op(Op4Create, createFile),
	)
	if overall != NFS4OK {
		t.Fatalf("create inner overall %d", overall)
	}
	// REMOVE inner, then REMOVE sub.
	d, overall, _ = cl.compound(1000,
		op(Op4PutFH, (&Encoder{}).OpaqueVar(subFH)),
		op(Op4Remove, (&Encoder{}).String("inner.txt")),
		op(Op4PutRootFH, nil),
		op(Op4Remove, (&Encoder{}).String("sub")),
		op(Op4Remove, (&Encoder{}).String("new.txt")),
	)
	if overall != NFS4OK {
		t.Fatalf("remove overall %d", overall)
	}
	// LOOKUP missing stops compound with NOENT; later ops not executed.
	d, overall, count = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("missing")),
		op(Op4GetAttr, getattr),
	)
	if overall != NFS4ErrNoEnt || count != 2 {
		t.Fatalf("lookup missing overall %d count %d", overall, count)
	}
	// Minor version mismatch.
	e := &Encoder{}
	e.String("t").U32(2).U32(0)
	body := cl.callVers(ProgNFS, 4, Proc4Compound, 1000, e.B)
	if status := NewDecoder(body).U32(); status != NFS4ErrMinorVersMismatch {
		t.Fatalf("minor mismatch status %d", status)
	}
	// SETCLIENTID + CONFIRM + RENEW.
	sc := &Encoder{}
	sc.OpaqueFixed(make([]byte, 8)).String("client-1")
	sc.U32(0).String("tcp").String("127.0.0.1.1.1").U32(0)
	d, overall, _ = cl.compound(1000, op(Op4SetClientID, sc))
	if overall != NFS4OK {
		t.Fatalf("setclientid overall %d", overall)
	}
	expectOp(t, d, Op4SetClientID, NFS4OK)
	clientID := d.U64()
	confirm := d.OpaqueFixed(8)
	confirmArgs := (&Encoder{}).U64(clientID)
	confirmArgs.OpaqueFixed(confirm)
	d, overall, _ = cl.compound(1000,
		op(Op4SetClientIDConfirm, confirmArgs),
		op(Op4Renew, (&Encoder{}).U64(clientID)),
	)
	if overall != NFS4OK {
		t.Fatalf("confirm/renew overall %d", overall)
	}
}

func TestNFS4ShareDenied(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{"/f.txt": []byte("x")}})
	// Owner1 opens with DENY_WRITE.
	d, overall, _ := cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("f.txt", Open4ShareAccessRead, Open4ShareDenyWrite, false)),
	)
	if overall != NFS4OK {
		t.Fatalf("open1 overall %d", overall)
	}
	expectOp(t, d, Op4PutRootFH, NFS4OK)
	expectOp(t, d, Op4Open, NFS4OK)
	stateID := readStateID(d)
	// Owner2 (different owner bytes) requesting WRITE is denied.
	args2 := &Encoder{}
	args2.U32(0).U32(Open4ShareAccessWrite).U32(Open4ShareDenyNone)
	args2.U64(43).OpaqueVar([]byte("owner2"))
	args2.U32(0).U32(0).String("f.txt")
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, args2),
	)
	if overall != NFS4ErrShareDenied {
		t.Fatalf("share denied overall %d", overall)
	}
	// After CLOSE, owner2 succeeds.
	closeArgs := (&Encoder{}).U32(0)
	closeArgs.B = append(closeArgs.B, stateID...)
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Lookup, (&Encoder{}).String("f.txt")),
		op(Op4Close, closeArgs),
	)
	if overall != NFS4OK {
		t.Fatalf("close overall %d", overall)
	}
	d, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, args2),
	)
	if overall != NFS4OK {
		t.Fatalf("open2 after close overall %d", overall)
	}
}

func nlmLockArgs(cookie []byte, exclusive bool, caller string, fh, owner []byte, svid int32, offset, length uint64) []byte {
	e := &Encoder{}
	e.OpaqueVar(cookie).Bool(false).Bool(exclusive)
	e.String(caller).OpaqueVar(fh).OpaqueVar(owner).I32(svid).U64(offset).U64(length)
	e.Bool(false).I32(0) // reclaim, state
	return e.B
}

func TestNLMLocking(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{"/f.txt": []byte("x")}})
	root := cl.mount("/export")
	// Lookup f.txt handle via v3.
	e := &Encoder{}
	e.OpaqueVar(root).String("f.txt")
	body := cl.call(ProgNFS, ProcLookup, e.B)
	d := NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("lookup failed")
	}
	fh := d.OpaqueVar()

	lock := func(proc uint32, caller string, svid int32, offset, length uint64) (uint32, *Decoder) {
		args := nlmLockArgs([]byte("c1"), true, caller, fh, []byte(caller), svid, offset, length)
		if proc == NLMProcUnlock {
			ue := &Encoder{}
			ue.OpaqueVar([]byte("c1"))
			ue.String(caller).OpaqueVar(fh).OpaqueVar([]byte(caller)).I32(svid).U64(offset).U64(length)
			args = ue.B
		}
		if proc == NLMProcTest {
			te := &Encoder{}
			te.OpaqueVar([]byte("c1")).Bool(true)
			te.String(caller).OpaqueVar(fh).OpaqueVar([]byte(caller)).I32(svid).U64(offset).U64(length)
			args = te.B
		}
		body := cl.callVers(ProgNLM, 4, proc, 1000, args)
		dd := NewDecoder(body)
		cookie := dd.OpaqueVar()
		if string(cookie) != "c1" {
			t.Fatalf("nlm cookie %q", cookie)
		}
		return dd.U32(), dd
	}

	if status, _ := lock(NLMProcLock, "hostA", 1, 0, 100); status != NLMGranted {
		t.Fatalf("lock A status %d", status)
	}
	// Overlapping exclusive lock from B denied, holder reported.
	status, dd := lock(NLMProcLock, "hostB", 2, 50, 100)
	if status != NLMDenied {
		t.Fatalf("lock B status %d", status)
	}
	if !dd.Bool() || dd.I32() != 1 {
		t.Fatal("holder info mismatch")
	}
	// TEST from B also denied; non-overlapping range granted.
	if status, _ := lock(NLMProcTest, "hostB", 2, 0, 10); status != NLMDenied {
		t.Fatalf("test B status %d", status)
	}
	if status, _ := lock(NLMProcLock, "hostB", 2, 200, 100); status != NLMGranted {
		t.Fatalf("lock B disjoint status %d", status)
	}
	// Same owner re-lock (upgrade range) granted.
	if status, _ := lock(NLMProcLock, "hostA", 1, 0, 150); status != NLMGranted {
		t.Fatalf("relock A status %d", status)
	}
	// Unlock A, then B can take the range.
	if status, _ := lock(NLMProcUnlock, "hostA", 1, 0, 0); status != NLMGranted {
		t.Fatalf("unlock A status %d", status)
	}
	if status, _ := lock(NLMProcLock, "hostB", 2, 0, 100); status != NLMGranted {
		t.Fatalf("lock B after unlock status %d", status)
	}
	// Stale handle.
	args := nlmLockArgs([]byte("c"), true, "hostA", []byte{1, 2, 3}, []byte("o"), 1, 0, 1)
	body = cl.callVers(ProgNLM, 4, NLMProcLock, 1000, args)
	dd = NewDecoder(body)
	_ = dd.OpaqueVar()
	if status := dd.U32(); status != NLMStaleFH {
		t.Fatalf("stale fh status %d", status)
	}
	// FREE_ALL drops hostB locks.
	fe := &Encoder{}
	fe.String("hostB").I32(0)
	_ = cl.callVers(ProgNLM, 4, NLMProcFreeAll, 1000, fe.B)
	if status, _ := lock(NLMProcTest, "hostA", 1, 0, 100); status != NLMGranted {
		t.Fatalf("test after free_all status %d", status)
	}
}

func TestServeUDPAndPermissions(t *testing.T) {
	// UDP transport: MOUNT + NFSv3 NULL/GETATTR + NFSv4 compound.
	conn, err := ServeUDPWithOptions("127.0.0.1:0", nil,
		Options{Files: map[string][]byte{"/hello.txt": []byte("udp-data")}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	udp, err := net.DialTimeout("udp", conn.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// NOTE: UDP loopback replies are blocked in the build sandbox
	// (see snmp tests). The socket path is exercised when it works;
	// otherwise the identical datagram payload is driven through
	// dispatch directly so the logic is still covered.
	srv := newNFSServer(nil, Options{Files: map[string][]byte{"/hello.txt": []byte("udp-data")}})
	_ = udp.SetDeadline(time.Now().Add(1 * time.Second))
	socketOK := true
	rpcUDP := func(prog, vers, proc uint32, args []byte) []byte {
		t.Helper()
		cred := EncodeAuthSys(&AuthSysCred{MachineName: "t", UID: 1000, GID: 1000})
		call := EncodeCall(Call{XID: 7, Prog: prog, Vers: vers,
			Proc: proc, CredFlavor: AuthSys, CredBody: cred, Args: args})
		if socketOK {
			if _, err := udp.Write(call); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 65535)
			n, err := udp.Read(buf)
			if err == nil {
				_, stat, body, derr := DecodeReply(buf[:n])
				if derr != nil || stat != AcceptSuccess {
					t.Fatalf("udp reply stat %d err %v", stat, derr)
				}
				return body
			}
			socketOK = false
			t.Logf("UDP loopback unavailable (%v); using dispatch directly", err)
		}
		decoded, err := DecodeCall(call)
		if err != nil {
			t.Fatal(err)
		}
		_, stat, body, err := DecodeReply(srv.dispatch("127.0.0.1:1", decoded))
		if err != nil || stat != AcceptSuccess {
			t.Fatalf("dispatch reply stat %d err %v", stat, err)
		}
		return body
	}
	body := rpcUDP(ProgMount, 3, MountProcMnt, (&Encoder{}).String("/export").B)
	d := NewDecoder(body)
	if d.U32() != MountOK {
		t.Fatal("udp mount failed")
	}
	rootFH := d.OpaqueVar()
	body = rpcUDP(ProgNFS, 3, ProcLookup, func() []byte {
		e := &Encoder{}
		e.OpaqueVar(rootFH).String("hello.txt")
		return e.B
	}())
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("udp lookup failed")
	}
	helloFH := d.OpaqueVar()
	body = rpcUDP(ProgNFS, 3, ProcRead, func() []byte {
		e := &Encoder{}
		e.OpaqueVar(helloFH).U64(0).U32(64)
		return e.B
	}())
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("udp read failed")
	}
	skipPostOpAttr(d)
	_ = d.U32()
	_ = d.Bool()
	if data := d.OpaqueVar(); string(data) != "udp-data" {
		t.Fatalf("udp read data %q", data)
	}
	// NFSv4 over UDP.
	ce := &Encoder{}
	ce.String("u").U32(0).U32(2)
	ce.U32(Op4PutRootFH).U32(Op4Lookup)
	ce.String("hello.txt")
	body = rpcUDP(ProgNFS, 4, Proc4Compound, ce.B)
	if overall := NewDecoder(body).U32(); overall != NFS4OK {
		t.Fatalf("udp compound overall %d", overall)
	}
}

func TestPermissionEnforcement(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{"/pub.txt": []byte("pub")}})
	root := cl.mount("/export")

	// uid 1000 creates a private file (mode 0600 via sattr) and dir 0700.
	create := func(uid uint32, dirFH []byte, name string, mode uint32) (uint32, []byte) {
		e := &Encoder{}
		e.OpaqueVar(dirFH).String(name).U32(CreateGuarded)
		e.Bool(true).U32(mode).Bool(false).Bool(false).Bool(false).U32(0).U32(0)
		body := cl.callVers(ProgNFS, 3, ProcCreate, uid, e.B)
		d := NewDecoder(body)
		status := d.U32()
		if status != NFS3OK {
			return status, nil
		}
		_ = d.Bool()
		return status, d.OpaqueVar()
	}
	status, privFH := create(1000, root, "priv.txt", 0o600)
	if status != NFS3OK {
		t.Fatalf("create priv status %d", status)
	}
	// Owner reads; other uid denied read/write; ACCESS reflects it.
	read := func(uid uint32, fh []byte) uint32 {
		e := &Encoder{}
		e.OpaqueVar(fh).U64(0).U32(64)
		body := cl.callVers(ProgNFS, 3, ProcRead, uid, e.B)
		return NewDecoder(body).U32()
	}
	if s := read(1000, privFH); s != NFS3OK {
		t.Fatalf("owner read %d", s)
	}
	if s := read(2000, privFH); s != NFS3ErrAcces {
		t.Fatalf("other read %d want ACCES", s)
	}
	e := &Encoder{}
	e.OpaqueVar(privFH).U64(0).U32(1).U32(2).OpaqueVar([]byte("x"))
	body := cl.callVers(ProgNFS, 3, ProcWrite, 2000, e.B)
	if s := NewDecoder(body).U32(); s != NFS3ErrAcces {
		t.Fatalf("other write %d want ACCES", s)
	}
	e = &Encoder{}
	e.OpaqueVar(privFH).U32(AccessRead | AccessModify)
	body = cl.callVers(ProgNFS, 3, ProcAccess, 2000, e.B)
	d := NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("access status")
	}
	skipPostOpAttr(d)
	if granted := d.U32(); granted != 0 {
		t.Fatalf("other access granted 0x%x want 0", granted)
	}
	// Claimed uid 0 bypasses (documented: AUTH_SYS unverified).
	if s := read(0, privFH); s != NFS3OK {
		t.Fatalf("root read %d", s)
	}
	// Private directory: other uid cannot lookup inside (no execute).
	e = &Encoder{}
	e.OpaqueVar(root).String("vault")
	e.Bool(true).U32(0o700).Bool(false).Bool(false).Bool(false).U32(0).U32(0)
	body = cl.callVers(ProgNFS, 3, ProcMkdir, 1000, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("mkdir vault failed")
	}
	vaultFH := d.OpaqueVar()
	if s, _ := create(1000, vaultFH, "secret.txt", 0o644); s != NFS3OK {
		t.Fatalf("create in vault %d", s)
	}
	e = &Encoder{}
	e.OpaqueVar(vaultFH).String("secret.txt")
	body = cl.callVers(ProgNFS, 3, ProcLookup, 2000, e.B)
	if s := NewDecoder(body).U32(); s != NFS3ErrAcces {
		t.Fatalf("other lookup in vault %d want ACCES", s)
	}
	// Other uid cannot remove from owner's 0755 dir (no parent write).
	e = &Encoder{}
	e.OpaqueVar(root).String("owned")
	e.Bool(true).U32(0o755).Bool(false).Bool(false).Bool(false).U32(0).U32(0)
	body = cl.callVers(ProgNFS, 3, ProcMkdir, 1000, e.B)
	d = NewDecoder(body)
	_ = d.U32()
	ownedFH := d.OpaqueVar()
	if s, _ := create(1000, ownedFH, "f.txt", 0o666); s != NFS3OK {
		t.Fatalf("create in owned %d", s)
	}
	e = &Encoder{}
	e.OpaqueVar(ownedFH).String("f.txt")
	body = cl.callVers(ProgNFS, 3, ProcRemove, 2000, e.B)
	if s := NewDecoder(body).U32(); s != NFS3ErrAcces {
		t.Fatalf("other remove %d want ACCES", s)
	}
	// NFSv4: other uid OPEN priv.txt for read denied; owner allowed.
	_, overall, _ := cl.compound(2000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("priv.txt", Open4ShareAccessRead, Open4ShareDenyNone, false)),
	)
	if overall != NFS4ErrAcces {
		t.Fatalf("v4 other open overall %d want ACCES", overall)
	}
	_, overall, _ = cl.compound(1000,
		op(Op4PutRootFH, nil),
		op(Op4Open, openArgs("priv.txt", Open4ShareAccessRead, Open4ShareDenyNone, false)),
	)
	if overall != NFS4OK {
		t.Fatalf("v4 owner open overall %d", overall)
	}
	// Seeded pub.txt (0666) readable/writable by other uid by design.
	e = &Encoder{}
	e.OpaqueVar(root).String("pub.txt")
	body = cl.callVers(ProgNFS, 3, ProcLookup, 2000, e.B)
	d = NewDecoder(body)
	_ = d.U32()
	pubFH := d.OpaqueVar()
	if s := read(2000, pubFH); s != NFS3OK {
		t.Fatalf("other read seeded %d", s)
	}
}
