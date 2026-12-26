package nfs

import (
	"net"
	"testing"
	"time"
)

func TestAuthSysCodec(t *testing.T) {
	in := &AuthSysCred{Stamp: 42, MachineName: "ws1", UID: 1000, GID: 1000,
		AuxGIDs: []uint32{27, 100}}
	out, err := ParseAuthSys(EncodeAuthSys(in))
	if err != nil {
		t.Fatal(err)
	}
	if out.Stamp != 42 || out.MachineName != "ws1" || out.UID != 1000 ||
		out.GID != 1000 || len(out.AuxGIDs) != 2 || out.AuxGIDs[1] != 100 {
		t.Fatalf("auth_sys %+v", out)
	}
	// Through an RPC call header.
	call, err := DecodeCall(EncodeCall(Call{XID: 1, Prog: ProgNFS, Vers: 3,
		Proc: ProcNull, CredFlavor: AuthSys, CredBody: EncodeAuthSys(in)}))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := call.AuthSys()
	if err != nil || parsed == nil || parsed.UID != 1000 {
		t.Fatalf("call auth_sys %+v err=%v", parsed, err)
	}
	// AUTH_NONE -> (nil, nil); garbage AUTH_SYS -> error.
	none, _ := DecodeCall(EncodeCall(Call{XID: 1, Prog: ProgNFS, Vers: 3}))
	if parsed, err := none.AuthSys(); parsed != nil || err != nil {
		t.Fatalf("auth_none parsed=%v err=%v", parsed, err)
	}
	if _, err := ParseAuthSys([]byte{0, 0}); err == nil {
		t.Fatal("truncated auth_sys accepted")
	}
	tooMany := &AuthSysCred{AuxGIDs: make([]uint32, 17)}
	if _, err := ParseAuthSys(EncodeAuthSys(tooMany)); err == nil {
		t.Fatal("17 aux gids accepted")
	}
}

type nfsClient struct {
	t   *testing.T
	c   net.Conn
	xid uint32
}

func (cl *nfsClient) call(prog, proc uint32, args []byte) []byte {
	cl.t.Helper()
	cl.xid++
	cred := EncodeAuthSys(&AuthSysCred{Stamp: 1, MachineName: "test",
		UID: 1000, GID: 1000})
	if err := WriteRecord(cl.c, EncodeCall(Call{XID: cl.xid, Prog: prog,
		Vers: 3, Proc: proc, CredFlavor: AuthSys, CredBody: cred, Args: args})); err != nil {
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

func dialNFS(t *testing.T, opts Options) *nfsClient {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return &nfsClient{t: t, c: c}
}

func (cl *nfsClient) mount(export string) []byte {
	cl.t.Helper()
	body := cl.call(ProgMount, MountProcMnt, (&Encoder{}).String(export).B)
	d := NewDecoder(body)
	if status := d.U32(); status != MountOK {
		cl.t.Fatalf("mount status %d", status)
	}
	fh := d.OpaqueVar()
	flavors := d.U32()
	if d.Err() != nil || len(fh) == 0 || flavors != 2 {
		cl.t.Fatalf("mount result fh=%v flavors=%d err=%v", fh, flavors, d.Err())
	}
	return fh
}

func skipPostOpAttr(d *Decoder) {
	if d.Bool() {
		// fattr3: 4*5 u32/u64 mix = type,mode,nlink,uid,gid (5 u32),
		// size,used (2 u64), rdev (2 u32), fsid,fileid (2 u64),
		// 3 times (6 u32).
		for i := 0; i < 5; i++ {
			d.U32()
		}
		d.U64()
		d.U64()
		d.U32()
		d.U32()
		d.U64()
		d.U64()
		for i := 0; i < 6; i++ {
			d.U32()
		}
	}
}

func skipWCC(d *Decoder) {
	if d.Bool() { // before: size u64 + mtime + ctime
		d.U64()
		d.U32()
		d.U32()
		d.U32()
		d.U32()
	}
	skipPostOpAttr(d)
}

func emptySattr(e *Encoder) *Encoder {
	// mode/uid/gid/size absent, atime/mtime DONT_CHANGE.
	return e.Bool(false).Bool(false).Bool(false).Bool(false).U32(0).U32(0)
}

func TestServeMountAndFileFlow(t *testing.T) {
	cl := dialNFS(t, Options{Files: map[string][]byte{
		"/hello.txt": []byte("hello nfs"), "/docs/readme": []byte("readme")}})

	// EXPORT lists the export; wrong path is NOENT.
	body := cl.call(ProgMount, MountProcExport, nil)
	d := NewDecoder(body)
	if !d.Bool() || d.String() != "/export" {
		t.Fatal("export list mismatch")
	}
	body = cl.call(ProgMount, MountProcMnt, (&Encoder{}).String("/nope").B)
	if status := NewDecoder(body).U32(); status != MountErrNoEnt {
		t.Fatalf("bad mount status %d", status)
	}
	root := cl.mount("/export")

	lookup := func(dir []byte, name string) (uint32, []byte) {
		e := &Encoder{}
		e.OpaqueVar(dir).String(name)
		body := cl.call(ProgNFS, ProcLookup, e.B)
		d := NewDecoder(body)
		status := d.U32()
		if status != NFS3OK {
			return status, nil
		}
		return status, d.OpaqueVar()
	}
	status, helloFH := lookup(root, "hello.txt")
	if status != NFS3OK {
		t.Fatalf("lookup hello status %d", status)
	}
	if status, _ := lookup(root, "missing"); status != NFS3ErrNoEnt {
		t.Fatalf("lookup missing status %d", status)
	}
	if status, docsFH := lookup(root, "docs"); status != NFS3OK {
		t.Fatalf("lookup docs status %d", status)
	} else if status, _ := lookup(docsFH, ".."); status != NFS3OK {
		t.Fatalf("lookup .. status %d", status)
	}

	// READ hello.txt.
	e := &Encoder{}
	e.OpaqueVar(helloFH).U64(6).U32(64)
	body = cl.call(ProgNFS, ProcRead, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("read status not ok")
	}
	skipPostOpAttr(d)
	count := d.U32()
	eof := d.Bool()
	data := d.OpaqueVar()
	if count != 3 || !eof || string(data) != "nfs" {
		t.Fatalf("read count=%d eof=%v data=%q", count, eof, data)
	}

	// CREATE + WRITE + READ back + REMOVE.
	e = &Encoder{}
	e.OpaqueVar(root).String("new.bin").U32(CreateGuarded)
	emptySattr(e)
	body = cl.call(ProgNFS, ProcCreate, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK || !d.Bool() {
		t.Fatal("create failed")
	}
	newFH := d.OpaqueVar()

	e = &Encoder{}
	e.OpaqueVar(newFH).U64(0).U32(5).U32(2).OpaqueVar([]byte("abcde"))
	body = cl.call(ProgNFS, ProcWrite, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("write status not ok")
	}
	skipWCC(d)
	if d.U32() != 5 || d.U32() != 2 {
		t.Fatal("write count/committed mismatch")
	}
	if verf := d.OpaqueFixed(8); len(verf) != 8 {
		t.Fatal("write verifier missing")
	}

	// Guarded create on existing -> EXIST.
	e = &Encoder{}
	e.OpaqueVar(root).String("new.bin").U32(CreateGuarded)
	emptySattr(e)
	body = cl.call(ProgNFS, ProcCreate, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrExist {
		t.Fatalf("guarded recreate status %d", status)
	}

	// READDIR root: docs, hello.txt, new.bin (sorted), paged by cookie.
	readDir := func(cookie uint64) (names []string, next uint64, eof bool) {
		e := &Encoder{}
		e.OpaqueVar(root).U64(cookie).OpaqueFixed(make([]byte, 8)).U32(4096)
		body := cl.call(ProgNFS, ProcReadDir, e.B)
		d := NewDecoder(body)
		if d.U32() != NFS3OK {
			t.Fatal("readdir status not ok")
		}
		skipPostOpAttr(d)
		d.OpaqueFixed(8)
		for d.Bool() {
			d.U64() // fileid
			names = append(names, d.String())
			next = d.U64()
		}
		eof = d.Bool()
		if d.Err() != nil {
			t.Fatal(d.Err())
		}
		return names, next, eof
	}
	names, _, eof := readDir(0)
	if !eof || len(names) != 3 || names[0] != "docs" || names[2] != "new.bin" {
		t.Fatalf("readdir names=%v eof=%v", names, eof)
	}
	names, _, eof = readDir(2)
	if !eof || len(names) != 1 || names[0] != "new.bin" {
		t.Fatalf("readdir page names=%v eof=%v", names, eof)
	}
	// Bad cookie.
	e = &Encoder{}
	e.OpaqueVar(root).U64(99).OpaqueFixed(make([]byte, 8)).U32(4096)
	body = cl.call(ProgNFS, ProcReadDir, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrBadCookie {
		t.Fatalf("bad cookie status %d", status)
	}

	// MKDIR + RENAME into it + REMOVE + RMDIR.
	e = &Encoder{}
	e.OpaqueVar(root).String("sub")
	emptySattr(e)
	body = cl.call(ProgNFS, ProcMkdir, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("mkdir failed")
	}
	subFH := d.OpaqueVar()

	e = &Encoder{}
	e.OpaqueVar(root).String("new.bin").OpaqueVar(subFH).String("moved.bin")
	body = cl.call(ProgNFS, ProcRename, e.B)
	if status := NewDecoder(body).U32(); status != NFS3OK {
		t.Fatalf("rename status %d", status)
	}
	if status, _ := lookup(subFH, "moved.bin"); status != NFS3OK {
		t.Fatalf("lookup moved status %d", status)
	}
	// RMDIR non-empty -> NOTEMPTY; REMOVE file; RMDIR ok.
	e = &Encoder{}
	e.OpaqueVar(root).String("sub")
	body = cl.call(ProgNFS, ProcRmdir, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrNotEmpty {
		t.Fatalf("rmdir nonempty status %d", status)
	}
	e = &Encoder{}
	e.OpaqueVar(subFH).String("moved.bin")
	body = cl.call(ProgNFS, ProcRemove, e.B)
	if status := NewDecoder(body).U32(); status != NFS3OK {
		t.Fatalf("remove status %d", status)
	}
	e = &Encoder{}
	e.OpaqueVar(root).String("sub")
	body = cl.call(ProgNFS, ProcRmdir, e.B)
	if status := NewDecoder(body).U32(); status != NFS3OK {
		t.Fatalf("rmdir status %d", status)
	}
	// REMOVE a directory -> ISDIR.
	e = &Encoder{}
	e.OpaqueVar(root).String("docs")
	body = cl.call(ProgNFS, ProcRemove, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrIsDir {
		t.Fatalf("remove dir status %d", status)
	}

	// SETATTR truncate hello.txt to 5, GETATTR size follows.
	e = &Encoder{}
	e.OpaqueVar(helloFH)
	e.Bool(false).Bool(false).Bool(false).Bool(true).U64(5).U32(0).U32(0)
	e.Bool(false) // no guard
	body = cl.call(ProgNFS, ProcSetAttr, e.B)
	if status := NewDecoder(body).U32(); status != NFS3OK {
		t.Fatalf("setattr status %d", status)
	}
	body = cl.call(ProgNFS, ProcGetAttr, (&Encoder{}).OpaqueVar(helloFH).B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK || d.U32() != NF3Reg {
		t.Fatal("getattr head mismatch")
	}
	d.U32() // mode
	d.U32() // nlink
	d.U32() // uid
	d.U32() // gid
	if size := d.U64(); size != 5 {
		t.Fatalf("getattr size %d want 5", size)
	}

	// ACCESS + FSSTAT + FSINFO smoke.
	e = &Encoder{}
	e.OpaqueVar(helloFH).U32(AccessRead | AccessModify | AccessLookup)
	body = cl.call(ProgNFS, ProcAccess, e.B)
	d = NewDecoder(body)
	if d.U32() != NFS3OK {
		t.Fatal("access status")
	}
	skipPostOpAttr(d)
	if granted := d.U32(); granted != AccessRead|AccessModify {
		t.Fatalf("access granted 0x%x", granted)
	}
	for _, proc := range []uint32{ProcFSStat, ProcFSInfo} {
		body = cl.call(ProgNFS, proc, (&Encoder{}).OpaqueVar(root).B)
		if status := NewDecoder(body).U32(); status != NFS3OK {
			t.Fatalf("proc %d status %d", proc, status)
		}
	}

	// UMNT / DUMP.
	body = cl.call(ProgMount, MountProcDump, nil)
	d = NewDecoder(body)
	if !d.Bool() {
		t.Fatal("dump empty after mount")
	}
	_ = d.String() // host
	if p := d.String(); p != "/export" {
		t.Fatalf("dump path %q", p)
	}
	cl.call(ProgMount, MountProcUmnt, (&Encoder{}).String("/export").B)
	body = cl.call(ProgMount, MountProcDump, nil)
	if NewDecoder(body).Bool() {
		t.Fatal("dump not empty after umnt")
	}
}

func TestServeReadOnlyExport(t *testing.T) {
	cl := dialNFS(t, Options{ReadOnly: true,
		Files: map[string][]byte{"/a.txt": []byte("x")}})
	root := cl.mount("/export")
	e := &Encoder{}
	e.OpaqueVar(root).String("b.txt").U32(CreateUnchecked)
	emptySattr(e)
	body := cl.call(ProgNFS, ProcCreate, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrROFS {
		t.Fatalf("ro create status %d", status)
	}
	e = &Encoder{}
	e.OpaqueVar(root).String("a.txt")
	body = cl.call(ProgNFS, ProcRemove, e.B)
	if status := NewDecoder(body).U32(); status != NFS3ErrROFS {
		t.Fatalf("ro remove status %d", status)
	}
}
