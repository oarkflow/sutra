package nfs

import (
	"net"
	"testing"
	"time"
)

func TestXDRCodec(t *testing.T) {
	e := &Encoder{}
	e.U32(0xdeadbeef).I32(-7).Hyper(-123456789).U64(1 << 60).Bool(true)
	e.String("hello").OpaqueVar([]byte{1, 2, 3}).OpaqueFixed([]byte{9, 9})
	// String "hello": 4 + 5 + 3 pad; opaque var: 4 + 3 + 1 pad; fixed: 2 + 2 pad.
	d := NewDecoder(e.B)
	if d.U32() != 0xdeadbeef || d.I32() != -7 || d.Hyper() != -123456789 ||
		d.U64() != 1<<60 || !d.Bool() {
		t.Fatal("scalar roundtrip failed")
	}
	if d.String() != "hello" {
		t.Fatal("string roundtrip failed")
	}
	if got := d.OpaqueVar(); len(got) != 3 || got[2] != 3 {
		t.Fatalf("opaque var = %v", got)
	}
	if got := d.OpaqueFixed(2); len(got) != 2 || got[0] != 9 {
		t.Fatalf("opaque fixed = %v", got)
	}
	if d.Err() != nil || len(d.Remaining()) != 0 {
		t.Fatalf("decoder err=%v remaining=%d", d.Err(), len(d.Remaining()))
	}
	// Truncation errors, never panics.
	d = NewDecoder([]byte{0, 0, 1})
	_ = d.U32()
	if d.Err() == nil {
		t.Fatal("truncated u32 accepted")
	}
	d = NewDecoder((&Encoder{}).U32(100).B)
	_ = d.OpaqueVar()
	if d.Err() == nil {
		t.Fatal("oversize opaque accepted")
	}
}

func TestCallReplyCodec(t *testing.T) {
	args := (&Encoder{}).OpaqueVar([]byte("filehandle")).B
	b := EncodeCall(Call{XID: 99, Prog: ProgNFS, Vers: 3, Proc: ProcGetAttr, Args: args})
	call, err := DecodeCall(b)
	if err != nil {
		t.Fatal(err)
	}
	if call.XID != 99 || call.Prog != ProgNFS || call.Proc != ProcGetAttr {
		t.Fatalf("call mismatch %+v", call)
	}
	fh, err := ParseGetAttrArgs(call.Args)
	if err != nil || string(fh) != "filehandle" {
		t.Fatalf("fh = %q err=%v", fh, err)
	}
	reply := EncodeReply(99, AcceptSuccess, EncodeGetAttrResult(NFS3OK, 1234))
	xid, stat, body, err := DecodeReply(reply)
	if err != nil || xid != 99 || stat != AcceptSuccess {
		t.Fatalf("reply xid=%d stat=%d err=%v", xid, stat, err)
	}
	d := NewDecoder(body)
	if d.U32() != NFS3OK || d.U32() != 1 { // status, NF3REG
		t.Fatal("getattr result head mismatch")
	}
	if _, err := DecodeCall(b[:12]); err == nil {
		t.Fatal("truncated call accepted")
	}
}

func TestServeNullGetAttrUnknown(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	call := func(xid, prog, proc uint32, args []byte) (uint32, []byte) {
		t.Helper()
		if err := WriteRecord(c, EncodeCall(Call{
			XID: xid, Prog: prog, Vers: 3, Proc: proc, Args: args})); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadRecord(c)
		if err != nil {
			t.Fatal(err)
		}
		rxid, stat, body, err := DecodeReply(rec)
		if err != nil {
			t.Fatal(err)
		}
		if rxid != xid {
			t.Fatalf("xid = %d want %d", rxid, xid)
		}
		return stat, body
	}

	if stat, _ := call(1, ProgNFS, ProcNull, nil); stat != AcceptSuccess {
		t.Fatalf("NULL stat = %d", stat)
	}
	// GETATTR on the export root handle (MOUNT-issued in real use).
	stat, body := call(2, ProgNFS, ProcGetAttr, (&Encoder{}).OpaqueVar(RootFileHandle()).B)
	if stat != AcceptSuccess {
		t.Fatalf("GETATTR stat = %d", stat)
	}
	if d := NewDecoder(body); d.U32() != NFS3OK {
		t.Fatal("GETATTR nfs status not OK")
	}
	if stat, _ := call(3, ProgNFS, 99, nil); stat != AcceptProcUnavail {
		t.Fatalf("unknown proc stat = %d", stat)
	}
	// MOUNT is implemented now; an unknown program is PROG_UNAVAIL.
	if stat, _ := call(4, ProgMount, ProcNull, nil); stat != AcceptSuccess {
		t.Fatalf("mount null stat = %d", stat)
	}
	if stat, _ := call(5, 999999, ProcNull, nil); stat != AcceptProgUnavail {
		t.Fatalf("unknown prog stat = %d", stat)
	}
	// A bogus file handle is NFS3ERR_BADHANDLE, not synthetic success.
	stat, body = call(6, ProgNFS, ProcGetAttr, (&Encoder{}).OpaqueVar([]byte("fh")).B)
	if stat != AcceptSuccess {
		t.Fatalf("bad-handle getattr rpc stat = %d", stat)
	}
	if d := NewDecoder(body); d.U32() != NFS3ErrBadHandle {
		t.Fatal("bad-handle getattr nfs status not BADHANDLE")
	}
}
