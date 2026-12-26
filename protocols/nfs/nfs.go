// Package nfs implements a subset of ONC RPC (RFC 5531) + XDR (RFC 4506)
// as used by NFS: XDR codec helpers, the RPC call/reply headers,
// AUTH_SYS credential parsing, MOUNT v3, NFSv3 NULL/GETATTR/SETATTR/
// LOOKUP/ACCESS/READ/WRITE/CREATE/MKDIR/REMOVE/RMDIR/RENAME/READDIR/
// FSSTAT/FSINFO, an NFSv4 COMPOUND subset (nfs4.go), and an NLM locking
// subset (nlm.go), over an in-memory filesystem, served over TCP record
// marking or UDP datagrams.
//
// Honest subset: AUTH_SYS is parsed but never verified (claimed uid/gid
// are trusted as-is; no RPCSEC_GSS), so mode-bit permission enforcement
// against the claimed uid/gid (on by default) separates cooperating
// clients only and claimed uid 0 has full access. The filesystem is
// memory-only (writes claim FILE_SYNC but nothing is durable), file
// handles die with the server instance, seeded files/dirs are
// world-writable by default (see Options), and there is no
// READDIRPLUS, symlink/link procedures, COMMIT, delegation, or
// portmapper registration. Unknown procedures get PROC_UNAVAIL. It is
// a wire-shape subset, not a production nfsd.
package nfs

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: Linux nfsd, rpcinfo, raw-wire tests
protocol nfs {
  version "3-subset"
  bearer tcp:2049
  security auth_none | auth_sys | rpcsec_gss_native
  framing rpc_record_marking_xdr
  message rpc_call { xid u32be; msg_type u32be; rpcvers u32be; prog u32be; vers u32be; proc u32be; cred opaque; verf opaque }
  map null -> control.ping
  map getattr -> file.stat
  map read -> file.read
  map write -> file.write
  compliance { max_record: 1mb }
}
`

// RPC/NFS constants.
const (
	MsgCall  = 0
	MsgReply = 1

	ReplyAccepted = 0
	ReplyDenied   = 1

	AcceptSuccess      = 0
	AcceptProgUnavail  = 1
	AcceptProgMismatch = 2
	AcceptProcUnavail  = 3
	AcceptGarbageArgs  = 4

	AuthNone = 0
	AuthSys  = 1

	ProgNFS   = 100003
	ProgMount = 100005

	ProcNull    = 0
	ProcGetAttr = 1 // NFSv3
)

// --- XDR codec (RFC 4506): big-endian, 4-byte alignment -------------------

// Encoder accumulates XDR-encoded values.
type Encoder struct{ B []byte }

// U32 appends an unsigned 32-bit integer.
func (e *Encoder) U32(v uint32) *Encoder {
	e.B = binary.BigEndian.AppendUint32(e.B, v)
	return e
}

// I32 appends a signed 32-bit integer.
func (e *Encoder) I32(v int32) *Encoder { return e.U32(uint32(v)) }

// U64 appends an unsigned hyper (64-bit) integer.
func (e *Encoder) U64(v uint64) *Encoder {
	e.B = binary.BigEndian.AppendUint64(e.B, v)
	return e
}

// Hyper appends a signed hyper (64-bit) integer.
func (e *Encoder) Hyper(v int64) *Encoder { return e.U64(uint64(v)) }

// Bool appends an XDR boolean (u32 0/1).
func (e *Encoder) Bool(v bool) *Encoder {
	if v {
		return e.U32(1)
	}
	return e.U32(0)
}

func pad4(n int) int { return (4 - n%4) % 4 }

// OpaqueFixed appends fixed-length opaque data with 4-byte padding.
func (e *Encoder) OpaqueFixed(b []byte) *Encoder {
	e.B = append(e.B, b...)
	e.B = append(e.B, make([]byte, pad4(len(b)))...)
	return e
}

// OpaqueVar appends variable-length opaque data: u32 length, bytes, pad.
func (e *Encoder) OpaqueVar(b []byte) *Encoder {
	e.U32(uint32(len(b)))
	return e.OpaqueFixed(b)
}

// String appends an XDR string (same wire shape as variable opaque).
func (e *Encoder) String(s string) *Encoder { return e.OpaqueVar([]byte(s)) }

// Decoder reads XDR values with bounds checking; the first error sticks.
type Decoder struct {
	B   []byte
	off int
	err error
}

// NewDecoder wraps b.
func NewDecoder(b []byte) *Decoder { return &Decoder{B: b} }

// Err returns the first decode error, if any.
func (d *Decoder) Err() error { return d.err }

// Remaining returns unread bytes.
func (d *Decoder) Remaining() []byte {
	if d.off > len(d.B) {
		return nil
	}
	return d.B[d.off:]
}

func (d *Decoder) need(n int) bool {
	if d.err != nil {
		return false
	}
	if len(d.B)-d.off < n {
		d.err = fmt.Errorf("%w: truncated xdr value", kernel.ErrMalformed)
		return false
	}
	return true
}

// U32 reads an unsigned 32-bit integer.
func (d *Decoder) U32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(d.B[d.off:])
	d.off += 4
	return v
}

// I32 reads a signed 32-bit integer.
func (d *Decoder) I32() int32 { return int32(d.U32()) }

// U64 reads an unsigned hyper integer.
func (d *Decoder) U64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(d.B[d.off:])
	d.off += 8
	return v
}

// Hyper reads a signed hyper integer.
func (d *Decoder) Hyper() int64 { return int64(d.U64()) }

// Bool reads an XDR boolean.
func (d *Decoder) Bool() bool { return d.U32() != 0 }

// OpaqueFixed reads n bytes of fixed opaque data, skipping padding.
func (d *Decoder) OpaqueFixed(n int) []byte {
	if n < 0 || !d.need(n+pad4(n)) {
		if d.err == nil {
			d.err = fmt.Errorf("%w: bad xdr opaque length", kernel.ErrMalformed)
		}
		return nil
	}
	out := append([]byte(nil), d.B[d.off:d.off+n]...)
	d.off += n + pad4(n)
	return out
}

// OpaqueVar reads variable-length opaque data.
func (d *Decoder) OpaqueVar() []byte {
	n := d.U32()
	if d.err != nil {
		return nil
	}
	if n > 16<<20 {
		d.err = fmt.Errorf("%w: xdr opaque too large %d", kernel.ErrMalformed, n)
		return nil
	}
	return d.OpaqueFixed(int(n))
}

// String reads an XDR string.
func (d *Decoder) String() string { return string(d.OpaqueVar()) }

// --- RPC call/reply headers (RFC 5531) ------------------------------------

// Call is a decoded RPC call header; Args holds the procedure arguments.
type Call struct {
	XID        uint32
	RPCVers    uint32
	Prog       uint32
	Vers       uint32
	Proc       uint32
	CredFlavor uint32
	CredBody   []byte
	VerfFlavor uint32
	VerfBody   []byte
	Args       []byte
}

// EncodeCall serializes an RPC call (AUTH_NONE credentials if unset).
func EncodeCall(c Call) []byte {
	e := &Encoder{}
	e.U32(c.XID).U32(MsgCall)
	vers := c.RPCVers
	if vers == 0 {
		vers = 2
	}
	e.U32(vers).U32(c.Prog).U32(c.Vers).U32(c.Proc)
	e.U32(c.CredFlavor).OpaqueVar(c.CredBody)
	e.U32(c.VerfFlavor).OpaqueVar(c.VerfBody)
	return append(e.B, c.Args...)
}

// DecodeCall parses an RPC call header, leaving procedure args in Args.
func DecodeCall(b []byte) (*Call, error) {
	d := NewDecoder(b)
	c := &Call{XID: d.U32()}
	if msgType := d.U32(); d.Err() == nil && msgType != MsgCall {
		return nil, fmt.Errorf("%w: rpc message type %d is not a call", kernel.ErrMalformed, msgType)
	}
	c.RPCVers = d.U32()
	c.Prog = d.U32()
	c.Vers = d.U32()
	c.Proc = d.U32()
	c.CredFlavor = d.U32()
	c.CredBody = d.OpaqueVar()
	c.VerfFlavor = d.U32()
	c.VerfBody = d.OpaqueVar()
	if err := d.Err(); err != nil {
		return nil, err
	}
	if c.RPCVers != 2 {
		return nil, fmt.Errorf("%w: unsupported rpc version %d", kernel.ErrMalformed, c.RPCVers)
	}
	c.Args = append([]byte(nil), d.Remaining()...)
	return c, nil
}

// EncodeReply serializes an accepted RPC reply: xid, REPLY, MSG_ACCEPTED,
// AUTH_NONE verifier, accept status, then body.
func EncodeReply(xid, acceptStat uint32, body []byte) []byte {
	e := &Encoder{}
	e.U32(xid).U32(MsgReply).U32(ReplyAccepted)
	e.U32(AuthNone).OpaqueVar(nil) // verifier
	e.U32(acceptStat)
	return append(e.B, body...)
}

// EncodeDeniedReply serializes a denied RPC reply (RPC version mismatch
// shape: reject status 0 = RPC_MISMATCH, low/high versions).
func EncodeDeniedReply(xid uint32) []byte {
	e := &Encoder{}
	e.U32(xid).U32(MsgReply).U32(ReplyDenied)
	e.U32(0).U32(2).U32(2) // RPC_MISMATCH, low=2, high=2
	return e.B
}

// DecodeReply parses a reply header, returning xid, accept status, body.
func DecodeReply(b []byte) (xid, acceptStat uint32, body []byte, err error) {
	d := NewDecoder(b)
	xid = d.U32()
	msgType := d.U32()
	replyStat := d.U32()
	if d.Err() != nil {
		return 0, 0, nil, d.Err()
	}
	if msgType != MsgReply {
		return 0, 0, nil, fmt.Errorf("%w: rpc message type %d is not a reply", kernel.ErrMalformed, msgType)
	}
	if replyStat != ReplyAccepted {
		return xid, 0, nil, fmt.Errorf("%w: rpc reply denied", kernel.ErrMalformed)
	}
	_ = d.U32()       // verifier flavor
	_ = d.OpaqueVar() // verifier body
	acceptStat = d.U32()
	if d.Err() != nil {
		return 0, 0, nil, d.Err()
	}
	return xid, acceptStat, append([]byte(nil), d.Remaining()...), nil
}

// --- NFSv3 GETATTR subset --------------------------------------------------

// NFS status codes used here.
const (
	NFS3OK      = 0
	NFS3ErrPerm = 1
)

// EncodeGetAttrResult builds a GETATTR3res: status, and on success a
// synthetic fattr3 for a regular file of the given size. Times are zero
// (epoch) in this subset; mode 0100644, one link, uid/gid 0.
func EncodeGetAttrResult(status uint32, size uint64) []byte {
	e := &Encoder{}
	e.U32(status)
	if status != NFS3OK {
		return e.B
	}
	e.U32(1)        // type: NF3REG
	e.U32(0o100644) // mode
	e.U32(1)        // nlink
	e.U32(0).U32(0) // uid, gid
	e.U64(size)     // size
	e.U64(size)     // used
	e.U32(0).U32(0) // rdev specdata1/2
	e.U64(1)        // fsid
	e.U64(1)        // fileid
	e.U32(0).U32(0) // atime sec/nsec
	e.U32(0).U32(0) // mtime
	e.U32(0).U32(0) // ctime
	return e.B
}

// ParseGetAttrArgs extracts the file handle from GETATTR3args.
func ParseGetAttrArgs(args []byte) ([]byte, error) {
	d := NewDecoder(args)
	fh := d.OpaqueVar()
	if err := d.Err(); err != nil {
		return nil, err
	}
	return fh, nil
}

// --- TCP record-marking server ---------------------------------------------

// MaxRecord bounds one reassembled RPC record.
const MaxRecord = 1 << 20

// ReadRecord reads one RPC record (fragment headers reassembled).
func ReadRecord(r io.Reader) ([]byte, error) {
	var out []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		v := binary.BigEndian.Uint32(hdr[:])
		last := v&0x80000000 != 0
		n := int(v & 0x7fffffff)
		if n > MaxRecord || len(out)+n > MaxRecord {
			return nil, fmt.Errorf("%w: rpc record too large", kernel.ErrTooLarge)
		}
		frag := make([]byte, n)
		if _, err := io.ReadFull(r, frag); err != nil {
			return nil, err
		}
		out = append(out, frag...)
		if last {
			return out, nil
		}
	}
}

// WriteRecord writes b as a single last fragment.
func WriteRecord(w io.Writer, b []byte) error {
	hdr := binary.BigEndian.AppendUint32(nil, 0x80000000|uint32(len(b)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// Options configures the server.
type Options struct {
	// Files seeds the in-memory filesystem (path -> contents); parent
	// directories are created implicitly. Shared across connections
	// and mutated by WRITE/CREATE/REMOVE/... for the listener's life.
	Files map[string][]byte
	// Dirs seeds empty directories.
	Dirs []string
	// Export is the single MOUNT export path. Default "/export".
	Export string
	// ReadOnly rejects mutating procedures with NFS3ERR_ROFS.
	ReadOnly bool
	// NoPermissionEnforcement disables mode-bit checks against the
	// claimed AUTH_SYS uid/gid. By default checks are enforced:
	// read/write/execute(lookup) on the relevant node/parent, created
	// nodes owned by the caller. AUTH_SYS is unverified, so this is
	// separation between cooperating clients, not security against a
	// client that claims uid 0.
	NoPermissionEnforcement bool
	// Seed modes (permission bits). Zero defaults: export root and
	// seeded directories 0777, seeded files 0666, owner uid/gid 0 —
	// permissive fixtures; tighten here if the export must start
	// restrictive. Created nodes always get 0644/0755 or sattr mode.
	RootMode     uint32
	SeedDirMode  uint32
	SeedFileMode uint32
	// EnableDelegations grants NFSv4 read/write delegations on OPEN
	// (and WANT_DELEGATION) when uncontended. Default off: OPEN
	// always returns DELEGATE_NONE (legal, and what existing
	// clients/tests here expect). Recall is delivered via
	// OnDelegationRecall (no backchannel transport in this subset).
	EnableDelegations bool
	// OnDelegationRecall, if set, is called when a delegation must
	// be recalled (conflicting open/remove/write by another owner).
	// It runs under the filesystem lock: keep it fast/non-blocking.
	// The delegation stays marked recalled until DELEGRETURN; the
	// conflicting operation proceeds without waiting (documented
	// subset choice — a real server waits for return or lease expiry).
	OnDelegationRecall func(path string, delegationType uint32)
	// NLMBlocking enables blocking NLM locks: LOCK with block=true
	// that conflicts is queued (NLMBlocked) and granted later with
	// a GRANTED callback when the holder releases. Default off:
	// conflicting LOCK is DENIED with the holder (legacy behavior).
	NLMBlocking bool
	// NLMCallbackPort is the UDP port on the lock client's host to
	// send the NLM GRANTED callback RPC to (program 100021 v4,
	// proc GRANTED). 0 = no wire callback (hook only).
	NLMCallbackPort int
	// OnNLMGranted, if set, is called when a queued blocking lock
	// is granted (in addition to any wire callback).
	OnNLMGranted func(caller string, cookie []byte)
	// OnNSMNotify, if set, is called on NSM NOTIFY / SIMU_CRASH
	// for each monitored host (in addition to dropping its locks).
	OnNSMNotify func(name string, state int32)
}

func (o Options) withDefaults() Options {
	if o.Export == "" {
		o.Export = "/export"
	}
	o.Export = cleanFSPath(o.Export)
	return o
}

type nfsServer struct {
	h    kernel.Handler
	opts Options
	fs   *memFS
	verf [8]byte // write verifier; random per instance

	mu     sync.Mutex
	mounts map[string]bool // "remote\x00path" for MOUNT DUMP

	// NFSv4 state (guarded by fs.mu during COMPOUND execution).
	v4Opens   map[uint64]*v4Open
	v4NextID  uint64
	v4Clients map[uint64]*v4Client
	// NLM lock table (guarded by nlmMu; always taken after fs.mu).
	nlmMu    sync.Mutex
	nlmLocks []*nlmLock
	nlmQueue []*nlmQueued // blocking locks awaiting grant (nlmMu)
	// NSM monitor table (guarded by nlmMu).
	nsmMonitors map[string][]nsmMonitor
	nsmState    int32
	// NFSv4.1 sessions + delegations (guarded by fs.mu during
	// COMPOUND execution, like v4Opens).
	v41Clients  map[uint64]*v41Client
	v41Sessions map[[16]byte]*v41Session
	v4Delegs    map[uint64]*v4Delegation
}

// Serve binds addr and serves MOUNT v3 + the NFSv3 subset over TCP
// record marking in a goroutine, with an empty filesystem. Caller
// closes the listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with a seeded filesystem / export options.
// GETATTR and the mutating procedures are forwarded to h (if non-nil)
// as file.stat / file.write / file.create / file.remove / file.mkdir /
// file.rmdir / file.rename with the path as Target and, when the client
// sent AUTH_SYS, uid/gid/machine in Metadata (claimed, unverified). A
// handler error maps to NFS3ERR_PERM and the operation is not applied
// (GETATTR included).
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := newNFSServer(h, opts)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(c)
		}
	}()
	return ln, nil
}

func newNFSServer(h kernel.Handler, opts Options) *nfsServer {
	opts = opts.withDefaults()
	srv := &nfsServer{h: h, opts: opts,
		fs: newMemFSModes(opts.Files, opts.Dirs, seedModes{
			root: opts.RootMode, dir: opts.SeedDirMode, file: opts.SeedFileMode}),
		mounts:      map[string]bool{},
		v4Opens:     map[uint64]*v4Open{},
		v4Clients:   map[uint64]*v4Client{},
		nsmMonitors: map[string][]nsmMonitor{},
		v41Clients:  map[uint64]*v41Client{},
		v41Sessions: map[[16]byte]*v41Session{},
		v4Delegs:    map[uint64]*v4Delegation{}}
	_, _ = rand.Read(srv.verf[:])
	return srv
}

// ServeUDP binds addr and serves the same MOUNT/NFSv3/NFSv4/NLM subset
// over UDP: one RPC call per datagram, one reply datagram (no record
// marking). Caller closes the conn. Honest limits: replies larger than
// the path MTU fragment at IP level, there is no duplicate-request
// cache (a retransmitted WRITE/CREATE executes again — WRITE is
// idempotent here, CREATE may return EXIST), and datagrams over
// 64KiB cannot be received.
func ServeUDP(addr string, h kernel.Handler) (*net.UDPConn, error) {
	return ServeUDPWithOptions(addr, h, Options{})
}

// ServeUDPWithOptions is ServeUDP with seeded filesystem / options.
func ServeUDPWithOptions(addr string, h kernel.Handler, opts Options) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	srv := newNFSServer(h, opts)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Copy: dispatch may retain slices (file data is copied
			// on write, but be safe against buffer reuse).
			rec := append([]byte(nil), buf[:n]...)
			go func() {
				call, err := DecodeCall(rec)
				if err != nil {
					if len(rec) >= 4 {
						xid := binary.BigEndian.Uint32(rec[:4])
						_, _ = conn.WriteToUDP(EncodeDeniedReply(xid), src)
					}
					return
				}
				_, _ = conn.WriteToUDP(srv.dispatch(src.String(), call), src)
			}()
		}
	}()
	return conn, nil
}

// permOK is the mode-bit check used by v3/v4 paths.
func (srv *nfsServer) permOK(call *Call, n *node, want uint32) bool {
	if srv.opts.NoPermissionEnforcement {
		return true
	}
	return callerOf(call).can(n, want)
}

func (srv *nfsServer) serveConn(c net.Conn) {
	defer c.Close()
	remote := c.RemoteAddr().String()
	for {
		rec, err := ReadRecord(c)
		if err != nil {
			return
		}
		call, err := DecodeCall(rec)
		if err != nil {
			// Best effort: if we at least have an xid, deny; else drop.
			if len(rec) >= 4 {
				xid := binary.BigEndian.Uint32(rec[:4])
				_ = WriteRecord(c, EncodeDeniedReply(xid))
			}
			continue
		}
		if err := WriteRecord(c, srv.dispatch(remote, call)); err != nil {
			return
		}
	}
}

func (srv *nfsServer) dispatch(remote string, call *Call) []byte {
	mismatch := func(low, high uint32) []byte {
		e := &Encoder{}
		e.U32(low).U32(high)
		return EncodeReply(call.XID, AcceptProgMismatch, e.B)
	}
	var body []byte
	var garbage bool
	switch call.Prog {
	case ProgMount:
		if call.Vers != 3 {
			return mismatch(3, 3)
		}
		body, garbage = srv.mountProc(remote, call)
	case ProgNFS:
		switch call.Vers {
		case 3:
			body, garbage = srv.nfsProc(call)
		case 4:
			body, garbage = srv.nfs4Proc(call)
		default:
			return mismatch(3, 4)
		}
	case ProgNLM:
		if call.Vers != 4 {
			return mismatch(4, 4)
		}
		body, garbage = srv.nlmProcRemote(remote, call)
	case ProgNSM:
		if call.Vers != 1 {
			return mismatch(1, 1)
		}
		body, garbage = srv.nsmProc(remote, call)
	default:
		return EncodeReply(call.XID, AcceptProgUnavail, nil)
	}
	if garbage {
		return EncodeReply(call.XID, AcceptGarbageArgs, nil)
	}
	if body == nil { // unknown procedure
		return EncodeReply(call.XID, AcceptProcUnavail, nil)
	}
	return EncodeReply(call.XID, AcceptSuccess, body)
}

// notify forwards an operation to the handler; error denies it.
func (srv *nfsServer) notify(call *Call, op, target string, body []byte) error {
	if srv.h == nil {
		return nil
	}
	meta := map[string]string{}
	principal := ""
	if auth, err := call.AuthSys(); err == nil && auth != nil {
		meta["uid"] = fmt.Sprint(auth.UID)
		meta["gid"] = fmt.Sprint(auth.GID)
		meta["machine"] = auth.MachineName
		principal = fmt.Sprint(auth.UID)
	}
	_, err := srv.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "nfs", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Principal: principal, Metadata: meta, Body: body})
	return err
}

// --- MOUNT v3 ---------------------------------------------------------------

func (srv *nfsServer) mountProc(remote string, call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	e := &Encoder{}
	switch call.Proc {
	case MountProcNull:
		return []byte{}, false
	case MountProcMnt:
		dirPath := cleanFSPath(d.String())
		if d.Err() != nil {
			return nil, true
		}
		if dirPath != srv.opts.Export {
			e.U32(MountErrNoEnt)
			return e.B, false
		}
		srv.mu.Lock()
		srv.mounts[remote+"\x00"+dirPath] = true
		srv.mu.Unlock()
		e.U32(MountOK)
		e.OpaqueVar(RootFileHandle())
		e.U32(2).U32(AuthSys).U32(AuthNone) // auth flavors
		return e.B, false
	case MountProcDump:
		srv.mu.Lock()
		keys := make([]string, 0, len(srv.mounts))
		for k := range srv.mounts {
			keys = append(keys, k)
		}
		srv.mu.Unlock()
		for _, k := range keys {
			host, dirPath, _ := strings.Cut(k, "\x00")
			e.Bool(true).String(host).String(dirPath)
		}
		e.Bool(false)
		return e.B, false
	case MountProcUmnt:
		dirPath := cleanFSPath(d.String())
		if d.Err() != nil {
			return nil, true
		}
		srv.mu.Lock()
		delete(srv.mounts, remote+"\x00"+dirPath)
		srv.mu.Unlock()
		return []byte{}, false
	case MountProcUmntAll:
		srv.mu.Lock()
		for k := range srv.mounts {
			if strings.HasPrefix(k, remote+"\x00") {
				delete(srv.mounts, k)
			}
		}
		srv.mu.Unlock()
		return []byte{}, false
	case MountProcExport:
		e.Bool(true).String(srv.opts.Export)
		e.Bool(false) // no group list entries
		e.Bool(false) // no more exports
		return e.B, false
	}
	return nil, false
}

// --- NFSv3 ------------------------------------------------------------------

func statusOnly(status uint32) []byte {
	return (&Encoder{}).U32(status).B
}

func (srv *nfsServer) nfsProc(call *Call) ([]byte, bool) {
	switch call.Proc {
	case ProcNull:
		return []byte{}, false
	case ProcGetAttr:
		return srv.procGetAttr(call)
	case ProcSetAttr:
		return srv.procSetAttr(call)
	case ProcLookup:
		return srv.procLookup(call)
	case ProcAccess:
		return srv.procAccess(call)
	case ProcRead:
		return srv.procRead(call)
	case ProcWrite:
		return srv.procWrite(call)
	case ProcCreate:
		return srv.procCreate(call, false)
	case ProcMkdir:
		return srv.procCreate(call, true)
	case ProcRemove:
		return srv.procRemove(call, false)
	case ProcRmdir:
		return srv.procRemove(call, true)
	case ProcRename:
		return srv.procRename(call)
	case ProcReadDir:
		return srv.procReadDir(call)
	case ProcFSStat:
		return srv.procFSStat(call)
	case ProcFSInfo:
		return srv.procFSInfo(call)
	}
	return nil, false
}

func (srv *nfsServer) procGetAttr(call *Call) ([]byte, bool) {
	fh, err := ParseGetAttrArgs(call.Args)
	if err != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	if status != NFS3OK {
		return statusOnly(status), false
	}
	if err := srv.notify(call, "file.stat", n.path, fh); err != nil {
		return statusOnly(NFS3ErrPerm), false
	}
	e := &Encoder{}
	e.U32(NFS3OK)
	encodeFattr(e, n)
	return e.B, false
}

func (srv *nfsServer) procSetAttr(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fh := d.OpaqueVar()
	attrs := parseSattr(d)
	if d.Bool() { // guard: ctime check, not enforced in this subset
		d.U32()
		d.U32()
	}
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	if status != NFS3OK {
		e.U32(status)
		encodeWCC(e, nil)
		return e.B, false
	}
	if srv.opts.ReadOnly {
		e.U32(NFS3ErrROFS)
		encodeWCC(e, n)
		return e.B, false
	}
	if !srv.opts.NoPermissionEnforcement {
		c := callerOf(call)
		owner := c.uid == 0 || c.uid == n.uid
		if (attrs.mode != nil && !owner) ||
			((attrs.uid != nil || attrs.gid != nil) && c.uid != 0) ||
			(attrs.size != nil && !c.can(n, permWrite)) {
			e.U32(NFS3ErrPerm)
			encodeWCC(e, n)
			return e.B, false
		}
	}
	attrs.apply(n)
	e.U32(NFS3OK)
	encodeWCC(e, n)
	return e.B, false
}

// dirAndName parses the common diropargs3 { dir fh, name }.
func dirAndName(args []byte) (fh []byte, name string, ok bool) {
	d := NewDecoder(args)
	fh = d.OpaqueVar()
	name = d.String()
	return fh, name, d.Err() == nil
}

func (srv *nfsServer) procLookup(call *Call) ([]byte, bool) {
	fh, name, ok := dirAndName(call.Args)
	if !ok {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	dir, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	if status != NFS3OK {
		e.U32(status)
		encodePostOpAttr(e, nil)
		return e.B, false
	}
	if !dir.isDir {
		e.U32(NFS3ErrNotDir)
		encodePostOpAttr(e, dir)
		return e.B, false
	}
	if !srv.permOK(call, dir, permExecute) {
		e.U32(NFS3ErrAcces)
		encodePostOpAttr(e, dir)
		return e.B, false
	}
	var target *node
	switch name {
	case ".":
		target = dir
	case "..":
		target = srv.fs.nodes[path.Dir(dir.path)]
	default:
		if !validName(name) {
			e.U32(NFS3ErrNameTooLong)
			encodePostOpAttr(e, dir)
			return e.B, false
		}
		target = srv.fs.nodes[path.Join(dir.path, name)]
	}
	if target == nil {
		e.U32(NFS3ErrNoEnt)
		encodePostOpAttr(e, dir)
		return e.B, false
	}
	e.U32(NFS3OK)
	e.OpaqueVar(target.handle())
	encodePostOpAttr(e, target)
	encodePostOpAttr(e, dir)
	return e.B, false
}

func (srv *nfsServer) procAccess(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fh := d.OpaqueVar()
	want := d.U32()
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	e.U32(status)
	encodePostOpAttr(e, n)
	if status == NFS3OK {
		granted := want
		if srv.opts.ReadOnly {
			granted &^= AccessModify | AccessExtend | AccessDelete
		}
		if n.isDir {
			granted &^= AccessExecute
		} else {
			granted &^= AccessLookup
		}
		if !srv.opts.NoPermissionEnforcement {
			c := callerOf(call)
			if !c.can(n, permRead) {
				granted &^= AccessRead
			}
			if !c.can(n, permWrite) {
				granted &^= AccessModify | AccessExtend | AccessDelete
			}
			if !c.can(n, permExecute) {
				granted &^= AccessExecute | AccessLookup
			}
		}
		e.U32(granted)
	}
	return e.B, false
}

func (srv *nfsServer) procRead(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fh := d.OpaqueVar()
	offset := d.U64()
	count := d.U32()
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	if status == NFS3OK && n.isDir {
		status = NFS3ErrIsDir
	}
	if status == NFS3OK && !srv.permOK(call, n, permRead) {
		status = NFS3ErrAcces
	}
	e.U32(status)
	encodePostOpAttr(e, n)
	if status != NFS3OK {
		return e.B, false
	}
	var data []byte
	eof := true
	if offset < uint64(len(n.data)) {
		end := offset + uint64(count)
		if end > uint64(len(n.data)) {
			end = uint64(len(n.data))
		}
		data = n.data[offset:end]
		eof = end == uint64(len(n.data))
	}
	e.U32(uint32(len(data))).Bool(eof).OpaqueVar(data)
	return e.B, false
}

func (srv *nfsServer) procWrite(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fh := d.OpaqueVar()
	offset := d.U64()
	_ = d.U32() // count (data length is authoritative)
	_ = d.U32() // stable_how: always reported FILE_SYNC; memory-only
	data := d.OpaqueVar()
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	if status == NFS3OK && n.isDir {
		status = NFS3ErrIsDir
	}
	if status == NFS3OK && srv.opts.ReadOnly {
		status = NFS3ErrROFS
	}
	if status == NFS3OK && !srv.permOK(call, n, permWrite) {
		status = NFS3ErrAcces
	}
	if status == NFS3OK {
		if err := srv.notify(call, "file.write", n.path, data); err != nil {
			status = NFS3ErrPerm
		}
	}
	e.U32(status)
	encodeWCC(e, n)
	if status != NFS3OK {
		return e.B, false
	}
	end := offset + uint64(len(data))
	if end > uint64(len(n.data)) {
		grown := make([]byte, end)
		copy(grown, n.data)
		n.data = grown
	}
	copy(n.data[offset:], data)
	n.mtime = time.Now()
	e.U32(uint32(len(data)))
	e.U32(2) // committed: FILE_SYNC (in memory only — see package doc)
	e.OpaqueFixed(srv.verf[:])
	return e.B, false
}

// procCreate implements CREATE (isDir=false) and MKDIR (isDir=true);
// their argument/result shapes differ slightly (createhow3 vs sattr3,
// post_op_fh vs fh+post_op_attr) and are handled inline.
func (srv *nfsServer) procCreate(call *Call, isDir bool) ([]byte, bool) {
	d := NewDecoder(call.Args)
	dirFH := d.OpaqueVar()
	name := d.String()
	var mode uint32 = CreateUnchecked
	var attrs sattr
	if isDir {
		attrs = parseSattr(d)
	} else {
		mode = d.U32()
		if mode == CreateExclusive {
			d.OpaqueFixed(8) // create verifier, not stored
		} else {
			attrs = parseSattr(d)
		}
	}
	if d.Err() != nil {
		return nil, true
	}
	op := "file.create"
	if isDir {
		op = "file.mkdir"
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	dir, status := srv.fs.byHandleLocked(dirFH)
	e := &Encoder{}
	fail := func(status uint32) ([]byte, bool) {
		e.U32(status)
		encodeWCC(e, dir)
		return e.B, false
	}
	if status != NFS3OK {
		return fail(status)
	}
	if !dir.isDir {
		return fail(NFS3ErrNotDir)
	}
	if !validName(name) || name == "." || name == ".." {
		return fail(NFS3ErrNameTooLong)
	}
	if srv.opts.ReadOnly {
		return fail(NFS3ErrROFS)
	}
	if !srv.permOK(call, dir, permWrite|permExecute) {
		return fail(NFS3ErrAcces)
	}
	targetPath := path.Join(dir.path, name)
	existing := srv.fs.nodes[targetPath]
	if existing != nil {
		switch {
		case isDir:
			return fail(NFS3ErrExist)
		case existing.isDir:
			return fail(NFS3ErrIsDir)
		case mode != CreateUnchecked:
			return fail(NFS3ErrExist)
		}
		// UNCHECKED on an existing file: apply sattr (e.g. truncate).
		if !srv.permOK(call, existing, permWrite) {
			return fail(NFS3ErrAcces)
		}
		if err := srv.notify(call, op, targetPath, nil); err != nil {
			return fail(NFS3ErrPerm)
		}
		attrs.apply(existing)
		existing.mtime = time.Now()
		e.U32(NFS3OK)
		e.Bool(true).OpaqueVar(existing.handle())
		encodePostOpAttr(e, existing)
		encodeWCC(e, dir)
		return e.B, false
	}
	if err := srv.notify(call, op, targetPath, nil); err != nil {
		return fail(NFS3ErrPerm)
	}
	n := srv.fs.newNodeLocked(targetPath, isDir, time.Now())
	c := callerOf(call)
	n.uid, n.gid = c.uid, c.gid
	attrs.apply(n)
	if c.uid != 0 {
		// Non-root creators cannot give the node away via sattr.
		n.uid, n.gid = c.uid, c.gid
	}
	dir.mtime = time.Now()
	e.U32(NFS3OK)
	if isDir {
		e.OpaqueVar(n.handle())
	} else {
		e.Bool(true).OpaqueVar(n.handle())
	}
	encodePostOpAttr(e, n)
	encodeWCC(e, dir)
	return e.B, false
}

func (srv *nfsServer) procRemove(call *Call, isDir bool) ([]byte, bool) {
	fh, name, ok := dirAndName(call.Args)
	if !ok {
		return nil, true
	}
	op := "file.remove"
	if isDir {
		op = "file.rmdir"
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	dir, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	fail := func(status uint32) ([]byte, bool) {
		e.U32(status)
		encodeWCC(e, dir)
		return e.B, false
	}
	if status != NFS3OK {
		return fail(status)
	}
	if !dir.isDir {
		return fail(NFS3ErrNotDir)
	}
	if srv.opts.ReadOnly {
		return fail(NFS3ErrROFS)
	}
	if !srv.permOK(call, dir, permWrite|permExecute) {
		return fail(NFS3ErrAcces)
	}
	targetPath := path.Join(dir.path, name)
	target := srv.fs.nodes[targetPath]
	if target == nil || targetPath == "/" {
		return fail(NFS3ErrNoEnt)
	}
	if isDir && !target.isDir {
		return fail(NFS3ErrNotDir)
	}
	if !isDir && target.isDir {
		return fail(NFS3ErrIsDir)
	}
	if target.isDir && len(srv.fs.childrenLocked(targetPath)) > 0 {
		return fail(NFS3ErrNotEmpty)
	}
	if err := srv.notify(call, op, targetPath, nil); err != nil {
		return fail(NFS3ErrPerm)
	}
	delete(srv.fs.nodes, targetPath)
	delete(srv.fs.byID, target.id)
	dir.mtime = time.Now()
	e.U32(NFS3OK)
	encodeWCC(e, dir)
	return e.B, false
}

func (srv *nfsServer) procRename(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fromFH := d.OpaqueVar()
	fromName := d.String()
	toFH := d.OpaqueVar()
	toName := d.String()
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	fromDir, status := srv.fs.byHandleLocked(fromFH)
	toDir, status2 := srv.fs.byHandleLocked(toFH)
	e := &Encoder{}
	fail := func(status uint32) ([]byte, bool) {
		e.U32(status)
		encodeWCC(e, fromDir)
		encodeWCC(e, toDir)
		return e.B, false
	}
	if status != NFS3OK {
		return fail(status)
	}
	if status2 != NFS3OK {
		return fail(status2)
	}
	if !fromDir.isDir || !toDir.isDir {
		return fail(NFS3ErrNotDir)
	}
	if srv.opts.ReadOnly {
		return fail(NFS3ErrROFS)
	}
	if !srv.permOK(call, fromDir, permWrite|permExecute) ||
		!srv.permOK(call, toDir, permWrite|permExecute) {
		return fail(NFS3ErrAcces)
	}
	if !validName(fromName) || !validName(toName) {
		return fail(NFS3ErrNameTooLong)
	}
	fromPath := path.Join(fromDir.path, fromName)
	toPath := path.Join(toDir.path, toName)
	src := srv.fs.nodes[fromPath]
	if src == nil {
		return fail(NFS3ErrNoEnt)
	}
	if fromPath == toPath {
		e.U32(NFS3OK)
		encodeWCC(e, fromDir)
		encodeWCC(e, toDir)
		return e.B, false
	}
	if src.isDir && strings.HasPrefix(toPath, fromPath+"/") {
		return fail(NFS3ErrInval) // cannot move a directory into itself
	}
	if dst := srv.fs.nodes[toPath]; dst != nil {
		switch {
		case src.isDir && !dst.isDir:
			return fail(NFS3ErrNotDir)
		case !src.isDir && dst.isDir:
			return fail(NFS3ErrIsDir)
		case dst.isDir && len(srv.fs.childrenLocked(toPath)) > 0:
			return fail(NFS3ErrNotEmpty)
		}
		delete(srv.fs.nodes, toPath)
		delete(srv.fs.byID, dst.id)
	}
	if err := srv.notify(call, "file.rename", fromPath, []byte(toPath)); err != nil {
		return fail(NFS3ErrPerm)
	}
	// Re-key the node and any descendants; ids (handles) stay valid.
	type move struct {
		old, new string
		n        *node
	}
	var moves []move
	for p, n := range srv.fs.nodes {
		if p == fromPath || strings.HasPrefix(p, fromPath+"/") {
			moves = append(moves, move{p, toPath + strings.TrimPrefix(p, fromPath), n})
		}
	}
	for _, m := range moves {
		delete(srv.fs.nodes, m.old)
	}
	for _, m := range moves {
		m.n.path = m.new
		srv.fs.nodes[m.new] = m.n
		srv.fs.byID[m.n.id] = m.new
	}
	now := time.Now()
	fromDir.mtime, toDir.mtime = now, now
	e.U32(NFS3OK)
	encodeWCC(e, fromDir)
	encodeWCC(e, toDir)
	return e.B, false
}

func (srv *nfsServer) procReadDir(call *Call) ([]byte, bool) {
	d := NewDecoder(call.Args)
	fh := d.OpaqueVar()
	cookie := d.U64()
	d.OpaqueFixed(8) // cookie verifier: accepted as-is (see below)
	count := d.U32()
	if d.Err() != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	dir, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	if status == NFS3OK && !dir.isDir {
		status = NFS3ErrNotDir
	}
	if status == NFS3OK && !srv.permOK(call, dir, permRead) {
		status = NFS3ErrAcces
	}
	e.U32(status)
	encodePostOpAttr(e, dir)
	if status != NFS3OK {
		return e.B, false
	}
	// Cookie is an index into the sorted child list. It is not stable
	// under concurrent mutation (no verifier checking in this subset);
	// a cookie past the end is BAD_COOKIE rather than silent EOF.
	children := srv.fs.childrenLocked(dir.path)
	if cookie > uint64(len(children)) {
		// Rebuild the result with the error status.
		e = &Encoder{}
		e.U32(NFS3ErrBadCookie)
		encodePostOpAttr(e, dir)
		return e.B, false
	}
	e.OpaqueFixed(make([]byte, 8)) // cookie verifier (zero)
	used := 0
	i := int(cookie)
	for ; i < len(children); i++ {
		name := path.Base(children[i].path)
		entrySize := 4 + 8 + 4 + len(name) + 8 // bool, fileid, name, cookie
		if used > 0 && used+entrySize > int(count) {
			break
		}
		used += entrySize
		e.Bool(true).U64(children[i].id).String(name).U64(uint64(i + 1))
	}
	e.Bool(false)              // no more entries in this reply
	e.Bool(i >= len(children)) // eof
	return e.B, false
}

func (srv *nfsServer) procFSStat(call *Call) ([]byte, bool) {
	fh, err := ParseGetAttrArgs(call.Args)
	if err != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	e.U32(status)
	encodePostOpAttr(e, n)
	if status != NFS3OK {
		return e.B, false
	}
	var used uint64
	for _, node := range srv.fs.nodes {
		used += uint64(len(node.data))
	}
	const total = 1 << 30 // synthetic 1 GiB filesystem
	free := uint64(total)
	if used < free {
		free -= used
	} else {
		free = 0
	}
	e.U64(total).U64(free).U64(free)         // tbytes, fbytes, abytes
	e.U64(1 << 20).U64(1 << 20).U64(1 << 20) // tfiles, ffiles, afiles (synthetic)
	e.U32(0)                                 // invarsec
	return e.B, false
}

func (srv *nfsServer) procFSInfo(call *Call) ([]byte, bool) {
	fh, err := ParseGetAttrArgs(call.Args)
	if err != nil {
		return nil, true
	}
	srv.fs.mu.Lock()
	defer srv.fs.mu.Unlock()
	n, status := srv.fs.byHandleLocked(fh)
	e := &Encoder{}
	e.U32(status)
	encodePostOpAttr(e, n)
	if status != NFS3OK {
		return e.B, false
	}
	e.U32(1 << 20).U32(1 << 20).U32(4096) // rtmax, rtpref, rtmult
	e.U32(1 << 20).U32(1 << 20).U32(4096) // wtmax, wtpref, wtmult
	e.U32(4096)                           // dtpref
	e.U64(1 << 40)                        // maxfilesize (synthetic)
	e.U32(1).U32(0)                       // time_delta sec/nsec
	e.U32(0x0004 | 0x0008 | 0x0020)       // homogeneous | can-set-time | case-preserving
	return e.B, false
}
