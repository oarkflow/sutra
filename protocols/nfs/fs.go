package nfs

import (
	"encoding/binary"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// AUTH_SYS, MOUNT v3, and the NFSv3 file procedures over an in-memory
// filesystem.
//
// Honest limits: AUTH_SYS is parsed but never verified — uid/gid/machine
// name are whatever the client claims (that is inherent to AUTH_SYS;
// there is no RPCSEC_GSS/Kerberos here), so permission enforcement
// (mode bits vs claimed uid/gid, on by default) only separates
// cooperating clients, and a claimed uid 0 has full access (no root
// squash). The filesystem is memory-only: writes report FILE_SYNC
// stability but nothing survives a restart, and file handles are
// server-issued ids that are meaningless after restart (clients get
// NFS3ERR_STALE). No READDIRPLUS/READLINK/SYMLINK/LINK/MKNOD/COMMIT
// (PROC_UNAVAIL), no portmapper registration (clients must be told the
// port), and one export. NFSv4 (nfs4.go), NLM locking (nlm.go) and UDP
// transport are subsets; see those files. Not a production nfsd.

// NFSv3 procedure numbers (RFC 1813 section 3.3).
const (
	ProcSetAttr     = 2
	ProcLookup      = 3
	ProcAccess      = 4
	ProcReadLink    = 5
	ProcRead        = 6
	ProcWrite       = 7
	ProcCreate      = 8
	ProcMkdir       = 9
	ProcSymlink     = 10
	ProcMknod       = 11
	ProcRemove      = 12
	ProcRmdir       = 13
	ProcRename      = 14
	ProcLink        = 15
	ProcReadDir     = 16
	ProcReadDirPlus = 17
	ProcFSStat      = 18
	ProcFSInfo      = 19
	ProcPathConf    = 20
	ProcCommit      = 21
)

// MOUNT v3 procedure numbers (RFC 1813 appendix I).
const (
	MountProcNull    = 0
	MountProcMnt     = 1
	MountProcDump    = 2
	MountProcUmnt    = 3
	MountProcUmntAll = 4
	MountProcExport  = 5
)

// NFS3 status codes (nfsstat3) used by this subset.
const (
	NFS3ErrNoEnt       = 2
	NFS3ErrIO          = 5
	NFS3ErrAcces       = 13
	NFS3ErrExist       = 17
	NFS3ErrNotDir      = 20
	NFS3ErrIsDir       = 21
	NFS3ErrInval       = 22
	NFS3ErrFBig        = 27
	NFS3ErrNoSpc       = 28
	NFS3ErrROFS        = 30
	NFS3ErrNameTooLong = 63
	NFS3ErrNotEmpty    = 66
	NFS3ErrStale       = 70
	NFS3ErrBadHandle   = 10001
	NFS3ErrBadCookie   = 10003
	NFS3ErrNotSupp     = 10004
)

// MOUNT status codes (mountstat3).
const (
	MountOK           = 0
	MountErrPerm      = 1
	MountErrNoEnt     = 2
	MountErrAcces     = 13
	MountErrNotDir    = 20
	MountErrInval     = 22
	MountErrNameTooLg = 63
	MountErrNotSupp   = 10004
)

// File types (ftype3).
const (
	NF3Reg = 1
	NF3Dir = 2
)

// ACCESS3 mask bits.
const (
	AccessRead    = 0x0001
	AccessModify  = 0x0002
	AccessExtend  = 0x0004
	AccessExecute = 0x0008
	AccessDelete  = 0x0010
	AccessLookup  = 0x0020
)

// CREATE mode (createmode3).
const (
	CreateUnchecked = 0
	CreateGuarded   = 1
	CreateExclusive = 2
)

// --- AUTH_SYS (RFC 5531 section 8.2) ---------------------------------------

// AuthSysCred is a parsed AUTH_SYS credential. Every field is claimed by
// the client and unverified — see the limits note above.
type AuthSysCred struct {
	Stamp       uint32
	MachineName string
	UID         uint32
	GID         uint32
	AuxGIDs     []uint32
}

// ParseAuthSys parses an AUTH_SYS credential body (the opaque bytes
// after the flavor in an RPC call header).
func ParseAuthSys(body []byte) (*AuthSysCred, error) {
	d := NewDecoder(body)
	a := &AuthSysCred{Stamp: d.U32(), MachineName: d.String()}
	a.UID = d.U32()
	a.GID = d.U32()
	n := d.U32()
	if d.Err() == nil && n > 16 {
		// RFC 5531 caps auxiliary gids at 16.
		return nil, fmt.Errorf("%w: auth_sys aux gid count %d > 16", kernel.ErrMalformed, n)
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		a.AuxGIDs = append(a.AuxGIDs, d.U32())
	}
	if err := d.Err(); err != nil {
		return nil, err
	}
	return a, nil
}

// EncodeAuthSys serializes an AUTH_SYS credential body, for clients and
// tests.
func EncodeAuthSys(a *AuthSysCred) []byte {
	e := &Encoder{}
	e.U32(a.Stamp).String(a.MachineName).U32(a.UID).U32(a.GID)
	e.U32(uint32(len(a.AuxGIDs)))
	for _, gid := range a.AuxGIDs {
		e.U32(gid)
	}
	return e.B
}

// AuthSys returns the call's parsed AUTH_SYS credential, or (nil, nil)
// when the credential flavor is not AUTH_SYS.
func (c *Call) AuthSys() (*AuthSysCred, error) {
	if c.CredFlavor != AuthSys {
		return nil, nil
	}
	return ParseAuthSys(c.CredBody)
}

// --- in-memory filesystem ----------------------------------------------------

type node struct {
	id    uint64
	path  string // clean absolute, "/" is root
	isDir bool
	data  []byte
	mode  uint32 // permission bits only (0o7777 mask)
	uid   uint32
	gid   uint32
	mtime time.Time
}

type memFS struct {
	mu     sync.Mutex
	nodes  map[string]*node
	byID   map[uint64]string
	nextID uint64
	modes  seedModes
}

func cleanFSPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// seedModes configures seeded node modes. Defaults are deliberately
// permissive (export root and seeded dirs 0777, seeded files 0666,
// owner uid/gid 0) so test fixtures are usable by any claimed uid;
// created nodes are owned by their creator with mode 0644/0755 (or the
// requested sattr), which is where enforcement bites. Operators can
// tighten via Options.
type seedModes struct {
	root, dir, file uint32
}

func (m seedModes) withDefaults() seedModes {
	if m.root == 0 {
		m.root = 0o777
	}
	if m.dir == 0 {
		m.dir = 0o777
	}
	if m.file == 0 {
		m.file = 0o666
	}
	return m
}

func newMemFS(seed map[string][]byte, seedDirs []string) *memFS {
	return newMemFSModes(seed, seedDirs, seedModes{})
}

func newMemFSModes(seed map[string][]byte, seedDirs []string, modes seedModes) *memFS {
	modes = modes.withDefaults()
	fs := &memFS{nodes: map[string]*node{}, byID: map[uint64]string{}, nextID: 1,
		modes: modes}
	now := time.Now()
	root := &node{id: 1, path: "/", isDir: true, mode: modes.root, mtime: now}
	fs.nodes["/"] = root
	fs.byID[1] = "/"
	for _, d := range seedDirs {
		fs.mkdirAllLocked(cleanFSPath(d), now)
	}
	for name, content := range seed {
		p := cleanFSPath(name)
		if p == "/" {
			continue
		}
		fs.mkdirAllLocked(path.Dir(p), now)
		n := fs.newNodeLocked(p, false, now)
		n.mode = modes.file
		n.data = append([]byte(nil), content...)
	}
	return fs
}

func (fs *memFS) newNodeLocked(p string, isDir bool, now time.Time) *node {
	fs.nextID++
	mode := uint32(0o644)
	if isDir {
		mode = 0o755
	}
	n := &node{id: fs.nextID, path: p, isDir: isDir, mode: mode, mtime: now}
	fs.nodes[p] = n
	fs.byID[n.id] = p
	return n
}

func (fs *memFS) mkdirAllLocked(p string, now time.Time) {
	if p == "/" || p == "." {
		return
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := ""
	for _, part := range parts {
		cur += "/" + part
		if _, ok := fs.nodes[cur]; !ok {
			n := fs.newNodeLocked(cur, true, now)
			n.mode = fs.modes.withDefaults().dir
		}
	}
}

// handle encodes a node id as an opaque file handle. Handles are only
// meaningful to the issuing server instance.
func (n *node) handle() []byte {
	return binary.BigEndian.AppendUint64(nil, n.id)
}

// RootFileHandle returns the file handle of the export root, for
// tooling/tests that skip MOUNT. Real clients should use the handle
// returned by MOUNT MNT.
func RootFileHandle() []byte {
	return binary.BigEndian.AppendUint64(nil, 1)
}

func (fs *memFS) byHandleLocked(fh []byte) (*node, uint32) {
	if len(fh) != 8 {
		return nil, NFS3ErrBadHandle
	}
	id := binary.BigEndian.Uint64(fh)
	p, ok := fs.byID[id]
	if !ok {
		return nil, NFS3ErrStale
	}
	n := fs.nodes[p]
	if n == nil {
		return nil, NFS3ErrStale
	}
	return n, NFS3OK
}

func (fs *memFS) childrenLocked(dir string) []*node {
	var out []*node
	for p, n := range fs.nodes {
		if p != dir && path.Dir(p) == dir {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func validName(name string) bool {
	return name != "" && !strings.Contains(name, "/") && len(name) <= 255
}

// --- XDR result helpers ------------------------------------------------------

func encodeFattr(e *Encoder, n *node) {
	typ := uint32(NF3Reg)
	mode := uint32(0o100000) | n.mode
	var size uint64
	if n.isDir {
		typ = NF3Dir
		mode = 0o040000 | n.mode
	} else {
		size = uint64(len(n.data))
	}
	e.U32(typ).U32(mode).U32(1) // type, mode, nlink
	e.U32(n.uid).U32(n.gid)
	e.U64(size).U64(size) // size, used
	e.U32(0).U32(0)       // rdev
	e.U64(1).U64(n.id)    // fsid, fileid
	sec := uint32(n.mtime.Unix())
	e.U32(sec).U32(0) // atime (synthetic: = mtime)
	e.U32(sec).U32(0) // mtime
	e.U32(sec).U32(0) // ctime
}

func encodePostOpAttr(e *Encoder, n *node) {
	if n == nil {
		e.Bool(false)
		return
	}
	e.Bool(true)
	encodeFattr(e, n)
}

// encodeWCC writes wcc_data with no "before" attributes (allowed by
// RFC 1813) and the node's current attributes as "after".
func encodeWCC(e *Encoder, n *node) {
	e.Bool(false) // before: absent
	encodePostOpAttr(e, n)
}

type sattr struct {
	mode       *uint32
	uid        *uint32
	gid        *uint32
	size       *uint64
	mtime      *time.Time
	setMtimeTo bool // SET_TO_SERVER_TIME
}

func parseSattr(d *Decoder) sattr {
	var s sattr
	if d.Bool() {
		v := d.U32()
		s.mode = &v
	}
	if d.Bool() {
		v := d.U32()
		s.uid = &v
	}
	if d.Bool() {
		v := d.U32()
		s.gid = &v
	}
	if d.Bool() {
		v := d.U64()
		s.size = &v
	}
	// atime: parsed, not stored (atime is synthetic here).
	switch d.U32() {
	case 2: // SET_TO_CLIENT_TIME
		d.U32()
		d.U32()
	}
	switch d.U32() { // mtime
	case 1: // SET_TO_SERVER_TIME
		s.setMtimeTo = true
	case 2:
		sec, nsec := d.U32(), d.U32()
		t := time.Unix(int64(sec), int64(nsec))
		s.mtime = &t
	}
	return s
}

func (s sattr) apply(n *node) {
	if s.mode != nil {
		n.mode = *s.mode & 0o7777
	}
	if s.uid != nil {
		n.uid = *s.uid
	}
	if s.gid != nil {
		n.gid = *s.gid
	}
	if s.size != nil && !n.isDir {
		if *s.size < uint64(len(n.data)) {
			n.data = n.data[:*s.size]
		} else if *s.size > uint64(len(n.data)) {
			grown := make([]byte, *s.size)
			copy(grown, n.data)
			n.data = grown
		}
	}
	if s.mtime != nil {
		n.mtime = *s.mtime
	} else if s.setMtimeTo {
		n.mtime = time.Now()
	}
}

// --- AUTH_SYS caller identity + mode-bit permission checks ---

// Permission bits for caller.can.
const (
	permRead    = 4
	permWrite   = 2
	permExecute = 1
)

// caller is the claimed identity from AUTH_SYS. It is unverified: any
// client can claim any uid, including 0 (full access, no root squash).
// Enforcement therefore separates cooperating clients only.
type caller struct {
	uid, gid uint32
	auxGIDs  []uint32
	authSys  bool
}

// nobodyUID is the identity used for AUTH_NONE / unparseable creds.
const nobodyUID = 65534

func callerOf(call *Call) caller {
	if auth, err := call.AuthSys(); err == nil && auth != nil {
		return caller{uid: auth.UID, gid: auth.GID, auxGIDs: auth.AuxGIDs, authSys: true}
	}
	return caller{uid: nobodyUID, gid: nobodyUID}
}

// can reports whether the caller has all of want (permRead/Write/
// Execute bits) on n by Unix mode-bit rules: owner, then group
// (primary or auxiliary gid), then other. Claimed uid 0 bypasses.
func (c caller) can(n *node, want uint32) bool {
	if n == nil {
		return false
	}
	if c.uid == 0 {
		return true
	}
	var have uint32
	switch {
	case c.uid == n.uid:
		have = n.mode >> 6 & 7
	case c.gid == n.gid || containsU32(c.auxGIDs, n.gid):
		have = n.mode >> 3 & 7
	default:
		have = n.mode & 7
	}
	return have&want == want
}

func containsU32(list []uint32, v uint32) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
