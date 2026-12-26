// Package sftp implements a subset of SFTP version 3
// (draft-ietf-secsh-filexfer): the packet codec and a handle-based
// server over an in-memory file store, served over plain TCP.
//
// Supported: INIT/VERSION (advertising posix-rename@openssh.com,
// statvfs@openssh.com, fstatvfs@openssh.com, limits@openssh.com,
// fsync@openssh.com, hardlink@openssh.com, expand-path@openssh.com
// and copy-data@openssh.com), OPEN, READ, WRITE, CLOSE, STAT,
// LSTAT, FSTAT, SETSTAT, FSETSTAT, OPENDIR, READDIR, REMOVE,
// MKDIR, RMDIR, RENAME, READLINK, SYMLINK, and the EXTENDED
// posix-rename / statvfs / fstatvfs / limits / fsync / hardlink /
// expand-path / copy-data subset, over an in-memory store with
// real directories,
// symlinks and hardlinks (a hardlink shares the node, so writes via
// either name are visible via both; link counts are not reported —
// SFTP v3 ATTRS has no nlink field).
//
// Honest subset: SFTP normally runs inside an SSH session; SSH itself is
// a native-tier protocol (see protocols/native) and is NOT provided
// here — this server speaks raw SFTP packets on a TCP connection, which
// no stock sftp client will talk to without an SSH transport (so there
// is also no authentication: anyone who can reach the port has full
// access to the store). Permissions/ownership/timestamps are stored
// and reported but not enforced; statvfs numbers are derived from
// the store contents (total size synthetic unless Options.
// QuotaBytes is set); fsync flushes through the Options.OnSync /
// Options.Syncer hook when one is configured (with no hook the
// in-memory store has nothing to flush and fsync succeeds after
// handle validation); expand-path expands ~ and ~/ against the
// store root and ~name to /name (no user database); other OpenSSH
// extensions (users-groups, etc.) are not implemented.
package sftp

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: OpenSSH sftp-server (inside SSH), raw-wire tests
protocol sftp {
  version "3"
  bearer tcp_subsystem_of_ssh_native
  security ssh_native
  framing length_u32be_type_u8_request_id_u32be
  message open { filename string; pflags u32be; attrs attrs }
  message read { handle string; offset u64be; len u32be }
  message write { handle string; offset u64be; data string }
  map open -> file.open
  map read -> file.read
  map write -> file.write
  map close -> file.close
  map stat -> file.stat
  compliance { max_packet: 256kb }
}
`

// Packet types (SFTP v3).
const (
	PktInit          = 1
	PktVersion       = 2
	PktOpen          = 3
	PktClose         = 4
	PktRead          = 5
	PktWrite         = 6
	PktLstat         = 7
	PktFstat         = 8
	PktSetstat       = 9
	PktFsetstat      = 10
	PktOpendir       = 11
	PktReaddir       = 12
	PktRemove        = 13
	PktMkdir         = 14
	PktRmdir         = 15
	PktRealpath      = 16
	PktStat          = 17
	PktRename        = 18
	PktReadlink      = 19
	PktSymlink       = 20
	PktExtended      = 200
	PktExtendedReply = 201
	PktStatus        = 101
	PktHandle        = 102
	PktData          = 103
	PktName          = 104
	PktAttrs         = 105
)

// Status codes (SSH_FX_*).
const (
	StatusOK            = 0
	StatusEOF           = 1
	StatusNoSuchFile    = 2
	StatusPermDenied    = 3
	StatusFailure       = 4
	StatusBadMessage    = 5
	StatusOpUnsupported = 8
)

// Open pflags (SSH_FXF_*).
const (
	FlagRead   = 0x00000001
	FlagWrite  = 0x00000002
	FlagAppend = 0x00000004
	FlagCreat  = 0x00000008
	FlagTrunc  = 0x00000010
	FlagExcl   = 0x00000020
)

// MaxPacket bounds one packet payload (excluding the length prefix).
const MaxPacket = 256 << 10

// OpenSSH extension names advertised in VERSION and accepted in
// EXTENDED requests.
const (
	ExtPosixRename = "posix-rename@openssh.com"
	ExtStatvfs     = "statvfs@openssh.com"
	ExtLimits      = "limits@openssh.com"
	ExtFsync       = "fsync@openssh.com"
	ExtHardlink    = "hardlink@openssh.com"
	ExtExpandPath  = "expand-path@openssh.com"
	ExtCopyData    = "copy-data@openssh.com"
	ExtFstatvfs    = "fstatvfs@openssh.com"
)

// limits@openssh.com values. MaxReadLength caps one READ reply's
// data (short reads are normal SFTP); MaxWriteLength is the largest
// WRITE data the packet framing admits with margin. Open handles
// are unlimited, reported as 0 per the extension definition.
const (
	MaxReadLength  = 64 << 10
	MaxWriteLength = MaxPacket - 1024
)

// Packet is one SFTP packet. For request/response types Payload begins
// with the u32 request id; INIT/VERSION have no request id.
type Packet struct {
	Type    uint8
	Payload []byte
}

// EncodePacket frames one packet: u32 length (type+payload), type, payload.
func EncodePacket(typ uint8, payload []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)))
	out = append(out, typ)
	return append(out, payload...)
}

// DecodePacket parses exactly one framed packet from b.
func DecodePacket(b []byte) (Packet, error) {
	if len(b) < 5 {
		return Packet{}, fmt.Errorf("%w: short sftp packet", kernel.ErrMalformed)
	}
	n := int(binary.BigEndian.Uint32(b[0:4]))
	if n < 1 || n > MaxPacket {
		return Packet{}, fmt.Errorf("%w: bad sftp packet length %d", kernel.ErrMalformed, n)
	}
	if len(b) != 4+n {
		return Packet{}, fmt.Errorf("%w: sftp length %d, buffer %d", kernel.ErrMalformed, n, len(b)-4)
	}
	return Packet{Type: b[4], Payload: append([]byte(nil), b[5:]...)}, nil
}

// ReadPacket reads one packet from a stream.
func ReadPacket(r io.Reader) (Packet, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return Packet{}, err
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]))
	if n < 1 || n > MaxPacket {
		return Packet{}, fmt.Errorf("%w: bad sftp packet length %d", kernel.ErrMalformed, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Packet{}, err
	}
	return Packet{Type: buf[0], Payload: buf[1:]}, nil
}

// WritePacket encodes and writes one packet.
func WritePacket(w io.Writer, typ uint8, payload []byte) error {
	_, err := w.Write(EncodePacket(typ, payload))
	return err
}

// --- field helpers ---------------------------------------------------------

type writer struct{ b []byte }

func (w *writer) u32(v uint32) *writer {
	w.b = binary.BigEndian.AppendUint32(w.b, v)
	return w
}
func (w *writer) u64(v uint64) *writer {
	w.b = binary.BigEndian.AppendUint64(w.b, v)
	return w
}
func (w *writer) str(s string) *writer { return w.bytes([]byte(s)) }
func (w *writer) bytes(b []byte) *writer {
	w.u32(uint32(len(b)))
	w.b = append(w.b, b...)
	return w
}

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) u32() uint32 {
	if r.err != nil {
		return 0
	}
	if len(r.b)-r.off < 4 {
		r.err = fmt.Errorf("%w: truncated sftp field", kernel.ErrMalformed)
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}
func (r *reader) u64() uint64 {
	if r.err != nil {
		return 0
	}
	if len(r.b)-r.off < 8 {
		r.err = fmt.Errorf("%w: truncated sftp field", kernel.ErrMalformed)
		return 0
	}
	v := binary.BigEndian.Uint64(r.b[r.off:])
	r.off += 8
	return v
}
func (r *reader) bytes() []byte {
	n := r.u32()
	if r.err != nil {
		return nil
	}
	if uint64(len(r.b)-r.off) < uint64(n) {
		r.err = fmt.Errorf("%w: truncated sftp string", kernel.ErrMalformed)
		return nil
	}
	out := append([]byte(nil), r.b[r.off:r.off+int(n)]...)
	r.off += int(n)
	return out
}
func (r *reader) str() string { return string(r.bytes()) }

// attrs is a parsed ATTRS structure; has* flags record which fields
// were present (SETSTAT semantics: absent = unchanged).
type attrs struct {
	hasSize  bool
	size     uint64
	hasUID   bool
	uid, gid uint32
	hasPerm  bool
	perm     uint32
	hasTimes bool
	atime    uint32
	mtime    uint32
}

// parseAttrs consumes an ATTRS structure.
func (r *reader) parseAttrs() attrs {
	var a attrs
	flags := r.u32()
	if flags&0x1 != 0 { // size
		a.hasSize, a.size = true, r.u64()
	}
	if flags&0x2 != 0 { // uid/gid
		a.hasUID, a.uid, a.gid = true, r.u32(), r.u32()
	}
	if flags&0x4 != 0 { // permissions
		a.hasPerm, a.perm = true, r.u32()
	}
	if flags&0x8 != 0 { // acmodtime
		a.hasTimes, a.atime, a.mtime = true, r.u32(), r.u32()
	}
	if flags&0x80000000 != 0 { // extended: consumed, not interpreted
		count := r.u32()
		for i := uint32(0); i < count && r.err == nil; i++ {
			r.bytes()
			r.bytes()
		}
	}
	return a
}

// skipAttrs consumes an ATTRS structure, discarding it.
func (r *reader) skipAttrs() { r.parseAttrs() }

// EncodeAttrs builds an ATTRS structure for a regular file of size bytes.
func EncodeAttrs(size uint64) []byte {
	w := &writer{}
	w.u32(0x1 | 0x4) // size + permissions
	w.u64(size)
	w.u32(0o100644)
	return w.b
}

// EncodeStatus builds a STATUS payload.
func EncodeStatus(reqID, code uint32, msg string) []byte {
	w := &writer{}
	w.u32(reqID).u32(code).str(msg).str("en")
	return w.b
}

// --- in-memory server -------------------------------------------------------

// Options configures the server.
type Options struct {
	// Files seeds the in-memory store (path -> contents). Paths are
	// cleaned to absolute form; parent directories are created. The
	// store is shared across connections for the life of the listener
	// and mutated by WRITE/CREAT/REMOVE/RENAME/...
	Files map[string][]byte
	// Dirs seeds empty directories.
	Dirs []string
	// Symlinks seeds symbolic links (link path -> target, as stored;
	// relative targets resolve against the link's directory).
	Symlinks map[string]string
	// OnSync, if set, is called by fsync@openssh.com with the
	// file's path and a snapshot of its current contents; it is
	// the backing-store flush hook (write to disk, replicate,
	// fsync a real file, …). It runs without the store lock held.
	// A returned error is reported to the client as
	// SSH_FX_FAILURE with the error text. When both OnSync and
	// Syncer are set, both run (OnSync first).
	OnSync func(path string, data []byte) error
	// Syncer is the interface form of OnSync, for a backing store
	// object. See OnSync.
	Syncer Syncer
	// QuotaBytes, if non-zero, is the total capacity reported by
	// statvfs/fstatvfs (free = quota - bytes stored). Zero keeps
	// the synthetic 4GiB total.
	QuotaBytes uint64
}

// Syncer is a backing store that can flush a file's contents to
// durable storage on fsync@openssh.com. data is a snapshot copy.
type Syncer interface {
	Sync(path string, data []byte) error
}

type node struct {
	path  string
	isDir bool
	data  []byte
	link  string // symlink target; non-empty means symlink
	mode  uint32 // permission bits
	uid   uint32
	gid   uint32
	atime uint32
	mtime uint32
}

type dirEntry struct {
	name     string
	longname string
	attrs    []byte
}

type handle struct {
	path    string
	node    *node
	isDir   bool
	entries []dirEntry // OPENDIR snapshot
	offset  int        // READDIR cursor
}

type store struct {
	mu      sync.Mutex
	nodes   map[string]*node
	handles map[string]*handle
	nextID  uint64
	opts    Options
}

func cleanPath(p string) string {
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func now32() uint32 { return uint32(time.Now().Unix()) }

func (st *store) ensureParentsLocked(p string) {
	dir := path.Dir(p)
	if dir == "/" || dir == "." {
		return
	}
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	cur := ""
	for _, part := range parts {
		cur += "/" + part
		if _, ok := st.nodes[cur]; !ok {
			st.nodes[cur] = &node{path: cur, isDir: true, mode: 0o755,
				atime: now32(), mtime: now32()}
		}
	}
}

func newStore(opts Options) *store {
	st := &store{nodes: map[string]*node{}, handles: map[string]*handle{}, opts: opts}
	st.nodes["/"] = &node{path: "/", isDir: true, mode: 0o755,
		atime: now32(), mtime: now32()}
	for _, d := range opts.Dirs {
		p := cleanPath(d)
		st.ensureParentsLocked(p + "/x")
		if _, ok := st.nodes[p]; !ok {
			st.nodes[p] = &node{path: p, isDir: true, mode: 0o755,
				atime: now32(), mtime: now32()}
		}
	}
	for name, content := range opts.Files {
		p := cleanPath(name)
		if p == "/" {
			continue
		}
		st.ensureParentsLocked(p)
		st.nodes[p] = &node{path: p, data: append([]byte(nil), content...),
			mode: 0o644, atime: now32(), mtime: now32()}
	}
	for link, target := range opts.Symlinks {
		p := cleanPath(link)
		if p == "/" {
			continue
		}
		st.ensureParentsLocked(p)
		st.nodes[p] = &node{path: p, link: target, mode: 0o777,
			atime: now32(), mtime: now32()}
	}
	return st
}

// resolveLocked resolves symlinks in p (all components, or all but the
// final one when followFinal is false, for LSTAT/REMOVE/READLINK).
// Returns the resolved absolute path and its node (nil if the final
// component does not exist — the path is still returned so CREATE can
// use it). ok is false on a symlink loop.
func (st *store) resolveLocked(p string, followFinal bool) (resolved string, n *node, ok bool) {
	p = cleanPath(p)
	for hops := 0; hops < 40; hops++ {
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		if p == "/" {
			parts = nil
		}
		cur := ""
		redirected := false
		for i, part := range parts {
			cur += "/" + part
			node := st.nodes[cur]
			if node == nil {
				// Missing intermediate/final: resolved path is the
				// cleaned remainder appended to cur's parent chain.
				rest := strings.Join(parts[i:], "/")
				parent := path.Dir(cur)
				if parent == "/" {
					return "/" + rest, nil, true
				}
				return parent + "/" + rest, nil, true
			}
			isFinal := i == len(parts)-1
			if node.link != "" && (!isFinal || followFinal) {
				target := node.link
				if !strings.HasPrefix(target, "/") {
					target = path.Join(path.Dir(cur), target)
				}
				if rest := parts[i+1:]; len(rest) > 0 {
					target = path.Join(target, strings.Join(rest, "/"))
				}
				p = cleanPath(target)
				redirected = true
				break
			}
		}
		if !redirected {
			return p, st.nodes[p], true
		}
	}
	return p, nil, false
}

func (st *store) childrenLocked(dir string) []*node {
	var out []*node
	for p, n := range st.nodes {
		if p != dir && path.Dir(p) == dir {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

func (n *node) permWithType() uint32 {
	switch {
	case n.link != "":
		return 0o120000 | n.mode
	case n.isDir:
		return 0o040000 | n.mode
	default:
		return 0o100000 | n.mode
	}
}

func encodeNodeAttrs(n *node) []byte {
	w := &writer{}
	w.u32(0x1 | 0x2 | 0x4 | 0x8) // size, uid/gid, permissions, acmodtime
	size := uint64(len(n.data))
	if n.link != "" {
		size = uint64(len(n.link))
	}
	w.u64(size)
	w.u32(n.uid).u32(n.gid)
	w.u32(n.permWithType())
	w.u32(n.atime).u32(n.mtime)
	return w.b
}

// longname renders an ls -l style line, as READDIR clients expect.
// Synthetic owner names; permissions/times come from the node.
func (n *node) longname(name string) string {
	perm := make([]byte, 10)
	for i := range perm {
		perm[i] = '-'
	}
	switch {
	case n.link != "":
		perm[0] = 'l'
	case n.isDir:
		perm[0] = 'd'
	}
	bits := []struct {
		bit uint32
		ch  byte
	}{{0o400, 'r'}, {0o200, 'w'}, {0o100, 'x'}, {0o040, 'r'}, {0o020, 'w'},
		{0o010, 'x'}, {0o004, 'r'}, {0o002, 'w'}, {0o001, 'x'}}
	for i, b := range bits {
		if n.mode&b.bit != 0 {
			perm[1+i] = b.ch
		}
	}
	size := len(n.data)
	if n.link != "" {
		size = len(n.link)
	}
	when := time.Unix(int64(n.mtime), 0).UTC().Format("Jan _2 15:04")
	display := name
	if n.link != "" {
		display = name + " -> " + n.link
	}
	return fmt.Sprintf("%s 1 %d %d %d %s %s", perm, n.uid, n.gid, size, when, display)
}

func (a attrs) apply(n *node) {
	if a.hasSize && !n.isDir && n.link == "" {
		if a.size < uint64(len(n.data)) {
			n.data = n.data[:a.size]
		} else if a.size > uint64(len(n.data)) {
			grown := make([]byte, a.size)
			copy(grown, n.data)
			n.data = grown
		}
	}
	if a.hasUID {
		n.uid, n.gid = a.uid, a.gid
	}
	if a.hasPerm {
		n.mode = a.perm & 0o7777
	}
	if a.hasTimes {
		n.atime, n.mtime = a.atime, a.mtime
	}
}

// renameLocked moves oldPath to newPath (both already resolved for
// parent symlinks by the caller via cleanPath; the final component is
// moved as-is, so renaming a symlink moves the link). With overwrite
// false an existing destination is an error (SFTP v3 RENAME); with
// true it is replaced when type-compatible (posix-rename extension).
func (st *store) renameLocked(oldPath, newPath string, overwrite bool) (uint32, string) {
	src := st.nodes[oldPath]
	if src == nil {
		return StatusNoSuchFile, "no such file"
	}
	if oldPath == "/" {
		return StatusFailure, "cannot rename root"
	}
	if oldPath == newPath {
		return StatusOK, "ok"
	}
	if src.isDir && strings.HasPrefix(newPath, oldPath+"/") {
		return StatusFailure, "cannot move directory into itself"
	}
	parent := st.nodes[path.Dir(newPath)]
	if parent == nil || !parent.isDir {
		return StatusNoSuchFile, "destination directory does not exist"
	}
	if dst := st.nodes[newPath]; dst != nil {
		if !overwrite {
			return StatusFailure, "destination exists"
		}
		switch {
		case src.isDir && !dst.isDir:
			return StatusFailure, "cannot overwrite file with directory"
		case !src.isDir && dst.isDir:
			return StatusFailure, "cannot overwrite directory with file"
		case dst.isDir && len(st.childrenLocked(newPath)) > 0:
			return StatusFailure, "destination directory not empty"
		}
		delete(st.nodes, newPath)
	}
	type move struct {
		old, new string
		n        *node
	}
	var moves []move
	for p, n := range st.nodes {
		if p == oldPath || strings.HasPrefix(p, oldPath+"/") {
			moves = append(moves, move{p, newPath + strings.TrimPrefix(p, oldPath), n})
		}
	}
	for _, m := range moves {
		delete(st.nodes, m.old)
	}
	for _, m := range moves {
		m.n.path = m.new
		st.nodes[m.new] = m.n
	}
	return StatusOK, "ok"
}

// hardlinkLocked creates newPath as another name for oldPath's node
// (hardlink@openssh.com). The final component of oldPath is not
// symlink-resolved: linking a symlink links the symlink itself, as
// link(2) does without AT_SYMLINK_FOLLOW. Directories cannot be
// hardlinked. Both names share one node, so data/attrs changes via
// either are visible via both; removing one name leaves the other.
func (st *store) hardlinkLocked(oldPath, newPath string) (uint32, string) {
	oldResolved, src, ok := st.resolveLocked(oldPath, false)
	if !ok {
		return StatusFailure, "symlink loop"
	}
	if src == nil {
		return StatusNoSuchFile, "no such file"
	}
	if src.isDir {
		return StatusFailure, "cannot hardlink a directory"
	}
	newResolved, dst, ok := st.resolveLocked(newPath, false)
	if !ok {
		return StatusFailure, "symlink loop"
	}
	if dst != nil {
		return StatusFailure, "destination exists"
	}
	if oldResolved == newResolved {
		return StatusFailure, "destination exists"
	}
	parent := st.nodes[path.Dir(newResolved)]
	if parent == nil || !parent.isDir {
		return StatusNoSuchFile, "destination directory does not exist"
	}
	st.nodes[newResolved] = src
	return StatusOK, "ok"
}

// expandPath implements expand-path@openssh.com for this store:
// "~" and "~/" expand against the store root (the synthetic home),
// "~name" to "/name" (no user database), relative paths against
// the root, and "." / ".." are canonicalized. Unlike REALPATH it
// neither requires the path to exist nor resolves symlinks.
func expandPath(p string) string {
	switch {
	case p == "~":
		return "/"
	case strings.HasPrefix(p, "~/"):
		return cleanPath(p[1:])
	case strings.HasPrefix(p, "~"):
		rest := p[1:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return cleanPath("/" + rest[:i] + rest[i:])
		}
		return cleanPath("/" + rest)
	default:
		return cleanPath(p)
	}
}

// Serve binds addr and serves raw SFTP v3 packets over TCP in a goroutine
// (no SSH transport; see package doc). Mutating operations are forwarded
// to h (if non-nil) as file.open/write/remove/mkdir/rmdir/rename/
// symlink/setstat/hardlink/copy-data (fsync is notified but not
// deniable via the handler — the Options.OnSync/Syncer flush hook
// is what can fail it); a
// handler error denies the operation with
// SSH_FX_PERMISSION_DENIED. Caller closes the listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with a seeded in-memory store.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	st := newStore(opts)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, st)
		}
	}()
	return ln, nil
}

func (st *store) notify(h kernel.Handler, op, target string, body []byte) error {
	if h == nil {
		return nil
	}
	_, err := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "sftp", Kind: kernel.KindStream, Operation: op, Target: target, Body: body})
	return err
}

func serveConn(c io.ReadWriteCloser, h kernel.Handler, st *store) {
	defer c.Close()
	for {
		pkt, err := ReadPacket(c)
		if err != nil {
			return
		}
		if pkt.Type == PktInit {
			// Payload: client version u32 + extensions; reply VERSION 3
			// with the extensions this subset actually implements.
			w := &writer{}
			w.u32(3)
			w.str(ExtPosixRename).str("1")
			w.str(ExtStatvfs).str("2")
			w.str(ExtLimits).str("1")
			w.str(ExtFsync).str("1")
			w.str(ExtHardlink).str("1")
			w.str(ExtExpandPath).str("1")
			w.str(ExtCopyData).str("1")
			w.str(ExtFstatvfs).str("2")
			if err := WritePacket(c, PktVersion, w.b); err != nil {
				return
			}
			continue
		}
		r := &reader{b: pkt.Payload}
		reqID := r.u32()
		if r.err != nil {
			return
		}
		status := func(code uint32, msg string) bool {
			return WritePacket(c, PktStatus, EncodeStatus(reqID, code, msg)) == nil
		}
		handleReply := func(id string) bool {
			w := &writer{}
			w.u32(reqID).str(id)
			return WritePacket(c, PktHandle, w.b) == nil
		}
		attrsReply := func(n *node) bool {
			w := &writer{}
			w.u32(reqID)
			w.b = append(w.b, encodeNodeAttrs(n)...)
			return WritePacket(c, PktAttrs, w.b) == nil
		}
		nameReply := func(entries []dirEntry) bool {
			w := &writer{}
			w.u32(reqID).u32(uint32(len(entries)))
			for _, e := range entries {
				w.str(e.name).str(e.longname)
				w.b = append(w.b, e.attrs...)
			}
			return WritePacket(c, PktName, w.b) == nil
		}
		newHandle := func(hd *handle) string {
			st.nextID++
			id := fmt.Sprintf("h%d", st.nextID)
			st.handles[id] = hd
			return id
		}

		switch pkt.Type {
		case PktOpen:
			name := cleanPath(r.str())
			pflags := r.u32()
			openAttrs := r.parseAttrs()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed open") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.open", name, nil); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, ok := st.resolveLocked(name, true)
			switch {
			case !ok:
				st.mu.Unlock()
				if !status(StatusFailure, "symlink loop") {
					return
				}
				continue
			case n != nil && n.isDir:
				st.mu.Unlock()
				if !status(StatusFailure, "is a directory") {
					return
				}
				continue
			case n == nil && pflags&FlagCreat == 0:
				st.mu.Unlock()
				if !status(StatusNoSuchFile, "no such file") {
					return
				}
				continue
			case n != nil && pflags&FlagExcl != 0 && pflags&FlagCreat != 0:
				st.mu.Unlock()
				if !status(StatusFailure, "file exists") {
					return
				}
				continue
			case n == nil:
				parent := st.nodes[path.Dir(resolved)]
				if parent == nil || !parent.isDir {
					st.mu.Unlock()
					if !status(StatusNoSuchFile, "parent directory does not exist") {
						return
					}
					continue
				}
				n = &node{path: resolved, mode: 0o644, atime: now32(), mtime: now32()}
				if openAttrs.hasPerm {
					n.mode = openAttrs.perm & 0o7777
				}
				st.nodes[resolved] = n
			case pflags&FlagTrunc != 0:
				n.data = nil
				n.mtime = now32()
			}
			id := newHandle(&handle{path: n.path, node: n})
			st.mu.Unlock()
			if !handleReply(id) {
				return
			}
		case PktRead:
			id := r.str()
			offset := r.u64()
			length := r.u32()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed read") {
					return
				}
				continue
			}
			st.mu.Lock()
			hd, ok := st.handles[id]
			var data []byte
			if length > MaxReadLength {
				length = MaxReadLength // advertised limits@openssh.com cap
			}
			if ok && !hd.isDir && offset < uint64(len(hd.node.data)) {
				end := offset + uint64(length)
				if end > uint64(len(hd.node.data)) {
					end = uint64(len(hd.node.data))
				}
				data = append([]byte(nil), hd.node.data[offset:end]...)
			}
			st.mu.Unlock()
			switch {
			case !ok:
				if !status(StatusFailure, "bad handle") {
					return
				}
			case hd.isDir:
				if !status(StatusFailure, "is a directory") {
					return
				}
			case len(data) == 0:
				if !status(StatusEOF, "eof") {
					return
				}
			default:
				w := &writer{}
				w.u32(reqID).bytes(data)
				if err := WritePacket(c, PktData, w.b); err != nil {
					return
				}
			}
		case PktWrite:
			id := r.str()
			offset := r.u64()
			data := r.bytes()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed write") {
					return
				}
				continue
			}
			st.mu.Lock()
			hd, ok := st.handles[id]
			if ok && !hd.isDir {
				content := hd.node.data
				end := offset + uint64(len(data))
				if end > uint64(len(content)) {
					grown := make([]byte, end)
					copy(grown, content)
					content = grown
				}
				copy(content[offset:], data)
				hd.node.data = content
				hd.node.mtime = now32()
			}
			st.mu.Unlock()
			switch {
			case !ok:
				if !status(StatusFailure, "bad handle") {
					return
				}
			case hd.isDir:
				if !status(StatusFailure, "is a directory") {
					return
				}
			default:
				_ = st.notify(h, "file.write", hd.path, data)
				if !status(StatusOK, "ok") {
					return
				}
			}
		case PktClose:
			id := r.str()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed close") {
					return
				}
				continue
			}
			st.mu.Lock()
			_, ok := st.handles[id]
			delete(st.handles, id)
			st.mu.Unlock()
			if !ok {
				if !status(StatusFailure, "bad handle") {
					return
				}
				continue
			}
			if !status(StatusOK, "ok") {
				return
			}
		case PktRealpath:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed realpath") {
					return
				}
				continue
			}
			st.mu.Lock()
			_, n, _ := st.resolveLocked(name, true)
			st.mu.Unlock()
			attrs := []byte{0, 0, 0, 0}
			if n != nil {
				attrs = encodeNodeAttrs(n)
			}
			if !nameReply([]dirEntry{{name: name, longname: name, attrs: attrs}}) {
				return
			}
		case PktStat, PktLstat:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed stat") {
					return
				}
				continue
			}
			st.mu.Lock()
			_, n, ok := st.resolveLocked(name, pkt.Type == PktStat)
			st.mu.Unlock()
			if !ok {
				if !status(StatusFailure, "symlink loop") {
					return
				}
				continue
			}
			if n == nil {
				if !status(StatusNoSuchFile, "no such file") {
					return
				}
				continue
			}
			if !attrsReply(n) {
				return
			}
		case PktFstat:
			id := r.str()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed fstat") {
					return
				}
				continue
			}
			st.mu.Lock()
			hd, ok := st.handles[id]
			st.mu.Unlock()
			if !ok {
				if !status(StatusFailure, "bad handle") {
					return
				}
				continue
			}
			if !attrsReply(hd.node) {
				return
			}
		case PktSetstat:
			name := cleanPath(r.str())
			a := r.parseAttrs()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed setstat") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.setstat", name, nil); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			_, n, ok := st.resolveLocked(name, true)
			if ok && n != nil {
				a.apply(n)
			}
			st.mu.Unlock()
			switch {
			case !ok:
				if !status(StatusFailure, "symlink loop") {
					return
				}
			case n == nil:
				if !status(StatusNoSuchFile, "no such file") {
					return
				}
			default:
				if !status(StatusOK, "ok") {
					return
				}
			}
		case PktFsetstat:
			id := r.str()
			a := r.parseAttrs()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed fsetstat") {
					return
				}
				continue
			}
			st.mu.Lock()
			hd, ok := st.handles[id]
			if ok {
				a.apply(hd.node)
			}
			st.mu.Unlock()
			if !ok {
				if !status(StatusFailure, "bad handle") {
					return
				}
				continue
			}
			if !status(StatusOK, "ok") {
				return
			}
		case PktOpendir:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed opendir") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, ok := st.resolveLocked(name, true)
			var id string
			if ok && n != nil && n.isDir {
				entries := []dirEntry{
					{name: ".", longname: n.longname("."), attrs: encodeNodeAttrs(n)},
				}
				parent := st.nodes[path.Dir(resolved)]
				if parent == nil {
					parent = n
				}
				entries = append(entries, dirEntry{name: "..",
					longname: parent.longname(".."), attrs: encodeNodeAttrs(parent)})
				for _, child := range st.childrenLocked(resolved) {
					base := path.Base(child.path)
					entries = append(entries, dirEntry{name: base,
						longname: child.longname(base), attrs: encodeNodeAttrs(child)})
				}
				id = newHandle(&handle{path: resolved, node: n, isDir: true, entries: entries})
			}
			st.mu.Unlock()
			switch {
			case !ok:
				if !status(StatusFailure, "symlink loop") {
					return
				}
			case n == nil:
				if !status(StatusNoSuchFile, "no such file") {
					return
				}
			case !n.isDir:
				if !status(StatusFailure, "not a directory") {
					return
				}
			default:
				if !handleReply(id) {
					return
				}
			}
		case PktReaddir:
			id := r.str()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed readdir") {
					return
				}
				continue
			}
			st.mu.Lock()
			hd, ok := st.handles[id]
			var page []dirEntry
			if ok && hd.isDir && hd.offset < len(hd.entries) {
				end := hd.offset + 100
				if end > len(hd.entries) {
					end = len(hd.entries)
				}
				page = append([]dirEntry(nil), hd.entries[hd.offset:end]...)
				hd.offset = end
			}
			st.mu.Unlock()
			switch {
			case !ok || !hd.isDir:
				if !status(StatusFailure, "bad directory handle") {
					return
				}
			case len(page) == 0:
				if !status(StatusEOF, "eof") {
					return
				}
			default:
				if !nameReply(page) {
					return
				}
			}
		case PktRemove:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed remove") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.remove", name, nil); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, _ := st.resolveLocked(name, false)
			code, msg := uint32(StatusOK), "ok"
			switch {
			case n == nil:
				code, msg = StatusNoSuchFile, "no such file"
			case n.isDir:
				code, msg = StatusFailure, "is a directory"
			default:
				delete(st.nodes, resolved)
			}
			st.mu.Unlock()
			if !status(code, msg) {
				return
			}
		case PktMkdir:
			name := cleanPath(r.str())
			a := r.parseAttrs()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed mkdir") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.mkdir", name, nil); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, _ := st.resolveLocked(name, false)
			code, msg := uint32(StatusOK), "ok"
			switch {
			case n != nil:
				code, msg = StatusFailure, "already exists"
			default:
				parent := st.nodes[path.Dir(resolved)]
				if parent == nil || !parent.isDir {
					code, msg = StatusNoSuchFile, "parent directory does not exist"
				} else {
					mode := uint32(0o755)
					if a.hasPerm {
						mode = a.perm & 0o7777
					}
					st.nodes[resolved] = &node{path: resolved, isDir: true,
						mode: mode, atime: now32(), mtime: now32()}
				}
			}
			st.mu.Unlock()
			if !status(code, msg) {
				return
			}
		case PktRmdir:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed rmdir") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.rmdir", name, nil); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, _ := st.resolveLocked(name, false)
			code, msg := uint32(StatusOK), "ok"
			switch {
			case n == nil:
				code, msg = StatusNoSuchFile, "no such file"
			case !n.isDir:
				code, msg = StatusFailure, "not a directory"
			case resolved == "/":
				code, msg = StatusFailure, "cannot remove root"
			case len(st.childrenLocked(resolved)) > 0:
				code, msg = StatusFailure, "directory not empty"
			default:
				delete(st.nodes, resolved)
			}
			st.mu.Unlock()
			if !status(code, msg) {
				return
			}
		case PktRename:
			oldPath := cleanPath(r.str())
			newPath := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed rename") {
					return
				}
				continue
			}
			if !renameOp(c, h, st, reqID, oldPath, newPath, false) {
				return
			}
		case PktReadlink:
			name := cleanPath(r.str())
			if r.err != nil {
				if !status(StatusBadMessage, "malformed readlink") {
					return
				}
				continue
			}
			st.mu.Lock()
			_, n, _ := st.resolveLocked(name, false)
			st.mu.Unlock()
			switch {
			case n == nil:
				if !status(StatusNoSuchFile, "no such file") {
					return
				}
			case n.link == "":
				if !status(StatusFailure, "not a symlink") {
					return
				}
			default:
				empty := (&writer{}).u32(0).b
				if !nameReply([]dirEntry{{name: n.link, longname: n.link, attrs: empty}}) {
					return
				}
			}
		case PktSymlink:
			// Wire order per draft-ietf-secsh-filexfer: linkpath, then
			// targetpath. (Some implementations historically reversed
			// these; this subset follows the draft text.)
			linkPath := cleanPath(r.str())
			target := r.str()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed symlink") {
					return
				}
				continue
			}
			if err := st.notify(h, "file.symlink", linkPath, []byte(target)); err != nil {
				if !status(StatusPermDenied, "denied") {
					return
				}
				continue
			}
			st.mu.Lock()
			resolved, n, _ := st.resolveLocked(linkPath, false)
			code, msg := uint32(StatusOK), "ok"
			switch {
			case n != nil:
				code, msg = StatusFailure, "already exists"
			default:
				parent := st.nodes[path.Dir(resolved)]
				if parent == nil || !parent.isDir {
					code, msg = StatusNoSuchFile, "parent directory does not exist"
				} else {
					st.nodes[resolved] = &node{path: resolved, link: target,
						mode: 0o777, atime: now32(), mtime: now32()}
				}
			}
			st.mu.Unlock()
			if !status(code, msg) {
				return
			}
		case PktExtended:
			ext := r.str()
			if r.err != nil {
				if !status(StatusBadMessage, "malformed extended") {
					return
				}
				continue
			}
			switch ext {
			case ExtPosixRename:
				oldPath := cleanPath(r.str())
				newPath := cleanPath(r.str())
				if r.err != nil {
					if !status(StatusBadMessage, "malformed posix-rename") {
						return
					}
					continue
				}
				if !renameOp(c, h, st, reqID, oldPath, newPath, true) {
					return
				}
			case ExtStatvfs:
				name := cleanPath(r.str())
				if r.err != nil {
					if !status(StatusBadMessage, "malformed statvfs") {
						return
					}
					continue
				}
				st.mu.Lock()
				_, n, _ := st.resolveLocked(name, true)
				var used uint64
				for _, node := range st.nodes {
					used += uint64(len(node.data))
				}
				files := uint64(len(st.nodes))
				st.mu.Unlock()
				if n == nil {
					if !status(StatusNoSuchFile, "no such file") {
						return
					}
					continue
				}
				// statvfs: 4096-byte blocks; total from
				// Options.QuotaBytes when set, else synthetic
				// 1M blocks (4GiB). Used/free derive from the
				// bytes actually stored.
				const blockSize = 4096
				totalBlocks := uint64(1 << 20)
				if st.opts.QuotaBytes > 0 {
					totalBlocks = (st.opts.QuotaBytes + blockSize - 1) / blockSize
				}
				usedBlocks := (used + blockSize - 1) / blockSize
				freeBlocks := totalBlocks
				if usedBlocks < freeBlocks {
					freeBlocks -= usedBlocks
				} else {
					freeBlocks = 0
				}
				w := &writer{}
				w.u32(reqID)
				w.u64(blockSize)   // f_bsize
				w.u64(blockSize)   // f_frsize
				w.u64(totalBlocks) // f_blocks
				w.u64(freeBlocks)  // f_bfree
				w.u64(freeBlocks)  // f_bavail
				w.u64(1 << 20)     // f_files (synthetic)
				w.u64((1 << 20) - files)
				w.u64((1 << 20) - files) // f_favail
				w.u64(1)                 // f_fsid
				w.u64(0)                 // f_flag (not read-only)
				w.u64(255)               // f_namemax
				if err := WritePacket(c, PktExtendedReply, w.b); err != nil {
					return
				}
			case ExtLimits:
				// No request body. Reply: max packet, max read,
				// max write, max open handles (0 = no limit).
				w := &writer{}
				w.u32(reqID)
				w.u64(MaxPacket)
				w.u64(MaxReadLength)
				w.u64(MaxWriteLength)
				w.u64(0)
				if err := WritePacket(c, PktExtendedReply, w.b); err != nil {
					return
				}
			case ExtFsync:
				id := r.str()
				if r.err != nil {
					if !status(StatusBadMessage, "malformed fsync") {
						return
					}
					continue
				}
				st.mu.Lock()
				hd, ok := st.handles[id]
				var snapshot []byte
				if ok && !hd.isDir {
					snapshot = append([]byte(nil), hd.node.data...)
				}
				st.mu.Unlock()
				switch {
				case !ok:
					if !status(StatusFailure, "bad handle") {
						return
					}
				case hd.isDir:
					if !status(StatusFailure, "is a directory") {
						return
					}
				default:
					_ = st.notify(h, "file.fsync", hd.path, nil)
					// Flush through the backing-store hook(s),
					// without the store lock; a hook error is
					// the fsync result the client sees.
					var syncErr error
					if st.opts.OnSync != nil {
						syncErr = st.opts.OnSync(hd.path, snapshot)
					}
					if syncErr == nil && st.opts.Syncer != nil {
						syncErr = st.opts.Syncer.Sync(hd.path, snapshot)
					}
					if syncErr != nil {
						if !status(StatusFailure, "fsync: "+syncErr.Error()) {
							return
						}
					} else if !status(StatusOK, "ok") {
						return
					}
				}
			case ExtHardlink:
				oldPath := cleanPath(r.str())
				newPath := cleanPath(r.str())
				if r.err != nil {
					if !status(StatusBadMessage, "malformed hardlink") {
						return
					}
					continue
				}
				if err := st.notify(h, "file.hardlink", oldPath, []byte(newPath)); err != nil {
					if !status(StatusPermDenied, "denied") {
						return
					}
					continue
				}
				st.mu.Lock()
				code, msg := st.hardlinkLocked(oldPath, newPath)
				st.mu.Unlock()
				if !status(code, msg) {
					return
				}
			case ExtExpandPath:
				raw := r.str()
				if r.err != nil {
					if !status(StatusBadMessage, "malformed expand-path") {
						return
					}
					continue
				}
				expanded := expandPath(raw)
				empty := (&writer{}).u32(0).b
				if !nameReply([]dirEntry{{name: expanded, longname: expanded, attrs: empty}}) {
					return
				}
			case ExtFstatvfs:
				id := r.str()
				if r.err != nil {
					if !status(StatusBadMessage, "malformed fstatvfs") {
						return
					}
					continue
				}
				st.mu.Lock()
				hd, ok := st.handles[id]
				var used uint64
				for _, node := range st.nodes {
					used += uint64(len(node.data))
				}
				files := uint64(len(st.nodes))
				st.mu.Unlock()
				if !ok {
					if !status(StatusFailure, "bad handle") {
						return
					}
					continue
				}
				_ = hd
				const blockSize = 4096
				totalBlocks := uint64(1 << 20)
				if st.opts.QuotaBytes > 0 {
					totalBlocks = (st.opts.QuotaBytes + blockSize - 1) / blockSize
				}
				usedBlocks := (used + blockSize - 1) / blockSize
				freeBlocks := totalBlocks
				if usedBlocks < freeBlocks {
					freeBlocks -= usedBlocks
				} else {
					freeBlocks = 0
				}
				w := &writer{}
				w.u32(reqID)
				w.u64(blockSize).u64(blockSize).u64(totalBlocks)
				w.u64(freeBlocks).u64(freeBlocks)
				w.u64(1 << 20).u64((1 << 20) - files).u64((1 << 20) - files)
				w.u64(1).u64(0).u64(255)
				if err := WritePacket(c, PktExtendedReply, w.b); err != nil {
					return
				}
			case ExtCopyData:
				// copy-data@openssh.com: read handle, read
				// offset, read length (0 = to EOF), write
				// handle, write offset.
				readID := r.str()
				readOff := r.u64()
				readLen := r.u64()
				writeID := r.str()
				writeOff := r.u64()
				if r.err != nil {
					if !status(StatusBadMessage, "malformed copy-data") {
						return
					}
					continue
				}
				st.mu.Lock()
				rhd, rok := st.handles[readID]
				whd, wok := st.handles[writeID]
				code, msg := uint32(StatusOK), "ok"
				var copied []byte
				switch {
				case !rok || !wok:
					code, msg = StatusFailure, "bad handle"
				case rhd.isDir || whd.isDir:
					code, msg = StatusFailure, "is a directory"
				default:
					src := rhd.node.data
					if readOff > uint64(len(src)) {
						code, msg = StatusFailure, "read offset beyond end of file"
						break
					}
					end := uint64(len(src))
					if readLen > 0 && readOff+readLen < end {
						end = readOff + readLen
					}
					copied = append([]byte(nil), src[readOff:end]...)
					dst := whd.node.data
					need := writeOff + uint64(len(copied))
					if need > uint64(len(dst)) {
						grown := make([]byte, need)
						copy(grown, dst)
						dst = grown
					}
					copy(dst[writeOff:], copied)
					whd.node.data = dst
					whd.node.mtime = now32()
				}
				writePath := ""
				if wok {
					writePath = whd.path
				}
				st.mu.Unlock()
				if code == StatusOK {
					if err := st.notify(h, "file.copy-data", writePath, copied); err != nil {
						// Note: the copy already happened (the
						// handler is notified after, like
						// file.write); denial is reported but
						// not rolled back.
						code, msg = StatusPermDenied, "denied"
					}
				}
				if !status(code, msg) {
					return
				}
			default:
				if !status(StatusOpUnsupported, "extension not supported in this subset") {
					return
				}
			}
		default:
			if !status(StatusOpUnsupported, "operation not supported in this subset") {
				return
			}
		}
	}
}

// renameOp handles RENAME (overwrite=false) and posix-rename
// (overwrite=true), writing the STATUS reply. Returns false when the
// connection is dead.
func renameOp(c io.ReadWriteCloser, h kernel.Handler, st *store, reqID uint32, oldPath, newPath string, overwrite bool) bool {
	if err := st.notify(h, "file.rename", oldPath, []byte(newPath)); err != nil {
		return WritePacket(c, PktStatus, EncodeStatus(reqID, StatusPermDenied, "denied")) == nil
	}
	st.mu.Lock()
	// Resolve parent symlinks but move the final component as-is.
	oldResolved, _, _ := st.resolveLocked(oldPath, false)
	newResolved, _, _ := st.resolveLocked(newPath, false)
	code, msg := st.renameLocked(oldResolved, newResolved, overwrite)
	st.mu.Unlock()
	return WritePacket(c, PktStatus, EncodeStatus(reqID, code, msg)) == nil
}
