// Package ninep implements a 9P2000 / 9P2000.u subset server: Tversion,
// Tauth, Tattach, Twalk, Topen, Tcreate, Tread, Twrite, Tclunk, Tremove,
// Tstat, Twstat (rename/truncate) over an internal file map or handler
// file.read/file.write. Tauth is a subset: it issues an auth fid (Rauth
// with QTAUTH qid) and Tattach accepts that afid, but no auth protocol
// runs on the fid and uname is recorded, not verified. 9P2000.u: version
// string echoed, uname/n_uname parsed, stat carries extension+n_uid/
// n_gid/n_muid, Rerror carries errno; unknown trailing extension fields
// in requests are tolerated. 9P2000.L subset (see dotl.go): version
// negotiation, Tlopen/Tlcreate/Tsymlink/Tmknod/Trename/Treadlink/
// Tgetattr/Tsetattr/Treaddir/Tfsync/Tlock/Tgetlock/Tlink/Tmkdir/
// Trenameat/Tunlinkat/Tstatfs with Rlerror errnos. Tflush is answered
// with Rflush; requests are processed sequentially per connection, so
// there is never a pending request to cancel. mode/atime/mtime in
// Twstat are accepted but not stored.
package ninep

import (
	"context"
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

const Definition = `protocol ninep {
  bearer tcp | unix
  framing length_prefixed(u32le) { type: u8, tag: u16le }
  map Twalk/Topen/Tread/Twrite -> file.*(fid-based)
  compliance { unknown_fields: reject }
}`

const (
	tVersion = 100
	rVersion = 101
	tAuth    = 102
	rAuth    = 103
	rError   = 107
	tAttach  = 104
	rAttach  = 106
	tWalk    = 110
	rWalk    = 111
	tOpen    = 112
	rOpen    = 113
	tCreate  = 114
	rCreate  = 115
	tRead    = 116
	rRead    = 117
	tWrite   = 118
	rWrite   = 119
	tClunk   = 120
	rClunk   = 121
	tRemove  = 122
	rRemove  = 123
	tStat    = 124
	rStat    = 125
	tWstat   = 126
	rWstat   = 127
)

const (
	qidDir  = 0x80
	qidFile = 0x00
	qidAuth = 0x08
	noFid   = 0xffffffff
)

type Options struct{ MSize uint32 }

// fileNode is the shared storage behind one or more paths; Tlink
// (hardlink) points a second path at the same node, so writes and
// truncates through either name are visible through both.
type fileNode struct{ data []byte }

type server struct {
	h        kernel.Handler
	opts     Options
	mu       sync.Mutex
	data     map[string]*fileNode
	dirs     map[string]bool
	symlinks map[string]string // path -> target (9P2000.L)
	modes    map[string]uint32 // path -> Linux mode incl. type bits
	locks    []posixLock       // 9P2000.L Tlock table (locks.go)
	lockWake chan struct{}     // closed+replaced when locks change
	connSeq  uint64
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.MSize == 0 {
		opts.MSize = 8192
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{h: h, opts: opts, data: map[string]*fileNode{}, dirs: map[string]bool{"/": true},
		symlinks: map[string]string{}, modes: map[string]uint32{}, lockWake: make(chan struct{})}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return ln, nil
}

func (s *server) call(op, target string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "ninep", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Args: []string{target}, Body: body,
	})
}

func (s *server) exists(p string) (isDir bool, ok bool) {
	s.mu.Lock()
	_, isFile := s.data[p]
	_, isLink := s.symlinks[p]
	isDir = s.dirs[p]
	s.mu.Unlock()
	if isLink {
		return false, true
	}
	if isFile {
		return false, true
	}
	if isDir {
		return true, true
	}
	if s.h != nil {
		if rep, err := s.call("file.stat", p, nil); err == nil && rep != nil && rep.Status != 404 {
			return false, true
		}
		if rep, err := s.call("file.read", p, nil); err == nil && rep != nil && rep.Status != 404 {
			return false, true
		}
	}
	return false, false
}

func (s *server) readFile(p string) ([]byte, bool) {
	if s.h != nil {
		rep, err := s.call("file.read", p, nil)
		if err == nil && rep != nil && rep.Status != 404 {
			return rep.Body, true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	node, ok := s.data[p]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), node.data...), true
}

func (s *server) writeAt(p string, offset uint64, b []byte) {
	s.mu.Lock()
	node := s.data[p]
	if node == nil {
		node = &fileNode{}
		s.data[p] = node
	}
	end := int(offset) + len(b)
	if end > len(node.data) {
		nb := make([]byte, end)
		copy(nb, node.data)
		node.data = nb
	}
	copy(node.data[offset:], b)
	full := append([]byte(nil), node.data...)
	s.mu.Unlock()
	if s.h != nil {
		s.call("file.write", p, full)
	}
}

// --- wire helpers ---

type writer struct{ buf []byte }

func (w *writer) u8(v uint8)   { w.buf = append(w.buf, v) }
func (w *writer) u16(v uint16) { w.buf = binary.LittleEndian.AppendUint16(w.buf, v) }
func (w *writer) u32(v uint32) { w.buf = binary.LittleEndian.AppendUint32(w.buf, v) }
func (w *writer) u64(v uint64) { w.buf = binary.LittleEndian.AppendUint64(w.buf, v) }
func (w *writer) str(s string) {
	w.u16(uint16(len(s)))
	w.buf = append(w.buf, s...)
}
func (w *writer) qid(isDir bool, p string) {
	if isDir {
		w.qidType(qidDir, p)
	} else {
		w.qidType(qidFile, p)
	}
}

func (w *writer) qidType(typ uint8, p string) {
	w.u8(typ)
	w.u32(0) // version
	// Stable-ish path hash.
	var h uint64 = 1469598103934665603
	for i := 0; i < len(p); i++ {
		h ^= uint64(p[i])
		h *= 1099511628211
	}
	w.u64(h)
}

type reader struct {
	buf []byte
	off int
	err bool
}

func (r *reader) u8() uint8 {
	if r.off+1 > len(r.buf) {
		r.err = true
		return 0
	}
	v := r.buf[r.off]
	r.off++
	return v
}
func (r *reader) u16() uint16 {
	if r.off+2 > len(r.buf) {
		r.err = true
		return 0
	}
	v := binary.LittleEndian.Uint16(r.buf[r.off:])
	r.off += 2
	return v
}
func (r *reader) u32() uint32 {
	if r.off+4 > len(r.buf) {
		r.err = true
		return 0
	}
	v := binary.LittleEndian.Uint32(r.buf[r.off:])
	r.off += 4
	return v
}
func (r *reader) u64() uint64 {
	if r.off+8 > len(r.buf) {
		r.err = true
		return 0
	}
	v := binary.LittleEndian.Uint64(r.buf[r.off:])
	r.off += 8
	return v
}
func (r *reader) str() string {
	n := int(r.u16())
	if r.err || r.off+n > len(r.buf) {
		r.err = true
		return ""
	}
	s := string(r.buf[r.off : r.off+n])
	r.off += n
	return s
}
func (r *reader) bytes(n int) []byte {
	if n < 0 || r.off+n > len(r.buf) {
		r.err = true
		return nil
	}
	b := r.buf[r.off : r.off+n]
	r.off += n
	return b
}

func sendMsg(c net.Conn, typ uint8, tag uint16, payload []byte) error {
	msg := make([]byte, 7+len(payload))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	msg[4] = typ
	binary.LittleEndian.PutUint16(msg[5:7], tag)
	copy(msg[7:], payload)
	_, err := c.Write(msg)
	return err
}

func sendError(c net.Conn, tag uint16, msg string, dotu, dotl bool) {
	if dotl {
		// 9P2000.L errors are Rlerror with a Linux errno only.
		sendLerror(c, tag, errnoEPERM)
		return
	}
	var w writer
	w.str(msg)
	if dotu {
		w.u32(1) // errno (EPERM-ish generic) for 9P2000.u
	}
	sendMsg(c, rError, tag, w.buf)
}

type fid struct {
	path  string
	open  bool
	auth  bool
	uname string
}

func (s *server) handle(c net.Conn) {
	s.mu.Lock()
	s.connSeq++
	connID := s.connSeq
	s.mu.Unlock()
	defer c.Close()
	defer s.releaseConnLocks(connID)
	fids := map[uint32]*fid{}
	msize := s.opts.MSize
	dotu := false
	dotl := false
	hdr := make([]byte, 7)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(hdr[0:4])
		if size < 7 || size > 16<<20 {
			return
		}
		typ := hdr[4]
		tag := binary.LittleEndian.Uint16(hdr[5:7])
		payload := make([]byte, size-7)
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		r := &reader{buf: payload}
		switch typ {
		case tVersion:
			clientM := r.u32()
			ver := r.str()
			if r.err {
				sendError(c, tag, "malformed Tversion", dotu, dotl)
				continue
			}
			if clientM < msize {
				msize = clientM
			}
			switch {
			case ver == "9P2000.L":
				dotl, dotu = true, false // echo 9P2000.L, enable .L messages
			case ver == "9P2000.u":
				dotu, dotl = true, false // echo 9P2000.u, enable .u fields
			case strings.HasPrefix(ver, "9P2000"):
				ver = "9P2000"
				dotu, dotl = false, false
			default:
				ver = "unknown"
				dotu, dotl = false, false
			}
			var w writer
			w.u32(msize)
			w.str(ver)
			sendMsg(c, rVersion, tag, w.buf)
		case tAuth:
			// Tauth afid[4] aname[s] uname[s] (9P2000.u adds n_uname[4]).
			// Subset: issue an auth fid; no auth protocol runs on it.
			afid := r.u32()
			_ = r.str() // aname
			uname := r.str()
			if r.off+4 <= len(r.buf) {
				_ = r.u32() // n_uname (.u) / tolerated extension
			}
			if r.err {
				sendError(c, tag, "malformed Tauth", dotu, dotl)
				continue
			}
			fids[afid] = &fid{path: "/", auth: true, uname: uname}
			var w writer
			w.qidType(qidAuth, "/")
			sendMsg(c, rAuth, tag, w.buf)
		case tAttach:
			f := r.u32()
			afid := r.u32()
			_ = r.str() // aname
			uname := r.str()
			if r.off+4 <= len(r.buf) {
				_ = r.u32() // n_uname (.u) / tolerated extension
			}
			if r.err {
				sendError(c, tag, "malformed Tattach", dotu, dotl)
				continue
			}
			if afid != noFid {
				af, ok := fids[afid]
				if !ok || !af.auth {
					sendError(c, tag, "unknown afid", dotu, dotl)
					continue
				}
			}
			fids[f] = &fid{path: "/", uname: uname}
			var w writer
			w.qid(true, "/")
			sendMsg(c, rAttach, tag, w.buf)
		case tWalk:
			f := r.u32()
			newFid := r.u32()
			nw := int(r.u16())
			names := make([]string, 0, nw)
			for i := 0; i < nw; i++ {
				names = append(names, r.str())
			}
			if r.err {
				sendError(c, tag, "malformed Twalk", dotu, dotl)
				continue
			}
			src, ok := fids[f]
			if !ok {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			cur := src.path
			var w writer
			qids := &writer{}
			count := 0
			failed := false
			for _, name := range names {
				var next string
				if name == ".." {
					next = path.Dir(cur)
				} else if name == "." {
					next = cur
				} else {
					next = path.Join(cur, name)
				}
				qidTyp, _, exists := s.kindOf(next)
				if !exists {
					failed = true
					break
				}
				qids.qidType(qidTyp, next)
				cur = next
				count++
			}
			if failed && count == 0 && nw > 0 {
				sendError(c, tag, "file does not exist", dotu, dotl)
				continue
			}
			if !failed {
				fids[newFid] = &fid{path: cur}
			}
			w.u16(uint16(count))
			w.buf = append(w.buf, qids.buf...)
			sendMsg(c, rWalk, tag, w.buf)
		case tOpen:
			f := r.u32()
			_ = r.u8() // mode
			fd, ok := fids[f]
			if !ok || r.err {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			qidTyp, _, exists := s.kindOf(fd.path)
			if !exists {
				sendError(c, tag, "file does not exist", dotu, dotl)
				continue
			}
			fd.open = true
			var w writer
			w.qidType(qidTyp, fd.path)
			w.u32(msize - 24) // iounit
			sendMsg(c, rOpen, tag, w.buf)
		case tCreate:
			f := r.u32()
			name := r.str()
			perm := r.u32()
			_ = r.u8()
			fd, ok := fids[f]
			if !ok || r.err {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			p := path.Join(fd.path, name)
			isDir := perm&0x80000000 != 0
			s.mu.Lock()
			if isDir {
				s.dirs[p] = true
			} else if _, exists := s.data[p]; !exists {
				s.data[p] = &fileNode{}
			}
			s.mu.Unlock()
			fd.path = p
			fd.open = true
			var w writer
			w.qid(isDir, p)
			w.u32(msize - 24)
			sendMsg(c, rCreate, tag, w.buf)
		case tRead:
			f := r.u32()
			offset := r.u64()
			count := r.u32()
			fd, ok := fids[f]
			if !ok || r.err {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			isDir, _ := s.exists(fd.path)
			var data []byte
			if isDir {
				// Directory read: concatenated stat entries.
				s.mu.Lock()
				for p, b := range s.data {
					if path.Dir(p) == fd.path {
						data = append(data, statBytes(p, false, uint64(len(b.data)), dotu)...)
					}
				}
				for p := range s.dirs {
					if p != fd.path && path.Dir(p) == fd.path {
						data = append(data, statBytes(p, true, 0, dotu)...)
					}
				}
				s.mu.Unlock()
			} else {
				b, exists := s.readFile(fd.path)
				if !exists {
					sendError(c, tag, "file does not exist", dotu, dotl)
					continue
				}
				data = b
			}
			var chunk []byte
			if offset < uint64(len(data)) {
				end := int(offset) + int(count)
				if end > len(data) {
					end = len(data)
				}
				chunk = data[offset:end]
			}
			var w writer
			w.u32(uint32(len(chunk)))
			w.buf = append(w.buf, chunk...)
			sendMsg(c, rRead, tag, w.buf)
		case tWrite:
			f := r.u32()
			offset := r.u64()
			count := int(r.u32())
			data := r.bytes(count)
			fd, ok := fids[f]
			if !ok || r.err {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			s.writeAt(fd.path, offset, data)
			var w writer
			w.u32(uint32(count))
			sendMsg(c, rWrite, tag, w.buf)
		case tClunk:
			f := r.u32()
			delete(fids, f)
			sendMsg(c, rClunk, tag, nil)
		case tRemove:
			f := r.u32()
			fd, ok := fids[f]
			if ok {
				s.mu.Lock()
				delete(s.data, fd.path)
				delete(s.dirs, fd.path)
				s.mu.Unlock()
				delete(fids, f)
			}
			sendMsg(c, rRemove, tag, nil)
		case tStat:
			f := r.u32()
			fd, ok := fids[f]
			if !ok {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			isDir, exists := s.exists(fd.path)
			if !exists {
				sendError(c, tag, "file does not exist", dotu, dotl)
				continue
			}
			var size uint64
			if !isDir {
				b, _ := s.readFile(fd.path)
				size = uint64(len(b))
			}
			// Rstat payload is stat[n]; statBytes already carries the
			// stat's own size[2] prefix.
			st := statBytes(fd.path, isDir, size, dotu)
			sendMsg(c, rStat, tag, st)
		case tWstat:
			// Twstat fid[4] stat[n]: fields set to all-ones (or "" for
			// name) mean "no change". Rename (name) and truncate/extend
			// (length) are applied; mode/atime/mtime/uid/gid are accepted
			// but not stored. .u extension fields are tolerated.
			f := r.u32()
			_ = r.u16() // outer stat size
			_ = r.u16() // type
			_ = r.u32() // dev
			_ = r.bytes(13)
			_ = r.u32() // mode
			_ = r.u32() // atime
			_ = r.u32() // mtime
			length := r.u64()
			name := r.str()
			_ = r.str() // uid
			_ = r.str() // gid
			_ = r.str() // muid
			// Remaining bytes (9P2000.u extension/n_uid/...) ignored.
			fd, ok := fids[f]
			if !ok || r.err {
				sendError(c, tag, "unknown fid", dotu, dotl)
				continue
			}
			if fd.auth {
				sendError(c, tag, "cannot wstat auth fid", dotu, dotl)
				continue
			}
			isDir, exists := s.exists(fd.path)
			if !exists {
				sendError(c, tag, "file does not exist", dotu, dotl)
				continue
			}
			if name != "" && name != path.Base(fd.path) {
				if strings.Contains(name, "/") || fd.path == "/" {
					sendError(c, tag, "bad name in Twstat", dotu, dotl)
					continue
				}
				newPath := path.Join(path.Dir(fd.path), name)
				if _, taken := s.exists(newPath); taken {
					sendError(c, tag, "file already exists", dotu, dotl)
					continue
				}
				oldPath := fd.path
				s.mu.Lock()
				// Move the entry and any subtree (directories).
				for p, b := range s.data {
					if p == oldPath || strings.HasPrefix(p, oldPath+"/") {
						s.data[newPath+strings.TrimPrefix(p, oldPath)] = b
						delete(s.data, p)
					}
				}
				for p := range s.dirs {
					if p == oldPath || strings.HasPrefix(p, oldPath+"/") {
						s.dirs[newPath+strings.TrimPrefix(p, oldPath)] = true
						delete(s.dirs, p)
					}
				}
				s.mu.Unlock()
				for _, other := range fids {
					if other.path == oldPath || strings.HasPrefix(other.path, oldPath+"/") {
						other.path = newPath + strings.TrimPrefix(other.path, oldPath)
					}
				}
				if s.h != nil {
					s.call("file.rename", oldPath, []byte(newPath))
				}
			}
			if length != ^uint64(0) {
				if isDir {
					sendError(c, tag, "cannot truncate directory", dotu, dotl)
					continue
				}
				s.mu.Lock()
				node := s.data[fd.path]
				if node == nil {
					node = &fileNode{}
					s.data[fd.path] = node
				}
				nb := make([]byte, length)
				copy(nb, node.data)
				node.data = nb
				full := append([]byte(nil), nb...)
				s.mu.Unlock()
				if s.h != nil {
					s.call("file.write", fd.path, full)
				}
			}
			sendMsg(c, rWstat, tag, nil)
		case tFlush:
			// Tflush oldtag[2] -> Rflush. Requests are handled
			// sequentially on this connection, so the flushed
			// request has already completed (or never arrived);
			// Rflush is always the correct reply.
			_ = r.u16() // oldtag
			sendMsg(c, rFlush, tag, nil)
		default:
			if dotl && s.handleL(c, typ, tag, r, fids, msize, connID) {
				continue
			}
			sendError(c, tag, fmt.Sprintf("unknown message type %d", typ), dotu, dotl)
		}
	}
}

// statBytes builds a 9P stat structure including its size[2] prefix, as
// used both in Rstat and in directory reads.
func statBytes(p string, isDir bool, size uint64, dotu bool) []byte {
	var body writer
	body.u16(0) // type
	body.u32(0) // dev
	body.qid(isDir, p)
	if isDir {
		body.u32(0x80000000 | 0755)
	} else {
		body.u32(0644)
	}
	now := uint32(time.Now().Unix())
	body.u32(now) // atime
	body.u32(now) // mtime
	body.u64(size)
	name := path.Base(p)
	if p == "/" {
		name = "/"
	}
	body.str(name)
	body.str("sutra") // uid
	body.str("sutra") // gid
	body.str("sutra") // muid
	if dotu {
		body.str("") // extension
		body.u32(0)  // n_uid
		body.u32(0)  // n_gid
		body.u32(0)  // n_muid
	}
	var w writer
	w.u16(uint16(len(body.buf)))
	w.buf = append(w.buf, body.buf...)
	return w.buf
}
