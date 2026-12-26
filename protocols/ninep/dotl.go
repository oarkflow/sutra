package ninep

import (
	"net"
	"path"
	"sort"
	"strings"
	"time"
)

// 9P2000.L subset (Linux variant). Message type numbers per the
// 9P2000.L specification (include/net/9p/9p.h in Linux):
//
//	Tlerror 6 Rlerror 7, Tstatfs 8 Rstatfs 9, Tlopen 12 Rlopen 13,
//	Tlcreate 14 Rlcreate 15, Tsymlink 16 Rsymlink 17, Tmknod 18
//	Rmknod 19, Trename 20 Rrename 21, Treadlink 22 Rreadlink 23,
//	Tgetattr 24 Rgetattr 25, Tsetattr 26 Rsetattr 27, Treaddir 40
//	Rreaddir 41, Tfsync 50 Rfsync 51, Tlock 52 Rlock 53, Tgetlock 54
//	Rgetlock 55, Tlink 70 Rlink 71, Tmkdir 72 Rmkdir 73, Trenameat 74
//	Rrenameat 75, Tunlinkat 76 Runlinkat 77.
//
// Errors in a .L session are Rlerror carrying a Linux errno. Subset
// limits: uid/gid are not stored (reported 0), atime/mtime are the
// current time, xattr messages (Txattrwalk etc.) are not implemented.
// Tlock/Tgetlock keep a real POSIX byte-range lock table with
// conflict detection (locks.go); Tlink creates a true hardlink
// (shared fileNode), so writes through either name are visible
// through both and getattr reports the real nlink.
const (
	tLerror   = 6
	rLerror   = 7
	tStatfs   = 8
	rStatfs   = 9
	tLopen    = 12
	rLopen    = 13
	tLcreate  = 14
	rLcreate  = 15
	tSymlink  = 16
	rSymlink  = 17
	tMknod    = 18
	rMknod    = 19
	tRename   = 20
	rRename   = 21
	tReadlink = 22
	rReadlink = 23
	tGetattr  = 24
	rGetattr  = 25
	tSetattr  = 26
	rSetattr  = 27
	tReaddir  = 40
	rReaddir  = 41
	tFsync    = 50
	rFsync    = 51
	tLock     = 52
	rLock     = 53
	tGetlock  = 54
	rGetlock  = 55
	tLink     = 70
	rLink     = 71
	tMkdir    = 72
	rMkdir    = 73
	tRenameat = 74
	rRenameat = 75
	tUnlinkat = 76
	rUnlinkat = 77

	tFlush = 108
	rFlush = 109
)

const (
	qidSymlink = 0x02 // QTSYMLINK

	// Linux errno values used in Rlerror.
	errnoEPERM     = 1
	errnoENOENT    = 2
	errnoEBADF     = 9
	errnoEEXIST    = 17
	errnoENOTDIR   = 20
	errnoEISDIR    = 21
	errnoEINVAL    = 22
	errnoENOTEMPTY = 39
)

// kindOf reports the qid type for p and whether it exists.
func (s *server) kindOf(p string) (qidTyp uint8, isDir, exists bool) {
	s.mu.Lock()
	_, isLink := s.symlinks[p]
	_, isFile := s.data[p]
	isDir = s.dirs[p]
	s.mu.Unlock()
	switch {
	case isLink:
		return qidSymlink, false, true
	case isDir:
		return qidDir, true, true
	case isFile:
		return qidFile, false, true
	}
	if s.h != nil {
		if _, ok := s.exists(p); ok {
			return qidFile, false, true
		}
	}
	return qidFile, false, false
}

// modeOf returns the Linux mode (type bits + permissions) for p.
func (s *server) modeOf(p string) uint32 {
	s.mu.Lock()
	m, ok := s.modes[p]
	s.mu.Unlock()
	if ok {
		return m
	}
	typ, isDir, _ := s.kindOf(p)
	switch {
	case isDir:
		return 0040000 | 0755
	case typ == qidSymlink:
		return 0120000 | 0777
	default:
		return 0100000 | 0644
	}
}

func sendLerror(c net.Conn, tag uint16, errno uint32) {
	var w writer
	w.u32(errno)
	sendMsg(c, rLerror, tag, w.buf)
}

// handleL dispatches one 9P2000.L message. Returns false when typ is not
// a .L message (caller falls through to Rerror).
func (s *server) handleL(c net.Conn, typ uint8, tag uint16, r *reader,
	fids map[uint32]*fid, msize uint32, connID uint64) bool {
	fail := func(errno uint32) bool {
		sendLerror(c, tag, errno)
		return true
	}
	lookup := func(f uint32) (*fid, bool) {
		fd, ok := fids[f]
		return fd, ok && !r.err
	}
	// moveTree renames oldPath (and subtree) to newPath in all maps.
	moveTree := func(oldPath, newPath string) {
		s.mu.Lock()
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
		for p, t := range s.symlinks {
			if p == oldPath || strings.HasPrefix(p, oldPath+"/") {
				s.symlinks[newPath+strings.TrimPrefix(p, oldPath)] = t
				delete(s.symlinks, p)
			}
		}
		for p, m := range s.modes {
			if p == oldPath || strings.HasPrefix(p, oldPath+"/") {
				s.modes[newPath+strings.TrimPrefix(p, oldPath)] = m
				delete(s.modes, p)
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

	switch typ {
	case tStatfs:
		f := r.u32()
		if _, ok := lookup(f); !ok {
			return fail(errnoEBADF)
		}
		var w writer
		w.u32(0x01021997) // f_type (V9FS_MAGIC)
		w.u32(4096)       // f_bsize
		w.u64(1 << 20)    // f_blocks
		w.u64(1 << 20)    // f_bfree
		w.u64(1 << 20)    // f_bavail
		w.u64(1 << 16)    // f_files
		w.u64(1 << 16)    // f_ffree
		w.u64(1)          // f_fsid
		w.u32(255)        // f_namelen
		sendMsg(c, rStatfs, tag, w.buf)

	case tLopen:
		// Tlopen fid[4] flags[4] -> Rlopen qid[13] iounit[4]
		f := r.u32()
		flags := r.u32()
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		qidTyp, isDir, exists := s.kindOf(fd.path)
		if !exists {
			return fail(errnoENOENT)
		}
		const oTrunc = 0x200
		if flags&oTrunc != 0 && !isDir {
			s.mu.Lock()
			if node := s.data[fd.path]; node != nil {
				node.data = nil
			} else {
				s.data[fd.path] = &fileNode{}
			}
			s.mu.Unlock()
			if s.h != nil {
				s.call("file.write", fd.path, nil)
			}
		}
		fd.open = true
		var w writer
		w.qidType(qidTyp, fd.path)
		w.u32(msize - 24)
		sendMsg(c, rLopen, tag, w.buf)

	case tLcreate:
		// Tlcreate fid[4] name[s] flags[4] mode[4] gid[4]
		f := r.u32()
		name := r.str()
		_ = r.u32() // flags
		mode := r.u32()
		_ = r.u32() // gid
		fd, ok := lookup(f)
		if !ok || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(fd.path, name)
		s.mu.Lock()
		if _, exists := s.data[p]; !exists {
			s.data[p] = &fileNode{}
		}
		if mode != 0 {
			if mode&0170000 == 0 {
				mode |= 0100000
			}
			s.modes[p] = mode
		}
		s.mu.Unlock()
		fd.path = p
		fd.open = true
		var w writer
		w.qidType(qidFile, p)
		w.u32(msize - 24)
		sendMsg(c, rLcreate, tag, w.buf)

	case tSymlink:
		// Tsymlink fid[4] name[s] symtgt[s] gid[4] -> Rsymlink qid[13]
		f := r.u32()
		name := r.str()
		target := r.str()
		_ = r.u32() // gid
		fd, ok := lookup(f)
		if !ok || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(fd.path, name)
		if _, _, exists := s.kindOf(p); exists {
			return fail(errnoEEXIST)
		}
		s.mu.Lock()
		s.symlinks[p] = target
		s.mu.Unlock()
		var w writer
		w.qidType(qidSymlink, p)
		sendMsg(c, rSymlink, tag, w.buf)

	case tMknod:
		// Tmknod fid[4] name[s] mode[4] major[4] minor[4] gid[4]
		f := r.u32()
		name := r.str()
		mode := r.u32()
		_ = r.u32() // major
		_ = r.u32() // minor
		_ = r.u32() // gid
		fd, ok := lookup(f)
		if !ok || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(fd.path, name)
		if _, _, exists := s.kindOf(p); exists {
			return fail(errnoEEXIST)
		}
		s.mu.Lock()
		s.data[p] = &fileNode{}
		s.modes[p] = mode
		s.mu.Unlock()
		var w writer
		w.qidType(qidFile, p)
		sendMsg(c, rMknod, tag, w.buf)

	case tRename:
		// Trename fid[4] name[s] -> Rrename
		f := r.u32()
		name := r.str()
		fd, ok := lookup(f)
		if !ok || name == "" || strings.Contains(name, "/") || fd.path == "/" {
			return fail(errnoEINVAL)
		}
		if _, _, exists := s.kindOf(fd.path); !exists {
			return fail(errnoENOENT)
		}
		moveTree(fd.path, path.Join(path.Dir(fd.path), name))
		sendMsg(c, rRename, tag, nil)

	case tReadlink:
		f := r.u32()
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		s.mu.Lock()
		target, isLink := s.symlinks[fd.path]
		s.mu.Unlock()
		if !isLink {
			return fail(errnoEINVAL)
		}
		var w writer
		w.str(target)
		sendMsg(c, rReadlink, tag, w.buf)

	case tGetattr:
		// Tgetattr fid[4] request_mask[8] -> Rgetattr (see layout below)
		f := r.u32()
		_ = r.u64() // request_mask
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		qidTyp, isDir, exists := s.kindOf(fd.path)
		if !exists {
			return fail(errnoENOENT)
		}
		var size uint64
		if !isDir && qidTyp != qidSymlink {
			b, _ := s.readFile(fd.path)
			size = uint64(len(b))
		}
		now := uint64(time.Now().Unix())
		var w writer
		w.u64(0x07ff) // valid: P9_GETATTR_BASIC
		w.qidType(qidTyp, fd.path)
		w.u32(s.modeOf(fd.path))
		w.u32(0)                // uid
		w.u32(0)                // gid
		w.u64(s.nlink(fd.path)) // nlink (hardlink count)
		w.u64(0)                // rdev
		w.u64(size)
		w.u64(4096)               // blksize
		w.u64((size + 511) / 512) // blocks
		w.u64(now)                // atime sec
		w.u64(0)                  // atime nsec
		w.u64(now)                // mtime sec
		w.u64(0)                  // mtime nsec
		w.u64(now)                // ctime sec
		w.u64(0)                  // ctime nsec
		w.u64(now)                // btime sec
		w.u64(0)                  // btime nsec
		w.u64(0)                  // gen
		w.u64(0)                  // data_version
		sendMsg(c, rGetattr, tag, w.buf)

	case tSetattr:
		// Tsetattr fid[4] valid[4] mode[4] uid[4] gid[4] size[8]
		//          atime_sec[8] atime_nsec[8] mtime_sec[8] mtime_nsec[8]
		f := r.u32()
		valid := r.u32()
		mode := r.u32()
		_ = r.u32() // uid
		_ = r.u32() // gid
		size := r.u64()
		_ = r.u64() // atime sec
		_ = r.u64() // atime nsec
		_ = r.u64() // mtime sec
		_ = r.u64() // mtime nsec
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		_, isDir, exists := s.kindOf(fd.path)
		if !exists {
			return fail(errnoENOENT)
		}
		const (
			setattrMode = 1 << 0
			setattrSize = 1 << 3
		)
		if valid&setattrMode != 0 {
			cur := s.modeOf(fd.path)
			s.mu.Lock()
			s.modes[fd.path] = (cur & 0170000) | (mode & 07777)
			s.mu.Unlock()
		}
		if valid&setattrSize != 0 {
			if isDir {
				return fail(errnoEISDIR)
			}
			s.mu.Lock()
			node := s.data[fd.path]
			if node == nil {
				node = &fileNode{}
				s.data[fd.path] = node
			}
			nb := make([]byte, size)
			copy(nb, node.data)
			node.data = nb
			full := append([]byte(nil), nb...)
			s.mu.Unlock()
			if s.h != nil {
				s.call("file.write", fd.path, full)
			}
		}
		sendMsg(c, rSetattr, tag, nil)

	case tReaddir:
		// Treaddir fid[4] offset[8] count[4] ->
		// Rreaddir count[4] data: *(qid[13] offset[8] type[1] name[s])
		// offset is an entry-index cookie (0 = start).
		f := r.u32()
		offset := r.u64()
		count := r.u32()
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		if _, isDir, exists := s.kindOf(fd.path); !exists || !isDir {
			return fail(errnoENOTDIR)
		}
		type ent struct {
			name string
			typ  uint8 // DT_*
			qid  uint8
			p    string
		}
		var ents []ent
		s.mu.Lock()
		for p := range s.data {
			if path.Dir(p) == fd.path {
				ents = append(ents, ent{path.Base(p), 8, qidFile, p}) // DT_REG
			}
		}
		for p := range s.dirs {
			if p != fd.path && path.Dir(p) == fd.path {
				ents = append(ents, ent{path.Base(p), 4, qidDir, p}) // DT_DIR
			}
		}
		for p := range s.symlinks {
			if path.Dir(p) == fd.path {
				ents = append(ents, ent{path.Base(p), 10, qidSymlink, p}) // DT_LNK
			}
		}
		s.mu.Unlock()
		sort.Slice(ents, func(i, j int) bool { return ents[i].name < ents[j].name })
		var data writer
		for i := int(offset); i < len(ents); i++ {
			var e writer
			e.qidType(ents[i].qid, ents[i].p)
			e.u64(uint64(i + 1)) // cookie for the next entry
			e.u8(ents[i].typ)
			e.str(ents[i].name)
			if uint32(len(data.buf)+len(e.buf)) > count && len(data.buf) > 0 {
				break
			}
			data.buf = append(data.buf, e.buf...)
		}
		var w writer
		w.u32(uint32(len(data.buf)))
		w.buf = append(w.buf, data.buf...)
		sendMsg(c, rReaddir, tag, w.buf)

	case tFsync:
		f := r.u32()
		_ = r.u32() // datasync
		if _, ok := lookup(f); !ok {
			return fail(errnoEBADF)
		}
		// In-memory store: nothing to flush.
		sendMsg(c, rFsync, tag, nil)

	case tLock:
		// Tlock fid[4] type[1] flags[4] start[8] length[8] proc_id[4]
		//       client_id[s] -> Rlock status[1].
		// type: F_RDLCK=0, F_WRLCK=1, F_UNLCK=2. flags bit0 =
		// P9_LOCK_FLAGS_BLOCK (wait for conflicts, bounded).
		f := r.u32()
		ltype := r.u8()
		flags := r.u32()
		start := r.u64()
		length := r.u64()
		procID := r.u32()
		clientID := r.str()
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		if ltype > 2 {
			return fail(errnoEINVAL)
		}
		status := s.posixLock(fd.path, ltype, flags, start, length, procID, clientID, connID)
		var w writer
		w.u8(status)
		sendMsg(c, rLock, tag, w.buf)

	case tGetlock:
		// Tgetlock fid[4] type[1] start[8] length[8] proc_id[4]
		//          client_id[s] -> Rgetlock type[1] start[8] length[8]
		//          proc_id[4] client_id[s]: the first conflicting lock
		//          held by another owner, or F_UNLCK if none.
		f := r.u32()
		ltype := r.u8()
		start := r.u64()
		length := r.u64()
		procID := r.u32()
		clientID := r.str()
		fd, ok := lookup(f)
		if !ok {
			return fail(errnoEBADF)
		}
		var w writer
		if conflict, found := s.posixGetlock(fd.path, ltype, start, length, procID, clientID, connID); found {
			w.u8(conflict.typ)
			w.u64(conflict.start)
			w.u64(conflict.length)
			w.u32(conflict.procID)
			w.str(conflict.clientID)
		} else {
			w.u8(2) // F_UNLCK
			w.u64(0)
			w.u64(0)
			w.u32(0)
			w.str("")
		}
		sendMsg(c, rGetlock, tag, w.buf)

	case tLink:
		// Tlink dfid[4] fid[4] name[s] -> Rlink. True hardlink: both
		// names share one fileNode.
		df := r.u32()
		f := r.u32()
		name := r.str()
		dfd, ok1 := lookup(df)
		fd, ok2 := fids[f]
		if !ok1 || !ok2 || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(dfd.path, name)
		if _, _, exists := s.kindOf(p); exists {
			return fail(errnoEEXIST)
		}
		if _, isDir, exists := s.kindOf(fd.path); !exists {
			return fail(errnoENOENT)
		} else if isDir {
			return fail(errnoEPERM) // hardlink to a directory
		}
		s.mu.Lock()
		node := s.data[fd.path]
		if node == nil {
			// Handler-only file: materialize a node and point the
			// source name at it too, so the link really shares.
			s.mu.Unlock()
			b, exists := s.readFile(fd.path)
			if !exists {
				return fail(errnoENOENT)
			}
			s.mu.Lock()
			node = s.data[fd.path]
			if node == nil {
				node = &fileNode{data: append([]byte(nil), b...)}
				s.data[fd.path] = node
			}
		}
		s.data[p] = node
		if m, ok := s.modes[fd.path]; ok {
			s.modes[p] = m
		}
		s.mu.Unlock()
		sendMsg(c, rLink, tag, nil)

	case tMkdir:
		// Tmkdir fid[4] name[s] mode[4] gid[4] -> Rmkdir qid[13]
		f := r.u32()
		name := r.str()
		mode := r.u32()
		_ = r.u32() // gid
		fd, ok := lookup(f)
		if !ok || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(fd.path, name)
		if _, _, exists := s.kindOf(p); exists {
			return fail(errnoEEXIST)
		}
		s.mu.Lock()
		s.dirs[p] = true
		if mode != 0 {
			if mode&0170000 == 0 {
				mode |= 0040000
			}
			s.modes[p] = mode
		}
		s.mu.Unlock()
		var w writer
		w.qidType(qidDir, p)
		sendMsg(c, rMkdir, tag, w.buf)

	case tRenameat:
		// Trenameat olddirfid[4] oldname[s] newdirfid[4] newname[s]
		oldDir := r.u32()
		oldName := r.str()
		newDir := r.u32()
		newName := r.str()
		ofd, ok1 := lookup(oldDir)
		nfd, ok2 := fids[newDir]
		if !ok1 || !ok2 || oldName == "" || newName == "" ||
			strings.Contains(oldName, "/") || strings.Contains(newName, "/") {
			return fail(errnoEINVAL)
		}
		oldPath := path.Join(ofd.path, oldName)
		if _, _, exists := s.kindOf(oldPath); !exists {
			return fail(errnoENOENT)
		}
		moveTree(oldPath, path.Join(nfd.path, newName))
		sendMsg(c, rRenameat, tag, nil)

	case tUnlinkat:
		// Tunlinkat dirfid[4] name[s] flags[4] -> Runlinkat
		// flags: AT_REMOVEDIR (0x200) required to remove a directory.
		df := r.u32()
		name := r.str()
		flags := r.u32()
		fd, ok := lookup(df)
		if !ok || name == "" || strings.Contains(name, "/") {
			return fail(errnoEINVAL)
		}
		p := path.Join(fd.path, name)
		_, isDir, exists := s.kindOf(p)
		if !exists {
			return fail(errnoENOENT)
		}
		const atRemoveDir = 0x200
		if isDir && flags&atRemoveDir == 0 {
			return fail(errnoEISDIR)
		}
		s.mu.Lock()
		if isDir {
			for q := range s.data {
				if path.Dir(q) == p {
					s.mu.Unlock()
					return fail(errnoENOTEMPTY)
				}
			}
			for q := range s.dirs {
				if q != p && path.Dir(q) == p {
					s.mu.Unlock()
					return fail(errnoENOTEMPTY)
				}
			}
			for q := range s.symlinks {
				if path.Dir(q) == p {
					s.mu.Unlock()
					return fail(errnoENOTEMPTY)
				}
			}
		}
		delete(s.data, p)
		delete(s.dirs, p)
		delete(s.symlinks, p)
		delete(s.modes, p)
		s.mu.Unlock()
		if s.h != nil {
			s.call("file.delete", p, nil)
		}
		sendMsg(c, rUnlinkat, tag, nil)

	default:
		return false
	}
	return true
}
