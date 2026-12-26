package resp

// Persistence: SAVE/BGSAVE/LASTSAVE snapshots and BGREWRITEAOF.
//
// Snapshot format is Sutra's own RDB-like binary format (magic
// "SUTRARDB01", varint-framed entries for string/hash/list/set/zset/
// stream incl. groups and pending state, CRC32 trailer). It is NOT
// Redis RDB and cannot be loaded by Redis (nor vice versa). The same
// bytes are the PSYNC full-sync payload. Serialization happens under
// the executor lock (no fork); BGSAVE only moves the file write to a
// goroutine. Startup loads Options.RDBPath when set and no AOF is
// configured (AOF wins, like Redis).
//
// BGREWRITEAOF regenerates a minimal command log from live state
// (one creation command per key, PEXPIREAT for expiries, XGROUP/
// XCLAIM FORCE to rebuild pending state, FUNCTION LOAD/SCRIPT LOAD
// for loaded code; ACL users are not rewritten). Commands appended
// while the rewrite file is being written are carried over as a tail.
// In handler mode, snapshot load pushes string values to the handler
// but cannot delete handler keys absent from the snapshot.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const snapshotMagic = "SUTRARDB01"

type snapWriter struct{ buf bytes.Buffer }

func (w *snapWriter) uvarint(n uint64) {
	var tmp [binary.MaxVarintLen64]byte
	w.buf.Write(tmp[:binary.PutUvarint(tmp[:], n)])
}
func (w *snapWriter) varint(n int64) {
	var tmp [binary.MaxVarintLen64]byte
	w.buf.Write(tmp[:binary.PutVarint(tmp[:], n)])
}
func (w *snapWriter) str(s string) {
	w.uvarint(uint64(len(s)))
	w.buf.WriteString(s)
}
func (w *snapWriter) byte_(b byte) { w.buf.WriteByte(b) }

// serializeSnapshot renders all DBs. Caller holds execMu.
func (s *server) serializeSnapshot() []byte {
	w := &snapWriter{}
	w.buf.WriteString(snapshotMagic)
	// Count non-empty DBs first.
	type dbSnap struct {
		idx  int
		keys []string
	}
	var dbs []dbSnap
	for i := range s.dbs {
		keys := s.allKeys(i, "*")
		if len(keys) > 0 {
			dbs = append(dbs, dbSnap{i, keys})
		}
	}
	w.uvarint(uint64(len(dbs)))
	kindCode := map[string]byte{
		"string": 0, "hash": 1, "list": 2, "set": 3, "zset": 4, "stream": 5,
	}
	for _, d := range dbs {
		w.uvarint(uint64(d.idx))
		w.uvarint(uint64(len(d.keys)))
		for _, key := range d.keys {
			e := s.liveEntry(d.idx, key)
			kind := "string"
			var expire time.Time
			if e != nil {
				kind, expire = e.kind, e.expire
			}
			w.str(key)
			w.byte_(kindCode[kind])
			if expire.IsZero() {
				w.varint(0)
			} else {
				w.varint(expire.UnixNano())
			}
			switch kind {
			case "string":
				v, _, _ := s.getString(d.idx, key)
				w.str(v)
			case "hash":
				w.uvarint(uint64(len(e.hash)))
				for _, f := range e.horder {
					if v, ok := e.hash[f]; ok {
						w.str(f)
						w.str(v)
					}
				}
			case "list":
				w.uvarint(uint64(len(e.list)))
				for _, item := range e.list {
					w.str(item)
				}
			case "set":
				members := make([]string, 0, len(e.set))
				for m := range e.set {
					members = append(members, m)
				}
				sort.Strings(members)
				w.uvarint(uint64(len(members)))
				for _, m := range members {
					w.str(m)
				}
			case "zset":
				members := sortedZMembers(e)
				w.uvarint(uint64(len(members)))
				for _, m := range members {
					w.str(m)
					var tmp [8]byte
					binary.BigEndian.PutUint64(tmp[:], math.Float64bits(e.zset[m]))
					w.buf.Write(tmp[:])
				}
			case "stream":
				sd := e.stream
				w.uvarint(uint64(len(sd.entries)))
				for _, en := range sd.entries {
					w.uvarint(en.id.ms)
					w.uvarint(en.id.seq)
					w.uvarint(uint64(len(en.fields)))
					for _, f := range en.fields {
						w.str(f)
					}
				}
				if sd.hasLast {
					w.byte_(1)
					w.uvarint(sd.last.ms)
					w.uvarint(sd.last.seq)
				} else {
					w.byte_(0)
				}
				gnames := make([]string, 0, len(sd.groups))
				for g := range sd.groups {
					gnames = append(gnames, g)
				}
				sort.Strings(gnames)
				w.uvarint(uint64(len(gnames)))
				for _, gname := range gnames {
					g := sd.groups[gname]
					w.str(g.name)
					w.uvarint(g.last.ms)
					w.uvarint(g.last.seq)
					consumers := make([]string, 0, len(g.consumers))
					for c := range g.consumers {
						consumers = append(consumers, c)
					}
					sort.Strings(consumers)
					w.uvarint(uint64(len(consumers)))
					for _, c := range consumers {
						w.str(c)
					}
					pend := make([]*pendingEntry, 0, len(g.pending))
					for _, p := range g.pending {
						pend = append(pend, p)
					}
					sort.Slice(pend, func(a, b int) bool { return pend[a].id.less(pend[b].id) })
					w.uvarint(uint64(len(pend)))
					for _, p := range pend {
						w.uvarint(p.id.ms)
						w.uvarint(p.id.seq)
						w.str(p.consumer)
						w.varint(p.delivered.UnixNano())
						w.varint(p.deliveries)
					}
				}
			}
		}
	}
	out := w.buf.Bytes()
	var crc [4]byte
	binary.BigEndian.PutUint32(crc[:], crc32.ChecksumIEEE(out))
	return append(out, crc[:]...)
}

type snapReader struct {
	buf []byte
	pos int
	err error
}

func (r *snapReader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	n, m := binary.Uvarint(r.buf[r.pos:])
	if m <= 0 {
		r.err = fmt.Errorf("corrupt snapshot")
		return 0
	}
	r.pos += m
	return n
}
func (r *snapReader) varint() int64 {
	if r.err != nil {
		return 0
	}
	n, m := binary.Varint(r.buf[r.pos:])
	if m <= 0 {
		r.err = fmt.Errorf("corrupt snapshot")
		return 0
	}
	r.pos += m
	return n
}
func (r *snapReader) str() string {
	n := r.uvarint()
	if r.err != nil {
		return ""
	}
	if uint64(len(r.buf)-r.pos) < n {
		r.err = fmt.Errorf("corrupt snapshot")
		return ""
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s
}
func (r *snapReader) byte_() byte {
	if r.pos >= len(r.buf) {
		r.err = fmt.Errorf("corrupt snapshot")
		return 0
	}
	b := r.buf[r.pos]
	r.pos++
	return b
}

// loadSnapshot replaces all DB contents. Caller holds execMu (or the
// server is not yet accepting).
func (s *server) loadSnapshot(data []byte) error {
	if len(data) < len(snapshotMagic)+4 ||
		string(data[:len(snapshotMagic)]) != snapshotMagic {
		return fmt.Errorf("resp: not a Sutra snapshot (bad magic)")
	}
	body := data[:len(data)-4]
	want := binary.BigEndian.Uint32(data[len(data)-4:])
	if crc32.ChecksumIEEE(body) != want {
		return fmt.Errorf("resp: snapshot CRC mismatch")
	}
	r := &snapReader{buf: body, pos: len(snapshotMagic)}
	kindName := []string{"string", "hash", "list", "set", "zset", "stream"}
	newDBs := make([]map[string]*entry, len(s.dbs))
	for i := range newDBs {
		newDBs[i] = map[string]*entry{}
	}
	numDBs := r.uvarint()
	for d := uint64(0); d < numDBs; d++ {
		idx := int(r.uvarint())
		n := r.uvarint()
		for i := uint64(0); i < n; i++ {
			key := r.str()
			code := r.byte_()
			expireNano := r.varint()
			if int(code) >= len(kindName) {
				return fmt.Errorf("resp: corrupt snapshot (bad type)")
			}
			kind := kindName[code]
			e := &entry{kind: kind}
			if expireNano != 0 {
				e.expire = time.Unix(0, expireNano)
			}
			switch kind {
			case "string":
				e.str = r.str()
			case "hash":
				e.hash = map[string]string{}
				m := r.uvarint()
				for j := uint64(0); j < m; j++ {
					f, v := r.str(), r.str()
					if _, exists := e.hash[f]; !exists {
						e.horder = append(e.horder, f)
					}
					e.hash[f] = v
				}
			case "list":
				m := r.uvarint()
				for j := uint64(0); j < m; j++ {
					e.list = append(e.list, r.str())
				}
			case "set":
				e.set = map[string]bool{}
				m := r.uvarint()
				for j := uint64(0); j < m; j++ {
					e.set[r.str()] = true
				}
			case "zset":
				e.zset = map[string]float64{}
				m := r.uvarint()
				for j := uint64(0); j < m; j++ {
					member := r.str()
					if len(r.buf)-r.pos < 8 {
						r.err = fmt.Errorf("corrupt snapshot")
						break
					}
					bits := binary.BigEndian.Uint64(r.buf[r.pos:])
					r.pos += 8
					e.zset[member] = math.Float64frombits(bits)
				}
			case "stream":
				sd := newStreamData()
				m := r.uvarint()
				for j := uint64(0); j < m; j++ {
					id := streamID{r.uvarint(), r.uvarint()}
					nf := r.uvarint()
					fields := make([]string, 0, nf)
					for k := uint64(0); k < nf; k++ {
						fields = append(fields, r.str())
					}
					sd.entries = append(sd.entries, streamEntry{id: id, fields: fields})
				}
				if r.byte_() == 1 {
					sd.last = streamID{r.uvarint(), r.uvarint()}
					sd.hasLast = true
				}
				ng := r.uvarint()
				for j := uint64(0); j < ng; j++ {
					g := &streamGroup{
						name:      r.str(),
						consumers: map[string]bool{},
						pending:   map[string]*pendingEntry{},
					}
					g.last = streamID{r.uvarint(), r.uvarint()}
					nc := r.uvarint()
					for k := uint64(0); k < nc; k++ {
						g.consumers[r.str()] = true
					}
					np := r.uvarint()
					for k := uint64(0); k < np; k++ {
						p := &pendingEntry{id: streamID{r.uvarint(), r.uvarint()}}
						p.consumer = r.str()
						p.delivered = time.Unix(0, r.varint())
						p.deliveries = r.varint()
						g.pending[p.id.String()] = p
						g.consumers[p.consumer] = true
					}
					sd.groups[g.name] = g
				}
				e.stream = sd
			}
			if r.err != nil {
				return fmt.Errorf("resp: %w", r.err)
			}
			if idx >= 0 && idx < len(newDBs) {
				if !e.expire.IsZero() && !time.Now().Before(e.expire) {
					continue // expired while stored
				}
				newDBs[idx][key] = e
			}
		}
	}
	if r.err != nil {
		return fmt.Errorf("resp: %w", r.err)
	}
	for i := range s.dbs {
		s.dbs[i].data = newDBs[i]
		s.dbs[i].flushGen++
		// Handler mode: push string values out, keep placeholders.
		if s.h != nil {
			for key, e := range newDBs[i] {
				if e.kind == "string" {
					s.call("kv.put", key, []string{key, e.str}, []byte(e.str))
					e.str = ""
					e.external = true
				}
			}
		}
	}
	s.wakeBlocked()
	return nil
}

func (s *server) loadRDBFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := s.loadSnapshot(data); err != nil {
		return fmt.Errorf("resp: load %s: %w", path, err)
	}
	if st, err := os.Stat(path); err == nil {
		s.lastSave = st.ModTime()
	}
	return nil
}

func (s *server) rdbPath() string {
	if s.opts.RDBPath != "" {
		return s.opts.RDBPath
	}
	return "dump.rdb"
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *server) cmdPersist(cn *conn, w io.Writer, cmd string, args []string) {
	switch cmd {
	case "LASTSAVE":
		intReply(w, s.lastSave.Unix())
	case "SAVE":
		data := s.serializeSnapshot()
		if err := writeFileAtomic(s.rdbPath(), data); err != nil {
			errReply(w, err.Error())
			return
		}
		s.lastSave = time.Now()
		simple(w, "OK")
	case "BGSAVE":
		if len(args) == 2 && !strings.EqualFold(args[1], "SCHEDULE") {
			syntaxErr(w)
			return
		}
		if s.rdbInProgress {
			errReply(w, "Background save already in progress")
			return
		}
		s.rdbInProgress = true
		data := s.serializeSnapshot()
		path := s.rdbPath()
		go func() {
			err := writeFileAtomic(path, data)
			s.execMu.Lock()
			s.rdbInProgress = false
			if err == nil {
				s.lastSave = time.Now()
			}
			s.execMu.Unlock()
		}()
		simple(w, "Background saving started")
	case "BGREWRITEAOF":
		if s.aof == nil {
			errReply(w, "BGREWRITEAOF with append only file disabled is not supported")
			return
		}
		if s.aofRewriteInProgress {
			errReply(w, "Background append only file rewriting already in progress")
			return
		}
		s.aofRewriteInProgress = true
		minimal, lastDB := s.minimalAOF()
		var capturedSize int64
		if st, err := s.aof.Stat(); err == nil {
			capturedSize = st.Size()
		}
		path := s.opts.AOFPath
		go s.finishAOFRewrite(path, minimal, lastDB, capturedSize, s.aofDB)
		simple(w, "Background append only file rewriting started")
	}
}

func (s *server) finishAOFRewrite(path string, minimal []byte, lastDB int, capturedSize int64, capturedDB int) {
	tmp := path + ".rewrite.tmp"
	err := os.WriteFile(tmp, minimal, 0o644)
	s.execMu.Lock()
	defer s.execMu.Unlock()
	defer func() { s.aofRewriteInProgress = false }()
	if err != nil || s.aof == nil {
		os.Remove(tmp)
		return
	}
	// Carry over commands appended after the snapshot was taken.
	if f, err := os.Open(path); err == nil {
		if _, err := f.Seek(capturedSize, io.SeekStart); err == nil {
			if tail, err := io.ReadAll(f); err == nil && len(tail) > 0 {
				if tf, err := os.OpenFile(tmp, os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
					// The tail was appended assuming the AOF was
					// in capturedDB; the minimal log ends in
					// lastDB, so force a SELECT if they differ.
					// The tail's own SELECTs still apply after.
					if capturedDB != lastDB {
						var sel bytes.Buffer
						writeRESPCommand(&sel, []string{"SELECT", strconv.Itoa(capturedDB)})
						tf.Write(sel.Bytes())
					}
					tf.Write(tail)
					tf.Close()
				}
			}
		}
		f.Close()
	}
	s.aof.Close()
	if err := os.Rename(tmp, path); err != nil {
		// Reopen the original so appends continue.
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			s.aof = f
		}
		return
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		s.aof = f
	}
	// aofDB stays as-is: the tail (or forced SELECT) left the file in
	// that DB; with no tail the minimal log ended in lastDB.
	if st, err := os.Stat(path); err == nil && st.Size() == int64(len(minimal)) {
		s.aofDB = lastDB
	}
}

// minimalAOF renders live state as a minimal RESP command log.
// Caller holds execMu. Returns the log and the final SELECTed DB.
func (s *server) minimalAOF() ([]byte, int) {
	var buf bytes.Buffer
	curDB := 0
	emit := func(args ...string) { writeRESPCommand(&buf, args) }
	for dbIdx := range s.dbs {
		keys := s.allKeys(dbIdx, "*")
		if len(keys) == 0 {
			continue
		}
		if dbIdx != curDB {
			emit("SELECT", strconv.Itoa(dbIdx))
			curDB = dbIdx
		}
		for _, key := range keys {
			e := s.liveEntry(dbIdx, key)
			kind := "string"
			if e != nil {
				kind = e.kind
			}
			switch kind {
			case "string":
				v, _, _ := s.getString(dbIdx, key)
				emit("SET", key, v)
			case "hash":
				args := []string{"HSET", key}
				for _, f := range e.horder {
					if v, ok := e.hash[f]; ok {
						args = append(args, f, v)
					}
				}
				emit(args...)
			case "list":
				emit(append([]string{"RPUSH", key}, e.list...)...)
			case "set":
				members := make([]string, 0, len(e.set))
				for m := range e.set {
					members = append(members, m)
				}
				sort.Strings(members)
				emit(append([]string{"SADD", key}, members...)...)
			case "zset":
				args := []string{"ZADD", key}
				for _, m := range sortedZMembers(e) {
					args = append(args, formatScore(e.zset[m]), m)
				}
				emit(args...)
			case "stream":
				sd := e.stream
				if len(sd.entries) == 0 && len(sd.groups) == 0 {
					emit("XGROUP", "CREATE", key, "__sutra_tmp", "0", "MKSTREAM")
					emit("XGROUP", "DESTROY", key, "__sutra_tmp")
				}
				for _, en := range sd.entries {
					emit(append([]string{"XADD", key, en.id.String()}, en.fields...)...)
				}
				gnames := make([]string, 0, len(sd.groups))
				for g := range sd.groups {
					gnames = append(gnames, g)
				}
				sort.Strings(gnames)
				for _, gname := range gnames {
					g := sd.groups[gname]
					create := []string{"XGROUP", "CREATE", key, g.name, g.last.String()}
					if len(sd.entries) == 0 {
						create = append(create, "MKSTREAM")
					}
					emit(create...)
					consumers := make([]string, 0, len(g.consumers))
					for c := range g.consumers {
						consumers = append(consumers, c)
					}
					sort.Strings(consumers)
					for _, c := range consumers {
						emit("XGROUP", "CREATECONSUMER", key, g.name, c)
					}
					pend := make([]*pendingEntry, 0, len(g.pending))
					for _, p := range g.pending {
						pend = append(pend, p)
					}
					sort.Slice(pend, func(a, b int) bool { return pend[a].id.less(pend[b].id) })
					for _, p := range pend {
						idle := time.Since(p.delivered).Milliseconds()
						if idle < 0 {
							idle = 0
						}
						emit("XCLAIM", key, g.name, p.consumer, "0", p.id.String(),
							"IDLE", strconv.FormatInt(idle, 10),
							"RETRYCOUNT", strconv.FormatInt(p.deliveries, 10), "FORCE")
					}
				}
				if sd.hasLast {
					emit("XSETID", key, sd.last.String())
				}
			}
			if e != nil && !e.expire.IsZero() {
				emit("PEXPIREAT", key, strconv.FormatInt(e.expire.UnixMilli(), 10))
			}
		}
	}
	// Loaded functions and scripts (ACL users are not rewritten:
	// passwords are not recoverable from the user table by design).
	fnames := make([]string, 0, len(s.functions))
	for name := range s.functions {
		fnames = append(fnames, name)
	}
	sort.Strings(fnames)
	for _, name := range fnames {
		fn := s.functions[name]
		if fn.body == "" {
			continue // Go-registered: re-register via Options
		}
		params := fn.params
		if len(params) == 0 {
			params = []string{"keys", "args"}
		}
		code := fmt.Sprintf("#!lua name=%s\nredis.register_function('%s', function(%s) %s end)",
			fn.library, fn.name, strings.Join(params, ", "), fn.body)
		emit("FUNCTION", "LOAD", "REPLACE", code)
	}
	for _, body := range s.scriptCache {
		emit("SCRIPT", "LOAD", body)
	}
	return buf.Bytes(), curDB
}
