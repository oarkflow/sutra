// Package memcached implements a memcached text-protocol subset server.
//
// Classic commands: get/gets/set/add/replace/append/prepend/cas/delete/
// incr/decr/touch/gat/gats/flush_all/version/stats/quit, with real CAS
// tokens (gets/gats return the token, cas fails EXISTS on mismatch and
// NOT_FOUND on a missing key, the token changes on every write) and real
// expiry (exptime 0 = never, <=30 days relative, larger = absolute unix
// time; lazy expiry on access).
//
// Meta protocol basics: mg/ms/md/mn with flags v (value), c (return CAS),
// C<token> (compare CAS; on mg a matching token suppresses the value),
// t (TTL remaining, -1 = none), T<seconds> (set TTL), s (size), f/F
// (client flags), k (echo key), O<token> (opaque echo), q (quiet: suppress
// the HD/EN success-or-miss code, errors still returned), N<seconds>
// (vivify on miss, reply carries W), M<mode> on ms (S set, E add,
// R replace, A append, P prepend). Responses: HD/VA/EN, plus NS/EX/NF on
// ms and EX on md.
//
// Binary protocol: request/response headers with opcodes get/getq/getk/
// getkq/set/setq/add/addq/replace/replaceq/delete/deleteq/incr/incrq/
// decr/decrq/append/appendq/prepend/prependq/touch/gat/gatq/flush/
// flushq/quit/quitq/version/noop/stat, extras for flags/expiry and
// incr/decr delta/initial/expiry, CAS in the header, and status codes
// (0x00 ok, 0x01 not found, 0x02 exists, 0x03 too large, 0x04 invalid,
// 0x05 not stored, 0x06 non-numeric, 0x81 unknown command). Binary and
// text commands may be mixed on one connection (detected by the 0x80
// magic byte).
//
// Meta additions: ma (arithmetic: D<delta>, M<I|D> mode, N<initial>
// vivify, J<seconds> vivify TTL, T<seconds>, v/c/t/s/f/k/O/q/C flags)
// and me (debug: ME <key> exp= la= cas= fetch= cls= size=). Stale/
// recache subset: with Options.StaleWindow > 0 an expired item is kept
// for that long; mg with the s flag (which also returns size) or an R
// flag serves it with an X response flag, other commands treat it as a
// miss. md with I invalidates: the item becomes stale for T seconds
// (else StaleWindow, else 60s) instead of being deleted. mg R<seconds>
// asks for a recache win when the item is stale or its remaining TTL is
// <= R: the first such client gets W, later ones get Z until the win
// window (R seconds, min 1s... 30s when R=0) lapses or the item is
// rewritten. This is a subset of upstream semantics (no stale TTL
// extension on mg, win is not tied to a CAS).
//
// SASL PLAIN auth: with Options.Users set, binary clients must use the
// SASL opcodes (0x20 list mechanisms -> "PLAIN", 0x21 auth with
// "\0user\0password", 0x22 step) and text clients the subset command
// "auth <user> <password>" (upstream text protocol has no auth; this
// is a documented extension). Unauthenticated commands are rejected
// (binary status 0x20, text CLIENT_ERROR) except auth/quit/SASL.
// Stats: general/items/slabs/settings/sizes subsets with real counters
// (memcached_stats.go; slab classes are a reporting model, no LRU).
//
// Limits: no LRU eviction, flush_all delay ignored, SASL PLAIN only,
// no binary sub-document/range ops. When a kernel.Handler is set, values forward to
// kv.* (kv.get/kv.put/kv.del, Target=key) while CAS/flags/expiry metadata
// is tracked in an in-memory overlay, so CAS/append/touch/meta still work
// for keys written through this server; flush_all then only clears the
// overlay (handler data remains). Operations are serialized with one
// mutex, so the handler must not call back into this server.
package memcached

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol memcached {
  bearer tcp
  framing lines + bulk
  map get/set/delete -> kv.*
  compliance { max_value: 1mb, unknown_fields: reject }
}`

type Options struct {
	MaxValue int
	// Users, when non-empty, enables SASL PLAIN (binary) and text
	// "auth user password" authentication; unauthenticated commands
	// are rejected.
	Users map[string]string
	// StaleWindow keeps expired items servable via mg s/R flags (with
	// an X flag) for this long after expiry. Zero disables stale
	// serving of naturally expired items (md I still marks stale).
	StaleWindow time.Duration
}

type item struct {
	flags        uint32
	data         []byte // internal store only; nil in handler overlay
	cas          uint64
	expire       time.Time
	staleUntil   time.Time // serve stale (mg s/R) until this time
	recacheUntil time.Time // a recache win (W) is held until this time
	created      time.Time
	lastAccess   time.Time
	hit          bool
	size         int // value size, for stats
}

type server struct {
	h          kernel.Handler
	opts       Options
	mu         sync.Mutex
	data       map[string]*item
	seq        uint64
	stats      mcStats
	startTime  time.Time
	listenAddr string
}

// connState is per-connection authentication state.
type connState struct {
	authed bool
	user   string
}

func (s *server) authRequired() bool { return len(s.opts.Users) > 0 }

func (s *server) checkPassword(user, pass string) bool {
	want, ok := s.opts.Users[user]
	return ok && want == pass
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.MaxValue <= 0 {
		opts.MaxValue = 1 << 20
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{h: h, opts: opts, data: map[string]*item{},
		startTime: time.Now(), listenAddr: ln.Addr().String()}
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

func (s *server) call(op, key string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "memcached", Kind: kernel.KindRequestReply, Operation: op,
		Target: key, Args: []string{key}, Body: body,
	})
}

// exptimeToTime converts a classic exptime: 0 never, <=30d relative,
// otherwise absolute unix seconds. Negative means already expired.
func exptimeToTime(exp int64) time.Time {
	switch {
	case exp == 0:
		return time.Time{}
	case exp < 0:
		return time.Now().Add(-time.Second)
	case exp <= 30*24*3600:
		return time.Now().Add(time.Duration(exp) * time.Second)
	default:
		return time.Unix(exp, 0)
	}
}

// ttlToTime converts a meta T/N token (seconds from now, 0 = never).
func ttlToTime(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(sec) * time.Second)
}

// lookup returns metadata and value; caller holds s.mu. Applies lazy
// expiry. An expired item inside its stale window is a miss here (but
// kept for mg s/R); see lookupStale.
func (s *server) lookup(key string) (*item, []byte, bool) {
	it, data, ok, stale := s.lookupStale(key)
	if stale {
		return nil, nil, false
	}
	return it, data, ok
}

// lookupStale is lookup plus stale reporting: ok=true with stale=true
// means the item expired but is inside its stale window.
func (s *server) lookupStale(key string) (*item, []byte, bool, bool) {
	it := s.data[key]
	stale := false
	if it != nil && !it.expire.IsZero() && !time.Now().Before(it.expire) {
		if !it.staleUntil.IsZero() && time.Now().Before(it.staleUntil) {
			stale = true
		} else {
			delete(s.data, key)
			if s.h != nil {
				s.call("kv.del", key, nil)
			}
			it = nil
		}
	}
	if s.h == nil {
		if it == nil {
			return nil, nil, false, false
		}
		it.lastAccess, it.hit = time.Now(), true
		return it, it.data, true, stale
	}
	r, err := s.call("kv.get", key, nil)
	if err != nil || r == nil || r.Status == 404 {
		delete(s.data, key)
		return nil, nil, false, false
	}
	if it == nil {
		s.seq++
		it = &item{cas: s.seq, created: time.Now()}
		s.data[key] = it
		stale = false
	}
	it.lastAccess, it.hit = time.Now(), true
	it.size = len(r.Body)
	return it, r.Body, true, stale
}

// store writes a value with a fresh CAS token; caller holds s.mu.
func (s *server) store(key string, flags uint32, data []byte, expire time.Time) (uint64, error) {
	if s.h != nil {
		if _, err := s.call("kv.put", key, data); err != nil {
			return 0, err
		}
	}
	if _, exists := s.data[key]; !exists {
		s.stats.totalItems++
	}
	s.seq++
	now := time.Now()
	it := &item{flags: flags, cas: s.seq, expire: expire,
		created: now, lastAccess: now, size: len(data)}
	if !expire.IsZero() && s.opts.StaleWindow > 0 {
		it.staleUntil = expire.Add(s.opts.StaleWindow)
	}
	if s.h == nil {
		it.data = append([]byte(nil), data...)
	}
	s.data[key] = it
	return it.cas, nil
}

// remove deletes a key; caller holds s.mu.
func (s *server) remove(key string) bool {
	if _, _, ok := s.lookup(key); !ok {
		return false
	}
	delete(s.data, key)
	if s.h != nil {
		r, err := s.call("kv.del", key, nil)
		if err != nil {
			return false
		}
		if r != nil && len(r.Args) > 0 && r.Args[0] == "0" {
			return false
		}
	}
	return true
}

func sanitize(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func readLine(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
		if sb.Len() > 64<<10 {
			return "", fmt.Errorf("line too long")
		}
	}
}

// readData reads a storage data block of n bytes plus trailing CRLF.
func (s *server) readData(r *bufio.Reader, n int) ([]byte, error) {
	if n < 0 || n > s.opts.MaxValue {
		return nil, fmt.Errorf("bad data chunk")
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if buf[n] != '\r' || buf[n+1] != '\n' {
		return nil, fmt.Errorf("bad data chunk")
	}
	return buf[:n], nil
}

func validKey(key string) bool { return len(key) > 0 && len(key) <= 250 }

// countingConn tracks bytes_read/bytes_written for stats.
type countingConn struct {
	net.Conn
	s *server
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.s.mu.Lock()
		c.s.stats.bytesRead += uint64(n)
		c.s.mu.Unlock()
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.s.mu.Lock()
		c.s.stats.bytesWritten += uint64(n)
		c.s.mu.Unlock()
	}
	return n, err
}

func (s *server) handle(c net.Conn) {
	defer c.Close()
	s.mu.Lock()
	s.stats.currConnections++
	s.stats.totalConnections++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.stats.currConnections--
		s.mu.Unlock()
	}()
	state := &connState{authed: !s.authRequired()}
	cc := &countingConn{Conn: c, s: s}
	r := bufio.NewReader(cc)
	w := bufio.NewWriter(cc)
	for {
		if b, err := r.Peek(1); err == nil && b[0] == 0x80 {
			if !s.handleBinary(r, w, state) {
				w.Flush()
				return
			}
			if err := w.Flush(); err != nil {
				return
			}
			continue
		}
		line, err := readLine(r)
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			io.WriteString(w, "ERROR\r\n")
			w.Flush()
			continue
		}
		if !s.dispatch(r, w, fields, state) {
			w.Flush()
			return
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

// dispatch handles one command; returns false to close the connection.
func (s *server) dispatch(r *bufio.Reader, w *bufio.Writer, fields []string, state *connState) bool {
	cmd := strings.ToLower(fields[0])
	noreply := len(fields) > 1 && fields[len(fields)-1] == "noreply"

	if cmd == "auth" {
		if !s.authRequired() {
			io.WriteString(w, "CLIENT_ERROR authentication not enabled\r\n")
			return true
		}
		if len(fields) != 3 {
			s.noteAuth(false)
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			return true
		}
		if s.checkPassword(fields[1], fields[2]) {
			state.authed, state.user = true, fields[1]
			s.noteAuth(true)
			io.WriteString(w, "OK\r\n")
		} else {
			s.noteAuth(false)
			io.WriteString(w, "CLIENT_ERROR authentication failed\r\n")
		}
		return true
	}
	// Storage/meta-set commands carry a data block: let them consume
	// it before rejecting, so framing stays in sync.
	dataCmd := cmd == "set" || cmd == "add" || cmd == "replace" ||
		cmd == "append" || cmd == "prepend" || cmd == "cas" || cmd == "ms"
	if s.authRequired() && !state.authed && cmd != "quit" && !dataCmd {
		io.WriteString(w, "CLIENT_ERROR authentication required\r\n")
		return true
	}

	switch cmd {
	case "get", "gets":
		s.mu.Lock()
		for _, key := range fields[1:] {
			it, data, ok := s.lookup(key)
			s.noteGet(len(data), ok)
			if ok {
				if cmd == "gets" {
					fmt.Fprintf(w, "VALUE %s %d %d %d\r\n", key, it.flags, len(data), it.cas)
				} else {
					fmt.Fprintf(w, "VALUE %s %d %d\r\n", key, it.flags, len(data))
				}
				w.Write(data)
				io.WriteString(w, "\r\n")
			}
		}
		s.mu.Unlock()
		io.WriteString(w, "END\r\n")

	case "gat", "gats":
		if len(fields) < 3 {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		exp, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		expire := exptimeToTime(exp)
		s.mu.Lock()
		for _, key := range fields[2:] {
			it, data, ok := s.lookup(key)
			s.noteGet(len(data), ok)
			if ok {
				it.expire = expire
				if cmd == "gats" {
					fmt.Fprintf(w, "VALUE %s %d %d %d\r\n", key, it.flags, len(data), it.cas)
				} else {
					fmt.Fprintf(w, "VALUE %s %d %d\r\n", key, it.flags, len(data))
				}
				w.Write(data)
				io.WriteString(w, "\r\n")
			}
		}
		s.mu.Unlock()
		io.WriteString(w, "END\r\n")

	case "set", "add", "replace", "append", "prepend", "cas":
		return s.storageCmd(r, w, cmd, fields, noreply, state)

	case "delete":
		if len(fields) < 2 || !validKey(fields[1]) {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		s.mu.Lock()
		it, data, _ := s.lookup(fields[1])
		_ = it
		deleted := s.remove(fields[1])
		s.noteDelete(len(data), deleted)
		s.mu.Unlock()
		if !noreply {
			if deleted {
				io.WriteString(w, "DELETED\r\n")
			} else {
				io.WriteString(w, "NOT_FOUND\r\n")
			}
		}

	case "touch":
		if len(fields) < 3 || !validKey(fields[1]) {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		exp, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		s.mu.Lock()
		it, data, ok := s.lookup(fields[1])
		s.noteTouch(len(data), ok)
		if ok {
			it.expire = exptimeToTime(exp)
		}
		s.mu.Unlock()
		if !noreply {
			if ok {
				io.WriteString(w, "TOUCHED\r\n")
			} else {
				io.WriteString(w, "NOT_FOUND\r\n")
			}
		}

	case "incr", "decr":
		if len(fields) < 3 {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		delta, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			io.WriteString(w, "CLIENT_ERROR invalid numeric delta argument\r\n")
			break
		}
		s.mu.Lock()
		it, data, ok := s.lookup(fields[1])
		if !ok {
			s.noteArith(cmd == "incr", 0, false)
			s.mu.Unlock()
			io.WriteString(w, "NOT_FOUND\r\n")
			break
		}
		s.noteArith(cmd == "incr", len(data), true)
		cur, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err != nil {
			s.mu.Unlock()
			io.WriteString(w, "CLIENT_ERROR cannot increment or decrement non-numeric value\r\n")
			break
		}
		if cmd == "incr" {
			cur += delta
		} else if delta > cur {
			cur = 0
		} else {
			cur -= delta
		}
		s.store(fields[1], it.flags, []byte(strconv.FormatUint(cur, 10)), it.expire)
		s.mu.Unlock()
		if !noreply {
			fmt.Fprintf(w, "%d\r\n", cur)
		}

	case "flush_all":
		s.mu.Lock()
		s.data = map[string]*item{}
		s.stats.cmdFlush++
		s.mu.Unlock()
		if !noreply {
			io.WriteString(w, "OK\r\n")
		}
	case "version":
		io.WriteString(w, "VERSION sutra-0.2.0\r\n")
	case "stats":
		kind := ""
		if len(fields) > 1 {
			kind = strings.ToLower(fields[1])
		}
		if kind == "reset" {
			s.mu.Lock()
			curr := s.stats.currConnections
			s.stats = mcStats{currConnections: curr}
			s.mu.Unlock()
			io.WriteString(w, "RESET\r\n")
			break
		}
		pairs, ok := s.statsPairs(kind)
		if !ok {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			break
		}
		for _, kv := range pairs {
			fmt.Fprintf(w, "STAT %s %s\r\n", kv[0], kv[1])
		}
		io.WriteString(w, "END\r\n")
	case "quit":
		return false

	case "mg", "ms", "md":
		return s.metaCmd(r, w, cmd, fields, state)
	case "ma":
		return s.metaArith(w, fields)
	case "me":
		return s.metaDebug(w, fields)
	case "mn":
		io.WriteString(w, "MN\r\n")

	default:
		io.WriteString(w, "ERROR\r\n")
	}
	return true
}

// storageCmd handles set/add/replace/append/prepend/cas.
func (s *server) storageCmd(r *bufio.Reader, w *bufio.Writer, cmd string, fields []string, noreply bool, state *connState) bool {
	minFields := 5
	if cmd == "cas" {
		minFields = 6
	}
	if len(fields) < minFields || !validKey(fields[1]) {
		io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
		return true
	}
	key := fields[1]
	flags64, e1 := strconv.ParseUint(fields[2], 10, 32)
	exp, e2 := strconv.ParseInt(fields[3], 10, 64)
	n, e3 := strconv.Atoi(fields[4])
	var casToken uint64
	var e4 error
	if cmd == "cas" {
		casToken, e4 = strconv.ParseUint(fields[5], 10, 64)
	}
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
		return false // data block framing unknown; close like real memcached on bad chunk
	}
	data, err := s.readData(r, n)
	if err != nil {
		io.WriteString(w, "CLIENT_ERROR bad data chunk\r\n")
		return false
	}
	if s.authRequired() && !state.authed {
		io.WriteString(w, "CLIENT_ERROR authentication required\r\n")
		return true
	}
	expire := exptimeToTime(exp)

	s.mu.Lock()
	defer s.mu.Unlock()
	it, old, exists := s.lookup(key)
	reply := func(msg string) {
		if !noreply {
			io.WriteString(w, msg+"\r\n")
		}
	}
	switch cmd {
	case "add":
		if exists {
			reply("NOT_STORED")
			return true
		}
	case "replace":
		if !exists {
			reply("NOT_STORED")
			return true
		}
	case "append", "prepend":
		if !exists {
			reply("NOT_STORED")
			return true
		}
		var nv []byte
		if cmd == "append" {
			nv = append(append([]byte(nil), old...), data...)
		} else {
			nv = append(append([]byte(nil), data...), old...)
		}
		if len(nv) > s.opts.MaxValue {
			io.WriteString(w, "SERVER_ERROR object too large for cache\r\n")
			return true
		}
		// flags/exptime in the command are ignored; item's are preserved.
		s.noteSet(len(nv))
		if _, err := s.store(key, it.flags, nv, it.expire); err != nil {
			fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
		} else {
			reply("STORED")
		}
		return true
	case "cas":
		if !exists {
			s.noteCAS(0, "miss")
			reply("NOT_FOUND")
			return true
		}
		if it.cas != casToken {
			s.noteCAS(len(old), "badval")
			reply("EXISTS")
			return true
		}
		s.noteCAS(len(old), "hit")
	}
	s.noteSet(len(data))
	if _, err := s.store(key, uint32(flags64), data, expire); err != nil {
		fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
	} else {
		reply("STORED")
	}
	return true
}

// ---- meta protocol (mg/ms/md) ----

type metaFlags struct {
	order       []string // raw flag tokens, for response flag ordering
	v, c, t     bool     // return value / CAS / TTL remaining
	s, f, k, q  bool     // return size / client flags / key; quiet
	casCompare  *uint64  // C<token>
	ttl         *int64   // T<seconds> set TTL
	vivify      *int64   // N<seconds> vivify on miss
	clientFlags *uint32  // F<flags>
	opaque      string   // O<token>
	mode        byte     // M<mode> on ms: S E R A P; on ma: I D
	recache     *int64   // R<seconds> recache-win threshold (mg)
	invalidate  bool     // I on md: mark stale instead of deleting
	delta       *uint64  // D<delta> on ma
	initial     *uint64  // N<initial> on ma
	initTTL     *int64   // J<seconds> vivify TTL on ma
}

func parseMetaFlags(cmd string, tokens []string) (*metaFlags, error) {
	mf := &metaFlags{mode: 'S'}
	for _, tok := range tokens {
		if tok == "" {
			return nil, fmt.Errorf("empty flag")
		}
		mf.order = append(mf.order, tok)
		rest := tok[1:]
		switch tok[0] {
		case 'v':
			mf.v = true
		case 'c':
			mf.c = true
		case 't':
			mf.t = true
		case 's':
			mf.s = true
		case 'f':
			mf.f = true
		case 'k':
			mf.k = true
		case 'q':
			mf.q = true
		case 'u': // no LRU bump: accepted, no-op (no LRU here)
		case 'C':
			n, err := strconv.ParseUint(rest, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bad C flag")
			}
			mf.casCompare = &n
		case 'T':
			n, err := strconv.ParseInt(rest, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bad T flag")
			}
			mf.ttl = &n
		case 'N':
			if cmd == "ma" {
				n, err := strconv.ParseUint(rest, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("bad N flag")
				}
				mf.initial = &n
			} else {
				n, err := strconv.ParseInt(rest, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("bad N flag")
				}
				mf.vivify = &n
			}
		case 'F':
			n, err := strconv.ParseUint(rest, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("bad F flag")
			}
			u := uint32(n)
			mf.clientFlags = &u
		case 'O':
			if rest == "" {
				return nil, fmt.Errorf("bad O flag")
			}
			mf.opaque = rest
		case 'M':
			allowed := "SERAP"
			if cmd == "ma" {
				allowed = "ID"
			}
			if len(rest) != 1 || !strings.ContainsRune(allowed, rune(rest[0])) {
				return nil, fmt.Errorf("bad M flag")
			}
			mf.mode = rest[0]
		case 'R':
			n, err := strconv.ParseInt(rest, 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("bad R flag")
			}
			mf.recache = &n
		case 'I':
			mf.invalidate = true
		case 'D':
			n, err := strconv.ParseUint(rest, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bad D flag")
			}
			mf.delta = &n
		case 'J':
			n, err := strconv.ParseInt(rest, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("bad J flag")
			}
			mf.initTTL = &n
		default:
			return nil, fmt.Errorf("unknown flag %q", tok)
		}
	}
	return mf, nil
}

// responseFlags renders requested c/t/s/f/k/O flags in request order.
func (mf *metaFlags) responseFlags(key string, it *item, dataLen int) string {
	var parts []string
	for _, tok := range mf.order {
		switch tok[0] {
		case 'c':
			parts = append(parts, "c"+strconv.FormatUint(it.cas, 10))
		case 't':
			rem := int64(-1)
			if !it.expire.IsZero() {
				rem = int64(time.Until(it.expire) / time.Second)
				if rem < 0 {
					rem = 0
				}
			}
			parts = append(parts, "t"+strconv.FormatInt(rem, 10))
		case 's':
			parts = append(parts, "s"+strconv.Itoa(dataLen))
		case 'f':
			parts = append(parts, "f"+strconv.FormatUint(uint64(it.flags), 10))
		case 'k':
			parts = append(parts, "k"+key)
		case 'O':
			parts = append(parts, "O"+mf.opaque)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func (s *server) metaCmd(r *bufio.Reader, w *bufio.Writer, cmd string, fields []string, state *connState) bool {
	if len(fields) < 2 || !validKey(fields[1]) {
		io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
		return true
	}
	key := fields[1]
	flagStart := 2
	var data []byte
	if cmd == "ms" {
		if len(fields) < 3 {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			return true
		}
		n, err := strconv.Atoi(fields[2])
		if err != nil {
			io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
			return false
		}
		flagStart = 3
		d, err := s.readData(r, n)
		if err != nil {
			io.WriteString(w, "CLIENT_ERROR bad data chunk\r\n")
			return false
		}
		data = d
	}
	mf, err := parseMetaFlags(cmd, fields[flagStart:])
	if err != nil {
		fmt.Fprintf(w, "CLIENT_ERROR %s\r\n", sanitize(err.Error()))
		return true
	}
	if s.authRequired() && !state.authed {
		io.WriteString(w, "CLIENT_ERROR authentication required\r\n")
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	it, old, exists, stale := s.lookupStale(key)
	if stale && cmd == "ms" {
		// A stale item does not count as existing for ms modes.
		exists = false
	}

	switch cmd {
	case "mg":
		s.noteGet(len(old), exists && !(stale && !mf.s && mf.recache == nil))
		vivified := false
		if stale && !mf.s && mf.recache == nil {
			// Stale items are only served to s/R requests.
			exists = false
		}
		if !exists {
			if mf.vivify == nil {
				if !mf.q {
					io.WriteString(w, "EN\r\n")
				}
				return true
			}
			if _, err := s.store(key, 0, nil, ttlToTime(*mf.vivify)); err != nil {
				fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
				return true
			}
			it, old, exists = s.lookup(key)
			vivified, stale = true, false
		}
		if mf.ttl != nil && !stale {
			it.expire = ttlToTime(*mf.ttl)
			if !it.expire.IsZero() && s.opts.StaleWindow > 0 {
				it.staleUntil = it.expire.Add(s.opts.StaleWindow)
			}
		}
		extra := ""
		if vivified {
			extra = " W"
		}
		if stale {
			extra += " X"
		}
		if mf.recache != nil && !vivified {
			remain := int64(-1)
			if !it.expire.IsZero() {
				remain = int64(time.Until(it.expire) / time.Second)
			}
			if stale || (remain >= 0 && remain <= *mf.recache) {
				if time.Now().Before(it.recacheUntil) {
					extra += " Z"
				} else {
					win := time.Duration(*mf.recache) * time.Second
					if win < time.Second {
						win = 30 * time.Second
					}
					it.recacheUntil = time.Now().Add(win)
					extra += " W"
				}
			}
		}
		// C<token> matching the current CAS means the client already
		// has the value: reply HD without it.
		if mf.v && !(mf.casCompare != nil && *mf.casCompare == it.cas) {
			fmt.Fprintf(w, "VA %d%s%s\r\n", len(old), mf.responseFlags(key, it, len(old)), extra)
			w.Write(old)
			io.WriteString(w, "\r\n")
		} else {
			fmt.Fprintf(w, "HD%s%s\r\n", mf.responseFlags(key, it, len(old)), extra)
		}

	case "ms":
		s.noteSet(len(data))
		if !exists && mf.vivify != nil && mf.casCompare == nil {
			if _, err := s.store(key, 0, nil, ttlToTime(*mf.vivify)); err == nil {
				it, old, exists = s.lookup(key)
			}
		}
		if mf.casCompare != nil {
			if !exists {
				io.WriteString(w, "NF\r\n")
				return true
			}
			if it.cas != *mf.casCompare {
				io.WriteString(w, "EX\r\n")
				return true
			}
		}
		switch mf.mode {
		case 'E': // add
			if exists {
				io.WriteString(w, "NS\r\n")
				return true
			}
		case 'R', 'A', 'P': // replace/append/prepend need an item
			if !exists {
				io.WriteString(w, "NS\r\n")
				return true
			}
		}
		flags := uint32(0)
		expire := time.Time{}
		if mf.clientFlags != nil {
			flags = *mf.clientFlags
		}
		if mf.ttl != nil {
			expire = ttlToTime(*mf.ttl)
		}
		value := data
		if mf.mode == 'A' || mf.mode == 'P' {
			if mf.clientFlags == nil {
				flags = it.flags
			}
			if mf.ttl == nil {
				expire = it.expire
			}
			if mf.mode == 'A' {
				value = append(append([]byte(nil), old...), data...)
			} else {
				value = append(append([]byte(nil), data...), old...)
			}
			if len(value) > s.opts.MaxValue {
				io.WriteString(w, "SERVER_ERROR object too large for cache\r\n")
				return true
			}
		}
		if _, err := s.store(key, flags, value, expire); err != nil {
			fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
			return true
		}
		if !mf.q {
			it2, _, _ := s.lookup(key)
			fmt.Fprintf(w, "HD%s\r\n", mf.responseFlags(key, it2, len(value)))
		}

	case "md":
		s.noteDelete(len(old), exists)
		if !exists {
			if !mf.q {
				io.WriteString(w, "EN\r\n")
			}
			return true
		}
		if mf.casCompare != nil && it.cas != *mf.casCompare {
			io.WriteString(w, "EX\r\n")
			return true
		}
		if mf.invalidate {
			// Mark stale instead of deleting.
			window := s.opts.StaleWindow
			if mf.ttl != nil {
				window = time.Duration(*mf.ttl) * time.Second
			}
			if window <= 0 {
				window = 60 * time.Second
			}
			now := time.Now()
			it.expire = now
			it.staleUntil = now.Add(window)
			it.recacheUntil = time.Time{}
			if !mf.q {
				fmt.Fprintf(w, "HD%s\r\n", mf.responseFlags(key, it, len(old)))
			}
			return true
		}
		if stale {
			delete(s.data, key)
			if s.h != nil {
				s.call("kv.del", key, nil)
			}
		} else {
			s.remove(key)
		}
		if !mf.q {
			fmt.Fprintf(w, "HD%s\r\n", mf.responseFlags(key, it, len(old)))
		}
	}
	return true
}
