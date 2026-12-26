// Package resp implements a RESP2/RESP3-subset server (Redis wire protocol).
//
// Supported: inline and array commands; strings, hashes, lists, sets,
// sorted sets, expiry, pub/sub, transactions (MULTI/EXEC/DISCARD/WATCH),
// AUTH/SELECT/HELLO, snapshot SCAN, TYPE/KEYS/FLUSHDB/FLUSHALL/DBSIZE,
// INFO (server/persistence/replication/cluster/keyspace sections),
// streams (XADD/XLEN/XRANGE/XREVRANGE/XREAD incl. BLOCK, XGROUP
// CREATE/DESTROY/DELCONSUMER/CREATECONSUMER/SETID, XREADGROUP, XACK,
// XPENDING, XDEL/XTRIM, XINFO subset, XAUTOCLAIM with JUSTID/COUNT and
// deleted-entry reporting, XCLAIM, XSETID), ACL users with selectors
// and pub/sub channel patterns (resp_acl.go), scripting (EVAL/FCALL
// with a documented Lua subset: closures, metatables, string/table/
// math/cjson libraries, pcall; resp_script.go/resp_lua.go), cluster
// (single-node slot ranges with MOVED/CROSSSLOT, plus in-process
// multi-node clusters via Options.ClusterRegistry with gossip through
// the registry, SETSLOT MIGRATING/IMPORTING/NODE with ASK redirection,
// manual FAILOVER; resp_cluster.go), persistence (AOF append/replay,
// BGREWRITEAOF minimal rewrite, SAVE/BGSAVE/LASTSAVE with a Sutra
// RDB-like snapshot format that is not Redis RDB; resp_persist.go),
// and replication (REPLICAOF/PSYNC full+partial sync, REPLCONF ACK,
// WAIT/ROLE, read-only replicas; resp_repl.go).
//
// Limits: no keyspace notifications, RESP3 types beyond the HELLO map,
// full Lua, cluster bus/quorum/automatic failover, or Redis-RDB
// compatibility. Commands execute serially (like Redis), so a slow
// pub/sub subscriber can stall PUBLISH up to the write deadline;
// XREAD/XREADGROUP BLOCK and WAIT release the executor while waiting.
// When a kernel.Handler is set, string operations forward to kv.*
// (kv.put Target=key Body=value; kv.get returns Body, error/404 = nil;
// kv.del Args=keys, Reply.Args[0]=count; kv.keys Args=[pattern],
// Reply.Args=keys) and that handler keyspace is shared across SELECTed
// DBs (kv.* has no DB concept) and cannot be FLUSHDBed except for keys
// written through this server; typed (hash/list/set/zset/stream) data
// and pub/sub/transactions always live in the internal per-DB store.
package resp

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol resp {
  version "3"
  bearer tcp
  framing inline_or_bulk
  message command { name: word, args: bulk[] }
  map command.name -> operation
  errors { unknown_command: "-ERR unknown command" }
  compliance { max_inline: 512, max_bulk: 512mb, unknown_fields: reject }
}`

// Options configures the server. Password, when set, requires AUTH before
// other commands. Databases is the number of SELECTable DBs (default 16).
type Options struct {
	MaxBulk   int
	Password  string
	Databases int
	// Users defines ACL users by name (see ACLUser). When non-empty and
	// it has no "default" entry and Password is empty, the default user
	// is disabled, so clients must AUTH as a named user.
	Users map[string]ACLUser
	// Functions registers Go functions callable via FCALL by name.
	Functions map[string]Function
	// ClusterSlots, when non-empty, restricts this node to serving the
	// given hash-slot ranges; keyed commands for other slots get MOVED.
	ClusterSlots []SlotRange
	// ClusterAddr is the host:port advertised in MOVED/CLUSTER replies
	// (default: the listener address).
	ClusterAddr string
	// AOFPath, when set, appends mutating commands to this file as RESP
	// and replays it before accepting connections.
	AOFPath string
	// RDBPath is the snapshot file for SAVE/BGSAVE and startup load
	// (Sutra RDB-like format, not Redis RDB; see resp_persist.go).
	// Empty defaults to "dump.rdb" for SAVE/BGSAVE; startup load only
	// happens when RDBPath is set and AOFPath is empty.
	RDBPath string
	// ClusterRegistry, when set, joins this node to an in-process
	// cluster: nodes sharing one registry gossip slot/role/migration
	// state through it (no cluster bus). ClusterID names this node in
	// the registry (default: generated from the listener address).
	// ClusterMasterID, when set, starts this node as a cluster replica
	// of that node ID (data replication via REPLICAOF semantics).
	ClusterRegistry *ClusterRegistry
	ClusterID       string
	ClusterMasterID string
	// ReplicaOf, when set ("host:port"), starts this server as a
	// replica of that primary (PSYNC subset; see resp_repl.go).
	ReplicaOf string
	// ReplBacklogSize caps the replication backlog bytes kept for
	// partial resync (default 1MiB).
	ReplBacklogSize int
	// MasterAuth is the password sent to the primary when replicating
	// (AUTH before PSYNC), for primaries with Options.Password.
	MasterAuth string
}

type entry struct {
	kind     string // string|hash|list|set|zset
	str      string
	hash     map[string]string
	horder   []string
	list     []string
	set      map[string]bool
	zset     map[string]float64
	stream   *streamData
	expire   time.Time
	external bool // string value lives in the handler; entry tracks type/TTL
}

type db struct {
	data     map[string]*entry
	versions map[string]uint64
	flushGen uint64
}

type watchKey struct {
	db  int
	key string
}

type conn struct {
	s          *server
	c          net.Conn
	r          *bufio.Reader
	asking     bool       // ASKING received: next command may hit an IMPORTING slot
	fromMaster bool       // replication stream connection (writes allowed on replica)
	afterReply func()     // hijack hook (PSYNC): run after reply, then close loop
	mu         sync.Mutex // serializes writes (own replies + pub/sub pushes)
	db         int
	authed     bool
	user       string
	inScript   int
	scriptRO   bool
	inExec     bool
	subs       map[string]bool
	psubs      map[string]bool
	multi      bool
	queue      [][]string
	dirty      bool
	watch      map[watchKey]uint64
	watchFlush map[int]uint64
}

type server struct {
	h      kernel.Handler
	opts   Options
	execMu sync.Mutex // serial command execution, like Redis
	dbs    []*db
	subsMu sync.Mutex
	subs   map[string]map[*conn]bool
	psubs  map[string]map[*conn]bool

	users       map[string]*aclUser
	functions   map[string]*loadedFunction
	scriptCache map[string]string // sha1 -> script
	scans       map[uint64]*scanSnapshot
	scanSeq     uint64
	notifyCh    chan struct{} // closed+replaced on stream append (BLOCK wakeup)
	aof         *os.File
	aofDB       int
	replaying   bool
	clusterAddr string
	clusterID   string
	// local migration state when no ClusterRegistry is configured
	migrating map[int]string // slot -> target node id/addr
	importing map[int]string // slot -> source node id/addr
	// persistence
	startTime            time.Time
	lastSave             time.Time
	rdbInProgress        bool
	aofRewriteInProgress bool
	// replication (resp_repl.go)
	replID          string
	replOffset      int64
	replBacklog     []byte
	replBacklogFrom int64 // offset of replBacklog[0]
	replicas        map[*replicaConn]bool
	isReplica       bool
	replicaOfAddr   string
	masterLinkUp    bool
	masterLastIO    time.Time
	slaveOffset     int64
	replStop        chan struct{} // closed to stop the replica goroutine
	replGen         int           // generation guard for replica goroutines
	replDB          int           // DB of last propagated command (SELECT markers)
	masterReplID    string        // primary's replid, when replicating
	replPingStop    chan struct{}
	gossipStop      chan struct{}
	shutdownOnce    sync.Once
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.MaxBulk <= 0 {
		opts.MaxBulk = 512 << 20
	}
	if opts.Databases <= 0 {
		opts.Databases = 16
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{h: h, opts: opts,
		subs: map[string]map[*conn]bool{}, psubs: map[string]map[*conn]bool{},
		functions: map[string]*loadedFunction{}, scriptCache: map[string]string{},
		scans: map[uint64]*scanSnapshot{}, notifyCh: make(chan struct{}),
		clusterAddr: opts.ClusterAddr,
		migrating:   map[int]string{}, importing: map[int]string{},
		startTime: time.Now(), replicas: map[*replicaConn]bool{},
		replID: newReplID()}
	s.lastSave = s.startTime
	if s.clusterAddr == "" {
		s.clusterAddr = ln.Addr().String()
	}
	s.initUsers()
	for name, fn := range opts.Functions {
		s.functions[name] = &loadedFunction{name: name, library: "go", goFn: fn}
	}
	for i := 0; i < opts.Databases; i++ {
		s.dbs = append(s.dbs, &db{data: map[string]*entry{}, versions: map[string]uint64{}})
	}
	if opts.AOFPath != "" {
		if err := s.openAOF(opts.AOFPath); err != nil {
			ln.Close()
			return nil, err
		}
	} else if opts.RDBPath != "" {
		if err := s.loadRDBFile(opts.RDBPath); err != nil {
			ln.Close()
			return nil, err
		}
	}
	s.clusterID = opts.ClusterID
	if s.clusterID == "" {
		s.clusterID = "sutra-" + strings.NewReplacer(":", "-", ".", "-").Replace(s.clusterAddr)
	}
	if opts.ClusterRegistry != nil {
		opts.ClusterRegistry.register(s)
		s.gossipStop = make(chan struct{})
		go s.gossipLoop(s.gossipStop)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cn := &conn{s: s, c: c,
				subs: map[string]bool{}, psubs: map[string]bool{},
				watch: map[watchKey]uint64{}, watchFlush: map[int]uint64{}}
			s.execMu.Lock()
			if u := s.users["default"]; u != nil && u.enabled && u.nopass {
				cn.authed, cn.user = true, "default"
			}
			s.execMu.Unlock()
			go s.handle(cn)
		}
	}()
	if opts.ReplicaOf != "" {
		s.execMu.Lock()
		s.startReplicationLocked(opts.ReplicaOf)
		s.execMu.Unlock()
	} else if opts.ClusterMasterID != "" && opts.ClusterRegistry != nil {
		if addr, ok := opts.ClusterRegistry.nodeAddr(opts.ClusterMasterID); ok {
			s.execMu.Lock()
			s.startReplicationLocked(addr)
			s.execMu.Unlock()
		}
	}
	if s.aof != nil || opts.ClusterRegistry != nil || s.isReplica {
		return &serverListener{Listener: ln, s: s}, nil
	}
	return ln, nil
}

// serverListener cleans up AOF/registry/replication/gossip on Close.
type serverListener struct {
	net.Listener
	s *server
}

func (l *serverListener) Close() error {
	err := l.Listener.Close()
	l.s.shutdown()
	return err
}

func (s *server) shutdown() {
	s.shutdownOnce.Do(s.shutdownInner)
}

func (s *server) shutdownInner() {
	s.execMu.Lock()
	s.stopReplicationLocked()
	if s.aof != nil {
		s.aof.Close()
		s.aof = nil
	}
	s.execMu.Unlock()
	if s.gossipStop != nil {
		close(s.gossipStop)
	}
	if s.opts.ClusterRegistry != nil {
		s.opts.ClusterRegistry.unregister(s.clusterID)
	}
}

func (cn *conn) writeBytes(b []byte) error {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	cn.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := cn.c.Write(b)
	return err
}

func (s *server) handle(cn *conn) {
	defer cn.c.Close()
	defer s.unsubscribeAll(cn)
	r := bufio.NewReader(cn.c)
	cn.r = r
	for {
		args, err := readCommand(r, s.opts.MaxBulk)
		if err != nil {
			if err != io.EOF {
				cn.writeBytes([]byte(fmt.Sprintf("-ERR Protocol error: %s\r\n", sanitize(err.Error()))))
			}
			return
		}
		if len(args) == 0 {
			continue
		}
		var buf bytes.Buffer
		s.execMu.Lock()
		quit := s.dispatch(cn, &buf, args)
		s.execMu.Unlock()
		if err := cn.writeBytes(buf.Bytes()); err != nil || quit {
			return
		}
		if cn.afterReply != nil {
			fn := cn.afterReply
			cn.afterReply = nil
			fn()
			return
		}
	}
}

func sanitize(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// readCommand reads one inline or RESP array command.
func readCommand(r *bufio.Reader, maxBulk int) ([]string, error) {
	line, err := readLine(r, 64<<10)
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, nil
	}
	switch line[0] {
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 || n > 1<<20 {
			return nil, fmt.Errorf("invalid multibulk length")
		}
		args := make([]string, 0, n)
		for i := 0; i < n; i++ {
			hdr, err := readLine(r, 1024)
			if err != nil {
				return nil, err
			}
			if len(hdr) == 0 || hdr[0] != '$' {
				return nil, fmt.Errorf("expected bulk string")
			}
			l, err := strconv.Atoi(hdr[1:])
			if err != nil || l < -1 || l > maxBulk {
				return nil, fmt.Errorf("invalid bulk length")
			}
			if l == -1 {
				args = append(args, "")
				continue
			}
			buf := make([]byte, l+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, err
			}
			if buf[l] != '\r' || buf[l+1] != '\n' {
				return nil, fmt.Errorf("bulk string not CRLF terminated")
			}
			args = append(args, string(buf[:l]))
		}
		return args, nil
	default:
		return splitInline(line), nil
	}
}

func readLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			if sb.Len() > 0 && err == io.EOF {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
		if sb.Len() > max {
			return "", fmt.Errorf("line too long")
		}
	}
}

func splitInline(line string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	esc := false
	has := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' && quote != 0 {
			esc = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			has = true
			continue
		}
		if c == ' ' || c == '\t' {
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
			continue
		}
		cur.WriteByte(c)
		has = true
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// globMatch implements Redis-style glob: *, ?, [abc], [^abc], [a-z], \ escape.
func globMatch(pat, s string) bool {
	for len(pat) > 0 {
		switch pat[0] {
		case '*':
			for len(pat) > 0 && pat[0] == '*' {
				pat = pat[1:]
			}
			if pat == "" {
				return true
			}
			for i := 0; i <= len(s); i++ {
				if globMatch(pat, s[i:]) {
					return true
				}
			}
			return false
		case '?':
			if s == "" {
				return false
			}
			pat, s = pat[1:], s[1:]
		case '[':
			if s == "" {
				return false
			}
			i := 1
			neg := false
			if i < len(pat) && pat[i] == '^' {
				neg = true
				i++
			}
			matched := false
			for i < len(pat) && pat[i] != ']' {
				if pat[i] == '\\' && i+1 < len(pat) {
					i++
					if pat[i] == s[0] {
						matched = true
					}
					i++
					continue
				}
				if i+2 < len(pat) && pat[i+1] == '-' && pat[i+2] != ']' {
					if pat[i] <= s[0] && s[0] <= pat[i+2] {
						matched = true
					}
					i += 3
					continue
				}
				if pat[i] == s[0] {
					matched = true
				}
				i++
			}
			if i >= len(pat) { // no closing ]: literal [
				if s[0] != '[' {
					return false
				}
				pat, s = pat[1:], s[1:]
				continue
			}
			if matched == neg {
				return false
			}
			pat, s = pat[i+1:], s[1:]
		case '\\':
			if len(pat) > 1 {
				pat = pat[1:]
			}
			if s == "" || s[0] != pat[0] {
				return false
			}
			pat, s = pat[1:], s[1:]
		default:
			if s == "" || s[0] != pat[0] {
				return false
			}
			pat, s = pat[1:], s[1:]
		}
	}
	return s == ""
}

// reply writers (w is usually a bytes.Buffer; EXEC captures sub-replies)
func bulk(w io.Writer, s string) { fmt.Fprintf(w, "$%d\r\n%s\r\n", len(s), s) }
func nilBulk(w io.Writer)        { io.WriteString(w, "$-1\r\n") }
func simple(w io.Writer, s string) {
	fmt.Fprintf(w, "+%s\r\n", s)
}
func intReply(w io.Writer, n int64) { fmt.Fprintf(w, ":%d\r\n", n) }
func errCode(w io.Writer, code, msg string) {
	fmt.Fprintf(w, "-%s %s\r\n", code, sanitize(msg))
}
func errReply(w io.Writer, msg string) { errCode(w, "ERR", msg) }
func wrongType(w io.Writer) {
	errCode(w, "WRONGTYPE", "Operation against a key holding the wrong kind of value")
}
func arity(w io.Writer, cmd string) {
	fmt.Fprintf(w, "-ERR wrong number of arguments for '%s' command\r\n", strings.ToLower(cmd))
}
func syntaxErr(w io.Writer) { errReply(w, "syntax error") }
func intErr(w io.Writer)    { errReply(w, "value is not an integer or out of range") }
func arrayHdr(w io.Writer, n int) {
	fmt.Fprintf(w, "*%d\r\n", n)
}

// ---- store helpers (callers hold execMu) ----

func (s *server) call(op, target string, args []string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "resp", Kind: kernel.KindRequestReply, Operation: op,
		Target: target, Args: args, Body: body,
	})
}

func (s *server) bump(dbIdx int, key string) { s.dbs[dbIdx].versions[key]++ }

// liveEntry returns the internal entry, applying lazy expiry.
func (s *server) liveEntry(dbIdx int, key string) *entry {
	d := s.dbs[dbIdx]
	e := d.data[key]
	if e == nil {
		return nil
	}
	if !e.expire.IsZero() && !time.Now().Before(e.expire) {
		delete(d.data, key)
		s.bump(dbIdx, key)
		if e.external && s.h != nil {
			s.call("kv.del", key, []string{key}, nil)
		}
		return nil
	}
	return e
}

// handlerGet fetches a string value from the handler (nil handler: miss).
func (s *server) handlerGet(key string) (string, bool) {
	if s.h == nil {
		return "", false
	}
	r, err := s.call("kv.get", key, []string{key}, nil)
	if err != nil || r == nil || r.Status == 404 {
		return "", false
	}
	return string(r.Body), true
}

// getString resolves a string-typed key. wrong=true means WRONGTYPE.
func (s *server) getString(dbIdx int, key string) (val string, ok, wrong bool) {
	if e := s.liveEntry(dbIdx, key); e != nil {
		if e.kind != "string" {
			return "", false, true
		}
		if e.external {
			v, found := s.handlerGet(key)
			return v, found, false
		}
		return e.str, true, false
	}
	v, found := s.handlerGet(key)
	return v, found, false
}

// existsKey reports whether the key exists in either store.
func (s *server) existsKey(dbIdx int, key string) bool {
	if s.liveEntry(dbIdx, key) != nil {
		return true
	}
	_, ok := s.handlerGet(key)
	return ok
}

// putString stores a string value (forwarding to the handler when set),
// replacing any existing entry of any type. expire zero = no expiry.
func (s *server) putString(dbIdx int, key, val string, expire time.Time) error {
	d := s.dbs[dbIdx]
	if s.h != nil {
		if _, err := s.call("kv.put", key, []string{key, val}, []byte(val)); err != nil {
			return err
		}
		d.data[key] = &entry{kind: "string", expire: expire, external: true}
	} else {
		d.data[key] = &entry{kind: "string", str: val, expire: expire}
	}
	s.bump(dbIdx, key)
	return nil
}

// deleteKeys removes keys from internal store and handler; returns count.
func (s *server) deleteKeys(dbIdx int, keys []string) (int, error) {
	d := s.dbs[dbIdx]
	var handlerKeys []string
	for _, k := range keys {
		if e := s.liveEntry(dbIdx, k); e == nil {
			handlerKeys = append(handlerKeys, k)
		} else if e.external {
			handlerKeys = append(handlerKeys, k)
		}
	}
	n := 0
	if s.h != nil && len(handlerKeys) > 0 {
		r, err := s.call("kv.del", handlerKeys[0], handlerKeys, nil)
		if err != nil {
			return 0, err
		}
		n = len(handlerKeys)
		if r != nil && len(r.Args) > 0 {
			if v, e := strconv.Atoi(r.Args[0]); e == nil {
				n = v
			}
		}
		// External placeholders were counted via the handler; do not
		// double-count them below.
	}
	for _, k := range keys {
		if e := d.data[k]; e != nil {
			delete(d.data, k)
			s.bump(dbIdx, k)
			if !e.external {
				n++
			}
		}
	}
	return n, nil
}

// allKeys returns live internal keys plus handler keys (deduped, sorted).
func (s *server) allKeys(dbIdx int, pattern string) []string {
	seen := map[string]bool{}
	var keys []string
	for k := range s.dbs[dbIdx].data {
		if s.liveEntry(dbIdx, k) != nil && globMatch(pattern, k) {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if s.h != nil {
		if r, err := s.call("kv.keys", pattern, []string{pattern}, nil); err == nil && r != nil {
			for _, k := range r.Args {
				if !seen[k] && globMatch(pattern, k) {
					seen[k] = true
					keys = append(keys, k)
				}
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// ensureTyped returns the entry for a typed command, creating it if absent.
// wrong=true means the key holds another type (incl. a handler string).
func (s *server) ensureTyped(dbIdx int, key, kind string) (e *entry, wrong bool) {
	if e = s.liveEntry(dbIdx, key); e != nil {
		if e.kind != kind {
			return nil, true
		}
		return e, false
	}
	if _, ok := s.handlerGet(key); ok {
		return nil, true
	}
	e = &entry{kind: kind}
	switch kind {
	case "hash":
		e.hash = map[string]string{}
	case "set":
		e.set = map[string]bool{}
	case "zset":
		e.zset = map[string]float64{}
	case "stream":
		e.stream = newStreamData()
	}
	s.dbs[dbIdx].data[key] = e
	return e, false
}

// typedEntry is ensureTyped without creation.
func (s *server) typedEntry(dbIdx int, key, kind string) (e *entry, wrong bool) {
	if e = s.liveEntry(dbIdx, key); e != nil {
		if e.kind != kind {
			return nil, true
		}
		return e, false
	}
	if _, ok := s.handlerGet(key); ok {
		return nil, true
	}
	return nil, false
}

func (e *entry) empty() bool {
	switch e.kind {
	case "hash":
		return len(e.hash) == 0
	case "list":
		return len(e.list) == 0
	case "set":
		return len(e.set) == 0
	case "zset":
		return len(e.zset) == 0
	}
	return false
}

// afterTypedMutation bumps the version and removes emptied containers.
func (s *server) afterTypedMutation(dbIdx int, key string, e *entry) {
	s.bump(dbIdx, key)
	if e.empty() {
		delete(s.dbs[dbIdx].data, key)
	}
}

func formatScore(f float64) string {
	if math.IsInf(f, 1) {
		return "+inf"
	}
	if math.IsInf(f, -1) {
		return "-inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func parseScore(s string) (float64, error) {
	switch strings.ToLower(s) {
	case "+inf", "inf", "infinity", "+infinity":
		return math.Inf(1), nil
	case "-inf", "-infinity":
		return math.Inf(-1), nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) {
		return 0, fmt.Errorf("not a float")
	}
	return f, nil
}

// arity table: min args (incl. command), max args (-1 = unbounded).
// Used for MULTI queue-time validation; dispatch re-checks precisely.
var arityTable = map[string][2]int{
	"PING": {1, 2}, "ECHO": {2, 2}, "SET": {3, -1}, "GET": {2, 2},
	"DEL": {2, -1}, "EXISTS": {2, -1}, "INCR": {2, 2}, "DECR": {2, 2},
	"INCRBY": {3, 3}, "DECRBY": {3, 3}, "INCRBYFLOAT": {3, 3},
	"APPEND": {3, 3}, "STRLEN": {2, 2}, "SETNX": {3, 3}, "SETEX": {4, 4},
	"PSETEX": {4, 4}, "KEYS": {2, 2}, "SCAN": {2, -1}, "TYPE": {2, 2},
	"FLUSHDB": {1, 2}, "FLUSHALL": {1, 2}, "DBSIZE": {1, 1},
	"EXPIRE": {3, -1}, "PEXPIRE": {3, -1}, "EXPIREAT": {3, -1},
	"PEXPIREAT": {3, -1}, "TTL": {2, 2}, "PTTL": {2, 2}, "PERSIST": {2, 2},
	"HSET": {4, -1}, "HGET": {3, 3}, "HGETALL": {2, 2}, "HDEL": {3, -1},
	"HEXISTS": {3, 3}, "HLEN": {2, 2}, "HMGET": {3, -1}, "HKEYS": {2, 2},
	"HVALS": {2, 2},
	"LPUSH": {3, -1}, "RPUSH": {3, -1}, "LPOP": {2, 3}, "RPOP": {2, 3},
	"LRANGE": {4, 4}, "LLEN": {2, 2}, "LINDEX": {3, 3},
	"SADD": {3, -1}, "SREM": {3, -1}, "SMEMBERS": {2, 2},
	"SISMEMBER": {3, 3}, "SCARD": {2, 2},
	"ZADD": {4, -1}, "ZRANGE": {4, -1}, "ZSCORE": {3, 3}, "ZREM": {3, -1},
	"ZCARD":     {2, 2},
	"SUBSCRIBE": {2, -1}, "PSUBSCRIBE": {2, -1}, "UNSUBSCRIBE": {1, -1},
	"PUNSUBSCRIBE": {1, -1}, "PUBLISH": {3, 3},
	"MULTI": {1, 1}, "EXEC": {1, 1}, "DISCARD": {1, 1},
	"WATCH": {2, -1}, "UNWATCH": {1, 1},
	"AUTH": {2, 3}, "SELECT": {2, 2}, "HELLO": {1, -1}, "COMMAND": {1, -1},
	"CLIENT": {2, -1}, "INFO": {1, 2}, "TIME": {1, 1}, "RESET": {1, 1},
	"QUIT": {1, 1},
	"XADD": {5, -1}, "XLEN": {2, 2}, "XRANGE": {4, -1}, "XREVRANGE": {4, -1},
	"XREAD": {3, -1}, "XREADGROUP": {5, -1}, "XGROUP": {2, -1},
	"XACK": {4, -1}, "XPENDING": {3, -1}, "XDEL": {3, -1}, "XTRIM": {4, -1},
	"XINFO": {2, -1}, "XAUTOCLAIM": {6, -1}, "XCLAIM": {6, -1}, "XSETID": {3, -1},
	"ACL": {2, -1}, "CLUSTER": {2, -1}, "ASKING": {1, 1},
	"SAVE": {1, 1}, "BGSAVE": {1, 2}, "LASTSAVE": {1, 1},
	"BGREWRITEAOF": {1, 1}, "REPLICAOF": {3, 3}, "SLAVEOF": {3, 3},
	"PSYNC": {3, 3}, "REPLCONF": {2, -1}, "WAIT": {3, 3}, "ROLE": {1, 1},
	"EVAL": {3, -1}, "EVALSHA": {3, -1}, "EVAL_RO": {3, -1},
	"SCRIPT": {2, -1}, "FUNCTION": {2, -1}, "FCALL": {3, -1}, "FCALL_RO": {3, -1},
}

// dispatch executes one command, writing the reply to w. Returns quit.
func (s *server) dispatch(cn *conn, w io.Writer, args []string) bool {
	cmd := strings.ToUpper(args[0])

	// Auth gate.
	if !cn.authed && cmd != "AUTH" && cmd != "HELLO" && cmd != "QUIT" && cmd != "RESET" {
		errCode(w, "NOAUTH", "Authentication required.")
		return false
	}
	// Subscribed-mode gate.
	if (len(cn.subs) > 0 || len(cn.psubs) > 0) && !cn.multi {
		switch cmd {
		case "SUBSCRIBE", "PSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "QUIT", "RESET":
		case "PING":
			if len(args) > 2 {
				arity(w, cmd)
				return false
			}
			msg := ""
			if len(args) == 2 {
				msg = args[1]
			}
			arrayHdr(w, 2)
			bulk(w, "pong")
			bulk(w, msg)
			return false
		default:
			errReply(w, fmt.Sprintf("Can't execute '%s': only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT / RESET are allowed in this context", strings.ToLower(cmd)))
			return false
		}
	}
	// Transaction gate.
	if cn.multi {
		switch cmd {
		case "EXEC":
			return s.execMulti(cn, w)
		case "DISCARD":
			cn.multi, cn.queue, cn.dirty = false, nil, false
			cn.watch = map[watchKey]uint64{}
			cn.watchFlush = map[int]uint64{}
			simple(w, "OK")
			return false
		case "MULTI":
			errReply(w, "MULTI calls can not be nested")
			return false
		case "WATCH":
			errReply(w, "WATCH inside MULTI is not allowed")
			return false
		default:
			if cmd == "SUBSCRIBE" || cmd == "PSUBSCRIBE" || cmd == "UNSUBSCRIBE" || cmd == "PUNSUBSCRIBE" || cmd == "PSYNC" {
				errReply(w, cmd+" is not allowed inside MULTI")
				cn.dirty = true
				return false
			}
			ar, known := arityTable[cmd]
			if !known {
				errReply(w, fmt.Sprintf("unknown command '%s'", args[0]))
				cn.dirty = true
				return false
			}
			if len(args) < ar[0] || (ar[1] >= 0 && len(args) > ar[1]) {
				arity(w, cmd)
				cn.dirty = true
				return false
			}
			if msg := s.aclCheck(cn, cmd, args); msg != "" {
				errCode(w, "NOPERM", msg)
				cn.dirty = true
				return false
			}
			cn.queue = append(cn.queue, args)
			simple(w, "QUEUED")
			return false
		}
	}

	return s.execute(cn, w, cmd, args)
}

func (s *server) execMulti(cn *conn, w io.Writer) bool {
	queue, dirty := cn.queue, cn.dirty
	cn.multi, cn.queue, cn.dirty = false, nil, false
	watch, watchFlush := cn.watch, cn.watchFlush
	cn.watch = map[watchKey]uint64{}
	cn.watchFlush = map[int]uint64{}
	if dirty {
		errCode(w, "EXECABORT", "Transaction discarded because of previous errors.")
		return false
	}
	for wk, v := range watch {
		if s.dbs[wk.db].flushGen != watchFlush[wk.db] || s.dbs[wk.db].versions[wk.key] != v {
			io.WriteString(w, "*-1\r\n") // nil array: WATCHed key changed
			return false
		}
	}
	arrayHdr(w, len(queue))
	quit := false
	cn.inExec = true
	defer func() { cn.inExec = false }()
	for _, qargs := range queue {
		if s.execute(cn, w, strings.ToUpper(qargs[0]), qargs) {
			quit = true
		}
	}
	return quit
}

// execute runs a single command outside MULTI queueing.
func (s *server) execute(cn *conn, w io.Writer, cmd string, args []string) bool {
	ar, known := arityTable[cmd]
	if !known {
		errReply(w, fmt.Sprintf("unknown command '%s'", args[0]))
		return false
	}
	if len(args) < ar[0] || (ar[1] >= 0 && len(args) > ar[1]) {
		arity(w, cmd)
		return false
	}
	if msg := s.aclCheck(cn, cmd, args); msg != "" {
		errCode(w, "NOPERM", msg)
		cn.asking = false
		return false
	}
	// Read-only replica: writes only from the replication stream.
	if s.isReplica && !cn.fromMaster && !s.replaying {
		for _, c := range commandCategories[cmd] {
			if c == "write" {
				errCode(w, "READONLY", "You can't write against a read only replica.")
				cn.asking = false
				return false
			}
		}
	}
	if !cn.fromMaster && s.clusterCheck(cn, w, cmd, args) {
		cn.asking = false
		return false
	}
	// Capture the reply when AOF logging / replication may apply, so
	// failed commands (error replies) are neither appended nor
	// propagated. Script-inner commands are covered by logging the
	// EVAL/FCALL itself.
	// Backlog/offset advance even with no replica attached so a later
	// PSYNC can partial-resync.
	propagate := !cn.fromMaster && !s.replaying && cn.inScript == 0 &&
		aofCommands[cmd] && !s.isReplica
	if cn.inScript == 0 && aofCommands[cmd] &&
		((s.aof != nil && !s.replaying) || propagate) {
		var buf bytes.Buffer
		quit := s.executeInner(cn, &buf, cmd, args)
		if buf.Len() == 0 || buf.Bytes()[0] != '-' {
			if s.aof != nil && !s.replaying {
				s.appendAOF(cn, cmd, args)
			}
			if propagate {
				s.propagate(cn, cmd, args)
			}
		}
		w.Write(buf.Bytes())
		if cmd != "ASKING" {
			cn.asking = false
		}
		return quit
	}
	quit := s.executeInner(cn, w, cmd, args)
	if cmd != "ASKING" {
		cn.asking = false
	}
	return quit
}

func (s *server) executeInner(cn *conn, w io.Writer, cmd string, args []string) bool {
	dbIdx := cn.db
	switch cmd {
	case "PING":
		if len(args) == 1 {
			simple(w, "PONG")
		} else {
			bulk(w, args[1])
		}
	case "ECHO":
		bulk(w, args[1])
	case "QUIT":
		simple(w, "OK")
		return true
	case "RESET":
		s.unsubscribeAll(cn)
		cn.db, cn.multi, cn.queue, cn.dirty = 0, false, nil, false
		cn.watch = map[watchKey]uint64{}
		cn.watchFlush = map[int]uint64{}
		cn.authed, cn.user = false, ""
		if u := s.users["default"]; u != nil && u.enabled && u.nopass {
			cn.authed, cn.user = true, "default"
		}
		simple(w, "RESET")
	case "AUTH":
		user, pass := "default", args[1]
		if len(args) == 3 {
			user, pass = args[1], args[2]
		}
		if len(args) == 2 && s.opts.Password == "" && len(s.opts.Users) == 0 {
			errReply(w, "AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?")
		} else if !s.authenticate(user, pass) {
			errCode(w, "WRONGPASS", "invalid username-password pair or user is disabled.")
		} else {
			cn.authed, cn.user = true, user
			simple(w, "OK")
		}
	case "SELECT":
		n, err := strconv.Atoi(args[1])
		if err != nil {
			intErr(w)
		} else if n < 0 || n >= len(s.dbs) {
			errReply(w, "DB index is out of range")
		} else {
			cn.db = n
			simple(w, "OK")
		}
	case "HELLO":
		s.hello(cn, w, args)
	case "COMMAND":
		arrayHdr(w, 0)
	case "CLIENT":
		switch strings.ToUpper(args[1]) {
		case "SETNAME", "SETINFO":
			simple(w, "OK")
		case "ID":
			intReply(w, 1)
		case "INFO":
			bulk(w, "id=1 addr=127.0.0.1:0 laddr=127.0.0.1:0 fd=0 name= age=0 idle=0 flags=N db=0 sub=0 psub=0 multi=-1 resp=3")
		default:
			errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try CLIENT HELP.", args[1]))
		}
	case "INFO":
		bulk(w, s.infoText(args))
	case "TIME":
		now := time.Now()
		arrayHdr(w, 2)
		bulk(w, strconv.FormatInt(now.Unix(), 10))
		bulk(w, strconv.Itoa(now.Nanosecond()/1000))
	case "DBSIZE":
		intReply(w, int64(len(s.allKeys(dbIdx, "*"))))
	case "FLUSHDB", "FLUSHALL":
		if len(args) == 2 && !strings.EqualFold(args[1], "ASYNC") && !strings.EqualFold(args[1], "SYNC") {
			syntaxErr(w)
			break
		}
		lo, hi := dbIdx, dbIdx
		if cmd == "FLUSHALL" {
			lo, hi = 0, len(s.dbs)-1
		}
		for i := lo; i <= hi; i++ {
			var ext []string
			for k, e := range s.dbs[i].data {
				if e.external {
					ext = append(ext, k)
				}
			}
			if s.h != nil && len(ext) > 0 {
				s.call("kv.del", ext[0], ext, nil)
			}
			s.dbs[i].data = map[string]*entry{}
			s.dbs[i].flushGen++
		}
		simple(w, "OK")

	// ---- strings ----
	case "SET":
		s.cmdSet(cn, w, args)
	case "SETNX":
		if s.existsKey(dbIdx, args[1]) {
			intReply(w, 0)
		} else if err := s.putString(dbIdx, args[1], args[2], time.Time{}); err != nil {
			errReply(w, err.Error())
		} else {
			intReply(w, 1)
		}
	case "SETEX", "PSETEX":
		n, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil || n <= 0 {
			errReply(w, "invalid expire time in '"+strings.ToLower(cmd)+"' command")
			break
		}
		d := time.Duration(n) * time.Second
		if cmd == "PSETEX" {
			d = time.Duration(n) * time.Millisecond
		}
		if err := s.putString(dbIdx, args[1], args[3], time.Now().Add(d)); err != nil {
			errReply(w, err.Error())
		} else {
			simple(w, "OK")
		}
	case "GET":
		v, ok, wrong := s.getString(dbIdx, args[1])
		switch {
		case wrong:
			wrongType(w)
		case ok:
			bulk(w, v)
		default:
			nilBulk(w)
		}
	case "DEL":
		n, err := s.deleteKeys(dbIdx, args[1:])
		if err != nil {
			errReply(w, err.Error())
		} else {
			intReply(w, int64(n))
		}
	case "EXISTS":
		n := int64(0)
		for _, k := range args[1:] {
			if s.existsKey(dbIdx, k) {
				n++
			}
		}
		intReply(w, n)
	case "INCR", "DECR", "INCRBY", "DECRBY":
		delta := int64(1)
		if cmd == "DECR" {
			delta = -1
		}
		if cmd == "INCRBY" || cmd == "DECRBY" {
			d, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil {
				intErr(w)
				break
			}
			delta = d
			if cmd == "DECRBY" {
				delta = -d
			}
		}
		v, ok, wrong := s.getString(dbIdx, args[1])
		if wrong {
			wrongType(w)
			break
		}
		cur := int64(0)
		if ok {
			c, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				intErr(w)
				break
			}
			cur = c
		}
		cur += delta
		var expire time.Time
		if e := s.liveEntry(dbIdx, args[1]); e != nil {
			expire = e.expire
		}
		if err := s.putString(dbIdx, args[1], strconv.FormatInt(cur, 10), expire); err != nil {
			errReply(w, err.Error())
		} else {
			intReply(w, cur)
		}
	case "INCRBYFLOAT":
		d, err := parseScore(args[2])
		if err != nil || math.IsInf(d, 0) {
			errReply(w, "value is not a valid float")
			break
		}
		v, ok, wrong := s.getString(dbIdx, args[1])
		if wrong {
			wrongType(w)
			break
		}
		cur := 0.0
		if ok {
			c, err := parseScore(v)
			if err != nil {
				errReply(w, "value is not a valid float")
				break
			}
			cur = c
		}
		cur += d
		if math.IsInf(cur, 0) || math.IsNaN(cur) {
			errReply(w, "increment would produce NaN or Infinity")
			break
		}
		var expire time.Time
		if e := s.liveEntry(dbIdx, args[1]); e != nil {
			expire = e.expire
		}
		out := formatScore(cur)
		if err := s.putString(dbIdx, args[1], out, expire); err != nil {
			errReply(w, err.Error())
		} else {
			bulk(w, out)
		}
	case "APPEND":
		v, _, wrong := s.getString(dbIdx, args[1])
		if wrong {
			wrongType(w)
			break
		}
		var expire time.Time
		if e := s.liveEntry(dbIdx, args[1]); e != nil {
			expire = e.expire
		}
		nv := v + args[2]
		if err := s.putString(dbIdx, args[1], nv, expire); err != nil {
			errReply(w, err.Error())
		} else {
			intReply(w, int64(len(nv)))
		}
	case "STRLEN":
		v, ok, wrong := s.getString(dbIdx, args[1])
		if wrong {
			wrongType(w)
		} else if !ok {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(v)))
		}
	case "KEYS":
		keys := s.allKeys(dbIdx, args[1])
		arrayHdr(w, len(keys))
		for _, k := range keys {
			bulk(w, k)
		}
	case "TYPE":
		if e := s.liveEntry(dbIdx, args[1]); e != nil {
			simple(w, e.kind)
		} else if _, ok := s.handlerGet(args[1]); ok {
			simple(w, "string")
		} else {
			simple(w, "none")
		}
	case "SCAN":
		s.cmdScan(cn, w, args)

	// ---- expiry ----
	case "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT":
		s.cmdExpire(cn, w, cmd, args)
	case "TTL", "PTTL":
		e := s.liveEntry(dbIdx, args[1])
		if e == nil {
			if _, ok := s.handlerGet(args[1]); ok {
				intReply(w, -1)
			} else {
				intReply(w, -2)
			}
			break
		}
		if e.expire.IsZero() {
			intReply(w, -1)
			break
		}
		rem := time.Until(e.expire)
		if rem < 0 {
			rem = 0
		}
		if cmd == "PTTL" {
			intReply(w, rem.Milliseconds())
		} else {
			intReply(w, int64((rem+500*time.Millisecond)/time.Second))
		}
	case "PERSIST":
		e := s.liveEntry(dbIdx, args[1])
		if e == nil || e.expire.IsZero() {
			intReply(w, 0)
		} else {
			e.expire = time.Time{}
			s.bump(dbIdx, args[1])
			intReply(w, 1)
		}

	// ---- pub/sub ----
	case "SUBSCRIBE", "PSUBSCRIBE":
		s.subscribe(cn, w, cmd == "PSUBSCRIBE", args[1:])
	case "UNSUBSCRIBE", "PUNSUBSCRIBE":
		s.unsubscribe(cn, w, cmd == "PUNSUBSCRIBE", args[1:])
	case "PUBLISH":
		intReply(w, int64(s.publish(args[1], args[2])))

	// ---- transactions ----
	case "MULTI":
		cn.multi, cn.queue, cn.dirty = true, nil, false
		simple(w, "OK")
	case "EXEC":
		errReply(w, "EXEC without MULTI")
	case "DISCARD":
		errReply(w, "DISCARD without MULTI")
	case "WATCH":
		for _, k := range args[1:] {
			s.liveEntry(dbIdx, k) // apply lazy expiry before recording
			cn.watch[watchKey{dbIdx, k}] = s.dbs[dbIdx].versions[k]
			cn.watchFlush[dbIdx] = s.dbs[dbIdx].flushGen
		}
		simple(w, "OK")
	case "UNWATCH":
		cn.watch = map[watchKey]uint64{}
		cn.watchFlush = map[int]uint64{}
		simple(w, "OK")

	case "XADD", "XLEN", "XRANGE", "XREVRANGE", "XREAD", "XREADGROUP",
		"XGROUP", "XACK", "XPENDING", "XDEL", "XTRIM", "XINFO",
		"XAUTOCLAIM", "XCLAIM":
		s.executeStream(cn, w, cmd, args)
	case "ASKING":
		cn.asking = true
		simple(w, "OK")
	case "SAVE", "BGSAVE", "LASTSAVE", "BGREWRITEAOF":
		s.cmdPersist(cn, w, cmd, args)
	case "REPLICAOF", "SLAVEOF", "PSYNC", "REPLCONF", "WAIT", "ROLE":
		s.cmdReplication(cn, w, cmd, args)
	case "ACL":
		s.cmdACL(cn, w, args)
	case "CLUSTER":
		s.cmdCluster(cn, w, args)
	case "EVAL", "EVAL_RO", "EVALSHA", "SCRIPT", "FUNCTION", "FCALL", "FCALL_RO":
		s.executeScript(cn, w, cmd, args)
	default:
		// Typed data commands live in executeTyped.
		s.executeTyped(cn, w, cmd, args)
	}
	return false
}

func (s *server) hello(cn *conn, w io.Writer, args []string) {
	i := 1
	if i < len(args) {
		if _, err := strconv.Atoi(args[i]); err == nil {
			if args[i] != "2" && args[i] != "3" {
				errCode(w, "NOPROTO", "sorry, this protocol version is not supported")
				return
			}
			i++
		}
	}
	for i < len(args) {
		switch strings.ToUpper(args[i]) {
		case "AUTH":
			if i+2 < len(args) && s.authenticate(args[i+1], args[i+2]) {
				cn.authed, cn.user = true, args[i+1]
				i += 3
			} else if i+1 < len(args) && s.authenticate("default", args[i+1]) {
				cn.authed, cn.user = true, "default"
				i += 2
			} else {
				errCode(w, "WRONGPASS", "invalid username-password pair or user is disabled.")
				return
			}
		case "SETNAME":
			i += 2
		default:
			syntaxErr(w)
			return
		}
	}
	if !cn.authed {
		errCode(w, "NOAUTH", "Authentication required.")
		return
	}
	io.WriteString(w, "%7\r\n")
	bulk(w, "server")
	bulk(w, "sutra-resp")
	bulk(w, "version")
	bulk(w, "0.2.0")
	bulk(w, "proto")
	intReply(w, 3)
	bulk(w, "id")
	intReply(w, 1)
	bulk(w, "mode")
	if s.opts.ClusterRegistry != nil || len(s.opts.ClusterSlots) > 0 {
		bulk(w, "cluster")
	} else {
		bulk(w, "standalone")
	}
	bulk(w, "role")
	if s.isReplica {
		bulk(w, "slave")
	} else {
		bulk(w, "master")
	}
	bulk(w, "modules")
	arrayHdr(w, 0)
}

func (s *server) cmdSet(cn *conn, w io.Writer, args []string) {
	dbIdx, key, val := cn.db, args[1], args[2]
	var expire time.Time
	hasExpire, nx, xx, keepttl, get := false, false, false, false, false
	for i := 3; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "NX":
			nx = true
		case "XX":
			xx = true
		case "KEEPTTL":
			keepttl = true
		case "GET":
			get = true
		case "EX", "PX", "EXAT", "PXAT":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || ((args[i] == "EX" || args[i] == "PX") && n <= 0) {
				errReply(w, "invalid expire time in 'set' command")
				return
			}
			switch strings.ToUpper(args[i]) {
			case "EX":
				expire = time.Now().Add(time.Duration(n) * time.Second)
			case "PX":
				expire = time.Now().Add(time.Duration(n) * time.Millisecond)
			case "EXAT":
				expire = time.Unix(n, 0)
			case "PXAT":
				expire = time.UnixMilli(n)
			}
			hasExpire = true
			i++
		default:
			syntaxErr(w)
			return
		}
	}
	old, existed, wrong := s.getString(dbIdx, key)
	if wrong && get {
		wrongType(w)
		return
	}
	if !existed {
		// A typed key counts as existing for NX/XX even though
		// getString reported wrong-type rather than a value.
		existed = s.liveEntry(dbIdx, key) != nil
	}
	if (nx && existed) || (xx && !existed) {
		nilBulk(w)
		return
	}
	if keepttl && !hasExpire {
		if e := s.liveEntry(dbIdx, key); e != nil {
			expire = e.expire
		}
	}
	if err := s.putString(dbIdx, key, val, expire); err != nil {
		errReply(w, err.Error())
		return
	}
	if get {
		if existed && !wrong {
			bulk(w, old)
		} else {
			nilBulk(w)
		}
	} else {
		simple(w, "OK")
	}
}

func (s *server) cmdExpire(cn *conn, w io.Writer, cmd string, args []string) {
	dbIdx, key := cn.db, args[1]
	n, err := strconv.ParseInt(args[2], 10, 64)
	if err != nil {
		intErr(w)
		return
	}
	var when time.Time
	switch cmd {
	case "EXPIRE":
		when = time.Now().Add(time.Duration(n) * time.Second)
	case "PEXPIRE":
		when = time.Now().Add(time.Duration(n) * time.Millisecond)
	case "EXPIREAT":
		when = time.Unix(n, 0)
	case "PEXPIREAT":
		when = time.UnixMilli(n)
	}
	cond := ""
	for _, a := range args[3:] {
		switch strings.ToUpper(a) {
		case "NX", "XX", "GT", "LT":
			if cond != "" {
				errReply(w, "NX and XX, GT or LT options at the same time are not compatible")
				return
			}
			cond = strings.ToUpper(a)
		default:
			syntaxErr(w)
			return
		}
	}
	e := s.liveEntry(dbIdx, key)
	if e == nil {
		if _, ok := s.handlerGet(key); !ok {
			intReply(w, 0)
			return
		}
		e = &entry{kind: "string", external: true}
		s.dbs[dbIdx].data[key] = e
	}
	has := !e.expire.IsZero()
	switch cond {
	case "NX":
		if has {
			intReply(w, 0)
			return
		}
	case "XX":
		if !has {
			intReply(w, 0)
			return
		}
	case "GT":
		if !has || !when.After(e.expire) {
			intReply(w, 0)
			return
		}
	case "LT":
		if has && !when.Before(e.expire) {
			intReply(w, 0)
			return
		}
	}
	if !when.After(time.Now()) {
		s.deleteKeys(dbIdx, []string{key})
		intReply(w, 1)
		return
	}
	e.expire = when
	s.bump(dbIdx, key)
	intReply(w, 1)
}

// ---- pub/sub ----

func (cn *conn) subCount() int { return len(cn.subs) + len(cn.psubs) }

func (s *server) subscribe(cn *conn, w io.Writer, pattern bool, names []string) {
	kind := "subscribe"
	registry, mine := s.subs, cn.subs
	if pattern {
		kind, registry, mine = "psubscribe", s.psubs, cn.psubs
	}
	s.subsMu.Lock()
	for _, name := range names {
		if !mine[name] {
			mine[name] = true
			if registry[name] == nil {
				registry[name] = map[*conn]bool{}
			}
			registry[name][cn] = true
		}
		arrayHdr(w, 3)
		bulk(w, kind)
		bulk(w, name)
		intReply(w, int64(cn.subCount()))
	}
	s.subsMu.Unlock()
}

func (s *server) unsubscribe(cn *conn, w io.Writer, pattern bool, names []string) {
	kind := "unsubscribe"
	registry, mine := s.subs, cn.subs
	if pattern {
		kind, registry, mine = "punsubscribe", s.psubs, cn.psubs
	}
	if len(names) == 0 {
		for name := range mine {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	s.subsMu.Lock()
	defer s.subsMu.Unlock()
	if len(names) == 0 {
		arrayHdr(w, 3)
		bulk(w, kind)
		nilBulk(w)
		intReply(w, int64(cn.subCount()))
		return
	}
	for _, name := range names {
		if mine[name] {
			delete(mine, name)
			delete(registry[name], cn)
			if len(registry[name]) == 0 {
				delete(registry, name)
			}
		}
		arrayHdr(w, 3)
		bulk(w, kind)
		bulk(w, name)
		intReply(w, int64(cn.subCount()))
	}
}

func (s *server) unsubscribeAll(cn *conn) {
	s.subsMu.Lock()
	defer s.subsMu.Unlock()
	for name := range cn.subs {
		delete(s.subs[name], cn)
		if len(s.subs[name]) == 0 {
			delete(s.subs, name)
		}
	}
	for name := range cn.psubs {
		delete(s.psubs[name], cn)
		if len(s.psubs[name]) == 0 {
			delete(s.psubs, name)
		}
	}
	cn.subs = map[string]bool{}
	cn.psubs = map[string]bool{}
}

// publish delivers message/pmessage frames; returns receiver count
// (a conn subscribed both exactly and by pattern receives both, counted twice).
func (s *server) publish(channel, msg string) int {
	type delivery struct {
		cn    *conn
		frame []byte
	}
	var deliveries []delivery
	var buf bytes.Buffer
	arrayHdr(&buf, 3)
	bulk(&buf, "message")
	bulk(&buf, channel)
	bulk(&buf, msg)
	msgFrame := append([]byte(nil), buf.Bytes()...)

	s.subsMu.Lock()
	for cn := range s.subs[channel] {
		deliveries = append(deliveries, delivery{cn, msgFrame})
	}
	for pattern, conns := range s.psubs {
		if !globMatch(pattern, channel) {
			continue
		}
		buf.Reset()
		arrayHdr(&buf, 4)
		bulk(&buf, "pmessage")
		bulk(&buf, pattern)
		bulk(&buf, channel)
		bulk(&buf, msg)
		frame := append([]byte(nil), buf.Bytes()...)
		for cn := range conns {
			deliveries = append(deliveries, delivery{cn, frame})
		}
	}
	s.subsMu.Unlock()

	n := 0
	for _, d := range deliveries {
		if err := d.cn.writeBytes(d.frame); err == nil {
			n++
		}
	}
	return n
}

// ---- typed data commands ----

func (s *server) executeTyped(cn *conn, w io.Writer, cmd string, args []string) {
	dbIdx, key := cn.db, args[1]
	kindOf := map[string]string{
		"HSET": "hash", "HGET": "hash", "HGETALL": "hash", "HDEL": "hash",
		"HEXISTS": "hash", "HLEN": "hash", "HMGET": "hash", "HKEYS": "hash",
		"HVALS": "hash",
		"LPUSH": "list", "RPUSH": "list", "LPOP": "list", "RPOP": "list",
		"LRANGE": "list", "LLEN": "list", "LINDEX": "list",
		"SADD": "set", "SREM": "set", "SMEMBERS": "set", "SISMEMBER": "set",
		"SCARD": "set",
		"ZADD":  "zset", "ZRANGE": "zset", "ZSCORE": "zset", "ZREM": "zset",
		"ZCARD": "zset",
	}
	kind, ok := kindOf[cmd]
	if !ok {
		errReply(w, fmt.Sprintf("unknown command '%s'", args[0]))
		return
	}
	if cmd == "HSET" && len(args)%2 != 0 {
		arity(w, cmd)
		return
	}
	creates := cmd == "HSET" || cmd == "LPUSH" || cmd == "RPUSH" ||
		cmd == "SADD" || cmd == "ZADD"
	var e *entry
	var wrong bool
	if creates {
		e, wrong = s.ensureTyped(dbIdx, key, kind)
	} else {
		e, wrong = s.typedEntry(dbIdx, key, kind)
	}
	if wrong {
		wrongType(w)
		return
	}

	switch cmd {
	// hashes
	case "HSET":
		if len(args)%2 != 0 {
			arity(w, cmd)
			return
		}
		added := int64(0)
		for i := 2; i < len(args); i += 2 {
			if _, exists := e.hash[args[i]]; !exists {
				e.horder = append(e.horder, args[i])
				added++
			}
			e.hash[args[i]] = args[i+1]
		}
		s.afterTypedMutation(dbIdx, key, e)
		intReply(w, added)
	case "HGET":
		if e != nil {
			if v, exists := e.hash[args[2]]; exists {
				bulk(w, v)
				return
			}
		}
		nilBulk(w)
	case "HMGET":
		arrayHdr(w, len(args)-2)
		for _, f := range args[2:] {
			if e != nil {
				if v, exists := e.hash[f]; exists {
					bulk(w, v)
					continue
				}
			}
			nilBulk(w)
		}
	case "HGETALL":
		if e == nil {
			arrayHdr(w, 0)
			return
		}
		arrayHdr(w, 2*len(e.horder))
		for _, f := range e.horder {
			bulk(w, f)
			bulk(w, e.hash[f])
		}
	case "HKEYS", "HVALS":
		if e == nil {
			arrayHdr(w, 0)
			return
		}
		arrayHdr(w, len(e.horder))
		for _, f := range e.horder {
			if cmd == "HKEYS" {
				bulk(w, f)
			} else {
				bulk(w, e.hash[f])
			}
		}
	case "HDEL":
		n := int64(0)
		if e != nil {
			for _, f := range args[2:] {
				if _, exists := e.hash[f]; exists {
					delete(e.hash, f)
					n++
				}
			}
			if n > 0 {
				order := e.horder[:0]
				for _, f := range e.horder {
					if _, exists := e.hash[f]; exists {
						order = append(order, f)
					}
				}
				e.horder = order
				s.afterTypedMutation(dbIdx, key, e)
			}
		}
		intReply(w, n)
	case "HEXISTS":
		if e != nil {
			if _, exists := e.hash[args[2]]; exists {
				intReply(w, 1)
				return
			}
		}
		intReply(w, 0)
	case "HLEN":
		if e == nil {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(e.hash)))
		}

	// lists
	case "LPUSH", "RPUSH":
		for _, v := range args[2:] {
			if cmd == "LPUSH" {
				e.list = append([]string{v}, e.list...)
			} else {
				e.list = append(e.list, v)
			}
		}
		s.afterTypedMutation(dbIdx, key, e)
		intReply(w, int64(len(e.list)))
	case "LPOP", "RPOP":
		count := -1
		if len(args) == 3 {
			n, err := strconv.Atoi(args[2])
			if err != nil || n < 0 {
				errReply(w, "value is out of range, must be positive")
				return
			}
			count = n
		}
		if e == nil || len(e.list) == 0 {
			if count >= 0 {
				io.WriteString(w, "*-1\r\n")
			} else {
				nilBulk(w)
			}
			return
		}
		pop := func() string {
			var v string
			if cmd == "LPOP" {
				v, e.list = e.list[0], e.list[1:]
			} else {
				v, e.list = e.list[len(e.list)-1], e.list[:len(e.list)-1]
			}
			return v
		}
		if count < 0 {
			v := pop()
			s.afterTypedMutation(dbIdx, key, e)
			bulk(w, v)
			return
		}
		if count > len(e.list) {
			count = len(e.list)
		}
		vals := make([]string, 0, count)
		for i := 0; i < count; i++ {
			vals = append(vals, pop())
		}
		s.afterTypedMutation(dbIdx, key, e)
		arrayHdr(w, len(vals))
		for _, v := range vals {
			bulk(w, v)
		}
	case "LRANGE":
		start, err1 := strconv.Atoi(args[2])
		stop, err2 := strconv.Atoi(args[3])
		if err1 != nil || err2 != nil {
			intErr(w)
			return
		}
		if e == nil {
			arrayHdr(w, 0)
			return
		}
		lo, hi := normRange(start, stop, len(e.list))
		if lo > hi {
			arrayHdr(w, 0)
			return
		}
		arrayHdr(w, hi-lo+1)
		for _, v := range e.list[lo : hi+1] {
			bulk(w, v)
		}
	case "LLEN":
		if e == nil {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(e.list)))
		}
	case "LINDEX":
		idx, err := strconv.Atoi(args[2])
		if err != nil {
			intErr(w)
			return
		}
		if e == nil {
			nilBulk(w)
			return
		}
		if idx < 0 {
			idx += len(e.list)
		}
		if idx < 0 || idx >= len(e.list) {
			nilBulk(w)
		} else {
			bulk(w, e.list[idx])
		}

	// sets
	case "SADD":
		added := int64(0)
		for _, m := range args[2:] {
			if !e.set[m] {
				e.set[m] = true
				added++
			}
		}
		s.afterTypedMutation(dbIdx, key, e)
		intReply(w, added)
	case "SREM":
		n := int64(0)
		if e != nil {
			for _, m := range args[2:] {
				if e.set[m] {
					delete(e.set, m)
					n++
				}
			}
			if n > 0 {
				s.afterTypedMutation(dbIdx, key, e)
			}
		}
		intReply(w, n)
	case "SMEMBERS":
		if e == nil {
			arrayHdr(w, 0)
			return
		}
		members := make([]string, 0, len(e.set))
		for m := range e.set {
			members = append(members, m)
		}
		sort.Strings(members)
		arrayHdr(w, len(members))
		for _, m := range members {
			bulk(w, m)
		}
	case "SISMEMBER":
		if e != nil && e.set[args[2]] {
			intReply(w, 1)
		} else {
			intReply(w, 0)
		}
	case "SCARD":
		if e == nil {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(e.set)))
		}

	// sorted sets
	case "ZADD":
		s.cmdZAdd(cn, w, e, args)
	case "ZRANGE":
		start, err1 := strconv.Atoi(args[2])
		stop, err2 := strconv.Atoi(args[3])
		if err1 != nil || err2 != nil {
			intErr(w)
			return
		}
		withScores := false
		for _, a := range args[4:] {
			if strings.EqualFold(a, "WITHSCORES") {
				withScores = true
			} else {
				syntaxErr(w)
				return
			}
		}
		if e == nil {
			arrayHdr(w, 0)
			return
		}
		members := sortedZMembers(e)
		lo, hi := normRange(start, stop, len(members))
		if lo > hi {
			arrayHdr(w, 0)
			return
		}
		slice := members[lo : hi+1]
		if withScores {
			arrayHdr(w, 2*len(slice))
		} else {
			arrayHdr(w, len(slice))
		}
		for _, m := range slice {
			bulk(w, m)
			if withScores {
				bulk(w, formatScore(e.zset[m]))
			}
		}
	case "ZSCORE":
		if e != nil {
			if sc, exists := e.zset[args[2]]; exists {
				bulk(w, formatScore(sc))
				return
			}
		}
		nilBulk(w)
	case "ZREM":
		n := int64(0)
		if e != nil {
			for _, m := range args[2:] {
				if _, exists := e.zset[m]; exists {
					delete(e.zset, m)
					n++
				}
			}
			if n > 0 {
				s.afterTypedMutation(dbIdx, key, e)
			}
		}
		intReply(w, n)
	case "ZCARD":
		if e == nil {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(e.zset)))
		}
	}
}

func normRange(start, stop, n int) (lo, hi int) {
	lo, hi = start, stop
	if lo < 0 {
		lo += n
	}
	if hi < 0 {
		hi += n
	}
	if lo < 0 {
		lo = 0
	}
	if hi >= n {
		hi = n - 1
	}
	return lo, hi
}

func sortedZMembers(e *entry) []string {
	members := make([]string, 0, len(e.zset))
	for m := range e.zset {
		members = append(members, m)
	}
	sort.Slice(members, func(i, j int) bool {
		if e.zset[members[i]] != e.zset[members[j]] {
			return e.zset[members[i]] < e.zset[members[j]]
		}
		return members[i] < members[j]
	})
	return members
}

func (s *server) cmdZAdd(cn *conn, w io.Writer, e *entry, args []string) {
	dbIdx, key := cn.db, args[1]
	i := 2
	nx, xx, ch := false, false, false
	for i < len(args) {
		switch strings.ToUpper(args[i]) {
		case "NX":
			nx = true
			i++
		case "XX":
			xx = true
			i++
		case "CH":
			ch = true
			i++
		default:
			goto pairs
		}
	}
pairs:
	if i >= len(args) || (len(args)-i)%2 != 0 {
		if e.empty() {
			delete(s.dbs[dbIdx].data, key)
		}
		syntaxErr(w)
		return
	}
	type pair struct {
		score  float64
		member string
	}
	var pairs []pair
	for ; i < len(args); i += 2 {
		sc, err := parseScore(args[i])
		if err != nil {
			if e.empty() {
				delete(s.dbs[dbIdx].data, key)
			}
			errReply(w, "value is not a valid float")
			return
		}
		pairs = append(pairs, pair{sc, args[i+1]})
	}
	added, changed := int64(0), int64(0)
	for _, p := range pairs {
		old, exists := e.zset[p.member]
		if exists && nx {
			continue
		}
		if !exists && xx {
			continue
		}
		e.zset[p.member] = p.score
		if !exists {
			added++
			changed++
		} else if old != p.score {
			changed++
		}
	}
	s.afterTypedMutation(dbIdx, key, e)
	if ch {
		intReply(w, changed)
	} else {
		intReply(w, added)
	}
}

// Do sends one command to a RESP server and returns the raw reply value:
// string for simple/bulk, int64, []any for arrays/maps, nil for nil bulk
// or nil array.
func Do(addr string, args ...string) (any, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(c, sb.String()); err != nil {
		return nil, err
	}
	return readReply(bufio.NewReader(c))
}

func readReply(r *bufio.Reader) (any, error) {
	line, err := readLine(r, 64<<10)
	if err != nil {
		return nil, err
	}
	if line == "" {
		return nil, fmt.Errorf("empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, fmt.Errorf("%s", line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < -1 {
			return nil, fmt.Errorf("bad bulk length")
		}
		if n == -1 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*', '%':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < -1 {
			return nil, err
		}
		if n == -1 {
			return nil, nil
		}
		if line[0] == '%' {
			n *= 2
		}
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := readReply(r)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case '_':
		return nil, nil
	case '#':
		return line[1:] == "t", nil
	case ',':
		return strconv.ParseFloat(line[1:], 64)
	default:
		return nil, fmt.Errorf("unknown reply type %q", line[0])
	}
}
