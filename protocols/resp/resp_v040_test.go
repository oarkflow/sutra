package resp

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pollUntil(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestXAutoClaim(t *testing.T) {
	c := dial(t, start(t))
	for _, id := range []string{"1-0", "2-0", "3-0", "4-0"} {
		c.must("XADD", "s", id, "f", "v"+id)
	}
	c.must("XGROUP", "CREATE", "s", "g", "0")
	c.must("XREADGROUP", "GROUP", "g", "c1", "COUNT", "4", "STREAMS", "s", ">")
	eq(t, c.must("XDEL", "s", "2-0"), int64(1))

	// COUNT caps scanned entries; deleted pending reported third.
	v := c.must("XAUTOCLAIM", "s", "g", "c2", "0", "0-0", "COUNT", "2").([]any)
	eq(t, v[0], "3-0")
	claimed := v[1].([]any)
	eq(t, len(claimed), 1)
	eq(t, claimed[0].([]any)[0], "1-0")
	eq(t, v[2], []any{"2-0"})

	// JUSTID form, scan wraps to 0-0.
	v = c.must("XAUTOCLAIM", "s", "g", "c2", "0", "3-0", "JUSTID").([]any)
	eq(t, v[0], "0-0")
	eq(t, v[1], []any{"3-0", "4-0"})
	eq(t, v[2], []any{})

	// Pending now all owned by c2; idle filter claims nothing.
	p := c.must("XPENDING", "s", "g").([]any)
	eq(t, p[0], int64(3))
	v = c.must("XAUTOCLAIM", "s", "g", "c3", "100000", "0-0", "JUSTID").([]any)
	eq(t, v[1], []any{})
	c.wantErr("NOGROUP", "XAUTOCLAIM", "s", "nope", "c2", "0", "0-0")
	c.wantErr("NOGROUP", "XAUTOCLAIM", "missing", "g", "c2", "0", "0-0")

	// XCLAIM + FORCE.
	eq(t, c.must("XCLAIM", "s", "g", "c3", "0", "1-0", "JUSTID"), []any{"1-0"})
	c.must("XADD", "s", "5-0", "f", "v5")
	eq(t, c.must("XCLAIM", "s", "g", "c3", "0", "5-0", "JUSTID"), []any{})
	eq(t, c.must("XCLAIM", "s", "g", "c3", "0", "5-0", "FORCE", "JUSTID",
		"RETRYCOUNT", "7"), []any{"5-0"})
	ext := c.must("XPENDING", "s", "g", "-", "+", "10", "c3").([]any)
	eq(t, len(ext), 2)
	// Bare XCLAIM (no options) returns full entries.
	v2 := c.must("XCLAIM", "s", "g", "c2", "0", "5-0").([]any)
	eq(t, len(v2), 1)
	eq(t, v2[0].([]any)[0], "5-0")
}

func TestACLSelectorsAndChannels(t *testing.T) {
	addr := startOpts(t, Options{Password: "rootpw"})
	root := dial(t, addr)
	root.must("AUTH", "rootpw")
	root.must("SET", "cache:1", "cv")
	root.must("SET", "user:1", "uv")
	eq(t, root.must("ACL", "SETUSER", "sel", "on", ">pw", "+ping",
		"(~cache:* +get +subscribe +publish &news:*)",
		"(~user:* +set)"), "OK")
	list := fmt.Sprint(root.must("ACL", "LIST"))
	if !strings.Contains(list, "(~cache:* &news:* +get +publish +subscribe)") {
		t.Fatalf("ACL LIST missing selector: %s", list)
	}

	sel := dial(t, addr)
	sel.must("AUTH", "sel", "pw")
	eq(t, sel.must("GET", "cache:1"), "cv") // selector 1
	sel.wantErr("NOPERM", "GET", "user:1")  // no selector allows get+user:*
	eq(t, sel.must("SET", "user:1", "uv2"), "OK")
	sel.wantErr("NOPERM", "SET", "cache:1", "x")
	eq(t, sel.must("PING"), "PONG") // root selector +ping, no keys/channels

	pub := dial(t, addr)
	pub.must("AUTH", "sel", "pw")
	eq(t, pub.must("PUBLISH", "news:alert", "hi"), int64(0))
	pub.wantErr("channels", "PUBLISH", "sports:alert", "hi")

	sub := dial(t, addr)
	sub.must("AUTH", "sel", "pw")
	eq(t, sub.must("SUBSCRIBE", "news:alert"),
		[]any{"subscribe", "news:alert", int64(1)})
	sub.wantErr("NOPERM", "SUBSCRIBE", "sports:alert")
	sub.must("UNSUBSCRIBE", "news:alert")

	// Root-selector channel patterns.
	root.must("ACL", "SETUSER", "chan", "on", ">pw2", "+subscribe", "+publish", "&alerts:*")
	chanConn := dial(t, addr)
	chanConn.must("AUTH", "chan", "pw2")
	eq(t, chanConn.must("PUBLISH", "alerts:hi", "x"), int64(0))
	chanConn.wantErr("channels", "PUBLISH", "news:hi", "x")

	// clearselectors removes selector grants.
	root.must("ACL", "SETUSER", "sel", "clearselectors")
	sel2 := dial(t, addr)
	sel2.must("AUTH", "sel", "pw")
	sel2.wantErr("NOPERM", "GET", "cache:1")

	// Selector via Options.Users rules.
	addr2 := startOpts(t, Options{Users: map[string]ACLUser{
		"opt": {Password: "pw", Rules: []string{"on", "(~cache:* +get)"}},
	}})
	opt := dial(t, addr2)
	opt.must("AUTH", "opt", "pw")
	eq(t, opt.must("GET", "cache:9"), nil)
	opt.wantErr("NOPERM", "GET", "user:9")
}

func TestLuaFuller(t *testing.T) {
	c := dial(t, start(t))
	cases := []struct {
		script string
		want   any
	}{
		{`local function counter() local n = 0 return function() n = n + 1 return n end end
		  local c = counter() c() c() return c()`, int64(3)},
		{`local function fib(n) if n < 2 then return n end return fib(n-1) + fib(n-2) end
		  return fib(15)`, int64(610)},
		{`local mt = {__add = function(a, b) return a.v + b.v end, __index = {kind = 'vec'}}
		  local a = setmetatable({v = 3}, mt) local b = setmetatable({v = 4}, mt)
		  return {a + b, a.kind}`, []any{int64(7), "vec"}},
		{`local t = setmetatable({}, {__index = function(t, k) return 'missing:' .. k end,
		  __newindex = function(t, k, v) rawset(t, k, v * 2) end})
		  t.x = 21 return {t.x, t.y}`, []any{int64(42), "missing:y"}},
		{`local t = setmetatable({1, 2}, {__len = function() return 99 end,
		  __tostring = function() return 'mytable' end,
		  __call = function(self, n) return n * 2 end})
		  return {#t, tostring(t), t(21)}`, []any{int64(99), "mytable", int64(42)}},
		{`return {string.upper('abc'), string.sub('hello', 2, -2),
		  string.format('%s=%03d %.1f', 'x', 7, 2.25), string.rep('ab', 3, '-'),
		  string.reverse('abc')}`,
			[]any{"ABC", "ell", "x=007 2.2", "ab-ab-ab", "cba"}},
		{`local y, m, d = string.match('2026-12-26', '(%d+)-(%d+)-(%d+)')
		  return y .. m .. d`, "20261226"},
		{`local s, n = string.gsub('a1 b2 c3', '%d', '#') return {s, n}`,
			[]any{"a# b# c#", int64(3)}},
		{`local out = {} for w in string.gmatch('one two three', '%a+') do
		  table.insert(out, w) end return table.concat(out, ',')`, "one,two,three"},
		{`return ('hello'):upper() .. string.char(33)`, "HELLO!"},
		{`local t = {3, 1, 2} table.sort(t) table.insert(t, 1, 0)
		  return {table.concat(t, '-'), table.remove(t)}`, []any{"0-1-2-3", int64(3)}},
		{`local t = {'b', 'a', 'c'} table.sort(t, function(a, b) return a > b end)
		  return table.concat(t)`, "cba"},
		{`return math.floor(3.7) + math.max(1, 9, 4) + math.abs(-2)`, int64(14)},
		{`local sum = 0 for i = 1, 10 do sum = sum + i end return sum`, int64(55)},
		{`local sum = 0 for i, v in ipairs({10, 20, 30}) do sum = sum + v end return sum`,
			int64(60)},
		{`local sum = 0 for k, v in pairs({a = 1, b = 2, c = 3}) do sum = sum + v end
		  return sum`, int64(6)},
		{`local a, b = 1, 2 a, b = b, a return {a, b}`, []any{int64(2), int64(1)}},
		{`local function f(...) return select('#', ...) end return f(1, 2, 3)`, int64(3)},
		{`local function f(...) local t = {...} return t[2] end return f('a', 'b')`, "b"},
		{`local ok, err = pcall(function() error('boom') end) return {ok, err}`,
			[]any{nil, "boom"}},
		{`local ok, v = pcall(function() return 42 end) return v`, int64(42)},
		{`local t = cjson.decode('{"a":1,"b":[2,3]}') return t.a + t.b[2]`, int64(4)},
		{`return cjson.encode({1, 2, 3})`, "[1,2,3]"},
		{`local t = {v = 10} function t:add(n) return self.v + n end return t:add(5)`,
			int64(15)},
		{`local i = 0 while true do i = i + 1 if i >= 5 then break end end return i`,
			int64(5)},
		{`local i = 0 repeat i = i + 1 until i >= 3 return i`, int64(3)},
		{`return 2 ^ 10`, int64(1024)},
		{`local t = {} t.x = 1 t[2] = 'two' return {t.x, t[2], type(t), type(print)}`,
			[]any{int64(1), "two", "table", "function"}},
		{`return redis.status_reply('QUEUED')`, "QUEUED"},
	}
	for _, tc := range cases {
		got := c.must("EVAL", tc.script, "0")
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Fatalf("EVAL %q: got %#v want %#v", tc.script, got, tc.want)
		}
	}
	// FUNCTION LOAD with local helper captured by the registered function.
	lib := "#!lua name=helpers\n" +
		"local function double(n) return n * 2 end\n" +
		"redis.register_function('quad', function(keys, args) return double(double(tonumber(args[1]))) end)"
	eq(t, c.must("FUNCTION", "LOAD", lib), "helpers")
	eq(t, c.must("FCALL", "quad", "0", "5"), int64(20))
}

func startNode(t *testing.T, opts Options) (string, net.Listener) {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), ln
}

func keyInRange(lo, hi int, prefix string) string {
	for i := 0; ; i++ {
		k := fmt.Sprintf("%s%d", prefix, i)
		if s := keySlot(k); s >= lo && s <= hi {
			return k
		}
	}
}

func TestClusterRegistryAskFailover(t *testing.T) {
	reg := NewClusterRegistry()
	addr1, _ := startNode(t, Options{ClusterRegistry: reg, ClusterID: "node1",
		ClusterSlots: []SlotRange{{0, 8191}}})
	addr2, _ := startNode(t, Options{ClusterRegistry: reg, ClusterID: "node2",
		ClusterSlots: []SlotRange{{8192, 16383}}})
	c1 := dial(t, addr1)
	c2 := dial(t, addr2)
	k1 := keyInRange(0, 8191, "alpha")
	k2 := keyInRange(8192, 16383, "beta")
	slot2 := keySlot(k2)

	eq(t, c1.must("SET", k1, "v1"), "OK")
	c2.wantErr("MOVED "+strconv.Itoa(keySlot(k1))+" "+addr1, "SET", k1, "x")
	nodes := c2.must("CLUSTER", "NODES").(string)
	if !strings.Contains(nodes, "node1") || !strings.Contains(nodes, "myself,master") {
		t.Fatalf("CLUSTER NODES: %s", nodes)
	}
	eq(t, len(c1.must("CLUSTER", "SLOTS").([]any)), 2)
	info := c1.must("CLUSTER", "INFO").(string)
	if !strings.Contains(info, "cluster_known_nodes:2") ||
		!strings.Contains(info, "cluster_state:ok") {
		t.Fatalf("CLUSTER INFO: %s", info)
	}

	// Migration: ASK for missing key, ASKING serves on importing node.
	eq(t, c2.must("CLUSTER", "SETSLOT", strconv.Itoa(slot2), "MIGRATING", "node1"), "OK")
	eq(t, c1.must("CLUSTER", "SETSLOT", strconv.Itoa(slot2), "IMPORTING", "node2"), "OK")
	c2.wantErr("ASK "+strconv.Itoa(slot2)+" "+addr1, "SET", k2, "v2")
	c1.wantErr("MOVED", "SET", k2, "v2") // no ASKING yet
	eq(t, c1.must("ASKING"), "OK")
	eq(t, c1.must("SET", k2, "v2"), "OK")
	c1.wantErr("MOVED", "GET", k2) // ASKING is one-shot
	eq(t, c1.must("ASKING"), "OK")
	eq(t, c1.must("GET", k2), "v2")
	// Gossip: node1 sees node2's migrating annotation.
	nodes = c1.must("CLUSTER", "NODES").(string)
	if !strings.Contains(nodes, fmt.Sprintf("[%d->-node1]", slot2)) ||
		!strings.Contains(nodes, fmt.Sprintf("[%d-<-node2]", slot2)) {
		t.Fatalf("gossip view missing migration: %s", nodes)
	}
	// Complete the move.
	eq(t, c2.must("CLUSTER", "SETSLOT", strconv.Itoa(slot2), "NODE", "node1"), "OK")
	eq(t, c1.must("GET", k2), "v2")
	c2.wantErr("MOVED", "GET", k2)

	// Replica + manual failover.
	addr3, _ := startNode(t, Options{ClusterRegistry: reg, ClusterID: "node3",
		ClusterMasterID: "node1"})
	c3 := dial(t, addr3)
	c1.must("SET", k1, "v1b")
	eq(t, c1.must("WAIT", "1", "3000"), int64(1))
	eq(t, c3.must("CLUSTER", "FAILOVER"), "OK")
	pollUntil(t, "promoted replica serves k1", func() bool {
		v, err := c3.cmd("GET", k1)
		return err == nil && v == "v1b"
	})
	c1.wantErr("MOVED", "GET", k1)
	nodes = c3.must("CLUSTER", "NODES").(string)
	if !strings.Contains(nodes, "node3") || !strings.Contains(nodes, "myself,master") ||
		!strings.Contains(nodes, "slave") {
		t.Fatalf("post-failover NODES: %s", nodes)
	}
}

func TestPersistenceRDB(t *testing.T) {
	dir := t.TempDir()
	rdb := filepath.Join(dir, "dump.rdb")
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{RDBPath: rdb})
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, ln.Addr().String())
	c.must("SET", "s", "sv", "EX", "3600")
	c.must("HSET", "h", "f1", "v1", "f2", "v2")
	c.must("RPUSH", "l", "a", "b")
	c.must("SADD", "set", "m1", "m2")
	c.must("ZADD", "z", "1.5", "zm")
	c.must("SELECT", "2")
	c.must("SET", "db2key", "db2val")
	c.must("SELECT", "0")
	c.must("XADD", "st", "1-0", "f", "v")
	c.must("XGROUP", "CREATE", "st", "g", "0")
	c.must("XREADGROUP", "GROUP", "g", "alice", "STREAMS", "st", ">")
	if c.must("LASTSAVE").(int64) <= 0 {
		t.Fatal("LASTSAVE")
	}
	eq(t, c.must("BGSAVE"), "Background saving started")
	pollUntil(t, "bgsave done", func() bool {
		return strings.Contains(c.must("INFO", "persistence").(string),
			"rdb_bgsave_in_progress:0")
	})
	eq(t, c.must("SAVE"), "OK")
	c.c.Close()
	ln.Close()

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{RDBPath: rdb})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	c2 := dial(t, ln2.Addr().String())
	eq(t, c2.must("GET", "s"), "sv")
	if ttl := c2.must("TTL", "s").(int64); ttl <= 0 || ttl > 3600 {
		t.Fatalf("TTL after load: %d", ttl)
	}
	eq(t, c2.must("HGET", "h", "f2"), "v2")
	eq(t, c2.must("LRANGE", "l", "0", "-1"), []any{"a", "b"})
	eq(t, c2.must("SCARD", "set"), int64(2))
	eq(t, c2.must("ZSCORE", "z", "zm"), "1.5")
	p := c2.must("XPENDING", "st", "g").([]any)
	eq(t, p[0], int64(1))
	c2.must("SELECT", "2")
	eq(t, c2.must("GET", "db2key"), "db2val")
}

func TestBGRewriteAOF(t *testing.T) {
	// No AOF configured -> error.
	c0 := dial(t, start(t))
	c0.wantErr("append only file disabled", "BGREWRITEAOF")

	dir := t.TempDir()
	aof := filepath.Join(dir, "appendonly.aof")
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{AOFPath: aof})
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, ln.Addr().String())
	for i := 0; i < 200; i++ {
		c.must("SET", "k", strconv.Itoa(i))
		c.must("INCR", "counter")
	}
	c.must("HSET", "h", "f", "v")
	c.must("XADD", "st", "1-0", "f", "v")
	c.must("XGROUP", "CREATE", "st", "g", "0")
	c.must("XREADGROUP", "GROUP", "g", "alice", "STREAMS", "st", ">")
	lib := "#!lua name=lib1\nredis.register_function('getk', function(keys, args) return redis.call('GET', keys[1]) end)"
	c.must("FUNCTION", "LOAD", lib)
	before, err := os.Stat(aof)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, c.must("BGREWRITEAOF"), "Background append only file rewriting started")
	pollUntil(t, "aof rewrite done", func() bool {
		return strings.Contains(c.must("INFO", "persistence").(string),
			"aof_rewrite_in_progress:0")
	})
	// Write after rewrite must survive via tail/append path.
	c.must("SET", "after", "rewrite")
	after, err := os.Stat(aof)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() >= before.Size() {
		t.Fatalf("rewrite did not shrink AOF: before=%d after=%d", before.Size(), after.Size())
	}
	c.c.Close()
	ln.Close()

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{AOFPath: aof})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	c2 := dial(t, ln2.Addr().String())
	eq(t, c2.must("GET", "k"), "199")
	eq(t, c2.must("GET", "counter"), "200")
	eq(t, c2.must("GET", "after"), "rewrite")
	p := c2.must("XPENDING", "st", "g").([]any)
	eq(t, p[0], int64(1))
	eq(t, c2.must("FCALL", "getk", "1", "k"), "199")
}

func TestReplicationPSync(t *testing.T) {
	primaryAddr, _ := startNode(t, Options{})
	primary := dial(t, primaryAddr)
	primary.must("SET", "a", "1")
	primary.must("HSET", "h", "f", "v")

	// Raw PSYNC full-sync framing.
	raw := dial(t, primaryAddr)
	fmt.Fprintf(raw.c, "*3\r\n$5\r\nPSYNC\r\n$1\r\n?\r\n$2\r\n-1\r\n")
	line, err := readLine(raw.r, 64<<10)
	if err != nil || !strings.HasPrefix(line, "+FULLRESYNC ") {
		t.Fatalf("PSYNC reply %q err %v", line, err)
	}
	hdr, err := readLine(raw.r, 64<<10)
	if err != nil || !strings.HasPrefix(hdr, "$") {
		t.Fatalf("snapshot header %q err %v", hdr, err)
	}
	n, _ := strconv.Atoi(hdr[1:])
	payload := make([]byte, n)
	if _, err := io.ReadFull(raw.r, payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(payload), snapshotMagic) {
		t.Fatalf("snapshot magic %q", payload[:10])
	}
	raw.c.Close()

	replicaAddr, _ := startNode(t, Options{ReplicaOf: primaryAddr})
	replica := dial(t, replicaAddr)
	pollUntil(t, "replica full sync", func() bool {
		v, err := replica.cmd("GET", "a")
		return err == nil && v == "1"
	})
	eq(t, replica.must("HGET", "h", "f"), "v")
	replica.wantErr("READONLY", "SET", "x", "y")

	primary.must("SET", "b", "2")
	eq(t, primary.must("WAIT", "1", "3000"), int64(1))
	pollUntil(t, "replica incremental", func() bool {
		v, err := replica.cmd("GET", "b")
		return err == nil && v == "2"
	})
	info := primary.must("INFO", "replication").(string)
	if !strings.Contains(info, "role:master") ||
		!strings.Contains(info, "connected_slaves:1") ||
		!strings.Contains(info, "slave0:") {
		t.Fatalf("primary INFO replication: %s", info)
	}
	rinfo := replica.must("INFO", "replication").(string)
	if !strings.Contains(rinfo, "role:slave") ||
		!strings.Contains(rinfo, "master_link_status:up") {
		t.Fatalf("replica INFO replication: %s", rinfo)
	}
	role := replica.must("ROLE").([]any)
	eq(t, role[0], "slave")

	// Promote, write locally, then re-attach (partial resync path).
	host, port := splitAddr(primaryAddr)
	eq(t, replica.must("REPLICAOF", "NO", "ONE"), "OK")
	eq(t, replica.must("SET", "local", "yes"), "OK")
	eq(t, replica.must("REPLICAOF", host, strconv.Itoa(port)), "OK")
	primary.must("SET", "d", "4")
	pollUntil(t, "replica re-attach sync", func() bool {
		v, err := replica.cmd("GET", "d")
		return err == nil && v == "4"
	})
}
