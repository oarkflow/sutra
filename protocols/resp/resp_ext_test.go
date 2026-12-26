package resp

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startOpts(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestStreams(t *testing.T) {
	c := dial(t, start(t))
	eq(t, c.must("XADD", "s", "1000-0", "f1", "v1"), "1000-0")
	eq(t, c.must("XADD", "s", "1000-1", "f2", "v2"), "1000-1")
	id := c.must("XADD", "s", "*", "f3", "v3").(string)
	if !strings.Contains(id, "-") {
		t.Fatalf("auto id %q", id)
	}
	eq(t, c.must("XLEN", "s"), int64(3))
	eq(t, c.must("TYPE", "s"), "stream")
	c.wantErr("equal or smaller", "XADD", "s", "1000-1", "f", "v")
	c.wantErr("WRONGTYPE", "GET", "s")

	v := c.must("XRANGE", "s", "-", "+", "COUNT", "2").([]any)
	eq(t, len(v), 2)
	eq(t, v[0], []any{"1000-0", []any{"f1", "v1"}})
	v = c.must("XRANGE", "s", "(1000-0", "1000-1").([]any)
	eq(t, len(v), 1)
	v = c.must("XREVRANGE", "s", "+", "-", "COUNT", "1").([]any)
	eq(t, len(v), 1)

	// XREAD from an ID, $ (nothing new), BLOCK timeout -> nil.
	v = c.must("XREAD", "STREAMS", "s", "1000-0").([]any)
	eq(t, v[0].([]any)[0], "s")
	eq(t, len(v[0].([]any)[1].([]any)), 2)
	eq(t, c.must("XREAD", "STREAMS", "s", "$"), nil)
	start := time.Now()
	eq(t, c.must("XREAD", "BLOCK", "150", "STREAMS", "s", "$"), nil)
	if time.Since(start) < 120*time.Millisecond {
		t.Fatal("BLOCK returned too early")
	}

	// BLOCK wakes on XADD from another connection.
	c2 := dial(t, c.c.RemoteAddr().String())
	added := make(chan struct{})
	go func() {
		defer close(added)
		time.Sleep(80 * time.Millisecond)
		c2.must("XADD", "s", "*", "f4", "v4")
	}()
	v = c.must("XREAD", "BLOCK", "3000", "STREAMS", "s", "$").([]any)
	<-added // goroutine must finish before cleanup closes c2
	entries := v[0].([]any)[1].([]any)
	eq(t, len(entries), 1)
	eq(t, entries[0].([]any)[1], []any{"f4", "v4"})

	// MAXLEN trim + XDEL.
	c.must("XADD", "s", "MAXLEN", "=", "2", "*", "f5", "v5")
	eq(t, c.must("XLEN", "s"), int64(2))
	last := c.must("XRANGE", "s", "-", "+").([]any)
	eq(t, c.must("XDEL", "s", last[0].([]any)[0].(string)), int64(1))
	eq(t, c.must("XLEN", "s"), int64(1))
}

func TestStreamGroups(t *testing.T) {
	c := dial(t, start(t))
	c.wantErr("requires the key to exist", "XGROUP", "CREATE", "gs", "g1", "0")
	eq(t, c.must("XGROUP", "CREATE", "gs", "g1", "0", "MKSTREAM"), "OK")
	c.wantErr("BUSYGROUP", "XGROUP", "CREATE", "gs", "g1", "0")
	c.must("XADD", "gs", "1-0", "a", "1")
	c.must("XADD", "gs", "2-0", "a", "2")
	c.must("XADD", "gs", "3-0", "a", "3")

	v := c.must("XREADGROUP", "GROUP", "g1", "alice", "COUNT", "2",
		"STREAMS", "gs", ">").([]any)
	eq(t, len(v[0].([]any)[1].([]any)), 2)

	// Pending summary + extended.
	p := c.must("XPENDING", "gs", "g1").([]any)
	eq(t, p[0], int64(2))
	eq(t, p[1], "1-0")
	eq(t, p[2], "2-0")
	eq(t, p[3], []any{[]any{"alice", "2"}})
	px := c.must("XPENDING", "gs", "g1", "-", "+", "10").([]any)
	eq(t, len(px), 2)
	eq(t, px[0].([]any)[1], "alice")
	eq(t, px[0].([]any)[3], int64(1))

	// History read for alice; bob gets the next new entry.
	h := c.must("XREADGROUP", "GROUP", "g1", "alice", "STREAMS", "gs", "0").([]any)
	eq(t, len(h[0].([]any)[1].([]any)), 2)
	v = c.must("XREADGROUP", "GROUP", "g1", "bob", "STREAMS", "gs", ">").([]any)
	eq(t, len(v[0].([]any)[1].([]any)), 1)

	eq(t, c.must("XACK", "gs", "g1", "1-0", "2-0", "9-9"), int64(2))
	p = c.must("XPENDING", "gs", "g1").([]any)
	eq(t, p[0], int64(1))
	c.wantErr("NOGROUP", "XREADGROUP", "GROUP", "nope", "x", "STREAMS", "gs", ">")
	c.wantErr("NOGROUP", "XPENDING", "gs", "nope")

	// NOACK delivery leaves no pending.
	c.must("XADD", "gs", "4-0", "a", "4")
	c.must("XREADGROUP", "GROUP", "g1", "alice", "NOACK", "STREAMS", "gs", ">")
	p = c.must("XPENDING", "gs", "g1").([]any)
	eq(t, p[0], int64(1))

	// BLOCK with nothing new times out to nil.
	eq(t, c.must("XREADGROUP", "GROUP", "g1", "alice", "BLOCK", "120",
		"STREAMS", "gs", ">"), nil)

	info := c.must("XINFO", "STREAM", "gs").([]any)
	eq(t, info[1], int64(4))
	groups := c.must("XINFO", "GROUPS", "gs").([]any)
	eq(t, len(groups), 1)
	eq(t, c.must("XGROUP", "DESTROY", "gs", "g1"), int64(1))
}

func TestACLUsers(t *testing.T) {
	addr := startOpts(t, Options{Users: map[string]ACLUser{
		"alice": {Password: "pw1", Rules: []string{"on", "+@read", "~user:*"}},
	}})
	admin := dial(t, addr)
	// Default user disabled when named users are configured.
	admin.wantErr("NOAUTH", "PING")
	admin.wantErr("WRONGPASS", "AUTH", "default", "x")
	admin.wantErr("WRONGPASS", "AUTH", "alice", "wrong")
	eq(t, admin.must("AUTH", "alice", "pw1"), "OK")
	eq(t, admin.must("ACL", "WHOAMI"), "alice")
	// alice is read-only on user:* keys.
	admin.wantErr("NOPERM", "SET", "user:1", "v")
	admin.wantErr("NOPERM", "GET", "order:1")
	eq(t, admin.must("GET", "user:1"), nil)
	admin.wantErr("NOPERM", "ACL", "LIST")

	// Runtime SETUSER needs an admin; use a fresh server with password.
	addr2 := startOpts(t, Options{Password: "rootpw"})
	root := dial(t, addr2)
	root.must("AUTH", "rootpw")
	eq(t, root.must("SET", "user:1", "hello"), "OK")
	eq(t, root.must("ACL", "SETUSER", "bob", "on", ">pw2", "~user:*",
		"+get", "+ping", "+acl|whoami"), "OK")
	root.wantErr("unknown", "ACL", "SETUSER", "bad", "+nosuchcmd")
	list := root.must("ACL", "LIST").([]any)
	if len(list) != 2 {
		t.Fatalf("ACL LIST %v", list)
	}
	users := root.must("ACL", "USERS").([]any)
	eq(t, len(users), 2)
	cats := root.must("ACL", "CAT", "read").([]any)
	found := false
	for _, x := range cats {
		if x == "get" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ACL CAT read %v", cats)
	}

	bob := dial(t, addr2)
	bob.must("AUTH", "bob", "pw2")
	eq(t, bob.must("ACL", "WHOAMI"), "bob")
	eq(t, bob.must("GET", "user:1"), "hello")
	bob.wantErr("NOPERM", "SET", "user:1", "x")
	bob.wantErr("NOPERM", "GET", "secret:1")
	// -cmd revocation and DELUSER.
	root.must("ACL", "SETUSER", "bob", "-get")
	bob.wantErr("NOPERM", "GET", "user:1")
	eq(t, root.must("ACL", "DELUSER", "bob"), int64(1))
	bob2 := dial(t, addr2)
	bob2.wantErr("WRONGPASS", "AUTH", "bob", "pw2")
}

func TestScripting(t *testing.T) {
	addr := startOpts(t, Options{Functions: map[string]Function{
		"go_add": func(keys, args []string) (any, error) {
			return int64(len(keys) + len(args)), nil
		},
	}})
	c := dial(t, addr)
	c.must("SET", "k", "hello")
	eq(t, c.must("EVAL", "return redis.call('GET', KEYS[1])", "1", "k"), "hello")
	eq(t, c.must("EVAL",
		"local v = redis.call('GET', KEYS[1]); return v .. '-' .. ARGV[1]",
		"1", "k", "x"), "hello-x")
	eq(t, c.must("EVAL", "return 1 + 2 * 3", "0"), int64(7))
	eq(t, c.must("EVAL",
		"if tonumber(ARGV[1]) > 5 then return 'big' else return 'small' end",
		"0", "9"), "big")
	eq(t, c.must("EVAL", "return {KEYS[1], ARGV[1], 42}", "1", "k", "a"),
		[]any{"k", "a", int64(42)})
	eq(t, c.must("EVAL", "return redis.call('GET', 'missing')", "0"), nil)
	c.must("EVAL", "redis.call('SET', KEYS[1], ARGV[1]); return 1", "1", "k2", "v2")
	eq(t, c.must("GET", "k2"), "v2")
	c.wantErr("not allowed from read-only",
		"EVAL_RO", "return redis.call('SET', 'x', 'y')", "0")
	c.wantErr("Error", "EVAL", "return redis.call('NOSUCH')", "0")
	// pcall captures errors.
	v := c.must("EVAL", "local r = redis.pcall('NOSUCH'); return r.err ~= nil", "0")
	eq(t, v, int64(1))

	sha := c.must("SCRIPT", "LOAD", "return ARGV[1]").(string)
	eq(t, len(sha), 40)
	eq(t, c.must("SCRIPT", "EXISTS", sha, "deadbeef"), []any{int64(1), int64(0)})
	eq(t, c.must("EVALSHA", sha, "0", "hi"), "hi")
	c.wantErr("NOSCRIPT", "EVALSHA", "deadbeef", "0")

	// Go-registered function.
	eq(t, c.must("FCALL", "go_add", "1", "k", "a", "b"), int64(3))
	// FUNCTION LOAD + FCALL.
	lib := "#!lua name=mylib\nredis.register_function('myget', function(keys, args) return redis.call('GET', keys[1]) end)"
	eq(t, c.must("FUNCTION", "LOAD", lib), "mylib")
	c.wantErr("already exists", "FUNCTION", "LOAD", lib)
	eq(t, c.must("FCALL", "myget", "1", "k"), "hello")
	eq(t, c.must("FUNCTION", "LOAD", "REPLACE", lib), "mylib")
	list := c.must("FUNCTION", "LIST").([]any)
	eq(t, len(list), 2)
	eq(t, c.must("FUNCTION", "DELETE", "myget"), "OK")
	c.wantErr("not found", "FCALL", "myget", "0")
}

func TestClusterSubset(t *testing.T) {
	c := dial(t, start(t))
	eq(t, c.must("CLUSTER", "KEYSLOT", "foo"), int64(12182)) // known vector
	a := c.must("CLUSTER", "KEYSLOT", "{user1000}.followers")
	b := c.must("CLUSTER", "KEYSLOT", "{user1000}.following")
	eq(t, a, b)
	slots := c.must("CLUSTER", "SLOTS").([]any)
	eq(t, len(slots), 1)
	eq(t, slots[0].([]any)[0], int64(0))
	eq(t, slots[0].([]any)[1], int64(16383))
	if !strings.Contains(c.must("CLUSTER", "INFO").(string), "cluster_state:ok") {
		t.Fatal("cluster info")
	}
	if !strings.Contains(c.must("CLUSTER", "NODES").(string), "myself,master") {
		t.Fatal("cluster nodes")
	}

	// Restricted ranges: foo (12182) not served -> MOVED; a served key works.
	addr := startOpts(t, Options{
		ClusterSlots: []SlotRange{{0, 1000}},
		ClusterAddr:  "127.0.0.1:7000",
	})
	cc := dial(t, addr)
	cc.wantErr("MOVED 12182 127.0.0.1:7000", "SET", "foo", "v")
	served := ""
	for i := 0; ; i++ {
		k := "key" + strings.Repeat("x", i)
		if keySlot(k) <= 1000 {
			served = k
			break
		}
	}
	eq(t, cc.must("SET", served, "v"), "OK")
	// CROSSSLOT: served key + foo in one DEL.
	cc.wantErr("CROSSSLOT", "DEL", served, "foo")
	// Same-tag keys share a slot.
	eq(t, cc.must("CLUSTER", "KEYSLOT", "{t}.a"),
		cc.must("CLUSTER", "KEYSLOT", "{t}.b"))
	info := cc.must("CLUSTER", "INFO").(string)
	if !strings.Contains(info, "cluster_slots_assigned:1001") {
		t.Fatalf("info %q", info)
	}
}

func TestAOFPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appendonly.aof")
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{AOFPath: path})
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, ln.Addr().String())
	c.must("SET", "k", "v1")
	c.must("HSET", "h", "f", "hv")
	c.must("XGROUP", "CREATE", "st", "g", "0", "MKSTREAM")
	c.must("XADD", "st", "1-0", "a", "1")
	c.must("XREADGROUP", "GROUP", "g", "alice", "STREAMS", "st", ">")
	c.must("SELECT", "3")
	c.must("SET", "k3", "v3")
	c.must("EVAL", "redis.call('SET', 'scripted', 'yes'); return 1", "0")
	c.c.Close()
	ln.Close()

	ln2, err := ServeWithOptions("127.0.0.1:0", nil, Options{AOFPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	c2 := dial(t, ln2.Addr().String())
	eq(t, c2.must("GET", "k"), "v1")
	eq(t, c2.must("HGET", "h", "f"), "hv")
	eq(t, c2.must("XLEN", "st"), int64(1))
	p := c2.must("XPENDING", "st", "g").([]any)
	eq(t, p[0], int64(1))
	eq(t, c2.must("GET", "scripted"), nil) // EVAL was in DB 3
	c2.must("SELECT", "3")
	eq(t, c2.must("GET", "k3"), "v3")
	eq(t, c2.must("GET", "scripted"), "yes")
	// Failed commands are not logged (would not break replay anyway),
	// and new writes keep appending after replay.
	c2.must("SET", "after", "restart")
}

func TestScanSnapshot(t *testing.T) {
	c := dial(t, start(t))
	for i := 0; i < 10; i++ {
		c.must("SET", "snap:"+string(rune('a'+i)), "v")
	}
	v := c.must("SCAN", "0", "MATCH", "snap:*", "COUNT", "3").([]any)
	cursor := v[0].(string)
	if cursor == "0" {
		t.Fatal("expected continuation cursor")
	}
	seen := map[string]bool{}
	for _, k := range v[1].([]any) {
		seen[k.(string)] = true
	}
	// Mutate mid-scan: snapshot must not change.
	c.must("SET", "snap:new", "v")
	c.must("DEL", "snap:j")
	for cursor != "0" {
		v = c.must("SCAN", cursor, "COUNT", "3").([]any)
		cursor = v[0].(string)
		for _, k := range v[1].([]any) {
			if seen[k.(string)] {
				t.Fatalf("duplicate %s", k)
			}
			seen[k.(string)] = true
		}
	}
	eq(t, len(seen), 10)
	if seen["snap:new"] || !seen["snap:j"] {
		t.Fatalf("snapshot semantics violated: %v", seen)
	}
	c.wantErr("invalid cursor", "SCAN", "999999999999")
}
