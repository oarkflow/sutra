package resp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

type rawConn struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dial(t *testing.T, addr string) *rawConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return &rawConn{t: t, c: c, r: bufio.NewReader(c)}
}

// cmd sends an array command and returns the parsed reply (error replies
// come back as error).
func (rc *rawConn) cmd(args ...string) (any, error) {
	rc.t.Helper()
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(rc.c, sb.String()); err != nil {
		rc.t.Fatal(err)
	}
	return readReply(rc.r)
}

func (rc *rawConn) must(args ...string) any {
	rc.t.Helper()
	v, err := rc.cmd(args...)
	if err != nil {
		rc.t.Fatalf("%v: %v", args, err)
	}
	return v
}

func (rc *rawConn) wantErr(substr string, args ...string) {
	rc.t.Helper()
	_, err := rc.cmd(args...)
	if err == nil || !strings.Contains(err.Error(), substr) {
		rc.t.Fatalf("%v: err=%v, want containing %q", args, err, substr)
	}
}

func eq(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestPubSub(t *testing.T) {
	addr := start(t)
	sub := dial(t, addr)
	pub := dial(t, addr)

	eq(t, sub.must("SUBSCRIBE", "news"), []any{"subscribe", "news", int64(1)})
	eq(t, sub.must("PSUBSCRIBE", "n*"), []any{"psubscribe", "n*", int64(2)})
	// Subscribed mode restricts commands.
	sub.wantErr("only (P)SUBSCRIBE", "GET", "k")
	eq(t, sub.must("PING", "hi"), []any{"pong", "hi"})

	eq(t, pub.must("PUBLISH", "news", "hello"), int64(2))
	// message and pmessage frames (order between them unspecified).
	frames := map[string]bool{}
	for i := 0; i < 2; i++ {
		v, err := readReply(sub.r)
		if err != nil {
			t.Fatal(err)
		}
		frames[fmt.Sprint(v)] = true
	}
	if !frames["[message news hello]"] || !frames["[pmessage n* news hello]"] {
		t.Fatalf("frames: %v", frames)
	}

	eq(t, sub.must("UNSUBSCRIBE", "news"), []any{"unsubscribe", "news", int64(1)})
	eq(t, pub.must("PUBLISH", "news", "again"), int64(1))
	v, err := readReply(sub.r)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, v, []any{"pmessage", "n*", "news", "again"})

	eq(t, sub.must("PUNSUBSCRIBE"), []any{"punsubscribe", "n*", int64(0)})
	eq(t, pub.must("PUBLISH", "news", "nobody"), int64(0))
	eq(t, sub.must("PING"), "PONG") // back to normal mode
}

func TestTransactions(t *testing.T) {
	addr := start(t)
	a := dial(t, addr)
	b := dial(t, addr)

	a.wantErr("EXEC without MULTI", "EXEC")
	eq(t, a.must("MULTI"), "OK")
	a.wantErr("can not be nested", "MULTI")
	eq(t, a.must("SET", "a", "1"), "QUEUED")
	eq(t, a.must("INCR", "n"), "QUEUED")
	eq(t, a.must("EXEC"), []any{"OK", int64(1)})
	eq(t, a.must("GET", "a"), "1")

	// DISCARD drops the queue.
	eq(t, a.must("MULTI"), "OK")
	eq(t, a.must("SET", "a", "2"), "QUEUED")
	eq(t, a.must("DISCARD"), "OK")
	eq(t, a.must("GET", "a"), "1")

	// Queue-time error -> EXECABORT.
	eq(t, a.must("MULTI"), "OK")
	a.wantErr("unknown command", "BOGUS")
	a.wantErr("EXECABORT", "EXEC")

	// WATCH abort: another conn touches the key.
	eq(t, a.must("SET", "k", "v0"), "OK")
	eq(t, a.must("WATCH", "k"), "OK")
	eq(t, b.must("SET", "k", "v1"), "OK")
	eq(t, a.must("MULTI"), "OK")
	eq(t, a.must("SET", "k", "v2"), "QUEUED")
	v, err := a.cmd("EXEC")
	if err != nil || v != nil {
		t.Fatalf("watch abort: v=%#v err=%v, want nil array", v, err)
	}
	eq(t, a.must("GET", "k"), "v1")

	// WATCH with no interference executes.
	eq(t, a.must("WATCH", "k"), "OK")
	eq(t, a.must("MULTI"), "OK")
	eq(t, a.must("INCR", "n"), "QUEUED")
	eq(t, a.must("EXEC"), []any{int64(2)})
	// UNWATCH clears.
	eq(t, a.must("WATCH", "k"), "OK")
	eq(t, a.must("UNWATCH"), "OK")
	eq(t, b.must("SET", "k", "v3"), "OK")
	eq(t, a.must("MULTI"), "OK")
	eq(t, a.must("PING"), "QUEUED")
	eq(t, a.must("EXEC"), []any{"PONG"})
}

func TestDataTypes(t *testing.T) {
	addr := start(t)
	c := dial(t, addr)

	// Hashes.
	eq(t, c.must("HSET", "h", "a", "1", "b", "2"), int64(2))
	eq(t, c.must("HSET", "h", "a", "9"), int64(0))
	eq(t, c.must("HGET", "h", "a"), "9")
	eq(t, c.must("HGET", "h", "zz"), nil)
	eq(t, c.must("HGETALL", "h"), []any{"a", "9", "b", "2"})
	eq(t, c.must("HEXISTS", "h", "b"), int64(1))
	eq(t, c.must("HLEN", "h"), int64(2))
	eq(t, c.must("HDEL", "h", "b", "zz"), int64(1))
	eq(t, c.must("TYPE", "h"), "hash")
	c.wantErr("WRONGTYPE", "GET", "h")
	c.wantErr("WRONGTYPE", "LPUSH", "h", "x")

	// Lists.
	eq(t, c.must("RPUSH", "l", "a", "b", "c"), int64(3))
	eq(t, c.must("LPUSH", "l", "z"), int64(4))
	eq(t, c.must("LRANGE", "l", "0", "-1"), []any{"z", "a", "b", "c"})
	eq(t, c.must("LRANGE", "l", "-2", "-1"), []any{"b", "c"})
	eq(t, c.must("LPOP", "l"), "z")
	eq(t, c.must("RPOP", "l", "2"), []any{"c", "b"})
	eq(t, c.must("LLEN", "l"), int64(1))

	// Sets.
	eq(t, c.must("SADD", "s", "x", "y", "x"), int64(2))
	eq(t, c.must("SISMEMBER", "s", "x"), int64(1))
	eq(t, c.must("SISMEMBER", "s", "zz"), int64(0))
	eq(t, c.must("SMEMBERS", "s"), []any{"x", "y"})
	eq(t, c.must("SREM", "s", "x"), int64(1))
	eq(t, c.must("SMEMBERS", "s"), []any{"y"})

	// Sorted sets.
	eq(t, c.must("ZADD", "z", "2", "b", "1", "a", "3", "c"), int64(3))
	eq(t, c.must("ZRANGE", "z", "0", "-1"), []any{"a", "b", "c"})
	eq(t, c.must("ZRANGE", "z", "0", "1", "WITHSCORES"),
		[]any{"a", "1", "b", "2"})
	eq(t, c.must("ZSCORE", "z", "b"), "2")
	eq(t, c.must("ZSCORE", "z", "zz"), nil)
	eq(t, c.must("ZADD", "z", "NX", "9", "a"), int64(0))
	eq(t, c.must("ZSCORE", "z", "a"), "1")
	eq(t, c.must("ZREM", "z", "a", "zz"), int64(1))
	eq(t, c.must("ZRANGE", "z", "0", "-1"), []any{"b", "c"})

	// SET overwrites any type; string op on typed key errors.
	eq(t, c.must("SET", "h", "now-string"), "OK")
	eq(t, c.must("TYPE", "h"), "string")
	eq(t, c.must("SET", "str", "v"), "OK")
	c.wantErr("WRONGTYPE", "HSET", "str", "f", "v")
	eq(t, c.must("TYPE", "missing"), "none")
}

func TestExpiryAndSetOptions(t *testing.T) {
	addr := start(t)
	c := dial(t, addr)

	eq(t, c.must("SET", "k", "v", "EX", "100"), "OK")
	ttl := c.must("TTL", "k").(int64)
	if ttl <= 0 || ttl > 100 {
		t.Fatalf("TTL=%d", ttl)
	}
	pttl := c.must("PTTL", "k").(int64)
	if pttl <= 0 || pttl > 100000 {
		t.Fatalf("PTTL=%d", pttl)
	}
	eq(t, c.must("PERSIST", "k"), int64(1))
	eq(t, c.must("TTL", "k"), int64(-1))
	eq(t, c.must("PERSIST", "k"), int64(0))
	eq(t, c.must("TTL", "missing"), int64(-2))
	eq(t, c.must("EXPIRE", "missing", "10"), int64(0))
	eq(t, c.must("EXPIRE", "k", "100"), int64(1))
	eq(t, c.must("EXPIRE", "k", "200", "NX"), int64(0)) // already has TTL
	eq(t, c.must("EXPIRE", "k", "200", "GT"), int64(1))

	// Lazy expiry.
	eq(t, c.must("SET", "short", "v", "PX", "30"), "OK")
	time.Sleep(80 * time.Millisecond)
	eq(t, c.must("GET", "short"), nil)
	eq(t, c.must("EXISTS", "short"), int64(0))

	// NX / XX / GET.
	eq(t, c.must("SET", "nx", "1", "NX"), "OK")
	eq(t, c.must("SET", "nx", "2", "NX"), nil)
	eq(t, c.must("GET", "nx"), "1")
	eq(t, c.must("SET", "xx", "1", "XX"), nil)
	eq(t, c.must("SET", "nx", "3", "XX", "GET"), "1")
	eq(t, c.must("GET", "nx"), "3")
	c.wantErr("syntax error", "SET", "k", "v", "BOGUS")
}

func TestAuthSelectScanFlush(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Password: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c := dial(t, ln.Addr().String())

	c.wantErr("NOAUTH", "GET", "k")
	c.wantErr("WRONGPASS", "AUTH", "wrong")
	c.wantErr("NOAUTH", "PING")
	eq(t, c.must("AUTH", "default", "s3cret"), "OK")
	eq(t, c.must("PING"), "PONG")

	// SELECT isolates keyspaces.
	eq(t, c.must("SET", "k", "db0"), "OK")
	eq(t, c.must("SELECT", "2"), "OK")
	eq(t, c.must("GET", "k"), nil)
	eq(t, c.must("SET", "k", "db2"), "OK")
	eq(t, c.must("SELECT", "0"), "OK")
	eq(t, c.must("GET", "k"), "db0")
	c.wantErr("out of range", "SELECT", "99")
	c.wantErr("out of range", "SELECT", "-1")

	// SCAN with MATCH/COUNT paging.
	for _, k := range []string{"user:1", "user:2", "user:3", "order:1"} {
		c.must("SET", k, "v")
	}
	c.must("HSET", "user:hash", "f", "v")
	seen := map[string]bool{}
	cursor := "0"
	for i := 0; i < 20; i++ {
		v := c.must("SCAN", cursor, "MATCH", "user:*", "COUNT", "2").([]any)
		cursor = v[0].(string)
		for _, k := range v[1].([]any) {
			seen[k.(string)] = true
		}
		if cursor == "0" {
			break
		}
	}
	if len(seen) != 4 || !seen["user:1"] || !seen["user:hash"] {
		t.Fatalf("scan seen %v", seen)
	}
	// SCAN TYPE filter.
	v := c.must("SCAN", "0", "TYPE", "hash").([]any)
	eq(t, v[1], []any{"user:hash"})

	// FLUSHDB only clears the current DB.
	eq(t, c.must("FLUSHDB"), "OK")
	eq(t, c.must("GET", "k"), nil)
	eq(t, c.must("DBSIZE"), int64(0))
	eq(t, c.must("SELECT", "2"), "OK")
	eq(t, c.must("GET", "k"), "db2")
}

// Handler mode: string ops forward to kv.*, typed data stays internal.
func TestHandlerMode(t *testing.T) {
	store := map[string]string{}
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "kv.put":
			store[in.Target] = string(in.Body)
			return &kernel.Reply{Status: 200}, nil
		case "kv.get":
			if v, ok := store[in.Target]; ok {
				return &kernel.Reply{Status: 200, Body: []byte(v)}, nil
			}
			return &kernel.Reply{Status: 404}, nil
		case "kv.del":
			n := 0
			for _, k := range in.Args {
				if _, ok := store[k]; ok {
					delete(store, k)
					n++
				}
			}
			return &kernel.Reply{Status: 200, Args: []string{strconv.Itoa(n)}}, nil
		case "kv.keys":
			var keys []string
			for k := range store {
				keys = append(keys, k)
			}
			return &kernel.Reply{Status: 200, Args: keys}, nil
		}
		return &kernel.Reply{Status: 404}, nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c := dial(t, ln.Addr().String())

	eq(t, c.must("SET", "greeting", "namaste"), "OK")
	if store["greeting"] != "namaste" {
		t.Fatalf("handler store: %v", store)
	}
	eq(t, c.must("GET", "greeting"), "namaste")
	// Typed data works alongside, and conflicts are WRONGTYPE both ways.
	eq(t, c.must("HSET", "h", "f", "v"), int64(1))
	eq(t, c.must("HGET", "h", "f"), "v")
	c.wantErr("WRONGTYPE", "GET", "h")
	c.wantErr("WRONGTYPE", "HSET", "greeting", "f", "v")
	eq(t, c.must("TYPE", "greeting"), "string")
	eq(t, c.must("DEL", "greeting", "h", "missing"), int64(2))
	eq(t, c.must("GET", "greeting"), nil)
}
