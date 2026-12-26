package memcached

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

type mcConn struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialMC(t *testing.T) *mcConn {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return &mcConn{t: t, c: c, r: bufio.NewReader(c)}
}

func (m *mcConn) send(s string) {
	m.t.Helper()
	if _, err := io.WriteString(m.c, s); err != nil {
		m.t.Fatal(err)
	}
}

// rpc sends req and reads exactly lines reply lines.
func (m *mcConn) rpc(req string, lines int) string {
	m.t.Helper()
	m.send(req)
	var sb strings.Builder
	for i := 0; i < lines; i++ {
		l, err := m.r.ReadString('\n')
		if err != nil {
			m.t.Fatalf("req %q: %v (got %q)", req, err, sb.String())
		}
		sb.WriteString(l)
	}
	return sb.String()
}

func (m *mcConn) want(req string, lines int, want string) {
	m.t.Helper()
	if got := m.rpc(req, lines); got != want {
		m.t.Fatalf("req %q: got %q want %q", req, got, want)
	}
}

// getsCAS returns the cas token from a gets reply for key.
func (m *mcConn) getsCAS(key string) uint64 {
	m.t.Helper()
	got := m.rpc("gets "+key+"\r\n", 3)
	fields := strings.Fields(strings.Split(got, "\r\n")[0])
	if len(fields) != 5 || fields[0] != "VALUE" {
		m.t.Fatalf("gets %s: %q", key, got)
	}
	cas, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil {
		m.t.Fatal(err)
	}
	return cas
}

func TestCAS(t *testing.T) {
	m := dialMC(t)
	m.want("set k 0 0 5\r\nhello\r\n", 1, "STORED\r\n")
	cas1 := m.getsCAS("k")
	if cas1 == 0 {
		t.Fatal("cas token 0")
	}
	// Wrong token -> EXISTS, value unchanged.
	m.want("cas k 0 0 5 999999\r\nworld\r\n", 1, "EXISTS\r\n")
	m.want("get k\r\n", 3, "VALUE k 0 5\r\nhello\r\nEND\r\n")
	// Right token -> STORED, token changes.
	m.want("cas k 0 0 5 "+strconv.FormatUint(cas1, 10)+"\r\nworld\r\n", 1, "STORED\r\n")
	cas2 := m.getsCAS("k")
	if cas2 == cas1 {
		t.Fatalf("cas did not change: %d", cas2)
	}
	// Stale token now fails; missing key -> NOT_FOUND.
	m.want("cas k 0 0 5 "+strconv.FormatUint(cas1, 10)+"\r\nagain\r\n", 1, "EXISTS\r\n")
	m.want("cas missing 0 0 1 1\r\nx\r\n", 1, "NOT_FOUND\r\n")
	// Plain set also rotates the token.
	m.want("set k 0 0 2\r\nhi\r\n", 1, "STORED\r\n")
	if cas3 := m.getsCAS("k"); cas3 == cas2 {
		t.Fatal("cas unchanged after set")
	}
}

func TestAppendPrependTouchGat(t *testing.T) {
	m := dialMC(t)
	m.want("append missing 0 0 1\r\nx\r\n", 1, "NOT_STORED\r\n")
	m.want("set k 7 0 5\r\nhello\r\n", 1, "STORED\r\n")
	m.want("append k 0 0 6\r\n world\r\n", 1, "STORED\r\n")
	m.want("prepend k 0 0 3\r\n>> \r\n", 1, "STORED\r\n")
	// Flags preserved across append/prepend.
	m.want("get k\r\n", 3, "VALUE k 7 14\r\n>> hello world\r\nEND\r\n")

	m.want("touch missing 100\r\n", 1, "NOT_FOUND\r\n")
	m.want("touch k 100\r\n", 1, "TOUCHED\r\n")
	// gat returns value and updates TTL; gats includes cas.
	m.want("gat 200 k missing\r\n", 3, "VALUE k 7 14\r\n>> hello world\r\nEND\r\n")
	got := m.rpc("gats 300 k\r\n", 3)
	if !strings.HasPrefix(got, "VALUE k 7 14 ") {
		t.Fatalf("gats: %q", got)
	}
	// TTL really applied (meta t flag), roughly 300s.
	got = m.rpc("mg k t\r\n", 1)
	if !strings.HasPrefix(got, "HD t") {
		t.Fatalf("mg t: %q", got)
	}
	ttl, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(got, "HD t")))
	if ttl <= 250 || ttl > 300 {
		t.Fatalf("ttl after gat: %d", ttl)
	}
	// Expiry in the past (absolute unix) makes the item vanish.
	past := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	m.want("touch k "+past+"\r\n", 1, "TOUCHED\r\n")
	m.want("get k\r\n", 1, "END\r\n")
	// set with past exptime likewise.
	m.want("set e 0 "+past+" 1\r\nx\r\n", 1, "STORED\r\n")
	m.want("get e\r\n", 1, "END\r\n")
}

func TestMetaProtocol(t *testing.T) {
	m := dialMC(t)
	// ms with c returns new CAS; mg v c t returns value + flags.
	got := m.rpc("ms k 5 c T100 F9\r\nhello\r\n", 1)
	if !strings.HasPrefix(got, "HD c") {
		t.Fatalf("ms: %q", got)
	}
	casTok := strings.TrimSpace(strings.TrimPrefix(got, "HD c"))
	got = m.rpc("mg k v c f\r\n", 2)
	if got != "VA 5 c"+casTok+" f9\r\nhello\r\n" {
		t.Fatalf("mg v c f: %q", got)
	}
	// mg without v -> HD; miss -> EN; quiet miss suppressed (mn proves sync).
	m.want("mg k\r\n", 1, "HD\r\n")
	m.want("mg missing v\r\n", 1, "EN\r\n")
	m.want("mg missing v q\r\nmn\r\n", 1, "MN\r\n")
	// C compare on mg: matching token suppresses value.
	m.want("mg k v C"+casTok+"\r\n", 1, "HD\r\n")
	m.want("mg k v C999999\r\n", 2, "VA 5\r\nhello\r\n")
	// ms C compare: mismatch EX, missing NF, match HD.
	m.want("ms k 5 C999999\r\nworld\r\n", 1, "EX\r\n")
	m.want("ms missing 1 C1\r\nx\r\n", 1, "NF\r\n")
	got = m.rpc("ms k 5 C"+casTok+" c\r\nworld\r\n", 1)
	if !strings.HasPrefix(got, "HD c") || strings.TrimSpace(strings.TrimPrefix(got, "HD c")) == casTok {
		t.Fatalf("ms C match: %q", got)
	}
	// Modes: ME add fails on existing (NS), MR replace fails on missing.
	m.want("ms k 1 ME\r\nx\r\n", 1, "NS\r\n")
	m.want("ms missing 1 MR\r\nx\r\n", 1, "NS\r\n")
	m.want("ms k 1 MA\r\n!\r\n", 1, "HD\r\n")
	m.want("mg k v\r\n", 2, "VA 6\r\nworld!\r\n")
	// Quiet ms success suppressed; error still returned.
	m.want("ms k 2 q\r\nhi\r\nmn\r\n", 1, "MN\r\n")
	m.want("ms k 2 q ME\r\nhi\r\n", 1, "NS\r\n")
	// Vivify on miss: empty value, W flag, CAS usable for ms C.
	got = m.rpc("mg fresh v c N30\r\n", 2)
	if !strings.HasPrefix(got, "VA 0 c") || !strings.Contains(got, " W\r\n") {
		t.Fatalf("mg vivify: %q", got)
	}
	freshCAS := strings.Fields(strings.Split(got, "\r\n")[0])[2][1:]
	m.want("ms fresh 3 C"+freshCAS+"\r\nnew\r\n", 1, "HD\r\n")
	m.want("mg fresh v\r\n", 2, "VA 3\r\nnew\r\n")
	// T on mg updates TTL.
	got = m.rpc("mg fresh T500 t\r\n", 1)
	if got != "HD t500\r\n" && got != "HD t499\r\n" {
		t.Fatalf("mg T500 t: %q", got)
	}
	// md: HD, then EN; quiet md suppresses both; C mismatch EX.
	m.want("md fresh C999999\r\n", 1, "EX\r\n")
	m.want("md fresh\r\n", 1, "HD\r\n")
	m.want("md fresh\r\n", 1, "EN\r\n")
	m.want("md fresh q\r\nmn\r\n", 1, "MN\r\n")
	// Unknown flag is a client error, connection stays usable.
	got = m.rpc("mg k Z9\r\n", 1)
	if !strings.HasPrefix(got, "CLIENT_ERROR") {
		t.Fatalf("bad flag: %q", got)
	}
	m.want("mg k v\r\n", 2, "VA 2\r\nhi\r\n")
}

// Handler mode: values forward to kv.*, CAS tracked in the overlay.
func TestHandlerModeCAS(t *testing.T) {
	store := map[string][]byte{}
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "kv.put":
			store[in.Target] = append([]byte(nil), in.Body...)
			return &kernel.Reply{Status: 200}, nil
		case "kv.get":
			if v, ok := store[in.Target]; ok {
				return &kernel.Reply{Status: 200, Body: v}, nil
			}
			return &kernel.Reply{Status: 404}, nil
		case "kv.del":
			if _, ok := store[in.Target]; ok {
				delete(store, in.Target)
				return &kernel.Reply{Status: 200, Args: []string{"1"}}, nil
			}
			return &kernel.Reply{Status: 200, Args: []string{"0"}}, nil
		}
		return &kernel.Reply{Status: 404}, nil
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	m := &mcConn{t: t, c: c, r: bufio.NewReader(c)}

	m.want("set k 0 0 5\r\nhello\r\n", 1, "STORED\r\n")
	if string(store["k"]) != "hello" {
		t.Fatalf("handler store: %v", store)
	}
	cas := m.getsCAS("k")
	m.want("cas k 0 0 5 999999\r\nworld\r\n", 1, "EXISTS\r\n")
	m.want("cas k 0 0 5 "+strconv.FormatUint(cas, 10)+"\r\nworld\r\n", 1, "STORED\r\n")
	m.want("append k 0 0 1\r\n!\r\n", 1, "STORED\r\n")
	if string(store["k"]) != "world!" {
		t.Fatalf("after append: %q", store["k"])
	}
}
