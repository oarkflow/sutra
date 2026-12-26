package memcached

import (
	"strconv"
	"strings"
	"testing"
)

func TestSASLAuth(t *testing.T) {
	m := dialMCOpts(t, Options{Users: map[string]string{"alice": "wonderland"}})
	// Text: unauthenticated rejected, storage data block consumed.
	m.want("get k\r\n", 1, "CLIENT_ERROR authentication required\r\n")
	m.want("set k 0 0 5\r\nhello\r\n", 1, "CLIENT_ERROR authentication required\r\n")
	m.want("auth alice wrong\r\n", 1, "CLIENT_ERROR authentication failed\r\n")
	m.want("auth alice wonderland\r\n", 1, "OK\r\n")
	m.want("set k 0 0 5\r\nhello\r\n", 1, "STORED\r\n")
	m.want("get k\r\n", 3, "VALUE k 0 5\r\nhello\r\nEND\r\n")

	// Binary: unauthenticated rejected with auth status.
	b := dialMCOpts(t, Options{Users: map[string]string{"alice": "wonderland"}})
	r := b.binRPC(opGet, "k", nil, nil, 1, 0)
	if r.status != statusAuthError {
		t.Fatalf("unauth binary get status %x", r.status)
	}
	r = b.binRPC(opSASLList, "", nil, nil, 2, 0)
	if r.status != statusOK || string(r.value) != "PLAIN" {
		t.Fatalf("sasl list: %+v %q", r, r.value)
	}
	r = b.binRPC(opSASLAuth, "PLAIN", nil, []byte("\x00alice\x00wrong"), 3, 0)
	if r.status != statusAuthError {
		t.Fatalf("sasl bad pass status %x", r.status)
	}
	r = b.binRPC(opSASLAuth, "CRAM-MD5", nil, []byte("x"), 4, 0)
	if r.status != statusAuthError {
		t.Fatalf("sasl bad mech status %x", r.status)
	}
	r = b.binRPC(opSASLAuth, "PLAIN", nil, []byte("\x00alice\x00wonderland"), 5, 0)
	if r.status != statusOK {
		t.Fatalf("sasl auth status %x %q", r.status, r.value)
	}
	r = b.binRPC(opSet, "k", setExtras(0, 0), []byte("v"), 6, 0)
	if r.status != statusOK {
		t.Fatalf("authed set status %x", r.status)
	}
	r = b.binRPC(opGet, "k", nil, nil, 7, 0)
	if r.status != statusOK || string(r.value) != "v" {
		t.Fatalf("authed get: %+v %q", r, r.value)
	}
	st := readStats(t, b, "")
	if st["auth_cmds"] != "3" || st["auth_errors"] != "2" {
		t.Fatalf("auth counters: %v", st)
	}
}

func readStats(t *testing.T, m *mcConn, kind string) map[string]string {
	t.Helper()
	req := "stats"
	if kind != "" {
		req += " " + kind
	}
	m.send(req + "\r\n")
	out := map[string]string{}
	for {
		line, err := m.r.ReadString('\n')
		if err != nil {
			t.Fatalf("stats %s: %v", kind, err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "END" {
			return out
		}
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "STAT" {
			out[fields[1]] = fields[2]
		} else if len(fields) == 2 && fields[0] == "STAT" {
			out[fields[1]] = ""
		} else {
			t.Fatalf("stats %s line %q", kind, line)
		}
	}
}

func TestStatsFuller(t *testing.T) {
	m := dialMC(t)
	m.want("set a 0 0 5\r\nhello\r\n", 1, "STORED\r\n")
	m.want("set big 0 0 100\r\n"+strings.Repeat("x", 100)+"\r\n", 1, "STORED\r\n")
	m.want("get a\r\n", 3, "VALUE a 0 5\r\nhello\r\nEND\r\n")
	m.want("get missing\r\n", 1, "END\r\n")
	m.want("delete missing\r\n", 1, "NOT_FOUND\r\n")
	m.want("set n 0 0 1\r\n5\r\n", 1, "STORED\r\n")
	m.want("incr n 2\r\n", 1, "7\r\n")
	m.want("incr missing 1\r\n", 1, "NOT_FOUND\r\n")
	cas := m.getsCAS("a")
	m.want("cas a 0 0 5 999999\r\nworld\r\n", 1, "EXISTS\r\n")
	m.want("cas a 0 0 5 "+strconv.FormatUint(cas, 10)+"\r\nworld\r\n", 1, "STORED\r\n")
	m.want("touch a 100\r\n", 1, "TOUCHED\r\n")
	m.want("touch missing 100\r\n", 1, "NOT_FOUND\r\n")

	st := readStats(t, m, "")
	for k, want := range map[string]string{
		"curr_items": "3", "cmd_get": "3", "get_hits": "2", "get_misses": "1",
		"cmd_set": "4", "delete_misses": "1", "incr_hits": "1", "incr_misses": "1",
		"cas_hits": "1", "cas_badval": "1", "touch_hits": "1", "touch_misses": "1",
		"version": "sutra-0.2.0",
	} {
		if st[k] != want {
			t.Fatalf("stats %s=%q want %q (all %v)", k, st[k], want, st)
		}
	}
	if st["bytes"] != "106" { // 5 + 100 + 1
		t.Fatalf("stats bytes=%q", st["bytes"])
	}
	if st["bytes_read"] == "0" || st["bytes_written"] == "0" {
		t.Fatalf("byte counters: %v", st)
	}
	if st["curr_connections"] != "1" || st["total_connections"] != "1" {
		t.Fatalf("connections: %v", st)
	}

	items := readStats(t, m, "items")
	found := false
	for k, v := range items {
		if strings.HasSuffix(k, ":number") && v != "0" {
			found = true
		}
	}
	if !found || items["items:1:number"] == "" {
		t.Fatalf("stats items: %v", items)
	}
	slabs := readStats(t, m, "slabs")
	if slabs["active_slabs"] == "" || slabs["total_malloced"] == "" ||
		slabs["1:chunk_size"] != "96" || slabs["1:used_chunks"] == "" {
		t.Fatalf("stats slabs: %v", slabs)
	}
	settings := readStats(t, m, "settings")
	if settings["auth_enabled"] != "no" || settings["item_size_max"] == "" ||
		settings["growth_factor"] != "1.25" {
		t.Fatalf("stats settings: %v", settings)
	}
	sizes := readStats(t, m, "sizes")
	if sizes["32"] != "2" || sizes["128"] != "1" {
		t.Fatalf("stats sizes: %v", sizes)
	}
	m.want("stats bogus\r\n", 1, "CLIENT_ERROR bad command line format\r\n")

	// Binary stat with kind key.
	m.binSend(opStat, "settings", nil, nil, 9, 0)
	seen := map[string]string{}
	for {
		r := m.binRecv()
		if r.key == "" {
			break
		}
		seen[r.key] = string(r.value)
	}
	if seen["auth_enabled"] != "no" {
		t.Fatalf("binary stat settings: %v", seen)
	}

	// stats reset zeroes counters.
	m.want("stats reset\r\n", 1, "RESET\r\n")
	st = readStats(t, m, "")
	if st["cmd_get"] != "0" || st["get_hits"] != "0" {
		t.Fatalf("after reset: %v", st)
	}
}
