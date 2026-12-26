package coap

import (
	"strings"
	"testing"
	"time"
)

func TestDiscoveryWellKnownCore(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{
		DiscoveryResources: []string{"/temp;rt=temperature", "/light;rt=light", "/plain"},
	})
	m := oneResp(t, s, buildRequest(CodeGET, 1, []byte{1}, "/.well-known/core", nil))
	if m.code != CodeContent {
		t.Fatalf("code %d", m.code)
	}
	body := string(m.payload)
	for _, want := range []string{"</.well-known/core>;ct=40", "</temp>;rt=temperature",
		"</light>;rt=light", "</plain>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("discovery %q missing %q", body, want)
		}
	}
	if m.contentFormat == nil || *m.contentFormat != 40 {
		t.Fatalf("content format %v want 40 (link-format)", m.contentFormat)
	}
	if kv.calls != 0 {
		t.Fatal("handler consulted for discovery")
	}
	// rt filter.
	req := buildRequestOpts(typeCON, CodeGET, 2, []byte{1}, "/.well-known/core", nil,
		[]option{{optURIQuery, []byte("rt=temperature")}})
	m = oneResp(t, s, req)
	if !strings.Contains(string(m.payload), "/temp") ||
		strings.Contains(string(m.payload), "/light") {
		t.Fatalf("rt filter body %q", m.payload)
	}
}

func TestNoResponseOption(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{"/temp": []byte("21")}}
	s := newTestServer(kv.handler(), Options{})
	mk := func(mid uint16, path string, nr int) []byte {
		return buildRequestOpts(typeNON, CodeGET, mid, []byte{1}, path, nil,
			[]option{{optNoResponse, encodeUint(uint32(nr))}})
	}
	// Suppress 2.xx: no response, handler still runs.
	if all := s.processAll(mk(1, "/temp", NoResponseSuccess), testAddr); len(all) != 0 {
		t.Fatalf("2.xx not suppressed: %d responses", len(all))
	}
	// Suppress only 4.xx: success still answered.
	if all := s.processAll(mk(2, "/temp", NoResponseClientError), testAddr); len(all) != 1 {
		t.Fatalf("success wrongly suppressed")
	}
	// Suppress 4.xx: 404 hidden.
	if all := s.processAll(mk(3, "/missing", NoResponseClientError), testAddr); len(all) != 0 {
		t.Fatalf("4.xx not suppressed")
	}
	// Suppress 2.xx only: 404 still answered.
	all := s.processAll(mk(4, "/missing", NoResponseSuccess), testAddr)
	if len(all) != 1 || mustParse(t, all[0]).code != CodeNotFound {
		t.Fatalf("404 wrongly suppressed: %v", all)
	}
}

func TestMulticastDatagramDedupAndUnicastReply(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	s := newTestServer(kv.handler(), Options{
		DiscoveryResources: []string{"/temp;rt=temperature"},
	})
	s.multicast = true
	req := buildRequestOpts(typeNON, CodeGET, 77, []byte{5}, "/.well-known/core", nil, nil)
	var first, second [][]byte
	s.handleDatagramMode(req, testAddr, func(b []byte) { first = append(first, b) }, true)
	s.handleDatagramMode(req, testAddr, func(b []byte) { second = append(second, b) }, true)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("responses first %d second %d (dedup replays cached)", len(first), len(second))
	}
	m := mustParse(t, first[0])
	if m.typ != typeNON || m.mid == 77 {
		t.Fatalf("multicast reply typ %d mid %d, want NON fresh MID", m.typ, m.mid)
	}
	if !strings.Contains(string(m.payload), "</temp>") {
		t.Fatalf("discovery payload %q", m.payload)
	}

	// Multicast PUT with No-Response: handler runs exactly once
	// even when the same datagram is received twice.
	put := buildRequestOpts(typeNON, CodePUT, 78, []byte{5}, "/temp", []byte("22"),
		[]option{{optNoResponse, encodeUint(NoResponseSuccess)}})
	var out [][]byte
	s.handleDatagramMode(put, testAddr, func(b []byte) { out = append(out, b) }, true)
	s.handleDatagramMode(put, testAddr, func(b []byte) { out = append(out, b) }, true)
	if len(out) != 0 {
		t.Fatalf("No-Response multicast answered %d times", len(out))
	}
	if kv.calls != 1 {
		t.Fatalf("handler calls %d want 1 (multicast dedup)", kv.calls)
	}
	if string(kv.store["/temp"]) != "22" {
		t.Fatalf("store %q", kv.store["/temp"])
	}
}

func TestServeMulticastJoinOrSkip(t *testing.T) {
	kv := &kvStore{store: map[string][]byte{}}
	conn, err := ServeMulticast(AllCoAPNodesIPv4+":0", kv.handler(), Options{})
	if err != nil {
		t.Skipf("multicast join unavailable in this environment: %v", err)
	}
	conn.Close()
	if _, err := ServeMulticast("127.0.0.1:5683", kv.handler(), Options{}); err == nil {
		t.Fatal("non-multicast address accepted")
	}
	// Discovery client against nobody: no responses, no error
	// (or a send error in a sandbox without multicast routing).
	resps, err := MulticastDiscover(AllCoAPNodesIPv4+":5683", 50*time.Millisecond)
	if err != nil {
		t.Skipf("multicast send unavailable: %v", err)
	}
	_ = resps
}
