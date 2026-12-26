package coap

// Multicast discovery subset: RFC 7252 §8 (multicast requests and
// responses), RFC 6690 (/.well-known/core link-format discovery),
// RFC 7967 (No-Response option).
//
// ServeMulticast joins a multicast group (all-CoAP-nodes
// 224.0.0.187 / ff02::fd by default convention) via the stdlib
// net.ListenMulticastUDP — zero dependencies, so no x/net/ipv4
// packet-control options (interface selection, source-specific
// multicast, hop limit tuning are not exposed). Responses are
// unicast NON messages to the requester, deduplicated by
// endpoint+MID (including No-Response-suppressed requests, so the
// handler runs once), with an optional random leisure delay
// (Options.MulticastLeisure).
//
// Honest limits: UDP multicast may be unavailable in sandboxes /
// containers (ServeMulticast then returns the join error; the
// datagram-handler paths are tested in-memory), no multicast
// Observe notifications, and discovery lists only
// Options.DiscoveryResources plus /.well-known/core itself (the
// handler is not probed for resources).

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Well-known multicast groups for CoAP (RFC 7252 §12.8).
const (
	AllCoAPNodesIPv4 = "224.0.0.187"
	AllCoAPNodesIPv6 = "ff02::fd"
	DefaultPort      = 5683
)

// No-Response option values (RFC 7967 §2): suppress responses of
// the named class. Combine with bitwise OR.
const (
	NoResponseSuccess     = 2  // suppress 2.xx
	NoResponseServerError = 8  // suppress 5.xx
	NoResponseClientError = 16 // suppress 4.xx
)

func noResponseSuppresses(v *int, code int) bool {
	if v == nil {
		return false
	}
	switch {
	case code >= 64 && code < 96:
		return *v&NoResponseSuccess != 0
	case code >= 128 && code < 160:
		return *v&NoResponseClientError != 0
	case code >= 160 && code < 192:
		return *v&NoResponseServerError != 0
	}
	return false
}

func randInt63n(n int64) int64 {
	if n <= 0 {
		return 0
	}
	var b [8]byte
	rand.Read(b[:])
	return int64(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

// discoveryPayload builds the RFC 6690 link-format body for
// /.well-known/core. A query of rt=<type> filters resources whose
// path carries that resource type via a ";rt=" suffix in the
// configured entry (e.g. "/temp;rt=temperature"); plain entries
// are listed without attributes.
func discoveryPayload(resources []string, query string) []byte {
	entries := []string{"</.well-known/core>;ct=40"}
	rt := ""
	if query != "" {
		if vals, err := url.ParseQuery(query); err == nil {
			rt = vals.Get("rt")
		}
	}
	sorted := append([]string(nil), resources...)
	sort.Strings(sorted)
	for _, r := range sorted {
		path, attrs := r, ""
		if i := strings.Index(r, ";"); i >= 0 {
			path, attrs = r[:i], r[i:]
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if path == "/.well-known/core" {
			continue
		}
		if rt != "" && !strings.Contains(attrs, "rt="+rt) &&
			!strings.Contains(attrs, `rt="`+rt+`"`) {
			continue
		}
		entries = append(entries, "<"+path+">"+attrs)
	}
	if rt != "" && len(entries) == 1 {
		return nil // no resource of that type
	}
	return []byte(strings.Join(entries, ","))
}

// ServeMulticast joins the multicast group at addr (e.g.
// "224.0.0.187:5683" or "[ff02::fd]:5683") and serves requests
// sent to it; responses go unicast to each requester. Caller
// closes the returned conn. Returns the join error unchanged when
// multicast is unavailable (sandbox/container), so callers can
// fall back to unicast Serve.
func ServeMulticast(addr string, h kernel.Handler, opts Options) (*net.UDPConn, error) {
	if h == nil {
		return nil, errors.New("coap: nil handler")
	}
	if opts.BlockSize != 0 {
		if _, ok := szxFromSize(opts.BlockSize); !ok {
			return nil, fmt.Errorf("coap: BlockSize %d is not a power of two in [16,1024]", opts.BlockSize)
		}
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if ua.IP == nil || !ua.IP.IsMulticast() {
		return nil, fmt.Errorf("coap: %s is not a multicast address", addr)
	}
	conn, err := net.ListenMulticastUDP("udp", nil, ua)
	if err != nil {
		return nil, err
	}
	s := &server{conn: conn, handler: h, opts: opts,
		observers: map[string][]*observer{}, multicast: true}
	go s.loop()
	return conn, nil
}

// DiscoveryResponse is one unicast answer to a multicast discovery
// request.
type DiscoveryResponse struct {
	From    string
	Code    int
	Payload []byte // link-format body for /.well-known/core
}

// MulticastDiscover sends a NON GET /.well-known/core to the group
// at addr and collects unicast responses until timeout. An error
// is returned only for send/setup failures; zero responses is not
// an error (nobody answered).
func MulticastDiscover(addr string, timeout time.Duration) ([]DiscoveryResponse, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		// IPv6 group: bind the v6 wildcard instead.
		conn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
		if err != nil {
			return nil, err
		}
	}
	defer conn.Close()
	token, mid := randomTokenMID()
	req := buildRequestOpts(typeNON, CodeGET, mid, token, "/.well-known/core", nil, nil)
	if _, err := conn.WriteToUDP(req, ua); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	var out []DiscoveryResponse
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			break // timeout: collection complete
		}
		m, err := parse(buf[:n])
		if err != nil || !etagEqual(m.token, token) {
			continue
		}
		out = append(out, DiscoveryResponse{From: from.String(), Code: m.code, Payload: m.payload})
	}
	return out, nil
}
