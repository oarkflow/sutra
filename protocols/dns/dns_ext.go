package dns

// v0.3.0 extensions: DNS over TLS (RFC 7858), DNS over HTTPS
// (RFC 8484), AXFR zone transfer subset, and DNSSEC signing subset
// (ED25519 / algorithm 15, RFC 8080).
//
// Honest limits: see dnssec_ext.go (NSEC/DS/rollover) and
// ixfr_tsig.go (IXFR/TSIG). AXFR serves Options.Zone only (the
// handler is not consulted) and requires an SOA at the apex.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// ZoneRecord is one record of Options.Zone. Data uses the same line
// format as handler replies (see package docs); SOA data is
// "<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>".
type ZoneRecord struct {
	Name string // owner name, e.g. "www.example.test"
	Type string // "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"
	TTL  uint32 // 0 means the default 60
	Data string
}

// Options configures the extended servers. The zero value matches
// Serve/ServeTCP behaviour.
type Options struct {
	// TLSConfig is required by ServeTLS/ServeHTTPS (via the
	// WithOptions forms).
	TLSConfig *tls.Config
	// Zone, when set, is answered locally for matching name+type
	// queries and is the source for AXFR.
	Zone []ZoneRecord
	// DNSSECKey, when set, enables DNSKEY answers and RRSIG
	// generation for DO-bit queries. Generate one with
	// GenerateDNSSECKey.
	DNSSECKey ed25519.PrivateKey
	// DNSSECOrigin is the signer name in RRSIGs (the zone apex).
	// Empty means the query name, which is only correct at the apex.
	DNSSECOrigin string
	// DNSSECValidity bounds signature lifetime; 0 means 30 days.
	DNSSECValidity time.Duration
	// Rollover, when set, is the double-signature key rollover
	// state machine and takes precedence over DNSSECKey.
	Rollover *KeyRollover
	// ZoneHistory holds older zone snapshots (oldest first) for
	// IXFR difference sequences.
	ZoneHistory []ZoneVersion
	// TSIGKeys maps TSIG key name -> shared secret (HMAC-SHA256).
	// Signed requests are verified and responses signed.
	TSIGKeys map[string][]byte
	// RequireTSIG rejects unsigned requests with REFUSED.
	RequireTSIG bool
}

func typeByName(name string) (uint16, bool) {
	switch strings.ToUpper(name) {
	case "A":
		return TypeA, true
	case "NS":
		return TypeNS, true
	case "CNAME":
		return TypeCNAME, true
	case "SOA":
		return TypeSOA, true
	case "MX":
		return TypeMX, true
	case "TXT":
		return TypeTXT, true
	case "AAAA":
		return TypeAAAA, true
	case "DNSKEY":
		return TypeDNSKEY, true
	case "DS":
		return TypeDS, true
	case "NSEC":
		return TypeNSEC, true
	case "RRSIG":
		return TypeRRSIG, true
	}
	return 0, false
}

// localAnswers answers DNSKEY and zone queries without the handler.
// ok=false means "ask the handler".
func localAnswers(q *query, opts Options) ([]answer, bool) {
	if q.qtype == TypeDNSKEY && len(publishedKeys(opts)) > 0 {
		var out []answer
		for _, priv := range publishedKeys(opts) {
			if a, err := makeAnswer(q.name, q.name, TypeDNSKEY, defaultTTL, dnskeyRDATA(priv)); err == nil {
				out = append(out, a)
			}
		}
		if len(out) > 0 {
			return out, true
		}
		return nil, false
	}
	if q.qtype == TypeNSEC && len(opts.Zone) > 0 && opts.DNSSECOrigin != "" {
		owner := strings.ToLower(strings.TrimSuffix(q.name, "."))
		if a, ok := nsecAnswer(q, opts, owner); ok {
			return []answer{a}, true
		}
		return nil, false
	}
	if len(opts.Zone) == 0 {
		return nil, false
	}
	var out []answer
	for _, rec := range opts.Zone {
		typ, ok := typeByName(rec.Type)
		if !ok || typ != q.qtype || !strings.EqualFold(strings.TrimSuffix(rec.Name, "."), q.name) {
			continue
		}
		rdata, err := rdataFor(typ, rec.Data)
		if err != nil {
			continue
		}
		ttl := rec.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		if a, err := makeAnswer(q.name, rec.Name, typ, ttl, rdata); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// axfrResponses builds the AXFR message sequence: SOA, all zone
// records at or below the apex, SOA again (RFC 5936 subset; records
// are grouped into a few messages rather than one per RRset).
func axfrResponses(q *query, opts Options) [][]byte {
	apex := strings.ToLower(strings.TrimSuffix(q.name, "."))
	var soa *answer
	var middle []answer
	for _, rec := range opts.Zone {
		name := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
		if name != apex && !strings.HasSuffix(name, "."+apex) {
			continue
		}
		typ, ok := typeByName(rec.Type)
		if !ok {
			continue
		}
		rdata, err := rdataFor(typ, rec.Data)
		if err != nil {
			continue
		}
		ttl := rec.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		a, err := makeAnswer(q.name, rec.Name, typ, ttl, rdata)
		if err != nil {
			continue
		}
		if typ == TypeSOA && name == apex && soa == nil {
			cp := a
			soa = &cp
			continue
		}
		middle = append(middle, a)
	}
	if soa == nil {
		return [][]byte{buildResponseOpts(q, rcodeRefused, nil, 65535, 0, opts)}
	}
	msgs := [][]byte{buildResponseOpts(q, rcodeNoError, []answer{*soa}, 65535, 0, opts)}
	if len(middle) > 0 {
		msgs = append(msgs, buildResponseOpts(q, rcodeNoError, middle, 65535, 0, opts))
	}
	msgs = append(msgs, buildResponseOpts(q, rcodeNoError, []answer{*soa}, 65535, 0, opts))
	return msgs
}

// ---- DNSSEC (ED25519, algorithm 15) ----

// GenerateDNSSECKey creates a fresh ED25519 signing key.
func GenerateDNSSECKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func dnskeyRDATA(priv ed25519.PrivateKey) []byte {
	pub := priv.Public().(ed25519.PublicKey)
	out := []byte{0x01, 0x01, 3, 15} // flags 257 (KSK), protocol 3, alg 15
	return append(out, pub...)
}

// DNSKEYRDATA returns the DNSKEY RDATA for priv (for DS computation
// or publication by the caller).
func DNSKEYRDATA(priv ed25519.PrivateKey) []byte { return dnskeyRDATA(priv) }

// KeyTag computes the RFC 4034 key tag of a DNSKEY RDATA.
func KeyTag(rdata []byte) uint16 {
	var acc uint32
	for i, b := range rdata {
		if i%2 == 0 {
			acc += uint32(b) << 8
		} else {
			acc += uint32(b)
		}
	}
	acc += (acc >> 16) & 0xFFFF
	return uint16(acc & 0xFFFF)
}

func canonicalName(name string) []byte {
	enc, err := encodeName(strings.ToLower(strings.TrimSuffix(name, ".")))
	if err != nil {
		return []byte{0}
	}
	return enc
}

// canonicalRDATA lowercases embedded domain names for the types we
// sign (RFC 4034 §6.3); other RDATA is already canonical.
func canonicalRDATA(typ uint16, rdata []byte) []byte {
	lowerNameAt := func(b []byte, off int) []byte {
		name, end, err := decodeName(b, off)
		if err != nil {
			return b
		}
		enc := canonicalName(name)
		out := append([]byte(nil), b[:off]...)
		out = append(out, enc...)
		return append(out, b[end:]...)
	}
	switch typ {
	case TypeCNAME, TypeNS:
		return lowerNameAt(rdata, 0)
	case TypeMX:
		if len(rdata) > 2 {
			return lowerNameAt(rdata, 2)
		}
	case TypeNSEC:
		return lowerNameAt(rdata, 0)
	case TypeSOA:
		out := lowerNameAt(rdata, 0)
		_, end, err := decodeName(out, 0)
		if err == nil {
			out = lowerNameAt(out, end)
		}
		return out
	}
	return append([]byte(nil), rdata...)
}

// signAnswers produces one RRSIG per (owner, type) RRset in answers.
func signAnswers(q *query, answers []answer, opts Options) []answer {
	keys := signingKeys(opts)
	if len(keys) == 0 {
		return nil
	}
	origin := opts.DNSSECOrigin
	if origin == "" {
		origin = q.name
	}
	validity := opts.DNSSECValidity
	if validity <= 0 {
		validity = 30 * 24 * time.Hour
	}
	now := time.Now()
	expiration := uint32(now.Add(validity).Unix())
	inception := uint32(now.Add(-time.Hour).Unix())

	type rrsetKey struct {
		name string
		typ  uint16
	}
	sets := map[rrsetKey][]answer{}
	var order []rrsetKey
	for _, a := range answers {
		if a.typ == TypeRRSIG {
			continue
		}
		k := rrsetKey{strings.ToLower(a.name), a.typ}
		if _, ok := sets[k]; !ok {
			order = append(order, k)
		}
		sets[k] = append(sets[k], a)
	}
	var out []answer
	for _, k := range order {
		set := sets[k]
		ttl := set[0].ttl
		labels := 0
		if k.name != "" {
			labels = len(strings.Split(strings.TrimSuffix(k.name, "."), "."))
			if strings.HasPrefix(k.name, "*.") {
				labels--
			}
		}
		rdatas := make([][]byte, len(set))
		for i, a := range set {
			rdatas[i] = canonicalRDATA(a.typ, a.rdata)
		}
		sort.Slice(rdatas, func(i, j int) bool { return string(rdatas[i]) < string(rdatas[j]) })
		// One RRSIG per signing key (double signatures during
		// rollover overlap).
		for _, priv := range keys {
			var prefix []byte
			var fixed [18]byte
			binary.BigEndian.PutUint16(fixed[0:2], k.typ)
			fixed[2] = 15 // algorithm ED25519
			fixed[3] = byte(labels)
			binary.BigEndian.PutUint32(fixed[4:8], ttl)
			binary.BigEndian.PutUint32(fixed[8:12], expiration)
			binary.BigEndian.PutUint32(fixed[12:16], inception)
			binary.BigEndian.PutUint16(fixed[16:18], KeyTag(dnskeyRDATA(priv)))
			prefix = append(prefix, fixed[:]...)
			prefix = append(prefix, canonicalName(origin)...)
			signed := append([]byte(nil), prefix...)
			for _, rd := range rdatas {
				signed = append(signed, canonicalName(k.name)...)
				var h [10]byte
				binary.BigEndian.PutUint16(h[0:2], k.typ)
				binary.BigEndian.PutUint16(h[2:4], 1)
				binary.BigEndian.PutUint32(h[4:8], ttl)
				binary.BigEndian.PutUint16(h[8:10], uint16(len(rd)))
				signed = append(signed, h[:]...)
				signed = append(signed, rd...)
			}
			sig := ed25519.Sign(priv, signed)
			rdata := append(append([]byte(nil), prefix...), sig...)
			if a, err := makeAnswer(q.name, set[0].name, TypeRRSIG, ttl, rdata); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// ---- DoT (RFC 7858) ----

// ServeTLS starts a DNS-over-TLS server (TCP framing inside TLS,
// conventionally port 853).
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeTLSWithOptions(addr, h, Options{TLSConfig: cfg})
}

// ServeTLSWithOptions is ServeTLS with zone/DNSSEC options.
func ServeTLSWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	if opts.TLSConfig == nil {
		return nil, errors.New("dns: ServeTLS requires Options.TLSConfig")
	}
	ln, err := tls.Listen("tcp", addr, opts.TLSConfig)
	if err != nil {
		return nil, err
	}
	go acceptLoop(ln, h, opts)
	return ln, nil
}

// ServeTCPWithOptions is ServeTCP with zone/DNSSEC options (AXFR).
func ServeTCPWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go acceptLoop(ln, h, opts)
	return ln, nil
}

func acceptLoop(ln net.Listener, h kernel.Handler, opts Options) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serveTCPConnOpts(conn, h, opts)
	}
}

// QueryDoT sends one raw DNS message over TLS and returns the first
// response message.
func QueryDoT(addr string, cfg *tls.Config, msg []byte) ([]byte, error) {
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(msg)))
	if _, err := conn.Write(append(lb[:], msg...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	_, err = io.ReadFull(conn, resp)
	return resp, err
}

// ---- DoH (RFC 8484) ----

// HTTPHandler returns a DNS-over-HTTPS handler (also usable over
// plain HTTP behind a TLS terminator): GET ?dns=<base64url> and
// POST application/dns-message.
func HTTPHandler(h kernel.Handler) http.Handler {
	return HTTPHandlerWithOptions(h, Options{})
}

// HTTPHandlerWithOptions is HTTPHandler with zone/DNSSEC options.
func HTTPHandlerWithOptions(h kernel.Handler, opts Options) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg []byte
		switch r.Method {
		case http.MethodGet:
			enc := r.URL.Query().Get("dns")
			if enc == "" {
				http.Error(w, "missing dns parameter", http.StatusBadRequest)
				return
			}
			decoded, err := base64.RawURLEncoding.DecodeString(enc)
			if err != nil {
				// Tolerate padded base64url too.
				decoded, err = base64.URLEncoding.DecodeString(enc)
				if err != nil {
					http.Error(w, "bad dns parameter", http.StatusBadRequest)
					return
				}
			}
			msg = decoded
		case http.MethodPost:
			if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
				http.Error(w, "want application/dns-message", http.StatusUnsupportedMediaType)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
			if err != nil || len(body) == 0 {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			msg = body
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		all := handleAll(msg, h, false, opts)
		if len(all) == 0 {
			http.Error(w, "malformed DNS message", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Content-Length", strconv.Itoa(len(all[0])))
		w.Write(all[0])
	})
}

// ServeHTTPS starts a DoH server over TLS (conventionally /dns-query
// on port 443; this subset serves the handler at every path).
func ServeHTTPS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeHTTPSWithOptions(addr, h, Options{TLSConfig: cfg})
}

// ServeHTTPSWithOptions is ServeHTTPS with zone/DNSSEC options.
func ServeHTTPSWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	if opts.TLSConfig == nil {
		return nil, errors.New("dns: ServeHTTPS requires Options.TLSConfig")
	}
	ln, err := tls.Listen("tcp", addr, opts.TLSConfig)
	if err != nil {
		return nil, err
	}
	go http.Serve(ln, HTTPHandlerWithOptions(h, opts))
	return ln, nil
}

// ServeHTTP starts a plain-HTTP DoH handler (tests / TLS terminator).
func ServeHTTP(addr string, h kernel.Handler) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go http.Serve(ln, HTTPHandler(h))
	return ln, nil
}
