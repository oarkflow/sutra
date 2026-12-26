package dns

// v0.4.0 DNSSEC extensions: NSEC authenticated denial (RFC 4034
// §4 / RFC 4035 §3.1.3 subset), DS records at the parent
// (RFC 4034 §5), and double-signature key rollover with
// pre-publish/retire states (RFC 6781 §4.1 subset).
//
// How it wires in: with Options.Zone + Options.DNSSECOrigin set,
// names under the origin are answered authoritatively from the
// zone: a missing name gets NXDOMAIN and a missing type gets
// NODATA, each with SOA + NSEC in the authority section (signed
// when DO is set and a signing key is configured). A delegation
// (NS records below the apex) gets a referral: NS in authority,
// DS (when present in the zone) and glue A in additional; a DS
// query at the delegation is answered from the parent zone.
//
// Honest limits: NSEC only (no NSEC3/NSEC3PARAM, no opt-out, no
// wildcard proof beyond the covering NSEC), one zone/origin per
// server, ED25519 keys only, DS digest type 2 (SHA-256) generated
// (other digest types can be served from zone data verbatim), and
// rollover timing (TTL waits between states) is the operator's
// job — the state machine enforces order, not elapsed time.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ---- DS (RFC 4034 §5.1) ----

// DSRDATA builds a DS RDATA (digest type 2, SHA-256) for a child
// zone apex owner name and its DNSKEY private key:
// key tag || algorithm 15 || digest type 2 ||
// SHA-256(canonical owner name || DNSKEY RDATA).
func DSRDATA(owner string, priv ed25519.PrivateKey) []byte {
	rdata := dnskeyRDATA(priv)
	h := sha256.New()
	h.Write(canonicalName(owner))
	h.Write(rdata)
	tag := KeyTag(rdata)
	out := []byte{byte(tag >> 8), byte(tag), 15, 2}
	return append(out, h.Sum(nil)...)
}

// DSRecord returns a ZoneRecord carrying the DS for priv at owner,
// ready to place in the parent zone (Options.Zone).
func DSRecord(owner string, priv ed25519.PrivateKey) ZoneRecord {
	rd := DSRDATA(owner, priv)
	data := strconv.Itoa(int(rd[0])<<8|int(rd[1])) + " 15 2 " + hex.EncodeToString(rd[4:])
	return ZoneRecord{Name: owner, Type: "DS", Data: data}
}

// ---- key rollover (double-signature, RFC 6781 §4.1.2 subset) ----

// KeyState is a rollover state of one DNSSEC key.
type KeyState int

const (
	// KeyPrePublished: in the DNSKEY RRset, not yet signing.
	KeyPrePublished KeyState = iota
	// KeyActive: in DNSKEY and signing (during overlap, the old
	// and new keys both sign: double signatures).
	KeyActive
	// KeyRetiring: still in DNSKEY and still signing during the
	// overlap; removed by RetireOld once caches have expired.
	KeyRetiring
)

func (s KeyState) String() string {
	switch s {
	case KeyPrePublished:
		return "pre-published"
	case KeyActive:
		return "active"
	case KeyRetiring:
		return "retiring"
	}
	return "unknown"
}

// RolloverKey is a snapshot of one key and its state.
type RolloverKey struct {
	Key   ed25519.PrivateKey
	State KeyState
}

// KeyRollover is the double-signature rollover state machine.
// Set it as Options.Rollover; it takes precedence over
// Options.DNSSECKey. Safe for concurrent use.
//
// Sequence: NewKeyRollover(active) -> PrePublish(new) [DNSKEY
// grows, signatures unchanged] -> Activate() [new key signs too,
// old key becomes retiring: double signatures] -> RetireOld()
// [old key leaves DNSKEY and stops signing].
type KeyRollover struct {
	mu   sync.Mutex
	keys []RolloverKey
}

// NewKeyRollover starts with one active signing key.
func NewKeyRollover(active ed25519.PrivateKey) *KeyRollover {
	return &KeyRollover{keys: []RolloverKey{{Key: active, State: KeyActive}}}
}

// PrePublish adds a key to the DNSKEY RRset without signing with
// it yet. Only one pre-published key at a time.
func (r *KeyRollover) PrePublish(priv ed25519.PrivateKey) error {
	if len(priv) == 0 {
		return errors.New("dns: empty rollover key")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.keys {
		if k.State == KeyPrePublished {
			return errors.New("dns: a key is already pre-published")
		}
		if k.Key.Equal(priv) {
			return errors.New("dns: rollover key already present")
		}
	}
	r.keys = append(r.keys, RolloverKey{Key: priv, State: KeyPrePublished})
	return nil
}

// Activate promotes the pre-published key to active; previously
// active keys become retiring and keep signing (double-signature
// overlap) until RetireOld.
func (r *KeyRollover) Activate() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	found := false
	for i := range r.keys {
		if r.keys[i].State == KeyPrePublished {
			r.keys[i].State = KeyActive
			found = true
		} else if r.keys[i].State == KeyActive {
			r.keys[i].State = KeyRetiring
		}
	}
	if !found {
		return errors.New("dns: no pre-published key to activate")
	}
	return nil
}

// RetireOld removes retiring keys from DNSKEY and signing. It
// refuses to remove the last signing key.
func (r *KeyRollover) RetireOld() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var kept []RolloverKey
	removed := 0
	for _, k := range r.keys {
		if k.State == KeyRetiring {
			removed++
			continue
		}
		kept = append(kept, k)
	}
	if removed == 0 {
		return errors.New("dns: no retiring key")
	}
	signing := 0
	for _, k := range kept {
		if k.State == KeyActive {
			signing++
		}
	}
	if signing == 0 {
		return errors.New("dns: refusing to retire the last active key")
	}
	r.keys = kept
	return nil
}

// Keys returns a snapshot of keys and states.
func (r *KeyRollover) Keys() []RolloverKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RolloverKey(nil), r.keys...)
}

func (r *KeyRollover) published() []ed25519.PrivateKey {
	var out []ed25519.PrivateKey
	for _, k := range r.Keys() {
		out = append(out, k.Key) // all states are published
	}
	return out
}

func (r *KeyRollover) signing() []ed25519.PrivateKey {
	var out []ed25519.PrivateKey
	for _, k := range r.Keys() {
		if k.State == KeyActive || k.State == KeyRetiring {
			out = append(out, k.Key)
		}
	}
	return out
}

// publishedKeys / signingKeys resolve Options key configuration.
func publishedKeys(opts Options) []ed25519.PrivateKey {
	if opts.Rollover != nil {
		return opts.Rollover.published()
	}
	if len(opts.DNSSECKey) > 0 {
		return []ed25519.PrivateKey{opts.DNSSECKey}
	}
	return nil
}

func signingKeys(opts Options) []ed25519.PrivateKey {
	if opts.Rollover != nil {
		return opts.Rollover.signing()
	}
	if len(opts.DNSSECKey) > 0 {
		return []ed25519.PrivateKey{opts.DNSSECKey}
	}
	return nil
}

func hasSigningKey(opts Options) bool { return len(signingKeys(opts)) > 0 }

// ---- NSEC (RFC 4034 §4.1) ----

// canonicalLess is RFC 4034 §6.1 canonical DNS name ordering:
// compare label by label from the root, each label as an unsigned
// left-to-right octet string, shorter label first on a prefix.
func canonicalLess(a, b string) bool {
	la := strings.Split(strings.ToLower(strings.TrimSuffix(a, ".")), ".")
	lb := strings.Split(strings.ToLower(strings.TrimSuffix(b, ".")), ".")
	if a == "" {
		la = nil
	}
	if b == "" {
		lb = nil
	}
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if la[i] != lb[j] {
			return la[i] < lb[j]
		}
	}
	return len(la) < len(lb)
}

// nsecBitmap encodes the type bitmap windows (RFC 4034 §4.1.2).
func nsecBitmap(types []uint16) []byte {
	windows := map[int][]byte{}
	maxBit := map[int]int{}
	for _, t := range types {
		w := int(t) / 256
		bit := int(t) % 256
		if windows[w] == nil {
			windows[w] = make([]byte, 32)
		}
		windows[w][bit/8] |= 1 << (7 - uint(bit%8))
		if bit > maxBit[w] {
			maxBit[w] = bit
		}
	}
	var wins []int
	for w := range windows {
		wins = append(wins, w)
	}
	sort.Ints(wins)
	var out []byte
	for _, w := range wins {
		n := maxBit[w]/8 + 1
		out = append(out, byte(w), byte(n))
		out = append(out, windows[w][:n]...)
	}
	return out
}

// NSECRDATA builds NSEC RDATA: next owner name (uncompressed)
// plus the type bitmap.
func NSECRDATA(next string, types []uint16) []byte {
	enc, err := encodeName(next)
	if err != nil {
		enc = []byte{0}
	}
	return append(enc, nsecBitmap(types)...)
}

// zoneOwners returns owner name -> set of types present, for zone
// records at or below origin.
func zoneOwners(opts Options) map[string]map[uint16]bool {
	origin := strings.ToLower(strings.TrimSuffix(opts.DNSSECOrigin, "."))
	owners := map[string]map[uint16]bool{}
	for _, rec := range opts.Zone {
		name := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
		if origin != "" && name != origin && !strings.HasSuffix(name, "."+origin) {
			continue
		}
		typ, ok := typeByName(rec.Type)
		if !ok {
			continue
		}
		if owners[name] == nil {
			owners[name] = map[uint16]bool{}
		}
		owners[name][typ] = true
	}
	return owners
}

func sortedOwners(owners map[string]map[uint16]bool) []string {
	names := make([]string, 0, len(owners))
	for n := range owners {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return canonicalLess(names[i], names[j]) })
	return names
}

// nsecAnswer builds the NSEC RR for owner (next name wraps to the
// first owner). The bitmap includes NSEC and, when signing is
// configured, RRSIG (and DNSKEY at the apex when keys exist).
func nsecAnswer(q *query, opts Options, owner string) (answer, bool) {
	owners := zoneOwners(opts)
	if _, ok := owners[owner]; !ok {
		return answer{}, false
	}
	names := sortedOwners(owners)
	next := names[0]
	for i, n := range names {
		if n == owner && i+1 < len(names) {
			next = names[i+1]
		}
	}
	typeSet := map[uint16]bool{TypeNSEC: true}
	for t := range owners[owner] {
		typeSet[t] = true
	}
	if hasSigningKey(opts) {
		typeSet[TypeRRSIG] = true
		origin := strings.ToLower(strings.TrimSuffix(opts.DNSSECOrigin, "."))
		if owner == origin && len(publishedKeys(opts)) > 0 {
			typeSet[TypeDNSKEY] = true
		}
	}
	var types []uint16
	for t := range typeSet {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	a, err := makeAnswer(q.name, owner, TypeNSEC, defaultTTL, NSECRDATA(next, types))
	return a, err == nil
}

// coveringNSEC returns the NSEC whose owner < name < next owner
// (the authenticated-denial proof for a missing name).
func coveringNSEC(q *query, opts Options, name string) (answer, bool) {
	names := sortedOwners(zoneOwners(opts))
	if len(names) == 0 {
		return answer{}, false
	}
	// The covering owner is the greatest owner canonically below
	// name, wrapping to the last owner.
	owner := names[len(names)-1]
	for _, n := range names {
		if canonicalLess(n, name) {
			owner = n
		}
	}
	return nsecAnswer(q, opts, owner)
}

func zoneSOA(q *query, opts Options) (answer, bool) {
	origin := strings.ToLower(strings.TrimSuffix(opts.DNSSECOrigin, "."))
	for _, rec := range opts.Zone {
		if strings.ToLower(strings.TrimSuffix(rec.Name, ".")) != origin {
			continue
		}
		if typ, ok := typeByName(rec.Type); !ok || typ != TypeSOA {
			continue
		}
		rdata, err := rdataFor(TypeSOA, rec.Data)
		if err != nil {
			continue
		}
		ttl := rec.TTL
		if ttl == 0 {
			ttl = defaultTTL
		}
		// Negative-response SOA TTL: min(SOA TTL, SOA MINIMUM)
		// (RFC 2308); MINIMUM is the last SOA field.
		if fields := strings.Fields(rec.Data); len(fields) == 7 {
			if minimum, err := strconv.ParseUint(fields[6], 10, 32); err == nil &&
				uint32(minimum) < ttl {
				ttl = uint32(minimum)
			}
		}
		a, err := makeAnswer(q.name, rec.Name, TypeSOA, ttl, rdata)
		return a, err == nil
	}
	return answer{}, false
}

func inZone(name, origin string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	origin = strings.ToLower(strings.TrimSuffix(origin, "."))
	return origin != "" && (name == origin || strings.HasSuffix(name, "."+origin))
}

// zoneSpecialResponse handles, for a configured zone+origin:
// delegation referrals (NS authority + DS/glue additional),
// authenticated NXDOMAIN/NODATA (SOA+NSEC authority). ok=false
// means normal processing (local answers / handler).
func zoneSpecialResponse(q *query, opts Options, limit int) ([]byte, bool) {
	if len(opts.Zone) == 0 || opts.DNSSECOrigin == "" || !inZone(q.name, opts.DNSSECOrigin) {
		return nil, false
	}
	name := strings.ToLower(strings.TrimSuffix(q.name, "."))
	origin := strings.ToLower(strings.TrimSuffix(opts.DNSSECOrigin, "."))
	owners := zoneOwners(opts)

	// Delegation: NS below the apex (at or above the query name).
	// DS queries at the delegation are answered by the parent
	// (localAnswers); everything else is a referral.
	delegation := ""
	for n := name; n != origin && strings.HasSuffix(n, "."+origin); {
		if owners[n][TypeNS] {
			delegation = n
			break
		}
		i := strings.Index(n, ".")
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	if delegation != "" && !(delegation == name && q.qtype == TypeDS) {
		name = delegation
		var authority, additional []answer
		for _, rec := range opts.Zone {
			rn := strings.ToLower(strings.TrimSuffix(rec.Name, "."))
			typ, ok := typeByName(rec.Type)
			if !ok {
				continue
			}
			ttl := rec.TTL
			if ttl == 0 {
				ttl = defaultTTL
			}
			mk := func() (answer, bool) {
				rdata, err := rdataFor(typ, rec.Data)
				if err != nil {
					return answer{}, false
				}
				a, err := makeAnswer(q.name, rec.Name, typ, ttl, rdata)
				return a, err == nil
			}
			switch {
			case rn == name && typ == TypeNS:
				if a, ok := mk(); ok {
					authority = append(authority, a)
					// Glue: A/AAAA for the NS target in-zone.
					for _, g := range opts.Zone {
						gt, gok := typeByName(g.Type)
						if gok && (gt == TypeA || gt == TypeAAAA) &&
							strings.EqualFold(strings.TrimSuffix(g.Name, "."), strings.TrimSuffix(rec.Data, ".")) {
							if rd, err := rdataFor(gt, g.Data); err == nil {
								gttl := g.TTL
								if gttl == 0 {
									gttl = defaultTTL
								}
								if ga, err := makeAnswer(q.name, g.Name, gt, gttl, rd); err == nil {
									additional = append(additional, ga)
								}
							}
						}
					}
				}
			case rn == name && typ == TypeDS:
				if a, ok := mk(); ok {
					additional = append(additional, a)
				}
			}
		}
		return buildResponseSections(q, rcodeNoError, nil, authority, additional, limit, 0, opts, false, false), true
	}

	types, exists := owners[name]
	if exists {
		if types[q.qtype] || q.qtype == TypeNSEC ||
			(q.qtype == TypeDNSKEY && name == origin && len(publishedKeys(opts)) > 0) {
			return nil, false // localAnswers serves it
		}
		// NODATA: SOA + NSEC at the owner in authority.
		var authority []answer
		if soa, ok := zoneSOA(q, opts); ok {
			authority = append(authority, soa)
		}
		if q.edns != nil && q.edns.do {
			if nsec, ok := nsecAnswer(q, opts, name); ok {
				authority = append(authority, nsec)
			}
		}
		return buildResponseSections(q, rcodeNoError, nil, authority, nil, limit, 0, opts, true, true), true
	}
	// NXDOMAIN with covering NSEC proof.
	var authority []answer
	if soa, ok := zoneSOA(q, opts); ok {
		authority = append(authority, soa)
	}
	if q.edns != nil && q.edns.do {
		if nsec, ok := coveringNSEC(q, opts, name); ok {
			authority = append(authority, nsec)
		}
	}
	return buildResponseSections(q, rcodeNXDomain, nil, authority, nil, limit, 0, opts, true, true), true
}
