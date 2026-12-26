package sip

// SIP Outbound (RFC 5626) and GRUU (RFC 5627) subset.
//
// Outbound: when a REGISTER carries Supported: outbound plus a
// Contact with +sip.instance and reg-id, the registrar (registrar.go)
// records the instance/reg-id on the binding, answers Require:
// outbound, and — when Registrar.PathURI is set — a Path header
// carrying an opaque flow token the edge proxy can use to route
// requests back over the flow the REGISTER arrived on. Flow tokens
// here are HMAC-SHA256 over instance|contact (Registrar.FlowSecret;
// a random per-registrar secret is generated when unset), so they
// are unforgeable but stateless; FlowTable additionally tracks live
// flows with keepalive expiry for callers that want state.
//
// GRUU: when a REGISTER carries Supported: gruu and +sip.instance,
// each binding gets a public GRUU (<aor>;gr=<instance>) and a
// temporary GRUU (opaque user part at the AOR's domain, ;gr), both
// returned as Contact parameters in the 200 OK and resolvable back
// to the instance's contact via Registrar.ResolveGRUU.
//
// Honest limits: no actual flow/connection management (the caller
// owns sockets; keepalive payloads are provided as bytes), no
// Service-Route, temp GRUUs live as long as the binding (no separate
// temp-GRUU lifetime/rotation), and instance IDs are taken as sent
// (URN format is not validated beyond non-empty).

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// supportedHas reports whether a Supported/Require-style header lists
// the given option tag (comma-separated, case-insensitive).
func supportedHas(m *Message, tag string) bool {
	for _, v := range m.Headers["Supported"] {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), tag) {
				return true
			}
		}
	}
	return false
}

// MakeFlowToken builds an opaque RFC 5626 flow token binding an
// instance ID to a contact URI, authenticated with secret.
func MakeFlowToken(secret []byte, instanceID, contact string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(instanceID))
	mac.Write([]byte{0})
	mac.Write([]byte(contact))
	payload := instanceID + "|" + contact
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// ParseFlowToken verifies a flow token and returns its instance ID
// and contact. ok is false for a malformed or forged token.
func ParseFlowToken(secret []byte, token string) (instanceID, contact string, ok bool) {
	payloadB64, macB64, found := strings.Cut(token, ".")
	if !found {
		return "", "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", "", false
	}
	instanceID, contact, found = strings.Cut(string(payload), "|")
	if !found {
		return "", "", false
	}
	want := MakeFlowToken(secret, instanceID, contact)
	return instanceID, contact, hmac.Equal([]byte(want), []byte(token)) && macB64 != ""
}

// KeepalivePayload returns the RFC 5626 §3.5.1 keepalive bytes for a
// transport: double-CRLF for connection-oriented transports
// (tcp/tls/ws), a STUN Binding request (RFC 5389) for udp. The STUN
// transaction ID is random; use KeepalivePayloadWithID for tests.
func KeepalivePayload(transport string) []byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	return KeepalivePayloadWithID(transport, id)
}

// KeepalivePayloadWithID is KeepalivePayload with a caller-supplied
// STUN transaction ID (ignored for CRLF transports).
func KeepalivePayloadWithID(transport string, txnID [12]byte) []byte {
	switch strings.ToLower(transport) {
	case "udp":
		out := make([]byte, 20)
		binary.BigEndian.PutUint16(out[0:], 0x0001) // Binding request
		binary.BigEndian.PutUint16(out[2:], 0)      // length
		binary.BigEndian.PutUint32(out[4:], 0x2112a442)
		copy(out[8:], txnID[:])
		return out
	default: // tcp, tls, ws, wss, sctp: CRLF keepalive
		return []byte("\r\n\r\n")
	}
}

// IsKeepaliveResponse reports whether data is a keepalive response:
// a single CRLF (connection-oriented) or a STUN Binding success
// response (udp). A lone CRLF ping from the peer also matches; the
// RFC 5626 responder answers a double-CRLF ping with a single CRLF.
func IsKeepaliveResponse(transport string, data []byte) bool {
	if strings.EqualFold(transport, "udp") {
		return len(data) >= 20 &&
			binary.BigEndian.Uint16(data[0:]) == 0x0101 &&
			binary.BigEndian.Uint32(data[4:]) == 0x2112a442
	}
	return string(data) == "\r\n"
}

// Flow is one live outbound flow (RFC 5626): the connection a UA
// registered over, identified by instance + reg-id.
type Flow struct {
	InstanceID string
	RegID      string
	Contact    string
	Token      string
	LastSeen   time.Time // last REGISTER or keepalive
}

// FlowTable tracks live flows with keepalive-based expiry. Safe for
// concurrent use. The zero value is usable; Timeout defaults to
// 120s (RFC 5626 suggests keepalives well inside NAT bindings).
type FlowTable struct {
	Timeout time.Duration
	Clock   func() time.Time

	mu    sync.Mutex
	flows map[string]*Flow // instance|reg-id -> flow
}

func (t *FlowTable) now() time.Time {
	if t.Clock != nil {
		return t.Clock()
	}
	return time.Now()
}

func (t *FlowTable) timeout() time.Duration {
	if t.Timeout > 0 {
		return t.Timeout
	}
	return 120 * time.Second
}

// Register records (or refreshes) a flow and returns it.
func (t *FlowTable) Register(instanceID, regID, contact, token string) Flow {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flows == nil {
		t.flows = map[string]*Flow{}
	}
	f := &Flow{InstanceID: instanceID, RegID: regID, Contact: contact,
		Token: token, LastSeen: t.now()}
	t.flows[instanceID+"|"+regID] = f
	return *f
}

// Touch refreshes a flow's keepalive time. False when unknown.
func (t *FlowTable) Touch(instanceID, regID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.flows[instanceID+"|"+regID]
	if !ok {
		return false
	}
	f.LastSeen = t.now()
	return true
}

// Lookup returns the live flow for an instance (any reg-id; the
// most recently seen wins), expiring stale flows on the way.
func (t *FlowTable) Lookup(instanceID string) (Flow, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var best *Flow
	for key, f := range t.flows {
		if now.Sub(f.LastSeen) > t.timeout() {
			delete(t.flows, key)
			continue
		}
		if f.InstanceID == instanceID &&
			(best == nil || f.LastSeen.After(best.LastSeen)) {
			best = f
		}
	}
	if best == nil {
		return Flow{}, false
	}
	return *best, true
}

// Remove drops a flow (connection closed).
func (t *FlowTable) Remove(instanceID, regID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.flows, instanceID+"|"+regID)
}

// --- GRUU helpers (RFC 5627) ---

// PublicGRUU builds the public GRUU for an AOR + instance ID:
// the AOR with a gr parameter carrying the instance ID.
func PublicGRUU(aor, instanceID string) string {
	sep := ";"
	if strings.Contains(aor, ";") {
		sep = ";"
	}
	return aor + sep + "gr=" + url.QueryEscape(instanceID)
}

// TempGRUU builds an opaque temporary GRUU at the AOR's domain.
// The user part is random unless randHex is supplied (tests).
func TempGRUU(aor, randHex string) string {
	domain := "sutra.invalid"
	if i := strings.LastIndex(aor, "@"); i >= 0 {
		domain = aor[i+1:]
		// Strip any parameters/port path from the domain part.
		if j := strings.IndexAny(domain, ";>"); j >= 0 {
			domain = domain[:j]
		}
	}
	if randHex == "" {
		var b [12]byte
		_, _ = rand.Read(b[:])
		randHex = hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("sip:%s@%s;gr", randHex, domain)
}

// IsGRUU reports whether a URI carries a gr parameter.
func IsGRUU(uri string) bool {
	_, params := splitURIParams(uri)
	_, ok := params["gr"]
	return ok
}

// splitURIParams splits "sip:user@host;p=v;p2" into base and params.
func splitURIParams(uri string) (string, map[string]string) {
	base, rest, _ := strings.Cut(uri, ";")
	params := map[string]string{}
	if rest == "" {
		return base, params
	}
	for _, part := range strings.Split(rest, ";") {
		k, v, _ := strings.Cut(part, "=")
		if unesc, err := url.QueryUnescape(v); err == nil {
			v = unesc
		}
		params[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return base, params
}

// flowSecretLocked returns the registrar's flow-token secret,
// generating a random one on first use. Caller holds r.mu.
func (r *Registrar) flowSecretLocked() []byte {
	if len(r.FlowSecret) == 0 {
		r.FlowSecret = make([]byte, 32)
		if _, err := rand.Read(r.FlowSecret); err != nil {
			r.FlowSecret = []byte("sutra-flow-secret-fallback")
		}
	}
	return r.FlowSecret
}

// LookupInstance returns live bindings for an AOR registered by one
// instance ID (the GRUU routing target), highest q first.
func (r *Registrar) LookupInstance(aor, instanceID string) []ContactBinding {
	var out []ContactBinding
	for _, b := range r.Lookup(aor) {
		if b.InstanceID == instanceID {
			out = append(out, b)
		}
	}
	return out
}

// ResolveGRUU resolves a public or temporary GRUU to the contact of
// the instance it identifies. Public GRUUs are matched by their gr
// parameter against the AOR's bindings; temp GRUUs are matched
// verbatim across all AORs. Expired bindings do not resolve.
func (r *Registrar) ResolveGRUU(gruu string) (string, bool) {
	base, params := splitURIParams(gruu)
	gr, isGRUU := params["gr"]
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	// Temp GRUU: exact match anywhere.
	for aor := range r.bindings {
		for _, b := range r.lookupLocked(aor, now) {
			if b.TempGRUU != "" && b.TempGRUU == gruu {
				return b.Contact, true
			}
		}
	}
	if !isGRUU || gr == "" {
		return "", false
	}
	// Public GRUU: base is the AOR, gr is the instance ID.
	for _, b := range r.lookupLocked(base, now) {
		if b.InstanceID == gr {
			return b.Contact, true
		}
	}
	return "", false
}
