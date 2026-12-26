package sip

// REGISTER registrar subset (RFC 3261 §10) with digest-challenge
// integration (auth.go), and presence SUBSCRIBE/NOTIFY subset
// (RFC 3856 / 3863 PIDF).
//
// INVITE forking to bindings lives in fork.go; outbound flows and
// GRUU (RFC 5626/5627) in outbound.go. Honest limits: bindings and
// subscriptions are in-memory only, no service-route, presence is a
// single presentity store with no watcher authorization or partial
// notifications, and PIDF carries basic status/contact/note only.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ContactBinding is one registered contact for an address-of-record.
type ContactBinding struct {
	AOR       string  // address-of-record URI (To header URI)
	Contact   string  // contact URI
	Q         float64 // q value, 0..1 (default 1)
	ExpiresAt time.Time
	CallID    string
	CSeq      int
	// Outbound/GRUU (outbound.go), set when the REGISTER carried
	// Supported: outbound/gruu and a +sip.instance contact param.
	InstanceID string // +sip.instance value (URN, as sent)
	RegID      string // reg-id contact param (RFC 5626)
	FlowToken  string // opaque flow token for Path routing
	PublicGRUU string // RFC 5627 public GRUU, when assigned
	TempGRUU   string // RFC 5627 temporary GRUU, when assigned
}

// Contact is a parsed Contact header value with its parameters.
type Contact struct {
	URI     string
	Q       float64
	HasQ    bool
	Expires int // seconds; -1 = not present
	Star    bool
	Params  map[string]string
}

// ParseContacts parses all Contact header values of a message,
// splitting on top-level commas (commas inside <> or quotes do not
// split).
func ParseContacts(m *Message) ([]Contact, error) {
	var out []Contact
	for _, value := range m.Headers["Contact"] {
		for _, part := range splitTopLevel(value, ',') {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			c, err := parseContact(part)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			if i == 0 || s[i-1] != '\\' {
				inQuote = !inQuote
			}
		case '<':
			if !inQuote {
				depth++
			}
		case '>':
			if !inQuote && depth > 0 {
				depth--
			}
		default:
			if s[i] == sep && depth == 0 && !inQuote {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func parseContact(part string) (Contact, error) {
	c := Contact{Q: 1, Expires: -1, Params: map[string]string{}}
	rest := part
	if strings.HasPrefix(strings.TrimSpace(part), "*") {
		c.Star = true
		rest = strings.TrimSpace(part)[1:]
	} else {
		c.URI = HeaderURI(part)
		if c.URI == "" {
			return c, malformed("contact without URI: %q", part)
		}
		// Parameters live after the closing > (or after the URI).
		if i := strings.Index(part, ">"); i >= 0 {
			rest = part[i+1:]
		} else if i := strings.Index(part, ";"); i >= 0 {
			rest = part[i:]
		} else {
			rest = ""
		}
	}
	for _, param := range strings.Split(rest, ";") {
		param = strings.TrimSpace(param)
		if param == "" {
			continue
		}
		key, value, _ := strings.Cut(param, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.Trim(strings.TrimSpace(value), "\"")
		c.Params[key] = value
		switch key {
		case "q":
			q, err := strconv.ParseFloat(value, 64)
			if err != nil || q < 0 || q > 1 {
				return c, malformed("bad contact q value %q", value)
			}
			c.Q, c.HasQ = q, true
		case "expires":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return c, malformed("bad contact expires %q", value)
			}
			c.Expires = n
		}
	}
	return c, nil
}

// String renders the binding as a Contact header value with q and
// remaining expires, as returned in a 200 OK to REGISTER.
func (b ContactBinding) String(now time.Time) string {
	remaining := int(b.ExpiresAt.Sub(now).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	out := fmt.Sprintf("<%s>;expires=%d;q=%s", b.Contact, remaining,
		strconv.FormatFloat(b.Q, 'f', -1, 64))
	if b.InstanceID != "" {
		out += fmt.Sprintf(`;+sip.instance=%q`, b.InstanceID)
	}
	if b.RegID != "" {
		out += ";reg-id=" + b.RegID
	}
	if b.PublicGRUU != "" {
		out += fmt.Sprintf(`;pub-gruu=%q`, b.PublicGRUU)
	}
	if b.TempGRUU != "" {
		out += fmt.Sprintf(`;temp-gruu=%q`, b.TempGRUU)
	}
	return out
}

// Registrar is an in-memory REGISTER registrar.
type Registrar struct {
	// Realm for digest challenges; default "sutra".
	Realm string
	// Users maps username -> password for digest authentication.
	// When nil, REGISTER is accepted without authentication. When
	// set, an unauthenticated REGISTER gets a 401 challenge and the
	// retry must carry a valid Authorization for a known user.
	Users map[string]string
	// Expiry bounds in seconds; zero values default to
	// Default 3600, Max 86400, Min 60.
	DefaultExpires int
	MaxExpires     int
	MinExpires     int
	// Clock supplies "now"; nil means time.Now. Set before use.
	Clock func() time.Time
	// NonceFunc generates challenge nonces; nil means crypto/rand.
	NonceFunc func() string
	// PathURI, when set, is returned in a Path header (with the
	// flow token as a URI parameter) for outbound REGISTERs
	// (RFC 5626/3327). Empty disables Path insertion; Require:
	// outbound is still answered.
	PathURI string
	// FlowSecret authenticates flow tokens; nil generates a random
	// per-registrar secret on first use.
	FlowSecret []byte
	// Flows, when set, receives a Register for each outbound flow.
	Flows *FlowTable

	mu       sync.Mutex
	bindings map[string]map[string]*ContactBinding // AOR -> contact -> binding
	lastCSeq map[string]int                        // AOR|CallID -> CSeq
	nonces   map[string]time.Time                  // issued nonce -> expiry
}

func (r *Registrar) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Registrar) realm() string {
	if r.Realm != "" {
		return r.Realm
	}
	return "sutra"
}

func (r *Registrar) expiryBounds() (def, max, min int) {
	def, max, min = r.DefaultExpires, r.MaxExpires, r.MinExpires
	if def == 0 {
		def = 3600
	}
	if max == 0 {
		max = 86400
	}
	if min == 0 {
		min = 60
	}
	return def, max, min
}

func (r *Registrar) newNonce() string {
	if r.NonceFunc != nil {
		return r.NonceFunc()
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", r.now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// challenge builds a 401 response with a fresh digest challenge and
// remembers the nonce (10-minute validity) for verification.
func (r *Registrar) challenge(req *Message, stale bool) *Message {
	nonce := r.newNonce()
	r.mu.Lock()
	if r.nonces == nil {
		r.nonces = map[string]time.Time{}
	}
	r.nonces[nonce] = r.now().Add(10 * time.Minute)
	r.mu.Unlock()
	ch := NewDigestChallenge(r.realm(), nonce)
	ch.Stale = stale
	resp := BuildResponse(req, 401, nil, "")
	resp.SetHeader("WWW-Authenticate", ch.String())
	return resp
}

// authenticate checks the Authorization header. It returns a response
// to send (401) or nil when the request is authenticated / auth is
// not configured.
func (r *Registrar) authenticate(req *Message) *Message {
	if r.Users == nil {
		return nil
	}
	authHeader := req.Header("Authorization")
	if authHeader == "" {
		return r.challenge(req, false)
	}
	auth, err := ParseDigestAuthorization(authHeader)
	if err != nil {
		return r.challenge(req, false)
	}
	password, known := r.Users[auth.Username]
	if !known || auth.Realm != r.realm() {
		return r.challenge(req, false)
	}
	r.mu.Lock()
	expiry, issued := r.nonces[auth.Nonce]
	r.mu.Unlock()
	if !issued || r.now().After(expiry) {
		return r.challenge(req, true) // stale nonce: re-challenge
	}
	if !VerifyDigest(auth, password, "REGISTER", auth.Nonce) {
		return r.challenge(req, false)
	}
	return nil
}

// HandleRegister processes one REGISTER request and returns the
// response: 401 challenge (when Users is configured and auth is
// missing/invalid), 423 Interval Too Brief (requested expiry below
// MinExpires), 400 for malformed requests, or 200 OK listing the
// AOR's current bindings with remaining expiry and q values.
// Contact: * with Expires: 0 removes all bindings for the AOR; a
// contact with expires=0 removes just that binding.
func (r *Registrar) HandleRegister(req *Message) *Message {
	if req == nil || req.IsResponse || req.Method != "REGISTER" {
		return nil
	}
	if resp := r.authenticate(req); resp != nil {
		return resp
	}
	aor := HeaderURI(req.Header("To"))
	if aor == "" {
		return BuildResponse(req, 400, nil, "")
	}
	contacts, err := ParseContacts(req)
	if err != nil || len(contacts) == 0 {
		return BuildResponse(req, 400, nil, "")
	}
	cseq, _, err := parseCSeq(req.Header("CSeq"))
	if err != nil {
		return BuildResponse(req, 400, nil, "")
	}
	def, maxExp, minExp := r.expiryBounds()
	headerExpires := -1
	if v := req.Header("Expires"); v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return BuildResponse(req, 400, nil, "")
		}
		headerExpires = n
	}
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bindings == nil {
		r.bindings = map[string]map[string]*ContactBinding{}
		r.lastCSeq = map[string]int{}
	}
	// CSeq ordering per Call-ID: an older REGISTER must not overwrite
	// newer bindings (RFC 3261 §10.3 step 6).
	cseqKey := aor + "|" + req.Header("Call-ID")
	if last, ok := r.lastCSeq[cseqKey]; ok && cseq <= last {
		return BuildResponse(req, 400, nil, "")
	}
	// Resolve expiries first; a too-brief request changes nothing.
	type resolved struct {
		contact Contact
		expires int
	}
	var plan []resolved
	for _, c := range contacts {
		expires := c.Expires
		if expires < 0 {
			expires = headerExpires
		}
		if expires < 0 {
			expires = def
		}
		if expires > 0 && expires < minExp {
			resp := BuildResponse(req, 423, nil, "")
			resp.SetHeader("Min-Expires", strconv.Itoa(minExp))
			return resp
		}
		if expires > maxExp {
			expires = maxExp
		}
		plan = append(plan, resolved{c, expires})
	}
	r.lastCSeq[cseqKey] = cseq
	byContact := r.bindings[aor]
	if byContact == nil {
		byContact = map[string]*ContactBinding{}
		r.bindings[aor] = byContact
	}
	for _, p := range plan {
		if p.contact.Star {
			if p.expires == 0 {
				// Remove all bindings for the AOR.
				for uri := range byContact {
					delete(byContact, uri)
				}
			}
			continue
		}
		if p.expires == 0 {
			delete(byContact, p.contact.URI)
			continue
		}
		binding := &ContactBinding{
			AOR: aor, Contact: p.contact.URI, Q: p.contact.Q,
			ExpiresAt: now.Add(time.Duration(p.expires) * time.Second),
			CallID:    req.Header("Call-ID"), CSeq: cseq,
			InstanceID: p.contact.Params["+sip.instance"],
			RegID:      p.contact.Params["reg-id"],
		}
		if binding.InstanceID != "" && supportedHas(req, "outbound") {
			binding.FlowToken = MakeFlowToken(r.flowSecretLocked(),
				binding.InstanceID, binding.Contact)
			if r.Flows != nil {
				r.Flows.Register(binding.InstanceID, binding.RegID,
					binding.Contact, binding.FlowToken)
			}
		}
		if binding.InstanceID != "" && supportedHas(req, "gruu") {
			binding.PublicGRUU = PublicGRUU(aor, binding.InstanceID)
			// Reuse the temp GRUU of a previous binding for the
			// same contact+instance so refreshes are stable.
			if old, ok := byContact[p.contact.URI]; ok &&
				old.InstanceID == binding.InstanceID && old.TempGRUU != "" {
				binding.TempGRUU = old.TempGRUU
			} else {
				binding.TempGRUU = TempGRUU(aor, "")
			}
		}
		byContact[p.contact.URI] = binding
	}
	resp := BuildResponse(req, 200, nil, "")
	resp.SetHeader("Date", now.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	if supportedHas(req, "outbound") {
		resp.SetHeader("Require", "outbound")
		if r.PathURI != "" {
			for _, b := range r.lookupLocked(aor, now) {
				if b.FlowToken != "" {
					resp.SetHeader("Path", "<"+r.PathURI+
						";flow-token="+b.FlowToken+";lr>")
					break
				}
			}
		}
	}
	if supportedHas(req, "gruu") {
		resp.SetHeader("Supported", "gruu")
	}
	for _, b := range r.lookupLocked(aor, now) {
		if _, ok := resp.Headers["Contact"]; !ok {
			resp.Order = append(resp.Order, "Contact")
		}
		resp.Headers["Contact"] = append(resp.Headers["Contact"], b.String(now))
	}
	return resp
}

func (r *Registrar) lookupLocked(aor string, now time.Time) []ContactBinding {
	var out []ContactBinding
	for uri, b := range r.bindings[aor] {
		if !now.Before(b.ExpiresAt) {
			delete(r.bindings[aor], uri)
			continue
		}
		out = append(out, *b)
	}
	// Highest q first; ties broken by contact URI for determinism.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Q != out[j].Q {
			return out[i].Q > out[j].Q
		}
		return out[i].Contact < out[j].Contact
	})
	return out
}

// Lookup returns the AOR's live bindings, highest q first.
func (r *Registrar) Lookup(aor string) []ContactBinding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookupLocked(aor, r.now())
}

// Resolve returns the best (highest-q) contact URI for an AOR.
func (r *Registrar) Resolve(aor string) (string, bool) {
	bindings := r.Lookup(aor)
	if len(bindings) == 0 {
		return "", false
	}
	return bindings[0].Contact, true
}

// --- Presence (RFC 3856 SUBSCRIBE/NOTIFY, RFC 3863 PIDF) ---

// PresenceTuple is one PIDF <tuple>: a contact with basic status.
type PresenceTuple struct {
	ID       string
	Status   string // "open" or "closed"
	Contact  string // contact URI
	Priority float64
	Note     string
}

// Presence is a PIDF presence document for one presentity.
type Presence struct {
	Entity string // presentity URI
	Tuples []PresenceTuple
	Note   string // document-level note
}

// BuildPIDF renders the document as application/pidf+xml.
func (p *Presence) BuildPIDF() []byte {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&sb, `<presence xmlns="urn:ietf:params:xml:ns:pidf" entity=%q>`+"\n",
		xmlAttrEscape(p.Entity))
	for _, t := range p.Tuples {
		id := t.ID
		if id == "" {
			id = "t1"
		}
		status := t.Status
		if status == "" {
			status = "open"
		}
		fmt.Fprintf(&sb, `  <tuple id=%q>`+"\n", xmlAttrEscape(id))
		fmt.Fprintf(&sb, "    <status><basic>%s</basic></status>\n",
			xmlEscape(status))
		if t.Contact != "" {
			priority := ""
			if t.Priority != 0 {
				priority = fmt.Sprintf(` priority=%q`,
					strconv.FormatFloat(t.Priority, 'f', -1, 64))
			}
			fmt.Fprintf(&sb, "    <contact%s>%s</contact>\n",
				priority, xmlEscape(t.Contact))
		}
		if t.Note != "" {
			fmt.Fprintf(&sb, "    <note>%s</note>\n", xmlEscape(t.Note))
		}
		sb.WriteString("  </tuple>\n")
	}
	if p.Note != "" {
		fmt.Fprintf(&sb, "  <note>%s</note>\n", xmlEscape(p.Note))
	}
	sb.WriteString("</presence>\n")
	return []byte(sb.String())
}

// xmlAttrEscape escapes a value for use inside a double-quoted XML
// attribute (the caller adds the quotes via %q, so quotes themselves
// are escaped here to keep %q from breaking out).
func xmlAttrEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;",
		`"`, "&quot;")
	return r.Replace(s)
}

func xmlEscape(s string) string {
	var sb strings.Builder
	_ = xml.EscapeText(&sb, []byte(s))
	return sb.String()
}

type pidfDocument struct {
	XMLName xml.Name `xml:"presence"`
	Entity  string   `xml:"entity,attr"`
	Tuples  []struct {
		ID     string `xml:"id,attr"`
		Status struct {
			Basic string `xml:"basic"`
		} `xml:"status"`
		Contact *struct {
			Priority float64 `xml:"priority,attr"`
			URI      string  `xml:",chardata"`
		} `xml:"contact"`
		Note string `xml:"note"`
	} `xml:"tuple"`
	Note string `xml:"note"`
}

// ParsePIDF parses an application/pidf+xml body.
func ParsePIDF(body []byte) (*Presence, error) {
	var doc pidfDocument
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, malformed("bad PIDF body: %v", err)
	}
	p := &Presence{Entity: doc.Entity, Note: strings.TrimSpace(doc.Note)}
	for _, t := range doc.Tuples {
		tuple := PresenceTuple{
			ID:     t.ID,
			Status: strings.TrimSpace(t.Status.Basic),
			Note:   strings.TrimSpace(t.Note),
		}
		if t.Contact != nil {
			tuple.Contact = strings.TrimSpace(t.Contact.URI)
			tuple.Priority = t.Contact.Priority
		}
		p.Tuples = append(p.Tuples, tuple)
	}
	return p, nil
}

// Subscription is one presence subscription dialog.
type Subscription struct {
	ID         string // Call-ID + From tag
	Presentity string // watched URI (To)
	Watcher    string // subscriber URI (From)
	Contact    string // where NOTIFYs go
	ExpiresAt  time.Time
	CallID     string
	FromTag    string
	ToTag      string
	// CSeq counters for NOTIFYs we send.
	notifyCSeq int
}

// PresenceServer holds presentity state and subscriptions and builds
// NOTIFYs. Safe for concurrent use.
type PresenceServer struct {
	// DefaultExpires for subscriptions without an Expires header
	// (seconds; default 3600).
	DefaultExpires int
	Clock          func() time.Time

	mu            sync.Mutex
	presentities  map[string]*Presence
	subscriptions map[string]*Subscription
	tagSeq        int
}

func (s *PresenceServer) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// SetPresence stores the presentity's state and returns NOTIFY
// messages for every live subscriber of that presentity.
func (s *PresenceServer) SetPresence(p *Presence) []*Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.presentities == nil {
		s.presentities = map[string]*Presence{}
	}
	cp := *p
	cp.Tuples = append([]PresenceTuple(nil), p.Tuples...)
	s.presentities[p.Entity] = &cp
	var out []*Message
	now := s.now()
	for id, sub := range s.subscriptions {
		if sub.Presentity != p.Entity {
			continue
		}
		if !now.Before(sub.ExpiresAt) {
			delete(s.subscriptions, id)
			continue
		}
		out = append(out, s.buildNotifyLocked(sub, &cp, now))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Header("To") < out[j].Header("To")
	})
	return out
}

// PresenceOf returns the stored presence for a presentity (a default
// closed document when unknown).
func (s *PresenceServer) PresenceOf(entity string) *Presence {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.presentities[entity]; ok {
		cp := *p
		cp.Tuples = append([]PresenceTuple(nil), p.Tuples...)
		return &cp
	}
	return &Presence{Entity: entity,
		Tuples: []PresenceTuple{{ID: "t1", Status: "closed"}}}
}

// HandleSubscribe processes a SUBSCRIBE for Event: presence. It
// returns the response (200, or 489 Bad Event / 400) and, on success
// with a live subscription, the initial NOTIFY carrying current
// state. Expires: 0 removes the subscription (final NOTIFY with
// Subscription-State: terminated;reason=timeout is still returned).
func (s *PresenceServer) HandleSubscribe(req *Message) (resp, notify *Message) {
	if req == nil || req.IsResponse || req.Method != "SUBSCRIBE" {
		return nil, nil
	}
	event := strings.ToLower(strings.TrimSpace(
		strings.Split(req.Header("Event"), ";")[0]))
	if event != "presence" {
		resp = BuildResponse(req, 489, nil, "")
		resp.SetHeader("Allow-Events", "presence")
		return resp, nil
	}
	presentity := HeaderURI(req.Header("To"))
	watcher := HeaderURI(req.Header("From"))
	fromTag := HeaderTag(req.Header("From"))
	callID := req.Header("Call-ID")
	if presentity == "" || callID == "" || fromTag == "" {
		return BuildResponse(req, 400, nil, ""), nil
	}
	expires := s.DefaultExpires
	if expires == 0 {
		expires = 3600
	}
	if v := req.Header("Expires"); v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return BuildResponse(req, 400, nil, ""), nil
		}
		expires = n
	}
	contact := ""
	if contacts, err := ParseContacts(req); err == nil && len(contacts) > 0 {
		contact = contacts[0].URI
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subscriptions == nil {
		s.subscriptions = map[string]*Subscription{}
	}
	id := callID + "|" + fromTag
	sub, existing := s.subscriptions[id]
	if !existing {
		s.tagSeq++
		sub = &Subscription{
			ID: id, Presentity: presentity, Watcher: watcher,
			CallID: callID, FromTag: fromTag,
			ToTag: fmt.Sprintf("sutra-pres-%d", s.tagSeq),
		}
		s.subscriptions[id] = sub
	}
	sub.Contact = contact
	sub.ExpiresAt = now.Add(time.Duration(expires) * time.Second)

	resp = BuildResponse(req, 200, nil, "")
	// BuildResponse adds a generic To tag; replace with the dialog tag.
	to := req.Header("To")
	if !strings.Contains(to, "tag=") {
		to += ";tag=" + sub.ToTag
	}
	resp.SetHeader("To", to)
	resp.SetHeader("Expires", strconv.Itoa(expires))

	presence := s.presentities[presentity]
	if presence == nil {
		presence = &Presence{Entity: presentity,
			Tuples: []PresenceTuple{{ID: "t1", Status: "closed"}}}
	}
	notify = s.buildNotifyLocked(sub, presence, now)
	if expires == 0 {
		notify.SetHeader("Subscription-State", "terminated;reason=timeout")
		delete(s.subscriptions, id)
	}
	return resp, notify
}

func (s *PresenceServer) buildNotifyLocked(sub *Subscription, p *Presence, now time.Time) *Message {
	sub.notifyCSeq++
	remaining := int(sub.ExpiresAt.Sub(now).Seconds())
	if remaining < 0 {
		remaining = 0
	}
	uri := sub.Contact
	if uri == "" {
		uri = sub.Watcher
	}
	m := &Message{Method: "NOTIFY", URI: uri, Version: "SIP/2.0",
		Headers: map[string][]string{}, Body: p.BuildPIDF()}
	m.SetHeader("Via", "SIP/2.0/UDP sutra.invalid;branch=z9hG4bK-pres-"+sub.ToTag+
		"-"+strconv.Itoa(sub.notifyCSeq))
	m.SetHeader("From", fmt.Sprintf("<%s>;tag=%s", sub.Presentity, sub.ToTag))
	m.SetHeader("To", fmt.Sprintf("<%s>;tag=%s", sub.Watcher, sub.FromTag))
	m.SetHeader("Call-ID", sub.CallID)
	m.SetHeader("CSeq", fmt.Sprintf("%d NOTIFY", sub.notifyCSeq))
	m.SetHeader("Event", "presence")
	m.SetHeader("Subscription-State",
		fmt.Sprintf("active;expires=%d", remaining))
	m.SetHeader("Content-Type", "application/pidf+xml")
	if sub.Contact != "" {
		// Contact of the notifier (presentity side), informational.
		m.SetHeader("Contact", "<"+sub.Presentity+">")
	}
	return m
}

// Subscriptions returns live subscriptions for a presentity.
func (s *PresenceServer) Subscriptions(presentity string) []Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []Subscription
	for id, sub := range s.subscriptions {
		if !now.Before(sub.ExpiresAt) {
			delete(s.subscriptions, id)
			continue
		}
		if presentity == "" || sub.Presentity == presentity {
			out = append(out, *sub)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ParsePresenceNotify parses a NOTIFY request carrying PIDF, returning
// the presence document and the Subscription-State header value.
func ParsePresenceNotify(m *Message) (*Presence, string, error) {
	if m == nil || m.IsResponse || m.Method != "NOTIFY" {
		return nil, "", malformed("not a NOTIFY request")
	}
	if ct := m.Header("Content-Type"); ct != "" &&
		!strings.HasPrefix(strings.ToLower(ct), "application/pidf+xml") {
		return nil, "", malformed("NOTIFY content type %q is not PIDF", ct)
	}
	p, err := ParsePIDF(m.Body)
	if err != nil {
		return nil, "", err
	}
	return p, m.Header("Subscription-State"), nil
}

// BuildSubscribe builds a client SUBSCRIBE for presence (helper for
// tests and simple clients).
func BuildSubscribe(presentity, watcher, contact, callID, fromTag string, expires int) *Message {
	m := &Message{Method: "SUBSCRIBE", URI: presentity, Version: "SIP/2.0",
		Headers: map[string][]string{}}
	m.SetHeader("Via", "SIP/2.0/UDP sutra.invalid;branch=z9hG4bK-sub-"+fromTag)
	m.SetHeader("From", fmt.Sprintf("<%s>;tag=%s", watcher, fromTag))
	m.SetHeader("To", "<"+presentity+">")
	m.SetHeader("Call-ID", callID)
	m.SetHeader("CSeq", "1 SUBSCRIBE")
	m.SetHeader("Event", "presence")
	m.SetHeader("Accept", "application/pidf+xml")
	if contact != "" {
		m.SetHeader("Contact", "<"+contact+">")
	}
	m.SetHeader("Expires", strconv.Itoa(expires))
	return m
}
