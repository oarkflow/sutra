// Package xmpp is an XMPP core subset (RFC 6120/6121): stream
// open/close with stream features, SASL PLAIN authentication
// (urn:ietf:params:xml:ns:xmpp-sasl) with stream restart, resource
// binding (urn:ietf:params:xml:ns:xmpp-bind), a per-user in-memory
// roster (jabber:iq:roster get/set), and message/presence/iq stanza
// routing to the handler (or echoed with from/to swapped when the
// handler is nil).
//
// v0.3.0 adds STARTTLS (Options.TLSConfig/RequireTLS), presence
// subscription negotiation + broadcast, roster pushes to bound
// resources, inter-client message/iq routing, a MUC subset, and a
// carbons subset (see xmpp_ext.go). Messages to a connected client
// are routed directly and do not reach the handler; messages to
// anyone else keep the handler/echo behaviour.
//
// v0.4.0 (xmpp_v040.go): SASL SCRAM-SHA-256 (Options.Passwords),
// stream management XEP-0198 (enable/resume, h counters, unacked
// resend), offline message storage with delivery on bind/resume,
// full carbons (sent/received to all carbon-enabled resources,
// private/no-copy suppression, carbons for offline-stored sends),
// and disco#info/items.
//
// Limits (not full XMPP compliance): authentication is optional
// unless Options.CheckAuth/Passwords or Options.RequireAuth is
// set; SCRAM has no channel binding (gs2 "n,," only, use
// STARTTLS); offline storage is in-memory and per bare JID.
package xmpp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol xmpp {
  version "rfc6120" tier "B" oracle "prosody"
  bearer tcp
  security sasl_plain
  framing xml_stream { stanza: message | presence | iq }
  session { stream_open -> sasl_plain -> stream_restart -> bind -> stanzas -> stream_close }
  map message -> pubsub.message(jid)
  map iq -> rpc.call
  map iq_bind -> session.bind(resource)
  map iq_roster -> roster.get_set(jid)
  compliance { unknown_fields: ignore }
}`

// Options tunes ServeWithOptions. The zero value is the default
// behaviour of Serve: SASL PLAIN is advertised and any credentials
// are accepted, and unauthenticated stanzas are allowed.
type Options struct {
	// CheckAuth, when set, validates SASL PLAIN credentials. It
	// receives the authcid exactly as sent (usually the bare JID or
	// its localpart). Setting it also requires authentication:
	// stanzas other than <auth/> before a successful SASL exchange
	// are answered with a not-authorized stream error.
	CheckAuth func(user, pass string) bool
	// RequireAuth requires a successful SASL exchange before
	// stanzas even when CheckAuth is nil (any credentials pass).
	RequireAuth bool
	// TLSConfig, when set, advertises STARTTLS
	// (urn:ietf:params:xml:ns:xmpp-tls) in stream features.
	TLSConfig *tls.Config
	// RequireTLS makes STARTTLS mandatory: features advertise it
	// as <required/> and stanzas before the upgrade get a stream
	// error. Implies TLSConfig must be set.
	RequireTLS bool
	// ConferenceDomain is the MUC host; empty means
	// "conference."+stream domain.
	ConferenceDomain string
	// Passwords maps usernames (localpart or bare JID) to
	// passwords. Setting it enables SASL SCRAM-SHA-256, makes
	// PLAIN check against it too, and requires authentication.
	Passwords map[string]string
	// DisableOfflineStorage turns off offline message storage
	// (messages to offline local users then fall through to the
	// handler/echo path as before).
	DisableOfflineStorage bool
	// OfflineMaxMessages caps stored messages per bare JID
	// (oldest dropped). 0 means 100, negative means unlimited.
	OfflineMaxMessages int
	// StreamResumeTimeout bounds how long a detached
	// stream-management session may be resumed. 0 means 5m.
	StreamResumeTimeout time.Duration
}

type stanza struct {
	XMLName   xml.Name
	To        string `xml:"to,attr"`
	From      string `xml:"from,attr"`
	Type      string `xml:"type,attr"`
	ID        string `xml:"id,attr"`
	Mechanism string `xml:"mechanism,attr"`
	// Stream-management attributes (XEP-0198).
	H      string `xml:"h,attr"`
	PrevID string `xml:"previd,attr"`
	Resume string `xml:"resume,attr"`
	Inner  string `xml:",innerxml"`
}

type rosterItem struct {
	JID          string
	Name         string
	Subscription string
	Groups       []string
}

type roster struct {
	items map[string]*rosterItem
	ver   int
}

type server struct {
	handler kernel.Handler
	opts    Options
	mu      sync.Mutex
	rosters map[string]*roster // bare JID -> roster
	seq     int                // stream ids / generated resources
	clients map[*conn]bool
	// subs[subscriber][publisher] = approved presence subscription
	subs    map[string]map[string]bool
	pending map[string]map[string]bool
	rooms   map[string]map[*conn]string // room bare JID -> occupant -> nick
	// offline holds stored messages per bare JID (xmpp_v040.go).
	offline map[string][]offlineMessage
	// smSessions holds detached resumable sessions by SM id.
	smSessions map[string]*smSession
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{handler: h, opts: opts, rosters: map[string]*roster{}, clients: map[*conn]bool{},
		offline: map[string][]offlineMessage{}, smSessions: map[string]*smSession{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go (&conn{nc: c, srv: s, domain: "sutra"}).serve()
		}
	}()
	return ln, nil
}

type conn struct {
	nc     net.Conn
	srv    *server
	domain string // stream 'to' domain
	user   string // authcid as sent, once authenticated
	authed bool
	bare   string // bare JID (set on auth or bind)
	full   string // full JID, once bound

	wmu           sync.Mutex
	tls           bool
	carbons       bool
	available     bool
	presenceInner string
	rooms         map[string]string // room -> nick
	scram         *scramState
	// Stream management state, guarded by smMu (writeStanza is
	// called from other connections' goroutines).
	smMu      sync.Mutex
	smEnabled bool
	smResume  bool
	smID      string
	hIn       uint64   // stanzas received from this client
	hOut      uint64   // stanzas sent to this client
	unacked   []string // raw XML of sent-but-unacked stanzas, in order
	detached  bool     // held as a resumable session after disconnect
}

// write sends raw XML under the connection write lock (stanzas may
// be delivered from other connections' goroutines).
func (c *conn) write(s string) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	io.WriteString(c.nc, s)
}

func (c *conn) nextSeq() int {
	c.srv.mu.Lock()
	defer c.srv.mu.Unlock()
	c.srv.seq++
	return c.srv.seq
}

// featuresXML advertises SASL PLAIN before auth and resource
// binding after it, per RFC 6120 stream negotiation.
func (c *conn) featuresXML() string {
	var b strings.Builder
	b.WriteString("<stream:features>")
	if c.srv.opts.TLSConfig != nil && !c.tls {
		b.WriteString("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'>")
		if c.srv.opts.RequireTLS {
			b.WriteString("<required/>")
		}
		b.WriteString("</starttls>")
		if c.srv.opts.RequireTLS {
			b.WriteString("</stream:features>")
			return b.String()
		}
	}
	if c.authed {
		b.WriteString("<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>")
		b.WriteString("<sm xmlns='urn:xmpp:sm:3'/>")
	} else {
		b.WriteString("<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>")
		if len(c.srv.opts.Passwords) > 0 {
			b.WriteString("<mechanism>SCRAM-SHA-256</mechanism>")
		}
		b.WriteString("</mechanisms>")
	}
	b.WriteString("</stream:features>")
	return b.String()
}

func (c *conn) writeStreamOpen() {
	c.write(fmt.Sprintf("<?xml version='1.0'?><stream:stream from='%s' id='sutra-%d' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>%s",
		xmlEscape(c.domain), c.nextSeq(), c.featuresXML()))
}

func (c *conn) serve() {
	c.srv.mu.Lock()
	c.srv.clients[c] = true
	c.srv.mu.Unlock()
	defer func() {
		c.srv.unregister(c)
		c.nc.Close()
	}()
	r := bufio.NewReader(c.nc)
	// Read stream-open tag (up to '>'), may be preceded by XML decl.
	open, err := readTag(r)
	if err != nil {
		return
	}
	if strings.HasPrefix(open, "<?xml") {
		open, err = readTag(r)
		if err != nil {
			return
		}
	}
	if !strings.Contains(open, "stream:stream") {
		c.write("<stream:error><bad-format xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>")
		return
	}
	if to := attr(open, "to"); to != "" {
		c.domain = to
	}
	c.writeStreamOpen()
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "stream" {
				// Stream restart (after SASL success, or a fresh
				// open): answer with a new stream header + the
				// features for the current auth state.
				for _, a := range t.Attr {
					if a.Name.Local == "to" && a.Value != "" {
						c.domain = a.Value
					}
				}
				c.writeStreamOpen()
				continue
			}
			var st stanza
			if err := dec.DecodeElement(&st, &t); err != nil {
				return
			}
			if st.XMLName.Local == "starttls" {
				// STARTTLS upgrade: proceed, wrap, restart stream.
				// (Any pipelined plaintext bytes in the decoder
				// buffer are discarded, as real clients wait for
				// <proceed/> before sending more.)
				if c.srv.opts.TLSConfig == nil || c.tls {
					c.write("<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
					continue
				}
				c.write("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
				tlsConn := tls.Server(c.nc, c.srv.opts.TLSConfig)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				c.wmu.Lock()
				c.nc = tlsConn
				c.tls = true
				c.wmu.Unlock()
				r = bufio.NewReader(tlsConn)
				dec = xml.NewDecoder(r)
				continue
			}
			if !c.handleStanza(st) {
				return
			}
		case xml.EndElement:
			if t.Name.Local == "stream" {
				c.write("</stream:stream>")
				return
			}
		}
	}
}

// handleStanza processes one stanza; false means close the stream.
func (c *conn) handleStanza(st stanza) bool {
	name := st.XMLName.Local
	switch name {
	case "auth":
		c.handleAuth(st)
		return true
	case "response":
		c.handleSCRAMResponse(st)
		return true
	case "abort":
		c.scram = nil
		c.write("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><aborted/></failure>")
		return true
	case "enable", "resume", "r", "a":
		// Stream management (XEP-0198); not counted as stanzas.
		if (c.srv.opts.CheckAuth != nil || c.srv.opts.RequireAuth ||
			len(c.srv.opts.Passwords) > 0) && !c.authed {
			c.write("<stream:error><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>")
			return false
		}
		c.handleStreamManagement(st)
		return true
	}
	if c.srv.opts.RequireTLS && !c.tls {
		c.write("<stream:error><policy-violation xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>")
		return false
	}
	if (c.srv.opts.CheckAuth != nil || c.srv.opts.RequireAuth ||
		len(c.srv.opts.Passwords) > 0) && !c.authed {
		c.write("<stream:error><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>")
		return false
	}
	// XEP-0198: count handled stanzas for the h counter.
	if name == "message" || name == "presence" || name == "iq" {
		c.smMu.Lock()
		if c.smEnabled {
			c.hIn++
		}
		c.smMu.Unlock()
	}
	if name == "iq" && c.handleIQ(st) {
		return true
	}
	if c.routeExtended(st) {
		return true
	}
	c.routeStanza(st)
	return true
}

func (c *conn) handleAuth(st stanza) {
	fail := func(cond string) {
		c.write(fmt.Sprintf("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><%s/></failure>", cond))
	}
	if strings.EqualFold(st.Mechanism, "SCRAM-SHA-256") {
		c.handleSCRAMAuth(st)
		return
	}
	if !strings.EqualFold(st.Mechanism, "PLAIN") {
		fail("invalid-mechanism")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(st.Inner))
	if err != nil {
		fail("malformed-request")
		return
	}
	// PLAIN payload: [authzid] NUL authcid NUL passwd
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 || parts[1] == "" {
		fail("malformed-request")
		return
	}
	user, pass := parts[1], parts[2]
	if parts[0] != "" && bareJID(parts[0], c.domain) != bareJID(user, c.domain) {
		fail("not-authorized") // authzid impersonation not supported
		return
	}
	if c.srv.opts.CheckAuth != nil && !c.srv.opts.CheckAuth(user, pass) {
		fail("not-authorized")
		return
	}
	if len(c.srv.opts.Passwords) > 0 {
		if want, ok := c.srv.passwordFor(user, c.domain); !ok || want != pass {
			fail("not-authorized")
			return
		}
	}
	c.user = user
	c.authed = true
	c.bare = bareJID(user, c.domain)
	c.full = "" // must re-bind on the restarted stream
	c.write("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
}

// handleIQ intercepts server-handled iq payloads (bind, roster,
// legacy session). It reports whether the stanza was handled.
func (c *conn) handleIQ(st stanza) bool {
	inner := strings.TrimSpace(st.Inner)
	switch {
	case strings.Contains(inner, "urn:ietf:params:xml:ns:xmpp-bind"):
		c.handleBind(st, inner)
	case strings.Contains(inner, "jabber:iq:roster"):
		c.handleRoster(st, inner)
	case strings.Contains(inner, "urn:ietf:params:xml:ns:xmpp-session"):
		c.iqResult(st, "")
	case strings.Contains(inner, "http://jabber.org/protocol/disco#info"):
		c.handleDiscoInfo(st)
	case strings.Contains(inner, "http://jabber.org/protocol/disco#items"):
		c.iqResult(st, "<query xmlns='http://jabber.org/protocol/disco#items'/>")
	case strings.Contains(inner, "urn:xmpp:carbons:2"):
		if strings.Contains(inner, "<enable") {
			c.carbons = true
		} else if strings.Contains(inner, "<disable") {
			c.carbons = false
		} else {
			c.iqError(st, "bad-request")
			return true
		}
		c.iqResult(st, "")
	default:
		return false
	}
	return true
}

func (c *conn) iqResult(st stanza, inner string) {
	to := c.full
	if to == "" {
		to = st.From
	}
	c.writeStanza(fmt.Sprintf("<iq type='result' id='%s' from='%s' to='%s'>%s</iq>",
		xmlEscape(st.ID), xmlEscape(c.domain), xmlEscape(to), inner))
}

func (c *conn) iqError(st stanza, cond string) {
	to := c.full
	if to == "" {
		to = st.From
	}
	c.writeStanza(fmt.Sprintf("<iq type='error' id='%s' from='%s' to='%s'>%s<error type='cancel'><%s xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>",
		xmlEscape(st.ID), xmlEscape(c.domain), xmlEscape(to), st.Inner, cond))
}

type bindRequest struct {
	XMLName  xml.Name `xml:"bind"`
	Resource string   `xml:"resource"`
}

func (c *conn) handleBind(st stanza, inner string) {
	if st.Type != "set" {
		c.iqError(st, "bad-request")
		return
	}
	var req bindRequest
	if err := xml.Unmarshal([]byte(inner), &req); err != nil {
		c.iqError(st, "bad-request")
		return
	}
	if c.bare == "" {
		// Unauthenticated legacy bind: key off the stanza from,
		// else an anonymous identity on this domain.
		if st.From != "" {
			c.bare = bareJID(st.From, c.domain)
		} else {
			c.bare = "anonymous@" + c.domain
		}
	}
	resource := strings.TrimSpace(req.Resource)
	if resource == "" || strings.ContainsAny(resource, "/ \t\r\n") {
		resource = fmt.Sprintf("sutra-%d", c.nextSeq())
	}
	c.full = c.bare + "/" + resource
	c.iqResult(st, fmt.Sprintf("<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>%s</jid></bind>", xmlEscape(c.full)))
	c.srv.deliverOffline(c)
}

type rosterQuery struct {
	XMLName xml.Name        `xml:"query"`
	Items   []rosterItemXML `xml:"item"`
}

type rosterItemXML struct {
	JID          string   `xml:"jid,attr"`
	Name         string   `xml:"name,attr"`
	Subscription string   `xml:"subscription,attr"`
	Groups       []string `xml:"group"`
}

// rosterOwner is the bare JID whose roster this connection edits.
func (c *conn) rosterOwner(st stanza) string {
	if c.bare != "" {
		return c.bare
	}
	if st.From != "" {
		return bareJID(st.From, c.domain)
	}
	return "anonymous@" + c.domain
}

func (c *conn) handleRoster(st stanza, inner string) {
	owner := c.rosterOwner(st)
	s := c.srv
	switch st.Type {
	case "get":
		s.mu.Lock()
		r := s.rosters[owner]
		var items []*rosterItem
		ver := 0
		if r != nil {
			ver = r.ver
			for _, it := range r.items {
				cp := *it
				cp.Groups = append([]string(nil), it.Groups...)
				items = append(items, &cp)
			}
		}
		s.mu.Unlock()
		sort.Slice(items, func(i, j int) bool { return items[i].JID < items[j].JID })
		var b strings.Builder
		fmt.Fprintf(&b, "<query xmlns='jabber:iq:roster' ver='%d'>", ver)
		for _, it := range items {
			fmt.Fprintf(&b, "<item jid='%s'", xmlEscape(it.JID))
			if it.Name != "" {
				fmt.Fprintf(&b, " name='%s'", xmlEscape(it.Name))
			}
			fmt.Fprintf(&b, " subscription='%s'>", xmlEscape(it.Subscription))
			for _, g := range it.Groups {
				fmt.Fprintf(&b, "<group>%s</group>", xmlEscape(g))
			}
			b.WriteString("</item>")
		}
		b.WriteString("</query>")
		c.iqResult(st, b.String())
	case "set":
		var q rosterQuery
		if err := xml.Unmarshal([]byte(inner), &q); err != nil {
			c.iqError(st, "bad-request")
			return
		}
		s.mu.Lock()
		r := s.rosters[owner]
		if r == nil {
			r = &roster{items: map[string]*rosterItem{}}
			s.rosters[owner] = r
		}
		var pushed []rosterItem
		for _, in := range q.Items {
			jid := bareJID(strings.TrimSpace(in.JID), "")
			if jid == "" {
				continue
			}
			if in.Subscription == "remove" {
				delete(r.items, jid)
				pushed = append(pushed, rosterItem{JID: jid, Subscription: "remove"})
				continue
			}
			it := r.items[jid]
			if it == nil {
				it = &rosterItem{JID: jid, Subscription: "none"}
				r.items[jid] = it
			}
			// Subscription is server-managed; a client-sent value
			// other than "remove" is ignored (RFC 6121).
			it.Name = in.Name
			it.Groups = append([]string(nil), in.Groups...)
			pushed = append(pushed, *it)
		}
		r.ver++
		s.mu.Unlock()
		c.iqResult(st, "")
		// Roster push to the owner's other bound resources.
		s.pushRosterItems(owner, c, pushed)
	default:
		c.iqError(st, "bad-request")
	}
}

// routeStanza is the pre-existing message/presence/iq behaviour:
// handler mapping, or echo with from/to swapped when handler is nil.
func (c *conn) routeStanza(st stanza) {
	name := st.XMLName.Local
	op := "xmpp." + name
	kind := kernel.KindPubSub
	if name == "iq" {
		kind = kernel.KindRequestReply
		op = "rpc.call"
	}
	from := st.From
	if c.full != "" {
		from = c.full // server-stamped sender once bound
	}
	h := c.srv.handler
	if h == nil {
		c.writeStanza(fmt.Sprintf("<%s from='%s' to='%s' type='%s' id='%s'>%s</%s>",
			name, xmlEscape(st.To), xmlEscape(from), xmlEscape(st.Type), xmlEscape(st.ID), st.Inner, name))
		return
	}
	reply, err := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "xmpp", Kind: kind, Operation: op, Target: st.To,
		Principal: from,
		Metadata:  map[string]string{"type": st.Type, "id": st.ID, "stanza": name},
		Body:      []byte(st.Inner),
	})
	if err != nil {
		c.writeStanza(fmt.Sprintf("<%s from='%s' to='%s' type='error' id='%s'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></%s>",
			name, xmlEscape(st.To), xmlEscape(from), xmlEscape(st.ID), name))
		return
	}
	if reply != nil && len(reply.Body) > 0 {
		// Reply.Body is inner XML for the stanza.
		c.writeStanza(fmt.Sprintf("<%s from='%s' to='%s' type='%s' id='%s'>%s</%s>",
			name, xmlEscape(st.To), xmlEscape(from), xmlEscape(st.Type), xmlEscape(st.ID), reply.Body, name))
	}
}

// bareJID normalizes user / user@domain / user@domain/resource to a
// bare JID, filling in domain when the value has none.
func bareJID(v, domain string) string {
	if i := strings.IndexByte(v, '/'); i >= 0 {
		v = v[:i]
	}
	if v == "" {
		return ""
	}
	if !strings.Contains(v, "@") && domain != "" {
		v += "@" + domain
	}
	return v
}

func readTag(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		sb.WriteByte(b)
		if sb.Len() > 8192 {
			return "", kernel.ErrTooLarge
		}
		if b == '>' {
			return sb.String(), nil
		}
	}
}

func attr(tag, name string) string {
	for _, q := range []byte{'"', '\''} {
		needle := name + "=" + string(q)
		if i := strings.Index(tag, needle); i >= 0 {
			rest := tag[i+len(needle):]
			if j := strings.IndexByte(rest, q); j >= 0 {
				return rest[:j]
			}
		}
	}
	return ""
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;")
	return r.Replace(s)
}

// ---- Client helper ----

type Client struct {
	nc     net.Conn
	r      *bufio.Reader
	domain string
}

// consumeStreamHeader reads the XML decl (if present), the stream
// open tag, and the whole stream:features element.
func consumeStreamHeader(r *bufio.Reader) error {
	for {
		tag, err := readTag(r)
		if err != nil {
			return err
		}
		if strings.HasPrefix(tag, "<?xml") {
			continue
		}
		break // stream:stream open
	}
	tag, err := readTag(r)
	if err != nil {
		return err
	}
	if !strings.Contains(tag, "stream:features") || strings.HasSuffix(tag, "/>") {
		return nil
	}
	for {
		tag, err := readTag(r)
		if err != nil {
			return err
		}
		if strings.Contains(tag, "</stream:features") {
			return nil
		}
	}
}

func Dial(addr, domain string) (*Client, error) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(nc, "<?xml version='1.0'?><stream:stream to='%s' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>", domain)
	r := bufio.NewReader(nc)
	if err := consumeStreamHeader(r); err != nil {
		nc.Close()
		return nil, err
	}
	return &Client{nc: nc, r: r, domain: domain}, nil
}

// Auth performs SASL PLAIN and the stream restart that follows a
// successful exchange.
func (cl *Client) Auth(user, pass string) error {
	payload := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	if err := cl.Send(fmt.Sprintf("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>", payload)); err != nil {
		return err
	}
	resp, err := cl.Recv()
	if err != nil {
		return err
	}
	if !strings.Contains(resp, "<success") {
		return fmt.Errorf("xmpp: SASL PLAIN failed: %s", resp)
	}
	fmt.Fprintf(cl.nc, "<stream:stream to='%s' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>", cl.domain)
	return consumeStreamHeader(cl.r)
}

// Bind binds a resource (empty for a server-generated one) and
// returns the assigned full JID.
func (cl *Client) Bind(resource string) (string, error) {
	inner := "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>"
	if resource != "" {
		inner = fmt.Sprintf("<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>%s</resource></bind>", xmlEscape(resource))
	}
	if err := cl.Send(fmt.Sprintf("<iq type='set' id='bind-1'>%s</iq>", inner)); err != nil {
		return "", err
	}
	resp, err := cl.Recv()
	if err != nil {
		return "", err
	}
	i := strings.Index(resp, "<jid>")
	j := strings.Index(resp, "</jid>")
	if i < 0 || j < 0 || j < i {
		return "", fmt.Errorf("xmpp: bind failed: %s", resp)
	}
	return resp[i+len("<jid>") : j], nil
}

func (cl *Client) Send(rawStanza string) error {
	_, err := io.WriteString(cl.nc, rawStanza)
	return err
}

// Recv reads one stanza's raw XML, counting nested elements with
// the same name (e.g. carbons forwarded messages).
func (cl *Client) Recv() (string, error) {
	open, err := readTag(cl.r)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(open, "/>") {
		return open, nil
	}
	name := strings.TrimPrefix(open, "<")
	name = strings.Fields(name)[0]
	name = strings.TrimSuffix(name, ">")
	var sb strings.Builder
	sb.WriteString(open)
	depth := 1
	for depth > 0 {
		chunk, err := readTag(cl.r) // text + next tag, ending at '>'
		if err != nil {
			return sb.String(), err
		}
		sb.WriteString(chunk)
		if sb.Len() > 1<<20 {
			return sb.String(), kernel.ErrTooLarge
		}
		lt := strings.LastIndex(chunk, "<")
		if lt < 0 {
			continue
		}
		tag := chunk[lt:]
		switch {
		case strings.HasPrefix(tag, "</"+name+">"):
			depth--
		case strings.HasPrefix(tag, "<"+name) && !strings.HasSuffix(tag, "/>"):
			rest := tag[len(name)+1:]
			if rest == ">" || strings.HasPrefix(rest, " ") {
				depth++
			}
		}
	}
	return sb.String(), nil
}

func (cl *Client) Close() error {
	io.WriteString(cl.nc, "</stream:stream>")
	return cl.nc.Close()
}

// StartTLS upgrades the connection via STARTTLS and restarts the
// stream (features are consumed; call Auth next).
func (cl *Client) StartTLS(cfg *tls.Config) error {
	if err := cl.Send("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return err
	}
	resp, err := cl.Recv()
	if err != nil {
		return err
	}
	if !strings.Contains(resp, "<proceed") {
		return fmt.Errorf("xmpp: STARTTLS refused: %s", resp)
	}
	tlsConn := tls.Client(cl.nc, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	cl.nc = tlsConn
	cl.r = bufio.NewReader(tlsConn)
	fmt.Fprintf(cl.nc, "<stream:stream to='%s' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>", cl.domain)
	return consumeStreamHeader(cl.r)
}
