package xmpp

// v0.3.0 extensions: STARTTLS (in xmpp.go), presence subscription
// negotiation + broadcast, roster pushes, inter-client routing,
// MUC subset (XEP-0045), and message carbons subset (XEP-0280).
//
// Honest limits: MUC has no room configuration, affiliations/roles
// beyond a fixed participant/member presence, history, or subject;
// presence/roster/offline state is in-memory. Carbons (XEP-0280)
// and offline storage live in xmpp_v040.go; bare-JID routing
// broadcasts to all bound resources, so received carbons apply to
// resources that did not get the original (e.g. full-JID delivery
// or offline replay).

import (
	"fmt"
	"strings"
)

func stanzaXML(name, from, to, typ, id, inner string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<%s", name)
	if from != "" {
		fmt.Fprintf(&b, " from='%s'", xmlEscape(from))
	}
	if to != "" {
		fmt.Fprintf(&b, " to='%s'", xmlEscape(to))
	}
	if typ != "" {
		fmt.Fprintf(&b, " type='%s'", xmlEscape(typ))
	}
	if id != "" {
		fmt.Fprintf(&b, " id='%s'", xmlEscape(id))
	}
	if inner == "" {
		b.WriteString("/>")
	} else {
		fmt.Fprintf(&b, ">%s</%s>", inner, name)
	}
	return b.String()
}

func (c *conn) senderJID(st stanza) string {
	if c.full != "" {
		return c.full
	}
	if c.bare != "" {
		return c.bare
	}
	return st.From
}

// connsFor returns bound connections for a bare JID.
func (s *server) connsFor(bare string) []*conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*conn
	for c := range s.clients {
		if c.bare == bare && c.full != "" {
			out = append(out, c)
		}
	}
	return out
}

func (s *server) connForFull(full string) *conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.clients {
		if c.full == full {
			return c
		}
	}
	return nil
}

// routeExtended handles stanzas that target connected clients,
// presence negotiation/broadcast, and MUC. It reports whether the
// stanza was consumed; otherwise the handler/echo path applies.
func (c *conn) routeExtended(st stanza) bool {
	switch st.XMLName.Local {
	case "presence":
		return c.handlePresence(st)
	case "message":
		return c.handleMessageRoute(st)
	case "iq":
		// Route iq to a connected client (server-handled iq
		// payloads were already intercepted).
		if st.To == "" {
			return false
		}
		if target := c.srv.connForFull(st.To); target != nil && target != c {
			target.writeStanza(stanzaXML("iq", c.senderJID(st), target.full, st.Type, st.ID, st.Inner))
			return true
		}
		if !strings.Contains(st.To, "/") {
			targets := c.srv.connsFor(bareJID(st.To, c.domain))
			sent := false
			for _, t := range targets {
				if t != c {
					t.writeStanza(stanzaXML("iq", c.senderJID(st), t.full, st.Type, st.ID, st.Inner))
					sent = true
				}
			}
			return sent
		}
	}
	return false
}

// ---- Presence ----

func (c *conn) handlePresence(st stanza) bool {
	s := c.srv
	// MUC join/leave: presence to room@conference.domain/nick.
	if st.To != "" && s.isRoomJID(st.To, c.domain) && strings.Contains(st.To, "/") {
		if st.Type == "unavailable" {
			s.mucLeave(c, st.To)
		} else if st.Type == "" {
			s.mucJoin(c, st.To, st.Inner)
		} else {
			return false
		}
		return true
	}
	switch st.Type {
	case "subscribe", "subscribed", "unsubscribe", "unsubscribed":
		if c.bare == "" || st.To == "" {
			return false
		}
		s.presenceSubscription(c, st)
		return true
	case "", "unavailable":
		if c.bare == "" {
			return false // legacy unauthenticated: handler/echo
		}
		if st.To != "" {
			// Directed presence.
			targets := s.connsFor(bareJID(st.To, c.domain))
			if len(targets) == 0 {
				return false
			}
			for _, t := range targets {
				t.writeStanza(stanzaXML("presence", c.senderJID(st), t.full, st.Type, st.ID, st.Inner))
			}
			return true
		}
		// Broadcast presence to subscribers and own other resources.
		c.available = st.Type == ""
		c.presenceInner = st.Inner
		s.broadcastPresence(c)
		return true
	}
	return false
}

// broadcastPresence sends c's current presence to every subscriber
// of c.bare and to c's other resources.
func (s *server) broadcastPresence(c *conn) {
	typ := ""
	if !c.available {
		typ = "unavailable"
	}
	s.mu.Lock()
	var recipients []*conn
	for subscriber, publishers := range s.subs {
		if publishers[c.bare] {
			for other := range s.clients {
				if other.bare == subscriber && other.full != "" {
					recipients = append(recipients, other)
				}
			}
		}
	}
	for other := range s.clients {
		if other != c && other.bare == c.bare && other.full != "" {
			recipients = append(recipients, other)
		}
	}
	s.mu.Unlock()
	from := c.full
	if from == "" {
		from = c.bare
	}
	for _, r := range recipients {
		r.writeStanza(stanzaXML("presence", from, r.full, typ, "", c.presenceInner))
	}
}

// presenceSubscription implements RFC 6121 negotiation.
func (s *server) presenceSubscription(c *conn, st stanza) {
	me := c.bare
	other := bareJID(st.To, c.domain)
	s.mu.Lock()
	if s.subs == nil {
		s.subs = map[string]map[string]bool{}
	}
	if s.pending == nil {
		s.pending = map[string]map[string]bool{}
	}
	setSub := func(subscriber, publisher string, on bool) {
		if s.subs[subscriber] == nil {
			s.subs[subscriber] = map[string]bool{}
		}
		if on {
			s.subs[subscriber][publisher] = true
		} else {
			delete(s.subs[subscriber], publisher)
		}
	}
	switch st.Type {
	case "subscribe":
		if s.pending[me] == nil {
			s.pending[me] = map[string]bool{}
		}
		s.pending[me][other] = true
	case "subscribed":
		// I approve other's subscription to me.
		setSub(other, me, true)
		if s.pending[other] != nil {
			delete(s.pending[other], me)
		}
	case "unsubscribe":
		setSub(me, other, false)
		if s.pending[me] != nil {
			delete(s.pending[me], other)
		}
	case "unsubscribed":
		setSub(other, me, false)
		if s.pending[other] != nil {
			delete(s.pending[other], me)
		}
	}
	s.mu.Unlock()

	// Forward the negotiation stanza to the other party.
	for _, t := range s.connsFor(other) {
		t.writeStanza(stanzaXML("presence", me, t.full, st.Type, st.ID, st.Inner))
	}
	// Reflect state in both rosters and push updates.
	s.syncRosterSubscription(me, other)
	s.syncRosterSubscription(other, me)
	// On approval, send my current presence to the new subscriber.
	if st.Type == "subscribed" && c.available {
		for _, t := range s.connsFor(other) {
			t.writeStanza(stanzaXML("presence", c.senderJID(st), t.full, "", "", c.presenceInner))
		}
	}
}

// syncRosterSubscription recomputes owner's roster item for peer
// (none/from/to/both) and pushes it to owner's resources.
func (s *server) syncRosterSubscription(owner, peer string) {
	s.mu.Lock()
	to := s.subs[owner][peer]
	from := s.subs[peer][owner]
	sub := "none"
	switch {
	case to && from:
		sub = "both"
	case to:
		sub = "to"
	case from:
		sub = "from"
	}
	r := s.rosters[owner]
	if r == nil {
		r = &roster{items: map[string]*rosterItem{}}
		s.rosters[owner] = r
	}
	it := r.items[peer]
	if it == nil {
		it = &rosterItem{JID: peer}
		r.items[peer] = it
	}
	it.Subscription = sub
	r.ver++
	item := *it
	s.mu.Unlock()
	s.pushRosterItems(owner, nil, []rosterItem{item})
}

// pushRosterItems sends an iq roster set push to owner's bound
// resources except exclude (the originating connection).
func (s *server) pushRosterItems(owner string, exclude *conn, items []rosterItem) {
	if len(items) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("<query xmlns='jabber:iq:roster'>")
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
	for _, t := range s.connsFor(owner) {
		if t == exclude {
			continue
		}
		t.writeStanza(stanzaXML("iq", owner, t.full, "set",
			fmt.Sprintf("push-%d", t.nextSeq()), b.String()))
	}
}

// ---- Message routing + carbons ----

func (c *conn) handleMessageRoute(st stanza) bool {
	s := c.srv
	if st.To == "" {
		return false
	}
	// MUC groupchat.
	if s.isRoomJID(st.To, c.domain) {
		room := bareJID(st.To, c.domain)
		if strings.Contains(st.To, "/") {
			// Private message to an occupant.
			nick := st.To[strings.IndexByte(st.To, '/')+1:]
			s.mu.Lock()
			var target *conn
			for occ, n := range s.rooms[room] {
				if n == nick {
					target = occ
				}
			}
			s.mu.Unlock()
			if target == nil {
				return false
			}
			from := room + "/" + c.rooms[room]
			target.writeStanza(stanzaXML("message", from, target.full, st.Type, st.ID, st.Inner))
			return true
		}
		if st.Type == "groupchat" || st.Type == "" {
			return s.mucBroadcast(c, room, st)
		}
		return false
	}
	// Inter-client routing.
	var targets []*conn
	recipientBare := bareJID(st.To, c.domain)
	if strings.Contains(st.To, "/") {
		if t := s.connForFull(st.To); t != nil && t != c {
			targets = []*conn{t}
		}
	} else {
		for _, t := range s.connsFor(recipientBare) {
			if t != c {
				targets = append(targets, t)
			}
		}
	}
	from := c.senderJID(st)
	original := stanzaXML("message", from, st.To, st.Type, st.ID, st.Inner)
	if len(targets) == 0 {
		// Offline storage for local recipients (xmpp_v040.go);
		// sent carbons still go to the sender's other resources.
		if c.srv.storeOffline(c, st, from) {
			c.sendCarbons(recipientBare, nil, original, st)
			return true
		}
		return false
	}
	for _, t := range targets {
		t.writeStanza(stanzaXML("message", from, t.full, st.Type, st.ID, st.Inner))
	}
	c.sendCarbons(recipientBare, targets, original, st)
	return true
}

// ---- MUC subset ----

func (s *server) conferenceDomain(domain string) string {
	if s.opts.ConferenceDomain != "" {
		return s.opts.ConferenceDomain
	}
	return "conference." + domain
}

func (s *server) isRoomJID(jid, domain string) bool {
	bare := bareJID(jid, domain)
	at := strings.IndexByte(bare, '@')
	if at < 0 {
		return false
	}
	host := bare[at+1:]
	return host == s.conferenceDomain(domain) || strings.HasPrefix(host, "conference.")
}

func mucPresence(room, nick, to, typ string, self bool) string {
	inner := "<x xmlns='http://jabber.org/protocol/muc#user'>" +
		"<item affiliation='member' role='participant'/>"
	if self {
		inner += "<status code='110'/>"
	}
	inner += "</x>"
	return stanzaXML("presence", room+"/"+nick, to, typ, "", inner)
}

func (s *server) mucJoin(c *conn, roomJID, inner string) {
	room := bareJID(roomJID, c.domain)
	nick := roomJID[strings.IndexByte(roomJID, '/')+1:]
	s.mu.Lock()
	if s.rooms == nil {
		s.rooms = map[string]map[*conn]string{}
	}
	if s.rooms[room] == nil {
		s.rooms[room] = map[*conn]string{}
	}
	existing := map[*conn]string{}
	for occ, n := range s.rooms[room] {
		existing[occ] = n
	}
	s.rooms[room][c] = nick
	if c.rooms == nil {
		c.rooms = map[string]string{}
	}
	c.rooms[room] = nick
	s.mu.Unlock()
	// Occupant list to the joiner, self-presence last (110).
	for occ, n := range existing {
		if occ != c {
			c.writeStanza(mucPresence(room, n, c.full, "", false))
		}
	}
	c.writeStanza(mucPresence(room, nick, c.full, "", true))
	// Announce joiner to existing occupants.
	for occ := range existing {
		if occ != c {
			occ.writeStanza(mucPresence(room, nick, occ.full, "", false))
		}
	}
}

func (s *server) mucLeave(c *conn, roomJID string) {
	room := bareJID(roomJID, c.domain)
	s.mu.Lock()
	nick := s.rooms[room][c]
	delete(s.rooms[room], c)
	remaining := make([]*conn, 0, len(s.rooms[room]))
	for occ := range s.rooms[room] {
		remaining = append(remaining, occ)
	}
	delete(c.rooms, room)
	s.mu.Unlock()
	if nick == "" {
		return
	}
	c.writeStanza(mucPresence(room, nick, c.full, "unavailable", true))
	for _, occ := range remaining {
		occ.writeStanza(mucPresence(room, nick, occ.full, "unavailable", false))
	}
}

func (s *server) mucBroadcast(c *conn, room string, st stanza) bool {
	s.mu.Lock()
	nick, joined := s.rooms[room][c]
	occupants := make([]*conn, 0, len(s.rooms[room]))
	for occ := range s.rooms[room] {
		occupants = append(occupants, occ)
	}
	s.mu.Unlock()
	if !joined {
		// Not an occupant: error back to sender.
		c.writeStanza(stanzaXML("message", room, c.full, "error", st.ID,
			"<error type='cancel'><not-acceptable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>"))
		return true
	}
	from := room + "/" + nick
	for _, occ := range occupants {
		occ.writeStanza(stanzaXML("message", from, occ.full, "groupchat", st.ID, st.Inner))
	}
	return true
}

// unregister removes a connection: unavailable presence to
// subscribers, MUC leave for every joined room. A connection with
// resumable stream management is instead detached for the resume
// window (xmpp_v040.go).
func (s *server) unregister(c *conn) {
	if s.detachForResume(c) {
		return
	}
	s.unregisterNow(c)
}

func (s *server) unregisterNow(c *conn) {
	s.mu.Lock()
	delete(s.clients, c)
	rooms := make([]string, 0, len(c.rooms))
	for room := range c.rooms {
		rooms = append(rooms, room)
	}
	s.mu.Unlock()
	for _, room := range rooms {
		s.mucLeave(c, room+"/x")
	}
	if c.bare != "" && c.available {
		c.available = false
		s.broadcastPresence(c)
	}
}
