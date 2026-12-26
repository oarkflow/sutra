package xmpp

// v0.4.0: SASL SCRAM-SHA-256, stream management (XEP-0198),
// offline message storage, full message carbons (XEP-0280), and
// service discovery (XEP-0030 subset).
//
// Honest limits: SCRAM channel binding is not supported (gs2
// header must be "n,," or "y,," with no authzid; use STARTTLS);
// the iteration count is fixed at 4096 and salts are per-attempt
// random (passwords come from Options.Passwords, not a stored
// verifier database). Stream management counts message/presence/iq
// stanzas in both directions; unacked outbound stanzas are kept
// raw (cap 1000, oldest dropped) and resent on resume; detached
// sessions live in memory for Options.StreamResumeTimeout.
// Offline storage is in-memory, chat/normal/no-type messages with
// a body to local bare/full JIDs from bound senders, delivered on
// bind or resume with an XEP-0203 <delay/> stamp.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ---- SASL SCRAM-SHA-256 (RFC 5802) ----

const scramIterations = 4096

type scramState struct {
	user         string
	clientFirstB string // client-first-message-bare
	serverFirst  string
	combined     string // combined nonce
	gs2          string
	salted       []byte
}

func (s *server) passwordFor(user, domain string) (string, bool) {
	if pw, ok := s.opts.Passwords[user]; ok {
		return pw, true
	}
	if pw, ok := s.opts.Passwords[bareJID(user, domain)]; ok {
		return pw, true
	}
	local := user
	if i := strings.IndexByte(local, '@'); i >= 0 {
		local = local[:i]
	}
	pw, ok := s.opts.Passwords[local]
	return pw, ok
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	var dk []byte
	for block := 1; len(dk) < keyLen; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func scramAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(part, "="); ok {
			out[k] = v
		}
	}
	return out
}

func (c *conn) saslFail(cond string) {
	c.scram = nil
	c.write(fmt.Sprintf("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><%s/></failure>", cond))
}

func (c *conn) handleSCRAMAuth(st stanza) {
	if len(c.srv.opts.Passwords) == 0 {
		c.saslFail("invalid-mechanism")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(st.Inner))
	if err != nil {
		c.saslFail("malformed-request")
		return
	}
	msg := string(raw)
	// gs2 header: "n,," / "y,," (no channel binding, no authzid).
	gs2End := strings.Index(msg, ",,")
	if gs2End < 0 || (msg[:gs2End] != "n" && msg[:gs2End] != "y") {
		c.saslFail("malformed-request")
		return
	}
	gs2 := msg[:gs2End+2]
	bare := msg[gs2End+2:]
	attrs := scramAttrs(bare)
	user := strings.NewReplacer("=2C", ",", "=3D", "=").Replace(attrs["n"])
	clientNonce := attrs["r"]
	if user == "" || clientNonce == "" || attrs["m"] != "" {
		c.saslFail("malformed-request")
		return
	}
	password, known := c.srv.passwordFor(user, c.domain)
	if !known {
		// Dummy password: the exchange proceeds and fails at the
		// proof, so unknown users are not distinguishable early.
		var b [16]byte
		rand.Read(b[:])
		password = hex.EncodeToString(b[:])
	}
	var salt [16]byte
	rand.Read(salt[:])
	var serverNonce [18]byte
	rand.Read(serverNonce[:])
	combined := clientNonce + base64.StdEncoding.EncodeToString(serverNonce[:])
	serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", combined,
		base64.StdEncoding.EncodeToString(salt[:]), scramIterations)
	c.scram = &scramState{
		user: user, clientFirstB: bare, serverFirst: serverFirst,
		combined: combined, gs2: gs2,
		salted: pbkdf2SHA256([]byte(password), salt[:], scramIterations, 32),
	}
	c.write(fmt.Sprintf("<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>%s</challenge>",
		base64.StdEncoding.EncodeToString([]byte(serverFirst))))
}

func (c *conn) handleSCRAMResponse(st stanza) {
	state := c.scram
	if state == nil {
		c.saslFail("malformed-request")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(st.Inner))
	if err != nil {
		c.saslFail("malformed-request")
		return
	}
	msg := string(raw)
	attrs := scramAttrs(msg)
	proofB64 := attrs["p"]
	withoutProof := strings.TrimSuffix(msg, ",p="+proofB64)
	cb, err := base64.StdEncoding.DecodeString(attrs["c"])
	if err != nil || string(cb) != state.gs2 || attrs["r"] != state.combined || proofB64 == "" {
		c.saslFail("malformed-request")
		return
	}
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || len(proof) != 32 {
		c.saslFail("malformed-request")
		return
	}
	authMessage := state.clientFirstB + "," + state.serverFirst + "," + withoutProof
	clientKey := hmacSHA256(state.salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	clientSig := hmacSHA256(storedKey[:], authMessage)
	recovered := make([]byte, 32)
	for i := range recovered {
		recovered[i] = proof[i] ^ clientSig[i]
	}
	recoveredHash := sha256.Sum256(recovered)
	if subtle.ConstantTimeCompare(recoveredHash[:], storedKey[:]) != 1 {
		c.saslFail("not-authorized")
		return
	}
	serverKey := hmacSHA256(state.salted, "Server Key")
	serverSig := hmacSHA256(serverKey, authMessage)
	c.user = state.user
	c.authed = true
	c.bare = bareJID(state.user, c.domain)
	c.full = ""
	c.scram = nil
	c.write(fmt.Sprintf("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>%s</success>",
		base64.StdEncoding.EncodeToString([]byte("v="+base64.StdEncoding.EncodeToString(serverSig)))))
}

// AuthSCRAM performs SASL SCRAM-SHA-256 and the stream restart,
// verifying the server signature.
func (cl *Client) AuthSCRAM(user, pass string) error {
	var nonceBytes [18]byte
	rand.Read(nonceBytes[:])
	clientNonce := base64.StdEncoding.EncodeToString(nonceBytes[:])
	escUser := strings.NewReplacer("=", "=3D", ",", "=2C").Replace(user)
	clientFirstBare := "n=" + escUser + ",r=" + clientNonce
	if err := cl.Send(fmt.Sprintf(
		"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-256'>%s</auth>",
		base64.StdEncoding.EncodeToString([]byte("n,,"+clientFirstBare)))); err != nil {
		return err
	}
	resp, err := cl.Recv()
	if err != nil {
		return err
	}
	inner := xmlInnerText(resp)
	serverFirstRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(inner))
	if err != nil || !strings.Contains(resp, "<challenge") {
		return fmt.Errorf("xmpp: SCRAM challenge failed: %s", resp)
	}
	serverFirst := string(serverFirstRaw)
	attrs := scramAttrs(serverFirst)
	combined, saltB64 := attrs["r"], attrs["s"]
	iter, _ := strconv.Atoi(attrs["i"])
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || combined == "" || iter <= 0 {
		return fmt.Errorf("xmpp: SCRAM bad server-first %q", serverFirst)
	}
	salted := pbkdf2SHA256([]byte(pass), salt, iter, 32)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	withoutProof := "c=" + base64.StdEncoding.EncodeToString([]byte("n,,")) + ",r=" + combined
	authMessage := clientFirstBare + "," + serverFirst + "," + withoutProof
	clientSig := hmacSHA256(storedKey[:], authMessage)
	proof := make([]byte, 32)
	for i := range proof {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	final := withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
	if err := cl.Send(fmt.Sprintf("<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>%s</response>",
		base64.StdEncoding.EncodeToString([]byte(final)))); err != nil {
		return err
	}
	resp, err = cl.Recv()
	if err != nil {
		return err
	}
	if !strings.Contains(resp, "<success") {
		return fmt.Errorf("xmpp: SCRAM failed: %s", resp)
	}
	// Verify server-final v= when present.
	if data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(xmlInnerText(resp))); err == nil &&
		strings.HasPrefix(string(data), "v=") {
		serverKey := hmacSHA256(salted, "Server Key")
		want := base64.StdEncoding.EncodeToString(hmacSHA256(serverKey, authMessage))
		if strings.TrimPrefix(string(data), "v=") != want {
			return fmt.Errorf("xmpp: SCRAM server signature mismatch")
		}
	}
	fmt.Fprintf(cl.nc, "<stream:stream to='%s' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>", cl.domain)
	return consumeStreamHeader(cl.r)
}

// xmlInnerText extracts text between the first '>' and last '<'.
func xmlInnerText(s string) string {
	i := strings.Index(s, ">")
	j := strings.LastIndex(s, "<")
	if i < 0 || j <= i {
		return ""
	}
	return s[i+1 : j]
}

// ---- Stream management (XEP-0198) ----

const smNS = "urn:xmpp:sm:3"
const smUnackedCap = 1000

type smSession struct {
	conn   *conn
	expiry time.Time
	timer  *time.Timer
}

func (s *server) resumeTimeout() time.Duration {
	if s.opts.StreamResumeTimeout > 0 {
		return s.opts.StreamResumeTimeout
	}
	return 5 * time.Minute
}

// writeStanza sends one stanza, recording it for stream-management
// ack/resend when SM is enabled on this connection.
func (c *conn) writeStanza(xml string) {
	c.smMu.Lock()
	if c.smEnabled {
		c.hOut++
		c.unacked = append(c.unacked, xml)
		if len(c.unacked) > smUnackedCap {
			c.unacked = c.unacked[len(c.unacked)-smUnackedCap:]
		}
	}
	// Hold smMu across the write so unacked order matches wire order.
	c.write(xml)
	c.smMu.Unlock()
}

func (c *conn) smFailed(cond string) {
	c.write(fmt.Sprintf("<failed xmlns='%s'><%s xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>", smNS, cond))
}

func (c *conn) handleStreamManagement(st stanza) {
	switch st.XMLName.Local {
	case "enable":
		if c.full == "" {
			c.smFailed("unexpected-request") // bind first (XEP-0198)
			return
		}
		c.smMu.Lock()
		if c.smEnabled {
			c.smMu.Unlock()
			c.smFailed("unexpected-request")
			return
		}
		var b [12]byte
		rand.Read(b[:])
		c.smID = hex.EncodeToString(b[:])
		c.smEnabled = true
		c.smResume = st.Resume == "true" || st.Resume == "1"
		c.hIn, c.hOut, c.unacked = 0, 0, nil
		id, resume := c.smID, c.smResume
		c.smMu.Unlock()
		max := int(c.srv.resumeTimeout().Seconds())
		c.write(fmt.Sprintf("<enabled xmlns='%s' id='%s' resume='%t' max='%d'/>",
			smNS, id, resume, max))
	case "resume":
		c.handleResume(st)
	case "r":
		c.smMu.Lock()
		h := c.hIn
		c.smMu.Unlock()
		c.write(fmt.Sprintf("<a xmlns='%s' h='%d'/>", smNS, h))
	case "a":
		h, err := strconv.ParseUint(st.H, 10, 64)
		if err != nil {
			return
		}
		c.smMu.Lock()
		// First unacked stanza has sequence hOut-len(unacked)+1.
		for len(c.unacked) > 0 && c.hOut-uint64(len(c.unacked))+1 <= h {
			c.unacked = c.unacked[1:]
		}
		c.smMu.Unlock()
	}
}

// detachForResume parks a disconnected resumable session instead
// of tearing down presence/MUC. Reports whether it detached.
func (s *server) detachForResume(c *conn) bool {
	c.smMu.Lock()
	enabled, resume, id := c.smEnabled, c.smResume, c.smID
	c.smMu.Unlock()
	if !enabled || !resume || id == "" {
		return false
	}
	s.mu.Lock()
	if c.detached {
		s.mu.Unlock()
		return false
	}
	delete(s.clients, c)
	if s.smSessions == nil {
		s.smSessions = map[string]*smSession{}
	}
	c.detached = true
	sess := &smSession{conn: c, expiry: time.Now().Add(s.resumeTimeout())}
	s.smSessions[id] = sess
	// Assign timer before publishing sess (under s.mu) so resume
	// never races the assignment.
	sess.timer = time.AfterFunc(s.resumeTimeout(), func() {
		s.mu.Lock()
		cur, ok := s.smSessions[id]
		if ok && cur == sess {
			delete(s.smSessions, id)
		} else {
			ok = false
		}
		s.mu.Unlock()
		if ok {
			s.mu.Lock()
			c.detached = false
			s.mu.Unlock()
			s.unregisterNow(c)
		}
	})
	s.mu.Unlock()
	return true
}

func (c *conn) handleResume(st stanza) {
	s := c.srv
	h, err := strconv.ParseUint(st.H, 10, 64)
	if err != nil || st.PrevID == "" || !c.authed {
		c.smFailed("item-not-found")
		return
	}
	s.mu.Lock()
	sess := s.smSessions[st.PrevID]
	if sess == nil || time.Now().After(sess.expiry) || sess.conn.bare != c.bare {
		s.mu.Unlock()
		c.smFailed("item-not-found")
		return
	}
	delete(s.smSessions, st.PrevID)
	old := sess.conn
	old.detached = false
	s.mu.Unlock()
	if sess.timer != nil {
		sess.timer.Stop()
	}
	old.smMu.Lock()
	if h > old.hOut {
		old.smMu.Unlock()
		c.smFailed("item-not-found")
		return
	}
	// Drop stanzas the client already handled; resend the rest.
	for len(old.unacked) > 0 && old.hOut-uint64(len(old.unacked))+1 <= h {
		old.unacked = old.unacked[1:]
	}
	resend := append([]string(nil), old.unacked...)
	// Transfer session state to the new connection.
	c.user, c.bare, c.full = old.user, old.bare, old.full
	c.carbons, c.available, c.presenceInner = old.carbons, old.available, old.presenceInner
	c.rooms = old.rooms
	c.smEnabled, c.smResume, c.smID = true, true, old.smID
	c.hIn, c.hOut, c.unacked = old.hIn, old.hOut, old.unacked
	hIn := c.hIn
	old.smEnabled = false
	old.smMu.Unlock()
	// Re-key MUC occupancy from the old connection to this one.
	s.mu.Lock()
	for _, occupants := range s.rooms {
		if nick, ok := occupants[old]; ok {
			delete(occupants, old)
			occupants[c] = nick
		}
	}
	s.mu.Unlock()
	c.write(fmt.Sprintf("<resumed xmlns='%s' h='%d' previd='%s'/>", smNS, hIn, xmlEscape(st.PrevID)))
	for _, raw := range resend {
		c.write(raw) // already counted; do not recount on resend
	}
	s.deliverOffline(c)
}

// EnableStreamManagement sends <enable/> (after Bind) and returns
// the session id.
func (cl *Client) EnableStreamManagement(resume bool) (string, error) {
	if err := cl.Send(fmt.Sprintf("<enable xmlns='%s' resume='%t'/>", smNS, resume)); err != nil {
		return "", err
	}
	resp, err := cl.Recv()
	if err != nil {
		return "", err
	}
	if !strings.Contains(resp, "<enabled") {
		return "", fmt.Errorf("xmpp: stream management enable failed: %s", resp)
	}
	return attr(resp, "id"), nil
}

// ResumeStreamManagement sends <resume/> after Auth (instead of
// Bind); resent unacked stanzas follow the <resumed/> reply and
// are read with Recv. Returns the server's h counter.
func (cl *Client) ResumeStreamManagement(previd string, h uint64) (uint64, error) {
	if err := cl.Send(fmt.Sprintf("<resume xmlns='%s' h='%d' previd='%s'/>",
		smNS, h, xmlEscape(previd))); err != nil {
		return 0, err
	}
	resp, err := cl.Recv()
	if err != nil {
		return 0, err
	}
	if !strings.Contains(resp, "<resumed") {
		return 0, fmt.Errorf("xmpp: stream resume failed: %s", resp)
	}
	serverH, _ := strconv.ParseUint(attr(resp, "h"), 10, 64)
	return serverH, nil
}

// RequestAck sends <r/>; the <a h='...'/> reply is read with Recv.
func (cl *Client) RequestAck() error {
	return cl.Send(fmt.Sprintf("<r xmlns='%s'/>", smNS))
}

// SendAck acknowledges stanzas up to h.
func (cl *Client) SendAck(h uint64) error {
	return cl.Send(fmt.Sprintf("<a xmlns='%s' h='%d'/>", smNS, h))
}

// ---- Offline storage ----

type offlineMessage struct {
	from, to, typ, id, inner string
	stamp                    time.Time
}

// storeOffline stores a message for an offline local recipient.
// Reports whether it was stored (consumed).
func (s *server) storeOffline(c *conn, st stanza, from string) bool {
	if s.opts.DisableOfflineStorage || c.bare == "" {
		return false
	}
	if st.Type != "" && st.Type != "chat" && st.Type != "normal" {
		return false
	}
	if !strings.Contains(st.Inner, "<body") {
		return false
	}
	recipient := bareJID(st.To, c.domain)
	at := strings.IndexByte(recipient, '@')
	if at < 0 || recipient[at+1:] != c.domain {
		return false // not a local user
	}
	if recipient == c.bare {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offline == nil {
		s.offline = map[string][]offlineMessage{}
	}
	queue := append(s.offline[recipient], offlineMessage{
		from: from, to: st.To, typ: st.Type, id: st.ID,
		inner: st.Inner, stamp: time.Now().UTC(),
	})
	cap := s.opts.OfflineMaxMessages
	if cap == 0 {
		cap = 100
	}
	if cap > 0 && len(queue) > cap {
		queue = queue[len(queue)-cap:]
	}
	s.offline[recipient] = queue
	return true
}

// deliverOffline flushes stored messages to a freshly bound (or
// resumed) resource, with delay stamps and received carbons to the
// user's other carbon-enabled resources.
func (s *server) deliverOffline(c *conn) {
	if c.bare == "" || c.full == "" {
		return
	}
	s.mu.Lock()
	queue := s.offline[c.bare]
	delete(s.offline, c.bare)
	s.mu.Unlock()
	for _, m := range queue {
		delay := fmt.Sprintf("<delay xmlns='urn:xmpp:delay' stamp='%s' from='%s'/>",
			m.stamp.Format(time.RFC3339), xmlEscape(c.domain))
		c.writeStanza(stanzaXML("message", m.from, c.full, m.typ, m.id, m.inner+delay))
		original := stanzaXML("message", m.from, m.to, m.typ, m.id, m.inner)
		for _, t := range s.connsFor(c.bare) {
			if t != c && t.carbons {
				t.writeStanza(stanzaXML("message", c.bare, t.full, m.typ, "",
					"<received xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'>"+
						original+"</forwarded></received>"))
			}
		}
	}
}

// ---- Carbons (XEP-0280) ----

// sendCarbons sends received copies to the recipient's resources
// that did not get the original, and sent copies to the sender's
// other resources. Suppressed by <private/> (carbons) or
// <no-copy/> (hints) markers, and for non-chat types.
func (c *conn) sendCarbons(recipientBare string, delivered []*conn, original string, st stanza) {
	if st.Type != "chat" && st.Type != "" && st.Type != "normal" {
		return
	}
	if strings.Contains(st.Inner, "urn:xmpp:carbons:2") && strings.Contains(st.Inner, "<private") {
		return
	}
	if strings.Contains(st.Inner, "<no-copy") {
		return
	}
	deliveredSet := map[*conn]bool{}
	for _, t := range delivered {
		deliveredSet[t] = true
	}
	for _, t := range c.srv.connsFor(recipientBare) {
		if !deliveredSet[t] && t != c && t.carbons {
			t.writeStanza(stanzaXML("message", recipientBare, t.full, st.Type, "",
				"<received xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'>"+
					original+"</forwarded></received>"))
		}
	}
	if c.bare != "" {
		for _, t := range c.srv.connsFor(c.bare) {
			if t != c && !deliveredSet[t] && t.carbons {
				t.writeStanza(stanzaXML("message", c.bare, t.full, st.Type, "",
					"<sent xmlns='urn:xmpp:carbons:2'><forwarded xmlns='urn:xmpp:forward:0'>"+
						original+"</forwarded></sent>"))
			}
		}
	}
}

// ---- Service discovery (XEP-0030 subset) ----

func (c *conn) handleDiscoInfo(st stanza) {
	features := []string{
		"http://jabber.org/protocol/disco#info",
		"http://jabber.org/protocol/disco#items",
		"jabber:iq:roster",
		"urn:xmpp:carbons:2",
		"urn:xmpp:sm:3",
		"urn:xmpp:delay",
		"http://jabber.org/protocol/muc",
		"urn:ietf:params:xml:ns:xmpp-bind",
	}
	var b strings.Builder
	b.WriteString("<query xmlns='http://jabber.org/protocol/disco#info'>")
	b.WriteString("<identity category='server' type='im' name='sutra'/>")
	for _, f := range features {
		fmt.Fprintf(&b, "<feature var='%s'/>", f)
	}
	b.WriteString("</query>")
	c.iqResult(st, b.String())
}
