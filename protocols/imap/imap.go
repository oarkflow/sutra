// Package imap implements an IMAP4rev1 subset server over a shared
// in-memory store: CAPABILITY, LOGIN, AUTHENTICATE PLAIN, STARTTLS
// (when Options.TLSConfig is set), ENABLE, SELECT/EXAMINE, LIST/LSUB,
// CREATE/DELETE/RENAME, STATUS, APPEND, FETCH, STORE, SEARCH, COPY,
// EXPUNGE, CLOSE/UNSELECT, IDLE, UID FETCH/STORE/SEARCH/EXPUNGE/COPY,
// MOVE and UID MOVE (RFC 6851), NOOP, CHECK, LOGOUT. All sessions share one store, so flags,
// appends, and expunges are consistent across connections and IDLE
// sees new mail. The initial INBOX comes from Options.Messages or the
// handler mailbox convention (document.list/document.get, as in
// pop3), snapshotted once at Serve time; sample/handler messages
// start flagged \Seen.
//
// Extensions: CONDSTORE subset (ENABLE CONDSTORE, SELECT (CONDSTORE),
// HIGHESTMODSEQ in SELECT/STATUS, per-message MODSEQ, FETCH MODSEQ /
// CHANGEDSINCE, STORE (UNCHANGEDSINCE n) with [MODIFIED ...], SEARCH
// MODSEQ) and QRESYNC subset (ENABLE QRESYNC, SELECT (QRESYNC
// (uidvalidity modseq ...)) tolerated with VANISHED (EARLIER) and
// FETCH updates for changes since modseq when the UIDVALIDITY
// matches; VANISHED instead of EXPUNGE for QRESYNC sessions, also on
// NOOP/IDLE). Known-UIDs/sequence-match QRESYNC parameters are parsed
// and ignored. With Options.RequireTLS, LOGINDISABLED is advertised
// and LOGIN/AUTHENTICATE are refused until STARTTLS.
//
// SEARCH is a recursive-descent parser over the RFC 3501 grammar
// subset: ALL, flag keys (SEEN/UNSEEN/ANSWERED/UNANSWERED/DELETED/
// UNDELETED/DRAFT/UNDRAFT/FLAGGED/UNFLAGGED/RECENT/OLD/NEW), KEYWORD/
// UNKEYWORD, FROM/TO/CC/BCC/SUBJECT/TEXT/BODY, HEADER field value,
// BEFORE/ON/SINCE and SENTBEFORE/SENTON/SENTSINCE dates, LARGER/
// SMALLER, UID and sequence sets, MODSEQ, NOT/OR and parenthesized
// groups, CHARSET (UTF-8/US-ASCII), and a trailing {n} literal
// string. BODYSTRUCTURE parses the stored message's MIME headers
// (Content-Type parameters, transfer encoding, disposition) and
// multipart boundaries recursively.
//
// SEARCH RETURN (MIN/MAX/ALL/COUNT) yields an ESEARCH response
// (RFC 4731; SAVE is refused with BAD). FETCH BODY[section]
// extraction covers HEADER, HEADER.FIELDS[.NOT], TEXT, numeric part
// paths into multipart/message/rfc822 parts, part MIME headers,
// BODY.PEEK, and <offset.length> partials (sections.go). UIDPLUS
// (RFC 4315) APPENDUID/COPYUID/UID EXPUNGE and LIST-EXTENDED
// (RFC 5258) with STATUS-in-LIST (RFC 5819) are implemented;
// subscriptions are tracked per mailbox (INBOX starts subscribed).
//
// Limits: mailbox names are matched case-insensitively; renaming
// INBOX is refused; no ACL/quota/thread/sort extensions; cross-session
// EXPUNGE is only announced as EXISTS count changes unless QRESYNC
// is enabled (then VANISHED); expunged-UID history for QRESYNC is
// kept for the life of the process.
package imap

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol imap {
  bearer tcp
  framing tagged_lines { tag, command, literal }
  session { greeting -> login -> select(mailbox) -> fetch }
  map FETCH -> document.read
}`

type Message struct {
	Subject string
	From    string
	Body    string
	Flags   []string // initial flags; nil means \Seen (legacy sample behaviour)
	Date    time.Time
}

type Options struct {
	Messages  []Message
	CheckAuth func(user, pass string) bool
	// TLSConfig, when set, enables STARTTLS.
	TLSConfig *tls.Config
	// RequireTLS disables LOGIN and AUTHENTICATE until STARTTLS has
	// completed: CAPABILITY advertises LOGINDISABLED (and no
	// AUTH=PLAIN) pre-TLS. Without TLSConfig this locks out all
	// logins, so set both together.
	RequireTLS bool
}

func sampleMailbox() []Message {
	return []Message{
		{Subject: "Welcome to Sutra", From: "sutra@localhost",
			Body: "From: sutra@localhost\r\nSubject: Welcome to Sutra\r\n\r\nOne library, every wire.\r\n"},
		{Subject: "Second message", From: "sutra@localhost",
			Body: "From: sutra@localhost\r\nSubject: Second message\r\n\r\nDefined in BCL, served in Go.\r\n"},
	}
}

// ---- shared store ----

type storedMsg struct {
	uid     int
	subject string
	from    string
	body    string
	flags   map[string]bool
	date    time.Time
	modseq  uint64 // CONDSTORE modification sequence
}

// expungedRec remembers an expunged UID for QRESYNC VANISHED.
type expungedRec struct {
	uid    int
	modseq uint64
}

func (m *storedMsg) copy() storedMsg {
	c := *m
	c.flags = make(map[string]bool, len(m.flags))
	for k, v := range m.flags {
		c.flags[k] = v
	}
	return c
}

type mailboxState struct {
	name          string
	subscribed    bool
	msgs          []*storedMsg
	uidNext       int
	uidValidity   int
	highestModSeq uint64
	expunged      []expungedRec
}

// bumpLocked assigns the next MODSEQ to m. Caller holds store.mu.
func (box *mailboxState) bumpLocked(m *storedMsg) {
	box.highestModSeq++
	m.modseq = box.highestModSeq
}

type store struct {
	mu      sync.Mutex
	boxes   map[string]*mailboxState // key: upper-cased name
	changed chan struct{}            // closed+replaced on every mutation
}

func newStore(initial []Message) *store {
	st := &store{boxes: map[string]*mailboxState{}, changed: make(chan struct{})}
	inbox := &mailboxState{name: "INBOX", subscribed: true, uidNext: 1, uidValidity: 1, highestModSeq: 1}
	now := time.Now()
	for _, m := range initial {
		sm := &storedMsg{uid: inbox.uidNext, subject: m.Subject, from: m.From,
			body: m.Body, flags: map[string]bool{}, date: m.Date, modseq: 1}
		inbox.uidNext++
		if sm.date.IsZero() {
			sm.date = now
		}
		if m.Flags == nil {
			sm.flags[`\Seen`] = true
		} else {
			for _, f := range m.Flags {
				sm.flags[canonFlag(f)] = true
			}
		}
		if sm.subject == "" {
			sm.subject = headerValue(m.Body, "Subject")
		}
		if sm.from == "" {
			sm.from = headerValue(m.Body, "From")
		}
		inbox.msgs = append(inbox.msgs, sm)
	}
	st.boxes["INBOX"] = inbox
	return st
}

func (st *store) broadcastLocked() {
	close(st.changed)
	st.changed = make(chan struct{})
}

func boxKey(name string) string { return strings.ToUpper(name) }

func canonBoxName(name string) string {
	if strings.EqualFold(name, "INBOX") {
		return "INBOX"
	}
	return name
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.Messages == nil {
		opts.Messages = sampleMailbox()
	}
	st := newStore(mailbox(h, opts))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c, opts, st)
		}
	}()
	return ln, nil
}

func mailbox(h kernel.Handler, opts Options) []Message {
	if h != nil {
		rep, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "imap", Kind: kernel.KindRequestReply, Operation: "document.list",
		})
		if err == nil && rep != nil && len(rep.Args) > 0 {
			msgs := make([]Message, len(rep.Args))
			for i, subj := range rep.Args {
				msgs[i].Subject = subj
				if r2, err := h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "imap", Kind: kernel.KindRequestReply, Operation: "document.get",
					Args: []string{strconv.Itoa(i)},
				}); err == nil && r2 != nil {
					msgs[i].Body = string(r2.Body)
				}
			}
			return msgs
		}
	}
	return append([]Message(nil), opts.Messages...)
}

// ---- session ----

type session struct {
	c          net.Conn
	r          *bufio.Reader
	w          *bufio.Writer
	opts       Options
	st         *store
	tlsOn      bool
	authed     bool
	selected   string // canonical mailbox name, "" if none
	readOnly   bool
	lastExists int
	lastRecent int
	condstore  bool   // ENABLE CONDSTORE / SELECT (CONDSTORE) / QRESYNC
	qresync    bool   // ENABLE QRESYNC / SELECT (QRESYNC ...)
	lastModSeq uint64 // highest MODSEQ already reported to this session
}

func (s *session) line(format string, a ...any) {
	fmt.Fprintf(s.w, format+"\r\n", a...)
	s.w.Flush()
}

func (s *session) capability() string {
	caps := []string{"IMAP4rev1"}
	if s.opts.TLSConfig != nil && !s.tlsOn {
		caps = append(caps, "STARTTLS")
	}
	if s.loginDisabled() {
		caps = append(caps, "LOGINDISABLED")
	} else {
		caps = append(caps, "AUTH=PLAIN")
	}
	caps = append(caps, "ENABLE", "CONDSTORE", "QRESYNC", "IDLE", "LITERAL+", "UIDPLUS", "MOVE", "LIST-EXTENDED", "LIST-STATUS")
	return strings.Join(caps, " ")
}

// loginDisabled reports whether RequireTLS blocks authentication on
// this (still plaintext) connection.
func (s *session) loginDisabled() bool {
	return s.opts.RequireTLS && !s.tlsOn
}

func handle(c net.Conn, opts Options, st *store) {
	s := &session{c: c, opts: opts, st: st, r: bufio.NewReader(c), w: bufio.NewWriter(c)}
	defer func() { s.c.Close() }()
	s.line("* OK [CAPABILITY %s] Sutra IMAP ready", s.capability())
	for {
		raw, err := readLine(s.r)
		if err != nil {
			return
		}
		tag, cmd, rest, ok := splitCommand(raw)
		if !ok {
			s.line("* BAD malformed command")
			continue
		}
		if !s.dispatch(tag, cmd, rest) {
			return
		}
	}
}

// dispatch returns false when the connection should close.
func (s *session) dispatch(tag, cmd, rest string) bool {
	switch cmd {
	case "CAPABILITY":
		s.line("* CAPABILITY %s", s.capability())
		s.line("%s OK CAPABILITY completed", tag)
		return true
	case "LOGOUT":
		s.line("* BYE Sutra IMAP logging out")
		s.line("%s OK LOGOUT completed", tag)
		return false
	case "NOOP", "CHECK":
		if s.selected != "" {
			s.notifyChanges()
		}
		s.line("%s OK %s completed", tag, cmd)
		return true
	case "STARTTLS":
		if s.opts.TLSConfig == nil || s.tlsOn {
			s.line("%s NO STARTTLS not available", tag)
			return true
		}
		if s.authed {
			s.line("%s NO STARTTLS only before authentication", tag)
			return true
		}
		s.line("%s OK Begin TLS negotiation now", tag)
		if !s.upgradeTLS() {
			return false
		}
		s.authed, s.selected, s.readOnly = false, "", false
		s.condstore, s.qresync, s.lastModSeq = false, false, 0
		return true
	case "LOGIN":
		if s.loginDisabled() {
			s.line("%s NO [PRIVACYREQUIRED] LOGIN disabled until STARTTLS", tag)
			return true
		}
		if s.authed {
			s.line("%s NO already authenticated", tag)
			return true
		}
		parts := splitQuoted(rest)
		if len(parts) < 2 {
			s.line("%s BAD LOGIN requires user and password", tag)
			return true
		}
		if !s.checkAuth(parts[0], parts[1]) {
			s.line("%s NO LOGIN failed", tag)
			return true
		}
		s.authed = true
		s.line("%s OK LOGIN completed", tag)
		return true
	case "AUTHENTICATE":
		return s.doAuthenticate(tag, rest)
	}
	if !s.authed {
		s.line("%s NO not authenticated", tag)
		return true
	}
	switch cmd {
	case "ENABLE":
		s.doEnable(tag, rest)
	case "SELECT", "EXAMINE":
		s.doSelect(tag, cmd, rest)
	case "LIST", "LSUB":
		s.doList(tag, cmd, rest)
	case "CREATE":
		name, _ := parseMailboxArg(rest)
		if name == "" {
			s.line("%s BAD CREATE requires a mailbox name", tag)
			break
		}
		s.st.mu.Lock()
		if _, exists := s.st.boxes[boxKey(name)]; exists {
			s.st.mu.Unlock()
			s.line("%s NO mailbox already exists", tag)
			break
		}
		s.st.boxes[boxKey(name)] = &mailboxState{name: canonBoxName(name), uidNext: 1, uidValidity: 1, highestModSeq: 1}
		s.st.broadcastLocked()
		s.st.mu.Unlock()
		s.line("%s OK CREATE completed", tag)
	case "DELETE":
		name, _ := parseMailboxArg(rest)
		if strings.EqualFold(name, "INBOX") {
			s.line("%s NO cannot delete INBOX", tag)
			break
		}
		s.st.mu.Lock()
		if _, exists := s.st.boxes[boxKey(name)]; !exists {
			s.st.mu.Unlock()
			s.line("%s NO mailbox does not exist", tag)
			break
		}
		delete(s.st.boxes, boxKey(name))
		s.st.broadcastLocked()
		s.st.mu.Unlock()
		if strings.EqualFold(s.selected, name) {
			s.selected = ""
		}
		s.line("%s OK DELETE completed", tag)
	case "RENAME":
		oldName, rem := parseMailboxArg(rest)
		newName, _ := parseMailboxArg(rem)
		if oldName == "" || newName == "" {
			s.line("%s BAD RENAME requires two mailbox names", tag)
			break
		}
		if strings.EqualFold(oldName, "INBOX") {
			s.line("%s NO renaming INBOX not supported in subset", tag)
			break
		}
		s.st.mu.Lock()
		box, exists := s.st.boxes[boxKey(oldName)]
		_, targetExists := s.st.boxes[boxKey(newName)]
		if !exists {
			s.st.mu.Unlock()
			s.line("%s NO mailbox does not exist", tag)
			break
		}
		if targetExists {
			s.st.mu.Unlock()
			s.line("%s NO target mailbox already exists", tag)
			break
		}
		delete(s.st.boxes, boxKey(oldName))
		box.name = canonBoxName(newName)
		s.st.boxes[boxKey(newName)] = box
		s.st.broadcastLocked()
		s.st.mu.Unlock()
		if strings.EqualFold(s.selected, oldName) {
			s.selected = canonBoxName(newName)
		}
		s.line("%s OK RENAME completed", tag)
	case "SUBSCRIBE", "UNSUBSCRIBE":
		name, _ := parseMailboxArg(rest)
		s.st.mu.Lock()
		box, exists := s.st.boxes[boxKey(name)]
		if exists {
			box.subscribed = cmd == "SUBSCRIBE"
			s.st.broadcastLocked()
		}
		s.st.mu.Unlock()
		if !exists {
			s.line("%s NO mailbox does not exist", tag)
		} else {
			s.line("%s OK %s completed", tag, cmd)
		}
	case "STATUS":
		s.doStatus(tag, rest)
	case "APPEND":
		return s.doAppend(tag, rest)
	case "FETCH":
		s.doFetch(tag, rest, false)
	case "STORE":
		s.doStore(tag, rest, false)
	case "SEARCH":
		s.doSearch(tag, rest, false)
	case "COPY":
		s.doCopy(tag, rest, false)
	case "MOVE":
		s.doMove(tag, rest, false)
	case "EXPUNGE":
		s.doExpunge(tag, "", false)
	case "CLOSE":
		if s.selected == "" {
			s.line("%s NO no mailbox selected", tag)
			break
		}
		if !s.readOnly {
			s.expungeDeleted(false) // silent, per RFC 3501 CLOSE
		}
		s.selected, s.readOnly = "", false
		s.line("%s OK CLOSE completed", tag)
	case "UNSELECT":
		s.selected, s.readOnly = "", false
		s.line("%s OK UNSELECT completed", tag)
	case "IDLE":
		return s.doIdle(tag)
	case "UID":
		sub, subRest := splitFirst(rest)
		switch strings.ToUpper(sub) {
		case "FETCH":
			s.doFetch(tag, subRest, true)
		case "STORE":
			s.doStore(tag, subRest, true)
		case "SEARCH":
			s.doSearch(tag, subRest, true)
		case "COPY":
			s.doCopy(tag, subRest, true)
		case "MOVE":
			s.doMove(tag, subRest, true)
		case "EXPUNGE":
			s.doExpunge(tag, subRest, true)
		default:
			s.line("%s BAD unsupported UID subcommand", tag)
		}
	default:
		s.line("%s BAD command not supported in subset", tag)
	}
	return true
}

func (s *session) checkAuth(user, pass string) bool {
	return s.opts.CheckAuth == nil || s.opts.CheckAuth(user, pass)
}

func (s *session) doAuthenticate(tag, rest string) bool {
	if s.loginDisabled() {
		s.line("%s NO [PRIVACYREQUIRED] AUTHENTICATE disabled until STARTTLS", tag)
		return true
	}
	if s.authed {
		s.line("%s NO already authenticated", tag)
		return true
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "PLAIN") {
		s.line("%s NO unsupported authentication mechanism", tag)
		return true
	}
	resp := ""
	if len(fields) > 1 {
		resp = fields[1]
		if resp == "=" {
			resp = ""
		}
	} else {
		fmt.Fprintf(s.w, "+ \r\n")
		s.w.Flush()
		l, err := readLine(s.r)
		if err != nil {
			return false
		}
		resp = strings.TrimSpace(l)
	}
	if resp == "*" {
		s.line("%s BAD AUTHENTICATE cancelled", tag)
		return true
	}
	dec, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		s.line("%s BAD malformed authentication response", tag)
		return true
	}
	parts := strings.Split(string(dec), "\x00")
	if len(parts) != 3 || !s.checkAuth(parts[1], parts[2]) {
		s.line("%s NO AUTHENTICATE failed", tag)
		return true
	}
	s.authed = true
	s.line("%s OK AUTHENTICATE completed", tag)
	return true
}

func (s *session) upgradeTLS() bool {
	if n := s.r.Buffered(); n > 0 {
		_, _ = s.r.Discard(n)
	}
	tc := tls.Server(s.c, s.opts.TLSConfig)
	_ = tc.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tc.Handshake(); err != nil {
		return false
	}
	_ = tc.SetDeadline(time.Time{})
	s.c = tc
	s.r = bufio.NewReader(tc)
	s.w = bufio.NewWriter(tc)
	s.tlsOn = true
	return true
}

// selectedBox returns the selected mailbox; caller holds st.mu.
func (s *session) selectedBox() *mailboxState {
	if s.selected == "" {
		return nil
	}
	return s.st.boxes[boxKey(s.selected)]
}

func counts(box *mailboxState) (exists, recent, unseen int) {
	exists = len(box.msgs)
	for _, m := range box.msgs {
		if m.flags[`\Recent`] {
			recent++
		}
		if !m.flags[`\Seen`] {
			unseen++
		}
	}
	return
}

// doEnable implements RFC 5161 ENABLE for CONDSTORE and QRESYNC
// (QRESYNC implies CONDSTORE). Unknown capabilities are not enabled
// and not listed, per RFC 5161.
func (s *session) doEnable(tag, rest string) {
	var enabled []string
	for _, capName := range strings.Fields(strings.ToUpper(rest)) {
		switch capName {
		case "CONDSTORE":
			if !s.condstore {
				s.condstore = true
				enabled = append(enabled, "CONDSTORE")
			}
		case "QRESYNC":
			if !s.qresync {
				s.qresync = true
				enabled = append(enabled, "QRESYNC")
			}
			if !s.condstore {
				s.condstore = true
				enabled = append(enabled, "CONDSTORE")
			}
		}
	}
	if len(enabled) > 0 {
		s.line("* ENABLED %s", strings.Join(enabled, " "))
	}
	if s.condstore && s.selected != "" {
		s.st.mu.Lock()
		if box := s.selectedBox(); box != nil {
			s.line("* OK [HIGHESTMODSEQ %d] Highest", box.highestModSeq)
		}
		s.st.mu.Unlock()
	}
	s.line("%s OK ENABLE completed", tag)
}

// notifyChanges sends untagged updates for the selected mailbox:
// EXISTS/RECENT on count changes, plus (CONDSTORE) FETCH flag updates
// and (QRESYNC) VANISHED for changes since the MODSEQ last reported
// to this session. Returns whether anything was sent and the store's
// current change channel (captured under the same lock, for IDLE).
func (s *session) notifyChanges() (bool, chan struct{}) {
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		changed := s.st.changed
		s.st.mu.Unlock()
		return false, changed
	}
	exists, recent, _ := counts(box)
	var lines []string
	if exists != s.lastExists || recent != s.lastRecent {
		lines = append(lines, fmt.Sprintf("* %d EXISTS", exists),
			fmt.Sprintf("* %d RECENT", recent))
	}
	if (s.condstore || s.qresync) && s.lastModSeq > 0 && box.highestModSeq > s.lastModSeq {
		if s.qresync {
			var gone []int
			for _, rec := range box.expunged {
				if rec.modseq > s.lastModSeq {
					gone = append(gone, rec.uid)
				}
			}
			if len(gone) > 0 {
				lines = append(lines, "* VANISHED "+uidSetString(gone))
			}
		}
		for i, m := range box.msgs {
			if m.modseq > s.lastModSeq {
				lines = append(lines, fmt.Sprintf("* %d FETCH (UID %d FLAGS (%s) MODSEQ (%d))",
					i+1, m.uid, formatFlags(m.flags), m.modseq))
			}
		}
	}
	highest := box.highestModSeq
	changed := s.st.changed
	s.st.mu.Unlock()
	for _, l := range lines {
		s.line("%s", l)
	}
	if len(lines) > 0 {
		s.lastExists, s.lastRecent = exists, recent
	}
	if s.condstore || s.qresync {
		s.lastModSeq = highest
	}
	return len(lines) > 0, changed
}

// uidSetString compresses UIDs into IMAP sequence-set form (1:3,5).
func uidSetString(uids []int) string {
	if len(uids) == 0 {
		return ""
	}
	sort.Ints(uids)
	var parts []string
	start, prev := uids[0], uids[0]
	flush := func() {
		if start == prev {
			parts = append(parts, strconv.Itoa(start))
		} else {
			parts = append(parts, fmt.Sprintf("%d:%d", start, prev))
		}
	}
	for _, u := range uids[1:] {
		if u == prev+1 {
			prev = u
			continue
		}
		flush()
		start, prev = u, u
	}
	flush()
	return strings.Join(parts, ",")
}

func (s *session) doSelect(tag, cmd, rest string) {
	name, rem := parseMailboxArg(rest)
	// SELECT parameters subset: (CONDSTORE) and
	// (QRESYNC (uidvalidity modseq [known-uids [seq-match]])).
	// Known-UIDs / sequence-match are parsed over and ignored.
	params := strings.ToUpper(rem)
	if strings.Contains(params, "CONDSTORE") {
		s.condstore = true
	}
	qrUIDValidity, qrModSeq, hasQResync := parseQResyncParams(rem)
	if hasQResync {
		s.qresync, s.condstore = true, true
	}
	s.st.mu.Lock()
	box, ok := s.st.boxes[boxKey(name)]
	if !ok {
		s.st.mu.Unlock()
		s.line("%s NO mailbox does not exist", tag)
		return
	}
	exists, recent, _ := counts(box)
	uidNext, uidValidity := box.uidNext, box.uidValidity
	highest := box.highestModSeq
	var resyncLines []string
	if hasQResync && qrUIDValidity == uidValidity && qrModSeq > 0 && qrModSeq < highest {
		var gone []int
		for _, rec := range box.expunged {
			if rec.modseq > qrModSeq {
				gone = append(gone, rec.uid)
			}
		}
		if len(gone) > 0 {
			resyncLines = append(resyncLines, "* VANISHED (EARLIER) "+uidSetString(gone))
		}
		for i, m := range box.msgs {
			if m.modseq > qrModSeq {
				resyncLines = append(resyncLines, fmt.Sprintf(
					"* %d FETCH (UID %d FLAGS (%s) MODSEQ (%d))",
					i+1, m.uid, formatFlags(m.flags), m.modseq))
			}
		}
	}
	s.st.mu.Unlock()
	s.selected = box.name
	s.readOnly = cmd == "EXAMINE"
	s.lastExists, s.lastRecent = exists, recent
	s.lastModSeq = highest
	s.line("* %d EXISTS", exists)
	s.line("* %d RECENT", recent)
	s.line("* OK [UIDVALIDITY %d] UIDs valid", uidValidity)
	s.line("* OK [UIDNEXT %d] Predicted next UID", uidNext)
	if s.condstore {
		s.line("* OK [HIGHESTMODSEQ %d] Highest", highest)
	}
	for _, l := range resyncLines {
		s.line("%s", l)
	}
	s.line(`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`)
	s.line(`* OK [PERMANENTFLAGS (\Answered \Flagged \Deleted \Seen \Draft \*)] Limited`)
	ro := "READ-WRITE"
	if s.readOnly {
		ro = "READ-ONLY"
	}
	s.line("%s OK [%s] %s completed", tag, ro, cmd)
}

// parseQResyncParams extracts (uidvalidity, modseq) from a
// "(QRESYNC (uidvalidity modseq ...))" SELECT parameter.
func parseQResyncParams(rem string) (int, uint64, bool) {
	idx := strings.Index(strings.ToUpper(rem), "QRESYNC")
	if idx < 0 {
		return 0, 0, false
	}
	rest := rem[idx+len("QRESYNC"):]
	open := strings.Index(rest, "(")
	if open < 0 {
		return 0, 0, true // tolerated, no resync data
	}
	rest = rest[open+1:]
	// First two integer tokens are uidvalidity and modseq; later
	// known-uids / sequence-match sets are ignored in this subset.
	var nums []uint64
	for _, f := range strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == '(' || r == ')' || r == '\t'
	}) {
		if n, err := strconv.ParseUint(f, 10, 64); err == nil {
			nums = append(nums, n)
			if len(nums) == 2 {
				break
			}
		} else {
			break
		}
	}
	if len(nums) < 2 {
		return 0, 0, true
	}
	return int(nums[0]), nums[1], true
}

// matchPattern implements IMAP LIST wildcards: * crosses the hierarchy
// delimiter, % does not.
func matchPattern(pattern, name string) bool {
	// Case-insensitive for INBOX; otherwise exact (store keys are
	// case-insensitive in this subset, so fold both).
	p, n := strings.ToUpper(pattern), strings.ToUpper(name)
	return wildcard(p, n)
}

func wildcard(p, n string) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := 0; i <= len(n); i++ {
				if wildcard(p[1:], n[i:]) {
					return true
				}
			}
			return false
		case '%':
			for i := 0; i <= len(n); i++ {
				if wildcard(p[1:], n[i:]) {
					return true
				}
				if i < len(n) && n[i] == '/' {
					break
				}
			}
			return false
		default:
			if len(n) == 0 || p[0] != n[0] {
				return false
			}
			p, n = p[1:], n[1:]
		}
	}
	return len(n) == 0
}

func (s *session) doStatus(tag, rest string) {
	name, rem := parseMailboxArg(rest)
	want := strings.Fields(strings.Trim(strings.ToUpper(rem), "()"))
	for _, item := range want {
		if !knownStatusItems[item] {
			s.line("%s BAD unsupported STATUS item %q", tag, item)
			return
		}
	}
	s.st.mu.Lock()
	box, ok := s.st.boxes[boxKey(name)]
	if !ok {
		s.st.mu.Unlock()
		s.line("%s NO mailbox does not exist", tag)
		return
	}
	items := statusItems(box, want)
	s.st.mu.Unlock()
	for _, item := range want {
		if item == "HIGHESTMODSEQ" {
			s.condstore = true // RFC 4551: STATUS HIGHESTMODSEQ enables CONDSTORE
		}
	}
	s.line("* STATUS %q (%s)", canonBoxName(name), strings.Join(items, " "))
	s.line("%s OK STATUS completed", tag)
}

func (s *session) doAppend(tag, rest string) bool {
	name, rem := parseMailboxArg(rest)
	if name == "" {
		s.line("%s BAD APPEND requires a mailbox", tag)
		return true
	}
	rem = strings.TrimSpace(rem)
	// Optional literal at the end: {n} or {n+}
	literal := -1
	nonSync := false
	if strings.HasSuffix(rem, "}") {
		if open := strings.LastIndex(rem, "{"); open >= 0 {
			inside := rem[open+1 : len(rem)-1]
			if strings.HasSuffix(inside, "+") {
				nonSync = true
				inside = strings.TrimSuffix(inside, "+")
			}
			if n, err := strconv.Atoi(inside); err == nil {
				literal = n
				rem = strings.TrimSpace(rem[:open])
			}
		}
	}
	// Remaining segments: optional (flags), optional "date", or a
	// quoted message when no literal was given.
	var flags []string
	date := time.Now()
	var quotedBody string
	haveQuoted := false
	for _, seg := range scanSegments(rem) {
		switch {
		case strings.HasPrefix(seg, "("):
			flags = strings.Fields(strings.Trim(seg, "()"))
		case strings.HasPrefix(seg, `"`):
			val := unquote(seg)
			if d, err := parseIMAPDate(val); err == nil {
				date = d
			} else {
				quotedBody, haveQuoted = val, true
			}
		}
	}
	var body string
	if literal >= 0 {
		if literal > 25<<20 {
			s.line("%s NO message too large", tag)
			return false // cannot resync past an unread huge literal
		}
		if !nonSync {
			fmt.Fprintf(s.w, "+ Ready for literal data\r\n")
			s.w.Flush()
		}
		buf := make([]byte, literal)
		if _, err := io.ReadFull(s.r, buf); err != nil {
			return false
		}
		body = string(buf)
		// Consume the CRLF terminating the command line.
		if _, err := readLine(s.r); err != nil {
			return false
		}
	} else if haveQuoted {
		body = quotedBody
	} else {
		s.line("%s BAD APPEND requires a literal message", tag)
		return true
	}
	s.st.mu.Lock()
	box, ok := s.st.boxes[boxKey(name)]
	if !ok {
		s.st.mu.Unlock()
		s.line("%s NO [TRYCREATE] mailbox does not exist", tag)
		return true
	}
	sm := &storedMsg{uid: box.uidNext, body: body, flags: map[string]bool{`\Recent`: true}, date: date,
		subject: headerValue(body, "Subject"), from: headerValue(body, "From")}
	box.uidNext++
	box.bumpLocked(sm)
	for _, f := range flags {
		if cf := canonFlag(f); cf != `\Recent` {
			sm.flags[cf] = true
		}
	}
	box.msgs = append(box.msgs, sm)
	uid, uidValidity := sm.uid, box.uidValidity
	exists, recent, _ := counts(box)
	s.st.broadcastLocked()
	s.st.mu.Unlock()
	if strings.EqualFold(s.selected, name) {
		s.line("* %d EXISTS", exists)
		s.line("* %d RECENT", recent)
		s.lastExists, s.lastRecent = exists, recent
	}
	s.line("%s OK [APPENDUID %d %d] APPEND completed", tag, uidValidity, uid)
	return true
}

func parseIMAPDate(v string) (time.Time, error) {
	for _, layout := range []string{"02-Jan-2006 15:04:05 -0700", "2-Jan-2006 15:04:05 -0700"} {
		if d, err := time.Parse(layout, v); err == nil {
			return d, nil
		}
	}
	return time.Time{}, fmt.Errorf("bad date")
}

// resolveSeqs maps a sequence/UID set to 1-based sequence numbers.
// Caller holds st.mu. It returns nil only for a syntactically invalid
// set (or an out-of-range sequence number); a valid UID set naming
// no existing message returns an empty slice.
func resolveSeqs(box *mailboxState, spec string, uidMode bool) []int {
	if !uidMode {
		return parseSeq(spec, len(box.msgs))
	}
	if !validSeqSet(spec) {
		return nil
	}
	max := maxUID(box)
	seqs := []int{}
	for i, m := range box.msgs {
		if seqSetContainsMax(spec, m.uid, max) {
			seqs = append(seqs, i+1)
		}
	}
	return seqs
}

func maxUID(box *mailboxState) int {
	max := 0
	for _, m := range box.msgs {
		if m.uid > max {
			max = m.uid
		}
	}
	return max
}

func (s *session) doFetch(tag, rest string, uidMode bool) {
	spec, itemsRaw := splitFirst(rest)
	if spec == "" || strings.TrimSpace(itemsRaw) == "" {
		s.line("%s BAD FETCH requires a sequence set and data items", tag)
		return
	}
	// FETCH modifier subset: (CHANGEDSINCE n) after the item list.
	// The modifier is parenthesized, which also keeps a header field
	// literally named CHANGEDSINCE inside BODY[HEADER.FIELDS (...)]
	// from being mistaken for it only when it is not parenthesized
	// the same way; that pathological case is not distinguished.
	var changedSince uint64
	if idx := strings.Index(strings.ToUpper(itemsRaw), "(CHANGEDSINCE"); idx >= 0 {
		fields := strings.FieldsFunc(itemsRaw[idx+len("(CHANGEDSINCE"):], func(r rune) bool {
			return r == ' ' || r == '(' || r == ')' || r == '\t'
		})
		if len(fields) == 0 {
			s.line("%s BAD CHANGEDSINCE requires a modseq value", tag)
			return
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			s.line("%s BAD invalid CHANGEDSINCE value", tag)
			return
		}
		changedSince = n
		s.condstore = true // RFC 4551: CHANGEDSINCE enables CONDSTORE
		itemsRaw = strings.TrimSpace(itemsRaw[:idx])
	}
	items, err := parseFetchItems(itemsRaw)
	if err != nil {
		s.line("%s BAD %s", tag, err)
		return
	}
	setsSeen := false
	for _, it := range items {
		if it.setsSeen() {
			setsSeen = true
		}
	}
	if s.selected != "" {
		s.notifyChanges() // flush other sessions' updates first
	}
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		s.st.mu.Unlock()
		s.line("%s NO no mailbox selected", tag)
		return
	}
	seqs := resolveSeqs(box, spec, uidMode)
	if seqs == nil {
		s.st.mu.Unlock()
		s.line("%s BAD invalid sequence set", tag)
		return
	}
	var out []string
	for _, seq := range seqs {
		m := box.msgs[seq-1]
		if changedSince > 0 && m.modseq <= changedSince {
			continue
		}
		flagsChanged := false
		if setsSeen && !s.readOnly && !m.flags[`\Seen`] {
			m.flags[`\Seen`] = true
			box.bumpLocked(m)
			flagsChanged = true
		}
		out = append(out, formatFetch(seq, m, items, s.condstore, flagsChanged))
	}
	if s.condstore || s.qresync {
		s.lastModSeq = box.highestModSeq
	}
	s.st.broadcastLocked()
	s.st.mu.Unlock()
	for _, l := range out {
		fmt.Fprint(s.w, l)
	}
	s.w.Flush()
	s.line("%s OK FETCH completed", tag)
}

// formatFetch renders one untagged FETCH response. UID always comes
// first (required for UID FETCH, harmless otherwise); the remaining
// items follow in request order. When fetching implicitly set \Seen
// and FLAGS was not requested, FLAGS is included so the client sees
// the change, per RFC 3501.
func formatFetch(seq int, m *storedMsg, items []fetchItem, condstore, flagsChanged bool) string {
	parts := []string{fmt.Sprintf("UID %d", m.uid)}
	wantFlags := flagsChanged
	for _, it := range items {
		if it.name == "FLAGS" {
			wantFlags = true
		}
	}
	flagsDone, modseqDone := false, false
	emitFlags := func() {
		if wantFlags && !flagsDone {
			parts = append(parts, fmt.Sprintf("FLAGS (%s)", formatFlags(m.flags)))
			if condstore {
				parts = append(parts, fmt.Sprintf("MODSEQ (%d)", m.modseq))
				modseqDone = true
			}
			flagsDone = true
		}
	}
	for _, it := range items {
		switch {
		case it.name == "UID":
			// Already emitted first.
		case it.name == "FLAGS":
			emitFlags()
		case it.name == "MODSEQ":
			emitFlags() // MODSEQ rides with FLAGS when CONDSTORE is on
			if !modseqDone {
				parts = append(parts, fmt.Sprintf("MODSEQ (%d)", m.modseq))
				modseqDone = true
			}
		case it.name == "INTERNALDATE":
			parts = append(parts, fmt.Sprintf("INTERNALDATE %q", m.date.Format("02-Jan-2006 15:04:05 -0700")))
		case it.name == "ENVELOPE":
			parts = append(parts, fmt.Sprintf(`ENVELOPE (%q %q ((NIL NIL %q NIL)) NIL NIL NIL NIL NIL NIL NIL)`,
				m.date.Format("Mon, 02 Jan 2006 15:04:05 -0700"), m.subject, m.from))
		case it.name == "RFC822.SIZE":
			parts = append(parts, fmt.Sprintf("RFC822.SIZE %d", len(m.body)))
		case it.name == "BODYSTRUCTURE":
			parts = append(parts, "BODYSTRUCTURE "+bodyStructure(m.body, true))
		case it.name == "BODY":
			parts = append(parts, "BODY "+bodyStructure(m.body, false))
		case it.isBody:
			data, ok := extractSection(m.body, it.section)
			if it.name == "RFC822" {
				data, ok = m.body, true
			}
			if !ok {
				parts = append(parts, it.name+" NIL")
			} else {
				data = applyPartial(data, it)
				parts = append(parts, fmt.Sprintf("%s {%d}\r\n%s", it.name, len(data), data))
			}
		}
	}
	emitFlags()
	return fmt.Sprintf("* %d FETCH (%s)\r\n", seq, strings.Join(parts, " "))
}

func (s *session) doStore(tag, rest string, uidMode bool) {
	spec, rem := splitFirst(rest)
	// STORE modifier subset: (UNCHANGEDSINCE n) before the item.
	var unchangedSince uint64
	hasUnchangedSince := false
	if trimmed := strings.TrimSpace(rem); strings.HasPrefix(trimmed, "(") {
		if close := strings.Index(trimmed, ")"); close > 0 {
			inside := strings.ToUpper(trimmed[1:close])
			if strings.HasPrefix(inside, "UNCHANGEDSINCE") {
				fields := strings.Fields(inside)
				if len(fields) != 2 {
					s.line("%s BAD UNCHANGEDSINCE requires a modseq value", tag)
					return
				}
				n, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					s.line("%s BAD invalid UNCHANGEDSINCE value", tag)
					return
				}
				unchangedSince, hasUnchangedSince = n, true
				s.condstore = true // RFC 4551: UNCHANGEDSINCE enables CONDSTORE
				rem = strings.TrimSpace(trimmed[close+1:])
			}
		}
	}
	item, flagsRaw := splitFirst(rem)
	if spec == "" || item == "" {
		s.line("%s BAD STORE requires sequence set and item", tag)
		return
	}
	itemU := strings.ToUpper(item)
	silent := strings.HasSuffix(itemU, ".SILENT")
	mode := strings.TrimSuffix(itemU, ".SILENT")
	if mode != "FLAGS" && mode != "+FLAGS" && mode != "-FLAGS" {
		s.line("%s BAD unsupported STORE item", tag)
		return
	}
	flagList := strings.Fields(strings.Trim(strings.TrimSpace(flagsRaw), "()"))
	if s.selected != "" {
		s.notifyChanges()
	}
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		s.st.mu.Unlock()
		s.line("%s NO no mailbox selected", tag)
		return
	}
	if s.readOnly {
		s.st.mu.Unlock()
		s.line("%s NO mailbox is read-only", tag)
		return
	}
	seqs := resolveSeqs(box, spec, uidMode)
	if seqs == nil {
		s.st.mu.Unlock()
		s.line("%s BAD invalid sequence set", tag)
		return
	}
	var updates []string
	var modifiedFailed []int
	for _, seq := range seqs {
		m := box.msgs[seq-1]
		if hasUnchangedSince && m.modseq > unchangedSince {
			// Changed since the client's view: leave it alone and
			// report it in [MODIFIED ...] (RFC 4551).
			if uidMode {
				modifiedFailed = append(modifiedFailed, m.uid)
			} else {
				modifiedFailed = append(modifiedFailed, seq)
			}
			continue
		}
		before := formatFlags(m.flags)
		switch mode {
		case "FLAGS":
			recent := m.flags[`\Recent`]
			m.flags = map[string]bool{}
			if recent {
				m.flags[`\Recent`] = true
			}
			for _, f := range flagList {
				if cf := canonFlag(f); cf != `\Recent` {
					m.flags[cf] = true
				}
			}
		case "+FLAGS":
			for _, f := range flagList {
				if cf := canonFlag(f); cf != `\Recent` {
					m.flags[cf] = true
				}
			}
		case "-FLAGS":
			for _, f := range flagList {
				deleteFlagFold(m, canonFlag(f))
			}
		}
		if formatFlags(m.flags) != before {
			box.bumpLocked(m)
		}
		if !silent {
			modseq := ""
			if s.condstore {
				modseq = fmt.Sprintf(" MODSEQ (%d)", m.modseq)
			}
			if uidMode {
				updates = append(updates, fmt.Sprintf("* %d FETCH (UID %d FLAGS (%s)%s)", seq, m.uid, formatFlags(m.flags), modseq))
			} else {
				updates = append(updates, fmt.Sprintf("* %d FETCH (FLAGS (%s)%s)", seq, formatFlags(m.flags), modseq))
			}
		}
	}
	if s.condstore || s.qresync {
		s.lastModSeq = box.highestModSeq
	}
	s.st.broadcastLocked()
	s.st.mu.Unlock()
	for _, u := range updates {
		s.line("%s", u)
	}
	if len(modifiedFailed) > 0 {
		s.line("%s OK [MODIFIED %s] STORE completed", tag, uidSetString(modifiedFailed))
	} else {
		s.line("%s OK STORE completed", tag)
	}
}

// deleteFlagFold removes a flag, matching keywords case-insensitively.
func deleteFlagFold(m *storedMsg, flag string) {
	for f := range m.flags {
		if strings.EqualFold(f, flag) {
			delete(m.flags, f)
		}
	}
}

func hasFlagFold(m *storedMsg, flag string) bool {
	for f := range m.flags {
		if m.flags[f] && strings.EqualFold(f, flag) {
			return true
		}
	}
	return false
}

func (s *session) doSearch(tag, rest string, uidMode bool) {
	criteria := strings.TrimSpace(rest)
	// Trailing literal string: SEARCH SUBJECT {5} / {5+} then octets,
	// possibly followed by more criteria on the next line.
	for {
		open := strings.LastIndex(criteria, "{")
		if open < 0 || !strings.HasSuffix(criteria, "}") {
			break
		}
		inside := criteria[open+1 : len(criteria)-1]
		nonSync := strings.HasSuffix(inside, "+")
		n, err := strconv.Atoi(strings.TrimSuffix(inside, "+"))
		if err != nil || n < 0 || n > 1<<20 {
			break
		}
		if !nonSync {
			fmt.Fprintf(s.w, "+ Ready for literal data\r\n")
			s.w.Flush()
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(s.r, buf); err != nil {
			return
		}
		tail, err := readLine(s.r)
		if err != nil {
			return
		}
		criteria = strings.TrimSpace(criteria[:open]) + " " +
			strconv.Quote(string(buf)) + " " + strings.TrimSpace(tail)
		criteria = strings.TrimSpace(criteria)
	}
	// Optional RETURN (MIN MAX ALL COUNT) ESEARCH options
	// (RFC 4731); accepted before or after CHARSET for leniency,
	// though the grammar places it after CHARSET.
	sr, restCriteria, err := parseSearchReturn(criteria)
	if err != nil {
		s.line("%s BAD %s", tag, err)
		return
	}
	criteria = restCriteria
	// Optional CHARSET prefix (UTF-8 / US-ASCII subset).
	if fields := strings.Fields(criteria); len(fields) >= 2 && strings.EqualFold(fields[0], "CHARSET") {
		switch strings.ToUpper(strings.Trim(fields[1], `"`)) {
		case "UTF-8", "US-ASCII", "ASCII":
		default:
			s.line("%s BAD [BADCHARSET (UTF-8 US-ASCII)] unsupported charset", tag)
			return
		}
		criteria = strings.TrimSpace(strings.TrimPrefix(criteria, fields[0]))
		criteria = strings.TrimSpace(strings.TrimPrefix(criteria, fields[1]))
	}
	if !sr.present {
		var err error
		sr, criteria, err = parseSearchReturn(criteria)
		if err != nil {
			s.line("%s BAD %s", tag, err)
			return
		}
	}
	toks, err := tokenize(criteria)
	if err != nil || len(toks) == 0 {
		s.line("%s BAD invalid SEARCH criteria", tag)
		return
	}
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		s.st.mu.Unlock()
		s.line("%s NO no mailbox selected", tag)
		return
	}
	msgs := make([]storedMsg, len(box.msgs))
	for i, m := range box.msgs {
		msgs[i] = m.copy()
	}
	s.st.mu.Unlock()
	p := &searchParser{toks: toks, total: len(msgs), maxUID: maxUIDOf(msgs)}
	pred, err := p.parseKeys()
	if err != nil || p.pos != len(p.toks) {
		s.line("%s BAD invalid SEARCH criteria", tag)
		return
	}
	var hits []int
	for i := range msgs {
		if pred(i+1, &msgs[i]) {
			if uidMode {
				hits = append(hits, msgs[i].uid)
			} else {
				hits = append(hits, i+1)
			}
		}
	}
	if sr.present {
		s.line("%s", esearchLine(tag, uidMode, sr, hits))
	} else if len(hits) > 0 {
		parts := make([]string, len(hits))
		for i, h := range hits {
			parts[i] = strconv.Itoa(h)
		}
		s.line("* SEARCH %s", strings.Join(parts, " "))
	} else {
		s.line("* SEARCH")
	}
	s.line("%s OK SEARCH completed", tag)
}

// expungeDeleted removes \Deleted from the selected box, optionally
// restricted to a UID set. Returns untagged lines to send.
func (s *session) expungeDeleted(announce bool) []string {
	return s.expungeSet("", false, announce)
}

func (s *session) expungeSet(spec string, uidMode, announce bool) []string {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	box := s.selectedBox()
	if box == nil {
		return nil
	}
	var only map[int]bool
	if uidMode && spec != "" {
		only = map[int]bool{}
		for _, seq := range resolveSeqs(box, spec, true) {
			only[box.msgs[seq-1].uid] = true
		}
	}
	var lines []string
	var vanished []int
	kept := box.msgs[:0]
	seq := 0 // sequence number in the shrinking mailbox
	for _, m := range box.msgs {
		seq++
		if m.flags[`\Deleted`] && (only == nil || only[m.uid]) {
			box.highestModSeq++
			box.expunged = append(box.expunged, expungedRec{uid: m.uid, modseq: box.highestModSeq})
			if announce && s.qresync {
				vanished = append(vanished, m.uid)
			} else if announce {
				lines = append(lines, fmt.Sprintf("* %d EXPUNGE", seq))
			}
			seq-- // following messages shift down
			continue
		}
		kept = append(kept, m)
	}
	if len(vanished) > 0 {
		lines = append(lines, "* VANISHED "+uidSetString(vanished))
	}
	// Clear tail pointers before truncating.
	for i := len(kept); i < len(box.msgs); i++ {
		box.msgs[i] = nil
	}
	box.msgs = kept
	s.lastExists, s.lastRecent, _ = counts(box)
	if s.condstore || s.qresync {
		s.lastModSeq = box.highestModSeq
	}
	s.st.broadcastLocked()
	return lines
}

func (s *session) doExpunge(tag, spec string, uidMode bool) {
	if uidMode && !validSeqSet(spec) {
		// UID EXPUNGE (RFC 4315) requires a UID set; a valid set
		// naming no \Deleted message is a successful no-op.
		s.line("%s BAD UID EXPUNGE requires a valid UID set", tag)
		return
	}
	if s.selected == "" {
		s.line("%s NO no mailbox selected", tag)
		return
	}
	if s.readOnly {
		s.line("%s NO mailbox is read-only", tag)
		return
	}
	for _, l := range s.expungeSet(spec, uidMode, true) {
		s.line("%s", l)
	}
	s.line("%s OK EXPUNGE completed", tag)
}

func (s *session) doIdle(tag string) bool {
	if s.selected == "" {
		s.line("%s NO no mailbox selected", tag)
		return true
	}
	s.line("+ idling")
	type result struct {
		line string
		err  error
	}
	lineCh := make(chan result, 1)
	go func() {
		l, err := readLine(s.r)
		lineCh <- result{l, err}
	}()
	for {
		sent, changed := s.notifyChanges()
		if sent {
			continue
		}
		select {
		case res := <-lineCh:
			if res.err != nil {
				return false
			}
			if strings.EqualFold(strings.TrimSpace(res.line), "DONE") {
				s.line("%s OK IDLE terminated", tag)
			} else {
				s.line("%s BAD IDLE expects DONE", tag)
			}
			return true
		case <-changed:
			// Loop and report any change.
		}
	}
}

// ---- flags ----

var systemFlags = []string{`\Answered`, `\Flagged`, `\Deleted`, `\Seen`, `\Draft`, `\Recent`}

func canonFlag(f string) string {
	for _, sf := range systemFlags {
		if strings.EqualFold(f, sf) {
			return sf
		}
	}
	return f
}

func formatFlags(flags map[string]bool) string {
	var out []string
	for _, sf := range systemFlags {
		if flags[sf] {
			out = append(out, sf)
		}
	}
	var kw []string
	for f := range flags {
		isSystem := false
		for _, sf := range systemFlags {
			if f == sf {
				isSystem = true
			}
		}
		if !isSystem {
			kw = append(kw, f)
		}
	}
	sort.Strings(kw)
	return strings.Join(append(out, kw...), " ")
}

// ---- SEARCH parsing ----

type token struct {
	kind string // atom, string, (, )
	val  string
}

func tokenize(s string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			toks = append(toks, token{kind: string(c), val: string(c)})
			i++
		case c == '"':
			var sb strings.Builder
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					sb.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					closed = true
					i++
					break
				}
				sb.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string")
			}
			toks = append(toks, token{kind: "string", val: sb.String()})
		default:
			start := i
			for i < len(s) && !strings.ContainsRune(" \t()", rune(s[i])) {
				i++
			}
			toks = append(toks, token{kind: "atom", val: s[start:i]})
		}
	}
	return toks, nil
}

type predicate func(seq int, m *storedMsg) bool

type searchParser struct {
	toks   []token
	pos    int
	total  int
	maxUID int
}

// maxUIDOf returns the largest UID in a message snapshot (0 if empty).
func maxUIDOf(msgs []storedMsg) int {
	max := 0
	for i := range msgs {
		if msgs[i].uid > max {
			max = msgs[i].uid
		}
	}
	return max
}

// parseKeys parses a sequence of keys (implicit AND) until ) or EOF.
func (p *searchParser) parseKeys() (predicate, error) {
	var preds []predicate
	for p.pos < len(p.toks) && p.toks[p.pos].kind != ")" {
		pred, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		preds = append(preds, pred)
	}
	if len(preds) == 0 {
		return nil, fmt.Errorf("empty criteria")
	}
	return func(seq int, m *storedMsg) bool {
		for _, pr := range preds {
			if !pr(seq, m) {
				return false
			}
		}
		return true
	}, nil
}

func (p *searchParser) next() (token, error) {
	if p.pos >= len(p.toks) {
		return token{}, fmt.Errorf("unexpected end")
	}
	t := p.toks[p.pos]
	p.pos++
	return t, nil
}

func (p *searchParser) nextString() (string, error) {
	t, err := p.next()
	if err != nil {
		return "", err
	}
	if t.kind == "(" || t.kind == ")" {
		return "", fmt.Errorf("expected string")
	}
	return t.val, nil
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToUpper(haystack), strings.ToUpper(needle))
}

func (p *searchParser) parseKey() (predicate, error) {
	t, err := p.next()
	if err != nil {
		return nil, err
	}
	if t.kind == "(" {
		pred, err := p.parseKeys()
		if err != nil {
			return nil, err
		}
		end, err := p.next()
		if err != nil || end.kind != ")" {
			return nil, fmt.Errorf("missing )")
		}
		return pred, nil
	}
	key := strings.ToUpper(t.val)
	flagPred := func(flag string, want bool) predicate {
		return func(_ int, m *storedMsg) bool { return m.flags[flag] == want }
	}
	switch key {
	case "ALL":
		return func(int, *storedMsg) bool { return true }, nil
	case "SEEN":
		return flagPred(`\Seen`, true), nil
	case "UNSEEN":
		return flagPred(`\Seen`, false), nil
	case "DELETED":
		return flagPred(`\Deleted`, true), nil
	case "UNDELETED":
		return flagPred(`\Deleted`, false), nil
	case "FLAGGED":
		return flagPred(`\Flagged`, true), nil
	case "UNFLAGGED":
		return flagPred(`\Flagged`, false), nil
	case "ANSWERED":
		return flagPred(`\Answered`, true), nil
	case "UNANSWERED":
		return flagPred(`\Answered`, false), nil
	case "DRAFT":
		return flagPred(`\Draft`, true), nil
	case "UNDRAFT":
		return flagPred(`\Draft`, false), nil
	case "RECENT":
		return flagPred(`\Recent`, true), nil
	case "OLD":
		return flagPred(`\Recent`, false), nil
	case "NEW":
		return func(_ int, m *storedMsg) bool {
			return m.flags[`\Recent`] && !m.flags[`\Seen`]
		}, nil
	case "FROM", "SUBJECT", "TEXT", "BODY", "TO", "CC", "BCC":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		return func(_ int, m *storedMsg) bool {
			switch key {
			case "FROM":
				return containsFold(m.from, v) || containsFold(headerValue(m.body, "From"), v)
			case "SUBJECT":
				return containsFold(m.subject, v) || containsFold(headerValue(m.body, "Subject"), v)
			case "TEXT":
				return containsFold(m.body, v)
			case "BODY":
				return containsFold(bodyText(m.body), v)
			default:
				return containsFold(headerValue(m.body, key), v)
			}
		}, nil
	case "HEADER":
		field, err := p.nextString()
		if err != nil {
			return nil, err
		}
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		return func(_ int, m *storedMsg) bool {
			hv := headerValue(m.body, field)
			if v == "" || strings.EqualFold(v, "NIL") {
				return hv != ""
			}
			return containsFold(hv, v)
		}, nil
	case "KEYWORD", "UNKEYWORD":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		want := key == "KEYWORD"
		return func(_ int, m *storedMsg) bool { return hasFlagFold(m, v) == want }, nil
	case "SINCE", "BEFORE", "ON", "SENTSINCE", "SENTBEFORE", "SENTON":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		d, err := time.Parse("2-Jan-2006", v)
		if err != nil {
			d, err = time.Parse("02-Jan-2006", v)
			if err != nil {
				return nil, err
			}
		}
		sent := strings.HasPrefix(key, "SENT")
		return func(_ int, m *storedMsg) bool {
			when := m.date
			if sent {
				parsed, ok := parseMessageDate(headerValue(m.body, "Date"))
				if !ok {
					return false
				}
				when = parsed
			}
			md := time.Date(when.Year(), when.Month(), when.Day(), 0, 0, 0, 0, time.UTC)
			dd := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC)
			switch strings.TrimPrefix(key, "SENT") {
			case "SINCE":
				return !md.Before(dd)
			case "BEFORE":
				return md.Before(dd)
			default: // ON
				return md.Equal(dd)
			}
		}, nil
	case "LARGER", "SMALLER":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid %s value", key)
		}
		return func(_ int, m *storedMsg) bool {
			if key == "LARGER" {
				return len(m.body) > n
			}
			return len(m.body) < n
		}, nil
	case "UID":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		if !validSeqSet(v) {
			return nil, fmt.Errorf("invalid UID set %q", v)
		}
		return func(_ int, m *storedMsg) bool { return seqSetContainsMax(v, m.uid, p.maxUID) }, nil
	case "MODSEQ":
		v, err := p.nextString()
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid MODSEQ value")
		}
		// RFC 4551: MODSEQ matches messages whose modseq is at
		// least the given value.
		return func(_ int, m *storedMsg) bool { return m.modseq >= n }, nil
	case "NOT":
		inner, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		return func(seq int, m *storedMsg) bool { return !inner(seq, m) }, nil
	case "OR":
		a, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		b, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		return func(seq int, m *storedMsg) bool { return a(seq, m) || b(seq, m) }, nil
	default:
		// Sequence set, e.g. 1:3 or 1,4 or *
		seqs := parseSeq(t.val, p.total)
		if seqs == nil {
			return nil, fmt.Errorf("unknown search key %q", t.val)
		}
		set := map[int]bool{}
		for _, n := range seqs {
			set[n] = true
		}
		return func(seq int, _ *storedMsg) bool { return set[seq] }, nil
	}
}

// ---- parsing helpers ----

// seqSetContainsMax reports whether n is in a sequence set, where *
// denotes max (the largest UID / sequence number in the mailbox).
// Ranges may be written in either direction (5:* and *:5 alike),
// and a range extending past max simply matches what exists.
func seqSetContainsMax(spec string, n, maxVal int) bool {
	bound := func(v string) (int, bool) {
		if v == "*" {
			return maxVal, true
		}
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	for _, part := range strings.Split(spec, ",") {
		if lo, hi, ok := strings.Cut(part, ":"); ok {
			loN, ok1 := bound(lo)
			hiN, ok2 := bound(hi)
			if ok1 && ok2 && n >= min(loN, hiN) && n <= max(loN, hiN) {
				return true
			}
		} else if v, ok := bound(part); ok && v == n {
			return true
		}
	}
	return false
}

// validSeqSet checks sequence-set syntax (numbers, *, ranges, commas).
func validSeqSet(spec string) bool {
	if spec == "" {
		return false
	}
	for _, part := range strings.Split(spec, ",") {
		for _, bound := range strings.Split(part, ":") {
			if bound == "*" {
				continue
			}
			if n, err := strconv.Atoi(bound); err != nil || n < 1 {
				return false
			}
		}
		if strings.Count(part, ":") > 1 {
			return false
		}
	}
	return true
}

// parseMessageDate parses a Date header (RFC 5322 subset).
func parseMessageDate(v string) (time.Time, bool) {
	v = strings.TrimSpace(v)
	// Drop a trailing "(UTC)"-style comment.
	if i := strings.LastIndex(v, " ("); i > 0 && strings.HasSuffix(v, ")") {
		v = strings.TrimSpace(v[:i])
	}
	for _, layout := range []string{
		time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700",
		"2 Jan 2006 15:04:05 -0700", "02 Jan 2006 15:04:05 -0700",
		"Mon, 02 Jan 2006 15:04 -0700", "02 Jan 06 15:04:05 -0700",
	} {
		if d, err := time.Parse(layout, v); err == nil {
			return d, true
		}
	}
	return time.Time{}, false
}

func parseSeq(spec string, total int) []int {
	out := []int{}
	seen := map[int]bool{}
	add := func(n int) {
		if n >= 1 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, part := range strings.Split(spec, ",") {
		if strings.Contains(part, ":") {
			bounds := strings.SplitN(part, ":", 2)
			parseBound := func(v string) (int, error) {
				if v == "*" {
					return total, nil
				}
				return strconv.Atoi(v)
			}
			start, err1 := parseBound(bounds[0])
			end, err2 := parseBound(bounds[1])
			if err1 != nil || err2 != nil {
				return nil
			}
			if start > end {
				start, end = end, start
			}
			if end > total {
				end = total
			}
			for i := start; i <= end; i++ {
				add(i)
			}
		} else if part == "*" {
			if total > 0 {
				add(total)
			}
		} else {
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 || n > total {
				return nil
			}
			add(n)
		}
	}
	sort.Ints(out)
	return out
}

// splitCommand splits "tag COMMAND rest".
func splitCommand(raw string) (tag, cmd, rest string, ok bool) {
	raw = strings.TrimSpace(raw)
	tag, rem := splitFirst(raw)
	if tag == "" || rem == "" {
		return "", "", "", false
	}
	c, rest := splitFirst(rem)
	return tag, strings.ToUpper(c), rest, true
}

func splitFirst(s string) (string, string) {
	s = strings.TrimSpace(s)
	idx := strings.IndexByte(s, ' ')
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

// parseMailboxArg reads one mailbox name (quoted or atom) plus remainder.
func parseMailboxArg(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		i := 1
		var sb strings.Builder
		for i < len(s) {
			if s[i] == '\\' && i+1 < len(s) {
				sb.WriteByte(s[i+1])
				i += 2
				continue
			}
			if s[i] == '"' {
				return sb.String(), strings.TrimSpace(s[i+1:])
			}
			sb.WriteByte(s[i])
			i++
		}
		return sb.String(), ""
	}
	return splitFirst(s)
}

// scanSegments splits APPEND arguments into quoted strings,
// parenthesized groups, and atoms, keeping quotes/parens attached.
func scanSegments(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		switch s[i] {
		case '"':
			i++
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			if i < len(s) {
				i++
			}
		case '(':
			depth := 0
			for i < len(s) {
				if s[i] == '(' {
					depth++
				}
				if s[i] == ')' {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
				i++
			}
		default:
			for i < len(s) && s[i] != ' ' {
				i++
			}
		}
		out = append(out, s[start:i])
	}
	return out
}

func unquote(s string) string {
	v, _ := parseMailboxArg(s)
	return v
}

// splitQuoted splits respecting double quotes.
func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	has := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQ = !inQ
			has = true
			continue
		}
		if c == ' ' && !inQ {
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
			continue
		}
		cur.WriteByte(c)
		has = true
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func headerBlock(body string) string {
	if idx := strings.Index(body, "\r\n\r\n"); idx >= 0 {
		return body[:idx+4]
	}
	if idx := strings.Index(body, "\n\n"); idx >= 0 {
		return body[:idx+2]
	}
	return body
}

func bodyText(body string) string {
	if idx := strings.Index(body, "\r\n\r\n"); idx >= 0 {
		return body[idx+4:]
	}
	if idx := strings.Index(body, "\n\n"); idx >= 0 {
		return body[idx+2:]
	}
	return ""
}

func headerValue(body, name string) string {
	head, _ := splitHeadBody(body)
	return headerGet(parseHeaders(head), name)
}

func readLine(r *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
		if sb.Len() > 64<<10 {
			return "", fmt.Errorf("line too long")
		}
	}
}
