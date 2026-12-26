// Package pop3 implements a POP3 server subset: USER/PASS, APOP, CAPA,
// STLS (when Options.TLSConfig is set), STAT/LIST/UIDL/RETR/TOP/DELE/
// NOOP/RSET/QUIT over a sample mailbox or handler mailbox.
// Handler convention: document.list Args=subjects (one per message);
// document.get Args=[index] Body=full message.
//
// Auth: USER/PASS uses Options.CheckAuth if set, else Options.Password
// if set, else any password is accepted (documented accept-any). APOP
// verifies MD5(timestamp+Options.Password); without a Password it is
// accept-any only when CheckAuth is also nil, otherwise refused (a
// digest cannot be checked against a CheckAuth callback).
//
// The mailbox is a server-level shared Store: every session sees the
// same messages, UIDL values are stable per message across sessions,
// and DELE marks are committed to the store on QUIT (the POP3 UPDATE
// state), so a later session no longer sees deleted mail. RSET only
// unmarks deletions within the current session; disconnecting without
// QUIT commits nothing and propagates nothing. On QUIT, committed
// deletions are propagated: to Options.OnDelete when set, otherwise
// to the handler as one document.delete interaction per message
// (Args=[uid, subject], Body=message). Only messages actually
// removed from the store are reported, so a duplicate commit by a
// concurrent session does not re-notify.
//
// By default concurrent sessions each work on a snapshot taken at
// authentication. With Options.ExclusiveLock, the first
// authenticated session holds an exclusive lock on the mailbox
// (per Store, so servers sharing a Store share the lock) until QUIT
// or disconnect; a second session is then refused at PASS/APOP with
// -ERR [IN-USE], or, with Options.ReadOnlyWhenLocked, admitted
// read-only (DELE refused; it does not upgrade when the lock frees,
// it must reconnect). Seed via Options.Messages (or the handler
// convention, snapshotted once at Serve time), or pass
// Options.Store to share / inspect / extend the mailbox yourself.
//
// Limits: no LOGIN-DELAY extension advertised; one mailbox per
// Store regardless of user name, so the lock is per Store, not
// per user.
package pop3

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol pop3 {
  bearer tcp
  framing lines { "+OK" | "-ERR" }
  session { auth -> transaction(list/retr/dele) -> update }
  map RETR -> document.read
}`

type Message struct {
	Subject string
	Body    string // full RFC822 message
}

// Store is the shared, server-level mailbox. It is safe for
// concurrent use; sessions snapshot it at authentication and commit
// DELE marks back on QUIT.
type Store struct {
	mu   sync.Mutex
	msgs []storedMessage
	next int
	// lockOwner is the session holding the exclusive mailbox lock
	// (Options.ExclusiveLock), or nil. Guarded by mu.
	lockOwner *session
}

// DeletedMessage is one message whose deletion was committed on
// QUIT, as reported to Options.OnDelete / the handler.
type DeletedMessage struct {
	UID     string
	Subject string
	Body    string
	Index   int // 1-based number in the deleting session's snapshot
}

// tryLock attempts to take the exclusive mailbox lock for s.
// Returns false if another session holds it.
func (st *Store) tryLock(s *session) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lockOwner != nil && st.lockOwner != s {
		return false
	}
	st.lockOwner = s
	return true
}

func (st *Store) unlock(s *session) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lockOwner == s {
		st.lockOwner = nil
	}
}

type storedMessage struct {
	Message
	uid string
}

// NewStore creates a mailbox seeded with msgs. Each message gets a
// stable UID ("sutra-<n>", assigned once in seed order) that never
// changes for the life of the store, even as other messages are
// deleted and message numbers shift.
func NewStore(msgs []Message) *Store {
	st := &Store{next: 1}
	for _, m := range msgs {
		st.addLocked(m)
	}
	return st
}

func (st *Store) addLocked(m Message) string {
	uid := fmt.Sprintf("sutra-%d", st.next)
	st.next++
	st.msgs = append(st.msgs, storedMessage{Message: m, uid: uid})
	return uid
}

// Add appends a message to the mailbox and returns its stable UID.
// Sessions authenticated afterwards see it.
func (st *Store) Add(m Message) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.addLocked(m)
}

// Len reports the number of messages currently in the mailbox.
func (st *Store) Len() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.msgs)
}

func (st *Store) snapshot() []storedMessage {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]storedMessage(nil), st.msgs...)
}

// commitDeletes removes the given UIDs (a session's DELE marks at
// QUIT) and returns the messages actually removed. Unknown UIDs
// (already deleted by another session) are ignored and not
// returned, so deletion propagation does not fire twice.
func (st *Store) commitDeletes(uids map[string]bool) []storedMessage {
	if len(uids) == 0 {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	var removed []storedMessage
	kept := st.msgs[:0]
	for _, m := range st.msgs {
		if uids[m.uid] {
			removed = append(removed, m)
		} else {
			kept = append(kept, m)
		}
	}
	for i := len(kept); i < len(st.msgs); i++ {
		st.msgs[i] = storedMessage{}
	}
	st.msgs = kept
	return removed
}

type Options struct {
	// Messages seeds the shared mailbox (nil = sample mailbox; an
	// empty non-nil slice = empty mailbox). Ignored when Store is set
	// or the handler supplies a mailbox.
	Messages []Message
	// Store, when set, is the shared mailbox; it takes precedence
	// over Messages and the handler mailbox.
	Store     *Store
	CheckAuth func(user, pass string) bool
	// Password enables APOP digest verification and, when CheckAuth is
	// nil, USER/PASS verification.
	Password string
	Hostname string
	// TLSConfig, when set, enables STLS (advertised in CAPA).
	TLSConfig *tls.Config
	// ExclusiveLock gives the first authenticated session an
	// exclusive lock on the mailbox until QUIT/disconnect; a
	// second session is refused at PASS/APOP (-ERR [IN-USE])
	// unless ReadOnlyWhenLocked is set. Default off: concurrent
	// sessions snapshot the mailbox as before.
	ExclusiveLock bool
	// ReadOnlyWhenLocked admits a second session read-only while
	// another session holds the exclusive lock: STAT/LIST/UIDL/
	// RETR/TOP/NOOP/RSET work, DELE is refused. It implies
	// ExclusiveLock. The read-only session does not become
	// writable when the lock frees; it must reconnect.
	ReadOnlyWhenLocked bool
	// OnDelete, when set, is called once on QUIT with the
	// deletions actually committed (in session message order),
	// before the +OK reply and while the mailbox lock (if any)
	// is still held, so it should not block or re-enter POP3. It replaces the handler
	// document.delete propagation. RSET marks and disconnects
	// without QUIT never reach it.
	OnDelete func(user string, deleted []DeletedMessage)
}

func sampleMailbox() []Message {
	return []Message{
		{Subject: "Welcome to Sutra", Body: "From: sutra@localhost\r\nSubject: Welcome to Sutra\r\n\r\nOne library, every wire.\r\n"},
		{Subject: "Second message", Body: "From: sutra@localhost\r\nSubject: Second message\r\n\r\nDefined in BCL, served in Go.\r\n"},
	}
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.Messages == nil {
		opts.Messages = sampleMailbox()
	}
	if opts.Hostname == "" {
		opts.Hostname = "sutra.local"
	}
	store := opts.Store
	if store == nil {
		// Seed once at Serve time (handler mailbox if it supplies
		// one, else Options.Messages / sample) so all sessions —
		// including the handler-less default — share one mailbox.
		store = NewStore(mailbox(h, opts))
	}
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
			go handle(c, h, opts, store)
		}
	}()
	return ln, nil
}

func mailbox(h kernel.Handler, opts Options) []Message {
	if h != nil {
		rep, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "pop3", Kind: kernel.KindRequestReply, Operation: "document.list",
		})
		if err == nil && rep != nil && len(rep.Args) > 0 {
			msgs := make([]Message, len(rep.Args))
			for i, subj := range rep.Args {
				msgs[i].Subject = subj
				if r2, err := h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "pop3", Kind: kernel.KindRequestReply, Operation: "document.get",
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

var apopCounter atomic.Uint64

type session struct {
	c        net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	h        kernel.Handler
	opts     Options
	store    *Store
	locked   bool // holds the exclusive mailbox lock
	readOnly bool // admitted read-only while another session locks
	tlsOn    bool
	stamp    string // APOP timestamp, e.g. <123.456@sutra.local>
	user     string
	authed   bool
	msgs     []storedMessage // snapshot taken at authentication
	deleted  map[int]bool
}

func (s *session) reply(format string, a ...any) {
	fmt.Fprintf(s.w, format+"\r\n", a...)
	s.w.Flush()
}

func (s *session) totalSize() (int, int) {
	n, size := 0, 0
	for i, m := range s.msgs {
		if !s.deleted[i] {
			n++
			size += len(m.Body)
		}
	}
	return n, size
}

// sendMultiline writes body lines dot-stuffed, terminated by ".".
func (s *session) sendMultiline(text string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text != "" {
		for _, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(l, ".") {
				l = "." + l
			}
			fmt.Fprintf(s.w, "%s\r\n", l)
		}
	}
	fmt.Fprintf(s.w, ".\r\n")
	s.w.Flush()
}

func handle(c net.Conn, h kernel.Handler, opts Options, store *Store) {
	s := &session{c: c, h: h, opts: opts, store: store, r: bufio.NewReader(c), w: bufio.NewWriter(c),
		deleted: map[int]bool{}}
	defer func() {
		// Disconnect without QUIT: deletions roll back (nothing
		// was committed) and the mailbox lock is released.
		s.releaseLock()
		s.c.Close()
	}()
	s.stamp = fmt.Sprintf("<%d.%d@%s>", time.Now().UnixNano(), apopCounter.Add(1), opts.Hostname)
	s.reply("+OK Sutra POP3 ready %s", s.stamp)
	for {
		line, err := readLine(s.r)
		if err != nil {
			return
		}
		cmd, arg := splitCmd(line)
		fields := strings.Fields(arg)
		switch cmd {
		case "USER":
			if s.authed {
				s.reply("-ERR already authenticated")
				break
			}
			s.user = arg
			s.reply("+OK user accepted")
		case "PASS":
			if s.authed {
				s.reply("-ERR already authenticated")
				break
			}
			if !s.checkPass(s.user, arg) {
				s.reply("-ERR authentication failed")
				break
			}
			if !s.acquireMailbox() {
				s.reply("-ERR [IN-USE] mailbox locked by another session")
				break
			}
			s.authed = true
			s.msgs = s.store.snapshot()
			n, _ := s.totalSize()
			s.reply("+OK mailbox has %d messages", n)
		case "APOP":
			if s.authed {
				s.reply("-ERR already authenticated")
				break
			}
			if len(fields) != 2 {
				s.reply("-ERR Syntax: APOP name digest")
				break
			}
			if !s.checkAPOP(fields[0], fields[1]) {
				s.reply("-ERR authentication failed")
				break
			}
			if !s.acquireMailbox() {
				s.reply("-ERR [IN-USE] mailbox locked by another session")
				break
			}
			s.user, s.authed = fields[0], true
			s.msgs = s.store.snapshot()
			n, _ := s.totalSize()
			s.reply("+OK mailbox has %d messages", n)
		case "CAPA":
			var b strings.Builder
			b.WriteString("+OK Capability list follows\r\n")
			b.WriteString("TOP\r\nUIDL\r\nUSER\r\nAPOP\r\nRESP-CODES\r\n")
			if opts.TLSConfig != nil && !s.tlsOn {
				b.WriteString("STLS\r\n")
			}
			b.WriteString("EXPIRE NEVER\r\nIMPLEMENTATION Sutra\r\n.\r\n")
			fmt.Fprint(s.w, b.String())
			s.w.Flush()
		case "STLS":
			if s.authed {
				s.reply("-ERR STLS not valid in TRANSACTION state")
				break
			}
			if opts.TLSConfig == nil || s.tlsOn {
				s.reply("-ERR STLS not available")
				break
			}
			s.reply("+OK Begin TLS negotiation")
			if !s.upgradeTLS() {
				return
			}
			// RFC 2595: reset to authorization state.
			s.releaseLock()
			s.user, s.authed, s.readOnly = "", false, false
			s.msgs = nil
			s.deleted = map[int]bool{}
		case "QUIT":
			if s.authed && len(s.deleted) > 0 && !s.readOnly {
				// UPDATE state: DELE marks persist to the shared
				// store, so the next session does not see them,
				// and the committed deletions are propagated.
				s.commitAndPropagate()
			}
			s.releaseLock()
			s.reply("+OK bye")
			return
		default:
			if !s.authed {
				s.reply("-ERR not authenticated")
				continue
			}
			s.transaction(cmd, arg, fields)
		}
	}
}

// acquireMailbox takes the exclusive mailbox lock when locking is
// enabled. It returns false when another session holds the lock and
// this session must be refused; with ReadOnlyWhenLocked it instead
// marks the session read-only and returns true. Called only after
// credentials verify, so lock state is not leaked to bad passwords.
func (s *session) acquireMailbox() bool {
	if !s.opts.ExclusiveLock && !s.opts.ReadOnlyWhenLocked {
		return true
	}
	if s.store.tryLock(s) {
		s.locked, s.readOnly = true, false
		return true
	}
	if s.opts.ReadOnlyWhenLocked {
		s.readOnly = true
		return true
	}
	return false
}

func (s *session) releaseLock() {
	if s.locked {
		s.store.unlock(s)
		s.locked = false
	}
}

// commitAndPropagate commits DELE marks to the store and reports
// the deletions actually removed: once to Options.OnDelete when
// set, otherwise one document.delete interaction per message to
// the handler (Args=[uid, subject], Body=message; handler errors
// are ignored, the store commit already happened). Reports are in
// session message-number order.
func (s *session) commitAndPropagate() {
	uids := map[string]bool{}
	indexOf := map[string]int{}
	for i := range s.deleted {
		uids[s.msgs[i].uid] = true
		indexOf[s.msgs[i].uid] = i + 1
	}
	removed := s.store.commitDeletes(uids)
	if len(removed) == 0 {
		return
	}
	deleted := make([]DeletedMessage, 0, len(removed))
	for _, m := range removed {
		deleted = append(deleted, DeletedMessage{
			UID: m.uid, Subject: m.Subject, Body: m.Body, Index: indexOf[m.uid],
		})
	}
	sortDeleted(deleted)
	if s.opts.OnDelete != nil {
		s.opts.OnDelete(s.user, deleted)
		return
	}
	if s.h == nil {
		return
	}
	for _, d := range deleted {
		_, _ = s.h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "pop3", Kind: kernel.KindTransaction,
			Operation: "document.delete", Target: d.UID,
			Args: []string{d.UID, d.Subject}, Body: []byte(d.Body),
			Metadata: map[string]string{"pop3.user": s.user},
		})
	}
}

func sortDeleted(deleted []DeletedMessage) {
	for i := 1; i < len(deleted); i++ {
		for j := i; j > 0 && deleted[j].Index < deleted[j-1].Index; j-- {
			deleted[j], deleted[j-1] = deleted[j-1], deleted[j]
		}
	}
}

func (s *session) checkPass(user, pass string) bool {
	if s.opts.CheckAuth != nil {
		return s.opts.CheckAuth(user, pass)
	}
	if s.opts.Password != "" {
		return subtle.ConstantTimeCompare([]byte(pass), []byte(s.opts.Password)) == 1
	}
	return true // documented accept-any
}

func (s *session) checkAPOP(user, digest string) bool {
	if s.opts.Password != "" {
		sum := md5.Sum([]byte(s.stamp + s.opts.Password))
		want := hex.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(strings.ToLower(digest)), []byte(want)) == 1
	}
	if s.opts.CheckAuth != nil {
		return false // cannot verify a digest via callback
	}
	return true // documented accept-any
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

func (s *session) validMsg(arg string) (int, bool) {
	i, err := strconv.Atoi(arg)
	if err != nil || i < 1 || i > len(s.msgs) || s.deleted[i-1] {
		return 0, false
	}
	return i, true
}

func (s *session) transaction(cmd, arg string, fields []string) {
	switch cmd {
	case "STAT":
		n, size := s.totalSize()
		s.reply("+OK %d %d", n, size)
	case "LIST":
		if arg != "" {
			i, ok := s.validMsg(arg)
			if !ok {
				s.reply("-ERR no such message")
			} else {
				s.reply("+OK %d %d", i, len(s.msgs[i-1].Body))
			}
			break
		}
		n, size := s.totalSize()
		fmt.Fprintf(s.w, "+OK %d messages (%d octets)\r\n", n, size)
		for i, m := range s.msgs {
			if !s.deleted[i] {
				fmt.Fprintf(s.w, "%d %d\r\n", i+1, len(m.Body))
			}
		}
		fmt.Fprintf(s.w, ".\r\n")
		s.w.Flush()
	case "UIDL":
		if arg != "" {
			i, ok := s.validMsg(arg)
			if !ok {
				s.reply("-ERR no such message")
			} else {
				s.reply("+OK %d %s", i, s.msgs[i-1].uid)
			}
			break
		}
		fmt.Fprintf(s.w, "+OK\r\n")
		for i := range s.msgs {
			if !s.deleted[i] {
				fmt.Fprintf(s.w, "%d %s\r\n", i+1, s.msgs[i].uid)
			}
		}
		fmt.Fprintf(s.w, ".\r\n")
		s.w.Flush()
	case "RETR":
		i, ok := s.validMsg(arg)
		if !ok {
			s.reply("-ERR no such message")
			break
		}
		body := s.msgs[i-1].Body
		fmt.Fprintf(s.w, "+OK %d octets\r\n", len(body))
		s.sendMultiline(body)
	case "TOP":
		if len(fields) != 2 {
			s.reply("-ERR Syntax: TOP msg n")
			break
		}
		i, ok := s.validMsg(fields[0])
		n, err := strconv.Atoi(fields[1])
		if !ok || err != nil || n < 0 {
			s.reply("-ERR no such message")
			break
		}
		fmt.Fprintf(s.w, "+OK top of message follows\r\n")
		s.sendMultiline(topOf(s.msgs[i-1].Body, n))
	case "DELE":
		if s.readOnly {
			s.reply("-ERR mailbox is read-only (locked by another session)")
			break
		}
		i, ok := s.validMsg(arg)
		if !ok {
			s.reply("-ERR no such message")
			break
		}
		s.deleted[i-1] = true
		s.reply("+OK message deleted")
	case "RSET":
		s.deleted = map[int]bool{}
		n, _ := s.totalSize()
		s.reply("+OK mailbox has %d messages", n)
	case "NOOP":
		s.reply("+OK")
	default:
		s.reply("-ERR unknown command")
	}
}

// topOf returns the header block, blank line, and first n body lines.
func topOf(body string, n int) string {
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	head, rest, found := strings.Cut(norm, "\n\n")
	if !found {
		return norm
	}
	lines := strings.Split(strings.TrimSuffix(rest, "\n"), "\n")
	if n < len(lines) {
		lines = lines[:n]
	}
	out := head + "\n\n"
	if n > 0 && len(lines) > 0 && !(len(lines) == 1 && lines[0] == "") {
		out += strings.Join(lines, "\n") + "\n"
	}
	return out
}

func splitCmd(line string) (string, string) {
	parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
	arg := ""
	if len(parts) == 2 {
		arg = strings.TrimSpace(parts[1])
	}
	return strings.ToUpper(parts[0]), arg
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
		if sb.Len() > 4096 {
			return "", fmt.Errorf("line too long")
		}
	}
}
