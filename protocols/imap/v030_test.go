package imap

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"strings"
	"testing"
	"time"
)

func searchMailbox() []Message {
	return []Message{
		{Subject: "Quarterly report", From: "alice@example.com",
			Flags: []string{`\Seen`, `\Answered`, "$Label1"},
			Date:  time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC),
			Body: "From: alice@example.com\r\nSubject: Quarterly report\r\n" +
				"Date: Mon, 05 Jan 2026 10:00:00 +0000\r\nX-Custom: alpha\r\n\r\nbudget numbers\r\n"},
		{Subject: "Lunch?", From: "bob@example.com",
			Flags: []string{`\Flagged`},
			Date:  time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC),
			Body: "From: bob@example.com\r\nSubject: Lunch?\r\n" +
				"Date: Tue, 10 Feb 2026 12:00:00 +0000\r\n\r\npizza friday\r\n"},
		{Subject: "Report draft", From: "alice@example.com",
			Flags: []string{`\Seen`, `\Draft`, `\Deleted`},
			Date:  time.Date(2026, 2, 20, 9, 0, 0, 0, time.UTC),
			Body: "From: alice@example.com\r\nSubject: Report draft\r\n" +
				"Date: Fri, 20 Feb 2026 09:00:00 +0000\r\n\r\nbudget draft " +
				strings.Repeat("padding ", 20) + "\r\n"},
	}
}

func TestIMAPSearchGrammar(t *testing.T) {
	msgs := searchMailbox()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()
	cases := []struct{ criteria, want string }{
		{"ALL", "* SEARCH 1 2 3\r\n"},
		{"BEFORE 1-Feb-2026", "* SEARCH 1\r\n"},
		{"SINCE 1-Feb-2026", "* SEARCH 2 3\r\n"},
		{"ON 10-Feb-2026", "* SEARCH 2\r\n"},
		{"SENTBEFORE 1-Feb-2026", "* SEARCH 1\r\n"},
		{"SENTON 20-Feb-2026", "* SEARCH 3\r\n"},
		{"SENTSINCE 6-Jan-2026", "* SEARCH 2 3\r\n"},
		{fmt.Sprintf("LARGER %d", len(msgs[0].Body)), "* SEARCH 3\r\n"},
		{fmt.Sprintf("SMALLER %d", len(msgs[2].Body)), "* SEARCH 1 2\r\n"},
		{"HEADER X-Custom alpha", "* SEARCH 1\r\n"},
		{`HEADER X-Custom ""`, "* SEARCH 1\r\n"},
		{"HEADER X-Missing alpha", "* SEARCH\r\n"},
		{"BODY budget", "* SEARCH 1 3\r\n"},
		{"TEXT Quarterly", "* SEARCH 1\r\n"},
		{"BODY Quarterly", "* SEARCH\r\n"},
		{"KEYWORD $label1", "* SEARCH 1\r\n"},
		{"UNKEYWORD $Label1", "* SEARCH 2 3\r\n"},
		{"ANSWERED", "* SEARCH 1\r\n"},
		{"UNANSWERED", "* SEARCH 2 3\r\n"},
		{"DELETED", "* SEARCH 3\r\n"},
		{"UNDELETED", "* SEARCH 1 2\r\n"},
		{"DRAFT", "* SEARCH 3\r\n"},
		{"UNDRAFT", "* SEARCH 1 2\r\n"},
		{"FLAGGED", "* SEARCH 2\r\n"},
		{"UNFLAGGED", "* SEARCH 1 3\r\n"},
		{"SEEN", "* SEARCH 1 3\r\n"},
		{"UNSEEN", "* SEARCH 2\r\n"},
		{"NOT (FROM alice)", "* SEARCH 2\r\n"},
		{"OR FROM bob SUBJECT draft", "* SEARCH 2 3\r\n"},
		{"(FROM alice SUBJECT report)", "* SEARCH 1 3\r\n"},
		{"OR (FROM bob) (NOT SEEN)", "* SEARCH 2\r\n"},
		{"NOT OR FROM alice FROM bob", "* SEARCH\r\n"},
		{"(OR SUBJECT lunch SUBJECT draft) UNSEEN", "* SEARCH 2\r\n"},
		{"UID 2:3", "* SEARCH 2 3\r\n"},
		{"UID 3,1", "* SEARCH 1 3\r\n"},
		{"1,3", "* SEARCH 1 3\r\n"},
		{"NOT 1:2", "* SEARCH 3\r\n"},
		{"CHARSET UTF-8 ALL", "* SEARCH 1 2 3\r\n"},
		{"FROM alice SINCE 1-Feb-2026", "* SEARCH 3\r\n"},
	}
	for _, tc := range cases {
		if s := w.cmd("SEARCH %s", tc.criteria); !strings.Contains(s, tc.want) {
			t.Errorf("SEARCH %s -> %q want %q", tc.criteria, s, tc.want)
		}
	}
	if s := w.cmd("UID SEARCH UID 3"); !strings.Contains(s, "* SEARCH 3\r\n") {
		t.Fatalf("UID SEARCH UID 3 -> %q", s)
	}
	for _, bad := range []string{"BOGUSKEY x", "LARGER -1", "UID abc", "CHARSET KOI8-R ALL", "(FROM alice", "OR FROM alice"} {
		w.cmdWant("BAD", "SEARCH %s", bad)
	}
	// Literal string criteria.
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(tag + " SEARCH SUBJECT {5}\r\n")
	if l := w.readLine(); !strings.HasPrefix(l, "+") {
		t.Fatalf("SEARCH literal continuation %q", l)
	}
	w.send("Lunch\r\n")
	if s := w.until(tag + " "); !strings.Contains(s, "* SEARCH 2\r\n") || !strings.Contains(s, tag+" OK") {
		t.Fatalf("SEARCH literal -> %q", s)
	}
	w.cmd("LOGOUT")
}

func TestIMAPBodyStructure(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: searchMailbox()})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()
	// Plain message without Content-Type: text/plain defaults.
	if s := w.cmd("FETCH 1 (BODYSTRUCTURE)"); !strings.Contains(s,
		`BODYSTRUCTURE ("text" "plain" ("charset" "us-ascii") NIL NIL "7bit"`) {
		t.Fatalf("plain BODYSTRUCTURE %q", s)
	}
	mime := "From: a@example.com\r\nSubject: Mime\r\n" +
		"Content-Type: multipart/mixed; boundary=\"BB\"\r\n\r\n" +
		"preamble ignored\r\n" +
		"--BB\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"Hello\r\nworld\r\n" +
		"--BB\r\n" +
		"Content-Type: application/pdf; name=\"report.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"Content-Disposition: attachment; filename=\"report.pdf\"\r\n\r\n" +
		"QUJD\r\n" +
		"--BB--\r\n" +
		"epilogue ignored\r\n"
	w.appendMsg("INBOX", "", mime)
	s := w.cmd("FETCH 4 (BODYSTRUCTURE)")
	for _, want := range []string{
		`("text" "plain" ("charset" "utf-8") NIL NIL "quoted-printable" 12 2 NIL NIL NIL NIL)`,
		`("application" "pdf" ("name" "report.pdf") NIL NIL "base64" 4 NIL ("attachment" ("filename" "report.pdf")) NIL NIL)`,
		`"mixed" ("boundary" "BB") NIL NIL NIL)`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("BODYSTRUCTURE missing %s:\n%s", want, s)
		}
	}
	// BODY (non-extended) omits disposition/language/location.
	s = w.cmd("FETCH 4 (BODY)")
	if !strings.Contains(s, `BODY ((`) || !strings.Contains(s, `"mixed" ("boundary" "BB"))`) ||
		strings.Contains(s, "attachment") {
		t.Fatalf("BODY non-extended %q", s)
	}
	w.cmd("LOGOUT")
}

func TestBodyStructureNestedAndRFC822(t *testing.T) {
	nested := "Content-Type: multipart/mixed; boundary=OUT\r\n\r\n" +
		"--OUT\r\nContent-Type: multipart/alternative; boundary=IN\r\n\r\n" +
		"--IN\r\nContent-Type: text/plain\r\n\r\nplain\r\n" +
		"--IN\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<b>hi</b>\r\n" +
		"--IN--\r\n--OUT--\r\n"
	got := bodyStructure(nested, true)
	for _, want := range []string{`"alternative" ("boundary" "IN")`, `"mixed" ("boundary" "OUT")`,
		`("text" "html" ("charset" "utf-8")`} {
		if !strings.Contains(got, want) {
			t.Fatalf("nested structure missing %s:\n%s", want, got)
		}
	}
	rfc822 := "Content-Type: message/rfc822\r\n\r\n" +
		"From: inner@example.com\r\nSubject: Inner\r\nDate: Mon, 05 Jan 2026 10:00:00 +0000\r\n\r\ninner body\r\n"
	got = bodyStructure(rfc822, true)
	if !strings.Contains(got, `("message" "rfc822" NIL NIL NIL "7bit"`) ||
		!strings.Contains(got, `"Inner"`) || !strings.Contains(got, `("text" "plain"`) {
		t.Fatalf("message/rfc822 structure:\n%s", got)
	}
	// Folded Content-Type header unfolds.
	folded := "Content-Type: text/plain;\r\n\tcharset=iso-8859-1\r\n\r\nx\r\n"
	if got := bodyStructure(folded, false); !strings.Contains(got, `("charset" "iso-8859-1")`) {
		t.Fatalf("folded header structure:\n%s", got)
	}
}

func TestIMAPRequireTLSLoginDisabled(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig: testCert(t), RequireTLS: true,
		CheckAuth: func(u, p string) bool { return u == "sujit" && p == "secret" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	if s := w.cmd("CAPABILITY"); !strings.Contains(s, "LOGINDISABLED") ||
		!strings.Contains(s, "STARTTLS") || strings.Contains(s, "AUTH=PLAIN") {
		t.Fatalf("CAPABILITY pre-TLS RequireTLS %q", s)
	}
	if s := w.cmdWant("NO", "LOGIN sujit secret"); !strings.Contains(s, "PRIVACYREQUIRED") {
		t.Fatalf("LOGIN pre-TLS %q", s)
	}
	w.cmdWant("NO", "AUTHENTICATE PLAIN AHN1aml0AHNlY3JldA==")
	w.cmd("STARTTLS")
	tc := tls.Client(w.c, &tls.Config{InsecureSkipVerify: true}) // test cert
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	w.c, w.r = tc, bufio.NewReader(tc)
	if s := w.cmd("CAPABILITY"); strings.Contains(s, "LOGINDISABLED") ||
		strings.Contains(s, "STARTTLS") || !strings.Contains(s, "AUTH=PLAIN") ||
		!strings.Contains(s, "CONDSTORE") || !strings.Contains(s, "QRESYNC") {
		t.Fatalf("CAPABILITY post-TLS %q", s)
	}
	w.cmd("LOGIN sujit secret")
	w.cmd("SELECT INBOX")
	w.cmd("LOGOUT")
}

func TestIMAPCondstore(t *testing.T) {
	msgs := []Message{
		{Subject: "One", From: "a@x", Flags: []string{}, Body: "Subject: One\r\n\r\n1\r\n"},
		{Subject: "Two", From: "a@x", Flags: []string{}, Body: "Subject: Two\r\n\r\n2\r\n"},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.cmd("LOGIN sujit secret")
	if s := w.cmd("ENABLE CONDSTORE"); !strings.Contains(s, "* ENABLED CONDSTORE") {
		t.Fatalf("ENABLE CONDSTORE %q", s)
	}
	if s := w.cmd("ENABLE BOGUSCAP"); strings.Contains(s, "ENABLED") {
		t.Fatalf("ENABLE unknown %q", s)
	}
	if s := w.cmd("SELECT INBOX"); !strings.Contains(s, "[HIGHESTMODSEQ 1]") {
		t.Fatalf("SELECT HIGHESTMODSEQ %q", s)
	}
	if s := w.cmd("FETCH 1 (MODSEQ)"); !strings.Contains(s, "MODSEQ (1)") {
		t.Fatalf("FETCH MODSEQ %q", s)
	}
	if s := w.cmd(`STORE 1 +FLAGS (\Flagged)`); !strings.Contains(s, `FLAGS (\Flagged) MODSEQ (2)`) {
		t.Fatalf("STORE update MODSEQ %q", s)
	}
	if s := w.cmd("FETCH 1 (FLAGS)"); !strings.Contains(s, "MODSEQ (2)") {
		t.Fatalf("FETCH FLAGS with CONDSTORE %q", s)
	}
	if s := w.cmd("STATUS INBOX (MESSAGES HIGHESTMODSEQ)"); !strings.Contains(s, "HIGHESTMODSEQ 2") {
		t.Fatalf("STATUS HIGHESTMODSEQ %q", s)
	}
	// UNCHANGEDSINCE stale view: refused for msg 1, reported MODIFIED.
	s := w.cmd(`STORE 1 (UNCHANGEDSINCE 1) +FLAGS (\Seen)`)
	if !strings.Contains(s, "[MODIFIED 1]") {
		t.Fatalf("STORE UNCHANGEDSINCE stale %q", s)
	}
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 1 2") {
		t.Fatalf("stale STORE changed flags %q", s)
	}
	// Current view: applies.
	s = w.cmd(`STORE 1 (UNCHANGEDSINCE 2) +FLAGS (\Seen)`)
	if strings.Contains(s, "MODIFIED") || !strings.Contains(s, "MODSEQ (3)") {
		t.Fatalf("STORE UNCHANGEDSINCE current %q", s)
	}
	// CHANGEDSINCE filters to messages changed after the given modseq.
	s = w.cmd("FETCH 1:2 (FLAGS) (CHANGEDSINCE 2)")
	if !strings.Contains(s, "* 1 FETCH") || strings.Contains(s, "* 2 FETCH") {
		t.Fatalf("FETCH CHANGEDSINCE %q", s)
	}
	if s := w.cmd("SEARCH MODSEQ 3"); !strings.Contains(s, "* SEARCH 1\r\n") {
		t.Fatalf("SEARCH MODSEQ %q", s)
	}
	// SELECT (CONDSTORE) on a fresh session reports HIGHESTMODSEQ.
	w2 := dialWire(t, ln.Addr().String())
	w2.cmd("LOGIN sujit secret")
	if s := w2.cmd("SELECT INBOX (CONDSTORE)"); !strings.Contains(s, "[HIGHESTMODSEQ 3]") {
		t.Fatalf("SELECT (CONDSTORE) %q", s)
	}
	// Cross-session flag change arrives on NOOP with MODSEQ.
	w.cmd(`STORE 2 +FLAGS (\Flagged)`)
	if s := w2.cmd("NOOP"); !strings.Contains(s, `* 2 FETCH (UID 2 FLAGS (\Flagged) MODSEQ (4))`) {
		t.Fatalf("NOOP condstore update %q", s)
	}
	w.cmd("LOGOUT")
	w2.cmd("LOGOUT")
}

func TestIMAPQResync(t *testing.T) {
	msgs := []Message{
		{Subject: "One", From: "a@x", Flags: []string{}, Body: "Subject: One\r\n\r\n1\r\n"},
		{Subject: "Two", From: "a@x", Flags: []string{}, Body: "Subject: Two\r\n\r\n2\r\n"},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	// Session B mutates: delete+expunge uid 2, flag uid 1.
	b := dialWire(t, addr)
	b.loginSelect()
	b.cmd(`STORE 2 +FLAGS (\Deleted)`) // modseq 2
	if s := b.cmd("EXPUNGE"); !strings.Contains(s, "* 2 EXPUNGE") {
		t.Fatalf("plain EXPUNGE %q", s)
	} // modseq 3, uid 2 vanished
	b.cmd(`STORE 1 +FLAGS (\Flagged)`) // modseq 4
	// Session C resyncs from modseq 1 with matching UIDVALIDITY.
	c := dialWire(t, addr)
	c.cmd("LOGIN sujit secret")
	s := c.cmd("SELECT INBOX (QRESYNC (1 1))")
	if !strings.Contains(s, "* VANISHED (EARLIER) 2") {
		t.Fatalf("QRESYNC VANISHED (EARLIER) %q", s)
	}
	if !strings.Contains(s, `* 1 FETCH (UID 1 FLAGS (\Flagged) MODSEQ (4))`) {
		t.Fatalf("QRESYNC FETCH update %q", s)
	}
	if !strings.Contains(s, "[HIGHESTMODSEQ 4]") {
		t.Fatalf("QRESYNC HIGHESTMODSEQ %q", s)
	}
	// Wrong UIDVALIDITY: no VANISHED replay (client must full-resync).
	d := dialWire(t, addr)
	d.cmd("LOGIN sujit secret")
	if s := d.cmd("SELECT INBOX (QRESYNC (999 1))"); strings.Contains(s, "VANISHED") {
		t.Fatalf("QRESYNC wrong uidvalidity %q", s)
	}
	// ENABLE QRESYNC enables CONDSTORE too (fresh session: d already
	// enabled both via its SELECT parameters).
	e := dialWire(t, addr)
	e.cmd("LOGIN sujit secret")
	if s := e.cmd("ENABLE QRESYNC"); !strings.Contains(s, "ENABLED") ||
		!strings.Contains(s, "QRESYNC") || !strings.Contains(s, "CONDSTORE") {
		t.Fatalf("ENABLE QRESYNC %q", s)
	}
	e.cmd("LOGOUT")
	// Live VANISHED on NOOP for the QRESYNC session.
	b.cmd(`STORE 1 +FLAGS (\Deleted)`)
	b.cmd("EXPUNGE")
	if s := c.cmd("NOOP"); !strings.Contains(s, "* VANISHED 1") {
		t.Fatalf("NOOP VANISHED %q", s)
	}
	// QRESYNC session's own EXPUNGE reports VANISHED, not EXPUNGE.
	b.appendMsg("INBOX", "", "Subject: Three\r\n\r\n3\r\n")
	c.cmd("SELECT INBOX")
	c.cmd(`STORE 1 +FLAGS (\Deleted)`)
	if s := c.cmd("EXPUNGE"); !strings.Contains(s, "* VANISHED 3") || strings.Contains(s, "EXPUNGE\r") {
		t.Fatalf("QRESYNC own EXPUNGE %q", s)
	}
	b.cmd("LOGOUT")
	c.cmd("LOGOUT")
	d.cmd("LOGOUT")
}
