package imap

import (
	"fmt"
	"strings"
	"testing"
)

// v0.4.0 raw-wire tests: BODY[section] extraction, ESEARCH,
// MOVE/UIDPLUS, LIST-EXTENDED/STATUS-in-LIST.

const multipartMsg = "From: alice@example.com\r\n" +
	"Subject: Parts\r\n" +
	"X-Custom: alpha\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"BB\"\r\n" +
	"\r\n" +
	"preamble\r\n" +
	"--BB\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"\r\n" +
	"first part\r\n" +
	"line2\r\n" +
	"--BB\r\n" +
	"Content-Type: message/rfc822\r\n" +
	"\r\n" +
	"From: inner@example.com\r\n" +
	"Subject: Inner\r\n" +
	"\r\n" +
	"inner body\r\n" +
	"--BB\r\n" +
	"Content-Type: multipart/alternative; boundary=\"CC\"\r\n" +
	"\r\n" +
	"--CC\r\n" +
	"Content-Type: text/plain\r\n" +
	"\r\n" +
	"alt text\r\n" +
	"--CC\r\n" +
	"Content-Type: text/html\r\n" +
	"\r\n" +
	"<b>alt</b>\r\n" +
	"--CC--\r\n" +
	"--BB--\r\n"

func TestIMAPBodySections(t *testing.T) {
	msgs := []Message{
		{Subject: "Parts", From: "alice@example.com", Body: multipartMsg, Flags: []string{`\Seen`}},
		{Subject: "Plain", From: "bob@example.com", Flags: []string{},
			Body: "From: bob@example.com\r\nSubject: Plain\r\n\r\nplain body\r\n"},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()

	check := func(cmd string, wants ...string) string {
		t.Helper()
		s := w.cmd("%s", cmd)
		for _, want := range wants {
			if !strings.Contains(s, want) {
				t.Fatalf("%s -> %q, want %q", cmd, s, want)
			}
		}
		return s
	}
	// Whole header block and selected fields.
	check("FETCH 1 BODY[HEADER]", "BODY[HEADER] {", "Subject: Parts", "X-Custom: alpha")
	s := check("FETCH 1 BODY.PEEK[HEADER.FIELDS (SUBJECT X-Custom)]",
		"BODY[HEADER.FIELDS (SUBJECT X-CUSTOM)] {", "Subject: Parts", "X-Custom: alpha")
	if strings.Contains(s, "From: alice") {
		t.Fatalf("HEADER.FIELDS leaked From: %q", s)
	}
	s = check("FETCH 1 BODY[HEADER.FIELDS.NOT (FROM SUBJECT)]", "X-Custom: alpha", "Content-Type: multipart/mixed")
	if strings.Contains(s, "Subject: Parts") || strings.Contains(s, "From: alice") {
		t.Fatalf("HEADER.FIELDS.NOT leaked excluded fields: %q", s)
	}
	// No matching field: just the terminating blank line.
	check("FETCH 1 BODY[HEADER.FIELDS (X-Absent)]", "BODY[HEADER.FIELDS (X-ABSENT)] {2}\r\n\r\n")
	// Numeric parts, MIME headers, encapsulated message, nesting.
	part1 := "first part\r\nline2"
	check("FETCH 1 BODY[1]", fmt.Sprintf("BODY[1] {%d}\r\n%s", len(part1), part1))
	check("FETCH 1 BODY[1.MIME]", "BODY[1.MIME] {", "Content-Type: text/plain; charset=utf-8")
	check("FETCH 1 BODY[2.HEADER]", "Subject: Inner")
	check("FETCH 1 BODY[2.TEXT]", "inner body")
	check("FETCH 1 BODY[2.1]", "inner body")
	s = check("FETCH 1 BODY[2.HEADER.FIELDS (SUBJECT)]", "Subject: Inner")
	if strings.Contains(s, "inner@example.com") {
		t.Fatalf("encapsulated HEADER.FIELDS leaked From: %q", s)
	}
	check("FETCH 1 BODY[3.1]", "alt text")
	check("FETCH 1 BODY[3.2.MIME]", "Content-Type: text/html")
	check("FETCH 1 BODY[TEXT]", "BODY[TEXT] {", "--BB")
	// BODY[2] is the whole encapsulated message; BODY[1.MIME] on a
	// single-part message is its header block.
	check("FETCH 1 BODY[2]", "Subject: Inner", "inner body")
	check("FETCH 2 BODY.PEEK[1.MIME]", "Subject: Plain")
	check("FETCH 2 BODY.PEEK[1]", "plain body")
	// Macros still expand.
	check("FETCH 1 ALL", "FLAGS (", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")
	check("FETCH 1 FULL", "BODY ((", "\"mixed\"")
	check("FETCH 1 (UID UID FLAGS)", "UID 1 FLAGS")
	// Nonexistent parts are NIL, not an error.
	check("FETCH 1 BODY[9]", "BODY[9] NIL")
	check("FETCH 1 BODY[1.1]", "BODY[1.1] NIL")
	check("FETCH 1 BODY[3.9]", "BODY[3.9] NIL")
	// Partials.
	check("FETCH 1 BODY[1]<0.5>", "BODY[1]<0.5> {5}\r\nfirst")
	check("FETCH 1 BODY[1]<6.4>", "BODY[1]<6.4> {4}\r\npart")
	check("FETCH 1 BODY.PEEK[HEADER]<0.4>", "BODY[HEADER]<0.4> {4}\r\nFrom")
	check("FETCH 1 BODY[1]<9999.10>", "BODY[1]<9999.10> {0}")
	// Several sections in one FETCH, in request order.
	s = check("FETCH 1 (BODY[3.1] BODY[1] FLAGS)", "alt text", "first part", `FLAGS (\Seen)`)
	if strings.Index(s, "alt text") > strings.Index(s, "first part") {
		t.Fatalf("FETCH items out of order: %q", s)
	}
	// PEEK does not set \Seen; plain BODY[TEXT] does and reports FLAGS.
	check("FETCH 2 BODY.PEEK[TEXT]", "plain body")
	check("SEARCH UNSEEN", "* SEARCH 2\r\n")
	s = check("FETCH 2 BODY[TEXT]", "plain body", `FLAGS (\Seen)`)
	_ = s
	check("SEARCH UNSEEN", "* SEARCH\r\n")
	// Invalid sections/items are BAD.
	for _, bad := range []string{
		"FETCH 1 BODY[FOO]",
		"FETCH 1 BODY[HEADER.FIELDS]",
		"FETCH 1 BODY[HEADER.FIELDS ()]",
		"FETCH 1 BODY[MIME]",
		"FETCH 1 BODY[0]",
		"FETCH 1 BODY[1]<0>",
		"FETCH 1 BODY[1]<0.0>",
		"FETCH 1 BINARY[1]",
		"FETCH 1 ()",
	} {
		w.cmdWant("BAD", "%s", bad)
	}
	w.cmd("LOGOUT")
}

func TestIMAPEsearch(t *testing.T) {
	msgs := []Message{
		{Subject: "One", Body: "Subject: One\r\n\r\n1\r\n", Flags: []string{`\Seen`}},
		{Subject: "Two", Body: "Subject: Two\r\n\r\n2\r\n", Flags: []string{}},
		{Subject: "Three", Body: "Subject: Three\r\n\r\n3\r\n", Flags: []string{`\Seen`, `\Flagged`}},
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()

	s := w.cmd("SEARCH RETURN (MIN MAX ALL COUNT) ALL")
	if !strings.Contains(s, `* ESEARCH (TAG "`) || !strings.Contains(s, "MIN 1 MAX 3 ALL 1:3 COUNT 3") {
		t.Fatalf("ESEARCH ALL %q", s)
	}
	if strings.Contains(s, "* SEARCH") {
		t.Fatalf("ESEARCH also sent SEARCH: %q", s)
	}
	s = w.cmd("UID SEARCH RETURN (COUNT MIN) UNSEEN")
	if !strings.Contains(s, " UID MIN 2 COUNT 1") {
		t.Fatalf("UID ESEARCH %q", s)
	}
	s = w.cmd("SEARCH RETURN (ALL) SEEN")
	if !strings.Contains(s, "ALL 1,3") {
		t.Fatalf("ESEARCH ALL set %q", s)
	}
	// No matches: MIN/MAX/ALL omitted, COUNT 0.
	s = w.cmd("SEARCH RETURN (MIN MAX ALL COUNT) SUBJECT nomatch")
	if !strings.Contains(s, "COUNT 0") || strings.Contains(s, "MIN") || strings.Contains(s, "ALL") {
		t.Fatalf("ESEARCH empty %q", s)
	}
	// Empty RETURN list: ESEARCH with only the tag.
	s = w.cmd("SEARCH RETURN () ALL")
	if !strings.Contains(s, "* ESEARCH (TAG ") || strings.Contains(s, "COUNT") {
		t.Fatalf("ESEARCH RETURN () %q", s)
	}
	// CHARSET placement either side of RETURN.
	s = w.cmd("SEARCH CHARSET UTF-8 RETURN (COUNT) ALL")
	if !strings.Contains(s, "COUNT 3") {
		t.Fatalf("ESEARCH CHARSET+RETURN %q", s)
	}
	s = w.cmd("SEARCH RETURN (COUNT) CHARSET UTF-8 ALL")
	if !strings.Contains(s, "COUNT 3") {
		t.Fatalf("ESEARCH RETURN+CHARSET %q", s)
	}
	// Plain SEARCH unchanged; unknown/SAVE options are BAD.
	if s := w.cmd("SEARCH ALL"); !strings.Contains(s, "* SEARCH 1 2 3\r\n") {
		t.Fatalf("plain SEARCH %q", s)
	}
	w.cmdWant("BAD", "SEARCH RETURN (SAVE) ALL")
	w.cmdWant("BAD", "SEARCH RETURN (BOGUS) ALL")
	w.cmdWant("BAD", "SEARCH RETURN ALL")
	w.cmd("LOGOUT")
}

func TestIMAPMoveAndUIDPlus(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	if s := w.cmd("CAPABILITY"); !strings.Contains(s, "MOVE") || !strings.Contains(s, "UIDPLUS") ||
		!strings.Contains(s, "LIST-EXTENDED") {
		t.Fatalf("CAPABILITY %q", s)
	}
	w.loginSelect()
	w.cmd("CREATE Archive")
	// COPYUID on COPY and UID COPY; APPENDUID already existed.
	if s := w.cmd("COPY 1 Archive"); !strings.Contains(s, "OK [COPYUID 1 1 1] COPY completed") {
		t.Fatalf("COPY COPYUID %q", s)
	}
	if s := w.cmd("UID COPY 2 Archive"); !strings.Contains(s, "OK [COPYUID 1 2 2] COPY completed") {
		t.Fatalf("UID COPY COPYUID %q", s)
	}
	if s := w.appendMsg("Archive", "", "Subject: Third\r\n\r\nthird\r\n"); !strings.Contains(s, "[APPENDUID 1 3]") {
		t.Fatalf("APPENDUID %q", s)
	}
	// MOVE: untagged COPYUID before EXPUNGE, source shrinks.
	s := w.cmd("MOVE 1 Archive")
	iCopy := strings.Index(s, "* OK [COPYUID 1 1 4]")
	iExp := strings.Index(s, "* 1 EXPUNGE")
	if iCopy < 0 || iExp < 0 || iCopy > iExp {
		t.Fatalf("MOVE order/COPYUID %q", s)
	}
	if !strings.Contains(s, "OK MOVE completed") || strings.Contains(s, "] MOVE completed") {
		t.Fatalf("MOVE tagged reply %q", s)
	}
	if s := w.cmd("UID SEARCH ALL"); !strings.Contains(s, "* SEARCH 2\r\n") {
		t.Fatalf("INBOX after MOVE %q", s)
	}
	// UID MOVE the rest.
	s = w.cmd("UID MOVE 2 Archive")
	if !strings.Contains(s, "* OK [COPYUID 1 2 5]") || !strings.Contains(s, "* 1 EXPUNGE") {
		t.Fatalf("UID MOVE %q", s)
	}
	if s := w.cmd("SEARCH ALL"); !strings.Contains(s, "* SEARCH\r\n") {
		t.Fatalf("INBOX empty after UID MOVE %q", s)
	}
	w.cmd("SELECT Archive")
	if s := w.cmd("UID SEARCH ALL"); !strings.Contains(s, "* SEARCH 1 2 3 4 5\r\n") {
		t.Fatalf("Archive UIDs %q", s)
	}
	// Errors and no-ops.
	w.cmdWant("NO", "MOVE 1 NoSuchBox")
	if s := w.cmdWant("NO", "MOVE 1 NoSuchBox"); !strings.Contains(s, "[TRYCREATE]") {
		t.Fatalf("MOVE TRYCREATE %q", s)
	}
	w.cmdWant("BAD", "MOVE 99 Archive")
	if s := w.cmd("UID MOVE 999 Archive"); strings.Contains(s, "COPYUID") || strings.Contains(s, "EXPUNGE") {
		t.Fatalf("UID MOVE nonexistent should be no-op: %q", s)
	}
	if s := w.cmd("UID COPY 999 Archive"); strings.Contains(s, "COPYUID") {
		t.Fatalf("UID COPY nonexistent should have no COPYUID: %q", s)
	}
	// UID EXPUNGE only expunges \Deleted messages in the set.
	w.cmd(`STORE 1 +FLAGS (\Deleted)`)
	w.cmd(`STORE 2 +FLAGS (\Deleted)`)
	s = w.cmd("UID EXPUNGE 1,3")
	if !strings.Contains(s, "* 1 EXPUNGE") {
		t.Fatalf("UID EXPUNGE %q", s)
	}
	if s := w.cmd("UID SEARCH ALL"); !strings.Contains(s, "* SEARCH 2 3 4 5\r\n") {
		t.Fatalf("after UID EXPUNGE 1,3 %q", s)
	}
	w.cmd("UID EXPUNGE 999") // valid set, nothing to do
	w.cmdWant("BAD", "UID EXPUNGE bogus")
	w.cmdWant("BAD", "UID EXPUNGE")
	// MOVE within the same mailbox: copy gets a fresh UID, only
	// the original is expunged.
	w.cmd("SELECT Archive")
	s = w.cmd("MOVE 1 Archive")
	if !strings.Contains(s, "* OK [COPYUID 1 2 6]") || !strings.Contains(s, "* 1 EXPUNGE") {
		t.Fatalf("same-mailbox MOVE %q", s)
	}
	if s := w.cmd("UID SEARCH ALL"); !strings.Contains(s, "* SEARCH 3 4 5 6\r\n") {
		t.Fatalf("Archive after same-mailbox MOVE %q", s)
	}
	// Read-only mailbox cannot MOVE.
	w.cmd("EXAMINE Archive")
	w.cmdWant("NO", "MOVE 1 INBOX")
	w.cmd("LOGOUT")
}

func TestIMAPListExtendedStatusInList(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.cmd("LOGIN sujit secret")
	w.cmd("CREATE Archive")
	w.cmd("CREATE Archive/2026")
	w.cmd("CREATE Drafts")
	w.cmd("SUBSCRIBE Archive")

	// STATUS-in-LIST (RFC 5819).
	s := w.cmd(`LIST "" "*" RETURN (STATUS (MESSAGES UNSEEN))`)
	for _, want := range []string{
		`* LIST (\HasNoChildren) "/" "INBOX"`,
		`* STATUS "INBOX" (MESSAGES 2 UNSEEN 0)`,
		`* STATUS "Archive" (MESSAGES 0 UNSEEN 0)`,
		`* LIST (\HasChildren) "/" "Archive"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("LIST STATUS missing %q:\n%s", want, s)
		}
	}
	// RETURN (SUBSCRIBED CHILDREN) attributes.
	s = w.cmd(`LIST "" "*" RETURN (SUBSCRIBED CHILDREN)`)
	for _, line := range strings.Split(s, "\r\n") {
		if strings.Contains(line, `"Archive"`) && (!strings.Contains(line, `\Subscribed`) || !strings.Contains(line, `\HasChildren`)) {
			t.Fatalf("Archive attrs %q", line)
		}
		if strings.Contains(line, `"Drafts"`) && strings.Contains(line, `\Subscribed`) {
			t.Fatalf("Drafts wrongly subscribed %q", line)
		}
	}
	// Selection SUBSCRIBED and LSUB agree: INBOX + Archive only.
	for _, cmd := range []string{`LIST (SUBSCRIBED) "" "*"`, `LSUB "" "*"`} {
		s = w.cmd("%s", cmd)
		if !strings.Contains(s, `"INBOX"`) || !strings.Contains(s, `"Archive"`) || strings.Contains(s, `"Drafts"`) {
			t.Fatalf("%s -> %q", cmd, s)
		}
	}
	// Multiple patterns.
	s = w.cmd(`LIST "" ("INBOX" "Drafts")`)
	if !strings.Contains(s, `"INBOX"`) || !strings.Contains(s, `"Drafts"`) || strings.Contains(s, `"Archive"`) {
		t.Fatalf("LIST multiple patterns %q", s)
	}
	// RECURSIVEMATCH: subscribed descendant pulls in its parent.
	w.cmd("UNSUBSCRIBE Archive")
	w.cmd("SUBSCRIBE Archive/2026")
	s = w.cmd(`LIST (SUBSCRIBED RECURSIVEMATCH) "" "*"`)
	if !strings.Contains(s, `"Archive"`) || !strings.Contains(s, `"Archive/2026"`) || strings.Contains(s, `"Drafts"`) {
		t.Fatalf("LIST RECURSIVEMATCH %q", s)
	}
	for _, line := range strings.Split(s, "\r\n") {
		if strings.HasSuffix(line, `"Archive"`) && strings.Contains(line, `\Subscribed`) {
			t.Fatalf("ancestor wrongly marked subscribed %q", line)
		}
	}
	// Reference + pattern combine.
	s = w.cmd("%s", `LIST "Archive/" "%"`)
	if !strings.Contains(s, `"Archive/2026"`) || strings.Contains(s, `"Drafts"`) {
		t.Fatalf("LIST ref+pattern %q", s)
	}
	// Unknown options are BAD; plain LIST still works.
	w.cmdWant("BAD", `LIST (BOGUS) "" "*"`)
	w.cmdWant("BAD", `LIST "" "*" RETURN (BOGUS)`)
	w.cmdWant("BAD", `LIST "" "*" RETURN (STATUS (BOGUS))`)
	if s := w.cmd(`LIST "" ""`); !strings.Contains(s, `(\Noselect) "/" ""`) {
		t.Fatalf("LIST delimiter %q", s)
	}
	// STATUS item order follows the request; SIZE is supported.
	w.cmd("SELECT INBOX")
	if s := w.cmd("STATUS INBOX (MESSAGES SIZE)"); !strings.Contains(s, "* STATUS \"INBOX\" (MESSAGES 2 SIZE ") {
		t.Fatalf("STATUS SIZE %q", s)
	}
	w.cmdWant("BAD", "STATUS INBOX (BOGUS)")
	w.cmd("LOGOUT")
}
