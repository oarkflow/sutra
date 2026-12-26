package imap

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

type wire struct {
	t   *testing.T
	c   net.Conn
	r   *bufio.Reader
	seq int
}

func dialWire(t *testing.T, addr string) *wire {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	w := &wire{t: t, c: c, r: bufio.NewReader(c)}
	t.Cleanup(func() { c.Close() })
	if g := w.until("* OK"); !strings.Contains(g, "IMAP") {
		t.Fatalf("greeting %q", g)
	}
	return w
}

func (w *wire) readLine() string {
	w.t.Helper()
	l, err := w.r.ReadString('\n')
	if err != nil {
		w.t.Fatal(err)
	}
	return l
}

// until reads lines until one has the prefix; returns all of them.
func (w *wire) until(prefix string) string {
	w.t.Helper()
	var sb strings.Builder
	for {
		l := w.readLine()
		sb.WriteString(l)
		if strings.HasPrefix(l, prefix) {
			return sb.String()
		}
	}
}

func (w *wire) send(s string) {
	w.t.Helper()
	if _, err := io.WriteString(w.c, s); err != nil {
		w.t.Fatal(err)
	}
}

// cmd sends a tagged command and returns the full response, requiring OK.
func (w *wire) cmd(format string, a ...any) string {
	w.t.Helper()
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(tag + " " + fmt.Sprintf(format, a...) + "\r\n")
	resp := w.until(tag + " ")
	if !strings.Contains(resp, tag+" OK") {
		w.t.Fatalf("cmd %q -> %q", fmt.Sprintf(format, a...), resp)
	}
	return resp
}

func (w *wire) cmdWant(want, format string, a ...any) string {
	w.t.Helper()
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(tag + " " + fmt.Sprintf(format, a...) + "\r\n")
	resp := w.until(tag + " ")
	if !strings.Contains(resp, tag+" "+want) {
		w.t.Fatalf("cmd %q -> %q want %s", fmt.Sprintf(format, a...), resp, want)
	}
	return resp
}

func (w *wire) loginSelect() {
	w.t.Helper()
	w.cmd("LOGIN sujit secret")
	w.cmd("SELECT INBOX")
}

// appendMsg APPENDs via synchronizing literal and returns the response.
func (w *wire) appendMsg(mailbox, extra, body string) string {
	w.t.Helper()
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(fmt.Sprintf("%s APPEND %s %s{%d}\r\n", tag, mailbox, extra, len(body)))
	if l := w.readLine(); !strings.HasPrefix(l, "+") {
		w.t.Fatalf("APPEND continuation %q", l)
	}
	w.send(body + "\r\n")
	resp := w.until(tag + " ")
	if !strings.Contains(resp, tag+" OK") {
		w.t.Fatalf("APPEND -> %q", resp)
	}
	return resp
}

func TestIMAPSearchStore(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()
	if s := w.cmd("SEARCH ALL"); !strings.Contains(s, "* SEARCH 1 2") {
		t.Fatalf("SEARCH ALL %q", s)
	}
	if s := w.cmd("SEARCH SEEN"); !strings.Contains(s, "* SEARCH 1 2") {
		t.Fatalf("SEARCH SEEN %q", s)
	}
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH\r\n") {
		t.Fatalf("SEARCH UNSEEN %q", s)
	}
	if s := w.cmd("SEARCH FROM sutra"); !strings.Contains(s, "* SEARCH 1 2") {
		t.Fatalf("SEARCH FROM %q", s)
	}
	if s := w.cmd(`SEARCH SUBJECT "Second"`); !strings.Contains(s, "* SEARCH 2\r\n") {
		t.Fatalf("SEARCH SUBJECT %q", s)
	}
	if s := w.cmd("SEARCH TEXT library"); !strings.Contains(s, "* SEARCH 1\r\n") {
		t.Fatalf("SEARCH TEXT %q", s)
	}
	if s := w.cmd("SEARCH BODY BCL"); !strings.Contains(s, "* SEARCH 2\r\n") {
		t.Fatalf("SEARCH BODY %q", s)
	}
	if s := w.cmd("SEARCH 2"); !strings.Contains(s, "* SEARCH 2\r\n") {
		t.Fatalf("SEARCH seqset %q", s)
	}
	if s := w.cmd("SEARCH NOT SUBJECT Second"); !strings.Contains(s, "* SEARCH 1\r\n") {
		t.Fatalf("SEARCH NOT %q", s)
	}
	// STORE -FLAGS with untagged update, then SEARCH reflects it.
	if s := w.cmd(`STORE 1 -FLAGS (\Seen)`); !strings.Contains(s, "* 1 FETCH (FLAGS ())") {
		t.Fatalf("STORE -FLAGS %q", s)
	}
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 1\r\n") {
		t.Fatalf("SEARCH UNSEEN after STORE %q", s)
	}
	// .SILENT: no untagged FETCH, but flag is set.
	if s := w.cmd(`STORE 1 +FLAGS.SILENT (\Flagged)`); strings.Contains(s, "* 1 FETCH") {
		t.Fatalf("STORE .SILENT sent update %q", s)
	}
	if s := w.cmd("SEARCH FLAGGED"); !strings.Contains(s, "* SEARCH 1\r\n") {
		t.Fatalf("SEARCH FLAGGED %q", s)
	}
	if s := w.cmd("FETCH 1 (FLAGS)"); !strings.Contains(s, `\Flagged`) || strings.Contains(s, `\Seen`) {
		t.Fatalf("FETCH FLAGS %q", s)
	}
	// Replace flags wholesale; UID SEARCH returns UIDs.
	w.cmd(`STORE 2 FLAGS (\Seen \Deleted)`)
	if s := w.cmd("UID SEARCH DELETED"); !strings.Contains(s, "* SEARCH 2\r\n") {
		t.Fatalf("UID SEARCH %q", s)
	}
	w.cmd("LOGOUT")
}

func TestIMAPAppendExpungeMailboxes(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.loginSelect()
	body := "From: x@example.com\r\nSubject: Appended one\r\n\r\nhello append\r\n"
	resp := w.appendMsg("INBOX", `(\Flagged) "01-Jan-2026 10:00:00 +0000" `, body)
	if !strings.Contains(resp, "APPENDUID 1 3") {
		t.Fatalf("APPEND resp %q", resp)
	}
	if s := w.cmd("SEARCH SUBJECT Appended"); !strings.Contains(s, "* SEARCH 3\r\n") {
		t.Fatalf("SEARCH appended %q", s)
	}
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 3\r\n") {
		t.Fatalf("appended should be unseen %q", s)
	}
	if s := w.cmd("FETCH 3 (FLAGS INTERNALDATE)"); !strings.Contains(s, `\Flagged`) ||
		!strings.Contains(s, "01-Jan-2026") {
		t.Fatalf("FETCH appended %q", s)
	}
	// CREATE + APPEND with non-synchronizing literal, LIST reflects it.
	w.cmd("CREATE Archive")
	w.cmdWant("NO", "CREATE Archive")
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(fmt.Sprintf("%s APPEND Archive {%d+}\r\n%s\r\n", tag, len(body), body))
	if s := w.until(tag + " "); !strings.Contains(s, tag+" OK") {
		t.Fatalf("APPEND literal+ %q", s)
	}
	if s := w.cmd(`LIST "" "*"`); !strings.Contains(s, `"INBOX"`) || !strings.Contains(s, `"Archive"`) {
		t.Fatalf("LIST %q", s)
	}
	w.cmd("RENAME Archive Old")
	if s := w.cmd(`LIST "" "*"`); !strings.Contains(s, `"Old"`) || strings.Contains(s, `"Archive"`) {
		t.Fatalf("LIST after RENAME %q", s)
	}
	w.cmd("DELETE Old")
	w.cmdWant("NO", "SELECT Old")
	w.cmdWant("NO", "DELETE INBOX")
	w.seq++
	tag = fmt.Sprintf("t%d", w.seq)
	w.send(tag + " APPEND NoSuch {0}\r\n")
	if l := w.readLine(); !strings.HasPrefix(l, "+") {
		t.Fatalf("APPEND NoSuch continuation %q", l)
	}
	w.send("\r\n")
	if s := w.until(tag + " "); !strings.Contains(s, "TRYCREATE") {
		t.Fatalf("APPEND NoSuch %q", s)
	}
	// EXPUNGE removes \Deleted with untagged response; seqs shift.
	w.cmd(`STORE 3 +FLAGS (\Deleted)`)
	if s := w.cmd("EXPUNGE"); !strings.Contains(s, "* 3 EXPUNGE") {
		t.Fatalf("EXPUNGE %q", s)
	}
	if s := w.cmd("SEARCH ALL"); !strings.Contains(s, "* SEARCH 1 2\r\n") {
		t.Fatalf("SEARCH after EXPUNGE %q", s)
	}
	if s := w.cmd("STATUS INBOX (MESSAGES UNSEEN)"); !strings.Contains(s, "MESSAGES 2") {
		t.Fatalf("STATUS %q", s)
	}
	w.cmd("LOGOUT")
}

func TestIMAPIdle(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w1 := dialWire(t, ln.Addr().String())
	w1.loginSelect()
	w1.send("i1 IDLE\r\n")
	if l := w1.readLine(); !strings.HasPrefix(l, "+") {
		t.Fatalf("IDLE continuation %q", l)
	}
	// Second session appends; first must see EXISTS 3 while idling.
	w2 := dialWire(t, ln.Addr().String())
	w2.cmd("LOGIN other secret")
	body := "From: y@example.com\r\nSubject: Idle mail\r\n\r\nping\r\n"
	w2.appendMsg("INBOX", "", body)
	if s := w1.until("* 3 EXISTS"); !strings.Contains(s, "EXISTS") {
		t.Fatalf("IDLE notification %q", s)
	}
	w1.send("DONE\r\n")
	if s := w1.until("i1 "); !strings.Contains(s, "i1 OK") {
		t.Fatalf("IDLE DONE %q", s)
	}
	if s := w1.cmd("SEARCH SUBJECT Idle"); !strings.Contains(s, "* SEARCH 3\r\n") {
		t.Fatalf("SEARCH after IDLE %q", s)
	}
	w1.cmd("LOGOUT")
	w2.cmd("LOGOUT")
}

func TestIMAPStartTLSAuthenticatePlain(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{
		TLSConfig: testCert(t),
		CheckAuth: func(u, p string) bool { return u == "sujit" && p == "secret" },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	if s := w.cmd("CAPABILITY"); !strings.Contains(s, "STARTTLS") ||
		!strings.Contains(s, "AUTH=PLAIN") || !strings.Contains(s, "IDLE") {
		t.Fatalf("CAPABILITY pre-TLS %q", s)
	}
	w.cmd("STARTTLS")
	tc := tls.Client(w.c, &tls.Config{InsecureSkipVerify: true}) // test cert
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	w.c, w.r = tc, bufio.NewReader(tc)
	if s := w.cmd("CAPABILITY"); strings.Contains(s, "STARTTLS") || !strings.Contains(s, "AUTH=PLAIN") {
		t.Fatalf("CAPABILITY post-TLS %q", s)
	}
	w.cmdWant("NO", "STARTTLS")
	// AUTHENTICATE PLAIN with continuation; wrong then right.
	w.seq++
	tag := fmt.Sprintf("t%d", w.seq)
	w.send(tag + " AUTHENTICATE PLAIN\r\n")
	if l := w.readLine(); !strings.HasPrefix(l, "+") {
		t.Fatalf("AUTHENTICATE continuation %q", l)
	}
	w.send(base64.StdEncoding.EncodeToString([]byte("\x00sujit\x00wrong")) + "\r\n")
	if s := w.until(tag + " "); !strings.Contains(s, tag+" NO") {
		t.Fatalf("AUTHENTICATE wrong %q", s)
	}
	w.cmd("AUTHENTICATE PLAIN %s", base64.StdEncoding.EncodeToString([]byte("\x00sujit\x00secret")))
	if s := w.cmd("SELECT INBOX"); !strings.Contains(s, "* 2 EXISTS") {
		t.Fatalf("SELECT over TLS %q", s)
	}
	w.cmd("LOGOUT")
}

func TestIMAPExamineCloseAndFetchSeen(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	w := dialWire(t, ln.Addr().String())
	w.cmd("LOGIN sujit secret")
	if s := w.cmd("EXAMINE INBOX"); !strings.Contains(s, "READ-ONLY") {
		t.Fatalf("EXAMINE %q", s)
	}
	w.cmdWant("NO", `STORE 1 +FLAGS (\Deleted)`)
	w.cmdWant("NO", "EXPUNGE")
	w.cmd("SELECT INBOX")
	// Appended mail is unseen; FETCH BODY[] marks it \Seen, PEEK does not.
	body := "From: z@example.com\r\nSubject: Seen test\r\n\r\nbody\r\n"
	w.appendMsg("INBOX", "", body)
	w.appendMsg("INBOX", "", body)
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 3 4") {
		t.Fatalf("SEARCH UNSEEN %q", s)
	}
	w.cmd("FETCH 3 (BODY.PEEK[])")
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 3 4\r\n") {
		t.Fatalf("PEEK changed flags %q", s)
	}
	w.cmd("FETCH 3 (BODY[])")
	if s := w.cmd("SEARCH UNSEEN"); !strings.Contains(s, "* SEARCH 4\r\n") {
		t.Fatalf("FETCH BODY[] did not set Seen %q", s)
	}
	// CLOSE silently expunges \Deleted.
	w.cmd(`STORE 4 +FLAGS (\Deleted)`)
	if s := w.cmd("CLOSE"); strings.Contains(s, "EXPUNGE") {
		t.Fatalf("CLOSE announced expunge %q", s)
	}
	w.cmd("SELECT INBOX")
	if s := w.cmd("SEARCH ALL"); !strings.Contains(s, "* SEARCH 1 2 3\r\n") {
		t.Fatalf("SEARCH after CLOSE %q", s)
	}
	w.cmd("LOGOUT")
}
