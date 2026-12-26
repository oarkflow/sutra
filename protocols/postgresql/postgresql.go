// Package postgresql implements a PostgreSQL wire-protocol subset server:
// SSLRequest TLS upgrade ('S' + TLS when Options.TLSConfig is set, 'N'
// otherwise), GSSENCRequest refusal, startup, trust / cleartext / MD5 /
// SCRAM-SHA-256 authentication (including SCRAM-SHA-256-PLUS channel
// binding over TLS), ParameterStatus, BackendKeyData, NoticeResponse,
// ReadyForQuery with transaction status tracking, simple Query
// (multi-statement), the extended protocol
// (Parse/Bind/Describe/Execute/Close/Flush/Sync) with binary parameter
// and result formats, COPY IN/OUT, CancelRequest recognition, and
// Terminate.
//
// Handler convention: operation query.execute, Target/Body = SQL text.
// Reply.Args = column names, optionally "name:type" for typed columns
// (see features.go); Reply.Body = rows separated by '\n', cells by
// '\t'. Empty Args means no result set (CommandComplete only).
//
// COPY convention: COPY ... FROM STDIN accumulates CopyData and calls
// the handler once at CopyDone with operation copy.in, Target = SQL,
// Body = the raw copied data; a handler error becomes ErrorResponse,
// otherwise CommandComplete "COPY n" (n = data lines). CopyFail
// aborts without calling the handler. COPY ... TO STDOUT calls the
// handler with operation copy.out and streams Reply.Body rows as
// tab-separated CopyData lines.
//
// Transaction convention: BEGIN/START TRANSACTION, COMMIT/END, and
// ROLLBACK/ABORT are passed to the handler like other statements and
// drive the ReadyForQuery status byte ('I' idle, 'T' in transaction,
// 'E' failed transaction). An error inside a transaction moves to
// 'E'; statements other than COMMIT/ROLLBACK are then rejected with
// SQLSTATE 25P02 until the transaction ends.
//
// Extended-protocol parameter convention: Bind parameter values may be
// text or binary format (binary decoded by the Parse-declared type
// OID, see features.go). The handler receives the SQL with $1..$n
// placeholders replaced by safely single-quoted literals (NULL for
// null parameters) in Target/Body, and the decoded parameter values
// ("" for null) in Interaction.Args. Result format codes select text
// or binary encoding per column.
//
// Describe convention: statement Describe returns ParameterDescription plus
// a RowDescription inferred from the SELECT list (or NoData for statements
// with no result); portal Describe does the same for the bound statement.
// The handler is not executed for Describe, so Reply.Args column names
// should match the SELECT list. Execute runs the handler once per portal
// and pages through the cached rows when maxRows is set (PortalSuspended).
//
// v0.4: savepoints (SAVEPOINT/RELEASE/ROLLBACK TO with status
// tracking and Options.OnSavepoint hook; no data snapshot — see
// v4.go), binary COPY (FORMAT binary, PGCOPY header/tuples), binary
// numeric/uuid/json/jsonb/timestamp/timestamptz/date/time and 1-D
// array OIDs, and LISTEN/NOTIFY/UNLISTEN over an in-process registry
// (Options.Hub).
//
// Honest limits: no two-phase commit, channel binding uses the
// first configured certificate (see channelBindingData), GSS
// encryption is refused; see v4.go for savepoint/COPY/notify limits.
package postgresql

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol postgresql {
  bearer tcp
  framing length_prefixed(u32be) { type: u8 }
  session { startup -> auth -> ready
            simple_query extended_query }
  map Query -> query.execute(sql, params)
  errors { sqlstate: preserved }
}`

const (
	protocolV3 = 196608
	sslRequest = 80877103
	gssRequest = 80877104
	cancelReq  = 80877102
)

// Options configures the server. When Password is set, authentication is
// required: AuthMethod "scram-sha-256" (default), "md5", or "cleartext".
// Username, when set, must match the startup user. Notice, when set, is
// sent as a NoticeResponse before the first ReadyForQuery. OnCancel, when
// set, is called with the pid/secret from a CancelRequest packet (the
// cancel connection is then closed gracefully; no query is interrupted,
// since handlers run synchronously per connection).
type Options struct {
	ServerVersion string
	Username      string
	Password      string
	AuthMethod    string
	Notice        string
	OnCancel      func(pid, secret uint32)
	// TLSConfig, when set, accepts SSLRequest ('S') and wraps the
	// connection in TLS; SCRAM-SHA-256-PLUS is then advertised.
	TLSConfig *tls.Config
	// Hub is the LISTEN/NOTIFY registry; nil creates one per server.
	// Share a hub to Publish notifications from the application.
	Hub *NotifyHub
	// OnSavepoint, when set, is called after a successful SAVEPOINT
	// ("savepoint"), RELEASE ("release"), or ROLLBACK TO
	// ("rollback_to") with the savepoint name, so the handler can
	// snapshot/roll back its own state. An error fails the statement
	// (and the transaction) without changing the savepoint stack.
	OnSavepoint func(action, name string) error
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.ServerVersion == "" {
		opts.ServerVersion = "16.0-sutra"
	}
	hub := opts.Hub
	if hub == nil {
		hub = NewNotifyHub()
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
			go handle(c, h, opts, hub)
		}
	}()
	return ln, nil
}

func send(c net.Conn, typ byte, payload []byte) error {
	msg := make([]byte, 5+len(payload))
	msg[0] = typ
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	_, err := c.Write(msg)
	return err
}

func cstr(b []byte, s string) []byte {
	return append(append(b, s...), 0)
}

// readCString reads a NUL-terminated string from b at *off.
func readCString(b []byte, off *int) (string, error) {
	start := *off
	for *off < len(b) && b[*off] != 0 {
		*off++
	}
	if *off >= len(b) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(b[start:*off])
	*off++ // NUL
	return s, nil
}

func sendError(c net.Conn, sqlstate, msg string) {
	var p []byte
	p = append(p, 'S')
	p = cstr(p, "ERROR")
	p = append(p, 'V')
	p = cstr(p, "ERROR")
	p = append(p, 'C')
	p = cstr(p, sqlstate)
	p = append(p, 'M')
	p = cstr(p, msg)
	p = append(p, 0)
	send(c, 'E', p)
}

func sendFatal(c net.Conn, sqlstate, msg string) {
	var p []byte
	p = append(p, 'S')
	p = cstr(p, "FATAL")
	p = append(p, 'V')
	p = cstr(p, "FATAL")
	p = append(p, 'C')
	p = cstr(p, sqlstate)
	p = append(p, 'M')
	p = cstr(p, msg)
	p = append(p, 0)
	send(c, 'E', p)
}

// sendNotice sends a NoticeResponse ('N').
func sendNotice(c net.Conn, msg string) {
	var p []byte
	p = append(p, 'S')
	p = cstr(p, "NOTICE")
	p = append(p, 'V')
	p = cstr(p, "NOTICE")
	p = append(p, 'C')
	p = cstr(p, "00000")
	p = append(p, 'M')
	p = cstr(p, msg)
	p = append(p, 0)
	send(c, 'N', p)
}

// --- authentication ---

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 (RFC 2898) built from stdlib
// crypto/hmac + crypto/sha256, since golang.org/x/crypto is out of scope.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		mac.Write(blk[:])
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

// readPasswordMessage reads one frontend 'p' message (PasswordMessage /
// SASLInitialResponse / SASLResponse all share type 'p').
func readPasswordMessage(c net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 'p' {
		return nil, fmt.Errorf("expected password message, got %q", hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	if length < 4 || length > 1<<20 {
		return nil, fmt.Errorf("bad password message length")
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(c, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// authenticate runs the configured auth exchange. Returns false when the
// connection must close (a FATAL error has been sent).
func authenticate(c net.Conn, user string, opts Options, cbData []byte) bool {
	if opts.Password == "" && opts.AuthMethod == "" {
		return true // trust
	}
	method := strings.ToLower(opts.AuthMethod)
	if method == "" {
		method = "scram-sha-256"
	}
	userOK := opts.Username == "" || opts.Username == user
	switch method {
	case "trust":
		return userOK
	case "cleartext", "password":
		var p [4]byte
		binary.BigEndian.PutUint32(p[:], 3) // AuthenticationCleartextPassword
		send(c, 'R', p[:])
		payload, err := readPasswordMessage(c)
		if err != nil {
			return false
		}
		got := strings.TrimRight(string(payload), "\x00")
		if !userOK || subtle.ConstantTimeCompare([]byte(got), []byte(opts.Password)) != 1 {
			sendFatal(c, "28P01", fmt.Sprintf("password authentication failed for user %q", user))
			return false
		}
		return true
	case "md5":
		salt := make([]byte, 4)
		if _, err := rand.Read(salt); err != nil {
			return false
		}
		p := make([]byte, 8)
		binary.BigEndian.PutUint32(p[0:4], 5) // AuthenticationMD5Password
		copy(p[4:8], salt)
		send(c, 'R', p)
		payload, err := readPasswordMessage(c)
		if err != nil {
			return false
		}
		got := strings.TrimRight(string(payload), "\x00")
		inner := md5.Sum([]byte(opts.Password + user))
		outer := md5.New()
		outer.Write([]byte(hex.EncodeToString(inner[:])))
		outer.Write(salt)
		want := "md5" + hex.EncodeToString(outer.Sum(nil))
		if !userOK || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			sendFatal(c, "28P01", fmt.Sprintf("password authentication failed for user %q", user))
			return false
		}
		return true
	case "scram-sha-256", "scram":
		return authSCRAM(c, user, opts, userOK, cbData)
	default:
		sendFatal(c, "XX000", fmt.Sprintf("unsupported AuthMethod %q", opts.AuthMethod))
		return false
	}
}

// authSCRAM runs SCRAM-SHA-256, or SCRAM-SHA-256-PLUS with
// tls-server-end-point channel binding when cbData is non-nil (TLS
// connection with a configured certificate). A gs2 "y" header (client
// supports channel binding but believes the server does not) is
// rejected when PLUS is offered, per RFC 5802 downgrade protection.
func authSCRAM(c net.Conn, user string, opts Options, userOK bool, cbData []byte) bool {
	fail := func() bool {
		sendFatal(c, "28P01", fmt.Sprintf("password authentication failed for user %q", user))
		return false
	}
	// AuthenticationSASL: mechanism list, NUL-terminated, empty entry ends.
	p := binary.BigEndian.AppendUint32(nil, 10)
	if cbData != nil {
		p = cstr(p, "SCRAM-SHA-256-PLUS")
	}
	p = cstr(p, "SCRAM-SHA-256")
	p = append(p, 0)
	send(c, 'R', p)
	payload, err := readPasswordMessage(c)
	if err != nil {
		return false
	}
	// SASLInitialResponse: mechanism cstring, int32 length, client-first.
	off := 0
	mech, err := readCString(payload, &off)
	if err != nil || off+4 > len(payload) {
		return fail()
	}
	if mech != "SCRAM-SHA-256" && mech != "SCRAM-SHA-256-PLUS" {
		return fail()
	}
	initLen := int(int32(binary.BigEndian.Uint32(payload[off:])))
	off += 4
	if initLen < 0 || off+initLen > len(payload) {
		return fail()
	}
	clientFirst := string(payload[off : off+initLen])
	// gs2 header: "n,," / "y,," / "p=tls-server-end-point,," (an
	// authorization identity between the commas is not supported).
	gs2End := strings.Index(clientFirst, ",,")
	if gs2End < 0 {
		return fail()
	}
	gs2Header := clientFirst[:gs2End+2]
	usingBinding := false
	switch {
	case gs2Header == "n,,":
		if mech == "SCRAM-SHA-256-PLUS" {
			return fail()
		}
	case gs2Header == "y,,":
		if cbData != nil {
			return fail() // downgrade attempt: PLUS was offered
		}
	case gs2Header == "p=tls-server-end-point,,":
		if mech != "SCRAM-SHA-256-PLUS" || cbData == nil {
			return fail()
		}
		usingBinding = true
	default:
		return fail()
	}
	clientFirstBare := clientFirst[gs2End+2:]
	clientNonce := scramAttr(clientFirstBare, 'r')
	if clientNonce == "" {
		return fail()
	}
	serverNonceBytes := make([]byte, 18)
	salt := make([]byte, 16)
	if _, err := rand.Read(serverNonceBytes); err != nil {
		return false
	}
	if _, err := rand.Read(salt); err != nil {
		return false
	}
	const iterations = 4096
	combinedNonce := clientNonce + base64.StdEncoding.EncodeToString(serverNonceBytes)
	serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", combinedNonce,
		base64.StdEncoding.EncodeToString(salt), iterations)
	p = binary.BigEndian.AppendUint32(nil, 11) // AuthenticationSASLContinue
	p = append(p, serverFirst...)
	send(c, 'R', p)

	payload, err = readPasswordMessage(c)
	if err != nil {
		return false
	}
	clientFinal := string(payload)
	proofB64 := scramAttr(clientFinal, 'p')
	if proofB64 == "" || scramAttr(clientFinal, 'r') != combinedNonce {
		return fail()
	}
	// Verify the channel-binding attribute c= : base64 of the gs2
	// header, plus the binding data when PLUS is in use.
	wantCB := []byte(gs2Header)
	if usingBinding {
		wantCB = append(wantCB, cbData...)
	}
	gotCB, err := base64.StdEncoding.DecodeString(scramAttr(clientFinal, 'c'))
	if err != nil || subtle.ConstantTimeCompare(gotCB, wantCB) != 1 {
		return fail()
	}
	withoutProof := strings.TrimSuffix(clientFinal, ",p="+proofB64)
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || len(proof) != sha256.Size {
		return fail()
	}
	authMessage := clientFirstBare + "," + serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(opts.Password), salt, iterations, sha256.Size)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	clientSig := hmacSHA256(storedKey[:], authMessage)
	recovered := make([]byte, sha256.Size)
	for i := range recovered {
		recovered[i] = proof[i] ^ clientSig[i]
	}
	recoveredHash := sha256.Sum256(recovered)
	if !userOK || subtle.ConstantTimeCompare(recoveredHash[:], storedKey[:]) != 1 {
		return fail()
	}
	serverKey := hmacSHA256(salted, "Server Key")
	serverSig := hmacSHA256(serverKey, authMessage)
	p = binary.BigEndian.AppendUint32(nil, 12) // AuthenticationSASLFinal
	p = append(p, "v="+base64.StdEncoding.EncodeToString(serverSig)...)
	send(c, 'R', p)
	return true
}

// scramAttr extracts attribute x=... from a SCRAM message.
func scramAttr(msg string, attr byte) string {
	for _, part := range strings.Split(msg, ",") {
		if len(part) >= 2 && part[0] == attr && part[1] == '=' {
			return part[2:]
		}
	}
	return ""
}

// --- session ---

type statement struct {
	sql        string
	paramTypes []uint32
	nParams    int
}

type portal struct {
	stmt       *statement
	params     []string
	nulls      []bool
	resultFmts []uint16
	ran        bool
	cols       []colSpec
	rows       [][]string
	tag        string
	offset     int
	runErr     error
	runState   string // SQLSTATE for runErr
}

// session is per-connection state.
type session struct {
	c             net.Conn
	wmu           sync.Mutex // serializes writes (notifications arrive from other sessions)
	hub           *NotifyHub
	savepoints    []string
	listens       map[string]bool
	pendingNotify [][2]string // own NOTIFYs queued until COMMIT
	h             kernel.Handler
	opts          Options
	stmts         map[string]*statement
	portals       map[string]*portal
	txn           byte // 'I' idle, 'T' in transaction, 'E' failed transaction
	skipUntilSync bool
	copy          *copyState
	pending       []string // simple-query statements queued behind COPY IN
}

// copyState is an in-progress COPY IN sub-protocol.
type copyState struct {
	sql        string
	buf        []byte
	fromSimple bool
	binary     bool
}

func (sess *session) send(typ byte, payload []byte) error {
	sess.wmu.Lock()
	defer sess.wmu.Unlock()
	return send(sess.c, typ, payload)
}

func (sess *session) sendError(sqlstate, msg string) {
	sess.wmu.Lock()
	defer sess.wmu.Unlock()
	sendError(sess.c, sqlstate, msg)
}

func (sess *session) ready() {
	sess.send('Z', []byte{sess.txn})
}

// stmtError is a statement failure carrying a SQLSTATE.
type stmtError struct {
	state string
	msg   string
}

func (e *stmtError) Error() string { return e.msg }

// runStatement executes one statement through the handler, applying
// transaction-status transitions. It returns typed columns, rows, and
// the command tag. COPY statements are handled by the caller.
func (sess *session) runStatement(sql string, args []string) ([]colSpec, [][]string, string, error) {
	verb := classifyStatement(sql)
	spAction, spName, isSavepoint := parseSavepoint(sql)
	lnKind, lnChannel, lnPayload, isListenNotify := parseListenNotify(sql)
	if sess.txn == 'E' && verb != "COMMIT" && verb != "ROLLBACK" {
		return nil, nil, "", &stmtError{"25P02",
			"current transaction is aborted, commands ignored until end of transaction block"}
	}
	// Validate savepoint misuse before involving the handler.
	if isSavepoint {
		if spAction == "savepoint" && sess.txn == 'I' {
			return nil, nil, "", &stmtError{"25P01", "SAVEPOINT can only be used in transaction blocks"}
		}
		if spAction != "savepoint" {
			found := false
			for _, n := range sess.savepoints {
				if strings.EqualFold(n, spName) {
					found = true
				}
			}
			if !found {
				if sess.txn == 'T' {
					sess.txn = 'E'
				}
				return nil, nil, "", &stmtError{"3B001", fmt.Sprintf("savepoint %q does not exist", spName)}
			}
		}
	}
	wasFailed := sess.txn == 'E'
	// LISTEN/UNLISTEN/NOTIFY are served by the in-process registry,
	// not the handler. pg_notify still returns a result row.
	if isListenNotify && lnKind != "notify" {
		if lnKind == "listen" {
			sess.listens[lnChannel] = true
			sess.hub.listen(sess, lnChannel)
			return nil, nil, "LISTEN", nil
		}
		if lnChannel == "*" {
			sess.listens = map[string]bool{}
		} else {
			delete(sess.listens, lnChannel)
		}
		sess.hub.unlisten(sess, lnChannel)
		return nil, nil, "UNLISTEN", nil
	}
	var colNames []string
	var rows [][]string
	var tag string
	var err error
	if isListenNotify && lnKind == "notify" && verb == "SELECT" {
		// SELECT pg_notify(...): served by the registry; result is
		// one empty text column like the real function.
		colNames = []string{"pg_notify"}
		rows = [][]string{{""}}
		tag = "SELECT 1"
	} else {
		colNames, rows, tag, err = runHandler(sess.h, sql, args)
	}
	if err != nil {
		// ROLLBACK TO a savepoint must recover a failed transaction
		// even if the handler does not know the savepoint.
		if !(isSavepoint && spAction == "rollback_to") {
			switch verb {
			case "COMMIT", "ROLLBACK":
				sess.txn = 'I'
				sess.savepoints = nil
				sess.pendingNotify = nil
			default:
				if sess.txn == 'T' {
					sess.txn = 'E'
				}
			}
			return nil, nil, "", &stmtError{"XX000", err.Error()}
		}
		colNames, rows = nil, nil
	}
	if isSavepoint {
		if sess.opts.OnSavepoint != nil {
			if herr := sess.opts.OnSavepoint(spAction, spName); herr != nil {
				if sess.txn == 'T' {
					sess.txn = 'E'
				}
				return nil, nil, "", &stmtError{"XX000", herr.Error()}
			}
		}
		if aerr := sess.applySavepoint(spAction, spName); aerr != nil {
			return nil, nil, "", aerr
		}
		switch spAction {
		case "savepoint":
			tag = "SAVEPOINT"
		case "release":
			tag = "RELEASE"
		case "rollback_to":
			tag = "ROLLBACK"
		}
		return nil, nil, tag, nil
	}
	if isListenNotify && lnKind == "notify" {
		if sess.txn == 'T' {
			// Own notifications queue until COMMIT (dropped on
			// ROLLBACK); other sessions are notified at commit too,
			// matching PostgreSQL's transactional NOTIFY.
			sess.pendingNotify = append(sess.pendingNotify, [2]string{lnChannel, lnPayload})
		} else {
			sess.hub.Publish(lnChannel, lnPayload)
		}
		if len(colNames) == 0 {
			return nil, nil, "NOTIFY", nil
		}
		return parseColSpecs(colNames), rows, tag, nil
	}
	switch verb {
	case "BEGIN":
		if sess.txn == 'I' {
			sess.txn = 'T'
			sess.savepoints = nil
		}
		tag = "BEGIN"
	case "COMMIT":
		sess.txn = 'I'
		sess.savepoints = nil
		if wasFailed {
			tag = "ROLLBACK" // COMMIT of a failed transaction rolls back
			sess.pendingNotify = nil
		} else {
			tag = "COMMIT"
			pending := sess.pendingNotify
			sess.pendingNotify = nil
			for _, n := range pending {
				sess.hub.Publish(n[0], n[1])
			}
		}
	case "ROLLBACK":
		sess.txn = 'I'
		sess.savepoints = nil
		sess.pendingNotify = nil
		tag = "ROLLBACK"
	}
	return parseColSpecs(colNames), rows, tag, nil
}

func handle(c net.Conn, h kernel.Handler, opts Options, hub *NotifyHub) {
	defer c.Close()
	// Startup phase (possibly preceded by SSL/GSS requests).
	params := map[string]string{}
	var cbData []byte
	isTLS := false
	for {
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(hdr)
		if length < 8 || length > 1<<20 {
			return
		}
		body := make([]byte, length-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		code := binary.BigEndian.Uint32(body[0:4])
		switch code {
		case sslRequest:
			if opts.TLSConfig == nil || isTLS {
				if _, err := c.Write([]byte{'N'}); err != nil {
					return
				}
				continue
			}
			if _, err := c.Write([]byte{'S'}); err != nil {
				return
			}
			tlsConn := tls.Server(c, opts.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			c = tlsConn
			defer c.Close()
			isTLS = true
			// Channel-binding data for SCRAM-SHA-256-PLUS; absent
			// a usable certificate, PLUS is simply not offered.
			cbData, _ = channelBindingData(opts.TLSConfig)
			continue
		case gssRequest:
			if _, err := c.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case cancelReq:
			// CancelRequest: pid + secret key. Record and close gracefully.
			if len(body) >= 12 && opts.OnCancel != nil {
				opts.OnCancel(binary.BigEndian.Uint32(body[4:8]),
					binary.BigEndian.Uint32(body[8:12]))
			}
			return
		case protocolV3:
			rest := body[4:]
			parts := strings.Split(string(rest), "\x00")
			for i := 0; i+1 < len(parts); i += 2 {
				if parts[i] == "" {
					break
				}
				params[parts[i]] = parts[i+1]
			}
		default:
			return
		}
		break
	}
	if !authenticate(c, params["user"], opts, cbData) {
		return
	}
	// AuthenticationOk
	var auth [4]byte
	send(c, 'R', auth[:])
	for k, v := range map[string]string{
		"server_version":              opts.ServerVersion,
		"client_encoding":             "UTF8",
		"server_encoding":             "UTF8",
		"DateStyle":                   "ISO, MDY",
		"TimeZone":                    "UTC",
		"integer_datetimes":           "on",
		"standard_conforming_strings": "on",
	} {
		p := cstr(nil, k)
		p = cstr(p, v)
		send(c, 'S', p)
	}
	if opts.Notice != "" {
		sendNotice(c, opts.Notice)
	}
	// BackendKeyData
	kd := make([]byte, 8)
	binary.BigEndian.PutUint32(kd[0:4], 12345)
	binary.BigEndian.PutUint32(kd[4:8], 67890)
	send(c, 'K', kd)

	sess := &session{
		c: c, h: h, opts: opts, hub: hub,
		stmts:   map[string]*statement{},
		portals: map[string]*portal{},
		listens: map[string]bool{},
		txn:     'I',
	}
	defer hub.removeSession(sess)
	sess.ready()
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		typ := hdr[0]
		length := binary.BigEndian.Uint32(hdr[1:5])
		if length < 4 || length > 64<<20 {
			return
		}
		payload := make([]byte, length-4)
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		if typ == 'X' { // Terminate, even while skipping/copying
			return
		}
		if sess.copy != nil {
			sess.handleCopyMessage(typ, payload)
			continue
		}
		if sess.skipUntilSync {
			if typ == 'S' {
				sess.skipUntilSync = false
				sess.ready()
			}
			continue // discard until Sync, per spec
		}
		extErr := func(sqlstate, msg string) {
			sess.sendError(sqlstate, msg)
			if sess.txn == 'T' {
				sess.txn = 'E'
			}
			sess.skipUntilSync = true
		}
		switch typ {
		case 'Q': // simple Query (possibly multi-statement)
			sql := strings.TrimRight(string(payload), "\x00")
			sess.runSimpleQuery(sql)
		case 'P': // Parse
			name, stmt, err := parseParse(payload)
			if err != nil {
				extErr("08P01", "malformed Parse: "+err.Error())
				continue
			}
			sess.stmts[name] = stmt
			send(c, '1', nil) // ParseComplete
		case 'B': // Bind
			name, por, err := parseBind(payload, sess.stmts)
			if err != nil {
				extErr("08P01", "malformed Bind: "+err.Error())
				continue
			}
			sess.portals[name] = por
			send(c, '2', nil) // BindComplete
		case 'D': // Describe statement/portal
			if err := describe(c, payload, sess.stmts, sess.portals); err != nil {
				extErr("08P01", err.Error())
			}
		case 'E': // Execute
			if err := sess.execute(payload); err != nil {
				if se, ok := err.(*stmtError); ok {
					extErr(se.state, se.msg)
				} else {
					extErr("XX000", err.Error())
				}
			}
		case 'C': // Close statement/portal
			if len(payload) < 2 {
				extErr("08P01", "malformed Close")
				continue
			}
			off := 1
			name, err := readCString(payload, &off)
			if err != nil {
				extErr("08P01", "malformed Close")
				continue
			}
			if payload[0] == 'S' {
				delete(sess.stmts, name)
			} else {
				delete(sess.portals, name)
			}
			send(c, '3', nil) // CloseComplete
		case 'H': // Flush: writes are unbuffered, nothing to do
		case 'S': // Sync
			sess.ready()
		case 'p': // stray password message
			extErr("08P01", "unexpected password message")
		default:
			extErr("08P01", fmt.Sprintf("unknown message type %q", typ))
		}
	}
}

// runSimpleQuery runs a simple-query string: statements execute in
// order, each with its own response; an error stops the rest. One
// ReadyForQuery ends the cycle (deferred behind COPY IN).
func (sess *session) runSimpleQuery(sql string) {
	stmts := splitStatements(sql)
	if len(stmts) == 0 {
		sess.send('I', nil) // EmptyQueryResponse
		sess.ready()
		return
	}
	sess.pending = stmts
	sess.drainPending()
}

// drainPending runs queued simple statements until done or COPY IN
// takes over the connection.
func (sess *session) drainPending() {
	for len(sess.pending) > 0 {
		stmt := sess.pending[0]
		sess.pending = sess.pending[1:]
		if !sess.runSimpleStatement(stmt) {
			// Error (rest discarded) or COPY IN in progress.
			if sess.copy == nil {
				sess.pending = nil
				sess.ready()
			}
			return
		}
	}
	sess.ready()
}

// runSimpleStatement runs one simple statement. It returns false when
// the cycle ended early (error) or COPY IN is in progress.
func (sess *session) runSimpleStatement(sql string) bool {
	if direction, nCols, isCopy := parseCopy(sql); isCopy {
		if sess.txn == 'E' {
			sess.sendError("25P02",
				"current transaction is aborted, commands ignored until end of transaction block")
			return false
		}
		if direction == "in" {
			sess.startCopyIn(sql, nCols, true, copyBinaryRequested(sql))
			return false
		}
		if err := sess.runCopyOut(sql, nCols); err != nil {
			sess.copyError(err)
			return false
		}
		return true
	}
	cols, rows, tag, err := sess.runStatement(sql, nil)
	if err != nil {
		if se, ok := err.(*stmtError); ok {
			sess.sendError(se.state, se.msg)
		} else {
			sess.sendError("XX000", err.Error())
		}
		return false
	}
	if len(cols) == 0 {
		sess.send('C', cstr(nil, tag))
		return true
	}
	sess.send('T', rowDescriptionTyped(cols, nil))
	for _, row := range rows {
		dr, err := dataRowTyped(cols, nil, row)
		if err != nil {
			sess.sendError("XX000", err.Error())
			return false
		}
		sess.send('D', dr)
	}
	sess.send('C', cstr(nil, tag))
	return true
}

// copyError reports a COPY failure and fails the transaction if any.
func (sess *session) copyError(err error) {
	if sess.txn == 'T' {
		sess.txn = 'E'
	}
	sess.sendError("XX000", err.Error())
}

func (sess *session) startCopyIn(sql string, nCols int, fromSimple, binaryFmt bool) {
	sess.copy = &copyState{sql: sql, fromSimple: fromSimple, binary: binaryFmt}
	sess.send('G', copyResponseFmt(nCols, binaryFmt)) // CopyInResponse
}

// handleCopyMessage consumes CopyData/CopyDone/CopyFail.
func (sess *session) handleCopyMessage(typ byte, payload []byte) {
	cp := sess.copy
	switch typ {
	case 'd': // CopyData
		cp.buf = append(cp.buf, payload...)
	case 'c': // CopyDone: deliver to the handler.
		sess.copy = nil
		body := cp.buf
		n := countCopyLines(cp.buf)
		format := "text"
		if cp.binary {
			format = "binary"
			rows, err := decodeBinaryCopy(cp.buf)
			if err != nil {
				sess.copyError(err)
				sess.finishCopy(cp)
				return
			}
			n = len(rows)
			body = copyRowsToText(rows)
		}
		if sess.h != nil {
			_, err := sess.h.Handle(context.Background(), &kernel.Interaction{
				Protocol: "postgresql", Kind: kernel.KindRequestReply,
				Operation: "copy.in", Target: cp.sql, Body: body,
				Metadata: map[string]string{"copy_format": format},
			})
			if err != nil {
				sess.copyError(err)
				sess.finishCopy(cp)
				return
			}
		}
		sess.send('C', cstr(nil, fmt.Sprintf("COPY %d", n)))
		sess.finishCopy(cp)
	case 'f': // CopyFail: client aborted; handler is not called.
		sess.copy = nil
		msg := strings.TrimRight(string(payload), "\x00")
		if sess.txn == 'T' {
			sess.txn = 'E'
		}
		sess.sendError("57014", "COPY from stdin failed: "+msg)
		sess.finishCopy(cp)
	default:
		// Protocol violation during COPY; ignore the message.
	}
}

// finishCopy resumes the simple-query cycle after COPY IN, or leaves
// the extended cycle to its Sync.
func (sess *session) finishCopy(cp *copyState) {
	if cp.fromSimple {
		if len(sess.pending) > 0 {
			sess.drainPending()
		} else {
			sess.ready()
		}
	}
}

func countCopyLines(buf []byte) int {
	if len(buf) == 0 {
		return 0
	}
	n := 0
	for _, b := range buf {
		if b == '\n' {
			n++
		}
	}
	if buf[len(buf)-1] != '\n' {
		n++
	}
	return n
}

// runCopyOut streams handler rows as CopyData lines.
func (sess *session) runCopyOut(sql string, nCols int) error {
	var colNames []string
	var rows [][]string
	if sess.h != nil {
		rep, err := sess.h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "postgresql", Kind: kernel.KindRequestReply,
			Operation: "copy.out", Target: sql, Body: []byte(sql),
		})
		if err != nil {
			return err
		}
		if rep != nil {
			colNames = rep.Args
			if len(rep.Body) > 0 {
				for _, line := range strings.Split(strings.TrimRight(string(rep.Body), "\n"), "\n") {
					rows = append(rows, strings.Split(line, "\t"))
				}
			}
		}
	}
	if nCols == 0 {
		nCols = len(colNames)
	}
	if nCols == 0 && len(rows) > 0 {
		nCols = len(rows[0])
	}
	binaryFmt := copyBinaryRequested(sql)
	sess.send('H', copyResponseFmt(nCols, binaryFmt)) // CopyOutResponse
	if binaryFmt {
		enc, err := encodeBinaryCopy(parseColSpecs(colNames), rows)
		if err != nil {
			return err
		}
		sess.send('d', enc)
	} else {
		for _, row := range rows {
			sess.send('d', []byte(strings.Join(row, "\t")+"\n"))
		}
	}
	sess.send('c', nil) // CopyDone (backend)
	sess.send('C', cstr(nil, fmt.Sprintf("COPY %d", len(rows))))
	return nil
}

func parseParse(payload []byte) (string, *statement, error) {
	off := 0
	name, err := readCString(payload, &off)
	if err != nil {
		return "", nil, err
	}
	sql, err := readCString(payload, &off)
	if err != nil {
		return "", nil, err
	}
	if off+2 > len(payload) {
		return "", nil, io.ErrUnexpectedEOF
	}
	nTypes := int(binary.BigEndian.Uint16(payload[off:]))
	off += 2
	if off+4*nTypes > len(payload) {
		return "", nil, io.ErrUnexpectedEOF
	}
	types := make([]uint32, nTypes)
	for i := range types {
		types[i] = binary.BigEndian.Uint32(payload[off:])
		off += 4
	}
	nParams := nTypes
	if m := maxPlaceholder(sql); m > nParams {
		nParams = m
	}
	return name, &statement{sql: sql, paramTypes: types, nParams: nParams}, nil
}

func parseBind(payload []byte, stmts map[string]*statement) (string, *portal, error) {
	off := 0
	portalName, err := readCString(payload, &off)
	if err != nil {
		return "", nil, err
	}
	stmtName, err := readCString(payload, &off)
	if err != nil {
		return "", nil, err
	}
	stmt, ok := stmts[stmtName]
	if !ok {
		return "", nil, fmt.Errorf("prepared statement %q does not exist", stmtName)
	}
	readFormats := func() ([]uint16, error) {
		if off+2 > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(payload[off:]))
		off += 2
		if off+2*n > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		fmts := make([]uint16, n)
		for i := range fmts {
			fmts[i] = binary.BigEndian.Uint16(payload[off:])
			off += 2
		}
		return fmts, nil
	}
	paramFmts, err := readFormats()
	if err != nil {
		return "", nil, err
	}
	for _, f := range paramFmts {
		if f > 1 {
			return "", nil, fmt.Errorf("invalid parameter format code %d", f)
		}
	}
	if off+2 > len(payload) {
		return "", nil, io.ErrUnexpectedEOF
	}
	nParams := int(binary.BigEndian.Uint16(payload[off:]))
	off += 2
	params := make([]string, nParams)
	nulls := make([]bool, nParams)
	for i := 0; i < nParams; i++ {
		if off+4 > len(payload) {
			return "", nil, io.ErrUnexpectedEOF
		}
		vlen := int(int32(binary.BigEndian.Uint32(payload[off:])))
		off += 4
		if vlen == -1 {
			nulls[i] = true
			continue
		}
		if vlen < 0 || off+vlen > len(payload) {
			return "", nil, io.ErrUnexpectedEOF
		}
		raw := payload[off : off+vlen]
		off += vlen
		if formatAt(paramFmts, i) == 1 {
			var oid uint32
			if i < len(stmt.paramTypes) {
				oid = stmt.paramTypes[i]
			}
			decoded, err := decodeBinaryParam(oid, raw)
			if err != nil {
				return "", nil, err
			}
			params[i] = decoded
		} else {
			params[i] = string(raw)
		}
	}
	resultFmts, err := readFormats()
	if err != nil {
		return "", nil, err
	}
	for _, f := range resultFmts {
		if f > 1 {
			return "", nil, fmt.Errorf("invalid result format code %d", f)
		}
	}
	return portalName, &portal{
		stmt: stmt, params: params, nulls: nulls, resultFmts: resultFmts,
	}, nil
}

func describe(c net.Conn, payload []byte, stmts map[string]*statement, portals map[string]*portal) error {
	if len(payload) < 2 {
		return fmt.Errorf("malformed Describe")
	}
	kind := payload[0]
	off := 1
	name, err := readCString(payload, &off)
	if err != nil {
		return fmt.Errorf("malformed Describe")
	}
	var stmt *statement
	var resultFmts []uint16
	switch kind {
	case 'S':
		var ok bool
		stmt, ok = stmts[name]
		if !ok {
			return fmt.Errorf("prepared statement %q does not exist", name)
		}
		// ParameterDescription
		p := binary.BigEndian.AppendUint16(nil, uint16(stmt.nParams))
		for i := 0; i < stmt.nParams; i++ {
			oid := uint32(25) // text
			if i < len(stmt.paramTypes) && stmt.paramTypes[i] != 0 {
				oid = stmt.paramTypes[i]
			}
			p = binary.BigEndian.AppendUint32(p, oid)
		}
		send(c, 't', p)
	case 'P':
		por, ok := portals[name]
		if !ok {
			return fmt.Errorf("portal %q does not exist", name)
		}
		stmt = por.stmt
		resultFmts = por.resultFmts
	default:
		return fmt.Errorf("malformed Describe kind %q", kind)
	}
	cols := inferTypedColumns(stmt.sql)
	if len(cols) == 0 {
		send(c, 'n', nil) // NoData
		return nil
	}
	send(c, 'T', rowDescriptionTyped(cols, resultFmts))
	return nil
}

// execute runs a portal: COPY sub-protocol when the statement is
// COPY, otherwise the handler once per portal, paging cached rows
// when maxRows is set (PortalSuspended).
func (sess *session) execute(payload []byte) error {
	off := 0
	name, err := readCString(payload, &off)
	if err != nil || off+4 > len(payload) {
		return fmt.Errorf("malformed Execute")
	}
	maxRows := int(int32(binary.BigEndian.Uint32(payload[off:])))
	por, ok := sess.portals[name]
	if !ok {
		return fmt.Errorf("portal %q does not exist", name)
	}
	if direction, nCols, isCopy := parseCopy(por.stmt.sql); isCopy && !por.ran {
		por.ran = true
		if sess.txn == 'E' {
			return &stmtError{"25P02",
				"current transaction is aborted, commands ignored until end of transaction block"}
		}
		if direction == "in" {
			sess.startCopyIn(por.stmt.sql, nCols, false, copyBinaryRequested(por.stmt.sql))
			return nil
		}
		if err := sess.runCopyOut(por.stmt.sql, nCols); err != nil {
			if sess.txn == 'T' {
				sess.txn = 'E'
			}
			return &stmtError{"XX000", err.Error()}
		}
		return nil
	}
	if !por.ran {
		por.ran = true
		sql := substituteParams(por.stmt.sql, por.params, por.nulls)
		cols, rows, tag, err := sess.runStatement(sql, por.params)
		por.cols, por.rows, por.tag = cols, rows, tag
		if err != nil {
			por.runErr = err
			if se, ok := err.(*stmtError); ok {
				por.runState = se.state
			}
		}
	}
	if por.runErr != nil {
		return por.runErr
	}
	end := len(por.rows)
	suspended := false
	if maxRows > 0 && por.offset+maxRows < end {
		end = por.offset + maxRows
		suspended = true
	}
	cols := por.cols
	if len(cols) == 0 && len(por.rows) > 0 {
		// Handler returned rows without column names: describe them
		// as text columns so the rows are not lost.
		for range por.rows[0] {
			cols = append(cols, colSpec{name: "?column?", oid: oidText})
		}
	}
	for _, row := range por.rows[por.offset:end] {
		dr, err := dataRowTyped(cols, por.resultFmts, row)
		if err != nil {
			return &stmtError{"XX000", err.Error()}
		}
		sess.send('D', dr)
	}
	por.offset = end
	if suspended {
		sess.send('s', nil) // PortalSuspended
		return nil
	}
	sess.send('C', cstr(nil, por.tag))
	return nil
}

// maxPlaceholder returns the largest $n outside single-quoted strings.
func maxPlaceholder(sql string) int {
	max := 0
	scanPlaceholders(sql, func(n int) {
		if n > max {
			max = n
		}
	})
	return max
}

// scanPlaceholders walks sql, calling fn for each $n outside quotes.
func scanPlaceholders(sql string, fn func(n int)) {
	inQuote := false
	for i := 0; i < len(sql); i++ {
		switch {
		case sql[i] == '\'':
			if inQuote && i+1 < len(sql) && sql[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
		case !inQuote && sql[i] == '$' && i+1 < len(sql) && sql[i+1] >= '1' && sql[i+1] <= '9':
			n := 0
			j := i + 1
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				n = n*10 + int(sql[j]-'0')
				j++
			}
			fn(n)
			i = j - 1
		}
	}
}

// substituteParams replaces $1..$n (outside quotes) with safely quoted
// text literals; null/missing parameters become NULL.
func substituteParams(sql string, params []string, nulls []bool) string {
	var out strings.Builder
	inQuote := false
	for i := 0; i < len(sql); i++ {
		ch := sql[i]
		if ch == '\'' {
			if inQuote && i+1 < len(sql) && sql[i+1] == '\'' {
				out.WriteString("''")
				i++
				continue
			}
			inQuote = !inQuote
			out.WriteByte(ch)
			continue
		}
		if !inQuote && ch == '$' && i+1 < len(sql) && sql[i+1] >= '1' && sql[i+1] <= '9' {
			n := 0
			j := i + 1
			for j < len(sql) && sql[j] >= '0' && sql[j] <= '9' {
				n = n*10 + int(sql[j]-'0')
				j++
			}
			if n-1 < len(params) && (n-1 >= len(nulls) || !nulls[n-1]) {
				out.WriteByte('\'')
				out.WriteString(strings.ReplaceAll(params[n-1], "'", "''"))
				out.WriteByte('\'')
			} else {
				out.WriteString("NULL")
			}
			i = j - 1
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

// inferColumns derives result column names from a SELECT list for
// Describe. Returns nil for non-SELECT or unparseable statements.
func inferColumns(sql string) []string {
	exprs := selectListExprs(sql)
	if exprs == nil {
		return nil
	}
	cols := make([]string, 0, len(exprs))
	for _, e := range exprs {
		cols = append(cols, columnName(strings.TrimSpace(e)))
	}
	return cols
}

// inferTypedColumns is inferColumns with type OIDs from ::casts in
// the SELECT list (text otherwise).
func inferTypedColumns(sql string) []colSpec {
	exprs := selectListExprs(sql)
	if exprs == nil {
		return nil
	}
	cols := make([]colSpec, 0, len(exprs))
	for _, e := range exprs {
		e = strings.TrimSpace(e)
		oid := uint32(oidText)
		if idx := strings.LastIndex(e, "::"); idx >= 0 {
			typeName := strings.Fields(e[idx+2:])
			if len(typeName) > 0 {
				if o, ok := typeOIDs[strings.ToLower(strings.Trim(typeName[0], `"`))]; ok {
					oid = o
				}
			}
		}
		cols = append(cols, colSpec{name: columnName(e), oid: oid})
	}
	return cols
}

// selectListExprs returns the top-level expressions of a SELECT list,
// or nil for non-SELECT statements.
func selectListExprs(sql string) []string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "SELECT") {
		return nil
	}
	rest := strings.TrimSpace(trimmed[len("SELECT"):])
	if strings.HasPrefix(strings.ToUpper(rest), "DISTINCT ") {
		rest = strings.TrimSpace(rest[len("DISTINCT "):])
	}
	// Cut at top-level FROM.
	depth := 0
	cut := len(rest)
	for i := 0; i+4 <= len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 && strings.EqualFold(rest[i:i+4], "FROM") &&
			(i == 0 || rest[i-1] == ' ' || rest[i-1] == '\t' || rest[i-1] == '\n') {
			cut = i
			break
		}
	}
	list := strings.TrimSpace(rest[:cut])
	if list == "" {
		return []string{"?column?"}
	}
	var exprs []string
	depth = 0
	start := 0
	inQuote := false
	for i := 0; i < len(list); i++ {
		switch list[i] {
		case '\'':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote {
				depth--
			}
		case ',':
			if !inQuote && depth == 0 {
				exprs = append(exprs, list[start:i])
				start = i + 1
			}
		}
	}
	exprs = append(exprs, list[start:])
	return exprs
}

func columnName(expr string) string {
	// Alias: "... AS name" or "... name" for simple expressions.
	fields := strings.Fields(expr)
	if len(fields) >= 3 && strings.EqualFold(fields[len(fields)-2], "AS") {
		return strings.Trim(fields[len(fields)-1], `"`)
	}
	if len(fields) == 2 && !strings.ContainsAny(fields[0], "('\"") &&
		!strings.Contains(fields[0], "::") {
		return strings.Trim(fields[1], `"`)
	}
	// Strip a trailing ::cast.
	if idx := strings.LastIndex(expr, "::"); idx >= 0 {
		expr = expr[:idx]
	}
	if idx := strings.LastIndex(expr, "."); idx >= 0 {
		expr = expr[idx+1:]
	}
	expr = strings.Trim(expr, `"`)
	if expr == "" || strings.ContainsAny(expr, " \t('\"$*+-/%") {
		return "?column?"
	}
	return expr
}

// runHandler executes one statement via the handler (or the built-in
// trivial responder) and returns columns, rows, command tag.
func runHandler(h kernel.Handler, sql string, args []string) ([]string, [][]string, string, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))
	var cols []string
	var rows [][]string
	if h != nil {
		rep, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "postgresql", Kind: kernel.KindRequestReply,
			Operation: "query.execute", Target: sql, Body: []byte(sql), Args: args,
		})
		if err != nil {
			return nil, nil, "", err
		}
		if rep != nil {
			cols = rep.Args
			if len(rep.Body) > 0 {
				for _, line := range strings.Split(strings.TrimRight(string(rep.Body), "\n"), "\n") {
					rows = append(rows, strings.Split(line, "\t"))
				}
			}
		}
	} else {
		upper := strings.ToUpper(trimmed)
		if strings.HasPrefix(upper, "SELECT") {
			expr := strings.TrimSpace(trimmed[len("SELECT"):])
			cols = []string{"?column?"}
			rows = [][]string{{strings.Trim(expr, "'")}}
		}
	}
	return cols, rows, commandTag(trimmed, len(rows)), nil
}

func commandTag(sql string, n int) string {
	fields := strings.Fields(sql)
	if len(fields) == 0 {
		return "OK"
	}
	verb := strings.ToUpper(fields[0])
	switch verb {
	case "BEGIN", "START":
		return "BEGIN"
	case "COMMIT", "END":
		return "COMMIT"
	case "ROLLBACK", "ABORT":
		return "ROLLBACK"
	case "SELECT":
		return fmt.Sprintf("SELECT %d", n)
	case "INSERT":
		return fmt.Sprintf("INSERT 0 %d", max(n, 1))
	case "UPDATE", "DELETE":
		return fmt.Sprintf("%s %d", verb, max(n, 1))
	default:
		return verb
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
