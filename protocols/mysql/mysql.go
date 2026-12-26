// Package mysql implements a MySQL wire-protocol subset server: handshake
// v10, verified mysql_native_password, caching_sha2_password (fast path
// plus clear-password and RSA full auth), and sha256_password (scrambled
// token, clear password over TLS, RSA full auth) authentication, TLS
// upgrade via SSL request when Options.TLSConfig is set, COM_QUERY text
// resultset, COM_PING, COM_QUIT, COM_INIT_DB, prepared statements
// (COM_STMT_PREPARE/EXECUTE/CLOSE/RESET/SEND_LONG_DATA, binary resultset
// rows, read-only cursors via CURSOR_TYPE_READ_ONLY + COM_STMT_FETCH),
// typed result columns, and >16MB packet splitting/reassembly
// (0xffffff continuation packets in both directions).
//
// When Options.Password is empty, any credentials are accepted (trusted
// networks only). When set, the password is verified against the
// advertised AuthPlugin (default mysql_native_password; also
// caching_sha2_password and sha256_password); an auth switch is issued
// if the client offers a different plugin. Full authentication accepts
// a clear password (only safe over TLS) or, when Options.RSAPrivateKey
// is set, the RSA exchange: the client requests the public key
// (0x02 caching_sha2 / 0x01 sha256), the server sends it PEM-encoded,
// and the client returns the password XOR scramble encrypted with
// RSA PKCS#1 v1.5.
//
// Handler convention (same as postgresql): query.execute, Reply.Args =
// column names (optionally "name:type" for typed columns, see
// features.go), Reply.Body = rows '\n'-separated, cells
// '\t'-separated. For prepared execution the handler receives SQL
// with ? placeholders replaced by safely quoted literals (numbers
// unquoted, NULL for null) in Target/Body and the raw parameter values
// in Interaction.Args.
//
// v0.4: CLIENT_DEPRECATE_EOF (advertised; OK packets replace EOF in
// resultsets when the client negotiates it), scrollable-cursor subset
// (see v4.go), and a binlog subset: COM_REGISTER_SLAVE and
// COM_BINLOG_DUMP[_GTID] streaming format-description/rotate/
// table-map/rows/query events from Options.Binlog, an in-memory event
// log that also records successful write statements.
//
// Honest limits: cursors are over materialized rows (FOR UPDATE is
// treated as read-only), no multi-resultsets, clear-password full
// auth is also accepted without TLS for compatibility (use TLS or
// RSA in production); see v4.go for binlog/scrollable limits.
package mysql

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol mysql {
  bearer tcp
  framing length_prefixed(u24le + u8 sequence)
  session { handshake -> auth -> command loop }
  map COM_QUERY -> query.execute
  map COM_STMT_EXECUTE -> query.execute(sql, params)
}`

const (
	clientLongPassword     = 0x00000001
	clientFoundRows        = 0x00000002
	clientLongFlag         = 0x00000004
	clientConnectWithDB    = 0x00000008
	clientProtocol41       = 0x00000200
	clientTransactions     = 0x00002000
	clientSecureConnection = 0x00008000
	clientPluginAuth       = 0x00080000
	clientConnectAttrs     = 0x00100000
	clientPluginAuthLenenc = 0x00200000
	clientSSL              = 0x00000800
	clientDeprecateEOF     = 0x01000000
)

const serverCapsBase = clientLongPassword | clientFoundRows | clientLongFlag |
	clientConnectWithDB | clientProtocol41 | clientTransactions |
	clientSecureConnection | clientPluginAuth | clientConnectAttrs |
	clientPluginAuthLenenc

// serverCaps is the base capability set (CLIENT_SSL added per-server
// when TLS is configured).
const serverCaps = serverCapsBase

const (
	comQuit            = 0x01
	comInitDB          = 0x02
	comQuery           = 0x03
	comPing            = 0x0e
	comStmtPrepare     = 0x16
	comStmtExecute     = 0x17
	comStmtSendLong    = 0x18
	comStmtClose       = 0x19
	comStmtReset       = 0x1a
	comStmtFetch       = 0x1c
	mysqlTypeVarString = 0xfd
)

// Options configures the server. Username/Password, when Password is set,
// are verified. AuthPlugin is "mysql_native_password" (default),
// "caching_sha2_password", or "sha256_password". TLSConfig enables the
// CLIENT_SSL upgrade. RSAPrivateKey enables RSA full authentication for
// caching_sha2_password/sha256_password.
type Options struct {
	ServerVersion string
	Username      string
	Password      string
	AuthPlugin    string
	TLSConfig     *tls.Config
	RSAPrivateKey *rsa.PrivateKey
	// Binlog, when set, enables COM_REGISTER_SLAVE/COM_BINLOG_DUMP
	// and records successful write statements as QUERY events.
	Binlog *BinlogLog
	// OnRegisterSlave, when set, is called for each
	// COM_REGISTER_SLAVE registration.
	OnRegisterSlave func(info SlaveInfo)
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.ServerVersion == "" {
		opts.ServerVersion = "8.0.0-sutra"
	}
	if opts.AuthPlugin == "" {
		opts.AuthPlugin = "mysql_native_password"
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
			go handle(c, h, opts)
		}
	}()
	return ln, nil
}

// --- packet framing: 3-byte LE length + 1-byte sequence ---

// maxPacketPayload is the largest payload of one physical packet;
// logical packets of this size or larger are split into continuation
// packets (a payload that is an exact multiple ends with an empty
// packet), per the MySQL protocol.
const maxPacketPayload = 0xffffff

func writePacket(c net.Conn, seq byte, payload []byte) error {
	_, err := writePacketSeq(c, seq, payload)
	return err
}

// writePacketSeq writes one logical packet, splitting payloads of
// 0xffffff bytes or more into continuation packets, and returns the
// next sequence number.
func writePacketSeq(c net.Conn, seq byte, payload []byte) (byte, error) {
	for {
		chunk := payload
		if len(chunk) > maxPacketPayload {
			chunk = chunk[:maxPacketPayload]
		}
		hdr := []byte{byte(len(chunk)), byte(len(chunk) >> 8), byte(len(chunk) >> 16), seq}
		if _, err := c.Write(hdr); err != nil {
			return seq, err
		}
		if _, err := c.Write(chunk); err != nil {
			return seq, err
		}
		seq++
		payload = payload[len(chunk):]
		if len(chunk) < maxPacketPayload {
			return seq, nil
		}
	}
}

// readPacket reads one logical packet, reassembling continuation
// packets. It returns the sequence number of the first physical
// packet. The reassembled payload is capped at 256MB.
func readPacket(c net.Conn) (byte, []byte, error) {
	var payload []byte
	var firstSeq byte
	for first := true; ; first = false {
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return 0, nil, err
		}
		if first {
			firstSeq = hdr[3]
		}
		length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		if len(payload)+length > 256<<20 {
			return 0, nil, fmt.Errorf("packet too large")
		}
		chunk := make([]byte, length)
		if _, err := io.ReadFull(c, chunk); err != nil {
			return 0, nil, err
		}
		payload = append(payload, chunk...)
		if length < maxPacketPayload {
			return firstSeq, payload, nil
		}
	}
}

// --- length-encoded integers/strings ---

func lenencInt(n uint64) []byte {
	switch {
	case n < 251:
		return []byte{byte(n)}
	case n < 1<<16:
		return []byte{0xfc, byte(n), byte(n >> 8)}
	case n < 1<<24:
		return []byte{0xfd, byte(n), byte(n >> 8), byte(n >> 16)}
	default:
		b := make([]byte, 9)
		b[0] = 0xfe
		binary.LittleEndian.PutUint64(b[1:], n)
		return b
	}
}

func lenencStr(s string) []byte {
	return append(lenencInt(uint64(len(s))), s...)
}

// readLenencInt decodes a length-encoded integer at *off.
func readLenencInt(b []byte, off *int) (uint64, bool, error) {
	if *off >= len(b) {
		return 0, false, io.ErrUnexpectedEOF
	}
	switch first := b[*off]; {
	case first < 0xfb:
		*off++
		return uint64(first), false, nil
	case first == 0xfb:
		*off++
		return 0, true, nil // NULL
	case first == 0xfc:
		if *off+3 > len(b) {
			return 0, false, io.ErrUnexpectedEOF
		}
		v := uint64(binary.LittleEndian.Uint16(b[*off+1:]))
		*off += 3
		return v, false, nil
	case first == 0xfd:
		if *off+4 > len(b) {
			return 0, false, io.ErrUnexpectedEOF
		}
		v := uint64(b[*off+1]) | uint64(b[*off+2])<<8 | uint64(b[*off+3])<<16
		*off += 4
		return v, false, nil
	case first == 0xfe:
		if *off+9 > len(b) {
			return 0, false, io.ErrUnexpectedEOF
		}
		v := binary.LittleEndian.Uint64(b[*off+1:])
		*off += 9
		return v, false, nil
	default:
		return 0, false, fmt.Errorf("invalid lenenc int 0x%02x", first)
	}
}

func readLenencStr(b []byte, off *int) (string, error) {
	n, isNull, err := readLenencInt(b, off)
	if err != nil {
		return "", err
	}
	if isNull {
		return "", nil
	}
	if *off+int(n) > len(b) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(b[*off : *off+int(n)])
	*off += int(n)
	return s, nil
}

func okPacket(affected, lastID uint64) []byte {
	b := []byte{0x00}
	b = append(b, lenencInt(affected)...)
	b = append(b, lenencInt(lastID)...)
	b = binary.LittleEndian.AppendUint16(b, 2) // SERVER_STATUS_AUTOCOMMIT
	b = binary.LittleEndian.AppendUint16(b, 0) // warnings
	return b
}

func eofPacket() []byte {
	b := []byte{0xfe}
	b = binary.LittleEndian.AppendUint16(b, 0) // warnings
	b = binary.LittleEndian.AppendUint16(b, 2) // status
	return b
}

func errPacket(code uint16, state, msg string) []byte {
	b := []byte{0xff}
	b = binary.LittleEndian.AppendUint16(b, code)
	b = append(b, '#')
	b = append(b, state...)
	b = append(b, msg...)
	return b
}

func accessDenied(user string) []byte {
	return errPacket(1045, "28000",
		fmt.Sprintf("Access denied for user '%s'@'%%' (using password: YES)", user))
}

// --- authentication ---

// nativeToken computes the expected mysql_native_password response:
// SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw))).
func nativeToken(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	stage1 := sha1.Sum([]byte(password))
	stage2 := sha1.Sum(stage1[:])
	h := sha1.New()
	h.Write(scramble)
	h.Write(stage2[:])
	scrambleHash := h.Sum(nil)
	token := make([]byte, sha1.Size)
	for i := range token {
		token[i] = stage1[i] ^ scrambleHash[i]
	}
	return token
}

// cachingSHA2Token computes the expected caching_sha2_password fast-path
// response: SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + scramble).
func cachingSHA2Token(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	stage1 := sha256.Sum256([]byte(password))
	stage2 := sha256.Sum256(stage1[:])
	h := sha256.New()
	h.Write(stage2[:])
	h.Write(scramble)
	scrambleHash := h.Sum(nil)
	token := make([]byte, sha256.Size)
	for i := range token {
		token[i] = stage1[i] ^ scrambleHash[i]
	}
	return token
}

// sha256PasswordToken computes the expected sha256_password response:
// SHA256(pw) XOR SHA256(scramble + SHA256(SHA256(pw))). Note the hash
// input order differs from caching_sha2_password (stage2 first there).
func sha256PasswordToken(password string, scramble []byte) []byte {
	if password == "" {
		return nil
	}
	stage1 := sha256.Sum256([]byte(password))
	stage2 := sha256.Sum256(stage1[:])
	h := sha256.New()
	h.Write(scramble)
	h.Write(stage2[:])
	scrambleHash := h.Sum(nil)
	token := make([]byte, sha256.Size)
	for i := range token {
		token[i] = stage1[i] ^ scrambleHash[i]
	}
	return token
}

type loginInfo struct {
	caps     uint32
	username string
	authResp []byte
	plugin   string
}

func parseLogin(payload []byte) (*loginInfo, error) {
	if len(payload) < 32 {
		return nil, io.ErrUnexpectedEOF
	}
	li := &loginInfo{caps: binary.LittleEndian.Uint32(payload[0:4])}
	off := 32 // caps(4) maxpacket(4) charset(1) reserved(23)
	end := off
	for end < len(payload) && payload[end] != 0 {
		end++
	}
	if end >= len(payload) {
		return nil, io.ErrUnexpectedEOF
	}
	li.username = string(payload[off:end])
	off = end + 1
	switch {
	case li.caps&clientPluginAuthLenenc != 0:
		s, err := readLenencStr(payload, &off)
		if err != nil {
			return nil, err
		}
		li.authResp = []byte(s)
	case li.caps&clientSecureConnection != 0:
		if off >= len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(payload[off])
		off++
		if off+n > len(payload) {
			return nil, io.ErrUnexpectedEOF
		}
		li.authResp = payload[off : off+n]
		off += n
	default:
		end = off
		for end < len(payload) && payload[end] != 0 {
			end++
		}
		li.authResp = payload[off:end]
		off = end
		if off < len(payload) {
			off++
		}
	}
	if li.caps&clientConnectWithDB != 0 {
		end = off
		for end < len(payload) && payload[end] != 0 {
			end++
		}
		off = end + 1
	}
	if li.caps&clientPluginAuth != 0 && off < len(payload) {
		end = off
		for end < len(payload) && payload[end] != 0 {
			end++
		}
		li.plugin = string(payload[off:end])
	}
	return li, nil
}

// authenticate verifies the login; seq is the next server sequence number.
// It writes AuthMoreData/AuthSwitch/ERR as needed but not the final OK.
// Returns (nextSeq, ok).
func authenticate(c net.Conn, li *loginInfo, scramble []byte, opts Options, seq byte, isTLS bool) (byte, bool) {
	if opts.Password == "" {
		return seq, true // trusted mode
	}
	if opts.Username != "" && li.username != opts.Username {
		writePacket(c, seq, accessDenied(li.username))
		return seq, false
	}
	plugin := li.plugin
	if plugin == "" {
		plugin = opts.AuthPlugin
	}
	authResp := li.authResp
	if plugin != opts.AuthPlugin {
		// Auth switch request: 0xfe + plugin name NUL + scramble NUL.
		p := []byte{0xfe}
		p = append(p, opts.AuthPlugin...)
		p = append(p, 0)
		p = append(p, scramble...)
		p = append(p, 0)
		if err := writePacket(c, seq, p); err != nil {
			return seq, false
		}
		seq++
		_, resp, err := readPacket(c)
		if err != nil {
			return seq, false
		}
		authResp = resp
		plugin = opts.AuthPlugin
		seq++
	}
	// rsaFullAuth runs the RSA public-key exchange: send the PEM
	// public key, read the encrypted password, verify it.
	rsaFullAuth := func(seq byte) (byte, bool) {
		if opts.RSAPrivateKey == nil {
			writePacket(c, seq, errPacket(1045, "28000",
				"RSA full authentication not configured on server; use TLS"))
			return seq, false
		}
		pemBytes, err := rsaPublicKeyPEM(opts.RSAPrivateKey)
		if err != nil {
			writePacket(c, seq, errPacket(1045, "28000", "RSA key error"))
			return seq, false
		}
		if err := writePacket(c, seq, pemBytes); err != nil {
			return seq, false
		}
		seq++
		_, encrypted, err := readPacket(c)
		if err != nil {
			return seq, false
		}
		seq++
		clear, err := rsaDecryptPassword(opts.RSAPrivateKey, scramble, encrypted)
		if err != nil ||
			subtle.ConstantTimeCompare([]byte(clear), []byte(opts.Password)) != 1 {
			writePacket(c, seq, accessDenied(li.username))
			return seq, false
		}
		return seq, true
	}
	switch plugin {
	case "mysql_native_password":
		want := nativeToken(opts.Password, scramble)
		if subtle.ConstantTimeCompare(authResp, want) != 1 {
			writePacket(c, seq, accessDenied(li.username))
			return seq, false
		}
		return seq, true
	case "sha256_password":
		// Response forms: 0x01 = request RSA public key; 32-byte
		// scrambled token SHA256(pw) XOR SHA256(scramble +
		// SHA256(SHA256(pw))); clear password NUL-terminated (sent
		// over TLS / secure connections).
		if len(authResp) == 1 && authResp[0] == 0x01 {
			return rsaFullAuth(seq)
		}
		want := sha256PasswordToken(opts.Password, scramble)
		if subtle.ConstantTimeCompare(authResp, want) == 1 {
			return seq, true
		}
		if isTLS {
			clear := strings.TrimRight(string(authResp), "\x00")
			if subtle.ConstantTimeCompare([]byte(clear), []byte(opts.Password)) == 1 {
				return seq, true
			}
		}
		writePacket(c, seq, accessDenied(li.username))
		return seq, false
	case "caching_sha2_password":
		want := cachingSHA2Token(opts.Password, scramble)
		if subtle.ConstantTimeCompare(authResp, want) == 1 {
			// AuthMoreData: fast_auth_success (3), then caller sends OK.
			writePacket(c, seq, []byte{0x01, 0x03})
			return seq + 1, true
		}
		// Full auth: AuthMoreData perform_full_authentication (4);
		// the client then sends a clear password (NUL-terminated,
		// only safe over TLS) or 0x02 requesting the RSA public key.
		writePacket(c, seq, []byte{0x01, 0x04})
		seq++
		_, resp, err := readPacket(c)
		if err != nil {
			return seq, false
		}
		seq++
		if len(resp) == 1 && resp[0] == 0x02 {
			return rsaFullAuth(seq)
		}
		clear := strings.TrimRight(string(resp), "\x00")
		if subtle.ConstantTimeCompare([]byte(clear), []byte(opts.Password)) != 1 {
			writePacket(c, seq, accessDenied(li.username))
			return seq, false
		}
		return seq, true
	default:
		writePacket(c, seq, errPacket(1251, "08004",
			fmt.Sprintf("Client does not support authentication protocol requested by server; consider upgrading MySQL client (%s)", plugin)))
		return seq, false
	}
}

type preparedStmt struct {
	sql        string
	numParams  int
	paramTypes []uint16 // remembered for new-params-bound-flag=0
	cursor     *stmtCursor
	longData   map[int][]byte
}

func handle(c net.Conn, h kernel.Handler, opts Options) {
	defer c.Close()
	caps := uint32(serverCapsBase) | clientDeprecateEOF
	if opts.TLSConfig != nil {
		caps |= clientSSL
	}
	// 20-byte scramble, printable, NUL-free.
	scramble := make([]byte, 20)
	if _, err := rand.Read(scramble); err != nil {
		return
	}
	for i := range scramble {
		scramble[i] = scramble[i]%94 + 33
	}
	var hs []byte
	hs = append(hs, 10) // protocol version
	hs = append(hs, opts.ServerVersion...)
	hs = append(hs, 0)
	hs = binary.LittleEndian.AppendUint32(hs, 1) // connection id
	hs = append(hs, scramble[:8]...)
	hs = append(hs, 0) // filler
	hs = binary.LittleEndian.AppendUint16(hs, uint16(caps&0xffff))
	hs = append(hs, 33)                          // charset utf8_general_ci
	hs = binary.LittleEndian.AppendUint16(hs, 2) // status autocommit
	hs = binary.LittleEndian.AppendUint16(hs, uint16(caps>>16))
	hs = append(hs, 21) // auth-plugin-data length
	hs = append(hs, make([]byte, 10)...)
	hs = append(hs, scramble[8:20]...)
	hs = append(hs, 0)
	hs = append(hs, opts.AuthPlugin...)
	hs = append(hs, 0)
	if err := writePacket(c, 0, hs); err != nil {
		return
	}
	_, login, err := readPacket(c)
	if err != nil || len(login) < 32 {
		return
	}
	seq := byte(2)
	isTLS := false
	// SSL request: exactly the 32-byte fixed part with CLIENT_SSL set.
	clientCaps := binary.LittleEndian.Uint32(login[0:4])
	if len(login) == 32 && clientCaps&clientSSL != 0 {
		if opts.TLSConfig == nil {
			writePacket(c, seq, errPacket(2026, "HY000", "SSL connection error: TLS not configured"))
			return
		}
		tlsConn := tls.Server(c, opts.TLSConfig)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		c = tlsConn
		isTLS = true
		defer c.Close()
		_, login, err = readPacket(c)
		if err != nil || len(login) < 32 {
			return
		}
		seq = 3
	}
	li, err := parseLogin(login)
	if err != nil {
		return
	}
	seq, ok := authenticate(c, li, scramble, opts, seq, isTLS)
	if !ok {
		return
	}
	if err := writePacket(c, seq, okPacket(0, 0)); err != nil {
		return
	}
	deprecateEOF := li.caps&clientDeprecateEOF != 0
	// Command phase: client seq 0, replies start at 1.
	stmts := map[uint32]*preparedStmt{}
	var nextStmtID uint32 = 1
	for {
		_, payload, err := readPacket(c)
		if err != nil || len(payload) == 0 {
			return
		}
		switch payload[0] {
		case comQuit:
			return
		case comPing, comInitDB:
			writePacket(c, 1, okPacket(0, 0))
		case comQuery:
			sql := string(payload[1:])
			if writeTextResult(c, h, sql, nil, deprecateEOF) &&
				opts.Binlog != nil && isWriteStatement(sql) {
				opts.Binlog.AppendQuery("", sql)
			}
		case comRegisterSlave:
			info, err := parseRegisterSlave(payload[1:])
			if err != nil {
				writePacket(c, 1, errPacket(1105, "HY000", err.Error()))
				continue
			}
			if opts.Binlog != nil {
				opts.Binlog.mu.Lock()
				opts.Binlog.slaves = append(opts.Binlog.slaves, info)
				opts.Binlog.mu.Unlock()
			}
			if opts.OnRegisterSlave != nil {
				opts.OnRegisterSlave(info)
			}
			writePacket(c, 1, okPacket(0, 0))
		case comBinlogDump:
			serveBinlogDump(c, opts, payload[1:], false)
			return
		case comBinlogDumpGTID:
			serveBinlogDump(c, opts, payload[1:], true)
			return
		case comStmtPrepare:
			sql := string(payload[1:])
			stmt := &preparedStmt{sql: sql, numParams: countPlaceholders(sql)}
			id := nextStmtID
			nextStmtID++
			stmts[id] = stmt
			seq := byte(1)
			// Prepared OK: status, stmt id, num columns (0: resultset
			// shape is sent at EXECUTE), num params, reserved, warnings.
			p := []byte{0x00}
			p = binary.LittleEndian.AppendUint32(p, id)
			p = binary.LittleEndian.AppendUint16(p, 0)
			p = binary.LittleEndian.AppendUint16(p, uint16(stmt.numParams))
			p = append(p, 0)
			p = binary.LittleEndian.AppendUint16(p, 0)
			writePacket(c, seq, p)
			seq++
			if stmt.numParams > 0 {
				for i := 0; i < stmt.numParams; i++ {
					writePacket(c, seq, columnDef("?"))
					seq++
				}
				writePacket(c, seq, terminatorPacket(deprecateEOF, statusAutocommit))
			}
		case comStmtExecute:
			executePrepared(c, h, opts, payload[1:], stmts, deprecateEOF)
		case comStmtClose:
			if len(payload) >= 5 {
				delete(stmts, binary.LittleEndian.Uint32(payload[1:5]))
			}
			// No response.
		case comStmtReset:
			if len(payload) >= 5 {
				if stmt, ok := stmts[binary.LittleEndian.Uint32(payload[1:5])]; ok {
					stmt.cursor = nil
					stmt.longData = nil
				}
			}
			writePacket(c, 1, okPacket(0, 0))
		case comStmtFetch:
			fetchCursor(c, payload[1:], stmts, deprecateEOF)
		case comStmtSendLong:
			// COM_STMT_SEND_LONG_DATA: stmt id, param id, data chunk.
			// Chunks accumulate and supply the parameter value at the
			// next EXECUTE (which then carries a zero-length value
			// for that parameter). No response.
			if len(payload) >= 7 {
				stmtID := binary.LittleEndian.Uint32(payload[1:5])
				paramID := int(binary.LittleEndian.Uint16(payload[5:7]))
				if stmt, ok := stmts[stmtID]; ok {
					if stmt.longData == nil {
						stmt.longData = map[int][]byte{}
					}
					stmt.longData[paramID] = append(stmt.longData[paramID], payload[7:]...)
				}
			}
		default:
			writePacket(c, 1, errPacket(1235, "42000",
				fmt.Sprintf("command 0x%02x not supported in subset", payload[0])))
		}
	}
}

func countPlaceholders(sql string) int {
	n := 0
	inQuote := byte(0)
	for i := 0; i < len(sql); i++ {
		switch {
		case inQuote != 0:
			if sql[i] == inQuote {
				inQuote = 0
			}
		case sql[i] == '\'' || sql[i] == '"':
			inQuote = sql[i]
		case sql[i] == '?':
			n++
		}
	}
	return n
}

// substitutePlaceholders replaces ? with quoted literals (numeric values
// unquoted, nulls as NULL).
func substitutePlaceholders(sql string, params []string, nulls []bool, numeric []bool) string {
	var out strings.Builder
	inQuote := byte(0)
	idx := 0
	for i := 0; i < len(sql); i++ {
		ch := sql[i]
		switch {
		case inQuote != 0:
			out.WriteByte(ch)
			if ch == inQuote {
				inQuote = 0
			}
		case ch == '\'' || ch == '"':
			inQuote = ch
			out.WriteByte(ch)
		case ch == '?' && idx < len(params):
			if nulls[idx] {
				out.WriteString("NULL")
			} else if numeric[idx] {
				out.WriteString(params[idx])
			} else {
				out.WriteByte('\'')
				out.WriteString(strings.ReplaceAll(params[idx], "'", "''"))
				out.WriteByte('\'')
			}
			idx++
		default:
			out.WriteByte(ch)
		}
	}
	return out.String()
}

// executePrepared handles COM_STMT_EXECUTE binary parameters and replies
// with a binary resultset (or OK). With a cursor flag
// (CURSOR_TYPE_READ_ONLY; FOR_UPDATE/SCROLLABLE are treated the same)
// it replies with column definitions plus an EOF carrying
// SERVER_STATUS_CURSOR_EXISTS and no rows; rows are then paged with
// COM_STMT_FETCH.
func executePrepared(c net.Conn, h kernel.Handler, opts Options, body []byte, stmts map[uint32]*preparedStmt, deprecateEOF bool) {
	if len(body) < 9 {
		writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_STMT_EXECUTE"))
		return
	}
	stmtID := binary.LittleEndian.Uint32(body[0:4])
	stmt, ok := stmts[stmtID]
	if !ok {
		writePacket(c, 1, errPacket(1243, "HY000",
			fmt.Sprintf("Unknown prepared statement handler (%d) given to COM_STMT_EXECUTE", stmtID)))
		return
	}
	flags := body[4]
	wantCursor := flags&(cursorTypeReadOnly|cursorTypeForUpdate|cursorTypeScroll) != 0
	scrollable := flags&cursorTypeScroll != 0
	off := 9 // stmt id(4) flags(1) iteration count(4)
	params := make([]string, stmt.numParams)
	nulls := make([]bool, stmt.numParams)
	numeric := make([]bool, stmt.numParams)
	if stmt.numParams > 0 {
		bitmapLen := (stmt.numParams + 7) / 8
		if off+bitmapLen+1 > len(body) {
			writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_STMT_EXECUTE null bitmap"))
			return
		}
		bitmap := body[off : off+bitmapLen]
		off += bitmapLen
		for i := 0; i < stmt.numParams; i++ {
			nulls[i] = bitmap[i/8]&(1<<uint(i%8)) != 0
		}
		newBound := body[off]
		off++
		types := make([]uint16, stmt.numParams)
		if newBound != 0 {
			if off+2*stmt.numParams > len(body) {
				writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_STMT_EXECUTE param types"))
				return
			}
			for i := range types {
				types[i] = binary.LittleEndian.Uint16(body[off:])
				off += 2
			}
			stmt.paramTypes = types
		} else if len(stmt.paramTypes) == stmt.numParams {
			copy(types, stmt.paramTypes)
		} else {
			for i := range types {
				types[i] = mysqlTypeVarString
			}
		}
		for i := 0; i < stmt.numParams; i++ {
			if nulls[i] {
				continue
			}
			if long, ok := stmt.longData[i]; ok {
				// Value supplied via COM_STMT_SEND_LONG_DATA; the
				// EXECUTE body carries no bytes for it in the
				// long-data convention used here (a zero-length
				// lenenc string is also accepted and skipped).
				params[i] = string(long)
				if off < len(body) && body[off] == 0 {
					off++
				}
				continue
			}
			val, isNum, err := decodeBinaryValue(body, &off, types[i])
			if err != nil {
				writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_STMT_EXECUTE value: "+err.Error()))
				return
			}
			params[i] = val
			numeric[i] = isNum
		}
	}
	stmt.longData = nil
	sql := substitutePlaceholders(stmt.sql, params, nulls, numeric)
	colNames, rows, err := runHandler(h, sql, params)
	if err != nil {
		writePacket(c, 1, errPacket(1105, "HY000", err.Error()))
		return
	}
	if len(colNames) == 0 {
		stmt.cursor = nil
		if opts.Binlog != nil && isWriteStatement(sql) {
			opts.Binlog.AppendQuery("", sql)
		}
		writePacket(c, 1, okPacket(1, 0))
		return
	}
	cols := parseTypedCols(colNames)
	// Pre-encode binary rows so a type error becomes an ERR packet
	// instead of a truncated resultset.
	encoded := make([][]byte, len(rows))
	for i, row := range rows {
		rb, err := encodeBinaryRow(cols, row)
		if err != nil {
			writePacket(c, 1, errPacket(1105, "HY000", err.Error()))
			return
		}
		encoded[i] = rb
	}
	seq := byte(1)
	seq, _ = writePacketSeq(c, seq, lenencInt(uint64(len(cols))))
	for _, col := range cols {
		seq, _ = writePacketSeq(c, seq, col.definition())
	}
	if wantCursor {
		stmt.cursor = &stmtCursor{cols: cols, rows: rows, scrollable: scrollable}
		// Terminator after definitions carries
		// SERVER_STATUS_CURSOR_EXISTS; rows follow via COM_STMT_FETCH.
		writeAfterColumnDefs(c, seq, deprecateEOF, statusAutocommit|statusCursorExists)
		return
	}
	stmt.cursor = nil
	seq = writeAfterColumnDefs(c, seq, deprecateEOF, statusAutocommit)
	for _, rb := range encoded {
		seq, _ = writePacketSeq(c, seq, rb)
	}
	writePacket(c, seq, terminatorPacket(deprecateEOF, statusAutocommit))
}

// fetchCursor handles COM_STMT_FETCH: stmt id + number of rows. It
// replies with binary rows followed by an EOF whose status carries
// SERVER_STATUS_CURSOR_EXISTS (more rows remain) or
// SERVER_STATUS_LAST_ROW_SENT (cursor exhausted and closed).
func fetchCursor(c net.Conn, body []byte, stmts map[uint32]*preparedStmt, deprecateEOF bool) {
	if len(body) < 8 {
		writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_STMT_FETCH"))
		return
	}
	stmtID := binary.LittleEndian.Uint32(body[0:4])
	numRows := int(binary.LittleEndian.Uint32(body[4:8]))
	stmt, ok := stmts[stmtID]
	if !ok {
		writePacket(c, 1, errPacket(1243, "HY000",
			fmt.Sprintf("Unknown prepared statement handler (%d) given to COM_STMT_FETCH", stmtID)))
		return
	}
	if stmt.cursor == nil {
		writePacket(c, 1, errPacket(1105, "HY000",
			"Statement does not have an open cursor"))
		return
	}
	cur := stmt.cursor
	if numRows == 0 {
		// Scrollable subset: fetch 0 rewinds a scrollable cursor.
		if !cur.scrollable {
			writePacket(c, 1, errPacket(1105, "HY000",
				"COM_STMT_FETCH with num_rows=0 requires a scrollable cursor"))
			return
		}
		cur.offset = 0
		writePacket(c, 1, terminatorPacket(deprecateEOF, statusAutocommit|statusCursorExists))
		return
	}
	end := cur.offset + numRows
	if end > len(cur.rows) {
		end = len(cur.rows)
	}
	seq := byte(1)
	for _, row := range cur.rows[cur.offset:end] {
		rb, err := encodeBinaryRow(cur.cols, row)
		if err != nil {
			writePacket(c, seq, errPacket(1105, "HY000", err.Error()))
			return
		}
		seq, _ = writePacketSeq(c, seq, rb)
	}
	cur.offset = end
	if cur.offset >= len(cur.rows) {
		if !cur.scrollable {
			stmt.cursor = nil
		}
		// A scrollable cursor is retained (rewind with fetch 0).
		writePacket(c, seq, terminatorPacket(deprecateEOF, statusAutocommit|statusLastRowSent))
		return
	}
	writePacket(c, seq, terminatorPacket(deprecateEOF, statusAutocommit|statusCursorExists))
}

// decodeBinaryValue decodes one binary-protocol parameter. Type is the
// low byte; the high byte 0x80 marks unsigned.
func decodeBinaryValue(b []byte, off *int, typ uint16) (string, bool, error) {
	unsigned := typ&0x8000 != 0
	need := func(n int) error {
		if *off+n > len(b) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	switch byte(typ) {
	case 0x06: // MYSQL_TYPE_NULL
		return "", false, nil
	case 0x01: // TINY
		if err := need(1); err != nil {
			return "", false, err
		}
		v := b[*off]
		*off++
		if unsigned {
			return strconv.FormatUint(uint64(v), 10), true, nil
		}
		return strconv.FormatInt(int64(int8(v)), 10), true, nil
	case 0x02, 0x0d: // SHORT, YEAR
		if err := need(2); err != nil {
			return "", false, err
		}
		v := binary.LittleEndian.Uint16(b[*off:])
		*off += 2
		if unsigned || byte(typ) == 0x0d {
			return strconv.FormatUint(uint64(v), 10), true, nil
		}
		return strconv.FormatInt(int64(int16(v)), 10), true, nil
	case 0x03, 0x09: // LONG, INT24
		if err := need(4); err != nil {
			return "", false, err
		}
		v := binary.LittleEndian.Uint32(b[*off:])
		*off += 4
		if unsigned {
			return strconv.FormatUint(uint64(v), 10), true, nil
		}
		return strconv.FormatInt(int64(int32(v)), 10), true, nil
	case 0x08: // LONGLONG
		if err := need(8); err != nil {
			return "", false, err
		}
		v := binary.LittleEndian.Uint64(b[*off:])
		*off += 8
		if unsigned {
			return strconv.FormatUint(v, 10), true, nil
		}
		return strconv.FormatInt(int64(v), 10), true, nil
	case 0x04: // FLOAT
		if err := need(4); err != nil {
			return "", false, err
		}
		v := math.Float32frombits(binary.LittleEndian.Uint32(b[*off:]))
		*off += 4
		return strconv.FormatFloat(float64(v), 'g', -1, 32), true, nil
	case 0x05: // DOUBLE
		if err := need(8); err != nil {
			return "", false, err
		}
		v := math.Float64frombits(binary.LittleEndian.Uint64(b[*off:]))
		*off += 8
		return strconv.FormatFloat(v, 'g', -1, 64), true, nil
	case 0x0a, 0x0b, 0x0c, 0x07: // DATE, TIME, DATETIME, TIMESTAMP
		if err := need(1); err != nil {
			return "", false, err
		}
		n := int(b[*off])
		*off++
		if err := need(n); err != nil {
			return "", false, err
		}
		parts := b[*off : *off+n]
		*off += n
		if n >= 4 {
			year := binary.LittleEndian.Uint16(parts)
			s := fmt.Sprintf("%04d-%02d-%02d", year, parts[2], parts[3])
			if n >= 7 {
				s += fmt.Sprintf(" %02d:%02d:%02d", parts[4], parts[5], parts[6])
			}
			return s, false, nil
		}
		return "0000-00-00", false, nil
	default: // VARCHAR, VAR_STRING, STRING, BLOB, DECIMAL, BIT, JSON, ...
		s, err := readLenencStr(b, off)
		return s, false, err
	}
}

func columnDef(col string) []byte {
	var def []byte
	def = append(def, lenencStr("def")...)            // catalog
	def = append(def, lenencStr("")...)               // schema
	def = append(def, lenencStr("")...)               // table
	def = append(def, lenencStr("")...)               // org_table
	def = append(def, lenencStr(col)...)              // name
	def = append(def, lenencStr(col)...)              // org_name
	def = append(def, lenencInt(0x0c)...)             // fixed-length fields length
	def = binary.LittleEndian.AppendUint16(def, 33)   // charset
	def = binary.LittleEndian.AppendUint32(def, 1024) // column length
	def = append(def, mysqlTypeVarString)
	def = binary.LittleEndian.AppendUint16(def, 0) // flags
	def = append(def, 0)                           // decimals
	def = binary.LittleEndian.AppendUint16(def, 0) // filler
	return def
}

func runHandler(h kernel.Handler, sql string, args []string) ([]string, [][]string, error) {
	var cols []string
	var rows [][]string
	if h != nil {
		rep, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "mysql", Kind: kernel.KindRequestReply,
			Operation: "query.execute", Target: sql, Body: []byte(sql), Args: args,
		})
		if err != nil {
			return nil, nil, err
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
		trimmed := strings.TrimSpace(sql)
		if strings.HasPrefix(strings.ToUpper(trimmed), "SELECT") {
			expr := strings.TrimSpace(trimmed[len("SELECT"):])
			cols = []string{expr}
			rows = [][]string{{strings.Trim(expr, "'")}}
		}
	}
	return cols, rows, nil
}

// writeTextResult answers COM_QUERY; it reports whether the
// statement succeeded (for the binlog write hook).
func writeTextResult(c net.Conn, h kernel.Handler, sql string, args []string, deprecateEOF bool) bool {
	colNames, rows, err := runHandler(h, sql, args)
	if err != nil {
		writePacket(c, 1, errPacket(1105, "HY000", err.Error()))
		return false
	}
	if len(colNames) == 0 {
		writePacket(c, 1, okPacket(1, 0))
		return true
	}
	cols := parseTypedCols(colNames)
	seq := byte(1)
	seq, _ = writePacketSeq(c, seq, lenencInt(uint64(len(cols))))
	for _, col := range cols {
		seq, _ = writePacketSeq(c, seq, col.definition())
	}
	seq = writeAfterColumnDefs(c, seq, deprecateEOF, statusAutocommit)
	for _, row := range rows {
		var rb []byte
		for i := range cols {
			if i < len(row) {
				rb = append(rb, lenencStr(row[i])...)
			} else {
				rb = append(rb, 0xfb) // NULL
			}
		}
		seq, _ = writePacketSeq(c, seq, rb)
	}
	writePacket(c, seq, terminatorPacket(deprecateEOF, statusAutocommit))
	return true
}
