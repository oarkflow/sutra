// Package cassandra implements a Cassandra native-protocol subset: frame
// codec (v4/v5 header), OPTIONS -> SUPPORTED, STARTUP -> READY or
// AUTHENTICATE (PasswordAuthenticator plain token) when credentials are
// configured, QUERY/PREPARE/EXECUTE with RESULT rows, paging
// (page size + paging state), BATCH (logged/unlogged/counter, plain and
// prepared statements with bound values), frame compression negotiated
// at STARTUP (COMPRESSION=lz4|snappy, own LZ4-block and Snappy-block
// codecs in compress.go), consistency enforcement hooks, role-based
// authorization subset, REGISTER tolerated, EVENT ignored.
//
// Handler convention: query.execute with Target/Body = CQL text and
// Args = bound values (EXECUTE/QUERY/BATCH values decoded as text, or
// int/bool when not printable UTF-8). Metadata carries "consistency"
// (e.g. "QUORUM") and, for BATCH statements, "batch_type"
// (logged/unlogged/counter), "batch_index", "batch_size". Reply.Args =
// column names, Reply.Body = rows '\n'-separated, cells
// '\t'-separated; empty Args means RESULT void. Result columns are
// typed varchar. Prepared ids are the MD5 of the query text; prepared
// metadata advertises one varchar variable per '?' marker.
//
// BATCH statements are validated (authorization + consistency) before
// any runs, then executed sequentially through the handler.
//
// v0.4: v5 segmented framing (segment header with CRC24, payload
// CRC32C, self-contained flag; auto-detected, plain v4/v5-layout
// clients still work), logged-batch batchlog subset (write before
// apply, remove after, replay hook — at-least-once, not true
// atomicity), and lightweight transactions (IF NOT EXISTS / IF
// EXISTS / IF condition with [applied] result, in-process
// serialization against an in-memory row store). See v4.go.
//
// Honest limits: no result metadata for prepared statements beyond
// variables, no keyspace/table tracking beyond the session's current
// keyspace (USE returns set_keyspace), authorization is a
// verb/keyspace subset (see Role), consistency strength ranking is an
// approximation (see consistencyStrength).
package cassandra

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol cassandra_cql {
  bearer tcp
  framing fixed_header { version: u8, flags, stream: i16be, opcode, length }
  multiplex streams
  map QUERY -> query.execute
  consistency: declared per request
}`

// Opcodes.
const (
	OpError         = 0x00
	OpStartup       = 0x01
	OpReady         = 0x02
	OpAuthenticate  = 0x03
	OpOptions       = 0x05
	OpSupported     = 0x06
	OpQuery         = 0x07
	OpResult        = 0x08
	OpPrepare       = 0x09
	OpExecute       = 0x0A
	OpRegister      = 0x0B
	OpEvent         = 0x0C
	OpBatch         = 0x0D
	OpAuthChallenge = 0x0E
	OpAuthResponse  = 0x0F
	OpAuthSuccess   = 0x10
)

// Frame is one native-protocol frame. Version is the protocol version
// (4 or 5); Response marks the direction bit (0x80).
type Frame struct {
	Version  int
	Response bool
	Flags    byte
	Stream   int16
	Opcode   byte
	Body     []byte
}

// EncodeFrame serializes a frame with the 9-byte v4/v5 header.
func EncodeFrame(f Frame) []byte {
	ver := byte(f.Version)
	if ver == 0 {
		ver = 4
	}
	if f.Response {
		ver |= 0x80
	}
	out := make([]byte, 9+len(f.Body))
	out[0] = ver
	out[1] = f.Flags
	binary.BigEndian.PutUint16(out[2:4], uint16(f.Stream))
	out[4] = f.Opcode
	binary.BigEndian.PutUint32(out[5:9], uint32(len(f.Body)))
	copy(out[9:], f.Body)
	return out
}

// DecodeFrame reads one frame from r.
func DecodeFrame(r io.Reader) (Frame, error) {
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > 256<<20 {
		return Frame{}, fmt.Errorf("frame too large: %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	return Frame{
		Version:  int(hdr[0] & 0x7f),
		Response: hdr[0]&0x80 != 0,
		Flags:    hdr[1],
		Stream:   int16(binary.BigEndian.Uint16(hdr[2:4])),
		Opcode:   hdr[4],
		Body:     body,
	}, nil
}

// --- CQL type helpers (string, long string, string map/multimap) ---

func writeString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

func writeLongString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func readString(b []byte, off *int) (string, error) {
	if *off+2 > len(b) {
		return "", io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(b[*off:]))
	*off += 2
	if *off+n > len(b) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(b[*off : *off+n])
	*off += n
	return s, nil
}

func readLongString(b []byte, off *int) (string, error) {
	if *off+4 > len(b) {
		return "", io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint32(b[*off:]))
	*off += 4
	if n < 0 || *off+n > len(b) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(b[*off : *off+n])
	*off += n
	return s, nil
}

// EncodeStringMap encodes a [string map].
func EncodeStringMap(m map[string]string) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b := binary.BigEndian.AppendUint16(nil, uint16(len(keys)))
	for _, k := range keys {
		b = writeString(b, k)
		b = writeString(b, m[k])
	}
	return b
}

// DecodeStringMap decodes a [string map].
func DecodeStringMap(b []byte) (map[string]string, error) {
	off := 0
	if len(b) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(b))
	off = 2
	m := make(map[string]string, n)
	for i := 0; i < n; i++ {
		k, err := readString(b, &off)
		if err != nil {
			return nil, err
		}
		v, err := readString(b, &off)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, nil
}

// EncodeStringMultimap encodes a [string multimap].
func EncodeStringMultimap(m map[string][]string) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b := binary.BigEndian.AppendUint16(nil, uint16(len(keys)))
	for _, k := range keys {
		b = writeString(b, k)
		b = binary.BigEndian.AppendUint16(b, uint16(len(m[k])))
		for _, v := range m[k] {
			b = writeString(b, v)
		}
	}
	return b
}

// Options configures the server. When Username/Password are set, Roles
// is non-empty, or RequireAuth is true, STARTUP is answered with
// AUTHENTICATE and a plain-token AUTH_RESPONSE (\0user\0password) is
// required before QUERY/PREPARE/EXECUTE/BATCH. The legacy
// Username/Password identity is a superuser (all permissions); Roles
// identities are checked per statement (see Role).
//
// ConsistencyCheck, when set, is called with the requested level and
// operation ("query"/"execute"/"batch") before execution; a non-nil
// error rejects the request with an Unavailable (0x1000) error.
// MinConsistency, when not ConsistencyAny, rejects weaker levels the
// same way.
type Options struct {
	CQLVersion       string
	Username         string
	Password         string
	RequireAuth      bool
	Roles            map[string]Role
	ConsistencyCheck func(level ConsistencyLevel, op string) error
	MinConsistency   ConsistencyLevel
	// BatchLog is the logged-batch batchlog; nil creates one per
	// server. Share one to inspect/replay entries.
	BatchLog *BatchLog
	// OnBatchReplay, when set, is called before each batchlog entry
	// is replayed (start-of-server replay); an error stops replay.
	OnBatchReplay func(entry BatchLogEntry) error
	// ReplayBatchLogOnStart replays leftover BatchLog entries
	// through the handler before accepting connections.
	ReplayBatchLogOnStart bool
}

func (o Options) authRequired() bool {
	return o.RequireAuth || o.Username != "" || o.Password != "" || len(o.Roles) > 0
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.CQLVersion == "" {
		opts.CQLVersion = "3.4.5"
	}
	state := &serverState{batchLog: opts.BatchLog, lwt: newLWTStore()}
	if state.batchLog == nil {
		state.batchLog = NewBatchLog()
	}
	if opts.ReplayBatchLogOnStart && opts.BatchLog != nil {
		if _, err := state.batchLog.Replay(h, opts.OnBatchReplay); err != nil {
			return nil, err
		}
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
			go handle(c, h, opts, state)
		}
	}()
	return ln, nil
}

func errorBody(code int32, msg string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(code))
	return writeString(b, msg)
}

// CQL error codes used by this subset.
const (
	errServer         = 0x0000
	errUnavailable    = 0x1000
	errProtocol       = 0x000A
	errBadCredentials = 0x0100
	errUnauthorized   = 0x2100
	errInvalid        = 0x2200
	errUnprepared     = 0x2500
	resultVoid        = 1
	resultRows        = 2
	resultSetKeyspace = 3
	resultPrepared    = 4
	typeVarchar       = 0x000D
	metaGlobalSpec    = 0x0001
	metaHasMorePages  = 0x0002
	flagCompression   = 0x01
	flagTracing       = 0x02
)

// queryParams is the parsed [query parameters] block shared by QUERY and
// EXECUTE.
type queryParams struct {
	consistency uint16
	values      []string
	pageSize    int
	pagingState []byte
}

func readShortBytes(b []byte, off *int) ([]byte, error) {
	if *off+2 > len(b) {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(binary.BigEndian.Uint16(b[*off:]))
	*off += 2
	if *off+n > len(b) {
		return nil, io.ErrUnexpectedEOF
	}
	v := b[*off : *off+n]
	*off += n
	return v, nil
}

func readBytes(b []byte, off *int) ([]byte, error) {
	if *off+4 > len(b) {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(int32(binary.BigEndian.Uint32(b[*off:])))
	*off += 4
	if n < 0 {
		return nil, nil // null / unset
	}
	if *off+n > len(b) {
		return nil, io.ErrUnexpectedEOF
	}
	v := b[*off : *off+n]
	*off += n
	return v, nil
}

// decodeBoundValue renders a bound [bytes] value for the handler: text
// when printable UTF-8, else int32/int64/bool by width.
func decodeBoundValue(v []byte) string {
	if v == nil {
		return ""
	}
	if utf8.Valid(v) {
		printable := true
		for _, r := range string(v) {
			if r < 0x20 && r != '\t' {
				printable = false
				break
			}
		}
		if printable {
			return string(v)
		}
	}
	switch len(v) {
	case 1:
		if v[0] != 0 {
			return "true"
		}
		return "false"
	case 4:
		return strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(v))), 10)
	case 8:
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(v)), 10)
	default:
		return string(v)
	}
}

// parseQueryParams parses consistency + flags + optional fields. Trailing
// bytes are tolerated.
func parseQueryParams(b []byte, off *int) (*queryParams, error) {
	qp := &queryParams{}
	if *off+3 > len(b) {
		return qp, nil // tolerate truncated/absent params
	}
	qp.consistency = binary.BigEndian.Uint16(b[*off:])
	*off += 2
	flags := b[*off]
	*off++
	if flags&0x01 != 0 { // values
		if *off+2 > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint16(b[*off:]))
		*off += 2
		named := flags&0x40 != 0
		for i := 0; i < n; i++ {
			if named {
				if _, err := readString(b, off); err != nil {
					return nil, err
				}
			}
			v, err := readBytes(b, off)
			if err != nil {
				return nil, err
			}
			qp.values = append(qp.values, decodeBoundValue(v))
		}
	}
	// skip_metadata (0x02) carries no bytes.
	if flags&0x04 != 0 { // page size
		if *off+4 > len(b) {
			return nil, io.ErrUnexpectedEOF
		}
		qp.pageSize = int(int32(binary.BigEndian.Uint32(b[*off:])))
		*off += 4
	}
	if flags&0x08 != 0 { // paging state
		v, err := readBytes(b, off)
		if err != nil {
			return nil, err
		}
		qp.pagingState = v
	}
	if flags&0x10 != 0 { // serial consistency
		*off += 2
	}
	if flags&0x20 != 0 { // default timestamp
		*off += 8
	}
	return qp, nil
}

// resultBody builds a RESULT body from the handler reply convention,
// applying paging when qp requests it. The paging state is the row
// offset as a 4-byte big-endian integer (opaque to clients).
func resultBody(cols []string, rows [][]string, qp *queryParams) []byte {
	if len(cols) == 0 {
		return binary.BigEndian.AppendUint32(nil, resultVoid)
	}
	offset := 0
	if qp != nil && len(qp.pagingState) == 4 {
		offset = int(binary.BigEndian.Uint32(qp.pagingState))
		if offset < 0 || offset > len(rows) {
			offset = len(rows)
		}
	}
	page := rows[offset:]
	hasMore := false
	if qp != nil && qp.pageSize > 0 && len(page) > qp.pageSize {
		page = page[:qp.pageSize]
		hasMore = true
	}
	b := binary.BigEndian.AppendUint32(nil, resultRows)
	metaFlags := uint32(metaGlobalSpec)
	if hasMore {
		metaFlags |= metaHasMorePages
	}
	b = binary.BigEndian.AppendUint32(b, metaFlags)
	b = binary.BigEndian.AppendUint32(b, uint32(len(cols)))
	if hasMore {
		state := make([]byte, 4)
		binary.BigEndian.PutUint32(state, uint32(offset+len(page)))
		b = binary.BigEndian.AppendUint32(b, 4)
		b = append(b, state...)
	}
	b = writeString(b, "") // keyspace (global spec)
	b = writeString(b, "") // table
	for _, col := range cols {
		b = writeString(b, col)
		b = binary.BigEndian.AppendUint16(b, typeVarchar)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(page)))
	for _, row := range page {
		for i := range cols {
			if i < len(row) {
				b = binary.BigEndian.AppendUint32(b, uint32(len(row[i])))
				b = append(b, row[i]...)
			} else {
				b = binary.BigEndian.AppendUint32(b, 0xffffffff) // null
			}
		}
	}
	return b
}

func runHandler(h kernel.Handler, query string, args []string) ([]string, [][]string, error) {
	return runHandlerMeta(h, query, args, nil)
}

func runHandlerMeta(h kernel.Handler, query string, args []string, meta map[string]string) ([]string, [][]string, error) {
	if h == nil {
		return nil, nil, nil
	}
	rep, err := h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "cassandra", Kind: kernel.KindRequestReply,
		Operation: "query.execute", Target: query, Body: []byte(query), Args: args,
		Metadata: meta,
	})
	if err != nil {
		return nil, nil, err
	}
	if rep == nil {
		return nil, nil, nil
	}
	var rows [][]string
	if len(rep.Body) > 0 {
		for _, line := range strings.Split(strings.TrimRight(string(rep.Body), "\n"), "\n") {
			rows = append(rows, strings.Split(line, "\t"))
		}
	}
	return rep.Args, rows, nil
}

// preparedBody builds RESULT prepared: id, variables metadata (one
// varchar per '?' marker), empty result metadata.
func preparedBody(id []byte, query string) []byte {
	nParams := strings.Count(query, "?")
	b := binary.BigEndian.AppendUint32(nil, resultPrepared)
	b = binary.BigEndian.AppendUint16(b, uint16(len(id)))
	b = append(b, id...)
	// Variables metadata: flags, columns, pk count, global spec, specs.
	b = binary.BigEndian.AppendUint32(b, metaGlobalSpec)
	b = binary.BigEndian.AppendUint32(b, uint32(nParams))
	b = binary.BigEndian.AppendUint32(b, 0) // pk count
	b = writeString(b, "")
	b = writeString(b, "")
	for i := 0; i < nParams; i++ {
		b = writeString(b, "?")
		b = binary.BigEndian.AppendUint16(b, typeVarchar)
	}
	// Result metadata: flags, columns (unknown until EXECUTE).
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, 0)
	return b
}

func handle(c net.Conn, h kernel.Handler, opts Options, state *serverState) {
	defer c.Close()
	sess := &session{
		authed:   !opts.authRequired(),
		prepared: map[string]string{},
	}
	br := bufio.NewReader(c)
	sess.segmented = detectSegmented(br)
	var segReader *SegmentedReader
	if sess.segmented {
		segReader = NewSegmentedReader(br)
	}
	for {
		var f Frame
		var err error
		if segReader != nil {
			f, err = segReader.Next()
		} else {
			f, err = DecodeFrame(br)
		}
		if err != nil {
			return
		}
		reply := Frame{Version: f.Version, Response: true, Stream: f.Stream}
		// Decompress the request body when the compression flag is
		// set; this requires STARTUP negotiation first.
		if f.Flags&flagCompression != 0 {
			body, err := decompressBody(sess.compression, f.Body)
			if err != nil {
				reply.Opcode = OpError
				reply.Body = errorBody(errProtocol, err.Error())
				if !writeReply(c, sess, f, reply) {
					return
				}
				continue
			}
			f.Body = body
		}
		if f.Version < 3 || f.Version > 5 {
			reply.Opcode = OpError
			reply.Body = errorBody(errProtocol, fmt.Sprintf("unsupported protocol version %d", f.Version))
			if !writeReply(c, sess, f, reply) {
				return
			}
			continue
		}
		switch f.Opcode {
		case OpOptions:
			reply.Opcode = OpSupported
			reply.Body = EncodeStringMultimap(map[string][]string{
				"CQL_VERSION":       {opts.CQLVersion},
				"COMPRESSION":       {"lz4", "snappy"},
				"PROTOCOL_VERSIONS": {"3/v3", "4/v4", "5/v5"},
			})
		case OpStartup:
			m, err := DecodeStringMap(f.Body)
			if err != nil {
				reply.Opcode = OpError
				reply.Body = errorBody(errProtocol, "malformed STARTUP")
				break
			}
			// Compression negotiation: the STARTUP reply itself is
			// sent uncompressed; later frames use the codec.
			negotiated := ""
			badCompression := false
			if comp, ok := m["COMPRESSION"]; ok && comp != "" {
				switch strings.ToLower(comp) {
				case "lz4", "snappy":
					negotiated = strings.ToLower(comp)
				default:
					badCompression = true
					reply.Opcode = OpError
					reply.Body = errorBody(errProtocol,
						fmt.Sprintf("unsupported COMPRESSION %q (supported: lz4, snappy)", comp))
				}
			}
			if badCompression {
				break
			}
			if opts.authRequired() && !sess.authed {
				reply.Opcode = OpAuthenticate
				reply.Body = writeString(nil, "org.apache.cassandra.auth.PasswordAuthenticator")
			} else {
				reply.Opcode = OpReady
			}
			// Write uncompressed, then enable the codec.
			if !writeFrame(c, sess, reply) {
				return
			}
			sess.compression = negotiated
			continue
		case OpAuthResponse:
			off := 0
			token, err := readBytes(f.Body, &off)
			if err != nil {
				reply.Opcode = OpError
				reply.Body = errorBody(errProtocol, "malformed AUTH_RESPONSE")
				break
			}
			// Plain token: \0user\0password
			parts := strings.Split(string(token), "\x00")
			user, pass := "", ""
			if len(parts) == 3 {
				user, pass = parts[1], parts[2]
			}
			switch {
			case len(parts) == 3 && opts.Username != "" &&
				user == opts.Username && pass == opts.Password:
				sess.authed, sess.username, sess.role = true, user, nil
				reply.Opcode = OpAuthSuccess
				reply.Body = binary.BigEndian.AppendUint32(nil, 0xffffffff) // null token
			case len(parts) == 3 && opts.Roles != nil && rolePasswordOK(opts.Roles, user, pass):
				role := opts.Roles[user]
				sess.authed, sess.username, sess.role = true, user, &role
				reply.Opcode = OpAuthSuccess
				reply.Body = binary.BigEndian.AppendUint32(nil, 0xffffffff)
			default:
				reply.Opcode = OpError
				reply.Body = errorBody(errBadCredentials,
					fmt.Sprintf("Provided username %s and/or password are incorrect", user))
			}
		case OpRegister:
			// Body is a [string list] of event types; tolerated.
			reply.Opcode = OpReady
		case OpEvent:
			continue // server-originated normally; ignore, no reply
		case OpQuery, OpPrepare, OpExecute, OpBatch:
			if !sess.authed {
				reply.Opcode = OpError
				reply.Body = errorBody(errUnauthorized, "authentication required")
				break
			}
			handleQuery(h, opts, state, sess, f, &reply)
		default:
			reply.Opcode = OpError
			reply.Body = errorBody(errProtocol, fmt.Sprintf("opcode 0x%02x not supported in subset", f.Opcode))
		}
		if !writeReply(c, sess, f, reply) {
			return
		}
	}
}

func rolePasswordOK(roles map[string]Role, user, pass string) bool {
	role, ok := roles[user]
	return ok && role.Password == pass
}

// writeFrame writes one frame, wrapped in v5 segments when the
// session negotiated segmented framing.
func writeFrame(c net.Conn, sess *session, f Frame) bool {
	enc := EncodeFrame(f)
	if sess != nil && sess.segmented {
		enc = EncodeSegments(enc)
	}
	_, err := c.Write(enc)
	return err == nil
}

// writeReply applies the tracing-id prefix and negotiated compression
// to a reply frame, then writes it.
func writeReply(c net.Conn, sess *session, req, reply Frame) bool {
	if req.Flags&flagTracing != 0 && reply.Opcode != OpError {
		reply.Flags |= flagTracing
		reply.Body = append(make([]byte, 16), reply.Body...)
	}
	if sess.compression != "" {
		reply.Flags |= flagCompression
		reply.Body = compressBody(sess.compression, reply.Body)
	}
	return writeFrame(c, sess, reply)
}

// execStatement runs one QUERY/EXECUTE statement, intercepting the
// LWT subset and maintaining the in-memory row store for plain
// parseable writes. A non-nil body overrides cols/rows (LWT result).
func execStatement(state *serverState, h kernel.Handler, query string, qp *queryParams, meta map[string]string) ([]string, [][]string, []byte, error) {
	parsed, inSubset := parseWrite(query, qp.values)
	if inSubset && parsed.cond != "" {
		// Lightweight transaction: check + apply serialized.
		state.lwt.mu.Lock()
		defer state.lwt.mu.Unlock()
		existing := state.lwt.row(parsed.table, parsed.key)
		applied := false
		switch parsed.cond {
		case "not_exists":
			applied = existing == nil
		case "exists":
			applied = existing != nil
		case "conds":
			applied = existing != nil
			for _, c := range parsed.conds {
				if !condHolds(existing, c) {
					applied = false
				}
			}
		}
		if !applied {
			return nil, nil, lwtResultBody(false, existing), nil
		}
		meta["lwt"] = "applied"
		if _, _, err := runHandlerMeta(h, query, qp.values, meta); err != nil {
			return nil, nil, nil, err
		}
		state.lwt.apply(parsed)
		return nil, nil, lwtResultBody(true, nil), nil
	}
	if inSubset && parsed.verb == "SELECT" && h == nil {
		state.lwt.mu.Lock()
		defer state.lwt.mu.Unlock()
		cols := parsed.cols
		if len(cols) == 1 && cols[0] == "*" {
			cols = nil
		}
		var rows [][]string
		if table, ok := state.lwt.tables[parsed.table]; ok {
			keys := make([]string, 0, len(table))
			for k := range table {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				row := table[k]
				match := true
				for _, w := range parsed.where {
					if !condHolds(row, w) {
						match = false
					}
				}
				if !match {
					continue
				}
				if cols == nil {
					cols = append([]string(nil), row.cols...)
				}
				cells := make([]string, len(cols))
				for i, col := range cols {
					cells[i] = row.vals[col]
				}
				rows = append(rows, cells)
			}
		}
		if cols == nil {
			cols = []string{}
		}
		return cols, rows, nil, nil
	}
	if inSubset && parsed.verb != "SELECT" {
		// Plain write: serialize handler + store maintenance so LWT
		// checks observe it atomically.
		state.lwt.mu.Lock()
		defer state.lwt.mu.Unlock()
		cols, rows, err := runHandlerMeta(h, query, qp.values, meta)
		if err != nil {
			return nil, nil, nil, err
		}
		state.lwt.apply(parsed)
		return cols, rows, nil, nil
	}
	cols, rows, err := runHandlerMeta(h, query, qp.values, meta)
	return cols, rows, nil, err
}

func handleQuery(h kernel.Handler, opts Options, state *serverState, sess *session, f Frame, reply *Frame) {
	fail := func(code int32, msg string) {
		reply.Opcode = OpError
		reply.Body = errorBody(code, msg)
	}
	switch f.Opcode {
	case OpPrepare:
		off := 0
		query, err := readLongString(f.Body, &off)
		if err != nil {
			fail(errProtocol, "malformed PREPARE")
			return
		}
		if body := sess.authorize(opts, query); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		sum := md5.Sum([]byte(query))
		id := sum[:]
		sess.prepared[string(id)] = query
		reply.Opcode = OpResult
		reply.Body = preparedBody(id, query)
	case OpExecute:
		off := 0
		id, err := readShortBytes(f.Body, &off)
		if err != nil {
			fail(errProtocol, "malformed EXECUTE")
			return
		}
		query, ok := sess.prepared[string(id)]
		if !ok {
			reply.Opcode = OpError
			body := errorBody(errUnprepared, "prepared query not found")
			body = binary.BigEndian.AppendUint16(body, uint16(len(id)))
			body = append(body, id...)
			reply.Body = body
			return
		}
		qp, err := parseQueryParams(f.Body, &off)
		if err != nil {
			fail(errProtocol, "malformed EXECUTE parameters")
			return
		}
		if body := sess.authorize(opts, query); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		if body := sess.checkConsistency(opts, ConsistencyLevel(qp.consistency), "execute"); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		meta := map[string]string{"consistency": ConsistencyLevel(qp.consistency).String()}
		cols, rows, body, err := execStatement(state, h, query, qp, meta)
		if err != nil {
			fail(errServer, err.Error())
			return
		}
		reply.Opcode = OpResult
		if body != nil {
			reply.Body = body
		} else {
			reply.Body = resultBody(cols, rows, qp)
		}
	case OpQuery:
		off := 0
		query, err := readLongString(f.Body, &off)
		if err != nil {
			fail(errProtocol, "malformed QUERY")
			return
		}
		qp, err := parseQueryParams(f.Body, &off)
		if err != nil {
			fail(errProtocol, "malformed QUERY parameters")
			return
		}
		if body := sess.authorize(opts, query); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		if body := sess.checkConsistency(opts, ConsistencyLevel(qp.consistency), "query"); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		if fields := strings.Fields(query); len(fields) == 2 &&
			strings.EqualFold(fields[0], "USE") {
			ks := strings.Trim(fields[1], ";\"")
			sess.currentKS = ks
			reply.Opcode = OpResult
			body := binary.BigEndian.AppendUint32(nil, resultSetKeyspace)
			reply.Body = writeString(body, ks)
			return
		}
		meta := map[string]string{"consistency": ConsistencyLevel(qp.consistency).String()}
		cols, rows, body, err := execStatement(state, h, query, qp, meta)
		if err != nil {
			fail(errServer, err.Error())
			return
		}
		reply.Opcode = OpResult
		if body != nil {
			reply.Body = body
		} else {
			reply.Body = resultBody(cols, rows, qp)
		}
	case OpBatch:
		batchType, stmts, consistency, err := parseBatch(f.Body, sess.prepared)
		if err != nil {
			if unprep, ok := err.(errUnpreparedID); ok {
				reply.Opcode = OpError
				body := errorBody(errUnprepared, "prepared query not found")
				body = binary.BigEndian.AppendUint16(body, uint16(len(unprep.id)))
				body = append(body, unprep.id...)
				reply.Body = body
				return
			}
			fail(errProtocol, "malformed BATCH: "+err.Error())
			return
		}
		// Validate everything before executing anything.
		if body := sess.checkConsistency(opts, consistency, "batch"); body != nil {
			reply.Opcode = OpError
			reply.Body = body
			return
		}
		for _, st := range stmts {
			if body := sess.authorize(opts, st.query); body != nil {
				reply.Opcode = OpError
				reply.Body = body
				return
			}
		}
		// Logged batches go through the batchlog: write before
		// applying, remove after. On failure the entry stays for
		// replay (at-least-once; see v4.go).
		var logEntry *BatchLogEntry
		if batchType == "logged" {
			entry := BatchLogEntry{Type: batchType, Consistency: consistency.String()}
			for _, st := range stmts {
				entry.Statements = append(entry.Statements,
					BatchStatement{Query: st.query, Values: st.values})
			}
			written := state.batchLog.write(entry)
			logEntry = &written
		}
		for i, st := range stmts {
			meta := map[string]string{
				"consistency": consistency.String(),
				"batch_type":  batchType,
				"batch_index": strconv.Itoa(i),
				"batch_size":  strconv.Itoa(len(stmts)),
			}
			if logEntry != nil {
				meta["batchlog_id"] = logEntry.ID
			}
			if _, _, err := runHandlerMeta(h, st.query, st.values, meta); err != nil {
				// Earlier statements are already applied; the
				// batchlog entry (logged batches) remains for replay.
				fail(errServer, err.Error())
				return
			}
			if parsed, ok := parseWrite(st.query, st.values); ok && parsed.cond == "" {
				state.lwt.mu.Lock()
				state.lwt.apply(parsed)
				state.lwt.mu.Unlock()
			}
		}
		if logEntry != nil {
			state.batchLog.remove(logEntry.ID)
		}
		reply.Opcode = OpResult
		reply.Body = binary.BigEndian.AppendUint32(nil, resultVoid)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
