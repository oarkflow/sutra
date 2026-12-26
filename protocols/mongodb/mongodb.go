// Package mongodb implements a MongoDB wire subset: BSON codec (string,
// int32/64, double, bool, embedded document, array, null, binary, ObjectId,
// UTC datetime, timestamp, regex, decimal128) and an OP_MSG server with
// in-memory CRUD (insert/find/update/delete/count/createIndexes),
// aggregation pipeline subset, multi-batch cursors (batchSize/getMore/
// killCursors), SCRAM-SHA-256 authentication (Options.Users),
// hello/isMaster (incl. saslSupportedMechs and speculativeAuthenticate),
// endSessions, OP_MSG CRC32C checksum validation, and session fields
// (lsid/txnNumber tolerated, $clusterTime echoed).
//
// Handler convention: when a handler is set the command is forwarded as
// query.command (Target/Args = command name, Body = BSON command
// document, Metadata["db"] = $db); a BSON document in Reply.Body is the
// response. If the handler returns no body, the internal in-memory store
// answers. With no handler the internal store answers everything.
//
// When Options.Users is non-empty, every command except
// hello/isMaster, saslStart/saslContinue, and logout requires an
// authenticated connection (SCRAM-SHA-256); others get code 13
// (Unauthorized). Find supports filter/sort/projection/skip/limit/
// batchSize/singleBatch; aggregate supports $match/$group/$sort/
// $project/$addFields/$unset/$limit/$skip/$count/$unwind (see
// aggregate.go). Cursors live in the server-wide store: getMore with
// an unknown id is CursorNotFound (43), killCursors reports
// killed/notFound lists.
//
// v0.4: $lookup/$facet, TLS via Options.TLSConfig (whole-connection
// TLS; no SCRAM channel binding), change streams subset ($changeStream
// with resume tokens over the in-memory oplog), and transactions
// subset (sessions with start/commit/abort; abort rolls back
// in-memory writes). See v4.go for their honest limits.
//
// Honest limits: pipeline stages beyond the subset above, filters
// support equality/regex plus
// $gt/$gte/$lt/$lte/$ne/$in/$nin/$exists/$regex/$and/$or/$nor, updates
// support $set/$inc/$unset and replacement, no code/dbPointer BSON
// types, passwords are held in plaintext in Options.Users.
package mongodb

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net"
	"sort"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol mongodb {
  bearer tcp
  framing length_prefixed(i32le) { request_id, response_to, opcode }
  codec bson
  map OP_MSG -> query.command(database, command_document)
}`

// Field is one ordered BSON element. Doc preserves field order.
type Field struct {
	Key   string
	Value any
}

// Doc is an ordered BSON document.
type Doc []Field

// ObjectID is a BSON ObjectId (12 bytes).
type ObjectID [12]byte

// Timestamp is a BSON internal timestamp (increment<<32 | seconds).
type Timestamp uint64

// Get returns the value for key, or nil.
func (d Doc) Get(key string) any {
	for _, f := range d {
		if f.Key == key {
			return f.Value
		}
	}
	return nil
}

// EncodeDocument encodes a Doc (or map[string]any, keys sorted) to BSON.
func EncodeDocument(v any) ([]byte, error) {
	doc, err := toDoc(v)
	if err != nil {
		return nil, err
	}
	return encodeDoc(doc)
}

func toDoc(v any) (Doc, error) {
	switch t := v.(type) {
	case Doc:
		return t, nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		doc := make(Doc, 0, len(keys))
		for _, k := range keys {
			doc = append(doc, Field{k, t[k]})
		}
		return doc, nil
	default:
		return nil, fmt.Errorf("cannot encode %T as document", v)
	}
}

func encodeDoc(doc Doc) ([]byte, error) {
	var body []byte
	for _, f := range doc {
		elem, err := encodeElement(f.Key, f.Value)
		if err != nil {
			return nil, err
		}
		body = append(body, elem...)
	}
	out := make([]byte, 4+len(body)+1)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
	copy(out[4:], body)
	out[len(out)-1] = 0
	return out, nil
}

func cstring(s string) []byte { return append([]byte(s), 0) }

func encodeElement(key string, v any) ([]byte, error) {
	switch t := v.(type) {
	case float64:
		b := []byte{0x01}
		b = append(b, cstring(key)...)
		return binary.LittleEndian.AppendUint64(b, math.Float64bits(t)), nil
	case string:
		b := []byte{0x02}
		b = append(b, cstring(key)...)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(t)+1))
		b = append(b, t...)
		return append(b, 0), nil
	case Doc, map[string]any:
		sub, err := EncodeDocument(t)
		if err != nil {
			return nil, err
		}
		b := []byte{0x03}
		b = append(b, cstring(key)...)
		return append(b, sub...), nil
	case []any:
		arr := make(Doc, len(t))
		for i, e := range t {
			arr[i] = Field{fmt.Sprint(i), e}
		}
		sub, err := encodeDoc(arr)
		if err != nil {
			return nil, err
		}
		b := []byte{0x04}
		b = append(b, cstring(key)...)
		return append(b, sub...), nil
	case []byte:
		b := []byte{0x05}
		b = append(b, cstring(key)...)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(t)))
		b = append(b, 0x00) // generic binary subtype
		return append(b, t...), nil
	case ObjectID:
		b := []byte{0x07}
		b = append(b, cstring(key)...)
		return append(b, t[:]...), nil
	case bool:
		b := []byte{0x08}
		b = append(b, cstring(key)...)
		if t {
			return append(b, 1), nil
		}
		return append(b, 0), nil
	case time.Time:
		b := []byte{0x09}
		b = append(b, cstring(key)...)
		return binary.LittleEndian.AppendUint64(b, uint64(t.UnixMilli())), nil
	case nil:
		return append([]byte{0x0A}, cstring(key)...), nil
	case int32:
		b := []byte{0x10}
		b = append(b, cstring(key)...)
		return binary.LittleEndian.AppendUint32(b, uint32(t)), nil
	case int:
		// Prefer int32 when it fits (matches common drivers' defaults loosely).
		if t >= math.MinInt32 && t <= math.MaxInt32 {
			return encodeElement(key, int32(t))
		}
		return encodeElement(key, int64(t))
	case Regex:
		b := []byte{0x0B}
		b = append(b, cstring(key)...)
		b = append(b, cstring(t.Pattern)...)
		b = append(b, cstring(sortedRegexOptions(t.Options))...)
		return b, nil
	case Decimal128:
		b := []byte{0x13}
		b = append(b, cstring(key)...)
		b = binary.LittleEndian.AppendUint64(b, t.Lo)
		return binary.LittleEndian.AppendUint64(b, t.Hi), nil
	case Timestamp:
		b := []byte{0x11}
		b = append(b, cstring(key)...)
		return binary.LittleEndian.AppendUint64(b, uint64(t)), nil
	case int64:
		b := []byte{0x12}
		b = append(b, cstring(key)...)
		return binary.LittleEndian.AppendUint64(b, uint64(t)), nil
	default:
		return nil, fmt.Errorf("unsupported BSON type %T for key %q", v, key)
	}
}

// DecodeDocument decodes one BSON document; trailing bytes are an error.
func DecodeDocument(b []byte) (Doc, error) {
	doc, n, err := decodeDoc(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, fmt.Errorf("trailing bytes after document")
	}
	return doc, nil
}

func decodeDoc(b []byte) (Doc, int, error) {
	if len(b) < 5 {
		return nil, 0, fmt.Errorf("document too short")
	}
	length := int(binary.LittleEndian.Uint32(b[0:4]))
	if length < 5 || length > len(b) {
		return nil, 0, fmt.Errorf("invalid document length %d", length)
	}
	if b[length-1] != 0 {
		return nil, 0, fmt.Errorf("document not null terminated")
	}
	var doc Doc
	off := 4
	for off < length-1 {
		typ := b[off]
		off++
		end := off
		for end < length && b[end] != 0 {
			end++
		}
		if end >= length {
			return nil, 0, fmt.Errorf("unterminated key")
		}
		key := string(b[off:end])
		off = end + 1
		val, n, err := decodeValue(typ, b[off:length-1])
		if err != nil {
			return nil, 0, fmt.Errorf("key %q: %w", key, err)
		}
		off += n
		doc = append(doc, Field{key, val})
	}
	if off != length-1 {
		return nil, 0, fmt.Errorf("document length mismatch")
	}
	return doc, length, nil
}

func decodeValue(typ byte, b []byte) (any, int, error) {
	switch typ {
	case 0x01: // double
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return math.Float64frombits(binary.LittleEndian.Uint64(b)), 8, nil
	case 0x02: // string
		if len(b) < 4 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n < 1 || 4+n > len(b) {
			return nil, 0, fmt.Errorf("invalid string length")
		}
		return string(b[4 : 4+n-1]), 4 + n, nil
	case 0x03: // embedded document
		return decodeDoc(b)
	case 0x04: // array
		doc, n, err := decodeDoc(b)
		if err != nil {
			return nil, 0, err
		}
		arr := make([]any, len(doc))
		for i, f := range doc {
			arr[i] = f.Value
		}
		return arr, n, nil
	case 0x05: // binary
		if len(b) < 5 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		n := int(binary.LittleEndian.Uint32(b))
		if n < 0 || 5+n > len(b) {
			return nil, 0, fmt.Errorf("invalid binary length")
		}
		return append([]byte(nil), b[5:5+n]...), 5 + n, nil
	case 0x07: // ObjectId
		if len(b) < 12 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		var id ObjectID
		copy(id[:], b[:12])
		return id, 12, nil
	case 0x08: // bool
		if len(b) < 1 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return b[0] != 0, 1, nil
	case 0x09: // UTC datetime
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return time.UnixMilli(int64(binary.LittleEndian.Uint64(b))).UTC(), 8, nil
	case 0x0A: // null
		return nil, 0, nil
	case 0x0B: // regex: pattern cstring + options cstring
		end := 0
		for end < len(b) && b[end] != 0 {
			end++
		}
		if end >= len(b) {
			return nil, 0, fmt.Errorf("unterminated regex pattern")
		}
		pattern := string(b[:end])
		rest := b[end+1:]
		end2 := 0
		for end2 < len(rest) && rest[end2] != 0 {
			end2++
		}
		if end2 >= len(rest) {
			return nil, 0, fmt.Errorf("unterminated regex options")
		}
		return Regex{Pattern: pattern, Options: string(rest[:end2])}, end + 1 + end2 + 1, nil
	case 0x13: // decimal128: low half then high half, little-endian
		if len(b) < 16 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return Decimal128{
			Lo: binary.LittleEndian.Uint64(b[0:8]),
			Hi: binary.LittleEndian.Uint64(b[8:16]),
		}, 16, nil
	case 0x10: // int32
		if len(b) < 4 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return int32(binary.LittleEndian.Uint32(b)), 4, nil
	case 0x11: // timestamp
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return Timestamp(binary.LittleEndian.Uint64(b)), 8, nil
	case 0x12: // int64
		if len(b) < 8 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		return int64(binary.LittleEndian.Uint64(b)), 8, nil
	default:
		return nil, 0, fmt.Errorf("unsupported BSON type 0x%02x", typ)
	}
}

// --- OP_MSG server ---

const (
	opReply = 1
	opMsg   = 2013

	flagChecksumPresent = 1 << 0
	flagMoreToCome      = 1 << 1
)

// Options configures the server. Users, when non-empty, requires
// SCRAM-SHA-256 authentication (username -> plaintext password)
// before any command other than hello/sasl/logout.
type Options struct {
	MaxMessage int
	Users      map[string]string
	// TLSConfig, when set, wraps the listener in TLS (clients must
	// connect with tls=true). SCRAM channel binding is not offered.
	TLSConfig *tls.Config
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.MaxMessage <= 0 {
		opts.MaxMessage = 48 << 20
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if opts.TLSConfig != nil {
		ln = tls.NewListener(ln, opts.TLSConfig)
	}
	st := newStore()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c, h, opts, st)
		}
	}()
	return ln, nil
}

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

func handle(c net.Conn, h kernel.Handler, opts Options, st *store) {
	defer c.Close()
	state := &connState{}
	var nextID int32 = 1
	hdr := make([]byte, 16)
	for {
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		length := int(binary.LittleEndian.Uint32(hdr[0:4]))
		requestID := int32(binary.LittleEndian.Uint32(hdr[4:8]))
		opcode := int32(binary.LittleEndian.Uint32(hdr[12:16]))
		if length < 16 || length > opts.MaxMessage {
			return
		}
		body := make([]byte, length-16)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		if opcode != opMsg {
			// Unsupported opcode: close (legacy OP_QUERY not in subset).
			return
		}
		var reply Doc
		moreToCome := false
		if len(body) >= 4 {
			flags := binary.LittleEndian.Uint32(body[0:4])
			moreToCome = flags&flagMoreToCome != 0
			if flags&flagChecksumPresent != 0 {
				if len(body) < 9 {
					reply = errDoc("malformed OP_MSG checksum", 2)
				} else {
					want := binary.LittleEndian.Uint32(body[len(body)-4:])
					full := append(append([]byte(nil), hdr...), body[:len(body)-4]...)
					if crc32.Checksum(full, crc32cTable) != want {
						reply = errDoc("OP_MSG checksum mismatch", 2)
					} else {
						body = body[:len(body)-4]
					}
				}
			}
		}
		if reply == nil {
			reply = processMsg(body, h, opts, st, state)
		}
		if moreToCome {
			continue // client does not expect a response
		}
		enc, err := EncodeDocument(reply)
		if err != nil {
			return
		}
		// OP_MSG reply: flagBits(4) + section kind 0 + document.
		payload := make([]byte, 4+1+len(enc))
		payload[4] = 0
		copy(payload[5:], enc)
		msg := make([]byte, 16+len(payload))
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
		binary.LittleEndian.PutUint32(msg[4:8], uint32(nextID))
		nextID++
		binary.LittleEndian.PutUint32(msg[8:12], uint32(requestID))
		binary.LittleEndian.PutUint32(msg[12:16], opMsg)
		copy(msg[16:], payload)
		if _, err := c.Write(msg); err != nil {
			return
		}
	}
}

func errDoc(msg string, code int32) Doc {
	return Doc{{"ok", float64(0)}, {"errmsg", msg}, {"code", code}}
}

func processMsg(body []byte, h kernel.Handler, opts Options, st *store, state *connState) Doc {
	// body: flagBits u32, then sections: kind byte + payload.
	if len(body) < 5 {
		return errDoc("malformed OP_MSG", 2)
	}
	off := 4
	var cmd Doc
	sequences := map[string][]any{}
	for off < len(body) {
		kind := body[off]
		off++
		switch kind {
		case 0:
			doc, n, err := decodeDoc(body[off:])
			if err != nil {
				return errDoc(err.Error(), 2)
			}
			cmd = doc
			off += n
		case 1:
			// Document sequence: size i32 + identifier cstring + docs.
			if off+4 > len(body) {
				return errDoc("malformed section", 2)
			}
			size := int(binary.LittleEndian.Uint32(body[off:]))
			if size < 4 || off+size > len(body) {
				return errDoc("malformed section size", 2)
			}
			sec := body[off : off+size]
			off += size
			// identifier cstring after the size field
			end := 4
			for end < len(sec) && sec[end] != 0 {
				end++
			}
			if end >= len(sec) {
				return errDoc("malformed section identifier", 2)
			}
			ident := string(sec[4:end])
			rest := sec[end+1:]
			for len(rest) > 0 {
				doc, n, err := decodeDoc(rest)
				if err != nil {
					return errDoc(err.Error(), 2)
				}
				sequences[ident] = append(sequences[ident], doc)
				rest = rest[n:]
			}
		default:
			return errDoc(fmt.Sprintf("unknown section kind %d", kind), 2)
		}
	}
	// Merge document sequences (e.g. insert documents) into the command.
	for ident, docs := range sequences {
		if cmd.Get(ident) == nil {
			cmd = append(cmd, Field{ident, docs})
		}
	}
	reply := dispatch(cmd, h, opts, st, state)
	// Echo $clusterTime when the client sent one (sessions tolerated:
	// lsid/txnNumber are accepted and ignored).
	if ct := cmd.Get("$clusterTime"); ct != nil && reply.Get("$clusterTime") == nil {
		reply = append(reply, Field{"$clusterTime", ct})
	}
	return reply
}

func dispatch(cmd Doc, h kernel.Handler, opts Options, st *store, state *connState) Doc {
	name := ""
	if len(cmd) > 0 {
		name = cmd[0].Key
	}
	db, _ := cmd.Get("$db").(string)
	// Authentication commands are always handled internally.
	switch name {
	case "saslStart":
		return saslStart(cmd, db, opts, state)
	case "saslContinue":
		return saslContinue(cmd, opts, state)
	case "logout":
		state.user, state.db, state.scram = "", "", nil
		return Doc{{"ok", float64(1)}}
	}
	isHello := name == "hello" || name == "isMaster" || name == "ismaster"
	// When users are configured, only hello (and the SASL commands
	// above) may run unauthenticated.
	if len(opts.Users) > 0 && state.user == "" && !isHello {
		return Doc{
			{"ok", float64(0)},
			{"errmsg", fmt.Sprintf("command %s requires authentication", name)},
			{"code", int32(13)},
			{"codeName", "Unauthorized"},
		}
	}
	if isHello && (len(opts.Users) > 0 || cmd.Get("speculativeAuthenticate") != nil ||
		cmd.Get("saslSupportedMechs") != nil) {
		return helloReply(cmd, db, opts, state)
	}
	if name == "connectionStatus" {
		var users []any
		if state.user != "" {
			users = append(users, Doc{{"user", state.user}, {"db", state.db}})
		}
		if users == nil {
			users = []any{}
		}
		return Doc{
			{"authInfo", Doc{{"authenticatedUsers", users}, {"authenticatedUserRoles", []any{}}}},
			{"ok", float64(1)},
		}
	}
	if h != nil {
		body, _ := EncodeDocument(cmd)
		rep, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "mongodb", Kind: kernel.KindRequestReply,
			Operation: "query.command", Target: name, Args: []string{name},
			Body: body, Metadata: map[string]string{"db": db},
		})
		if err == nil && rep != nil && len(rep.Body) > 0 {
			if doc, err := DecodeDocument(rep.Body); err == nil {
				return doc
			}
		}
		if err != nil {
			return errDoc(err.Error(), 1)
		}
		// Handler returned no body: fall through to the internal store.
	}
	switch name {
	case "ping":
		return Doc{{"ok", float64(1)}}
	case "hello", "isMaster", "ismaster":
		return helloReply(cmd, db, opts, state)
	case "buildInfo", "buildinfo":
		return Doc{{"version", "7.0.0-sutra"}, {"ok", float64(1)}}
	case "endSessions", "commitTransaction", "abortTransaction",
		"insert", "find", "update", "delete", "count", "createIndexes",
		"getMore", "killCursors", "aggregate", "drop", "listCollections":
		return st.command(name, db, cmd)
	default:
		return Doc{
			{"ok", float64(0)},
			{"errmsg", fmt.Sprintf("no such command: '%s' (subset server)", name)},
			{"code", int32(59)},
			{"codeName", "CommandNotFound"},
		}
	}
}

// helloReply builds the hello/isMaster response, including
// saslSupportedMechs and speculativeAuthenticate when requested.
func helloReply(cmd Doc, db string, opts Options, state *connState) Doc {
	reply := Doc{
		{"isWritablePrimary", true},
		{"helloOk", true},
		{"maxBsonObjectSize", int32(16 << 20)},
		{"maxMessageSizeBytes", int32(48 << 20)},
		{"maxWriteBatchSize", int32(100000)},
		{"localTime", time.Now().UTC()},
		{"logicalSessionTimeoutMinutes", int32(30)},
		{"connectionId", int32(1)},
		{"minWireVersion", int32(0)},
		{"maxWireVersion", int32(17)},
		{"readOnly", false},
	}
	if cmd.Get("saslSupportedMechs") != nil && len(opts.Users) > 0 {
		reply = append(reply, Field{"saslSupportedMechs", []any{"SCRAM-SHA-256"}})
	}
	if spec, ok := asDoc(cmd.Get("speculativeAuthenticate")); ok && len(opts.Users) > 0 {
		specDB, _ := spec.Get("db").(string)
		if specDB == "" {
			specDB = db
		}
		reply = append(reply, Field{"speculativeAuthenticate", saslStart(spec, specDB, opts, state)})
	}
	return append(reply, Field{"ok", float64(1)})
}
