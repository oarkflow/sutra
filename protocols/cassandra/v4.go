package cassandra

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// v0.4 additions: v5 segmented framing, logged-batch batchlog subset,
// and lightweight transactions (LWT) subset.
//
// Segmented framing (native protocol v5): each segment is a 6-byte
// header (17-bit payload length, 1 self-contained bit, 6 padding
// bits, then a CRC24 of those 3 bytes), the payload, and a CRC32C
// (Castagnoli) of the payload. A self-contained segment's payload is
// exactly one whole frame envelope; otherwise segment payloads
// concatenate into envelopes. The server auto-detects segmented
// input by validating the first segment header's CRC24, so plain
// v4/v5-layout clients keep working; replies then use segments.
//
// Batchlog subset: a logged BATCH is written to the in-memory
// batchlog (Options.BatchLog) before applying and removed after; if
// a statement fails mid-batch the entry stays for replay
// (BatchLog.Replay, or Options.ReplayBatchLogOnStart). This is
// at-least-once replay, not true atomicity or isolation: statements
// before the failure are already applied and may apply again on
// replay, so handlers should be idempotent.
//
// LWT subset: INSERT ... IF NOT EXISTS, UPDATE/DELETE ... IF EXISTS
// or IF col <op> value [AND ...] are checked and applied under one
// in-process mutex (serialization) against a per-server in-memory
// row store keyed by the first INSERT column / the WHERE equalities
// (single-column primary key subset). Plain parseable
// INSERT/UPDATE/DELETE statements also maintain the store. An
// applied LWT is forwarded to the handler (Metadata lwt=applied)
// before the store updates; a non-applied LWT is not forwarded. The
// result is RESULT rows with a boolean [applied] column plus the
// existing row's columns when not applied. With no handler, simple
// SELECTs against known tables are served from the store.

// --- v5 segmented framing ---

// MaxSegmentPayload is the largest payload of one v5 segment.
const MaxSegmentPayload = 64 * 1024

const segmentHeaderLen = 6

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// crc24 computes the OpenPGP CRC-24 (poly 0x1864CFB, init 0xB704CE)
// Cassandra uses for segment headers.
func crc24(data []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, b := range data {
		crc ^= uint32(b) << 16
		for i := 0; i < 8; i++ {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

// EncodeSegment builds one v5 segment around payload.
func EncodeSegment(payload []byte, selfContained bool) []byte {
	head := uint32(len(payload)) << 7
	if selfContained {
		head |= 1 << 6
	}
	hdr := []byte{byte(head >> 16), byte(head >> 8), byte(head)}
	crc := crc24(hdr)
	out := append([]byte(nil), hdr...)
	out = append(out, byte(crc>>16), byte(crc>>8), byte(crc))
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.Checksum(payload, crc32cTable))
}

// EncodeSegments wraps one frame envelope in segments, chunking at
// MaxSegmentPayload. A single segment is marked self-contained.
func EncodeSegments(envelope []byte) []byte {
	if len(envelope) <= MaxSegmentPayload {
		return EncodeSegment(envelope, true)
	}
	var out []byte
	for len(envelope) > 0 {
		n := MaxSegmentPayload
		if n > len(envelope) {
			n = len(envelope)
		}
		out = append(out, EncodeSegment(envelope[:n], false)...)
		envelope = envelope[n:]
	}
	return out
}

// parseSegmentHeader validates a 6-byte segment header.
func parseSegmentHeader(hdr []byte) (payloadLen int, selfContained bool, err error) {
	if len(hdr) < segmentHeaderLen {
		return 0, false, io.ErrUnexpectedEOF
	}
	head := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
	wantCRC := uint32(hdr[3])<<16 | uint32(hdr[4])<<8 | uint32(hdr[5])
	if crc24(hdr[:3]) != wantCRC {
		return 0, false, fmt.Errorf("segment header CRC24 mismatch")
	}
	payloadLen = int(head >> 7)
	selfContained = head&(1<<6) != 0
	if payloadLen > 1<<17 {
		return 0, false, fmt.Errorf("segment payload too large: %d", payloadLen)
	}
	return payloadLen, selfContained, nil
}

// DecodeSegment reads one segment, verifying header CRC24 and
// payload CRC32C.
func DecodeSegment(r io.Reader) (payload []byte, selfContained bool, err error) {
	hdr := make([]byte, segmentHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, false, err
	}
	n, selfContained, err := parseSegmentHeader(hdr)
	if err != nil {
		return nil, false, err
	}
	buf := make([]byte, n+4)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, false, err
	}
	payload = buf[:n]
	want := binary.BigEndian.Uint32(buf[n:])
	if crc32.Checksum(payload, crc32cTable) != want {
		return nil, false, fmt.Errorf("segment payload CRC32 mismatch")
	}
	return payload, selfContained, nil
}

// SegmentedReader reassembles frame envelopes from a segmented
// stream (self-contained and multi-segment frames; several envelopes
// per segment are queued).
type SegmentedReader struct {
	r     io.Reader
	buf   []byte
	queue []Frame
}

// NewSegmentedReader wraps r (a v5 segmented stream).
func NewSegmentedReader(r io.Reader) *SegmentedReader {
	return &SegmentedReader{r: r}
}

// Next returns the next complete frame.
func (sr *SegmentedReader) Next() (Frame, error) {
	for len(sr.queue) == 0 {
		payload, _, err := DecodeSegment(sr.r)
		if err != nil {
			return Frame{}, err
		}
		sr.buf = append(sr.buf, payload...)
		for len(sr.buf) >= 9 {
			length := int(binary.BigEndian.Uint32(sr.buf[5:9]))
			if length > 256<<20 {
				return Frame{}, fmt.Errorf("frame too large: %d", length)
			}
			if len(sr.buf) < 9+length {
				break
			}
			env := sr.buf[:9+length]
			sr.buf = sr.buf[9+length:]
			sr.queue = append(sr.queue, Frame{
				Version:  int(env[0] & 0x7f),
				Response: env[0]&0x80 != 0,
				Flags:    env[1],
				Stream:   int16(binary.BigEndian.Uint16(env[2:4])),
				Opcode:   env[4],
				Body:     append([]byte(nil), env[9:]...),
			})
		}
	}
	f := sr.queue[0]
	sr.queue = sr.queue[1:]
	return f, nil
}

// detectSegmented peeks at the first bytes of a connection: if they
// form a valid segment header (CRC24 checks out), the peer speaks
// segmented framing.
func detectSegmented(br *bufio.Reader) bool {
	hdr, err := br.Peek(segmentHeaderLen)
	if err != nil {
		return false
	}
	_, _, err = parseSegmentHeader(hdr)
	return err == nil
}

// --- batchlog ---

// BatchStatement is one statement of a logged batch.
type BatchStatement struct {
	Query  string
	Values []string
}

// BatchLogEntry is one logged batch recorded in the batchlog.
type BatchLogEntry struct {
	ID          string
	Type        string // "logged"
	Statements  []BatchStatement
	Consistency string
	StartedAt   time.Time
}

// BatchLog is the in-memory batchlog. Share one via Options.BatchLog
// to inspect entries or replay them after a failure/restart of the
// server object (entries survive in the BatchLog value itself).
type BatchLog struct {
	mu      sync.Mutex
	entries []BatchLogEntry
	nextID  int
}

// NewBatchLog returns an empty batchlog.
func NewBatchLog() *BatchLog { return &BatchLog{} }

func (l *BatchLog) write(entry BatchLogEntry) BatchLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextID++
	entry.ID = fmt.Sprintf("batchlog-%d", l.nextID)
	entry.StartedAt = time.Now().UTC()
	l.entries = append(l.entries, entry)
	return entry
}

func (l *BatchLog) remove(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.entries {
		if e.ID == id {
			l.entries = append(l.entries[:i], l.entries[i+1:]...)
			return
		}
	}
}

// Entries returns the batches currently in the log (written but not
// yet fully applied/removed).
func (l *BatchLog) Entries() []BatchLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]BatchLogEntry(nil), l.entries...)
}

// Replay applies every entry in the log through the handler (in
// order, Metadata batchlog_replay=true), removing each on success.
// onReplay, when set, is called before each entry and may veto it
// with an error. It returns how many entries were replayed.
func (l *BatchLog) Replay(h kernel.Handler, onReplay func(BatchLogEntry) error) (int, error) {
	replayed := 0
	for _, entry := range l.Entries() {
		if onReplay != nil {
			if err := onReplay(entry); err != nil {
				return replayed, err
			}
		}
		for i, st := range entry.Statements {
			meta := map[string]string{
				"consistency":     entry.Consistency,
				"batch_type":      entry.Type,
				"batch_index":     strconv.Itoa(i),
				"batch_size":      strconv.Itoa(len(entry.Statements)),
				"batchlog_id":     entry.ID,
				"batchlog_replay": "true",
			}
			if _, _, err := runHandlerMeta(h, st.Query, st.Values, meta); err != nil {
				return replayed, err
			}
		}
		l.remove(entry.ID)
		replayed++
	}
	return replayed, nil
}

// --- lightweight transactions ---

type lwtCond struct {
	col, op, val string
}

type lwtStmt struct {
	verb  string // INSERT, UPDATE, DELETE, SELECT
	table string
	cols  []string          // INSERT columns / SELECT columns
	vals  map[string]string // INSERT row / UPDATE SET assignments
	where []lwtCond         // WHERE equalities (op "=")
	cond  string            // "", "not_exists", "exists", "conds"
	conds []lwtCond
	key   string
}

type lwtRow struct {
	cols []string
	vals map[string]string
}

type lwtStore struct {
	mu     sync.Mutex
	tables map[string]map[string]*lwtRow
}

func newLWTStore() *lwtStore {
	return &lwtStore{tables: map[string]map[string]*lwtRow{}}
}

func (s *lwtStore) row(table, key string) *lwtRow {
	if t, ok := s.tables[table]; ok {
		return t[key]
	}
	return nil
}

func (s *lwtStore) apply(stmt *lwtStmt) {
	if s.tables[stmt.table] == nil {
		s.tables[stmt.table] = map[string]*lwtRow{}
	}
	switch stmt.verb {
	case "INSERT":
		row := &lwtRow{cols: append([]string(nil), stmt.cols...), vals: map[string]string{}}
		for k, v := range stmt.vals {
			row.vals[k] = v
		}
		s.tables[stmt.table][stmt.key] = row
	case "UPDATE":
		row := s.row(stmt.table, stmt.key)
		if row == nil {
			row = &lwtRow{vals: map[string]string{}}
			for _, w := range stmt.where {
				row.cols = append(row.cols, w.col)
				row.vals[w.col] = w.val
			}
			s.tables[stmt.table][stmt.key] = row
		}
		for k, v := range stmt.vals {
			if _, ok := row.vals[k]; !ok {
				row.cols = append(row.cols, k)
			}
			row.vals[k] = v
		}
	case "DELETE":
		delete(s.tables[stmt.table], stmt.key)
	}
}

// splitTopLevel splits on commas outside quotes/parens.
func splitTopLevel(s string) []string {
	var parts []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch {
		case inQuote:
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inQuote = false
				}
			}
		case s[i] == '\'':
			inQuote = true
		case s[i] == '(':
			depth++
		case s[i] == ')':
			depth--
		case s[i] == ',' && depth == 0:
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

// literalValue renders a CQL literal (or ? bound value) as text.
func literalValue(s string, bound []string, next *int) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "?" {
		if *next >= len(bound) {
			return "", false
		}
		v := bound[*next]
		*next++
		return v, true
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), true
	}
	if s == "" || strings.ContainsAny(s, " \t()") {
		return "", false
	}
	return s, true
}

func parseConds(s string, bound []string, next *int) ([]lwtCond, bool) {
	var conds []lwtCond
	for _, part := range splitAnd(s) {
		var col, op, val string
		for _, candidate := range []string{"!=", "<>", "<=", ">=", "=", "<", ">"} {
			if i := strings.Index(part, candidate); i >= 0 {
				col = strings.TrimSpace(part[:i])
				op = candidate
				val = strings.TrimSpace(part[i+len(candidate):])
				break
			}
		}
		if col == "" || op == "" || strings.ContainsAny(col, " \t") {
			return nil, false
		}
		v, ok := literalValue(val, bound, next)
		if !ok {
			return nil, false
		}
		conds = append(conds, lwtCond{col, op, v})
	}
	return conds, len(conds) > 0
}

func splitAnd(s string) []string {
	var parts []string
	upper := strings.ToUpper(s)
	start := 0
	inQuote := false
	for i := 0; i+5 <= len(s); i++ {
		if s[i] == '\'' {
			inQuote = !inQuote
		}
		if !inQuote && upper[i:i+5] == " AND " {
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 5
			i += 4
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

// parseWrite parses the INSERT/UPDATE/DELETE/SELECT subset used for
// LWT and store maintenance. ok=false means "not in the subset"
// (the handler still receives the statement as before).
func parseWrite(query string, bound []string) (*lwtStmt, bool) {
	q := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";"))
	upper := strings.ToUpper(q)
	next := 0
	// Split off a trailing IF clause (outside quotes; subset).
	condPart := ""
	main := q
	if i := indexKeyword(upper, " IF "); i >= 0 {
		main = strings.TrimSpace(q[:i])
		condPart = strings.TrimSpace(q[i+4:])
	}
	upperMain := strings.ToUpper(main)
	stmt := &lwtStmt{vals: map[string]string{}}
	switch {
	case strings.HasPrefix(upperMain, "INSERT INTO "):
		stmt.verb = "INSERT"
		rest := strings.TrimSpace(main[len("INSERT INTO "):])
		open := strings.Index(rest, "(")
		closeIdx := strings.Index(rest, ")")
		if open < 0 || closeIdx < open {
			return nil, false
		}
		stmt.table = strings.TrimSpace(rest[:open])
		for _, c := range splitTopLevel(rest[open+1 : closeIdx]) {
			stmt.cols = append(stmt.cols, strings.Trim(c, "\""))
		}
		rest = strings.TrimSpace(rest[closeIdx+1:])
		if !strings.HasPrefix(strings.ToUpper(rest), "VALUES") {
			return nil, false
		}
		rest = strings.TrimSpace(rest[len("VALUES"):])
		if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
			return nil, false
		}
		vals := splitTopLevel(rest[1 : len(rest)-1])
		if len(vals) != len(stmt.cols) {
			return nil, false
		}
		for i, col := range stmt.cols {
			v, ok := literalValue(vals[i], bound, &next)
			if !ok {
				return nil, false
			}
			stmt.vals[col] = v
		}
		if len(stmt.cols) > 0 {
			stmt.key = stmt.vals[stmt.cols[0]]
		}
	case strings.HasPrefix(upperMain, "UPDATE "):
		stmt.verb = "UPDATE"
		rest := strings.TrimSpace(main[len("UPDATE "):])
		setIdx := indexKeyword(strings.ToUpper(rest), " SET ")
		whereIdx := indexKeyword(strings.ToUpper(rest), " WHERE ")
		if setIdx < 0 || whereIdx < 0 || whereIdx < setIdx {
			return nil, false
		}
		stmt.table = strings.TrimSpace(rest[:setIdx])
		for _, assign := range splitTopLevel(rest[setIdx+5 : whereIdx]) {
			col, val, found := strings.Cut(assign, "=")
			if !found {
				return nil, false
			}
			v, ok := literalValue(val, bound, &next)
			if !ok {
				return nil, false
			}
			stmt.vals[strings.TrimSpace(col)] = v
		}
		where, ok := parseConds(rest[whereIdx+7:], bound, &next)
		if !ok {
			return nil, false
		}
		stmt.where = where
	case strings.HasPrefix(upperMain, "DELETE"):
		stmt.verb = "DELETE"
		fromIdx := indexKeyword(upperMain, " FROM ")
		whereIdx := indexKeyword(upperMain, " WHERE ")
		if fromIdx < 0 || whereIdx < 0 {
			return nil, false
		}
		stmt.table = strings.TrimSpace(main[fromIdx+6 : whereIdx])
		where, ok := parseConds(main[whereIdx+7:], bound, &next)
		if !ok {
			return nil, false
		}
		stmt.where = where
	case strings.HasPrefix(upperMain, "SELECT "):
		stmt.verb = "SELECT"
		fromIdx := indexKeyword(upperMain, " FROM ")
		if fromIdx < 0 {
			return nil, false
		}
		for _, c := range splitTopLevel(main[len("SELECT "):fromIdx]) {
			stmt.cols = append(stmt.cols, strings.TrimSpace(c))
		}
		rest := strings.TrimSpace(main[fromIdx+6:])
		if whereIdx := indexKeyword(strings.ToUpper(rest), " WHERE "); whereIdx >= 0 {
			stmt.table = strings.TrimSpace(rest[:whereIdx])
			where, ok := parseConds(rest[whereIdx+7:], bound, &next)
			if !ok {
				return nil, false
			}
			stmt.where = where
		} else {
			stmt.table = strings.Fields(rest)[0]
		}
	default:
		return nil, false
	}
	if stmt.table == "" || strings.ContainsAny(stmt.table, " \t") {
		return nil, false
	}
	if stmt.verb != "INSERT" && len(stmt.where) > 0 {
		var keys []string
		for _, w := range stmt.where {
			if w.op != "=" {
				return nil, false
			}
			keys = append(keys, w.val)
		}
		stmt.key = strings.Join(keys, "\x00")
	}
	if condPart != "" {
		switch strings.ToUpper(condPart) {
		case "NOT EXISTS":
			stmt.cond = "not_exists"
		case "EXISTS":
			stmt.cond = "exists"
		default:
			conds, ok := parseConds(condPart, bound, &next)
			if !ok {
				return nil, false
			}
			stmt.cond = "conds"
			stmt.conds = conds
		}
	}
	return stmt, true
}

// indexKeyword finds " KEYWORD " outside single quotes.
func indexKeyword(upper, kw string) int {
	inQuote := false
	for i := 0; i+len(kw) <= len(upper); i++ {
		if upper[i] == '\'' {
			inQuote = !inQuote
		}
		if !inQuote && upper[i:i+len(kw)] == kw {
			return i
		}
	}
	return -1
}

func compareValues(a, b string) int {
	af, aerr := strconv.ParseFloat(a, 64)
	bf, berr := strconv.ParseFloat(b, 64)
	if aerr == nil && berr == nil {
		switch {
		case af < bf:
			return -1
		case af > bf:
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}

func condHolds(row *lwtRow, c lwtCond) bool {
	if row == nil {
		return false
	}
	v, ok := row.vals[c.col]
	if !ok {
		return false
	}
	cmp := compareValues(v, c.val)
	switch c.op {
	case "=":
		return cmp == 0
	case "!=", "<>":
		return cmp != 0
	case "<":
		return cmp < 0
	case ">":
		return cmp > 0
	case "<=":
		return cmp <= 0
	case ">=":
		return cmp >= 0
	}
	return false
}

// lwtResultBody builds RESULT rows for an LWT: boolean [applied]
// column, plus the existing row's columns when not applied.
func lwtResultBody(applied bool, existing *lwtRow) []byte {
	cols := []string{"[applied]"}
	types := []uint16{0x0004} // boolean
	cells := [][]byte{{0}}
	if applied {
		cells[0] = []byte{1}
	}
	if !applied && existing != nil {
		sorted := append([]string(nil), existing.cols...)
		sort.Strings(sorted)
		for _, col := range sorted {
			cols = append(cols, col)
			types = append(types, typeVarchar)
			cells = append(cells, []byte(existing.vals[col]))
		}
	}
	b := binary.BigEndian.AppendUint32(nil, resultRows)
	b = binary.BigEndian.AppendUint32(b, metaGlobalSpec)
	b = binary.BigEndian.AppendUint32(b, uint32(len(cols)))
	b = writeString(b, "")
	b = writeString(b, "")
	for i, col := range cols {
		b = writeString(b, col)
		b = binary.BigEndian.AppendUint16(b, types[i])
	}
	b = binary.BigEndian.AppendUint32(b, 1) // one row
	for _, cell := range cells {
		b = binary.BigEndian.AppendUint32(b, uint32(len(cell)))
		b = append(b, cell...)
	}
	return b
}

// serverState is shared across the connections of one server.
type serverState struct {
	batchLog *BatchLog
	lwt      *lwtStore
}
