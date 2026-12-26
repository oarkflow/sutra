package mysql

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// v0.4 additions: CLIENT_DEPRECATE_EOF, scrollable-cursor subset, and
// a binlog event subset (COM_REGISTER_SLAVE / COM_BINLOG_DUMP /
// COM_BINLOG_DUMP_GTID streaming from an in-memory event log).
//
// Honest limits: binlog events carry no checksum (checksum alg 0 in
// the format-description event), GTID sets in COM_BINLOG_DUMP_GTID
// are parsed but ignored (streaming starts at the requested
// position), row events encode every column as VAR_STRING, there are
// no heartbeat events, and the log is in-memory only. Scrollable
// cursors: MySQL's wire protocol has no scroll-fetch command, so a
// CURSOR_TYPE_SCROLLABLE cursor is retained after the last row and
// COM_STMT_FETCH with num_rows=0 rewinds it to the first row (a
// documented subset extension); forward fetch is unchanged.

// --- CLIENT_DEPRECATE_EOF ---

// okTerminator builds an OK packet with the 0xfe header used in place
// of EOF when CLIENT_DEPRECATE_EOF is negotiated.
func okTerminator(status uint16) []byte {
	b := []byte{0xfe}
	b = append(b, lenencInt(0)...) // affected rows
	b = append(b, lenencInt(0)...) // last insert id
	b = binary.LittleEndian.AppendUint16(b, status)
	b = binary.LittleEndian.AppendUint16(b, 0) // warnings
	return b
}

// terminatorPacket is the packet ending a resultset / fetch /
// prepare-parameter block: EOF, or OK(0xfe) under DEPRECATE_EOF.
func terminatorPacket(deprecateEOF bool, status uint16) []byte {
	if deprecateEOF {
		return okTerminator(status)
	}
	return eofPacketStatus(status)
}

// writeAfterColumnDefs writes the packet following column definitions
// in a resultset. Under CLIENT_DEPRECATE_EOF it is omitted entirely,
// except when a cursor status must be conveyed, where an OK(0xfe)
// packet carries it. Returns the next sequence number.
func writeAfterColumnDefs(c net.Conn, seq byte, deprecateEOF bool, status uint16) byte {
	if deprecateEOF && status&statusCursorExists == 0 {
		return seq
	}
	seq, _ = writePacketSeq(c, seq, terminatorPacket(deprecateEOF, status))
	return seq
}

// --- binlog ---

const (
	comRegisterSlave  = 0x15
	comBinlogDump     = 0x12
	comBinlogDumpGTID = 0x1e

	binlogDumpNonBlock = 0x0001

	evQuery      = 2
	evRotate     = 4
	evFormatDesc = 15
	evXID        = 16
	evTableMap   = 19
	evWriteRows  = 30
	evUpdateRows = 31
	evDeleteRows = 32
	evHeartbeat  = 27
)

// SlaveInfo is a parsed COM_REGISTER_SLAVE registration.
type SlaveInfo struct {
	ServerID uint32
	Hostname string
	User     string
	Password string
	Port     uint16
}

// binlogEvent is one stored event body (without the 19-byte header;
// header fields are filled in at dump time so log positions are
// consistent).
type binlogEvent struct {
	typ  byte
	body []byte
	when time.Time
}

// BinlogLog is an in-memory binlog event log. Append events with
// AppendQuery/AppendRows/Rotate; replicas stream them via
// COM_BINLOG_DUMP. When set in Options.Binlog, successful write
// statements (INSERT/UPDATE/DELETE/REPLACE/DDL) are also recorded
// automatically as QUERY events (the write hook).
type BinlogLog struct {
	mu       sync.Mutex
	cond     *sync.Cond
	events   []binlogEvent
	filename string
	serverID uint32
	slaves   []SlaveInfo
}

// NewBinlogLog returns an empty log for the given binlog filename
// (default "mysql-bin.000001") and server id (default 1).
func NewBinlogLog(filename string, serverID uint32) *BinlogLog {
	if filename == "" {
		filename = "mysql-bin.000001"
	}
	if serverID == 0 {
		serverID = 1
	}
	l := &BinlogLog{filename: filename, serverID: serverID}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *BinlogLog) appendEvent(typ byte, body []byte) {
	l.mu.Lock()
	l.events = append(l.events, binlogEvent{typ: typ, body: body, when: time.Now()})
	l.cond.Broadcast()
	l.mu.Unlock()
}

// AppendQuery records a QUERY event (statement-based replication).
func (l *BinlogLog) AppendQuery(schema, query string) {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, 1) // slave proxy id
	b = binary.LittleEndian.AppendUint32(b, 0) // execution time
	b = append(b, byte(len(schema)))
	b = binary.LittleEndian.AppendUint16(b, 0) // error code
	b = binary.LittleEndian.AppendUint16(b, 0) // status vars length
	b = append(b, schema...)
	b = append(b, 0)
	b = append(b, query...)
	l.appendEvent(evQuery, b)
}

// AppendRows records a TABLE_MAP event followed by a WRITE_ROWS /
// UPDATE_ROWS / DELETE_ROWS event (kind "write"/"update"/"delete").
// All columns are VAR_STRING; for updates, rows are the after-image
// (the before-image repeats it, a subset simplification). A cell of
// "\N" is NULL.
func (l *BinlogLog) AppendRows(tableID uint64, schema, table string, columns []string, rows [][]string, kind string) {
	// TABLE_MAP
	var tm []byte
	tm = appendTableID(tm, tableID)
	tm = binary.LittleEndian.AppendUint16(tm, 0) // flags
	tm = append(tm, byte(len(schema)))
	tm = append(tm, schema...)
	tm = append(tm, 0)
	tm = append(tm, byte(len(table)))
	tm = append(tm, table...)
	tm = append(tm, 0)
	tm = append(tm, lenencInt(uint64(len(columns)))...)
	for range columns {
		tm = append(tm, mysqlTypeVarString)
	}
	// Column metadata: 2-byte max length per VAR_STRING column.
	var meta []byte
	for range columns {
		meta = binary.LittleEndian.AppendUint16(meta, 1024)
	}
	tm = append(tm, lenencInt(uint64(len(meta)))...)
	tm = append(tm, meta...)
	tm = append(tm, make([]byte, (len(columns)+7)/8)...) // null bitmap
	l.appendEvent(evTableMap, tm)

	typ := byte(evWriteRows)
	if kind == "update" {
		typ = evUpdateRows
	} else if kind == "delete" {
		typ = evDeleteRows
	}
	var b []byte
	b = appendTableID(b, tableID)
	b = binary.LittleEndian.AppendUint16(b, 0) // flags
	b = binary.LittleEndian.AppendUint16(b, 2) // extra data length
	b = append(b, lenencInt(uint64(len(columns)))...)
	present := make([]byte, (len(columns)+7)/8)
	for i := range columns {
		present[i/8] |= 1 << uint(i%8)
	}
	b = append(b, present...)
	if kind == "update" {
		b = append(b, present...) // before-image columns present
	}
	for _, row := range rows {
		if kind == "update" {
			b = appendBinlogRow(b, columns, row) // before image
		}
		b = appendBinlogRow(b, columns, row)
	}
	l.appendEvent(typ, b)
}

func appendTableID(b []byte, id uint64) []byte {
	for i := 0; i < 6; i++ {
		b = append(b, byte(id>>(8*i)))
	}
	return b
}

func appendBinlogRow(b []byte, columns []string, row []string) []byte {
	nulls := make([]byte, (len(columns)+7)/8)
	for i := range columns {
		if i >= len(row) || row[i] == `\N` {
			nulls[i/8] |= 1 << uint(i%8)
		}
	}
	b = append(b, nulls...)
	for i := range columns {
		if i < len(row) && row[i] != `\N` {
			b = append(b, lenencStr(row[i])...)
		}
	}
	return b
}

// Rotate records a ROTATE event pointing at the next binlog file.
func (l *BinlogLog) Rotate(filename string, pos uint64) {
	var b []byte
	b = binary.LittleEndian.AppendUint64(b, pos)
	b = append(b, filename...)
	l.appendEvent(evRotate, b)
}

// Slaves returns the COM_REGISTER_SLAVE registrations seen so far.
func (l *BinlogLog) Slaves() []SlaveInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]SlaveInfo(nil), l.slaves...)
}

// Len returns the number of stored events (excluding the synthesized
// format-description event).
func (l *BinlogLog) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

// formatDescriptionBody builds the FORMAT_DESCRIPTION event body:
// binlog version 4, server version, header length 19, post-header
// lengths, checksum algorithm 0 (none).
func formatDescriptionBody(serverVersion string) []byte {
	b := binary.LittleEndian.AppendUint16(nil, 4)
	ver := make([]byte, 50)
	copy(ver, serverVersion)
	b = append(b, ver...)
	b = binary.LittleEndian.AppendUint32(b, uint32(time.Now().Unix()))
	b = append(b, 19) // event header length
	// Post-header lengths by event type (standard MySQL values).
	postHeader := []byte{
		0, 0, 13, 0, 8, 0, 0, 0, 0, 4, // 0-9 (QUERY=13, ROTATE=8, INTVAR=4)
		4, 4, 0, 0, 0, 84, 0, 0, 0, 8, // 10-19 (TABLE_MAP=8)
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 20-29
		10, 10, 10, 0, 0, 0, 0, 0, 0, 0, // 30-39 (rows v2 = 10)
	}
	b = append(b, postHeader...)
	b = append(b, 0) // BINLOG_CHECKSUM_ALG_OFF
	return b
}

// encodeBinlogEvent builds one dump packet payload: 0x00 OK header +
// 19-byte event header + body. logPos is the position after this
// event.
func encodeBinlogEvent(serverID uint32, ev binlogEvent, logPos uint32) []byte {
	size := 19 + len(ev.body)
	p := []byte{0x00}
	p = binary.LittleEndian.AppendUint32(p, uint32(ev.when.Unix()))
	p = append(p, ev.typ)
	p = binary.LittleEndian.AppendUint32(p, serverID)
	p = binary.LittleEndian.AppendUint32(p, uint32(size))
	p = binary.LittleEndian.AppendUint32(p, logPos)
	p = binary.LittleEndian.AppendUint16(p, 0) // flags
	p = append(p, ev.body...)
	return p
}

// dumpEvents returns the events to stream starting at byte position
// startPos in the virtual binlog file (positions start at 4, after
// the magic; the format-description event is synthesized first when
// startPos <= 4). It also returns each event's end position and the
// index of the next stored event.
func (l *BinlogLog) snapshot(fromIndex int) []binlogEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	if fromIndex >= len(l.events) {
		return nil
	}
	return append([]binlogEvent(nil), l.events[fromIndex:]...)
}

func (l *BinlogLog) waitEvents(fromIndex int, done <-chan struct{}) []binlogEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.events) <= fromIndex {
		// sync.Cond has no timed wait; poll with a short unlock so a
		// disconnect (done) is noticed promptly.
		l.mu.Unlock()
		select {
		case <-done:
			l.mu.Lock()
			return nil
		case <-time.After(50 * time.Millisecond):
		}
		l.mu.Lock()
	}
	return append([]binlogEvent(nil), l.events[fromIndex:]...)
}

// parseRegisterSlave parses a COM_REGISTER_SLAVE body (after the
// command byte).
func parseRegisterSlave(body []byte) (SlaveInfo, error) {
	// server_id u32, hostname lenenc-str, user lenenc-str, password
	// lenenc-str, port u16, replication rank u32, master id u32.
	if len(body) < 4 {
		return SlaveInfo{}, fmt.Errorf("malformed COM_REGISTER_SLAVE")
	}
	info := SlaveInfo{ServerID: binary.LittleEndian.Uint32(body[0:4])}
	off := 4
	var err error
	if info.Hostname, err = readLenencStr(body, &off); err != nil {
		return info, err
	}
	if info.User, err = readLenencStr(body, &off); err != nil {
		return info, err
	}
	if info.Password, err = readLenencStr(body, &off); err != nil {
		return info, err
	}
	if off+2 <= len(body) {
		info.Port = binary.LittleEndian.Uint16(body[off:])
	}
	return info, nil
}

// serveBinlogDump streams binlog events to a replica. It returns
// when a non-blocking dump finishes or the client disconnects; the
// caller then closes the connection (a dump ends the command phase,
// as in MySQL).
func serveBinlogDump(c net.Conn, opts Options, body []byte, gtid bool) {
	log := opts.Binlog
	if log == nil {
		writePacket(c, 1, errPacket(1235, "42000",
			"binlog dump not enabled (Options.Binlog is nil)"))
		return
	}
	var startPos uint32 = 4
	var flags uint16
	if gtid {
		// flags u16, server_id u32, filename lenenc-str, pos u64,
		// GTID set (ignored in this subset).
		if len(body) < 6 {
			writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_BINLOG_DUMP_GTID"))
			return
		}
		flags = binary.LittleEndian.Uint16(body[0:2])
		off := 6
		if _, err := readLenencStr(body, &off); err != nil {
			writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_BINLOG_DUMP_GTID"))
			return
		}
		if off+8 <= len(body) {
			startPos = uint32(binary.LittleEndian.Uint64(body[off:]))
		}
	} else {
		// binlog_pos u32, flags u16, server_id u32, filename.
		if len(body) < 10 {
			writePacket(c, 1, errPacket(1105, "HY000", "malformed COM_BINLOG_DUMP"))
			return
		}
		startPos = binary.LittleEndian.Uint32(body[0:4])
		flags = binary.LittleEndian.Uint16(body[4:6])
	}
	nonBlock := flags&binlogDumpNonBlock != 0
	seq := byte(1)
	pos := uint32(4)
	index := 0
	send := func(ev binlogEvent) bool {
		pos += uint32(19 + len(ev.body))
		var err error
		seq, err = writePacketSeq(c, seq, encodeBinlogEvent(log.serverID, ev, pos))
		return err == nil
	}
	if startPos <= 4 {
		fde := binlogEvent{typ: evFormatDesc,
			body: formatDescriptionBody(opts.ServerVersion), when: time.Now()}
		if !send(fde) {
			return
		}
	} else {
		pos = startPos
		// Skip stored events that end at or before startPos. Event
		// sizes are recomputed from the synthesized stream layout:
		// FDE first, then stored events in order.
		skipPos := uint32(4) + uint32(19+len(formatDescriptionBody(opts.ServerVersion)))
		events := log.snapshot(0)
		for index < len(events) {
			end := skipPos + uint32(19+len(events[index].body))
			if end > startPos {
				break
			}
			skipPos = end
			index++
		}
		pos = skipPos
	}
	// Disconnect watcher for blocking dumps.
	done := make(chan struct{})
	if !nonBlock {
		go func() {
			buf := make([]byte, 1)
			c.Read(buf) // any read result ends the dump
			close(done)
		}()
	}
	for {
		var events []binlogEvent
		if nonBlock {
			events = log.snapshot(index)
		} else {
			events = log.waitEvents(index, done)
			if events == nil {
				return // client disconnected
			}
		}
		for _, ev := range events {
			if !send(ev) {
				return
			}
			index++
		}
		if nonBlock {
			writePacket(c, seq, eofPacket())
			return
		}
	}
}

// isWriteStatement reports whether a statement should be recorded in
// the binlog by the write hook.
func isWriteStatement(sql string) bool {
	fields := strings.Fields(strings.TrimSpace(sql))
	if len(fields) == 0 {
		return false
	}
	switch strings.ToUpper(fields[0]) {
	case "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER",
		"DROP", "TRUNCATE", "RENAME", "GRANT", "REVOKE":
		return true
	}
	return false
}
