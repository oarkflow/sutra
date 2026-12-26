package mysql

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func loginCaps(t *testing.T, c net.Conn, caps uint32) {
	t.Helper()
	writePacket(c, 1, loginPacket(caps, "sujit", nil, "mysql_native_password"))
	_, p, err := readPacket(c)
	if err != nil || p[0] != 0x00 {
		t.Fatalf("login reply %v err=%v", p, err)
	}
}

func TestDeprecateEOFWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"n:int"}, Body: []byte("1\n2")}, nil
	})
	c, hs := myDial(t, Options{}, h)
	// Handshake advertises CLIENT_DEPRECATE_EOF (upper caps bytes).
	// hs: proto(1) version+NUL, conn id(4), scramble(8), filler(1),
	// caps low(2), charset(1), status(2), caps high(2), ...
	verEnd := strings.IndexByte(string(hs), 0)
	capsLow := binary.LittleEndian.Uint16(hs[verEnd+1+4+8+1:])
	capsHigh := binary.LittleEndian.Uint16(hs[verEnd+1+4+8+1+2+1+2:])
	if (uint32(capsLow)|(uint32(capsHigh)<<16))&clientDeprecateEOF == 0 {
		t.Fatal("handshake does not advertise CLIENT_DEPRECATE_EOF")
	}
	loginCaps(t, c, serverCapsBase|clientDeprecateEOF)

	// Text resultset: col count, col def, rows, OK(0xfe) terminator.
	// No EOF after column definitions.
	writePacket(c, 0, append([]byte{comQuery}, "SELECT n FROM nums"...))
	var packets [][]byte
	for {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, p)
		if p[0] == 0xfe && len(p) == 7 {
			break
		}
		if len(packets) > 6 {
			t.Fatalf("too many packets %v", packets)
		}
	}
	if len(packets) != 5 { // count, def, row, row, OK
		t.Fatalf("deprecate-eof resultset packets=%d %v", len(packets), packets)
	}
	if packets[4][0] != 0xfe || binary.LittleEndian.Uint16(packets[4][3:5]) != statusAutocommit {
		t.Fatalf("final OK terminator %v", packets[4])
	}

	// Prepared execute: same shape with binary rows.
	id := prepareStmt(t, c, "SELECT n FROM nums WHERE n > ?")
	// prepareStmt consumed param def + terminator (OK 0xfe under
	// deprecate-eof, still starts 0xfe).
	pkt := executePacket(id, 0)
	pkt = append(pkt, 0x00)       // null bitmap
	pkt = append(pkt, 1)          // new params bound
	pkt = append(pkt, 0x03, 0x00) // MYSQL_TYPE_LONG
	pkt = binary.LittleEndian.AppendUint32(pkt, 0)
	writePacket(c, 0, pkt)
	packets = nil
	for {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, p)
		if p[0] == 0xfe && len(p) == 7 {
			break
		}
		if len(packets) > 6 {
			t.Fatalf("too many packets %v", packets)
		}
	}
	if len(packets) != 5 {
		t.Fatalf("prepared deprecate-eof packets=%d", len(packets))
	}
}

func TestScrollableCursorWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"n:int"}, Body: []byte("1\n2\n3")}, nil
	})
	c, _ := myDial(t, Options{}, h)
	loginCaps(t, c, serverCapsBase)
	id := prepareStmt(t, c, "SELECT n FROM nums")
	writePacket(c, 0, executePacket(id, cursorTypeScroll|cursorTypeReadOnly))
	for i := 0; i < 3; i++ { // count, def, EOF(cursor exists)
		if _, _, err := readPacket(c); err != nil {
			t.Fatal(err)
		}
	}
	fetch := func(n uint32) (rows int, status uint16, isErr bool) {
		pkt := []byte{comStmtFetch}
		pkt = binary.LittleEndian.AppendUint32(pkt, id)
		pkt = binary.LittleEndian.AppendUint32(pkt, n)
		writePacket(c, 0, pkt)
		for {
			_, p, err := readPacket(c)
			if err != nil {
				t.Fatal(err)
			}
			if p[0] == 0xff {
				return rows, 0, true
			}
			if p[0] == 0xfe && len(p) == 5 {
				return rows, binary.LittleEndian.Uint16(p[3:5]), false
			}
			rows++
		}
	}
	if rows, status, _ := fetch(10); rows != 3 || status&statusLastRowSent == 0 {
		t.Fatalf("fetch all rows=%d status=%#x", rows, status)
	}
	// Scrollable cursor retained: fetch again gives 0 rows, then
	// fetch 0 rewinds and rows can be read again.
	if rows, status, isErr := fetch(10); isErr || rows != 0 || status&statusLastRowSent == 0 {
		t.Fatalf("fetch after end rows=%d status=%#x err=%v", rows, status, isErr)
	}
	if rows, status, isErr := fetch(0); isErr || rows != 0 || status&statusCursorExists == 0 {
		t.Fatalf("rewind rows=%d status=%#x err=%v", rows, status, isErr)
	}
	if rows, _, _ := fetch(2); rows != 2 {
		t.Fatalf("fetch after rewind rows=%d", rows)
	}
}

func TestBinlogDumpWire(t *testing.T) {
	log := NewBinlogLog("mysql-bin.000001", 7)
	log.AppendQuery("app", "CREATE TABLE t (id INT, name VARCHAR(50))")
	log.AppendRows(42, "app", "t", []string{"id", "name"},
		[][]string{{"1", "alice"}, {"2", `\N`}}, "write")
	log.Rotate("mysql-bin.000002", 4)

	var registered []SlaveInfo
	opts := Options{Binlog: log, OnRegisterSlave: func(info SlaveInfo) {
		registered = append(registered, info)
	}}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{}, nil
	})
	c, _ := myDial(t, opts, h)
	loginCaps(t, c, serverCapsBase)

	// COM_REGISTER_SLAVE
	var reg []byte
	reg = append(reg, comRegisterSlave)
	reg = binary.LittleEndian.AppendUint32(reg, 99)
	reg = append(reg, lenencStr("replica1")...)
	reg = append(reg, lenencStr("repl")...)
	reg = append(reg, lenencStr("secret")...)
	reg = binary.LittleEndian.AppendUint16(reg, 3307)
	reg = binary.LittleEndian.AppendUint32(reg, 0)
	reg = binary.LittleEndian.AppendUint32(reg, 0)
	writePacket(c, 0, reg)
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("register slave reply %v err=%v", p, err)
	}
	if len(registered) != 1 || registered[0].ServerID != 99 ||
		registered[0].Hostname != "replica1" || registered[0].Port != 3307 {
		t.Fatalf("registered %+v", registered)
	}
	if slaves := log.Slaves(); len(slaves) != 1 || slaves[0].User != "repl" {
		t.Fatalf("log slaves %+v", slaves)
	}

	// Write hook: a successful INSERT is recorded as a QUERY event.
	writePacket(c, 0, append([]byte{comQuery}, "INSERT INTO t VALUES (3, 'bob')"...))
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("insert reply %v err=%v", p, err)
	}

	// COM_BINLOG_DUMP non-blocking from pos 4.
	var dump []byte
	dump = append(dump, comBinlogDump)
	dump = binary.LittleEndian.AppendUint32(dump, 4)
	dump = binary.LittleEndian.AppendUint16(dump, binlogDumpNonBlock)
	dump = binary.LittleEndian.AppendUint32(dump, 99)
	dump = append(dump, "mysql-bin.000001"...)
	writePacket(c, 0, dump)
	var types []byte
	var bodies [][]byte
	for {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		if p[0] == 0xfe && len(p) == 5 {
			break // EOF ends non-blocking dump
		}
		if p[0] != 0x00 {
			t.Fatalf("dump packet header %v", p)
		}
		ev := p[1:]
		types = append(types, ev[4])
		if sid := binary.LittleEndian.Uint32(ev[5:9]); sid != 7 {
			t.Fatalf("event server id %d", sid)
		}
		if size := binary.LittleEndian.Uint32(ev[9:13]); int(size) != len(ev) {
			t.Fatalf("event size %d vs packet %d", size, len(ev))
		}
		bodies = append(bodies, ev[19:])
	}
	// FDE, QUERY(create), TABLE_MAP, WRITE_ROWS, ROTATE, QUERY(insert)
	want := []byte{evFormatDesc, evQuery, evTableMap, evWriteRows, evRotate, evQuery}
	if string(types) != string(want) {
		t.Fatalf("event types %v want %v", types, want)
	}
	if !strings.Contains(string(bodies[1]), "CREATE TABLE t") {
		t.Fatalf("query event body %q", bodies[1])
	}
	// TABLE_MAP carries schema/table and column types, not names.
	if !strings.Contains(string(bodies[2]), "app") ||
		!strings.Contains(string(bodies[2]), "\x02\xfd\xfd") {
		t.Fatalf("table map body %q", bodies[2])
	}
	if !strings.Contains(string(bodies[3]), "alice") {
		t.Fatalf("rows event body %q", bodies[3])
	}
	if !strings.Contains(string(bodies[4]), "mysql-bin.000002") {
		t.Fatalf("rotate body %q", bodies[4])
	}
	if !strings.Contains(string(bodies[5]), "INSERT INTO t") {
		t.Fatalf("write-hook query event %q", bodies[5])
	}
}

func TestBinlogDumpDisabled(t *testing.T) {
	c, _ := myDial(t, Options{}, nil)
	loginCaps(t, c, serverCapsBase)
	var dump []byte
	dump = append(dump, comBinlogDump)
	dump = binary.LittleEndian.AppendUint32(dump, 4)
	dump = binary.LittleEndian.AppendUint16(dump, binlogDumpNonBlock)
	dump = binary.LittleEndian.AppendUint32(dump, 99)
	dump = append(dump, "mysql-bin.000001"...)
	writePacket(c, 0, dump)
	if _, p, err := readPacket(c); err != nil || p[0] != 0xff {
		t.Fatalf("dump without binlog %v err=%v", p, err)
	}
}

func TestBinlogDumpBlockingLive(t *testing.T) {
	log := NewBinlogLog("", 1)
	log.AppendQuery("app", "CREATE TABLE t (id INT)")
	c, _ := myDial(t, Options{Binlog: log}, nil)
	loginCaps(t, c, serverCapsBase)
	var dump []byte
	dump = append(dump, comBinlogDump)
	dump = binary.LittleEndian.AppendUint32(dump, 4)
	dump = binary.LittleEndian.AppendUint16(dump, 0) // blocking
	dump = binary.LittleEndian.AppendUint32(dump, 99)
	dump = append(dump, "mysql-bin.000001"...)
	writePacket(c, 0, dump)
	readEvent := func() byte {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		if p[0] != 0x00 {
			t.Fatalf("dump packet %v", p)
		}
		return p[1+4]
	}
	if typ := readEvent(); typ != evFormatDesc {
		t.Fatalf("first event type %d", typ)
	}
	if typ := readEvent(); typ != evQuery {
		t.Fatalf("second event type %d", typ)
	}
	// Live append streams to the blocked replica.
	log.AppendRows(1, "app", "t", []string{"id"}, [][]string{{"1"}}, "write")
	if typ := readEvent(); typ != evTableMap {
		t.Fatalf("live table map type %d", typ)
	}
	if typ := readEvent(); typ != evWriteRows {
		t.Fatalf("live rows type %d", typ)
	}
	c.Close() // disconnect ends the dump server-side
}
