package memcached

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func dialMCOpts(t *testing.T, opts Options) *mcConn {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return &mcConn{t: t, c: c, r: bufio.NewReader(c)}
}

// ---- binary protocol raw-wire helpers ----

type binResp struct {
	opcode uint8
	status uint16
	key    string
	extras []byte
	value  []byte
	opaque uint32
	cas    uint64
}

func (m *mcConn) binSend(opcode uint8, key string, extras, value []byte, opaque uint32, cas uint64) {
	m.t.Helper()
	var hdr [24]byte
	hdr[0] = 0x80
	hdr[1] = opcode
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(key)))
	hdr[4] = byte(len(extras))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(extras)+len(key)+len(value)))
	binary.BigEndian.PutUint32(hdr[12:16], opaque)
	binary.BigEndian.PutUint64(hdr[16:24], cas)
	if _, err := m.c.Write(hdr[:]); err != nil {
		m.t.Fatal(err)
	}
	m.c.Write(extras)
	io.WriteString(m.c, key)
	m.c.Write(value)
}

func (m *mcConn) binRecv() binResp {
	m.t.Helper()
	var hdr [24]byte
	if _, err := io.ReadFull(m.r, hdr[:]); err != nil {
		m.t.Fatalf("binary header: %v", err)
	}
	if hdr[0] != 0x81 {
		m.t.Fatalf("bad response magic %x", hdr[0])
	}
	keyLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	extrasLen := int(hdr[4])
	bodyLen := int(binary.BigEndian.Uint32(hdr[8:12]))
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(m.r, body); err != nil {
		m.t.Fatalf("binary body: %v", err)
	}
	return binResp{
		opcode: hdr[1],
		status: binary.BigEndian.Uint16(hdr[6:8]),
		key:    string(body[extrasLen : extrasLen+keyLen]),
		extras: body[:extrasLen],
		value:  body[extrasLen+keyLen:],
		opaque: binary.BigEndian.Uint32(hdr[12:16]),
		cas:    binary.BigEndian.Uint64(hdr[16:24]),
	}
}

func (m *mcConn) binRPC(opcode uint8, key string, extras, value []byte, opaque uint32, cas uint64) binResp {
	m.t.Helper()
	m.binSend(opcode, key, extras, value, opaque, cas)
	r := m.binRecv()
	if r.opcode != opcode || r.opaque != opaque {
		m.t.Fatalf("opcode/opaque mismatch: %+v", r)
	}
	return r
}

func setExtras(flags, expiry uint32) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], flags)
	binary.BigEndian.PutUint32(b[4:8], expiry)
	return b
}

func arithExtras(delta, initial uint64, expiry uint32) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint64(b[0:8], delta)
	binary.BigEndian.PutUint64(b[8:16], initial)
	binary.BigEndian.PutUint32(b[16:20], expiry)
	return b
}

func TestBinaryProtocol(t *testing.T) {
	m := dialMC(t)
	// set with flags, get returns flags + value + CAS.
	r := m.binRPC(opSet, "k", setExtras(0xdead, 0), []byte("hello"), 7, 0)
	if r.status != 0 || r.cas == 0 {
		t.Fatalf("set: %+v", r)
	}
	cas1 := r.cas
	r = m.binRPC(opGet, "k", nil, nil, 8, 0)
	if r.status != 0 || string(r.value) != "hello" ||
		binary.BigEndian.Uint32(r.extras) != 0xdead || r.cas != cas1 {
		t.Fatalf("get: %+v", r)
	}
	// getk echoes key; miss is status 1.
	r = m.binRPC(opGetK, "k", nil, nil, 9, 0)
	if r.key != "k" {
		t.Fatalf("getk key %q", r.key)
	}
	r = m.binRPC(opGet, "missing", nil, nil, 10, 0)
	if r.status != statusNotFound {
		t.Fatalf("get miss status %d", r.status)
	}
	// add existing -> exists; replace missing -> not stored.
	r = m.binRPC(opAdd, "k", setExtras(0, 0), []byte("x"), 11, 0)
	if r.status != statusExists {
		t.Fatalf("add status %d", r.status)
	}
	r = m.binRPC(opReplace, "missing", setExtras(0, 0), []byte("x"), 12, 0)
	if r.status != statusNotStored {
		t.Fatalf("replace status %d", r.status)
	}
	// CAS mismatch -> exists; matching CAS stores.
	r = m.binRPC(opSet, "k", setExtras(1, 0), []byte("v2"), 13, cas1+99)
	if r.status != statusExists {
		t.Fatalf("cas mismatch status %d", r.status)
	}
	r = m.binRPC(opSet, "k", setExtras(1, 0), []byte("v2"), 14, cas1)
	if r.status != 0 || r.cas == cas1 {
		t.Fatalf("cas set: %+v", r)
	}
	// append/prepend.
	m.binRPC(opAppend, "k", nil, []byte("!"), 15, 0)
	m.binRPC(opPrepend, "k", nil, []byte(">"), 16, 0)
	r = m.binRPC(opGet, "k", nil, nil, 17, 0)
	if string(r.value) != ">v2!" {
		t.Fatalf("append/prepend %q", r.value)
	}
	// incr/decr: create with initial, no-create expiry, floor at 0,
	// non-numeric status.
	r = m.binRPC(opIncr, "n", arithExtras(5, 100, 0), nil, 18, 0)
	if binary.BigEndian.Uint64(r.value) != 100 {
		t.Fatalf("incr create %d", binary.BigEndian.Uint64(r.value))
	}
	r = m.binRPC(opIncr, "n", arithExtras(5, 0, 0xffffffff), nil, 19, 0)
	if binary.BigEndian.Uint64(r.value) != 105 {
		t.Fatalf("incr %d", binary.BigEndian.Uint64(r.value))
	}
	r = m.binRPC(opDecr, "n", arithExtras(200, 0, 0xffffffff), nil, 20, 0)
	if binary.BigEndian.Uint64(r.value) != 0 {
		t.Fatalf("decr floor %d", binary.BigEndian.Uint64(r.value))
	}
	r = m.binRPC(opIncr, "nope", arithExtras(1, 0, 0xffffffff), nil, 21, 0)
	if r.status != statusNotFound {
		t.Fatalf("incr no-create status %d", r.status)
	}
	r = m.binRPC(opIncr, "k", arithExtras(1, 0, 0), nil, 22, 0)
	if r.status != statusNonNumeric {
		t.Fatalf("incr non-numeric status %d", r.status)
	}
	// version / noop / unknown opcode.
	r = m.binRPC(opVersion, "", nil, nil, 23, 0)
	if !strings.HasPrefix(string(r.value), "sutra-") {
		t.Fatalf("version %q", r.value)
	}
	r = m.binRPC(opNoop, "", nil, nil, 24, 0)
	if r.status != 0 {
		t.Fatalf("noop %d", r.status)
	}
	r = m.binRPC(0x42, "k", nil, nil, 25, 0)
	if r.status != statusUnknownCmd {
		t.Fatalf("unknown status %x", r.status)
	}
	// delete + flush.
	r = m.binRPC(opDelete, "k", nil, nil, 26, 0)
	if r.status != 0 {
		t.Fatalf("delete %d", r.status)
	}
	r = m.binRPC(opDelete, "k", nil, nil, 27, 0)
	if r.status != statusNotFound {
		t.Fatalf("delete miss %d", r.status)
	}
	m.binRPC(opFlush, "", nil, nil, 28, 0)
	r = m.binRPC(opGet, "n", nil, nil, 29, 0)
	if r.status != statusNotFound {
		t.Fatalf("after flush %d", r.status)
	}
	// Text and binary mix on one connection.
	m.want("set tk 0 0 2\r\nhi\r\n", 1, "STORED\r\n")
	r = m.binRPC(opGet, "tk", nil, nil, 30, 0)
	if string(r.value) != "hi" {
		t.Fatalf("mixed get %q", r.value)
	}
	// Quiet set: no reply, next reply belongs to the getk.
	m.binSend(opSetQ, "qk", setExtras(0, 0), []byte("qv"), 31, 0)
	r = m.binRPC(opGetK, "qk", nil, nil, 32, 0)
	if string(r.value) != "qv" || r.key != "qk" {
		t.Fatalf("quiet set then getk: %+v", r)
	}
	// Expiry extras: 1s TTL then miss.
	m.binRPC(opSet, "exp", setExtras(0, 1), []byte("x"), 33, 0)
	time.Sleep(1100 * time.Millisecond)
	r = m.binRPC(opGet, "exp", nil, nil, 34, 0)
	if r.status != statusNotFound {
		t.Fatalf("expired status %d", r.status)
	}
	// quit replies then closes.
	r = m.binRPC(opQuit, "", nil, nil, 35, 0)
	if r.status != 0 {
		t.Fatalf("quit %d", r.status)
	}
	if _, err := m.r.ReadByte(); err == nil {
		t.Fatal("connection should be closed after quit")
	}
}

func TestMetaArithDebug(t *testing.T) {
	m := dialMC(t)
	m.want("ma n\r\n", 1, "EN\r\n")
	// Vivify with initial + TTL, W flag, value returned.
	got := m.rpc("ma n N100 J60 v\r\n", 2)
	if !strings.HasPrefix(got, "VA 3 W\r\n100\r\n") {
		t.Fatalf("ma vivify %q", got)
	}
	m.want("ma n D5 v\r\n", 2, "VA 3\r\n105\r\n")
	m.want("ma n MD D200 v\r\n", 2, "VA 1\r\n0\r\n")
	m.want("ma n\r\n", 1, "HD\r\n") // default +1, no value
	m.want("mg n v\r\n", 2, "VA 1\r\n1\r\n")
	// CAS compare mismatch -> EX.
	m.want("ma n C999999\r\n", 1, "EX\r\n")
	// Non-numeric.
	m.want("set s 0 0 3\r\nabc\r\n", 1, "STORED\r\n")
	got = m.rpc("ma s\r\n", 1)
	if !strings.HasPrefix(got, "CLIENT_ERROR") {
		t.Fatalf("ma non-numeric %q", got)
	}
	// me debug.
	got = m.rpc("me n\r\n", 1)
	for _, want := range []string{"ME n exp=", "la=", "cas=", "fetch=yes", "cls=0", "size=1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("me %q missing %q", got, want)
		}
	}
	m.want("me missing\r\n", 1, "EN\r\n")
	m.want("me n Oabc\r\n", 1, strings.TrimSuffix(got, "\r\n")+" Oabc\r\n")
}

func TestMetaStaleRecache(t *testing.T) {
	m := dialMCOpts(t, Options{StaleWindow: 30 * time.Second})
	m.want("ms k 5 T60\r\nhello\r\n", 1, "HD\r\n")
	// Invalidate: stale serving only via s/R, with X flag.
	m.want("md k I T60\r\n", 1, "HD\r\n")
	m.want("mg k v\r\n", 1, "EN\r\n")
	m.want("get k\r\n", 1, "END\r\n")
	got := m.rpc("mg k v s\r\n", 2)
	if !strings.Contains(got, "VA 5 s5 X\r\nhello\r\n") {
		t.Fatalf("stale mg %q", got)
	}
	// Recache win: first R gets W, second gets Z.
	got = m.rpc("mg k v s R0\r\n", 2)
	if !strings.Contains(got, "X W") {
		t.Fatalf("recache win %q", got)
	}
	got = m.rpc("mg k v s R0\r\n", 2)
	if !strings.Contains(got, "X Z") {
		t.Fatalf("recache lose %q", got)
	}
	// Rewrite clears stale/recache.
	m.want("ms k 5 T60\r\nworld\r\n", 1, "HD\r\n")
	m.want("mg k v\r\n", 2, "VA 5\r\nworld\r\n")

	// Recache threshold on a fresh item with short TTL.
	m.want("ms k2 1 T2\r\nx\r\n", 1, "HD\r\n")
	got = m.rpc("mg k2 v R5\r\n", 2)
	if !strings.Contains(got, " W") || strings.Contains(got, " X") {
		t.Fatalf("fresh recache %q", got)
	}
	got = m.rpc("mg k2 v R5\r\n", 2)
	if !strings.Contains(got, " Z") {
		t.Fatalf("fresh recache second %q", got)
	}
	// Long TTL: no win offered.
	m.want("ms k3 1 T3600\r\nx\r\n", 1, "HD\r\n")
	got = m.rpc("mg k3 v R5\r\n", 2)
	if strings.Contains(got, " W") || strings.Contains(got, " Z") {
		t.Fatalf("long ttl recache %q", got)
	}

	// Natural expiry inside stale window.
	m.want("set k4 0 1 1\r\ny\r\n", 1, "STORED\r\n")
	time.Sleep(1100 * time.Millisecond)
	m.want("get k4\r\n", 1, "END\r\n")
	got = m.rpc("mg k4 v s\r\n", 2)
	if !strings.Contains(got, " X") || !strings.Contains(got, "\r\ny\r\n") {
		t.Fatalf("expired stale %q", got)
	}
	// md deletes a stale item for real.
	m.want("md k4\r\n", 1, "HD\r\n")
	m.want("mg k4 v s\r\n", 1, "EN\r\n")
}
