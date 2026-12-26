package cassandra

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestSegmentCodec(t *testing.T) {
	// CRC24 known value: CRC-24/OpenPGP of "123456789" is 0x21CF02.
	if got := crc24([]byte("123456789")); got != 0x21CF02 {
		t.Fatalf("crc24 = %#x", got)
	}
	env := EncodeFrame(Frame{Version: 5, Stream: 3, Opcode: OpQuery, Body: []byte("hello")})
	seg := EncodeSegments(env)
	payload, selfContained, err := DecodeSegment(bytes.NewReader(seg))
	if err != nil || !selfContained || !bytes.Equal(payload, env) {
		t.Fatalf("segment round trip self=%v err=%v", selfContained, err)
	}
	// Corrupt payload -> CRC32 mismatch; corrupt header -> CRC24.
	bad := append([]byte(nil), seg...)
	bad[8] ^= 0xff
	if _, _, err := DecodeSegment(bytes.NewReader(bad)); err == nil {
		t.Fatal("corrupt payload accepted")
	}
	bad = append([]byte(nil), seg...)
	bad[0] ^= 0xff
	if _, _, err := DecodeSegment(bytes.NewReader(bad)); err == nil {
		t.Fatal("corrupt header accepted")
	}
	// Large frame chunks into non-self-contained segments and
	// reassembles; two envelopes in one segment queue up.
	big := EncodeFrame(Frame{Version: 5, Stream: 1, Opcode: OpQuery,
		Body: bytes.Repeat([]byte("x"), MaxSegmentPayload+1000)})
	sr := NewSegmentedReader(bytes.NewReader(EncodeSegments(big)))
	f, err := sr.Next()
	if err != nil || len(f.Body) != MaxSegmentPayload+1000 {
		t.Fatalf("big segmented frame body=%d err=%v", len(f.Body), err)
	}
	two := append(EncodeFrame(Frame{Version: 5, Stream: 1, Opcode: OpOptions}),
		EncodeFrame(Frame{Version: 5, Stream: 2, Opcode: OpOptions})...)
	sr = NewSegmentedReader(bytes.NewReader(EncodeSegment(two, false)))
	for _, wantStream := range []int16{1, 2} {
		f, err := sr.Next()
		if err != nil || f.Stream != wantStream {
			t.Fatalf("queued frame stream=%d err=%v", f.Stream, err)
		}
	}
}

func TestSegmentedFramingWire(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"v"}, Body: []byte("segmented")}, nil
	})
	ln, err := ServeWithOptions("127.0.0.1:0", h, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	sr := NewSegmentedReader(c)
	rpc := func(stream int16, opcode byte, body []byte) Frame {
		env := EncodeFrame(Frame{Version: 5, Stream: stream, Opcode: opcode, Body: body})
		if _, err := c.Write(EncodeSegments(env)); err != nil {
			t.Fatal(err)
		}
		rep, err := sr.Next()
		if err != nil {
			t.Fatal(err)
		}
		if rep.Stream != stream || !rep.Response || rep.Version != 5 {
			t.Fatalf("segmented reply %+v", rep)
		}
		return rep
	}
	if rep := rpc(1, OpStartup, EncodeStringMap(map[string]string{"CQL_VERSION": "3.4.5"})); rep.Opcode != OpReady {
		t.Fatalf("segmented startup opcode 0x%02x", rep.Opcode)
	}
	qp := []byte{0, 1, 0} // consistency ONE, no flags
	rep := rpc(2, OpQuery, queryBody("SELECT v FROM ks.t", qp))
	if rep.Opcode != OpResult || !strings.Contains(string(rep.Body), "segmented") {
		t.Fatalf("segmented query opcode 0x%02x body %q", rep.Opcode, rep.Body)
	}
}

func TestBatchLogReplay(t *testing.T) {
	log := NewBatchLog()
	fail := true
	var applied []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if fail && strings.Contains(in.Target, "boom") {
			return nil, fmt.Errorf("boom")
		}
		applied = append(applied, in.Target)
		return &kernel.Reply{}, nil
	})
	cc := dialCass(t, Options{BatchLog: log}, h)
	cc.startup()
	entries := []struct {
		kind   byte
		query  string
		id     []byte
		values []string
	}{
		{0, "INSERT INTO ks.t (id, v) VALUES ('a', '1')", nil, nil},
		{0, "INSERT INTO ks.t (id, v) VALUES ('boom', '2')", nil, nil},
		{0, "INSERT INTO ks.t (id, v) VALUES ('c', '3')", nil, nil},
	}
	rep := cc.rpc(OpBatch, batchBody(0, entries, 1)) // logged
	if rep.Opcode != OpError {
		t.Fatalf("failing batch opcode 0x%02x", rep.Opcode)
	}
	// Entry stays in the batchlog for replay.
	left := log.Entries()
	if len(left) != 1 || len(left[0].Statements) != 3 || left[0].ID == "" {
		t.Fatalf("batchlog entries %+v", left)
	}
	// Replay with the failure fixed: all statements apply
	// (at-least-once: the first applies a second time), log empties.
	fail = false
	var replayed []string
	n, err := log.Replay(h, func(e BatchLogEntry) error {
		replayed = append(replayed, e.ID)
		return nil
	})
	if err != nil || n != 1 || len(replayed) != 1 || len(log.Entries()) != 0 {
		t.Fatalf("replay n=%d err=%v entries=%v", n, err, log.Entries())
	}
	if len(applied) != 4 { // a, then a+boom+c on replay
		t.Fatalf("applied %v", applied)
	}
	// Successful logged batch leaves no entry.
	rep = cc.rpc(OpBatch, batchBody(0, entries[:1], 1))
	if rep.Opcode != OpResult || len(log.Entries()) != 0 {
		t.Fatalf("successful batch opcode 0x%02x entries %v", rep.Opcode, log.Entries())
	}
	// Unlogged batch failure leaves no entry either.
	fail = true
	rep = cc.rpc(OpBatch, batchBody(1, entries[1:2], 1))
	if rep.Opcode != OpError || len(log.Entries()) != 0 {
		t.Fatalf("unlogged failure opcode 0x%02x entries %v", rep.Opcode, log.Entries())
	}
}

// parseApplied parses an LWT RESULT body into [applied] + row cells.
func parseApplied(t *testing.T, body []byte) (bool, map[string]string) {
	t.Helper()
	off := 0
	kind := binary.BigEndian.Uint32(body[off:])
	off += 4
	if kind != resultRows {
		t.Fatalf("result kind %d", kind)
	}
	flags := binary.BigEndian.Uint32(body[off:])
	off += 4
	nCols := int(binary.BigEndian.Uint32(body[off:]))
	off += 4
	if flags&metaHasMorePages != 0 {
		t.Fatal("unexpected paging")
	}
	readStr := func() string {
		s, err := readString(body, &off)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	readStr() // keyspace
	readStr() // table
	var cols []string
	for i := 0; i < nCols; i++ {
		cols = append(cols, readStr())
		off += 2 // type
	}
	if cols[0] != "[applied]" {
		t.Fatalf("first column %q", cols[0])
	}
	nRows := int(binary.BigEndian.Uint32(body[off:]))
	off += 4
	if nRows != 1 {
		t.Fatalf("rows %d", nRows)
	}
	row := map[string]string{}
	applied := false
	for i, col := range cols {
		n := int(int32(binary.BigEndian.Uint32(body[off:])))
		off += 4
		cell := body[off : off+n]
		off += n
		if i == 0 {
			applied = len(cell) == 1 && cell[0] == 1
		} else {
			row[col] = string(cell)
		}
	}
	return applied, row
}

func TestLightweightTransactions(t *testing.T) {
	var forwarded []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		forwarded = append(forwarded, in.Target)
		if strings.HasPrefix(in.Target, "SELECT") {
			return &kernel.Reply{Args: []string{"id", "v"}, Body: []byte("a\t1")}, nil
		}
		return &kernel.Reply{}, nil
	})
	cc := dialCass(t, Options{}, h)
	cc.startup()
	qp := []byte{0, 8, 0} // SERIAL consistency, no flags
	query := func(q string) Frame {
		return cc.rpc(OpQuery, queryBody(q, qp))
	}
	// INSERT IF NOT EXISTS applies first, then reports existing row.
	rep := query("INSERT INTO ks.t (id, v) VALUES ('a', '1') IF NOT EXISTS")
	applied, _ := parseApplied(t, rep.Body)
	if !applied {
		t.Fatal("first IF NOT EXISTS not applied")
	}
	rep = query("INSERT INTO ks.t (id, v) VALUES ('a', '2') IF NOT EXISTS")
	applied, row := parseApplied(t, rep.Body)
	if applied || row["id"] != "a" || row["v"] != "1" {
		t.Fatalf("second IF NOT EXISTS applied=%v row=%v", applied, row)
	}
	// UPDATE IF condition: wrong value does not apply (and is not
	// forwarded), right value applies.
	before := len(forwarded)
	rep = query("UPDATE ks.t SET v='9' WHERE id='a' IF v='nope'")
	applied, row = parseApplied(t, rep.Body)
	if applied || row["v"] != "1" || len(forwarded) != before {
		t.Fatalf("update if wrong applied=%v row=%v forwarded=%v", applied, row, forwarded)
	}
	rep = query("UPDATE ks.t SET v='9' WHERE id='a' IF v='1'")
	applied, _ = parseApplied(t, rep.Body)
	if !applied {
		t.Fatal("update if right not applied")
	}
	// Plain insert maintains the store; DELETE IF EXISTS sees it.
	cc.rpc(OpQuery, queryBody("INSERT INTO ks.t (id, v) VALUES ('b', '5')", []byte{0, 1, 0}))
	rep = query("DELETE FROM ks.t WHERE id='b' IF EXISTS")
	applied, _ = parseApplied(t, rep.Body)
	if !applied {
		t.Fatal("delete if exists not applied")
	}
	rep = query("DELETE FROM ks.t WHERE id='b' IF EXISTS")
	applied, row = parseApplied(t, rep.Body)
	if applied || len(row) != 0 {
		t.Fatalf("delete missing applied=%v row=%v", applied, row)
	}
	// Numeric condition comparison.
	cc.rpc(OpQuery, queryBody("INSERT INTO ks.n (id, bal) VALUES (1, 100)", []byte{0, 1, 0}))
	rep = query("UPDATE ks.n SET bal=90 WHERE id=1 IF bal >= 100")
	applied, _ = parseApplied(t, rep.Body)
	if !applied {
		t.Fatal("numeric IF not applied")
	}
	rep = query("UPDATE ks.n SET bal=0 WHERE id=1 IF bal >= 100")
	applied, row = parseApplied(t, rep.Body)
	if applied || row["bal"] != "90" {
		t.Fatalf("numeric IF second applied=%v row=%v", applied, row)
	}
}

func TestLWTConcurrentSerialization(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	const n = 8
	results := make(chan bool, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			cc := &cassClient{t: t, c: c}
			cc.startup()
			rep := cc.rpc(OpQuery, queryBody(
				"INSERT INTO ks.t (id, v) VALUES ('x', '1') IF NOT EXISTS",
				[]byte{0, 8, 0}))
			applied, _ := parseApplied(t, rep.Body)
			results <- applied
		}()
	}
	wg.Wait()
	close(results)
	appliedCount := 0
	for a := range results {
		if a {
			appliedCount++
		}
	}
	if appliedCount != 1 {
		t.Fatalf("concurrent IF NOT EXISTS applied %d times, want 1", appliedCount)
	}
}
