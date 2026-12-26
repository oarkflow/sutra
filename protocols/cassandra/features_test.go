package cassandra

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestCompressionCodecsRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	random := make([]byte, 5000)
	rng.Read(random)
	inputs := [][]byte{
		{},
		[]byte("a"),
		[]byte("hello hello hello hello hello"),
		[]byte(strings.Repeat("the quick brown fox jumps over the lazy dog. ", 200)),
		bytes.Repeat([]byte{0}, 10000),
		random,
		append([]byte(strings.Repeat("abcd", 3000)), random...),
	}
	for i, in := range inputs {
		comp := LZ4BlockCompress(in)
		out, err := LZ4BlockDecompress(comp, len(in))
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("lz4 case %d: err=%v equal=%v", i, err, bytes.Equal(out, in))
		}
		comp = SnappyBlockCompress(in)
		out, err = SnappyBlockDecompress(comp)
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("snappy case %d: err=%v equal=%v", i, err, bytes.Equal(out, in))
		}
	}
	// Repetitive input must actually shrink under both codecs.
	in := []byte(strings.Repeat("cassandra compression ", 500))
	if got := len(LZ4BlockCompress(in)); got >= len(in)/2 {
		t.Fatalf("lz4 did not compress: %d vs %d", got, len(in))
	}
	if got := len(SnappyBlockCompress(in)); got >= len(in)/2 {
		t.Fatalf("snappy did not compress: %d vs %d", got, len(in))
	}
	// Known vectors from the format specs.
	// Snappy: varint(5) + literal tag (4<<2) + "hello".
	out, err := SnappyBlockDecompress([]byte{5, 16, 'h', 'e', 'l', 'l', 'o'})
	if err != nil || string(out) != "hello" {
		t.Fatalf("snappy vector: %q %v", out, err)
	}
	// LZ4: token 0x50 + "hello" (literals-only final sequence).
	out, err = LZ4BlockDecompress([]byte{0x50, 'h', 'e', 'l', 'l', 'o'}, 5)
	if err != nil || string(out) != "hello" {
		t.Fatalf("lz4 vector: %q %v", out, err)
	}
	// LZ4 with a match: literals "abcd", offset 4, match len 8
	// (token 0x44), then final literals token 0x00.
	out, err = LZ4BlockDecompress([]byte{0x44, 'a', 'b', 'c', 'd', 4, 0, 0x00}, 12)
	if err != nil || string(out) != "abcdabcdabcd" {
		t.Fatalf("lz4 match vector: %q %v", out, err)
	}
	// Corrupt inputs error rather than panic.
	if _, err := LZ4BlockDecompress([]byte{0x44, 'a'}, 10); err == nil {
		t.Fatal("lz4 truncated accepted")
	}
	if _, err := SnappyBlockDecompress([]byte{9, 16, 'h'}); err == nil {
		t.Fatal("snappy truncated accepted")
	}
}

// qpOne is query parameters: consistency ONE, no flags.
var qpOne = []byte{0, 1, 0}

func batchBody(batchType byte, entries []struct {
	kind   byte
	query  string
	id     []byte
	values []string
}, consistency uint16) []byte {
	b := []byte{batchType}
	b = binary.BigEndian.AppendUint16(b, uint16(len(entries)))
	for _, e := range entries {
		b = append(b, e.kind)
		if e.kind == 0 {
			b = writeLongString(b, e.query)
		} else {
			b = binary.BigEndian.AppendUint16(b, uint16(len(e.id)))
			b = append(b, e.id...)
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.values)))
		for _, v := range e.values {
			b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
			b = append(b, v...)
		}
	}
	b = binary.BigEndian.AppendUint16(b, consistency)
	b = append(b, 0) // flags
	return b
}

func TestBatchWire(t *testing.T) {
	type call struct {
		query string
		args  []string
		meta  map[string]string
	}
	var calls []call
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		calls = append(calls, call{in.Target, in.Args, in.Metadata})
		return &kernel.Reply{}, nil
	})
	cc := dialCass(t, Options{}, h)
	if rep := cc.startup(); rep.Opcode != OpReady {
		t.Fatalf("startup 0x%02x", rep.Opcode)
	}
	// Prepare one statement to reference from the batch.
	rep := cc.rpc(OpPrepare, writeLongString(nil, "INSERT INTO ks.t (id, v) VALUES (?, ?)"))
	if rep.Opcode != OpResult {
		t.Fatalf("prepare 0x%02x %v", rep.Opcode, rep.Body)
	}
	off := 4 // result kind
	idLen := int(binary.BigEndian.Uint16(rep.Body[off:]))
	off += 2
	preparedID := rep.Body[off : off+idLen]

	entries := []struct {
		kind   byte
		query  string
		id     []byte
		values []string
	}{
		{0, "INSERT INTO ks.t (id, v) VALUES ('a', '1')", nil, nil},
		{1, "", preparedID, []string{"b", "2"}},
		{0, "UPDATE ks.t SET v='3' WHERE id='c'", nil, nil},
	}
	rep = cc.rpc(OpBatch, batchBody(0, entries, 4)) // logged, QUORUM
	if rep.Opcode != OpResult || binary.BigEndian.Uint32(rep.Body) != resultVoid {
		t.Fatalf("batch reply 0x%02x %v", rep.Opcode, rep.Body)
	}
	if len(calls) != 3 {
		t.Fatalf("handler calls %d", len(calls))
	}
	if calls[1].query != "INSERT INTO ks.t (id, v) VALUES (?, ?)" ||
		fmt.Sprint(calls[1].args) != "[b 2]" {
		t.Fatalf("prepared batch call %+v", calls[1])
	}
	for i, c := range calls {
		if c.meta["batch_type"] != "logged" || c.meta["consistency"] != "QUORUM" ||
			c.meta["batch_index"] != fmt.Sprint(i) || c.meta["batch_size"] != "3" {
			t.Fatalf("call %d meta %v", i, c.meta)
		}
	}
	// Counter batch.
	calls = nil
	rep = cc.rpc(OpBatch, batchBody(2, entries[:1], 1))
	if rep.Opcode != OpResult || len(calls) != 1 || calls[0].meta["batch_type"] != "counter" {
		t.Fatalf("counter batch 0x%02x calls %+v", rep.Opcode, calls)
	}
	// Unprepared id in batch -> UNPREPARED error, nothing executed.
	calls = nil
	bad := []struct {
		kind   byte
		query  string
		id     []byte
		values []string
	}{{1, "", []byte("0123456789abcdef"), []string{"x"}}}
	rep = cc.rpc(OpBatch, batchBody(1, bad, 1))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnprepared {
		t.Fatalf("unprepared batch 0x%02x %v", rep.Opcode, rep.Body)
	}
	if len(calls) != 0 {
		t.Fatalf("handler ran for unprepared batch: %+v", calls)
	}
}

func TestCompressionNegotiationWire(t *testing.T) {
	for _, algo := range []string{"lz4", "snappy"} {
		h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
			return &kernel.Reply{Args: []string{"v"}, Body: []byte(strings.Repeat("compressible-row\t", 50))}, nil
		})
		cc := dialCass(t, Options{}, h)
		rep := cc.rpc(OpStartup, EncodeStringMap(map[string]string{
			"CQL_VERSION": "3.4.5", "COMPRESSION": algo,
		}))
		if rep.Opcode != OpReady || rep.Flags&flagCompression != 0 {
			t.Fatalf("%s startup reply opcode 0x%02x flags 0x%02x", algo, rep.Opcode, rep.Flags)
		}
		// Send a compressed QUERY; expect a compressed RESULT.
		cc.stream++
		body := queryBody("SELECT v FROM ks.t", qpOne)
		frame := EncodeFrame(Frame{Version: 4, Flags: flagCompression, Stream: cc.stream,
			Opcode: OpQuery, Body: compressBody(algo, body)})
		if _, err := cc.c.Write(frame); err != nil {
			t.Fatal(err)
		}
		rep, err := DecodeFrame(cc.c)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Flags&flagCompression == 0 {
			t.Fatalf("%s reply not compressed, flags 0x%02x", algo, rep.Flags)
		}
		plain, err := decompressBody(algo, rep.Body)
		if err != nil {
			t.Fatalf("%s decompress reply: %v", algo, err)
		}
		cols, rows, _ := parseRowsResult(t, plain)
		if len(cols) != 1 || len(rows) != 1 || !strings.HasPrefix(rows[0][0], "compressible-row") {
			t.Fatalf("%s rows %v %v", algo, cols, rows)
		}
	}
	// Unsupported compression is a protocol error at STARTUP.
	cc := dialCass(t, Options{}, nil)
	rep := cc.rpc(OpStartup, EncodeStringMap(map[string]string{
		"CQL_VERSION": "3.4.5", "COMPRESSION": "zstd",
	}))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errProtocol {
		t.Fatalf("zstd startup 0x%02x %v", rep.Opcode, rep.Body)
	}
	// Compressed frame without negotiation is a protocol error.
	cc2 := dialCass(t, Options{}, nil)
	if rep := cc2.startup(); rep.Opcode != OpReady {
		t.Fatalf("startup 0x%02x", rep.Opcode)
	}
	cc2.stream++
	cc2.c.Write(EncodeFrame(Frame{Version: 4, Flags: flagCompression, Stream: cc2.stream,
		Opcode: OpQuery, Body: []byte{1, 2, 3}}))
	rep, err := DecodeFrame(cc2.c)
	if err != nil || rep.Opcode != OpError {
		t.Fatalf("unnegotiated compressed frame: 0x%02x %v", rep.Opcode, err)
	}
}

func TestConsistencyEnforcement(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"v"}, Body: []byte("1")}, nil
	})
	// MinConsistency QUORUM rejects ONE with Unavailable.
	cc := dialCass(t, Options{MinConsistency: ConsistencyQuorum}, h)
	cc.startup()
	rep := cc.rpc(OpQuery, queryBody("SELECT v FROM ks.t", qpOne))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnavailable {
		t.Fatalf("ONE under min QUORUM: 0x%02x %v", rep.Opcode, rep.Body)
	}
	rep = cc.rpc(OpQuery, queryBody("SELECT v FROM ks.t", []byte{0, 4, 0}))
	if rep.Opcode != OpResult {
		t.Fatalf("QUORUM query: 0x%02x %v", rep.Opcode, rep.Body)
	}
	// Hook sees level+op and can reject.
	var seen []string
	opts := Options{ConsistencyCheck: func(level ConsistencyLevel, op string) error {
		seen = append(seen, op+":"+level.String())
		if level == ConsistencyAll {
			return errors.New("ALL not available in this deployment")
		}
		return nil
	}}
	cc2 := dialCass(t, opts, h)
	cc2.startup()
	rep = cc2.rpc(OpQuery, queryBody("SELECT v FROM ks.t", []byte{0, 5, 0}))
	if rep.Opcode != OpError || !strings.Contains(string(rep.Body), "ALL not available") {
		t.Fatalf("hook rejection: 0x%02x %v", rep.Opcode, rep.Body)
	}
	rep = cc2.rpc(OpBatch, batchBody(1, []struct {
		kind   byte
		query  string
		id     []byte
		values []string
	}{{0, "INSERT INTO ks.t (v) VALUES ('x')", nil, nil}}, 1))
	if rep.Opcode != OpResult {
		t.Fatalf("batch under hook: 0x%02x %v", rep.Opcode, rep.Body)
	}
	if fmt.Sprint(seen) != "[query:ALL batch:ONE]" {
		t.Fatalf("hook calls %v", seen)
	}
}

func TestRolesAuthorization(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"v"}, Body: []byte("1")}, nil
	})
	opts := Options{Roles: map[string]Role{
		"reader": {Password: "pw1", Permissions: []string{"SELECT@ks1"}},
		"writer": {Password: "pw2", Permissions: []string{"SELECT", "MODIFY@ks1"}},
	}}
	cc := dialCass(t, opts, h)
	if rep := cc.startup(); rep.Opcode != OpAuthenticate {
		t.Fatalf("startup 0x%02x, want AUTHENTICATE", rep.Opcode)
	}
	// Query before auth is unauthorized.
	rep := cc.rpc(OpQuery, queryBody("SELECT v FROM ks1.t", qpOne))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("pre-auth query 0x%02x %v", rep.Opcode, rep.Body)
	}
	auth := func(user, pass string) Frame {
		token := "\x00" + user + "\x00" + pass
		body := binary.BigEndian.AppendUint32(nil, uint32(len(token)))
		body = append(body, token...)
		return cc.rpc(OpAuthResponse, body)
	}
	if rep := auth("reader", "wrong"); rep.Opcode != OpError {
		t.Fatalf("bad password 0x%02x", rep.Opcode)
	}
	if rep := auth("reader", "pw1"); rep.Opcode != OpAuthSuccess {
		t.Fatalf("reader auth 0x%02x %v", rep.Opcode, rep.Body)
	}
	// Allowed: SELECT on ks1. Denied: SELECT on ks2, INSERT anywhere.
	if rep := cc.rpc(OpQuery, queryBody("SELECT v FROM ks1.t", qpOne)); rep.Opcode != OpResult {
		t.Fatalf("reader select ks1 0x%02x %v", rep.Opcode, rep.Body)
	}
	rep = cc.rpc(OpQuery, queryBody("SELECT v FROM ks2.t", qpOne))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("reader select ks2 0x%02x %v", rep.Opcode, rep.Body)
	}
	rep = cc.rpc(OpQuery, queryBody("INSERT INTO ks1.t (v) VALUES ('x')", qpOne))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("reader insert 0x%02x %v", rep.Opcode, rep.Body)
	}
	// USE ks1 then unqualified SELECT is allowed; USE ks2 is not.
	if rep := cc.rpc(OpQuery, queryBody("USE ks1", qpOne)); rep.Opcode != OpResult {
		t.Fatalf("reader USE ks1 0x%02x %v", rep.Opcode, rep.Body)
	}
	if rep := cc.rpc(OpQuery, queryBody("SELECT v FROM t", qpOne)); rep.Opcode != OpResult {
		t.Fatalf("reader unqualified select in ks1 0x%02x %v", rep.Opcode, rep.Body)
	}
	rep = cc.rpc(OpQuery, queryBody("USE ks2", qpOne))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("reader USE ks2 0x%02x %v", rep.Opcode, rep.Body)
	}
	// Batch containing a denied statement executes nothing.
	rep = cc.rpc(OpBatch, batchBody(0, []struct {
		kind   byte
		query  string
		id     []byte
		values []string
	}{
		{0, "SELECT v FROM ks1.t", nil, nil},
		{0, "DELETE FROM ks1.t WHERE id='x'", nil, nil},
	}, 1))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("reader batch 0x%02x %v", rep.Opcode, rep.Body)
	}
}
