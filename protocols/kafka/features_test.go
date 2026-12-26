package kafka

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// --- compression --------------------------------------------------------------

func TestKafkaCompressionCodecs(t *testing.T) {
	if got := xxhash32(nil, 0); got != 0x02CC5D05 {
		t.Fatalf("xxhash32 empty = %#x, want 0x02cc5d05", got)
	}
	payloads := [][]byte{
		[]byte("x"),
		[]byte(strings.Repeat("the quick brown fox jumps over the lazy dog. ", 200)),
		make([]byte, 200000), // zeros: highly compressible, multi-block
	}
	// Deterministic pseudo-random payload (incompressible-ish).
	rnd := make([]byte, 5000)
	state := uint32(12345)
	for i := range rnd {
		state = state*1664525 + 1013904223
		rnd[i] = byte(state >> 24)
	}
	payloads = append(payloads, rnd)

	for _, codec := range []int16{CompressionGzip, CompressionSnappy, CompressionLZ4} {
		for i, payload := range payloads {
			raw := EncodeRecordBatchWithOptions(
				[]Record{{Key: []byte("k"), Value: payload}},
				BatchOptions{Compression: codec})
			rb, err := DecodeRecordBatch(raw)
			if err != nil {
				t.Fatalf("codec %d payload %d decode: %v", codec, i, err)
			}
			if rb.Compression != codec || len(rb.Records) != 1 ||
				string(rb.Records[0].Value) != string(payload) {
				t.Fatalf("codec %d payload %d round-trip mismatch", codec, i)
			}
			if codec != CompressionNone && len(payload) > 1000 && len(raw) >= len(payload) &&
				i != len(payloads)-1 {
				t.Fatalf("codec %d payload %d did not compress: %d >= %d", codec, i, len(raw), len(payload))
			}
		}
	}
	// Direct block codec round-trips, incl. overlapping copies.
	for _, payload := range payloads {
		if out, err := snappyBlockDecode(snappyBlockEncode(payload)); err != nil || string(out) != string(payload) {
			t.Fatalf("snappy block round-trip err %v", err)
		}
		if out, err := lz4BlockDecode(lz4BlockEncode(payload), nil); err != nil || string(out) != string(payload) {
			t.Fatalf("lz4 block round-trip err %v", err)
		}
		if out, err := snappyXerialDecode(snappyXerialEncode(payload)); err != nil || string(out) != string(payload) {
			t.Fatalf("xerial round-trip err %v", err)
		}
		if out, err := lz4FrameDecode(lz4FrameEncode(payload)); err != nil || string(out) != string(payload) {
			t.Fatalf("lz4 frame round-trip err %v", err)
		}
	}
}

func TestKafkaCompressedProduceFetch(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	for _, codec := range []int16{CompressionGzip, CompressionSnappy, CompressionLZ4} {
		topic := fmt.Sprintf("compressed-%d", codec)
		value := strings.Repeat("compressible-value-", 50)
		res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
			produceBody(8, topic, 0, 1, EncodeRecordBatchWithOptions(
				[]Record{{Value: []byte(value)}}, BatchOptions{Compression: codec}))))
		if res.errCode != 0 {
			t.Fatalf("codec %d produce err %d", codec, res.errCode)
		}
		fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
			fetchBody(11, topic, 0, 0, 0, 1)))
		if vals := recordValues(t, fr.records); len(vals) != 1 || vals[0] != value {
			t.Fatalf("codec %d fetch values mismatch", codec)
		}
		// Stored/returned compressed: batch attributes carry codec.
		rb, err := DecodeRecordBatch(fr.records)
		if err != nil || rb.Compression != codec {
			t.Fatalf("codec %d fetched batch compression = %v err %v", codec, rb, err)
		}
	}
}

// --- consumer groups ------------------------------------------------------------

func joinGroupBody(version int16, group, member string) []byte {
	w := &ktestWriter{}
	w.str(group)
	w.i32(10000) // session timeout
	if version >= 1 {
		w.i32(10000) // rebalance timeout
	}
	w.str(member)
	w.str("consumer")
	w.arrayLen(1)
	w.str("range")
	w.bytes([]byte("metadata-" + member))
	return w.b
}

type joinResult struct {
	errCode    int16
	generation int32
	protocol   string
	leader     string
	member     string
	members    []string
}

func parseJoinResponse(t *testing.T, version int16, r *ktestReader) joinResult {
	t.Helper()
	if version >= 1 {
		_ = r.i32() // throttle
	}
	res := joinResult{errCode: r.i16(), generation: r.i32()}
	res.protocol = r.str()
	res.leader = r.str()
	res.member = r.str()
	for n := r.arrayLen(); n > 0; n-- {
		res.members = append(res.members, r.str())
		_ = r.bytes()
	}
	r.done()
	return res
}

func syncGroupBody(group string, generation int32, member string, assignments map[string][]byte) []byte {
	w := &ktestWriter{}
	w.str(group)
	w.i32(generation)
	w.str(member)
	w.arrayLen(len(assignments))
	for id, data := range assignments {
		w.str(id)
		w.bytes(data)
	}
	return w.b
}

func parseSyncResponse(t *testing.T, version int16, r *ktestReader) (int16, []byte) {
	t.Helper()
	if version >= 1 {
		_ = r.i32()
	}
	errCode := r.i16()
	assignment := r.bytes()
	r.done()
	return errCode, assignment
}

func heartbeatBody(group string, generation int32, member string) []byte {
	w := &ktestWriter{}
	w.str(group)
	w.i32(generation)
	w.str(member)
	return w.b
}

func parseErrResponse(t *testing.T, version int16, r *ktestReader) int16 {
	t.Helper()
	if version >= 1 {
		_ = r.i32() // throttle
	}
	errCode := r.i16()
	r.done()
	return errCode
}

func TestKafkaConsumerGroupFlow(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	// FindCoordinator for group and transaction types.
	for version := int16(0); version <= 2; version++ {
		w := &ktestWriter{}
		w.str("g1")
		if version >= 1 {
			w.i8(0)
		}
		r := kc.roundTrip(APIFindCoordinator, version, w.b)
		if version >= 1 {
			_ = r.i32()
		}
		if code := r.i16(); code != 0 {
			t.Fatalf("findcoordinator v%d err %d", version, code)
		}
		_ = r.i32() // node id
		if host := r.str(); host == "" {
			t.Fatalf("findcoordinator v%d empty host", version)
		}
		if port := r.i32(); port == 0 {
			t.Fatalf("findcoordinator v%d zero port", version)
		}
		r.done()
	}

	// A joins (leader), B joins (generation bumps).
	joinA := parseJoinResponse(t, 4, kc.roundTrip(APIJoinGroup, 4, joinGroupBody(4, "g1", "member-a")))
	if joinA.errCode != 0 || joinA.leader != "member-a" || len(joinA.members) != 1 {
		t.Fatalf("join A: %+v", joinA)
	}
	joinB := parseJoinResponse(t, 4, kc.roundTrip(APIJoinGroup, 4, joinGroupBody(4, "g1", "member-b")))
	if joinB.errCode != 0 || joinB.leader != "member-a" || len(joinB.members) != 0 {
		t.Fatalf("join B: %+v", joinB)
	}
	if joinB.generation != joinA.generation+1 {
		t.Fatalf("generations A=%d B=%d", joinA.generation, joinB.generation)
	}
	// A's heartbeat at the old generation: rebalance in progress.
	if code := parseErrResponse(t, 2, kc.roundTrip(APIHeartbeat, 2,
		heartbeatBody("g1", joinA.generation, "member-a"))); code != ErrRebalanceInProgress {
		t.Fatalf("stale heartbeat err = %d, want %d", code, ErrRebalanceInProgress)
	}
	// A rejoins at the new generation and sees both members.
	joinA2 := parseJoinResponse(t, 4, kc.roundTrip(APIJoinGroup, 4, joinGroupBody(4, "g1", "member-a")))
	if joinA2.generation != joinB.generation || len(joinA2.members) != 2 {
		t.Fatalf("rejoin A: %+v", joinA2)
	}
	// B syncs before leader: retry signal. Then leader syncs
	// assignments; B receives its assignment verbatim.
	if code, _ := parseSyncResponse(t, 2, kc.roundTrip(APISyncGroup, 2,
		syncGroupBody("g1", joinB.generation, "member-b", nil))); code != ErrRebalanceInProgress {
		t.Fatalf("early sync err = %d", code)
	}
	assignments := map[string][]byte{"member-a": []byte("assign-a"), "member-b": []byte("assign-b")}
	if code, got := parseSyncResponse(t, 2, kc.roundTrip(APISyncGroup, 2,
		syncGroupBody("g1", joinA2.generation, "member-a", assignments))); code != 0 || string(got) != "assign-a" {
		t.Fatalf("leader sync = %d %q", code, got)
	}
	if code, got := parseSyncResponse(t, 2, kc.roundTrip(APISyncGroup, 2,
		syncGroupBody("g1", joinB.generation, "member-b", nil))); code != 0 || string(got) != "assign-b" {
		t.Fatalf("member sync = %d %q", code, got)
	}
	if code := parseErrResponse(t, 2, kc.roundTrip(APIHeartbeat, 2,
		heartbeatBody("g1", joinB.generation, "member-b"))); code != 0 {
		t.Fatalf("heartbeat err = %d", code)
	}

	// Offset commit (v5) + fetch (v5, and null-topics v1).
	w := &ktestWriter{}
	w.str("g1")
	w.i32(joinB.generation)
	w.str("member-b")
	w.arrayLen(1)
	w.str("orders")
	w.arrayLen(1)
	w.i32(0)
	w.i64(42)
	w.nullableStr("meta", false)
	r := kc.roundTrip(APIOffsetCommit, 5, w.b)
	_ = r.i32()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("offsetcommit topics %d", n)
	}
	_ = r.str()
	_ = r.arrayLen()
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("offsetcommit err %d", code)
	}
	r.done()

	fetchOffset := func(version int16, all bool) int64 {
		w := &ktestWriter{}
		w.str("g1")
		if all {
			w.i32(-1) // null topics
		} else {
			w.arrayLen(1)
			w.str("orders")
			w.arrayLen(1)
			w.i32(0)
		}
		r := kc.roundTrip(APIOffsetFetch, version, w.b)
		if version >= 2 {
			_ = r.i32()
		}
		if n := r.arrayLen(); n != 1 {
			t.Fatalf("offsetfetch topics %d", n)
		}
		_ = r.str()
		if n := r.arrayLen(); n != 1 {
			t.Fatalf("offsetfetch partitions %d", n)
		}
		_ = r.i32()
		offset := r.i64()
		if version >= 5 {
			_ = r.i32() // committed leader epoch
		}
		_, _ = r.nullableStr()
		if code := r.i16(); code != 0 {
			t.Fatalf("offsetfetch err %d", code)
		}
		r.done()
		return offset
	}
	if got := fetchOffset(5, false); got != 42 {
		t.Fatalf("committed offset = %d, want 42", got)
	}
	if got := fetchOffset(1, true); got != 42 {
		t.Fatalf("committed offset (all) = %d, want 42", got)
	}

	// Leave: B's heartbeat then reports unknown member.
	w = &ktestWriter{}
	w.str("g1")
	w.str("member-b")
	if code := parseErrResponse(t, 2, kc.roundTrip(APILeaveGroup, 2, w.b)); code != 0 {
		t.Fatalf("leave err = %d", code)
	}
	if code := parseErrResponse(t, 2, kc.roundTrip(APIHeartbeat, 2,
		heartbeatBody("g1", joinB.generation, "member-b"))); code != ErrUnknownMemberID {
		t.Fatalf("heartbeat after leave err = %d", code)
	}
}

// --- transactions -----------------------------------------------------------------

func txnProduceBody(txnID, topic string, records []byte) []byte {
	w := &ktestWriter{}
	w.nullableStr(txnID, false)
	w.i16(1)
	w.i32(5000)
	w.arrayLen(1)
	w.str(topic)
	w.arrayLen(1)
	w.i32(0)
	w.bytes(records)
	return w.b
}

type fetchFullResult struct {
	throttle      int32
	topErr        int16
	sessionID     int32
	errCode       int16
	highWatermark int64
	lastStable    int64
	aborted       []abortedTxn
	records       []byte
	partitions    int
}

func fetchBodyFull(topic string, offset int64, isolation int8, sessionID, epoch int32, withTopic bool) []byte {
	w := &ktestWriter{}
	w.i32(-1)
	w.i32(0) // max wait
	w.i32(1) // min bytes
	w.i32(1 << 20)
	w.i8(isolation)
	w.i32(sessionID)
	w.i32(epoch)
	if withTopic {
		w.arrayLen(1)
		w.str(topic)
		w.arrayLen(1)
		w.i32(0)
		w.i32(-1) // current leader epoch (v11)
		w.i64(offset)
		w.i64(-1) // log start offset
		w.i32(1 << 20)
	} else {
		w.arrayLen(0)
	}
	w.arrayLen(0) // forgotten
	w.str("")     // rack id
	return w.b
}

func parseFetchFull(t *testing.T, r *ktestReader) fetchFullResult {
	t.Helper()
	res := fetchFullResult{throttle: r.i32(), topErr: r.i16(), sessionID: r.i32()}
	n := r.arrayLen()
	if n == 0 {
		r.done()
		return res
	}
	if n != 1 {
		t.Fatalf("fetch topics = %d", n)
	}
	_ = r.str()
	m := r.arrayLen()
	res.partitions = m
	if m == 0 {
		r.done()
		return res
	}
	_ = r.i32()
	res.errCode = r.i16()
	res.highWatermark = r.i64()
	res.lastStable = r.i64()
	_ = r.i64() // log start
	if an := r.arrayLen(); an > 0 {
		for i := 0; i < an; i++ {
			res.aborted = append(res.aborted, abortedTxn{producerID: r.i64(), firstOffset: r.i64()})
		}
	}
	_ = r.i32() // preferred replica
	res.records = r.bytes()
	r.done()
	return res
}

func initProducer(t *testing.T, kc *ktestClient, txnID string) (int64, int16) {
	t.Helper()
	w := &ktestWriter{}
	w.nullableStr(txnID, txnID == "")
	w.i32(60000)
	r := kc.roundTrip(APIInitProducerID, 1, w.b)
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("initproducer err %d", code)
	}
	pid, epoch := r.i64(), r.i16()
	r.done()
	return pid, epoch
}

func TestKafkaTransactions(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	pid, epoch := initProducer(t, kc, "txn-1")

	addPartitions := func() {
		w := &ktestWriter{}
		w.str("txn-1")
		w.i64(pid)
		w.i16(epoch)
		w.arrayLen(1)
		w.str("tx-topic")
		w.arrayLen(1)
		w.i32(0)
		r := kc.roundTrip(APIAddPartitionsToTxn, 1, w.b)
		_ = r.i32()
		_ = r.arrayLen()
		_ = r.str()
		_ = r.arrayLen()
		_ = r.i32()
		if code := r.i16(); code != 0 {
			t.Fatalf("addpartitions err %d", code)
		}
		r.done()
	}
	endTxn := func(commit bool) {
		w := &ktestWriter{}
		w.str("txn-1")
		w.i64(pid)
		w.i16(epoch)
		w.bool(commit)
		if code := parseErrResponse(t, 1, kc.roundTrip(APIEndTxn, 1, w.b)); code != 0 {
			t.Fatalf("endtxn err %d", code)
		}
	}
	// Sequences increase across transactions (idempotent dedup).
	txnBatch := func(value string, seq int32) []byte {
		return EncodeRecordBatchWithOptions([]Record{{Value: []byte(value)}},
			BatchOptions{ProducerID: pid, ProducerEpoch: epoch, HasProducer: true,
				BaseSequence: seq, Transactional: true})
	}
	fetchRC := func(offset int64) fetchFullResult {
		return parseFetchFull(t, kc.roundTrip(APIFetch, 11,
			fetchBodyFull("tx-topic", offset, 1, 0, -1, true)))
	}

	// Produce without registering the partition: invalid txn state.
	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		txnProduceBody("txn-1", "tx-topic", txnBatch("early", 0))))
	if res.errCode != ErrInvalidTxnState {
		t.Fatalf("unregistered txn produce err = %d", res.errCode)
	}

	// Abort path: pending invisible to read_committed, aborted
	// listed after abort, marker appended (HW includes it).
	addPartitions()
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		txnProduceBody("txn-1", "tx-topic", txnBatch("aborted-value", 0))))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("txn produce: %+v", res)
	}
	fr := fetchRC(0)
	if len(fr.records) != 0 || fr.lastStable != 0 || fr.highWatermark != 1 {
		t.Fatalf("read_committed pending fetch: %+v records %d", fr, len(fr.records))
	}
	endTxn(false)
	fr = fetchRC(0)
	if len(fr.records) != 0 || len(fr.aborted) != 1 || fr.aborted[0].producerID != pid ||
		fr.highWatermark != 2 {
		t.Fatalf("read_committed aborted fetch: %+v", fr)
	}
	// read_uncommitted sees data + abort marker.
	fr = parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("tx-topic", 0, 0, 0, -1, true)))
	if vals := recordValues(t, fr.records); len(vals) != 2 || vals[0] != "aborted-value" {
		t.Fatalf("read_uncommitted values = %q", vals)
	}

	// Commit path with staged group offsets.
	addPartitions()
	w := &ktestWriter{}
	w.str("txn-1")
	w.i64(pid)
	w.i16(epoch)
	w.str("tx-group")
	if code := parseErrResponse(t, 1, kc.roundTrip(APIAddOffsetsToTxn, 1, w.b)); code != 0 {
		t.Fatalf("addoffsets err %d", code)
	}
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		txnProduceBody("txn-1", "tx-topic", txnBatch("committed-value", 1))))
	if res.errCode != 0 || res.baseOffset != 2 {
		t.Fatalf("txn produce 2: %+v", res)
	}
	// Stage an offset commit inside the transaction.
	w = &ktestWriter{}
	w.str("tx-group")
	w.i32(-1)
	w.str("")
	w.arrayLen(1)
	w.str("tx-topic")
	w.arrayLen(1)
	w.i32(0)
	w.i64(3)
	w.nullableStr("", true)
	r := kc.roundTrip(APIOffsetCommit, 5, w.b)
	_ = r.i32()
	_ = r.arrayLen()
	_ = r.str()
	_ = r.arrayLen()
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("staged offsetcommit err %d", code)
	}
	r.done()
	offsetFetch := func() int64 {
		w := &ktestWriter{}
		w.str("tx-group")
		w.arrayLen(1)
		w.str("tx-topic")
		w.arrayLen(1)
		w.i32(0)
		r := kc.roundTrip(APIOffsetFetch, 5, w.b)
		_ = r.i32()
		_ = r.arrayLen()
		_ = r.str()
		_ = r.arrayLen()
		_ = r.i32()
		offset := r.i64()
		_ = r.i32()
		_, _ = r.nullableStr()
		_ = r.i16()
		r.done()
		return offset
	}
	if got := offsetFetch(); got != -1 {
		t.Fatalf("staged offset visible before commit: %d", got)
	}
	endTxn(true)
	if got := offsetFetch(); got != 3 {
		t.Fatalf("offset after commit = %d, want 3", got)
	}
	fr = fetchRC(2)
	if vals := recordValues(t, fr.records); len(vals) != 1 || vals[0] != "committed-value" {
		t.Fatalf("read_committed committed values = %q", vals)
	}
	if fr.highWatermark != 4 { // data at 2, commit marker at 3
		t.Fatalf("high watermark after commit = %d, want 4", fr.highWatermark)
	}
}

// --- SASL -------------------------------------------------------------------------

func saslHandshake(t *testing.T, kc *ktestClient, mechanism string) int16 {
	t.Helper()
	w := &ktestWriter{}
	w.str(mechanism)
	r := kc.roundTrip(APISaslHandshake, 1, w.b)
	code := r.i16()
	for n := r.arrayLen(); n > 0; n-- {
		_ = r.str()
	}
	r.done()
	return code
}

func saslAuthenticate(t *testing.T, kc *ktestClient, auth []byte) (int16, []byte) {
	t.Helper()
	w := &ktestWriter{}
	w.bytes(auth)
	r := kc.roundTrip(APISaslAuthenticate, 1, w.b)
	code := r.i16()
	_, _ = r.nullableStr()
	resp := r.bytes()
	r.done()
	return code, resp
}

func TestKafkaSASLPlainAndScram(t *testing.T) {
	addr := serveKafka(t, Options{SASLUsers: map[string]string{"alice": "wonderland"}})

	// Unauthenticated API request: connection closed.
	kc := dialKafka(t, addr)
	kc.send(APIMetadata, 9, metadataBody(9, []string{"x"}, true))
	_ = kc.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ReadFrame(kc.c); err == nil {
		t.Fatal("unauthenticated metadata request was answered")
	}

	// PLAIN: wrong password rejected, right one accepted.
	kc = dialKafka(t, addr)
	if code := saslHandshake(t, kc, "GSSAPI"); code != ErrUnsupportedSaslMechanism {
		t.Fatalf("unsupported mechanism err = %d", code)
	}
	if code := saslHandshake(t, kc, "PLAIN"); code != 0 {
		t.Fatalf("plain handshake err = %d", code)
	}
	if code, _ := saslAuthenticate(t, kc, []byte("\x00alice\x00wrong")); code != ErrSaslAuthenticationFailed {
		t.Fatalf("plain wrong password err = %d", code)
	}
	if code, _ := saslAuthenticate(t, kc, []byte("\x00alice\x00wonderland")); code != 0 {
		t.Fatalf("plain auth err = %d", code)
	}
	md := parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9, metadataBody(9, []string{"after-auth"}, true)))
	if md.topicErr["after-auth"] != 0 {
		t.Fatalf("metadata after PLAIN auth: %+v", md.topicErr)
	}

	// SCRAM-SHA-256 full exchange.
	kc = dialKafka(t, addr)
	if code := saslHandshake(t, kc, "SCRAM-SHA-256"); code != 0 {
		t.Fatalf("scram handshake err = %d", code)
	}
	clientNonce := "clientnonce123"
	clientFirstBare := "n=alice,r=" + clientNonce
	code, serverFirst := saslAuthenticate(t, kc, []byte("n,,"+clientFirstBare))
	if code != 0 {
		t.Fatalf("scram client-first err = %d", code)
	}
	attrs := parseSCRAMAttrs(string(serverFirst))
	salt, err := base64.StdEncoding.DecodeString(attrs["s"])
	if err != nil {
		t.Fatal(err)
	}
	iterations := 0
	fmt.Sscanf(attrs["i"], "%d", &iterations)
	salted := pbkdf2SHA256([]byte("wonderland"), salt, iterations)
	clientKey := hmacSHA256(salted, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	clientFinalWithoutProof := "c=biws,r=" + attrs["r"]
	authMessage := clientFirstBare + "," + string(serverFirst) + "," + clientFinalWithoutProof
	clientSignature := hmacSHA256(storedKey[:], []byte(authMessage))
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ clientSignature[i]
	}
	clientFinal := clientFinalWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
	code, serverFinal := saslAuthenticate(t, kc, []byte(clientFinal))
	if code != 0 {
		t.Fatalf("scram client-final err = %d", code)
	}
	serverKey := hmacSHA256(salted, []byte("Server Key"))
	wantVerifier := "v=" + base64.StdEncoding.EncodeToString(hmacSHA256(serverKey, []byte(authMessage)))
	if string(serverFinal) != wantVerifier {
		t.Fatalf("scram server-final = %q, want %q", serverFinal, wantVerifier)
	}
	_ = hmac.Equal // (verifier compared as string above)
	md = parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9, metadataBody(9, []string{"scram-topic"}, true)))
	if md.topicErr["scram-topic"] != 0 {
		t.Fatalf("metadata after SCRAM auth: %+v", md.topicErr)
	}
}

// --- TLS, fetch sessions, quotas ---------------------------------------------------

func TestKafkaTLS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ServeTLS("127.0.0.1:0", nil, Options{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := ServeTLS("127.0.0.1:0", nil, Options{}); err == nil {
		t.Fatal("ServeTLS without TLSConfig must error")
	}
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test cert
	if err != nil {
		t.Fatal(err)
	}
	kc := &ktestClient{t: t, c: c}
	t.Cleanup(func() { c.Close() })
	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "tls-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("secret")}}))))
	if res.errCode != 0 {
		t.Fatalf("tls produce err %d", res.errCode)
	}
}

func TestKafkaFetchSession(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	_ = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "session-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("one")}}))))

	// Create session (id 0, epoch 0).
	fr := parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("session-topic", 0, 0, 0, 0, true)))
	if fr.topErr != 0 || fr.sessionID == 0 {
		t.Fatalf("session create: %+v", fr)
	}
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[one]" {
		t.Fatalf("session first fetch = %v", vals)
	}
	sessionID := fr.sessionID

	_ = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "session-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("two")}}))))

	// Incremental fetch: no topics, cached partition + advanced offset.
	fr = parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("", 0, 0, sessionID, 1, false)))
	if fr.topErr != 0 || fr.sessionID != sessionID {
		t.Fatalf("incremental fetch: %+v", fr)
	}
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[two]" {
		t.Fatalf("incremental fetch values = %v, want [two]", vals)
	}
	// Nothing new: empty incremental response.
	fr = parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("", 0, 0, sessionID, 2, false)))
	if fr.partitions != 0 {
		t.Fatalf("empty incremental fetch partitions = %d", fr.partitions)
	}
	// Wrong epoch and unknown session errors.
	fr = parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("", 0, 0, sessionID, 99, false)))
	if fr.topErr != ErrInvalidFetchSessionEpoch {
		t.Fatalf("wrong epoch top err = %d", fr.topErr)
	}
	fr = parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("", 0, 0, 424242, 1, false)))
	if fr.topErr != ErrFetchSessionIDNotFound {
		t.Fatalf("unknown session top err = %d", fr.topErr)
	}
}

func TestKafkaQuotas(t *testing.T) {
	addr := serveKafka(t, Options{
		ProduceQuotaBytesPerSec: 200,
		FetchQuotaBytesPerSec:   200,
	})
	kc := dialKafka(t, addr)
	bigValue := []byte(strings.Repeat("q", 300))
	// Produce response throttle: parse manually (throttle is last).
	w := &ktestWriter{}
	w.nullableStr("", true)
	w.i16(1)
	w.i32(5000)
	w.arrayLen(1)
	w.str("quota-topic")
	w.arrayLen(1)
	w.i32(0)
	w.bytes(EncodeRecordBatch([]Record{{Value: bigValue}}))
	start := time.Now()
	r := kc.roundTrip(APIProduce, 8, w.b)
	_ = r.arrayLen()
	_ = r.str()
	_ = r.arrayLen()
	_ = r.i32()
	_ = r.i16()
	_ = r.i64()
	_ = r.i64()
	_ = r.i64()
	_ = r.arrayLen()
	_, _ = r.nullableStr()
	throttle := r.i32()
	r.done()
	if throttle <= 0 {
		t.Fatalf("produce throttle = %d, want > 0", throttle)
	}
	if elapsed := time.Since(start); elapsed < time.Duration(throttle)*time.Millisecond/2 {
		t.Fatalf("produce not delayed: elapsed %v throttle %dms", elapsed, throttle)
	}
	// Fetch of the same data exceeds the fetch quota too.
	fr := parseFetchFull(t, kc.roundTrip(APIFetch, 11, fetchBodyFull("quota-topic", 0, 0, 0, -1, true)))
	if fr.throttle <= 0 {
		t.Fatalf("fetch throttle = %d, want > 0", fr.throttle)
	}
	if vals := recordValues(t, fr.records); len(vals) != 1 || len(vals[0]) != 300 {
		t.Fatalf("quota fetch values mismatch")
	}
}
