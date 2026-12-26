package kafka

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// --- zstd subset --------------------------------------------------------------

func TestKafkaZstdSubset(t *testing.T) {
	if got := xxhash64(nil, 0); got != 0xEF46DB3751D8E999 {
		t.Fatalf("xxhash64 empty = %#x", got)
	}
	rnd := make([]byte, 5000)
	state := uint32(999)
	for i := range rnd {
		state = state*1664525 + 1013904223
		rnd[i] = byte(state >> 24)
	}
	payloads := [][]byte{
		{}, []byte("x"), []byte(strings.Repeat("a", 31)),
		[]byte(strings.Repeat("ab", 50)), rnd,
		make([]byte, 200000), // zeros: RLE blocks
		[]byte(strings.Repeat("the quick brown fox. ", 10000)),
	}
	for i, payload := range payloads {
		enc := ZstdCompress(payload)
		dec, err := ZstdDecompress(enc)
		if err != nil || !bytes.Equal(dec, payload) {
			t.Fatalf("payload %d round-trip err %v equal %v", i, err, bytes.Equal(dec, payload))
		}
		// Through record batches.
		raw := EncodeRecordBatchWithOptions(
			[]Record{{Value: payload}}, BatchOptions{Compression: CompressionZstd})
		rb, err := DecodeRecordBatch(raw)
		if err != nil || rb.Compression != CompressionZstd ||
			len(rb.Records) != 1 || !bytes.Equal(rb.Records[0].Value, payload) {
			t.Fatalf("payload %d batch round-trip err %v", i, err)
		}
	}
	// Standard raw-block frame (hand-built): descriptor single-segment
	// FCS=1 byte, one last raw block "hello", no checksum.
	rawFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x05,
		0x29, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'} // block hdr: last|raw|5<<3=0x29
	if dec, err := ZstdDecompress(rawFrame); err != nil || string(dec) != "hello" {
		t.Fatalf("raw frame = %q err %v", dec, err)
	}
	// Standard RLE-block frame: regenerated 4 x 'z'.
	rleFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x04,
		0x23, 0x00, 0x00, 'z'} // last|RLE(1<<1)|4<<3 = 0x23
	if dec, err := ZstdDecompress(rleFrame); err != nil || string(dec) != "zzzz" {
		t.Fatalf("rle frame = %q err %v", dec, err)
	}
	// Skippable frame prefix is skipped.
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 0x03, 0x00, 0x00, 0x00, 1, 2, 3}
	if dec, err := ZstdDecompress(append(skippable, rawFrame...)); err != nil || string(dec) != "hello" {
		t.Fatalf("skippable+raw = %q err %v", dec, err)
	}
	// Corrupt checksum is detected.
	bad := ZstdCompress([]byte("checksum me"))
	bad[len(bad)-1] ^= 0xff
	if _, err := ZstdDecompress(bad); err == nil {
		t.Fatal("corrupt checksum accepted")
	}
	// Sequences (FSE) are rejected explicitly, not misdecoded:
	// compressed block, raw literals "ab", sequences byte = 1.
	seqFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x02,
		0x25, 0x00, 0x00, // last|compressed(2<<1)|4<<3=0x25, block size 4
		0x10, 'a', 'b', 0x01} // literals hdr size2, literals, 1 sequence
	if _, err := ZstdDecompress(seqFrame); err == nil ||
		!strings.Contains(err.Error(), "FSE") {
		t.Fatalf("sequence frame err = %v, want explicit FSE rejection", err)
	}
	// Produce/fetch a zstd batch end to end.
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	value := strings.Repeat("zstd-value-", 20)
	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "zstd-topic", 0, 1, EncodeRecordBatchWithOptions(
			[]Record{{Value: []byte(value)}}, BatchOptions{Compression: CompressionZstd}))))
	if res.errCode != 0 {
		t.Fatalf("zstd produce err %d", res.errCode)
	}
	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "zstd-topic", 0, 0, 0, 1)))
	if vals := recordValues(t, fr.records); len(vals) != 1 || vals[0] != value {
		t.Fatalf("zstd fetch values mismatch")
	}
}

// --- idempotent producer dedup --------------------------------------------------

func TestKafkaIdempotentProducerDedup(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	pid, epoch := initProducer(t, kc, "") // idempotent, no txn id
	batch := func(seq int32, ep int16, value string) []byte {
		return EncodeRecordBatchWithOptions([]Record{{Value: []byte(value)}},
			BatchOptions{ProducerID: pid, ProducerEpoch: ep, HasProducer: true, BaseSequence: seq})
	}
	produce := func(records []byte) produceResult {
		return parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
			produceBody(8, "dedup", 0, 1, records)))
	}
	if res := produce(batch(0, epoch, "v0")); res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("seq0: %+v", res)
	}
	if res := produce(batch(0, epoch, "v0-retry")); res.errCode != ErrDuplicateSequenceNumber {
		t.Fatalf("duplicate seq0 err = %d, want 46", res.errCode)
	}
	if res := produce(batch(2, epoch, "v2")); res.errCode != ErrOutOfOrderSequenceNumber {
		t.Fatalf("gap seq2 err = %d, want 45", res.errCode)
	}
	if res := produce(batch(1, epoch, "v1")); res.errCode != 0 || res.baseOffset != 1 {
		t.Fatalf("seq1: %+v", res)
	}
	// Higher epoch resets the sequence; old epoch is then fenced.
	if res := produce(batch(0, epoch+1, "new-incarnation")); res.errCode != 0 || res.baseOffset != 2 {
		t.Fatalf("epoch+1 seq0: %+v", res)
	}
	if res := produce(batch(2, epoch, "stale")); res.errCode != ErrProducerFenced {
		t.Fatalf("stale epoch err = %d, want 90", res.errCode)
	}
	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "dedup", 0, 0, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[v0 v1 new-incarnation]" {
		t.Fatalf("dedup fetch values = %v", vals)
	}
}

// --- ACLs -----------------------------------------------------------------------

func aclCreateBody(version int16, acl ACL) []byte {
	w := &ktestWriter{flex: flexFor(APICreateACLs, version)}
	w.arrayLen(1)
	w.i8(acl.ResourceType)
	w.str(acl.ResourceName)
	if version >= 1 {
		w.i8(acl.PatternType)
	}
	w.str(acl.Principal)
	w.str(acl.Host)
	w.i8(acl.Operation)
	w.i8(acl.Permission)
	w.tagged()
	w.tagged()
	return w.b
}

func TestKafkaACLsWireAndEnforcement(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	// Create allow Write+Read on allowed-topic for ANONYMOUS (v2 flexible).
	for _, op := range []int8{ACLOperationWrite, ACLOperationRead} {
		r := kc.roundTrip(APICreateACLs, 2, aclCreateBody(2, ACL{
			ResourceType: ACLResourceTopic, ResourceName: "allowed-topic",
			PatternType: ACLPatternLiteral, Principal: "User:ANONYMOUS",
			Host: "*", Operation: op, Permission: ACLPermissionAllow}))
		_ = r.i32()
		if n := r.arrayLen(); n != 1 {
			t.Fatalf("createacls results = %d", n)
		}
		if code := r.i16(); code != 0 {
			t.Fatalf("createacls err %d", code)
		}
		_, _ = r.nullableStr()
		r.tagged()
		r.tagged()
		r.done()
	}
	// Invalid ACL rejected per-entry.
	r := kc.roundTrip(APICreateACLs, 1, aclCreateBody(1, ACL{
		ResourceType: ACLResourceTopic, ResourceName: "x",
		PatternType: ACLPatternLiteral, Principal: "User:ANONYMOUS",
		Host: "*", Operation: ACLOperationWrite, Permission: 99}))
	_ = r.i32()
	_ = r.arrayLen()
	if code := r.i16(); code != ErrInvalidRequest {
		t.Fatalf("invalid acl err = %d", code)
	}

	// Enforcement: allowed topic works, other topic denied both ways.
	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "allowed-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("ok")}}))))
	if res.errCode != 0 {
		t.Fatalf("allowed produce err %d", res.errCode)
	}
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "secret-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("no")}}))))
	if res.errCode != ErrTopicAuthorizationFailed {
		t.Fatalf("denied produce err = %d, want 29", res.errCode)
	}
	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "secret-topic", 0, 0, 0, 1)))
	if fr.errCode != ErrTopicAuthorizationFailed {
		t.Fatalf("denied fetch err = %d, want 29", fr.errCode)
	}
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "allowed-topic", 0, 0, 0, 1)))
	if fr.errCode != 0 || len(recordValues(t, fr.records)) != 1 {
		t.Fatalf("allowed fetch: %+v", fr)
	}

	// DescribeAcls v2 flexible: filter any -> one resource, two ACLs.
	w := &ktestWriter{flex: true}
	w.i8(ACLResourceAny)
	w.nullableStr("", true)
	w.i8(ACLPatternAny)
	w.nullableStr("", true)
	w.nullableStr("", true)
	w.i8(ACLOperationAny)
	w.i8(0) // permission any
	w.tagged()
	r = kc.roundTrip(APIDescribeACLs, 2, w.b)
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("describeacls err %d", code)
	}
	_, _ = r.nullableStr()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("describeacls resources = %d, want 1", n)
	}
	_ = r.i8()
	if name := r.str(); name != "allowed-topic" {
		t.Fatalf("describeacls resource %q", name)
	}
	_ = r.i8() // pattern
	if n := r.arrayLen(); n != 2 {
		t.Fatalf("describeacls acls = %d, want 2", n)
	}
	for i := 0; i < 2; i++ {
		_ = r.str()
		_ = r.str()
		_ = r.i8()
		_ = r.i8()
		r.tagged()
	}
	r.tagged()
	r.tagged()
	r.done()

	// DeleteAcls v1: delete the Write ACL; produce now denied.
	w = &ktestWriter{}
	w.arrayLen(1)
	w.i8(ACLResourceTopic)
	w.nullableStr("allowed-topic", false)
	w.i8(ACLPatternLiteral)
	w.nullableStr("User:ANONYMOUS", false)
	w.nullableStr("*", false)
	w.i8(ACLOperationWrite)
	w.i8(ACLPermissionAllow)
	r = kc.roundTrip(APIDeleteACLs, 1, w.b)
	_ = r.i32()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("deleteacls results = %d", n)
	}
	if code := r.i16(); code != 0 {
		t.Fatalf("deleteacls err %d", code)
	}
	_, _ = r.nullableStr()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("deleteacls matching = %d, want 1", n)
	}
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "allowed-topic", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("no2")}}))))
	if res.errCode != ErrTopicAuthorizationFailed {
		t.Fatalf("produce after ACL delete err = %d, want 29", res.errCode)
	}
}

// --- static membership ------------------------------------------------------------

func joinGroupStaticBody(group, member, instance string) []byte {
	w := &ktestWriter{}
	w.str(group)
	w.i32(10000)
	w.i32(10000)
	w.str(member)
	w.nullableStr(instance, instance == "")
	w.str("consumer")
	w.arrayLen(1)
	w.str("range")
	w.bytes([]byte("meta"))
	return w.b
}

func parseJoinV5(t *testing.T, r *ktestReader) joinResult {
	t.Helper()
	_ = r.i32()
	res := joinResult{errCode: r.i16(), generation: r.i32()}
	_, _ = r.nullableStr() // protocol_type
	res.protocol = r.str()
	res.leader = r.str()
	res.member = r.str()
	for n := r.arrayLen(); n > 0; n-- {
		res.members = append(res.members, r.str())
		_, _ = r.nullableStr() // group_instance_id
		_ = r.bytes()
	}
	r.done()
	return res
}

func TestKafkaStaticGroupMembership(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	first := parseJoinV5(t, kc.roundTrip(APIJoinGroup, 5,
		joinGroupStaticBody("static-g", "", "instance-1")))
	if first.errCode != 0 || first.member == "" {
		t.Fatalf("static join: %+v", first)
	}
	// Sync as leader with instance id (SyncGroup v3).
	w := &ktestWriter{}
	w.str("static-g")
	w.i32(first.generation)
	w.str(first.member)
	w.nullableStr("instance-1", false)
	w.arrayLen(1)
	w.str(first.member)
	w.bytes([]byte("assignment-1"))
	if code, assignment := parseSyncResponse(t, 3, kc.roundTrip(APISyncGroup, 3, w.b)); code != 0 ||
		string(assignment) != "assignment-1" {
		t.Fatalf("static sync = %d %q", code, assignment)
	}
	// Heartbeat v3 with instance id.
	w = &ktestWriter{}
	w.str("static-g")
	w.i32(first.generation)
	w.str(first.member)
	w.nullableStr("instance-1", false)
	if code := parseErrResponse(t, 3, kc.roundTrip(APIHeartbeat, 3, w.b)); code != 0 {
		t.Fatalf("static heartbeat err %d", code)
	}
	// Rejoin with same instance id, no member id: same member, same
	// generation (no rebalance), assignment retained.
	rejoin := parseJoinV5(t, kc.roundTrip(APIJoinGroup, 5,
		joinGroupStaticBody("static-g", "", "instance-1")))
	if rejoin.errCode != 0 || rejoin.member != first.member ||
		rejoin.generation != first.generation {
		t.Fatalf("static rejoin = %+v, want member %q generation %d",
			rejoin, first.member, first.generation)
	}
	w = &ktestWriter{}
	w.str("static-g")
	w.i32(rejoin.generation)
	w.str(rejoin.member)
	w.nullableStr("instance-1", false)
	w.arrayLen(0)
	if code, assignment := parseSyncResponse(t, 3, kc.roundTrip(APISyncGroup, 3, w.b)); code != 0 ||
		string(assignment) != "assignment-1" {
		t.Fatalf("sync after rejoin = %d %q, want retained assignment", code, assignment)
	}
	// A different member id claiming the instance is fenced.
	fenced := parseJoinV5(t, kc.roundTrip(APIJoinGroup, 5,
		joinGroupStaticBody("static-g", "impostor", "instance-1")))
	if fenced.errCode != ErrFencedInstanceID {
		t.Fatalf("impostor join err = %d, want 82", fenced.errCode)
	}
	// LeaveGroup v3 by instance id.
	w = &ktestWriter{}
	w.str("static-g")
	w.arrayLen(1)
	w.str("")
	w.nullableStr("instance-1", false)
	r := kc.roundTrip(APILeaveGroup, 3, w.b)
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("static leave err %d", code)
	}
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("leave members = %d", n)
	}
	_ = r.str()
	_, _ = r.nullableStr()
	if code := r.i16(); code != 0 {
		t.Fatalf("leave member err %d", code)
	}
	r.done()
	// Heartbeat after leave: unknown member.
	w = &ktestWriter{}
	w.str("static-g")
	w.i32(first.generation)
	w.str(first.member)
	w.nullableStr("instance-1", false)
	if code := parseErrResponse(t, 3, kc.roundTrip(APIHeartbeat, 3, w.b)); code != ErrUnknownMemberID {
		t.Fatalf("heartbeat after leave err = %d", code)
	}
}

// --- TxnOffsetCommit ----------------------------------------------------------------

func TestKafkaTxnOffsetCommit(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	pid, epoch := initProducer(t, kc, "txn-offset")

	add := func(key int16, body []byte) {
		r := kc.roundTrip(key, 1, body)
		_ = r.i32()
		if key == APIAddOffsetsToTxn {
			if code := r.i16(); code != 0 {
				t.Fatalf("addoffsets err %d", code)
			}
			r.done()
			return
		}
		_ = r.arrayLen()
		_ = r.str()
		_ = r.arrayLen()
		_ = r.i32()
		if code := r.i16(); code != 0 {
			t.Fatalf("addpartitions err %d", code)
		}
		r.done()
	}
	w := &ktestWriter{}
	w.str("txn-offset")
	w.i64(pid)
	w.i16(epoch)
	w.arrayLen(1)
	w.str("toc-topic")
	w.arrayLen(1)
	w.i32(0)
	add(APIAddPartitionsToTxn, w.b)
	w = &ktestWriter{}
	w.str("txn-offset")
	w.i64(pid)
	w.i16(epoch)
	w.str("toc-group")
	add(APIAddOffsetsToTxn, w.b)

	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		txnProduceBody("txn-offset", "toc-topic", EncodeRecordBatchWithOptions(
			[]Record{{Value: []byte("v")}},
			BatchOptions{ProducerID: pid, ProducerEpoch: epoch, HasProducer: true,
				BaseSequence: 0, Transactional: true}))))
	if res.errCode != 0 {
		t.Fatalf("txn produce err %d", res.errCode)
	}

	// TxnOffsetCommit v3 (flexible).
	tw := &ktestWriter{flex: true}
	tw.str("txn-offset")
	tw.str("toc-group")
	tw.i64(pid)
	tw.i16(epoch)
	tw.arrayLen(1)
	tw.str("toc-topic")
	tw.arrayLen(1)
	tw.i32(0)
	tw.i64(1)
	tw.i32(-1) // committed_leader_epoch (v2+)
	tw.nullableStr("meta", false)
	tw.tagged()
	tw.tagged()
	tw.tagged()
	r := kc.roundTrip(APITxnOffsetCommit, 3, tw.b)
	_ = r.i32()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("txnoffsetcommit topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("txnoffsetcommit partitions = %d", n)
	}
	_ = r.i32()
	if code := r.i16(); code != 0 {
		t.Fatalf("txnoffsetcommit err %d", code)
	}
	r.tagged()
	r.tagged()
	r.tagged()
	r.done()

	offsetFetch := func() int64 {
		w := &ktestWriter{}
		w.str("toc-group")
		w.arrayLen(1)
		w.str("toc-topic")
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
		t.Fatalf("offset visible before EndTxn commit: %d", got)
	}
	w = &ktestWriter{}
	w.str("txn-offset")
	w.i64(pid)
	w.i16(epoch)
	w.bool(true)
	if code := parseErrResponse(t, 1, kc.roundTrip(APIEndTxn, 1, w.b)); code != 0 {
		t.Fatalf("endtxn err %d", code)
	}
	if got := offsetFetch(); got != 1 {
		t.Fatalf("offset after commit = %d, want 1", got)
	}
}

// --- replication ----------------------------------------------------------------------

func TestKafkaReplicationCluster(t *testing.T) {
	brokers := []*Broker{NewBroker(), NewBroker(), NewBroker()}
	if err := brokers[0].JoinCluster(0, brokers[1], brokers[2]); err != nil {
		t.Fatal(err)
	}
	addrs := make([]string, 3)
	for i, broker := range brokers {
		ln, err := ServeWithOptions("127.0.0.1:0", nil,
			Options{Broker: broker, NodeID: int32(i)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		addrs[i] = ln.Addr().String()
	}
	if err := brokers[0].CreateTopicReplicated("rep", 2, 3); err != nil {
		t.Fatal(err)
	}
	if leader, _ := brokers[0].Leader("rep", 0); leader != 0 {
		t.Fatalf("partition 0 leader = %d, want 0", leader)
	}
	if leader, _ := brokers[0].Leader("rep", 1); leader != 1 {
		t.Fatalf("partition 1 leader = %d, want 1", leader)
	}

	kc0 := dialKafka(t, addrs[0])
	kc1 := dialKafka(t, addrs[1])
	kc2 := dialKafka(t, addrs[2])

	// Produce to leader (node 0), fetch from follower (node 2).
	res := parseProduceResponse(t, 8, kc0.roundTrip(APIProduce, 8,
		produceBody(8, "rep", 0, -1, EncodeRecordBatch([]Record{{Value: []byte("r1")}}))))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("leader produce: %+v", res)
	}
	fr := parseFetchResponse(t, 11, kc2.roundTrip(APIFetch, 11,
		fetchBody(11, "rep", 0, 0, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[r1]" || fr.highWatermark != 1 {
		t.Fatalf("follower fetch = %v hw %d", vals, fr.highWatermark)
	}
	if isr, _ := brokers[0].ISR("rep", 0); fmt.Sprint(isr) != "[0 1 2]" {
		t.Fatalf("ISR = %v, want [0 1 2]", isr)
	}
	if hw, _ := brokers[0].HighWatermark("rep", 0); hw != 1 {
		t.Fatalf("leader HW = %d, want 1", hw)
	}
	// Produce to a follower is rejected NOT_LEADER_OR_FOLLOWER.
	res = parseProduceResponse(t, 8, kc1.roundTrip(APIProduce, 8,
		produceBody(8, "rep", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("wrong")}}))))
	if res.errCode != ErrNotLeaderOrFollower {
		t.Fatalf("follower produce err = %d, want 6", res.errCode)
	}

	// Metadata advertises 3 brokers, replicas and ISR.
	r := kc0.roundTrip(APIMetadata, 9, metadataBody(9, []string{"rep"}, false))
	_ = r.i32()
	if n := r.arrayLen(); n != 3 {
		t.Fatalf("metadata brokers = %d, want 3", n)
	}
	for i := 0; i < 3; i++ {
		_ = r.i32()
		_ = r.str()
		_ = r.i32()
		_, _ = r.nullableStr()
		r.tagged()
	}
	_, _ = r.nullableStr()
	_ = r.i32()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("metadata topics = %d", n)
	}
	_ = r.i16()
	_ = r.str()
	_ = r.bool()
	if n := r.arrayLen(); n != 2 {
		t.Fatalf("metadata partitions = %d", n)
	}
	for p := 0; p < 2; p++ {
		_ = r.i16()
		_ = r.i32()
		leader := r.i32()
		_ = r.i32() // leader epoch
		readIDs := func() []int32 {
			var ids []int32
			for n := r.arrayLen(); n > 0; n-- {
				ids = append(ids, r.i32())
			}
			return ids
		}
		replicas, isr, offline := readIDs(), readIDs(), readIDs()
		if p == 0 && (leader != 0 || fmt.Sprint(replicas) != "[0 1 2]" ||
			fmt.Sprint(isr) != "[0 1 2]" || len(offline) != 0) {
			t.Fatalf("metadata p0 leader %d replicas %v isr %v offline %v",
				leader, replicas, isr, offline)
		}
		r.tagged()
	}
	_ = r.i32() // topic authorized operations
	r.tagged()  // topic tagged fields
	_ = r.i32() // cluster authorized operations
	r.tagged()
	r.done()

	// Follower down: ISR shrinks, HW still advances via remaining ISR.
	brokers[2].SetAvailable(false)
	res = parseProduceResponse(t, 8, kc0.roundTrip(APIProduce, 8,
		produceBody(8, "rep", 0, -1, EncodeRecordBatch([]Record{{Value: []byte("r2")}}))))
	if res.errCode != 0 {
		t.Fatalf("produce with follower down err %d", res.errCode)
	}
	if isr, _ := brokers[0].ISR("rep", 0); fmt.Sprint(isr) != "[0 1]" {
		t.Fatalf("ISR with node2 down = %v, want [0 1]", isr)
	}
	if hw, _ := brokers[0].HighWatermark("rep", 0); hw != 2 {
		t.Fatalf("HW with node2 down = %d, want 2", hw)
	}
	if leo, _ := brokers[2].LogEndOffset("rep", 0); leo != 1 {
		t.Fatalf("down follower LEO = %d, want 1 (lagging)", leo)
	}
	// Follower returns: catches up, rejoins ISR.
	brokers[2].SetAvailable(true)
	if isr, _ := brokers[0].ISR("rep", 0); fmt.Sprint(isr) != "[0 1 2]" {
		t.Fatalf("ISR after recovery = %v, want [0 1 2]", isr)
	}
	fr = parseFetchResponse(t, 11, kc2.roundTrip(APIFetch, 11,
		fetchBody(11, "rep", 0, 0, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[r1 r2]" {
		t.Fatalf("recovered follower fetch = %v", vals)
	}

	// Manual leader promotion to node 1.
	if err := brokers[0].PromoteLeader("rep", 0, 1); err != nil {
		t.Fatal(err)
	}
	res = parseProduceResponse(t, 8, kc1.roundTrip(APIProduce, 8,
		produceBody(8, "rep", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("r3")}}))))
	if res.errCode != 0 || res.baseOffset != 2 {
		t.Fatalf("promoted leader produce: %+v", res)
	}
	res = parseProduceResponse(t, 8, kc0.roundTrip(APIProduce, 8,
		produceBody(8, "rep", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("stale")}}))))
	if res.errCode != ErrNotLeaderOrFollower {
		t.Fatalf("old leader produce err = %d, want 6", res.errCode)
	}
	fr = parseFetchResponse(t, 11, kc0.roundTrip(APIFetch, 11,
		fetchBody(11, "rep", 0, 0, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[r1 r2 r3]" {
		t.Fatalf("fetch after promotion = %v", vals)
	}
}

// ACL deny-wins, prefixed patterns, and superuser bypass (unit level).
func TestKafkaACLAuthorizeRules(t *testing.T) {
	broker := NewBroker()
	broker.AddACL(ACL{ResourceType: ACLResourceTopic, ResourceName: "app-",
		PatternType: ACLPatternPrefixed, Principal: "User:alice", Host: "*",
		Operation: ACLOperationAll, Permission: ACLPermissionAllow})
	broker.AddACL(ACL{ResourceType: ACLResourceTopic, ResourceName: "app-secret",
		PatternType: ACLPatternLiteral, Principal: "User:alice", Host: "*",
		Operation: ACLOperationRead, Permission: ACLPermissionDeny})
	alice := &connState{user: "alice", host: "10.0.0.1"}
	if !broker.authorize(alice, ACLOperationWrite, ACLResourceTopic, "app-orders") {
		t.Fatal("prefixed allow failed")
	}
	if broker.authorize(alice, ACLOperationRead, ACLResourceTopic, "app-secret") {
		t.Fatal("deny did not win over prefixed allow")
	}
	if broker.authorize(alice, ACLOperationRead, ACLResourceTopic, "other") {
		t.Fatal("no-match must deny")
	}
	broker.mu.Lock()
	broker.superUsers = map[string]bool{"root": true}
	broker.mu.Unlock()
	if !broker.authorize(&connState{user: "root"}, ACLOperationRead, ACLResourceTopic, "app-secret") {
		t.Fatal("superuser bypass failed")
	}
}
