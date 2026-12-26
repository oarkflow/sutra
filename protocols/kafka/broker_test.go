package kafka

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

// --- minimal raw-wire Kafka client --------------------------------------------
// Requests are built byte-by-byte here (not via the server's writers) so
// the layouts are checked independently. EncodeRecordBatch is used only
// to produce record payloads, as a real producer would.

type ktestWriter struct {
	b    []byte
	flex bool
}

func (w *ktestWriter) i8(v int8) { w.b = append(w.b, byte(v)) }
func (w *ktestWriter) bool(v bool) {
	if v {
		w.i8(1)
	} else {
		w.i8(0)
	}
}
func (w *ktestWriter) i16(v int16) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *ktestWriter) i32(v int32) { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *ktestWriter) i64(v int64) { w.b = binary.BigEndian.AppendUint64(w.b, uint64(v)) }
func (w *ktestWriter) uvarint(u uint64) {
	for u >= 0x80 {
		w.b = append(w.b, byte(u)|0x80)
		u >>= 7
	}
	w.b = append(w.b, byte(u))
}
func (w *ktestWriter) str(s string) {
	if w.flex {
		w.uvarint(uint64(len(s) + 1))
	} else {
		w.i16(int16(len(s)))
	}
	w.b = append(w.b, s...)
}
func (w *ktestWriter) nullableStr(s string, null bool) {
	if null {
		if w.flex {
			w.uvarint(0)
		} else {
			w.i16(-1)
		}
		return
	}
	w.str(s)
}
func (w *ktestWriter) bytes(b []byte) {
	if b == nil {
		if w.flex {
			w.uvarint(0)
		} else {
			w.i32(-1)
		}
		return
	}
	if w.flex {
		w.uvarint(uint64(len(b) + 1))
	} else {
		w.i32(int32(len(b)))
	}
	w.b = append(w.b, b...)
}
func (w *ktestWriter) arrayLen(n int) {
	if w.flex {
		w.uvarint(uint64(n + 1))
	} else {
		w.i32(int32(n))
	}
}
func (w *ktestWriter) tagged() {
	if w.flex {
		w.uvarint(0)
	}
}

type ktestReader struct {
	t    *testing.T
	b    []byte
	off  int
	flex bool
}

func (r *ktestReader) take(n int) []byte {
	r.t.Helper()
	if n < 0 || len(r.b)-r.off < n {
		r.t.Fatalf("response truncated: need %d bytes at %d of %d", n, r.off, len(r.b))
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}
func (r *ktestReader) i8() int8   { return int8(r.take(1)[0]) }
func (r *ktestReader) bool() bool { return r.i8() != 0 }
func (r *ktestReader) i16() int16 { return int16(binary.BigEndian.Uint16(r.take(2))) }
func (r *ktestReader) i32() int32 { return int32(binary.BigEndian.Uint32(r.take(4))) }
func (r *ktestReader) i64() int64 { return int64(binary.BigEndian.Uint64(r.take(8))) }
func (r *ktestReader) uvarint() uint64 {
	var u uint64
	var shift uint
	for {
		c := r.take(1)[0]
		u |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return u
		}
		shift += 7
	}
}
func (r *ktestReader) str() string {
	s, null := r.nullableStr()
	if null {
		r.t.Fatal("unexpected null string in response")
	}
	return s
}
func (r *ktestReader) nullableStr() (string, bool) {
	if r.flex {
		n := r.uvarint()
		if n == 0 {
			return "", true
		}
		return string(r.take(int(n - 1))), false
	}
	n := int(r.i16())
	if n < 0 {
		return "", true
	}
	return string(r.take(n)), false
}
func (r *ktestReader) bytes() []byte {
	if r.flex {
		n := r.uvarint()
		if n == 0 {
			return nil
		}
		return append([]byte(nil), r.take(int(n-1))...)
	}
	n := int(r.i32())
	if n < 0 {
		return nil
	}
	return append([]byte(nil), r.take(n)...)
}
func (r *ktestReader) arrayLen() int {
	if r.flex {
		n := r.uvarint()
		if n == 0 {
			return -1
		}
		return int(n - 1)
	}
	return int(r.i32())
}
func (r *ktestReader) tagged() {
	if !r.flex {
		return
	}
	count := r.uvarint()
	for i := uint64(0); i < count; i++ {
		_ = r.uvarint()
		r.take(int(r.uvarint()))
	}
}
func (r *ktestReader) done() {
	r.t.Helper()
	if r.off != len(r.b) {
		r.t.Fatalf("response has %d trailing bytes", len(r.b)-r.off)
	}
}

type ktestClient struct {
	t    *testing.T
	c    net.Conn
	corr int32
}

func dialKafka(t *testing.T, addr string) *ktestClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &ktestClient{t: t, c: c}
}

func serveKafka(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func flexFor(key, version int16) bool {
	switch key {
	case APIProduce:
		return version >= 9
	case APIFetch:
		return version >= 12
	case APIListOffsets:
		return version >= 6
	case APIMetadata:
		return version >= 9
	case APIApiVersions:
		return version >= 3
	case APITxnOffsetCommit:
		return version >= 3
	case APIDescribeACLs, APICreateACLs, APIDeleteACLs:
		return version >= 2
	}
	return false
}

// send writes one request; recv reads the matching response body.
// Response header is v1 (tagged fields) for flexible versions except
// ApiVersions, which is always v0.
func (kc *ktestClient) send(key, version int16, body []byte) int32 {
	kc.t.Helper()
	kc.corr++
	corr := kc.corr
	var frame []byte
	frame = binary.BigEndian.AppendUint16(frame, uint16(key))
	frame = binary.BigEndian.AppendUint16(frame, uint16(version))
	frame = binary.BigEndian.AppendUint32(frame, uint32(corr))
	frame = binary.BigEndian.AppendUint16(frame, uint16(len("raw-test")))
	frame = append(frame, "raw-test"...)
	if flexFor(key, version) {
		frame = append(frame, 0) // header tagged fields
	}
	frame = append(frame, body...)
	out := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	out = append(out, frame...)
	_ = kc.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := kc.c.Write(out); err != nil {
		kc.t.Fatal(err)
	}
	return corr
}

func (kc *ktestClient) recv(key, version int16, corr int32) *ktestReader {
	kc.t.Helper()
	_ = kc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := ReadFrame(kc.c)
	if err != nil {
		kc.t.Fatalf("read response api %d v%d: %v", key, version, err)
	}
	if len(frame) < 4 {
		kc.t.Fatal("short response frame")
	}
	if got := int32(binary.BigEndian.Uint32(frame[0:4])); got != corr {
		kc.t.Fatalf("correlation = %d, want %d", got, corr)
	}
	body := frame[4:]
	flex := flexFor(key, version) && key != APIApiVersions
	if flex {
		if len(body) < 1 {
			kc.t.Fatal("missing response header tagged fields")
		}
		body = body[1:] // empty tagged-field buffer
	}
	return &ktestReader{t: kc.t, b: body, flex: flexFor(key, version) && key != APIApiVersions ||
		(key == APIApiVersions && version == 3)}
}

func (kc *ktestClient) roundTrip(key, version int16, body []byte) *ktestReader {
	kc.t.Helper()
	return kc.recv(key, version, kc.send(key, version, body))
}

// --- request builders ---------------------------------------------------------

func produceBody(version int16, topic string, partition int32, acks int16, records []byte) []byte {
	w := &ktestWriter{flex: flexFor(APIProduce, version)}
	w.nullableStr("", true) // transactional_id
	w.i16(acks)
	w.i32(5000)
	w.arrayLen(1)
	w.str(topic)
	w.arrayLen(1)
	w.i32(partition)
	w.bytes(records)
	w.tagged()
	w.tagged()
	w.tagged()
	return w.b
}

type produceResult struct {
	errCode    int16
	baseOffset int64
}

func parseProduceResponse(t *testing.T, version int16, r *ktestReader) produceResult {
	t.Helper()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("produce topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("produce partitions = %d", n)
	}
	_ = r.i32()
	res := produceResult{errCode: r.i16(), baseOffset: r.i64()}
	_ = r.i64() // log_append_time_ms
	if version >= 5 {
		_ = r.i64() // log_start_offset
	}
	if version >= 8 {
		if n := r.arrayLen(); n != 0 {
			t.Fatalf("record_errors = %d", n)
		}
		_, _ = r.nullableStr()
	}
	r.tagged()
	r.tagged()
	_ = r.i32() // throttle
	r.tagged()
	r.done()
	return res
}

func fetchBody(version int16, topic string, partition int32, offset int64, maxWait, minBytes int32) []byte {
	w := &ktestWriter{flex: flexFor(APIFetch, version)}
	w.i32(-1) // replica_id
	w.i32(maxWait)
	w.i32(minBytes)
	w.i32(1 << 20) // max_bytes
	w.i8(0)        // isolation_level
	if version >= 7 {
		w.i32(0)  // session_id
		w.i32(-1) // session_epoch
	}
	w.arrayLen(1)
	w.str(topic)
	w.arrayLen(1)
	w.i32(partition)
	if version >= 9 {
		w.i32(-1) // current_leader_epoch
	}
	w.i64(offset)
	if version >= 5 {
		w.i64(-1) // log_start_offset
	}
	w.i32(1 << 20) // partition_max_bytes
	w.tagged()
	w.tagged()
	if version >= 7 {
		w.arrayLen(0) // forgotten_topics_data
	}
	if version >= 11 {
		w.str("") // rack_id
	}
	w.tagged()
	return w.b
}

type fetchResult struct {
	errCode       int16
	highWatermark int64
	records       []byte
}

func parseFetchResponse(t *testing.T, version int16, r *ktestReader) fetchResult {
	t.Helper()
	_ = r.i32() // throttle
	if version >= 7 {
		if code := r.i16(); code != 0 {
			t.Fatalf("fetch top-level error = %d", code)
		}
		_ = r.i32() // session_id
	}
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("fetch topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("fetch partitions = %d", n)
	}
	_ = r.i32()
	res := fetchResult{errCode: r.i16(), highWatermark: r.i64()}
	_ = r.i64() // last_stable_offset
	if version >= 5 {
		_ = r.i64() // log_start_offset
	}
	if n := r.arrayLen(); n != -1 {
		t.Fatalf("aborted_transactions len = %d, want null", n)
	}
	if version >= 11 {
		_ = r.i32() // preferred_read_replica
	}
	res.records = r.bytes()
	r.tagged()
	r.tagged()
	r.tagged()
	r.done()
	return res
}

func metadataBody(version int16, topics []string, allowAuto bool) []byte {
	w := &ktestWriter{flex: flexFor(APIMetadata, version)}
	if topics == nil {
		if w.flex {
			w.uvarint(0)
		} else {
			w.i32(-1)
		}
	} else {
		w.arrayLen(len(topics))
		for _, topic := range topics {
			w.str(topic)
			w.tagged()
		}
	}
	if version >= 4 {
		w.bool(allowAuto)
	}
	if version >= 8 {
		w.bool(true)
		w.bool(true)
	}
	w.tagged()
	return w.b
}

type metadataResult struct {
	host       string
	port       int32
	topicErr   map[string]int16
	partitions map[string]int
	leader     int32
}

func parseMetadataResponse(t *testing.T, version int16, r *ktestReader) metadataResult {
	t.Helper()
	res := metadataResult{topicErr: map[string]int16{}, partitions: map[string]int{}, leader: -1}
	if version >= 3 {
		_ = r.i32() // throttle
	}
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("metadata brokers = %d", n)
	}
	_ = r.i32() // node_id
	res.host = r.str()
	res.port = r.i32()
	_, _ = r.nullableStr() // rack
	r.tagged()
	if version >= 2 {
		_, _ = r.nullableStr() // cluster_id
	}
	_ = r.i32() // controller_id
	n := r.arrayLen()
	for i := 0; i < n; i++ {
		errCode := r.i16()
		name := r.str()
		_ = r.bool() // is_internal
		res.topicErr[name] = errCode
		m := r.arrayLen()
		res.partitions[name] = m
		for j := 0; j < m; j++ {
			_ = r.i16()
			_ = r.i32()
			res.leader = r.i32()
			if version >= 7 {
				_ = r.i32() // leader_epoch
			}
			for _, field := range []string{"replicas", "isr"} {
				_ = field
				k := r.arrayLen()
				for x := 0; x < k; x++ {
					_ = r.i32()
				}
			}
			if version >= 5 {
				k := r.arrayLen() // offline_replicas
				for x := 0; x < k; x++ {
					_ = r.i32()
				}
			}
			r.tagged()
		}
		if version >= 8 {
			_ = r.i32() // topic_authorized_operations
		}
		r.tagged()
	}
	if version >= 8 {
		_ = r.i32() // cluster_authorized_operations
	}
	r.tagged()
	r.done()
	return res
}

func listOffsetsBody(version int16, topic string, partition int32, timestamp int64) []byte {
	w := &ktestWriter{flex: flexFor(APIListOffsets, version)}
	w.i32(-1)
	if version >= 2 {
		w.i8(0)
	}
	w.arrayLen(1)
	w.str(topic)
	w.arrayLen(1)
	w.i32(partition)
	if version >= 4 {
		w.i32(-1)
	}
	w.i64(timestamp)
	w.tagged()
	w.tagged()
	w.tagged()
	return w.b
}

func parseListOffsetsResponse(t *testing.T, version int16, r *ktestReader) (errCode int16, offset int64) {
	t.Helper()
	if version >= 2 {
		_ = r.i32()
	}
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("listoffsets topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("listoffsets partitions = %d", n)
	}
	_ = r.i32()
	errCode = r.i16()
	_ = r.i64() // timestamp
	offset = r.i64()
	if version >= 4 {
		_ = r.i32()
	}
	r.tagged()
	r.tagged()
	r.tagged()
	r.done()
	return errCode, offset
}

func recordValues(t *testing.T, records []byte) []string {
	t.Helper()
	var values []string
	for len(records) > 0 {
		batchLen := int(int32(binary.BigEndian.Uint32(records[8:12])))
		rb, err := DecodeRecordBatch(records[:12+batchLen])
		if err != nil {
			t.Fatalf("fetch records do not decode: %v", err)
		}
		for _, rec := range rb.Records {
			values = append(values, string(rec.Value))
		}
		records = records[12+batchLen:]
	}
	return values
}

// --- tests --------------------------------------------------------------------

func TestKafkaProduceFetchListOffsets(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	// Metadata auto-creates the topic.
	md := parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9,
		metadataBody(9, []string{"orders"}, true)))
	if md.topicErr["orders"] != 0 || md.partitions["orders"] != 1 || md.leader != 0 {
		t.Fatalf("metadata auto-create: %+v", md)
	}
	if md.host != "127.0.0.1" || md.port == 0 {
		t.Fatalf("metadata broker endpoint %s:%d", md.host, md.port)
	}

	batch1 := EncodeRecordBatch([]Record{
		{Key: []byte("k1"), Value: []byte("v1")},
		{Key: []byte("k2"), Value: []byte("v2")},
	})
	res := parseProduceResponse(t, 7, kc.roundTrip(APIProduce, 7,
		produceBody(7, "orders", 0, 1, batch1)))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("produce 1: %+v", res)
	}
	batch2 := EncodeRecordBatch([]Record{{Value: []byte("v3")}})
	res = parseProduceResponse(t, 7, kc.roundTrip(APIProduce, 7,
		produceBody(7, "orders", 0, -1, batch2)))
	if res.errCode != 0 || res.baseOffset != 2 {
		t.Fatalf("produce 2: %+v", res)
	}

	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "orders", 0, 0, 0, 1)))
	if fr.errCode != 0 || fr.highWatermark != 3 {
		t.Fatalf("fetch: %+v", fr)
	}
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[v1 v2 v3]" {
		t.Fatalf("fetch values = %v", vals)
	}
	// Fetch from offset 2 returns only the second batch.
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "orders", 0, 2, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[v3]" {
		t.Fatalf("fetch offset 2 values = %v", vals)
	}
	// Fetch at high watermark: empty, no error. Beyond: OFFSET_OUT_OF_RANGE.
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "orders", 0, 3, 0, 1)))
	if fr.errCode != 0 || len(fr.records) != 0 {
		t.Fatalf("fetch at HW: %+v records %d", fr, len(fr.records))
	}
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "orders", 0, 99, 0, 1)))
	if fr.errCode != ErrOffsetOutOfRange {
		t.Fatalf("fetch beyond HW err = %d", fr.errCode)
	}
	// Unknown topic fetch/listoffsets error, no auto-create.
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "ghost", 0, 0, 0, 1)))
	if fr.errCode != ErrUnknownTopicOrPartition {
		t.Fatalf("fetch ghost err = %d", fr.errCode)
	}

	if code, off := parseListOffsetsResponse(t, 5, kc.roundTrip(APIListOffsets, 5,
		listOffsetsBody(5, "orders", 0, -2))); code != 0 || off != 0 {
		t.Fatalf("earliest = %d/%d", code, off)
	}
	if code, off := parseListOffsetsResponse(t, 5, kc.roundTrip(APIListOffsets, 5,
		listOffsetsBody(5, "orders", 0, -1))); code != 0 || off != 3 {
		t.Fatalf("latest = %d/%d", code, off)
	}
	if code, _ := parseListOffsetsResponse(t, 5, kc.roundTrip(APIListOffsets, 5,
		listOffsetsBody(5, "ghost", 0, -1))); code != ErrUnknownTopicOrPartition {
		t.Fatalf("listoffsets ghost err = %d", code)
	}
}

func TestKafkaVersionMatrix(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	for version := int16(3); version <= 9; version++ {
		topic := fmt.Sprintf("produce-v%d", version)
		res := parseProduceResponse(t, version, kc.roundTrip(APIProduce, version,
			produceBody(version, topic, 0, 1,
				EncodeRecordBatch([]Record{{Value: []byte("x")}}))))
		if res.errCode != 0 || res.baseOffset != 0 {
			t.Fatalf("produce v%d: %+v", version, res)
		}
	}
	for version := int16(4); version <= 12; version++ {
		fr := parseFetchResponse(t, version, kc.roundTrip(APIFetch, version,
			fetchBody(version, "produce-v9", 0, 0, 0, 1)))
		if fr.errCode != 0 || fr.highWatermark != 1 {
			t.Fatalf("fetch v%d: %+v", version, fr)
		}
	}
	for version := int16(1); version <= 9; version++ {
		topic := fmt.Sprintf("meta-v%d", version)
		md := parseMetadataResponse(t, version, kc.roundTrip(APIMetadata, version,
			metadataBody(version, []string{topic}, true)))
		if md.topicErr[topic] != 0 || md.partitions[topic] != 1 {
			t.Fatalf("metadata v%d: %+v", version, md)
		}
	}
	for version := int16(1); version <= 6; version++ {
		code, off := parseListOffsetsResponse(t, version, kc.roundTrip(APIListOffsets, version,
			listOffsetsBody(version, "produce-v9", 0, -1)))
		if code != 0 || off != 1 {
			t.Fatalf("listoffsets v%d = %d/%d", version, code, off)
		}
	}
	// Metadata with null topics lists everything.
	md := parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9, metadataBody(9, nil, false)))
	if md.partitions["produce-v9"] != 1 || md.partitions["meta-v1"] != 1 {
		t.Fatalf("metadata all topics: %+v", md.partitions)
	}
	// allow_auto_topic_creation=false: unknown topic errors, not created.
	md = parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9,
		metadataBody(9, []string{"never-created"}, false)))
	if md.topicErr["never-created"] != ErrUnknownTopicOrPartition {
		t.Fatalf("metadata no-auto-create err = %d", md.topicErr["never-created"])
	}
}

func TestKafkaApiVersionsFlexibleAndDowngrade(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	// v3 flexible request body: compact software name/version + tags.
	w := &ktestWriter{flex: true}
	w.str("raw-test")
	w.str("1.0")
	w.tagged()
	r := kc.roundTrip(APIApiVersions, 3, w.b)
	if code := r.i16(); code != 0 {
		t.Fatalf("apiversions v3 error = %d", code)
	}
	entries := map[int16][2]int16{}
	for n := r.arrayLen(); n > 0; n-- {
		key := r.i16()
		entries[key] = [2]int16{r.i16(), r.i16()}
		r.tagged()
	}
	_ = r.i32()
	r.tagged()
	r.done()
	// v0.3.0 advertises groups/transactions/SASL APIs in addition
	// to the original five.
	want := map[int16][2]int16{
		APIProduce: {3, 9}, APIFetch: {4, 12}, APIListOffsets: {1, 6},
		APIMetadata: {1, 9}, APIOffsetCommit: {2, 5}, APIOffsetFetch: {1, 5},
		APIFindCoordinator: {0, 2}, APIJoinGroup: {0, 5}, APIHeartbeat: {0, 3},
		APILeaveGroup: {0, 3}, APISyncGroup: {0, 3}, APISaslHandshake: {0, 1},
		APIApiVersions: {0, 3}, APIInitProducerID: {0, 1},
		APIAddPartitionsToTxn: {0, 1}, APIAddOffsetsToTxn: {0, 1},
		APIEndTxn: {0, 1}, APITxnOffsetCommit: {0, 3},
		APIDescribeACLs: {0, 2}, APICreateACLs: {0, 2}, APIDeleteACLs: {0, 2},
		APISaslAuthenticate: {0, 1},
	}
	for key, rangeWant := range want {
		if entries[key] != rangeWant {
			t.Fatalf("api %d range = %v, want %v", key, entries[key], rangeWant)
		}
	}

	// v4 is unsupported: v0-layout UNSUPPORTED_VERSION naming only the
	// ApiVersions range, response header v0.
	r = kc.roundTrip(APIApiVersions, 4, nil)
	r.flex = false
	if code := r.i16(); code != ErrUnsupportedVersion {
		t.Fatalf("apiversions v4 error = %d", code)
	}
	if n := r.arrayLen(); n != 1 {
		t.Fatalf("downgrade entries = %d", n)
	}
	if key, min, max := r.i16(), r.i16(), r.i16(); key != APIApiVersions || min != 0 || max != 3 {
		t.Fatalf("downgrade entry = %d %d-%d", key, min, max)
	}
	r.done()

	// The same connection still serves v0 afterwards.
	r = kc.roundTrip(APIApiVersions, 0, nil)
	if code := r.i16(); code != 0 {
		t.Fatalf("apiversions v0 error = %d", code)
	}
	if n := r.arrayLen(); n != len(want) {
		t.Fatalf("apiversions v0 entries = %d", n)
	}
}

func TestKafkaUnsupportedVersions(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	// Produce v10 (above max, flexible): per-partition
	// UNSUPPORTED_VERSION echoed in the v9 layout, response header v1.
	res := parseProduceResponse(t, 9, kc.roundTrip(APIProduce, 10,
		produceBody(9, "future", 0, 1, EncodeRecordBatch([]Record{{Value: []byte("x")}}))))
	if res.errCode != ErrUnsupportedVersion {
		t.Fatalf("produce v10 err = %d", res.errCode)
	}
	// Nothing was appended.
	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "future", 0, 0, 0, 1)))
	if fr.errCode != ErrUnknownTopicOrPartition {
		t.Fatalf("produce v10 must not create topic, fetch err = %d", fr.errCode)
	}

	// Produce v2 (below min): bare UNSUPPORTED_VERSION body.
	r := kc.roundTrip(APIProduce, 2, nil)
	if code := r.i16(); code != ErrUnsupportedVersion {
		t.Fatalf("produce v2 err = %d", code)
	}
	r.done()

	// Fetch v3 (below min): bare UNSUPPORTED_VERSION.
	r = kc.roundTrip(APIFetch, 3, nil)
	if code := r.i16(); code != ErrUnsupportedVersion {
		t.Fatalf("fetch v3 err = %d", code)
	}
	r.done()
}

func TestKafkaProduceValidation(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)

	good := EncodeRecordBatch([]Record{{Value: []byte("ok")}})
	corrupt := append([]byte(nil), good...)
	corrupt[len(corrupt)-1] ^= 0xff
	res := parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "validated", 0, 1, corrupt)))
	if res.errCode != ErrCorruptMessage {
		t.Fatalf("corrupt batch err = %d", res.errCode)
	}

	// Unknown compression codec bits are rejected (zstd=4 is
	// supported since v0.4.0 subset).
	compressed := append([]byte(nil), good...)
	compressed[22] = 5 // attributes: unknown compression codec
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "validated", 0, 1, compressed)))
	if res.errCode != ErrUnsupportedCompressionType {
		t.Fatalf("compressed batch err = %d", res.errCode)
	}

	// Neither bad batch appended anything; a good batch lands at 0.
	res = parseProduceResponse(t, 8, kc.roundTrip(APIProduce, 8,
		produceBody(8, "validated", 0, 1, good)))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("good batch after failures: %+v", res)
	}

	// acks=0: no produce response; the next response is ApiVersions.
	kc.send(APIProduce, 7, produceBody(7, "validated", 0, 0,
		EncodeRecordBatch([]Record{{Value: []byte("silent")}})))
	r := kc.roundTrip(APIApiVersions, 2, nil)
	if code := r.i16(); code != 0 {
		t.Fatalf("apiversions after acks=0 produce err = %d", code)
	}
	// The silent produce still appended.
	if code, off := parseListOffsetsResponse(t, 5, kc.roundTrip(APIListOffsets, 5,
		listOffsetsBody(5, "validated", 0, -1))); code != 0 || off != 2 {
		t.Fatalf("latest after acks=0 = %d/%d", code, off)
	}
}

func TestKafkaFetchLongPoll(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	_ = parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9,
		metadataBody(9, []string{"slow"}, true)))

	producer := dialKafka(t, addr)
	go func() {
		time.Sleep(150 * time.Millisecond)
		producer.send(APIProduce, 7, produceBody(7, "slow", 0, 0,
			EncodeRecordBatch([]Record{{Value: []byte("late")}})))
	}()
	start := time.Now()
	fr := parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "slow", 0, 0, 5000, 1)))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("long poll took %v", elapsed)
	}
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[late]" {
		t.Fatalf("long poll values = %v", vals)
	}

	// Empty fetch with max_wait returns after the wait, no records.
	start = time.Now()
	fr = parseFetchResponse(t, 11, kc.roundTrip(APIFetch, 11,
		fetchBody(11, "slow", 0, 1, 300, 1)))
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
		t.Fatalf("empty fetch returned too early: %v", elapsed)
	}
	if fr.errCode != 0 || len(fr.records) != 0 {
		t.Fatalf("empty fetch: %+v", fr)
	}
}

func TestKafkaMultiPartitionAndAutoExpand(t *testing.T) {
	broker := NewBroker()
	addr := serveKafka(t, Options{Broker: broker, NumPartitions: 3})
	kc := dialKafka(t, addr)

	md := parseMetadataResponse(t, 9, kc.roundTrip(APIMetadata, 9,
		metadataBody(9, []string{"parts"}, true)))
	if md.partitions["parts"] != 3 {
		t.Fatalf("auto-created partitions = %d", md.partitions["parts"])
	}
	res := parseProduceResponse(t, 9, kc.roundTrip(APIProduce, 9,
		produceBody(9, "parts", 2, 1, EncodeRecordBatch([]Record{{Value: []byte("p2")}}))))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("produce partition 2: %+v", res)
	}
	fr := parseFetchResponse(t, 12, kc.roundTrip(APIFetch, 12,
		fetchBody(12, "parts", 2, 0, 0, 1)))
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[p2]" {
		t.Fatalf("partition 2 values = %v", vals)
	}
	if hw, ok := broker.HighWatermark("parts", 2); !ok || hw != 1 {
		t.Fatalf("broker high watermark = %d %v", hw, ok)
	}
	if topics := broker.Topics(); fmt.Sprint(topics) != "[parts]" {
		t.Fatalf("broker topics = %v", topics)
	}
}

func TestKafkaProduceMultipleBatchesOneRequest(t *testing.T) {
	addr := serveKafka(t, Options{})
	kc := dialKafka(t, addr)
	records := append(
		EncodeRecordBatch([]Record{{Value: []byte("a")}, {Value: []byte("b")}}),
		EncodeRecordBatch([]Record{{Value: []byte("c")}})...)
	res := parseProduceResponse(t, 9, kc.roundTrip(APIProduce, 9,
		produceBody(9, "multi-batch", 0, 1, records)))
	if res.errCode != 0 || res.baseOffset != 0 {
		t.Fatalf("multi-batch produce: %+v", res)
	}
	fr := parseFetchResponse(t, 12, kc.roundTrip(APIFetch, 12,
		fetchBody(12, "multi-batch", 0, 0, 0, 1)))
	if fr.highWatermark != 3 {
		t.Fatalf("high watermark = %d", fr.highWatermark)
	}
	if vals := recordValues(t, fr.records); fmt.Sprint(vals) != "[a b c]" {
		t.Fatalf("values = %v", vals)
	}
	// Second batch in the fetch response carries base offset 2.
	rest := fr.records
	firstLen := 12 + int(int32(binary.BigEndian.Uint32(rest[8:12])))
	rb, err := DecodeRecordBatch(rest[firstLen:])
	if err != nil || rb.BaseOffset != 2 {
		t.Fatalf("second batch base offset = %v err %v", rb, err)
	}

	// Transactional batch bit is rejected.
	txn := EncodeRecordBatch([]Record{{Value: []byte("t")}})
	txn[22] |= 0x10
	res = parseProduceResponse(t, 9, kc.roundTrip(APIProduce, 9,
		produceBody(9, "multi-batch", 0, 1, txn)))
	if res.errCode != ErrInvalidTxnState {
		t.Fatalf("transactional batch err = %d", res.errCode)
	}
}
