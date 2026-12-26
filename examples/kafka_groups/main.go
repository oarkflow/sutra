// Kafka produce + consumer-group flow over the raw wire: there is no
// client API in protocols/kafka, so this example speaks the protocol
// directly (non-flexible API versions) against the in-memory broker.
package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/oarkflow/sutra/protocols/kafka"
)

// --- minimal raw-wire writer/reader (non-flexible encodings) --------

type writer struct{ b []byte }

func (w *writer) i8(v int8)   { w.b = append(w.b, byte(v)) }
func (w *writer) i16(v int16) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *writer) i32(v int32) { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *writer) i64(v int64) { w.b = binary.BigEndian.AppendUint64(w.b, uint64(v)) }
func (w *writer) str(s string) {
	w.i16(int16(len(s)))
	w.b = append(w.b, s...)
}
func (w *writer) nullableStr(s string, null bool) {
	if null {
		w.i16(-1)
		return
	}
	w.str(s)
}
func (w *writer) bytes(b []byte) {
	if b == nil {
		w.i32(-1)
		return
	}
	w.i32(int32(len(b)))
	w.b = append(w.b, b...)
}
func (w *writer) arrayLen(n int) { w.i32(int32(n)) }

type reader struct {
	b   []byte
	off int
}

func (r *reader) take(n int) []byte {
	if n < 0 || len(r.b)-r.off < n {
		log.Fatalf("response truncated: need %d bytes at %d of %d", n, r.off, len(r.b))
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}
func (r *reader) i16() int16 { return int16(binary.BigEndian.Uint16(r.take(2))) }
func (r *reader) i32() int32 { return int32(binary.BigEndian.Uint32(r.take(4))) }
func (r *reader) i64() int64 { return int64(binary.BigEndian.Uint64(r.take(8))) }
func (r *reader) str() string {
	s, null := r.nullableStr()
	if null {
		log.Fatal("unexpected null string in response")
	}
	return s
}
func (r *reader) nullableStr() (string, bool) {
	n := int(r.i16())
	if n < 0 {
		return "", true
	}
	return string(r.take(n)), false
}
func (r *reader) bytes() []byte {
	n := int(r.i32())
	if n < 0 {
		return nil
	}
	return append([]byte(nil), r.take(n)...)
}
func (r *reader) arrayLen() int { return int(r.i32()) }
func (r *reader) done() {
	if r.off != len(r.b) {
		log.Fatalf("response has %d trailing bytes", len(r.b)-r.off)
	}
}

// --- client ----------------------------------------------------------

type client struct {
	c    net.Conn
	corr int32
}

func (kc *client) roundTrip(key, version int16, body []byte) *reader {
	kc.corr++
	frame := kafka.EncodeRequest(kafka.RequestHeader{
		APIKey: key, APIVersion: version,
		CorrelationID: kc.corr, ClientID: "kafka-groups-example",
	}, body)
	if _, err := kc.c.Write(frame); err != nil {
		log.Fatal(err)
	}
	resp, err := kafka.ReadFrame(kc.c)
	if err != nil {
		log.Fatalf("read response api %d v%d: %v", key, version, err)
	}
	if len(resp) < 4 || int32(binary.BigEndian.Uint32(resp[0:4])) != kc.corr {
		log.Fatalf("bad response header for api %d", key)
	}
	return &reader{b: resp[4:]}
}

func main() {
	broker := kafka.NewBroker()
	if err := broker.CreateTopic("orders", 1); err != nil {
		log.Fatal(err)
	}
	ln, err := kafka.ServeWithOptions("127.0.0.1:0", nil, kafka.Options{Broker: broker})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	kc := &client{c: conn}

	// Produce v8: three records in one v2 record batch.
	records := kafka.EncodeRecordBatch([]kafka.Record{
		{Key: []byte("o-1"), Value: []byte("order-1 placed")},
		{Key: []byte("o-2"), Value: []byte("order-2 placed")},
		{Key: []byte("o-3"), Value: []byte("order-3 placed")},
	})
	w := &writer{}
	w.nullableStr("", true) // transactional_id
	w.i16(1)                // acks
	w.i32(5000)             // timeout_ms
	w.arrayLen(1)
	w.str("orders")
	w.arrayLen(1)
	w.i32(0) // partition
	w.bytes(records)
	r := kc.roundTrip(kafka.APIProduce, 8, w.b)
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("produce topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("produce partitions = %d", n)
	}
	_ = r.i32()
	produceErr, baseOffset := r.i16(), r.i64()
	_ = r.i64() // log_append_time_ms
	_ = r.i64() // log_start_offset
	if n := r.arrayLen(); n != 0 {
		log.Fatalf("produce record_errors = %d", n)
	}
	_, _ = r.nullableStr()
	_ = r.i32() // throttle_time_ms
	r.done()
	if produceErr != kafka.ErrNone {
		log.Fatalf("produce error %d", produceErr)
	}
	fmt.Printf("produced 3 records to orders-0 at base offset %d\n", baseOffset)

	// FindCoordinator v2 for the consumer group.
	w = &writer{}
	w.str("order-workers")
	w.i8(0) // coordinator type: group
	r = kc.roundTrip(kafka.APIFindCoordinator, 2, w.b)
	_ = r.i32() // throttle_time_ms
	if code := r.i16(); code != kafka.ErrNone {
		log.Fatalf("findcoordinator error %d", code)
	}
	nodeID, host, port := r.i32(), r.str(), r.i32()
	r.done()
	fmt.Printf("coordinator for order-workers: node %d at %s:%d\n", nodeID, host, port)

	// JoinGroup v4: sole member, so it is the leader.
	w = &writer{}
	w.str("order-workers")
	w.i32(10000) // session timeout
	w.i32(10000) // rebalance timeout
	w.str("member-1")
	w.str("consumer") // protocol type
	w.arrayLen(1)
	w.str("range") // assignment strategy
	w.bytes([]byte("orders"))
	r = kc.roundTrip(kafka.APIJoinGroup, 4, w.b)
	_ = r.i32() // throttle_time_ms
	joinErr, generation := r.i16(), r.i32()
	protocol, leader, member := r.str(), r.str(), r.str()
	members := r.arrayLen()
	for i := 0; i < members; i++ {
		_ = r.str()   // member id
		_ = r.bytes() // metadata
	}
	r.done()
	if joinErr != kafka.ErrNone || leader != "member-1" || members != 1 {
		log.Fatalf("join: err=%d leader=%q members=%d", joinErr, leader, members)
	}
	fmt.Printf("joined group: member=%s leader=%s generation=%d protocol=%s\n",
		member, leader, generation, protocol)

	// SyncGroup v2: the leader assigns orders-0 to itself.
	assignment := []byte("orders partition 0 -> member-1")
	w = &writer{}
	w.str("order-workers")
	w.i32(generation)
	w.str("member-1")
	w.arrayLen(1)
	w.str("member-1")
	w.bytes(assignment)
	r = kc.roundTrip(kafka.APISyncGroup, 2, w.b)
	_ = r.i32() // throttle_time_ms
	syncErr, gotAssignment := r.i16(), r.bytes()
	r.done()
	if syncErr != kafka.ErrNone || string(gotAssignment) != string(assignment) {
		log.Fatalf("sync: err=%d assignment=%q", syncErr, gotAssignment)
	}
	fmt.Printf("synced, assignment: %s\n", gotAssignment)

	// Fetch v11 from offset 0 and decode the record batch.
	w = &writer{}
	w.i32(-1) // replica_id
	w.i32(0)  // max_wait_ms
	w.i32(1)  // min_bytes
	w.i32(1 << 20)
	w.i8(0) // isolation_level
	w.i32(0)
	w.i32(-1) // session_id, session_epoch
	w.arrayLen(1)
	w.str("orders")
	w.arrayLen(1)
	w.i32(0)  // partition
	w.i32(-1) // current_leader_epoch
	w.i64(0)  // fetch_offset
	w.i64(-1) // log_start_offset
	w.i32(1 << 20)
	w.arrayLen(0) // forgotten_topics_data
	w.str("")     // rack_id
	r = kc.roundTrip(kafka.APIFetch, 11, w.b)
	_ = r.i32() // throttle_time_ms
	if code := r.i16(); code != kafka.ErrNone {
		log.Fatalf("fetch top-level error %d", code)
	}
	_ = r.i32() // session_id
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("fetch topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("fetch partitions = %d", n)
	}
	_ = r.i32()
	fetchErr, highWatermark := r.i16(), r.i64()
	_ = r.i64() // last_stable_offset
	_ = r.i64() // log_start_offset
	if n := r.arrayLen(); n != -1 {
		log.Fatalf("aborted_transactions len = %d, want null", n)
	}
	_ = r.i32() // preferred_read_replica
	fetched := r.bytes()
	r.done()
	if fetchErr != kafka.ErrNone {
		log.Fatalf("fetch error %d", fetchErr)
	}
	var values []string
	for len(fetched) > 0 {
		batchLen := int(int32(binary.BigEndian.Uint32(fetched[8:12])))
		rb, err := kafka.DecodeRecordBatch(fetched[:12+batchLen])
		if err != nil {
			log.Fatalf("decode fetched batch: %v", err)
		}
		for _, rec := range rb.Records {
			values = append(values, string(rec.Value))
		}
		fetched = fetched[12+batchLen:]
	}
	fmt.Printf("fetched %d records (high watermark %d): %q\n", len(values), highWatermark, values)
	if len(values) != 3 || highWatermark != 3 {
		log.Fatalf("want 3 records / high watermark 3, got %d / %d", len(values), highWatermark)
	}

	// OffsetCommit v5: commit the next offset to consume (3).
	w = &writer{}
	w.str("order-workers")
	w.i32(generation)
	w.str("member-1")
	w.arrayLen(1)
	w.str("orders")
	w.arrayLen(1)
	w.i32(0)
	w.i64(int64(len(values)))
	w.nullableStr("processed", false)
	r = kc.roundTrip(kafka.APIOffsetCommit, 5, w.b)
	_ = r.i32() // throttle_time_ms
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("offsetcommit topics = %d", n)
	}
	_ = r.str()
	_ = r.arrayLen()
	_ = r.i32()
	if code := r.i16(); code != kafka.ErrNone {
		log.Fatalf("offsetcommit error %d", code)
	}
	r.done()
	fmt.Printf("committed offset %d for orders-0\n", len(values))

	// OffsetFetch v5: read it back, then heartbeat to stay in the group.
	w = &writer{}
	w.str("order-workers")
	w.arrayLen(1)
	w.str("orders")
	w.arrayLen(1)
	w.i32(0)
	r = kc.roundTrip(kafka.APIOffsetFetch, 5, w.b)
	_ = r.i32() // throttle_time_ms
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("offsetfetch topics = %d", n)
	}
	_ = r.str()
	if n := r.arrayLen(); n != 1 {
		log.Fatalf("offsetfetch partitions = %d", n)
	}
	_ = r.i32()
	committed := r.i64()
	_ = r.i32() // committed_leader_epoch
	meta, _ := r.nullableStr()
	if code := r.i16(); code != kafka.ErrNone {
		log.Fatalf("offsetfetch error %d", code)
	}
	r.done()
	fmt.Printf("offset fetch: committed=%d metadata=%q\n", committed, meta)
	if committed != 3 {
		log.Fatalf("committed offset = %d, want 3", committed)
	}

	w = &writer{}
	w.str("order-workers")
	w.i32(generation)
	w.str("member-1")
	r = kc.roundTrip(kafka.APIHeartbeat, 2, w.b)
	_ = r.i32() // throttle_time_ms
	if code := r.i16(); code != kafka.ErrNone {
		log.Fatalf("heartbeat error %d", code)
	}
	r.done()
	fmt.Println("heartbeat OK")
	fmt.Println("OK kafka_groups")
}
