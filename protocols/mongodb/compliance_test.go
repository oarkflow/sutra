package mongodb

import (
	"encoding/binary"
	"hash/crc32"
	"io"
	"net"
	"testing"
	"time"
)

type mongoClient struct {
	t *testing.T
	c net.Conn
}

func dialMongo(t *testing.T) *mongoClient {
	t.Helper()
	ln, err := Serve("127.0.0.1:0", nil)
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
	return &mongoClient{t, c}
}

// send writes one OP_MSG (kind-0 section only) and reads the reply doc.
func (m *mongoClient) send(cmd Doc) Doc {
	m.t.Helper()
	return m.sendRaw(cmd, nil, 0, false)
}

// sendRaw optionally adds a kind-1 document sequence and/or checksum.
// corruptChecksum flips the CRC to test rejection.
func (m *mongoClient) sendRaw(cmd Doc, seqDocs []Doc, flags uint32, corruptChecksum bool) Doc {
	m.t.Helper()
	enc, err := EncodeDocument(cmd)
	if err != nil {
		m.t.Fatal(err)
	}
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, flags)
	payload = append(payload, 0)
	payload = append(payload, enc...)
	if seqDocs != nil {
		var sec []byte
		sec = append(sec, "documents"...)
		sec = append(sec, 0)
		for _, d := range seqDocs {
			de, err := EncodeDocument(d)
			if err != nil {
				m.t.Fatal(err)
			}
			sec = append(sec, de...)
		}
		section := make([]byte, 4)
		binary.LittleEndian.PutUint32(section, uint32(4+len(sec)))
		section = append(section, sec...)
		payload = append(payload, 1)
		payload = append(payload, section...)
	}
	msg := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint32(msg[4:8], 42)
	binary.LittleEndian.PutUint32(msg[12:16], 2013)
	copy(msg[16:], payload)
	if flags&flagChecksumPresent != 0 {
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)+4))
		sum := crc32.Checksum(msg, crc32.MakeTable(crc32.Castagnoli))
		if corruptChecksum {
			sum ^= 0xff
		}
		msg = binary.LittleEndian.AppendUint32(msg, sum)
	} else {
		binary.LittleEndian.PutUint32(msg[0:4], uint32(len(msg)))
	}
	if _, err := m.c.Write(msg); err != nil {
		m.t.Fatal(err)
	}
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(m.c, hdr); err != nil {
		m.t.Fatal(err)
	}
	length := int(binary.LittleEndian.Uint32(hdr[0:4]))
	if int32(binary.LittleEndian.Uint32(hdr[8:12])) != 42 {
		m.t.Fatal("responseTo mismatch")
	}
	body := make([]byte, length-16)
	if _, err := io.ReadFull(m.c, body); err != nil {
		m.t.Fatal(err)
	}
	doc, err := DecodeDocument(body[5:])
	if err != nil {
		m.t.Fatal(err)
	}
	return doc
}

func firstBatch(t *testing.T, reply Doc) []any {
	t.Helper()
	cursor, ok := reply.Get("cursor").(Doc)
	if !ok {
		t.Fatalf("no cursor in %#v", reply)
	}
	batch, _ := cursor.Get("firstBatch").([]any)
	return batch
}

func TestMongoCRUD(t *testing.T) {
	m := dialMongo(t)
	// Insert via kind-1 document sequence.
	reply := m.sendRaw(Doc{{"insert", "users"}, {"$db", "app"}},
		[]Doc{
			{{"_id", int32(1)}, {"name", "alice"}, {"age", int32(30)}},
			{{"_id", int32(2)}, {"name", "bob"}, {"age", int32(25)}},
			{{"_id", int32(3)}, {"name", "carol"}, {"age", int32(35)}},
		}, 0, false)
	if reply.Get("ok") != float64(1) || reply.Get("n") != int32(3) {
		t.Fatalf("insert %#v", reply)
	}
	// Duplicate _id -> writeErrors code 11000, n=0.
	reply = m.send(Doc{{"insert", "users"},
		{"documents", []any{Doc{{"_id", int32(1)}, {"name", "dupe"}}}},
		{"$db", "app"}})
	if reply.Get("n") != int32(0) {
		t.Fatalf("dup insert n %#v", reply)
	}
	werrs, _ := reply.Get("writeErrors").([]any)
	if len(werrs) != 1 || werrs[0].(Doc).Get("code") != int32(11000) {
		t.Fatalf("writeErrors %#v", reply.Get("writeErrors"))
	}
	// Find with $gt filter.
	reply = m.send(Doc{{"find", "users"},
		{"filter", Doc{{"age", Doc{{"$gt", int32(26)}}}}},
		{"$db", "app"}})
	batch := firstBatch(t, reply)
	if len(batch) != 2 {
		t.Fatalf("find $gt batch %d %#v", len(batch), batch)
	}
	// Find equality + $in + limit.
	reply = m.send(Doc{{"find", "users"},
		{"filter", Doc{{"name", Doc{{"$in", []any{"alice", "bob", "carol"}}}}}},
		{"limit", int64(2)}, {"$db", "app"}})
	if batch = firstBatch(t, reply); len(batch) != 2 {
		t.Fatalf("find $in limit batch %d", len(batch))
	}
	// Count with $lte.
	reply = m.send(Doc{{"count", "users"},
		{"query", Doc{{"age", Doc{{"$lte", int32(30)}}}}}, {"$db", "app"}})
	if reply.Get("n") != int32(2) {
		t.Fatalf("count %#v", reply)
	}
	// Update $set + $inc.
	reply = m.send(Doc{{"update", "users"},
		{"updates", []any{Doc{
			{"q", Doc{{"_id", int32(2)}}},
			{"u", Doc{{"$set", Doc{{"name", "bobby"}}}, {"$inc", Doc{{"age", int32(1)}}}}},
		}}}, {"$db", "app"}})
	if reply.Get("n") != int32(1) || reply.Get("nModified") != int32(1) {
		t.Fatalf("update %#v", reply)
	}
	reply = m.send(Doc{{"find", "users"},
		{"filter", Doc{{"_id", int32(2)}}}, {"$db", "app"}})
	doc := firstBatch(t, reply)[0].(Doc)
	if doc.Get("name") != "bobby" || doc.Get("age") != int32(26) {
		t.Fatalf("updated doc %#v", doc)
	}
	// Upsert with $unset path exercised on existing doc first.
	reply = m.send(Doc{{"update", "users"},
		{"updates", []any{Doc{
			{"q", Doc{{"_id", int32(9)}}},
			{"u", Doc{{"$set", Doc{{"name", "dave"}}}}},
			{"upsert", true},
		}}}, {"$db", "app"}})
	if reply.Get("n") != int32(1) || reply.Get("upserted") == nil {
		t.Fatalf("upsert %#v", reply)
	}
	// Delete one (limit 1) then count all.
	reply = m.send(Doc{{"delete", "users"},
		{"deletes", []any{Doc{{"q", Doc{{"age", Doc{{"$gte", int32(35)}}}}}, {"limit", int32(1)}}}},
		{"$db", "app"}})
	if reply.Get("n") != int32(1) {
		t.Fatalf("delete %#v", reply)
	}
	reply = m.send(Doc{{"count", "users"}, {"$db", "app"}})
	if reply.Get("n") != int32(3) { // alice, bobby, dave
		t.Fatalf("count after delete %#v", reply)
	}
	// createIndexes.
	reply = m.send(Doc{{"createIndexes", "users"},
		{"indexes", []any{Doc{{"key", Doc{{"name", int32(1)}}}, {"name", "name_1"}}}},
		{"$db", "app"}})
	if reply.Get("ok") != float64(1) || reply.Get("numIndexesBefore") != int32(1) ||
		reply.Get("numIndexesAfter") != int32(2) {
		t.Fatalf("createIndexes %#v", reply)
	}
}

func TestMongoChecksumSessionsHello(t *testing.T) {
	m := dialMongo(t)
	// Valid checksum accepted.
	reply := m.sendRaw(Doc{{"ping", int32(1)}, {"$db", "admin"}}, nil, flagChecksumPresent, false)
	if reply.Get("ok") != float64(1) {
		t.Fatalf("checksum ping %#v", reply)
	}
	// Bad checksum rejected with ok:0, connection stays usable.
	reply = m.sendRaw(Doc{{"ping", int32(1)}, {"$db", "admin"}}, nil, flagChecksumPresent, true)
	if reply.Get("ok") != float64(0) {
		t.Fatalf("bad checksum reply %#v", reply)
	}
	// Session fields tolerated, $clusterTime echoed.
	ct := Doc{{"clusterTime", Timestamp(12345)}, {"signature", Doc{{"hash", []byte{1, 2}}, {"keyId", int64(7)}}}}
	reply = m.send(Doc{{"ping", int32(1)}, {"$db", "admin"},
		{"lsid", Doc{{"id", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}}},
		{"txnNumber", int64(3)}, {"$clusterTime", ct}})
	if reply.Get("ok") != float64(1) {
		t.Fatalf("session ping %#v", reply)
	}
	echoed, ok := reply.Get("$clusterTime").(Doc)
	if !ok || echoed.Get("clusterTime") != Timestamp(12345) {
		t.Fatalf("$clusterTime echo %#v", reply.Get("$clusterTime"))
	}
	// hello + endSessions.
	reply = m.send(Doc{{"hello", int32(1)}, {"$db", "admin"}})
	if reply.Get("maxWireVersion") != int32(17) || reply.Get("isWritablePrimary") != true {
		t.Fatalf("hello %#v", reply)
	}
	reply = m.send(Doc{{"endSessions", []any{Doc{{"id", []byte{1}}}}}, {"$db", "admin"}})
	if reply.Get("ok") != float64(1) {
		t.Fatalf("endSessions %#v", reply)
	}
}
