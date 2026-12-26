package mongodb

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func dialMongoOpts(t *testing.T, opts Options) *mongoClient {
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
	return &mongoClient{t, c}
}

func insertDocs(t *testing.T, m *mongoClient, coll string, docs []any) {
	t.Helper()
	reply := m.send(Doc{{"insert", coll}, {"documents", docs}, {"$db", "test"}})
	if reply.Get("ok") != float64(1) {
		t.Fatalf("insert reply %#v", reply)
	}
}

func TestDecimal128Codec(t *testing.T) {
	// Known BID vectors: 1 -> hi 0x3040000000000000, lo 1.
	one, err := ParseDecimal128("1")
	if err != nil || one.Hi != 0x3040000000000000 || one.Lo != 1 {
		t.Fatalf("ParseDecimal128(1) = %#v err=%v", one, err)
	}
	cases := map[string]string{
		"0":                                  "0",
		"0.00":                               "0.00",
		"123.45":                             "123.45",
		"-123.450":                           "-123.450",
		"1E+3":                               "1E+3",
		"1000":                               "1000",
		"0.000001":                           "0.000001",
		"1E-7":                               "1E-7",
		"1.20E-7":                            "1.20E-7",
		"NaN":                                "NaN",
		"Infinity":                           "Infinity",
		"-Infinity":                          "-Infinity",
		"9999999999999999999999999999999999": "9999999999999999999999999999999999",
		"7.5E+20":                            "7.5E+20",
	}
	for in, want := range cases {
		d, err := ParseDecimal128(in)
		if err != nil {
			t.Fatalf("ParseDecimal128(%q): %v", in, err)
		}
		if got := d.String(); got != want {
			t.Fatalf("Decimal128(%q).String() = %q, want %q", in, got, want)
		}
		// BSON round-trip preserves the raw halves.
		enc, err := EncodeDocument(Doc{{"v", d}})
		if err != nil {
			t.Fatal(err)
		}
		dec, err := DecodeDocument(enc)
		if err != nil {
			t.Fatal(err)
		}
		if got := dec.Get("v").(Decimal128); got != d {
			t.Fatalf("BSON round-trip %q: %#v != %#v", in, got, d)
		}
	}
	for _, bad := range []string{"", "abc", "1.2.3", "12345678901234567890123456789012345", "1E+9999"} {
		if _, err := ParseDecimal128(bad); err == nil {
			t.Fatalf("ParseDecimal128(%q) accepted", bad)
		}
	}
	a, _ := ParseDecimal128("2.50")
	b, _ := ParseDecimal128("2.5")
	if compareDecimal128(a, b) != 0 {
		t.Fatal("2.50 != 2.5 numerically")
	}
	c, _ := ParseDecimal128("-1")
	if compareDecimal128(c, a) >= 0 {
		t.Fatal("-1 >= 2.50")
	}
	if a.Float64() != 2.5 {
		t.Fatalf("Float64 %v", a.Float64())
	}
}

func TestRegexBSONAndFilter(t *testing.T) {
	enc, err := EncodeDocument(Doc{{"r", Regex{Pattern: "^ab.*z$", Options: "mi"}}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeDocument(enc)
	if err != nil {
		t.Fatal(err)
	}
	re := dec.Get("r").(Regex)
	if re.Pattern != "^ab.*z$" || re.Options != "im" {
		t.Fatalf("regex round-trip %#v (options must be sorted)", re)
	}

	m := dialMongo(t)
	insertDocs(t, m, "people", []any{
		Doc{{"_id", int32(1)}, {"name", "Alice"}},
		Doc{{"_id", int32(2)}, {"name", "bob"}},
		Doc{{"_id", int32(3)}, {"name", "ALINA"}},
	})
	reply := m.send(Doc{{"find", "people"},
		{"filter", Doc{{"name", Regex{Pattern: "^ali", Options: "i"}}}},
		{"$db", "test"}})
	if batch := firstBatch(t, reply); len(batch) != 2 {
		t.Fatalf("regex filter batch %v", batch)
	}
	reply = m.send(Doc{{"find", "people"},
		{"filter", Doc{{"name", Doc{{"$regex", "^B"}, {"$options", "i"}}}}},
		{"$db", "test"}})
	if batch := firstBatch(t, reply); len(batch) != 1 {
		t.Fatalf("$regex filter batch %v", batch)
	}
}

func TestFindSortProjectionCursors(t *testing.T) {
	m := dialMongo(t)
	var docs []any
	for i := 1; i <= 10; i++ {
		docs = append(docs, Doc{{"_id", int32(i)}, {"n", int32(i)}, {"grp", fmt.Sprint(i % 2)}})
	}
	insertDocs(t, m, "nums", docs)

	// Sort desc, skip 2, limit 3, projection without _id.
	reply := m.send(Doc{{"find", "nums"},
		{"filter", Doc{}},
		{"sort", Doc{{"n", int32(-1)}}},
		{"skip", int32(2)},
		{"limit", int32(3)},
		{"projection", Doc{{"n", int32(1)}, {"_id", int32(0)}}},
		{"$db", "test"}})
	batch := firstBatch(t, reply)
	if len(batch) != 3 {
		t.Fatalf("sorted batch %v", batch)
	}
	for i, want := range []int32{8, 7, 6} {
		d := batch[i].(Doc)
		if d.Get("n") != want || d.Get("_id") != nil || d.Get("grp") != nil {
			t.Fatalf("batch[%d] %#v", i, d)
		}
	}

	// Multi-batch cursor: batchSize 4 over 10 docs -> 4/4/2.
	reply = m.send(Doc{{"find", "nums"}, {"filter", Doc{}},
		{"sort", Doc{{"n", int32(1)}}}, {"batchSize", int32(4)}, {"$db", "test"}})
	cursor := reply.Get("cursor").(Doc)
	cursorID := cursor.Get("id").(int64)
	if cursorID == 0 || len(firstBatch(t, reply)) != 4 {
		t.Fatalf("first batch cursor %#v", cursor)
	}
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "nums"},
		{"batchSize", int32(4)}, {"$db", "test"}})
	cursor = reply.Get("cursor").(Doc)
	next, _ := cursor.Get("nextBatch").([]any)
	if len(next) != 4 || cursor.Get("id").(int64) != cursorID {
		t.Fatalf("second batch %#v", cursor)
	}
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "nums"}, {"$db", "test"}})
	cursor = reply.Get("cursor").(Doc)
	next, _ = cursor.Get("nextBatch").([]any)
	if len(next) != 2 || cursor.Get("id").(int64) != 0 {
		t.Fatalf("final batch %#v", cursor)
	}
	// Exhausted cursor is gone.
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "nums"}, {"$db", "test"}})
	if reply.Get("ok") != float64(0) || reply.Get("code") != int32(43) {
		t.Fatalf("getMore exhausted %#v", reply)
	}

	// killCursors removes a live cursor.
	reply = m.send(Doc{{"find", "nums"}, {"filter", Doc{}},
		{"batchSize", int32(3)}, {"$db", "test"}})
	cursorID = reply.Get("cursor").(Doc).Get("id").(int64)
	reply = m.send(Doc{{"killCursors", "nums"},
		{"cursors", []any{cursorID, int64(424242)}}, {"$db", "test"}})
	killed, _ := reply.Get("cursorsKilled").([]any)
	notFound, _ := reply.Get("cursorsNotFound").([]any)
	if len(killed) != 1 || killed[0] != cursorID || len(notFound) != 1 {
		t.Fatalf("killCursors %#v", reply)
	}
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "nums"}, {"$db", "test"}})
	if reply.Get("code") != int32(43) {
		t.Fatalf("getMore killed %#v", reply)
	}
}

func TestAggregationPipeline(t *testing.T) {
	m := dialMongo(t)
	insertDocs(t, m, "sales", []any{
		Doc{{"_id", int32(1)}, {"region", "east"}, {"amount", int32(10)}, {"tags", []any{"a", "b"}}},
		Doc{{"_id", int32(2)}, {"region", "east"}, {"amount", int32(30)}, {"tags", []any{"b"}}},
		Doc{{"_id", int32(3)}, {"region", "west"}, {"amount", int32(5)}, {"tags", []any{}}},
		Doc{{"_id", int32(4)}, {"region", "west"}, {"amount", int32(15)}, {"tags", []any{"c", "a"}}},
	})
	agg := func(pipeline []any) Doc {
		return m.send(Doc{{"aggregate", "sales"}, {"pipeline", pipeline},
			{"cursor", Doc{}}, {"$db", "test"}})
	}
	// $match + $group with all accumulators + $sort.
	reply := agg([]any{
		Doc{{"$match", Doc{{"amount", Doc{{"$gte", int32(10)}}}}}},
		Doc{{"$group", Doc{
			{"_id", "$region"},
			{"total", Doc{{"$sum", "$amount"}}},
			{"avg", Doc{{"$avg", "$amount"}}},
			{"lo", Doc{{"$min", "$amount"}}},
			{"hi", Doc{{"$max", "$amount"}}},
			{"n", Doc{{"$count", Doc{}}}},
		}}},
		Doc{{"$sort", Doc{{"_id", int32(1)}}}},
	})
	batch := firstBatch(t, reply)
	if len(batch) != 2 {
		t.Fatalf("group batch %v", batch)
	}
	east := batch[0].(Doc)
	if east.Get("_id") != "east" || east.Get("total") != int32(40) ||
		east.Get("avg") != float64(20) || east.Get("lo") != int32(10) ||
		east.Get("hi") != int32(30) || east.Get("n") != int32(2) {
		t.Fatalf("east group %#v", east)
	}
	west := batch[1].(Doc)
	if west.Get("_id") != "west" || west.Get("total") != int32(15) || west.Get("n") != int32(1) {
		t.Fatalf("west group %#v", west)
	}
	// $project computed + rename, $skip/$limit.
	reply = agg([]any{
		Doc{{"$sort", Doc{{"amount", int32(-1)}}}},
		Doc{{"$skip", int32(1)}},
		Doc{{"$limit", int32(2)}},
		Doc{{"$project", Doc{{"_id", int32(0)}, {"where", "$region"},
			{"double", Doc{{"$multiply", []any{"$amount", int32(2)}}}}}}},
	})
	batch = firstBatch(t, reply)
	if len(batch) != 2 || batch[0].(Doc).Get("double") != int64(30) ||
		batch[0].(Doc).Get("where") != "west" {
		t.Fatalf("project batch %v", batch)
	}
	// $unwind + $group by tag.
	reply = agg([]any{
		Doc{{"$unwind", "$tags"}},
		Doc{{"$group", Doc{{"_id", "$tags"}, {"n", Doc{{"$sum", int32(1)}}}}}},
		Doc{{"$sort", Doc{{"_id", int32(1)}}}},
	})
	batch = firstBatch(t, reply)
	if len(batch) != 3 || batch[0].(Doc).Get("_id") != "a" || batch[0].(Doc).Get("n") != int32(2) {
		t.Fatalf("unwind batch %v", batch)
	}
	// $count.
	reply = agg([]any{
		Doc{{"$match", Doc{{"region", "east"}}}},
		Doc{{"$count", "eastCount"}},
	})
	batch = firstBatch(t, reply)
	if len(batch) != 1 || batch[0].(Doc).Get("eastCount") != int32(2) {
		t.Fatalf("count batch %v", batch)
	}
	// Unknown stage errors.
	reply = agg([]any{Doc{{"$lookup", Doc{}}}})
	if reply.Get("ok") != float64(0) || !strings.Contains(reply.Get("errmsg").(string), "$lookup") {
		t.Fatalf("unknown stage %#v", reply)
	}
	// Aggregate cursor batching.
	reply = m.send(Doc{{"aggregate", "sales"},
		{"pipeline", []any{Doc{{"$sort", Doc{{"_id", int32(1)}}}}}},
		{"cursor", Doc{{"batchSize", int32(3)}}}, {"$db", "test"}})
	cursor := reply.Get("cursor").(Doc)
	if len(firstBatch(t, reply)) != 3 || cursor.Get("id").(int64) == 0 {
		t.Fatalf("aggregate cursor %#v", cursor)
	}
	reply = m.send(Doc{{"getMore", cursor.Get("id").(int64)},
		{"collection", "sales"}, {"$db", "test"}})
	next, _ := reply.Get("cursor").(Doc).Get("nextBatch").([]any)
	if len(next) != 1 {
		t.Fatalf("aggregate getMore %v", next)
	}
}

// scramClientProof computes the client-final message for tests.
func scramClientProof(password, clientFirstBare, serverFirst string) string {
	salt, _ := base64.StdEncoding.DecodeString(scramAttr(serverFirst, 's'))
	iter := 4096
	fmt.Sscanf(scramAttr(serverFirst, 'i'), "%d", &iter)
	combinedNonce := scramAttr(serverFirst, 'r')
	withoutProof := "c=" + base64.StdEncoding.EncodeToString([]byte("n,,")) + ",r=" + combinedNonce
	authMessage := clientFirstBare + "," + serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(password), salt, iter, sha256.Size)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	sig := hmacSHA256(storedKey[:], authMessage)
	proof := make([]byte, sha256.Size)
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
}

func TestSCRAMAuthWire(t *testing.T) {
	m := dialMongoOpts(t, Options{Users: map[string]string{"sujit": "s3cret"}})
	// hello is allowed and advertises SCRAM.
	reply := m.send(Doc{{"hello", int32(1)},
		{"saslSupportedMechs", "admin.sujit"}, {"$db", "admin"}})
	mechs, _ := reply.Get("saslSupportedMechs").([]any)
	if len(mechs) != 1 || mechs[0] != "SCRAM-SHA-256" {
		t.Fatalf("hello mechs %#v", reply)
	}
	// Commands before auth are Unauthorized (13).
	reply = m.send(Doc{{"find", "nums"}, {"$db", "test"}})
	if reply.Get("ok") != float64(0) || reply.Get("code") != int32(13) {
		t.Fatalf("unauth find %#v", reply)
	}
	reply = m.send(Doc{{"ping", int32(1)}, {"$db", "admin"}})
	if reply.Get("code") != int32(13) {
		t.Fatalf("unauth ping %#v", reply)
	}
	// Wrong password fails at proof verification.
	auth := func(user, password string) Doc {
		clientNonce := base64.StdEncoding.EncodeToString([]byte("clientnonce12345"))
		clientFirstBare := "n=" + user + ",r=" + clientNonce
		reply := m.send(Doc{{"saslStart", int32(1)},
			{"mechanism", "SCRAM-SHA-256"},
			{"payload", []byte("n,," + clientFirstBare)},
			{"$db", "admin"}})
		if reply.Get("ok") != float64(1) {
			return reply
		}
		serverFirst := string(reply.Get("payload").([]byte))
		clientFinal := scramClientProof(password, clientFirstBare, serverFirst)
		reply = m.send(Doc{{"saslContinue", int32(1)},
			{"conversationId", int32(1)},
			{"payload", []byte(clientFinal)},
			{"$db", "admin"}})
		if reply.Get("ok") != float64(1) {
			return reply
		}
		if !strings.HasPrefix(string(reply.Get("payload").([]byte)), "v=") {
			t.Fatalf("server-final payload %q", reply.Get("payload"))
		}
		return m.send(Doc{{"saslContinue", int32(1)},
			{"conversationId", int32(1)},
			{"payload", []byte{}},
			{"$db", "admin"}})
	}
	if reply := auth("sujit", "wrong"); reply.Get("ok") != float64(0) ||
		reply.Get("code") != int32(18) {
		t.Fatalf("wrong password %#v", reply)
	}
	if reply := auth("ghost", "s3cret"); reply.Get("ok") != float64(0) {
		t.Fatalf("unknown user %#v", reply)
	}
	reply = auth("sujit", "s3cret")
	if reply.Get("ok") != float64(1) || reply.Get("done") != true {
		t.Fatalf("auth success %#v", reply)
	}
	// Authenticated commands work.
	insertDocs(t, m, "nums", []any{Doc{{"_id", int32(1)}, {"n", int32(7)}}})
	reply = m.send(Doc{{"find", "nums"}, {"$db", "test"}})
	if len(firstBatch(t, reply)) != 1 {
		t.Fatalf("authed find %#v", reply)
	}
	reply = m.send(Doc{{"connectionStatus", int32(1)}, {"$db", "admin"}})
	authInfo := reply.Get("authInfo").(Doc)
	users, _ := authInfo.Get("authenticatedUsers").([]any)
	if len(users) != 1 || users[0].(Doc).Get("user") != "sujit" {
		t.Fatalf("connectionStatus %#v", reply)
	}
	// Logout re-locks the connection.
	m.send(Doc{{"logout", int32(1)}, {"$db", "admin"}})
	reply = m.send(Doc{{"find", "nums"}, {"$db", "test"}})
	if reply.Get("code") != int32(13) {
		t.Fatalf("post-logout find %#v", reply)
	}
}
