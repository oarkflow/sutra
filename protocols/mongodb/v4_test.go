package mongodb

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func aggCmd(coll string, pipeline []any) Doc {
	return Doc{{"aggregate", coll}, {"pipeline", pipeline},
		{"cursor", Doc{}}, {"$db", "test"}}
}

func TestLookupAndFacet(t *testing.T) {
	m := dialMongo(t)
	insertDocs(t, m, "orders", []any{
		Doc{{"_id", int32(1)}, {"item", "almonds"}, {"price", int32(12)}, {"qty", int32(2)}},
		Doc{{"_id", int32(2)}, {"item", "pecans"}, {"price", int32(20)}, {"qty", int32(1)}},
		Doc{{"_id", int32(3)}, {"item", "almonds"}, {"price", int32(12)}, {"qty", int32(3)}},
	})
	insertDocs(t, m, "inventory", []any{
		Doc{{"_id", int32(10)}, {"sku", "almonds"}, {"instock", int32(120)}},
		Doc{{"_id", int32(11)}, {"sku", "pecans"}, {"instock", int32(80)}},
	})
	// Equality $lookup.
	reply := m.send(aggCmd("orders", []any{
		Doc{{"$lookup", Doc{{"from", "inventory"}, {"localField", "item"},
			{"foreignField", "sku"}, {"as", "stock"}}}},
		Doc{{"$sort", Doc{{"_id", int32(1)}}}},
	}))
	batch := firstBatch(t, reply)
	if len(batch) != 3 {
		t.Fatalf("lookup batch %v", batch)
	}
	stock, _ := batch[0].(Doc).Get("stock").([]any)
	if len(stock) != 1 || stock[0].(Doc).Get("instock") != int32(120) {
		t.Fatalf("lookup stock %v", batch[0])
	}
	// let+pipeline $lookup with $$var and $expr.
	reply = m.send(aggCmd("orders", []any{
		Doc{{"$match", Doc{{"_id", int32(2)}}}},
		Doc{{"$lookup", Doc{
			{"from", "inventory"},
			{"let", Doc{{"want", "$item"}, {"minStock", int32(50)}}},
			{"pipeline", []any{
				Doc{{"$match", Doc{{"$expr", Doc{{"$and", []any{
					Doc{{"$eq", []any{"$sku", "$$want"}}},
					Doc{{"$gt", []any{"$instock", "$$minStock"}}},
				}}}}}}},
			}},
			{"as", "stock"},
		}}},
	}))
	batch = firstBatch(t, reply)
	stock, _ = batch[0].(Doc).Get("stock").([]any)
	if len(stock) != 1 || stock[0].(Doc).Get("sku") != "pecans" {
		t.Fatalf("pipeline lookup %v", batch)
	}
	// $facet: two sub-pipelines over the same input.
	reply = m.send(aggCmd("orders", []any{
		Doc{{"$facet", Doc{
			{"byItem", []any{
				Doc{{"$group", Doc{{"_id", "$item"},
					{"n", Doc{{"$sum", int32(1)}}}}}},
				Doc{{"$sort", Doc{{"_id", int32(1)}}}},
			}},
			{"expensive", []any{
				Doc{{"$match", Doc{{"price", Doc{{"$gte", int32(20)}}}}}},
				Doc{{"$count", "n"}},
			}},
		}}},
	}))
	batch = firstBatch(t, reply)
	if len(batch) != 1 {
		t.Fatalf("facet batch %v", batch)
	}
	byItem, _ := batch[0].(Doc).Get("byItem").([]any)
	expensive, _ := batch[0].(Doc).Get("expensive").([]any)
	if len(byItem) != 2 || byItem[0].(Doc).Get("n") != int32(2) ||
		len(expensive) != 1 || expensive[0].(Doc).Get("n") != int32(1) {
		t.Fatalf("facet result %v", batch[0])
	}
}

func TestChangeStream(t *testing.T) {
	m := dialMongo(t)
	insertDocs(t, m, "items", []any{Doc{{"_id", int32(1)}, {"v", "a"}}})

	watch := func(spec Doc) Doc {
		return m.send(Doc{{"aggregate", "items"},
			{"pipeline", []any{Doc{{"$changeStream", spec}}}},
			{"cursor", Doc{}}, {"$db", "test"}})
	}
	reply := watch(Doc{{"fullDocument", "updateLookup"}})
	cursor := reply.Get("cursor").(Doc)
	cursorID := cursor.Get("id").(int64)
	batch := firstBatch(t, reply)
	if cursorID == 0 || len(batch) != 1 {
		t.Fatalf("change stream open cursor=%v batch=%v", cursor, batch)
	}
	ev := batch[0].(Doc)
	if ev.Get("operationType") != "insert" ||
		ev.Get("fullDocument").(Doc).Get("v") != "a" ||
		ev.Get("documentKey").(Doc).Get("_id") != int32(1) ||
		ev.Get("ns").(Doc).Get("coll") != "items" {
		t.Fatalf("insert event %v", ev)
	}
	token := ev.Get("_id")

	// Update + delete, then getMore on the same cursor.
	m.send(Doc{{"update", "items"}, {"updates", []any{Doc{
		{"q", Doc{{"_id", int32(1)}}},
		{"u", Doc{{"$set", Doc{{"v", "b"}}}}},
	}}}, {"$db", "test"}})
	m.send(Doc{{"delete", "items"}, {"deletes", []any{Doc{
		{"q", Doc{{"_id", int32(1)}}}, {"limit", int32(1)},
	}}}, {"$db", "test"}})
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "items"}, {"$db", "test"}})
	cursor = reply.Get("cursor").(Doc)
	next, _ := cursor.Get("nextBatch").([]any)
	if cursor.Get("id").(int64) != cursorID || len(next) != 2 {
		t.Fatalf("getMore cursor %v", cursor)
	}
	upd := next[0].(Doc)
	if upd.Get("operationType") != "update" ||
		upd.Get("fullDocument").(Doc).Get("v") != "b" ||
		upd.Get("updateDescription").(Doc).Get("updatedFields").(Doc).Get("v") != "b" {
		t.Fatalf("update event %v", upd)
	}
	if next[1].(Doc).Get("operationType") != "delete" {
		t.Fatalf("delete event %v", next[1])
	}
	// Empty getMore keeps the cursor open.
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "items"}, {"$db", "test"}})
	cursor = reply.Get("cursor").(Doc)
	next, _ = cursor.Get("nextBatch").([]any)
	if cursor.Get("id").(int64) != cursorID || len(next) != 0 {
		t.Fatalf("empty getMore %v", cursor)
	}
	// Resume after the insert token: only update+delete replay.
	reply = watch(Doc{{"resumeAfter", token}})
	batch = firstBatch(t, reply)
	if len(batch) != 2 || batch[0].(Doc).Get("operationType") != "update" {
		t.Fatalf("resume batch %v", batch)
	}
	// killCursors closes the first cursor.
	reply = m.send(Doc{{"killCursors", "items"},
		{"cursors", []any{cursorID}}, {"$db", "test"}})
	killed, _ := reply.Get("cursorsKilled").([]any)
	if len(killed) != 1 {
		t.Fatalf("killCursors %v", reply)
	}
	reply = m.send(Doc{{"getMore", cursorID}, {"collection", "items"}, {"$db", "test"}})
	if reply.Get("code") != int32(43) {
		t.Fatalf("getMore after kill %v", reply)
	}
}

func TestTransactionsSubset(t *testing.T) {
	m := dialMongo(t)
	insertDocs(t, m, "acct", []any{Doc{{"_id", int32(1)}, {"bal", int32(100)}}})
	lsid := Doc{{"id", []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}}
	count := func() int32 {
		reply := m.send(Doc{{"count", "acct"}, {"$db", "test"}})
		return reply.Get("n").(int32)
	}
	// Write with autocommit=false but no startTransaction: error 251.
	reply := m.send(Doc{{"insert", "acct"},
		{"documents", []any{Doc{{"_id", int32(2)}}}},
		{"lsid", lsid}, {"txnNumber", int64(1)}, {"autocommit", false},
		{"$db", "test"}})
	if reply.Get("code") != int32(251) {
		t.Fatalf("no-start txn write %v", reply)
	}
	// Start, write, abort: write rolled back.
	reply = m.send(Doc{{"insert", "acct"},
		{"documents", []any{Doc{{"_id", int32(2)}, {"bal", int32(50)}}}},
		{"lsid", lsid}, {"txnNumber", int64(1)},
		{"startTransaction", true}, {"autocommit", false},
		{"$db", "test"}})
	if reply.Get("ok") != float64(1) || count() != 2 {
		t.Fatalf("txn insert %v count %d", reply, count())
	}
	m.send(Doc{{"update", "acct"}, {"updates", []any{Doc{
		{"q", Doc{{"_id", int32(1)}}},
		{"u", Doc{{"$set", Doc{{"bal", int32(0)}}}}},
	}}}, {"lsid", lsid}, {"txnNumber", int64(1)}, {"autocommit", false},
		{"$db", "test"}})
	reply = m.send(Doc{{"abortTransaction", int32(1)},
		{"lsid", lsid}, {"txnNumber", int64(1)}, {"autocommit", false},
		{"$db", "admin"}})
	if reply.Get("ok") != float64(1) || count() != 1 {
		t.Fatalf("abort %v count %d", reply, count())
	}
	reply = m.send(Doc{{"find", "acct"}, {"filter", Doc{{"_id", int32(1)}}},
		{"$db", "test"}})
	batch := firstBatch(t, reply)
	if batch[0].(Doc).Get("bal") != int32(100) {
		t.Fatalf("balance after abort %v", batch[0])
	}
	// Start, write, commit: write persists.
	m.send(Doc{{"insert", "acct"},
		{"documents", []any{Doc{{"_id", int32(3)}}}},
		{"lsid", lsid}, {"txnNumber", int64(2)},
		{"startTransaction", true}, {"autocommit", false},
		{"$db", "test"}})
	reply = m.send(Doc{{"commitTransaction", int32(1)},
		{"lsid", lsid}, {"txnNumber", int64(2)}, {"autocommit", false},
		{"$db", "admin"}})
	if reply.Get("ok") != float64(1) || count() != 2 {
		t.Fatalf("commit %v count %d", reply, count())
	}
	// endSessions aborts an open transaction.
	m.send(Doc{{"insert", "acct"},
		{"documents", []any{Doc{{"_id", int32(4)}}}},
		{"lsid", lsid}, {"txnNumber", int64(3)},
		{"startTransaction", true}, {"autocommit", false},
		{"$db", "test"}})
	m.send(Doc{{"endSessions", []any{lsid}}, {"$db", "admin"}})
	if count() != 2 {
		t.Fatalf("count after endSessions %d", count())
	}
}

func TestTLSWire(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := tls.Dial("tcp", ln.Addr().String(),
		&tls.Config{InsecureSkipVerify: true}) // test-only self-signed
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	m := &mongoClient{t, c}
	reply := m.send(Doc{{"ping", int32(1)}, {"$db", "admin"}})
	if reply.Get("ok") != float64(1) {
		t.Fatalf("tls ping %v", reply)
	}
	insertDocs(t, m, "secure", []any{Doc{{"_id", int32(1)}}})
	reply = m.send(Doc{{"count", "secure"}, {"$db", "test"}})
	if reply.Get("n") != int32(1) {
		t.Fatalf("tls count %v", reply)
	}
}
