package postgresql

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func TestBinaryOIDRoundTripV4(t *testing.T) {
	cases := []struct {
		oid  uint32
		text string
		want string // decoded form (defaults to text)
	}{
		{oidNumeric, "12345.6789", ""},
		{oidNumeric, "-0.001", ""},
		{oidNumeric, "100000000", ""},
		{oidNumeric, "0", ""},
		{oidNumeric, "1.50", ""},
		{oidNumeric, "NaN", ""},
		{oidNumeric, "0.00", ""},
		{oidNumeric, "100.00", ""},
		{oidNumeric, "123456789.123456789", ""},
		{oidNumeric, "-98765432109876543210.5", ""},
		{oidUUID, "550e8400-e29b-41d4-a716-446655440000", ""},
		{oidJSON, `{"a":1}`, ""},
		{oidJSONB, `{"a":1}`, ""},
		{oidTimestamptz, "2026-12-26 08:30:00.123456+00", ""},
		{oidTimestamp, "2026-12-26 08:30:00.123456", ""},
		{oidDate, "2026-12-26", ""},
		{oidTime, "08:30:15.25", "08:30:15.250000"},
		{oidInt4Array, "{1,2,3}", ""},
		{oidInt4Array, "{}", ""},
		{oidInt4Array, "{1,NULL,-3}", ""},
		{oidTextArray, `{"a","b,c"}`, ""},
		{oidBoolArray, "{true,false}", "{true,false}"},
		{oidInt8Array, "{9223372036854775807}", ""},
		{oidFloat8Array, "{1.5,2.5}", ""},
	}
	for _, tc := range cases {
		enc, err := encodeBinaryValue(tc.oid, tc.text)
		if err != nil {
			t.Fatalf("oid %d encode %q: %v", tc.oid, tc.text, err)
		}
		dec, err := decodeBinaryParam(tc.oid, enc)
		if err != nil {
			t.Fatalf("oid %d decode %q: %v", tc.oid, tc.text, err)
		}
		want := tc.want
		if want == "" {
			want = tc.text
		}
		// bool array elements decode as true/false already; numeric
		// keeps scale.
		if dec != want {
			t.Errorf("oid %d round trip %q -> %q, want %q", tc.oid, tc.text, dec, want)
		}
	}
	// Known numeric wire bytes for 12345.6789: ndigits=3 weight=1
	// sign=0 dscale=4 digits 1,2345,6789.
	enc, _ := encodeBinaryValue(oidNumeric, "12345.6789")
	want := []byte{0, 3, 0, 1, 0, 0, 0, 4, 0, 1, 0x09, 0x29, 0x1a, 0x85}
	if string(enc) != string(want) {
		t.Errorf("numeric wire % x want % x", enc, want)
	}
	if _, err := encodeBinaryValue(oidUUID, "not-a-uuid"); err == nil {
		t.Error("invalid uuid accepted")
	}
}

func pgQuery(t *testing.T, c net.Conn, sql string) ([]byte, [][]byte) {
	t.Helper()
	pgSend(t, c, 'Q', cstr(nil, sql))
	return pgUntilReady(t, c)
}

func TestSavepointsWire(t *testing.T) {
	var hook []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if strings.Contains(in.Target, "boom") {
			return nil, fmt.Errorf("boom")
		}
		return &kernel.Reply{}, nil
	})
	c := pgDial(t, Options{OnSavepoint: func(action, name string) error {
		hook = append(hook, action+":"+name)
		return nil
	}}, h)
	pgStartup(t, c, "sujit")
	pgUntilReady(t, c)

	// SAVEPOINT outside a transaction: 25P01, stays idle.
	types, payloads := pgQuery(t, c, "SAVEPOINT s1")
	if string(types) != "EZ" || payloads[1][0] != 'I' ||
		!strings.Contains(string(payloads[0]), "25P01") {
		t.Fatalf("savepoint outside txn: %q %q", types, payloads[0])
	}
	pgQuery(t, c, "BEGIN")
	types, payloads = pgQuery(t, c, "SAVEPOINT s1")
	if string(types) != "CZ" || payloads[1][0] != 'T' ||
		!strings.Contains(string(payloads[0]), "SAVEPOINT") {
		t.Fatalf("savepoint: %q %q", types, payloads[0])
	}
	// Error inside txn -> failed state; ROLLBACK TO recovers to 'T'.
	types, payloads = pgQuery(t, c, "SELECT boom")
	if string(types) != "EZ" || payloads[1][0] != 'E' {
		t.Fatalf("failed txn: %q status %c", types, payloads[1][0])
	}
	types, payloads = pgQuery(t, c, "ROLLBACK TO SAVEPOINT s1")
	if string(types) != "CZ" || payloads[1][0] != 'T' {
		t.Fatalf("rollback to: %q status %c", types, payloads[1][0])
	}
	// Unknown savepoint: 3B001 and txn fails; recover via s1 again.
	types, payloads = pgQuery(t, c, "RELEASE SAVEPOINT nope")
	if string(types) != "EZ" || !strings.Contains(string(payloads[0]), "3B001") {
		t.Fatalf("release unknown: %q %q", types, payloads[0])
	}
	pgQuery(t, c, "ROLLBACK TO s1")
	types, _ = pgQuery(t, c, "RELEASE SAVEPOINT s1")
	if string(types) != "CZ" {
		t.Fatalf("release: %q", types)
	}
	// s1 is gone now.
	types, _ = pgQuery(t, c, "ROLLBACK TO s1")
	if string(types) != "EZ" {
		t.Fatalf("rollback to released: %q", types)
	}
	types, payloads = pgQuery(t, c, "COMMIT")
	if payloads[1][0] != 'I' {
		t.Fatalf("commit status %c", payloads[1][0])
	}
	wantHook := "savepoint:s1,rollback_to:s1,rollback_to:s1,release:s1"
	if strings.Join(hook, ",") != wantHook {
		t.Fatalf("hook calls %v want %s", hook, wantHook)
	}
}

func TestListenNotifyWire(t *testing.T) {
	hub := NewNotifyHub()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, Options{Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		t.Cleanup(func() { c.Close() })
		pgStartup(t, c, "sujit")
		pgUntilReady(t, c)
		return c
	}
	a, b := dial(), dial()
	types, _ := pgQuery(t, a, "LISTEN news")
	if string(types) != "CZ" {
		t.Fatalf("listen: %q", types)
	}
	// NOTIFY from b reaches a as NotificationResponse before a's
	// next ReadyForQuery.
	pgQuery(t, b, "NOTIFY news, 'hello'")
	types, payloads := pgQuery(t, a, "SELECT 1")
	found := false
	for i, typ := range types {
		if typ == 'A' && strings.Contains(string(payloads[i]), "news") &&
			strings.Contains(string(payloads[i]), "hello") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no notification in %q", types)
	}
	// pg_notify form + app-side Publish.
	pgQuery(t, b, "SELECT pg_notify('news', 'via-fn')")
	if n := hub.Publish("news", "via-hub"); n != 1 {
		t.Fatalf("publish reached %d", n)
	}
	types, payloads = pgQuery(t, a, "SELECT 1")
	var got []string
	for i, typ := range types {
		if typ == 'A' {
			got = append(got, string(payloads[i]))
		}
	}
	if len(got) != 2 || !strings.Contains(got[0], "via-fn") ||
		!strings.Contains(got[1], "via-hub") {
		t.Fatalf("notifications %q", got)
	}
	// Transactional NOTIFY: queued until COMMIT.
	pgQuery(t, a, "UNLISTEN news")
	pgQuery(t, b, "LISTEN news")
	pgQuery(t, b, "BEGIN")
	pgQuery(t, b, "NOTIFY news, 'in-txn'")
	types, payloads = pgQuery(t, b, "COMMIT")
	found = false
	for i, typ := range types {
		if typ == 'A' && strings.Contains(string(payloads[i]), "in-txn") {
			found = true
		}
	}
	if !found {
		t.Fatalf("txn notify not delivered on commit: %q", types)
	}
	// UNLISTEN * stops delivery.
	pgQuery(t, b, "UNLISTEN *")
	if n := hub.Publish("news", "nobody"); n != 0 {
		t.Fatalf("publish after unlisten reached %d", n)
	}
}

func TestBinaryCopyWire(t *testing.T) {
	var copyInBody []byte
	var copyInFormat string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "copy.in":
			copyInBody = append([]byte(nil), in.Body...)
			copyInFormat = in.Metadata["copy_format"]
			return &kernel.Reply{}, nil
		case "copy.out":
			return &kernel.Reply{
				Args: []string{"id:int4", "name:text"},
				Body: []byte("7\tseven\n8\t\\N"),
			}, nil
		}
		return &kernel.Reply{}, nil
	})
	c := pgDial(t, Options{}, h)
	pgStartup(t, c, "sujit")
	pgUntilReady(t, c)

	// Binary COPY IN.
	pgSend(t, c, 'Q', cstr(nil, "COPY t (a, b) FROM STDIN WITH (FORMAT binary)"))
	typ, payload := readMsg(t, c)
	if typ != 'G' || payload[0] != 1 {
		t.Fatalf("CopyInResponse typ %q format %d", typ, payload[0])
	}
	enc, err := encodeBinaryCopy(nil, [][]string{{"1", "one"}, {"2", `\N`}})
	if err != nil {
		t.Fatal(err)
	}
	pgSend(t, c, 'd', enc)
	pgSend(t, c, 'c', nil)
	types, payloads := pgUntilReady(t, c)
	if string(types) != "CZ" || !strings.Contains(string(payloads[0]), "COPY 2") {
		t.Fatalf("binary copy in: %q %q", types, payloads[0])
	}
	if string(copyInBody) != "1\tone\n2\t\\N\n" || copyInFormat != "binary" {
		t.Fatalf("handler body %q format %q", copyInBody, copyInFormat)
	}

	// Malformed binary COPY IN errors.
	pgSend(t, c, 'Q', cstr(nil, "COPY t FROM STDIN (FORMAT binary)"))
	readMsg(t, c) // CopyInResponse
	pgSend(t, c, 'd', []byte("not pgcopy"))
	pgSend(t, c, 'c', nil)
	types, _ = pgUntilReady(t, c)
	if string(types) != "EZ" {
		t.Fatalf("malformed binary copy: %q", types)
	}

	// Binary COPY OUT: int4 column binary-encoded, NULL preserved.
	pgSend(t, c, 'Q', cstr(nil, "COPY t TO STDOUT WITH (FORMAT binary)"))
	types, payloads = pgUntilReady(t, c)
	if string(types) != "HdcCZ" || payloads[0][0] != 1 {
		t.Fatalf("binary copy out: %q", types)
	}
	rows, err := decodeBinaryCopy(payloads[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || binary.BigEndian.Uint32(rows[0][0]) != 7 ||
		string(rows[0][1]) != "seven" || rows[1][1] != nil {
		t.Fatalf("binary copy out rows %q", rows)
	}
	if !strings.Contains(string(payloads[3]), "COPY 2") {
		t.Fatalf("copy out tag %q", payloads[3])
	}
}
