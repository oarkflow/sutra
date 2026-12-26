package postgresql

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// testCert generates a self-signed server certificate for TLS tests.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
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
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func sendSSLRequest(t *testing.T, c net.Conn) byte {
	t.Helper()
	pkt := make([]byte, 8)
	binary.BigEndian.PutUint32(pkt[0:4], 8)
	binary.BigEndian.PutUint32(pkt[4:8], sslRequest)
	if _, err := c.Write(pkt); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 1)
	if _, err := c.Read(resp); err != nil {
		t.Fatal(err)
	}
	return resp[0]
}

func TestTLSUpgradeAndRefusal(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"x"}, Body: []byte("1")}, nil
	})
	// Without TLSConfig: 'N', then plain startup works.
	c := pgDial(t, Options{}, h)
	if got := sendSSLRequest(t, c); got != 'N' {
		t.Fatalf("SSLRequest without TLS = %q, want N", got)
	}
	pgStartup(t, c, "sujit")
	if types, _ := pgUntilReady(t, c); !strings.Contains(string(types), "Z") {
		t.Fatalf("startup after N: %q", types)
	}
	// With TLSConfig: 'S', TLS handshake, startup + query over TLS.
	cert := testCert(t)
	c2 := pgDial(t, Options{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}, h)
	if got := sendSSLRequest(t, c2); got != 'S' {
		t.Fatalf("SSLRequest with TLS = %q, want S", got)
	}
	tlsConn := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	pgStartup(t, tlsConn, "sujit")
	pgUntilReady(t, tlsConn)
	pgSend(t, tlsConn, 'Q', cstr(nil, "SELECT x"))
	types, _ := pgUntilReady(t, tlsConn)
	if string(types) != "TDCZ" {
		t.Fatalf("TLS query reply %q", types)
	}
}

// scramClientFinal computes a SCRAM client-final message.
func scramClientFinal(password, clientFirstBare, serverFirst, gs2Header string, cbData []byte) string {
	salt, _ := base64.StdEncoding.DecodeString(scramAttr(serverFirst, 's'))
	cb := append([]byte(gs2Header), cbData...)
	withoutProof := "c=" + base64.StdEncoding.EncodeToString(cb) +
		",r=" + scramAttr(serverFirst, 'r')
	authMessage := clientFirstBare + "," + serverFirst + "," + withoutProof
	salted := pbkdf2SHA256([]byte(password), salt, 4096, sha256.Size)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	sig := hmacSHA256(storedKey[:], authMessage)
	proof := make([]byte, sha256.Size)
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)
}

func TestSCRAMChannelBinding(t *testing.T) {
	cert := testCert(t)
	opts := Options{
		Username: "sujit", Password: "s3cret",
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	cbHash := sha256.Sum256(cert.Certificate[0])

	dialTLS := func() net.Conn {
		c := pgDial(t, opts, nil)
		if got := sendSSLRequest(t, c); got != 'S' {
			t.Fatalf("SSLRequest = %q", got)
		}
		tlsConn := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatal(err)
		}
		pgStartup(t, tlsConn, "sujit")
		return tlsConn
	}
	// attempt runs one SCRAM exchange and returns the final message type.
	attempt := func(mech, gs2Header string, cbData []byte) byte {
		c := dialTLS()
		typ, payload := readMsg(t, c)
		if typ != 'R' || binary.BigEndian.Uint32(payload) != 10 {
			t.Fatalf("expected AuthenticationSASL, got %q %v", typ, payload)
		}
		if !strings.Contains(string(payload), "SCRAM-SHA-256-PLUS") {
			t.Fatalf("PLUS not advertised: %q", payload)
		}
		clientNonce := base64.StdEncoding.EncodeToString([]byte("clientnonce12345"))
		clientFirstBare := "n=,r=" + clientNonce
		clientFirst := gs2Header + clientFirstBare
		var init []byte
		init = cstr(init, mech)
		init = binary.BigEndian.AppendUint32(init, uint32(len(clientFirst)))
		init = append(init, clientFirst...)
		pgSend(t, c, 'p', init)
		typ, payload = readMsg(t, c)
		if typ == 'E' {
			return typ
		}
		if typ != 'R' || binary.BigEndian.Uint32(payload) != 11 {
			t.Fatalf("expected SASLContinue, got %q", typ)
		}
		serverFirst := string(payload[4:])
		clientFinal := scramClientFinal("s3cret", clientFirstBare, serverFirst, gs2Header, cbData)
		pgSend(t, c, 'p', []byte(clientFinal))
		typ, payload = readMsg(t, c)
		if typ == 'R' && binary.BigEndian.Uint32(payload) == 12 {
			pgUntilReady(t, c)
		}
		return typ
	}
	// Correct PLUS exchange succeeds.
	if typ := attempt("SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,", cbHash[:]); typ != 'R' {
		t.Fatalf("PLUS auth final type %q", typ)
	}
	// Wrong binding data fails.
	wrong := sha256.Sum256([]byte("not the cert"))
	if typ := attempt("SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,", wrong[:]); typ != 'E' {
		t.Fatalf("wrong binding final type %q, want E", typ)
	}
	// gs2 "y" (downgrade) is rejected when PLUS is offered.
	if typ := attempt("SCRAM-SHA-256", "y,,", nil); typ != 'E' {
		t.Fatalf("downgrade final type %q, want E", typ)
	}
	// Plain SCRAM with "n" over TLS still works.
	if typ := attempt("SCRAM-SHA-256", "n,,", nil); typ != 'R' {
		t.Fatalf("plain SCRAM over TLS final type %q", typ)
	}
}

func TestCopyInOut(t *testing.T) {
	var copyInBody []byte
	var copyInSQL string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		switch in.Operation {
		case "copy.in":
			copyInSQL = in.Target
			copyInBody = append([]byte(nil), in.Body...)
			return &kernel.Reply{}, nil
		case "copy.out":
			return &kernel.Reply{
				Args: []string{"a", "b"},
				Body: []byte("1\tone\n2\ttwo"),
			}, nil
		}
		return &kernel.Reply{Args: []string{"x"}, Body: []byte("1")}, nil
	})
	c := pgDial(t, Options{}, h)
	pgStartup(t, c, "sujit")
	pgUntilReady(t, c)

	// COPY IN via simple query.
	pgSend(t, c, 'Q', cstr(nil, "COPY t (a, b) FROM STDIN"))
	typ, payload := readMsg(t, c)
	if typ != 'G' {
		t.Fatalf("expected CopyInResponse, got %q", typ)
	}
	if n := binary.BigEndian.Uint16(payload[1:3]); n != 2 {
		t.Fatalf("CopyInResponse columns %d", n)
	}
	pgSend(t, c, 'd', []byte("1\tone\n"))
	pgSend(t, c, 'd', []byte("2\ttwo\n"))
	pgSend(t, c, 'c', nil)
	types, payloads := pgUntilReady(t, c)
	if string(types) != "CZ" || !strings.Contains(string(payloads[0]), "COPY 2") {
		t.Fatalf("copy in completion %q %q", types, payloads[0])
	}
	if string(copyInBody) != "1\tone\n2\ttwo\n" || !strings.Contains(copyInSQL, "COPY t") {
		t.Fatalf("handler copy.in sql=%q body=%q", copyInSQL, copyInBody)
	}

	// CopyFail: error, handler not called again.
	copyInBody = nil
	pgSend(t, c, 'Q', cstr(nil, "COPY t FROM STDIN"))
	if typ, _ := readMsg(t, c); typ != 'G' {
		t.Fatalf("expected CopyInResponse, got %q", typ)
	}
	pgSend(t, c, 'd', []byte("partial\n"))
	pgSend(t, c, 'f', cstr(nil, "client gave up"))
	types, payloads = pgUntilReady(t, c)
	if string(types) != "EZ" || !strings.Contains(string(payloads[0]), "client gave up") {
		t.Fatalf("copy fail reply %q %q", types, payloads[0])
	}
	if copyInBody != nil {
		t.Fatalf("handler called on CopyFail: %q", copyInBody)
	}

	// COPY OUT via simple query.
	pgSend(t, c, 'Q', cstr(nil, "COPY t TO STDOUT"))
	types, payloads = pgUntilReady(t, c)
	if string(types) != "HddcCZ" {
		t.Fatalf("copy out reply %q", types)
	}
	if string(payloads[1]) != "1\tone\n" || string(payloads[2]) != "2\ttwo\n" {
		t.Fatalf("copy out data %q %q", payloads[1], payloads[2])
	}
	if !strings.Contains(string(payloads[4]), "COPY 2") {
		t.Fatalf("copy out tag %q", payloads[4])
	}

	// COPY IN via extended protocol: Parse/Bind/Execute, data, Sync.
	var parse []byte
	parse = cstr(parse, "cp")
	parse = cstr(parse, "COPY t (a) FROM STDIN")
	parse = binary.BigEndian.AppendUint16(parse, 0)
	pgSend(t, c, 'P', parse)
	var bind []byte
	bind = cstr(bind, "")
	bind = cstr(bind, "cp")
	bind = binary.BigEndian.AppendUint16(bind, 0)
	bind = binary.BigEndian.AppendUint16(bind, 0)
	bind = binary.BigEndian.AppendUint16(bind, 0)
	pgSend(t, c, 'B', bind)
	var exec []byte
	exec = cstr(exec, "")
	exec = binary.BigEndian.AppendUint32(exec, 0)
	pgSend(t, c, 'E', exec)
	// ParseComplete, BindComplete, CopyInResponse.
	for _, want := range []byte{'1', '2', 'G'} {
		if typ, _ := readMsg(t, c); typ != want {
			t.Fatalf("extended copy: got %q want %q", typ, want)
		}
	}
	copyInBody = nil
	pgSend(t, c, 'd', []byte("9\n"))
	pgSend(t, c, 'c', nil)
	pgSend(t, c, 'S', nil)
	types, payloads = pgUntilReady(t, c)
	if string(types) != "CZ" || !strings.Contains(string(payloads[0]), "COPY 1") {
		t.Fatalf("extended copy completion %q", types)
	}
	if string(copyInBody) != "9\n" {
		t.Fatalf("extended copy body %q", copyInBody)
	}
}

func TestBinaryParamsAndResults(t *testing.T) {
	var gotArgs []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotArgs = in.Args
		return &kernel.Reply{
			Args: []string{"id:int4", "ok:bool", "score:float8", "data:bytea", "name:text"},
			Body: []byte("42\ttrue\t3.5\t\\xdeadbeef\tsujit"),
		}, nil
	})
	c := pgDial(t, Options{}, h)
	pgStartup(t, c, "sujit")
	pgUntilReady(t, c)

	// Parse with declared param types int4, bool, float8, bytea.
	var parse []byte
	parse = cstr(parse, "s1")
	parse = cstr(parse, "SELECT id::int4, ok::bool, score::float8, data::bytea, name FROM t WHERE a=$1 AND b=$2 AND c=$3 AND d=$4")
	parse = binary.BigEndian.AppendUint16(parse, 4)
	for _, oid := range []uint32{23, 16, 701, 17} {
		parse = binary.BigEndian.AppendUint32(parse, oid)
	}
	pgSend(t, c, 'P', parse)
	pgSend(t, c, 'D', append([]byte{'S'}, cstr(nil, "s1")...))
	// Bind: all params binary, all results binary.
	var bind []byte
	bind = cstr(bind, "")
	bind = cstr(bind, "s1")
	bind = binary.BigEndian.AppendUint16(bind, 1)
	bind = binary.BigEndian.AppendUint16(bind, 1) // param format: binary for all
	bind = binary.BigEndian.AppendUint16(bind, 4)
	param := func(b []byte) {
		bind = binary.BigEndian.AppendUint32(bind, uint32(len(b)))
		bind = append(bind, b...)
	}
	param(binary.BigEndian.AppendUint32(nil, 7))                     // int4 7
	param([]byte{1})                                                 // bool true
	param(binary.BigEndian.AppendUint64(nil, math.Float64bits(2.5))) // float8
	param([]byte{0x01, 0x02})                                        // bytea
	bind = binary.BigEndian.AppendUint16(bind, 1)
	bind = binary.BigEndian.AppendUint16(bind, 1) // result format: binary for all
	pgSend(t, c, 'B', bind)
	pgSend(t, c, 'D', append([]byte{'P'}, cstr(nil, "")...))
	var exec []byte
	exec = cstr(exec, "")
	exec = binary.BigEndian.AppendUint32(exec, 0)
	pgSend(t, c, 'E', exec)
	pgSend(t, c, 'S', nil)

	types, payloads := pgUntilReady(t, c)
	// 1 ParseComplete, t ParamDesc, T RowDesc(stmt), 2 BindComplete,
	// T RowDesc(portal), D DataRow, C, Z
	if string(types) != "1tT2TDCZ" {
		t.Fatalf("binary flow types %q", types)
	}
	// Portal RowDescription: check OIDs and binary format codes.
	rd := payloads[4]
	off := 2
	wantOIDs := []uint32{23, 16, 701, 17, 25}
	for i, want := range wantOIDs {
		name, err := readCString(rd, &off)
		if err != nil {
			t.Fatal(err)
		}
		_ = name
		off += 4 + 2 // table OID, attr num
		oid := binary.BigEndian.Uint32(rd[off:])
		off += 4 + 2 + 4
		format := binary.BigEndian.Uint16(rd[off:])
		off += 2
		if oid != want || format != 1 {
			t.Fatalf("column %d oid=%d format=%d, want %d/1", i, oid, format, want)
		}
	}
	// Handler received decoded params.
	wantArgs := []string{"7", "true", "2.5", `\x0102`}
	if strings.Join(gotArgs, ",") != strings.Join(wantArgs, ",") {
		t.Fatalf("handler args %v want %v", gotArgs, wantArgs)
	}
	// DataRow binary cells.
	dr := payloads[5]
	off = 2
	cell := func() []byte {
		n := int(int32(binary.BigEndian.Uint32(dr[off:])))
		off += 4
		b := dr[off : off+n]
		off += n
		return b
	}
	if got := int32(binary.BigEndian.Uint32(cell())); got != 42 {
		t.Fatalf("id cell %d", got)
	}
	if got := cell(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("bool cell %v", got)
	}
	if got := math.Float64frombits(binary.BigEndian.Uint64(cell())); got != 3.5 {
		t.Fatalf("score cell %v", got)
	}
	if got := hex.EncodeToString(cell()); got != "deadbeef" {
		t.Fatalf("bytea cell %s", got)
	}
	if got := string(cell()); got != "sujit" {
		t.Fatalf("name cell %q", got)
	}
}

func TestTransactionStatus(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if strings.Contains(in.Target, "boom") {
			return nil, errors.New("kaboom")
		}
		if strings.HasPrefix(strings.ToUpper(in.Target), "SELECT") {
			return &kernel.Reply{Args: []string{"x"}, Body: []byte("1")}, nil
		}
		return &kernel.Reply{}, nil
	})
	c := pgDial(t, Options{}, h)
	pgStartup(t, c, "sujit")
	_, payloads := pgUntilReady(t, c)
	if payloads[len(payloads)-1][0] != 'I' {
		t.Fatalf("initial status %q", payloads[len(payloads)-1])
	}
	query := func(sql string) ([]byte, [][]byte) {
		pgSend(t, c, 'Q', cstr(nil, sql))
		return pgUntilReady(t, c)
	}
	status := func(payloads [][]byte) byte { return payloads[len(payloads)-1][0] }

	types, payloads := query("BEGIN")
	if string(types) != "CZ" || status(payloads) != 'T' ||
		!strings.Contains(string(payloads[0]), "BEGIN") {
		t.Fatalf("BEGIN %q status %q", types, status(payloads))
	}
	types, payloads = query("SELECT x")
	if string(types) != "TDCZ" || status(payloads) != 'T' {
		t.Fatalf("SELECT in txn %q status %q", types, status(payloads))
	}
	types, payloads = query("SELECT boom")
	if string(types) != "EZ" || status(payloads) != 'E' {
		t.Fatalf("error in txn %q status %q", types, status(payloads))
	}
	types, payloads = query("SELECT x")
	if string(types) != "EZ" || status(payloads) != 'E' ||
		!strings.Contains(string(payloads[0]), "25P02") {
		t.Fatalf("aborted txn %q %q", types, payloads[0])
	}
	// COMMIT of a failed transaction reports ROLLBACK and idles.
	types, payloads = query("COMMIT")
	if string(types) != "CZ" || status(payloads) != 'I' ||
		!strings.Contains(string(payloads[0]), "ROLLBACK") {
		t.Fatalf("commit failed txn %q %q status %q", types, payloads[0], status(payloads))
	}
	// Happy path: START TRANSACTION ... ROLLBACK.
	_, payloads = query("START TRANSACTION")
	if status(payloads) != 'T' {
		t.Fatalf("START TRANSACTION status %q", status(payloads))
	}
	types, payloads = query("ROLLBACK")
	if status(payloads) != 'I' || !strings.Contains(string(payloads[0]), "ROLLBACK") {
		t.Fatalf("ROLLBACK %q status %q", types, status(payloads))
	}
	// Multi-statement simple query in one cycle.
	types, payloads = query("BEGIN; SELECT x; COMMIT")
	if string(types) != "CTDCCZ" || status(payloads) != 'I' {
		t.Fatalf("multi-statement %q status %q", types, status(payloads))
	}
	// Error outside a transaction stays idle.
	types, payloads = query("SELECT boom")
	if string(types) != "EZ" || status(payloads) != 'I' {
		t.Fatalf("error outside txn %q status %q", types, status(payloads))
	}
}
