package postgresql

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func pgDial(t *testing.T, opts Options, h kernel.Handler) net.Conn {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", h, opts)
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
	return c
}

func pgStartup(t *testing.T, c net.Conn, user string) {
	t.Helper()
	var body []byte
	body = binary.BigEndian.AppendUint32(body, protocolV3)
	body = append(body, []byte("user\x00"+user+"\x00database\x00test\x00\x00")...)
	startup := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(startup[0:4], uint32(len(startup)))
	copy(startup[4:], body)
	if _, err := c.Write(startup); err != nil {
		t.Fatal(err)
	}
}

func pgSend(t *testing.T, c net.Conn, typ byte, payload []byte) {
	t.Helper()
	msg := make([]byte, 5+len(payload))
	msg[0] = typ
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
	copy(msg[5:], payload)
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
}

// pgUntilReady reads messages until ReadyForQuery, returning types+payloads.
func pgUntilReady(t *testing.T, c net.Conn) ([]byte, [][]byte) {
	t.Helper()
	var types []byte
	var payloads [][]byte
	for {
		typ, p := readMsg(t, c)
		types = append(types, typ)
		payloads = append(payloads, p)
		if typ == 'Z' {
			return types, payloads
		}
	}
}

func TestExtendedProtocolFlow(t *testing.T) {
	var gotSQL string
	var gotArgs []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotSQL = in.Target
		gotArgs = in.Args
		return &kernel.Reply{Args: []string{"id", "name"}, Body: []byte("7\tO'Brien")}, nil
	})
	c := pgDial(t, Options{Notice: "hello notice"}, h)
	pgStartup(t, c, "sujit")
	types, payloads := pgUntilReady(t, c)
	if !strings.Contains(string(types), "N") {
		t.Fatalf("expected NoticeResponse in startup %q", types)
	}
	foundNotice := false
	for _, p := range payloads {
		if strings.Contains(string(p), "hello notice") {
			foundNotice = true
		}
	}
	if !foundNotice {
		t.Fatal("notice text missing")
	}

	// Parse + Describe(statement) + Bind + Describe(portal) + Execute + Sync
	var parse []byte
	parse = cstr(parse, "stmt1")
	parse = cstr(parse, "SELECT id, name FROM users WHERE id=$1 AND name=$2")
	parse = binary.BigEndian.AppendUint16(parse, 0)
	pgSend(t, c, 'P', parse)
	pgSend(t, c, 'D', append([]byte{'S'}, cstr(nil, "stmt1")...))
	var bind []byte
	bind = cstr(bind, "")
	bind = cstr(bind, "stmt1")
	bind = binary.BigEndian.AppendUint16(bind, 0) // param formats
	bind = binary.BigEndian.AppendUint16(bind, 2) // params
	for _, v := range []string{"7", "O'Brien"} {
		bind = binary.BigEndian.AppendUint32(bind, uint32(len(v)))
		bind = append(bind, v...)
	}
	bind = binary.BigEndian.AppendUint16(bind, 0) // result formats
	pgSend(t, c, 'B', bind)
	pgSend(t, c, 'D', append([]byte{'P'}, cstr(nil, "")...))
	var exec []byte
	exec = cstr(exec, "")
	exec = binary.BigEndian.AppendUint32(exec, 0)
	pgSend(t, c, 'E', exec)
	pgSend(t, c, 'H', nil) // Flush
	pgSend(t, c, 'S', nil)

	types, payloads = pgUntilReady(t, c)
	// 1 ParseComplete, t ParamDesc, T RowDesc, 2 BindComplete, T, D, C, Z
	if string(types) != "1tT2TDCZ" {
		t.Fatalf("extended reply types %q", types)
	}
	if n := binary.BigEndian.Uint16(payloads[1]); n != 2 {
		t.Fatalf("param description count %d", n)
	}
	if !strings.Contains(string(payloads[2]), "name") {
		t.Fatalf("row description %q", payloads[2])
	}
	if !strings.Contains(string(payloads[5]), "O'Brien") {
		t.Fatalf("data row %q", payloads[5])
	}
	if !strings.Contains(gotSQL, "id='7'") || !strings.Contains(gotSQL, "name='O''Brien'") {
		t.Fatalf("substituted SQL %q", gotSQL)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "7" || gotArgs[1] != "O'Brien" {
		t.Fatalf("handler args %v", gotArgs)
	}

	// Close + Sync; then error recovery: Bind unknown stmt, Parse (skipped
	// until Sync), Sync -> single Error + Ready; then simple query works.
	pgSend(t, c, 'C', append([]byte{'S'}, cstr(nil, "stmt1")...))
	pgSend(t, c, 'S', nil)
	types, _ = pgUntilReady(t, c)
	if string(types) != "3Z" {
		t.Fatalf("close reply %q", types)
	}
	var badBind []byte
	badBind = cstr(badBind, "")
	badBind = cstr(badBind, "nope")
	badBind = binary.BigEndian.AppendUint16(badBind, 0)
	badBind = binary.BigEndian.AppendUint16(badBind, 0)
	badBind = binary.BigEndian.AppendUint16(badBind, 0)
	pgSend(t, c, 'B', badBind)
	pgSend(t, c, 'P', parse) // must be discarded until Sync
	pgSend(t, c, 'S', nil)
	types, _ = pgUntilReady(t, c)
	if string(types) != "EZ" {
		t.Fatalf("error recovery reply %q, want EZ", types)
	}
	pgSend(t, c, 'Q', cstr(nil, "SELECT id, name FROM users"))
	types, _ = pgUntilReady(t, c)
	if string(types) != "TDCZ" {
		t.Fatalf("simple query after recovery %q", types)
	}
}

func TestSCRAMAuth(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Args: []string{"x"}, Body: []byte("1")}, nil
	})
	// Correct password.
	c := pgDial(t, Options{Username: "sujit", Password: "s3cret"}, h)
	pgStartup(t, c, "sujit")
	typ, p := readMsg(t, c)
	if typ != 'R' || binary.BigEndian.Uint32(p) != 10 || !strings.Contains(string(p), "SCRAM-SHA-256") {
		t.Fatalf("SASL offer %q %v", typ, p)
	}
	clientNonce := "dGVzdG5vbmNlMTIzNDU2Nzg5MA=="
	clientFirstBare := "n=,r=" + clientNonce
	clientFirst := "n,," + clientFirstBare
	var init []byte
	init = cstr(init, "SCRAM-SHA-256")
	init = binary.BigEndian.AppendUint32(init, uint32(len(clientFirst)))
	init = append(init, clientFirst...)
	pgSend(t, c, 'p', init)
	typ, p = readMsg(t, c)
	if typ != 'R' || binary.BigEndian.Uint32(p) != 11 {
		t.Fatalf("server-first %q %v", typ, p)
	}
	serverFirst := string(p[4:])
	combined := scramAttr(serverFirst, 'r')
	salt, err := base64.StdEncoding.DecodeString(scramAttr(serverFirst, 's'))
	if err != nil {
		t.Fatal(err)
	}
	iter := 0
	fmt.Sscanf(scramAttr(serverFirst, 'i'), "%d", &iter)
	salted := pbkdf2SHA256([]byte("s3cret"), salt, iter, 32)
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	withoutProof := "c=biws,r=" + combined
	authMessage := clientFirstBare + "," + serverFirst + "," + withoutProof
	sig := hmacSHA256(storedKey[:], authMessage)
	proof := make([]byte, 32)
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	pgSend(t, c, 'p', []byte(withoutProof+",p="+base64.StdEncoding.EncodeToString(proof)))
	typ, p = readMsg(t, c)
	if typ != 'R' || binary.BigEndian.Uint32(p) != 12 {
		t.Fatalf("server-final %q %v", typ, p)
	}
	serverKey := hmacSHA256(salted, "Server Key")
	wantV := "v=" + base64.StdEncoding.EncodeToString(hmacSHA256(serverKey, authMessage))
	if string(p[4:]) != wantV {
		t.Fatalf("server verifier %q want %q", p[4:], wantV)
	}
	types, _ := pgUntilReady(t, c)
	if types[0] != 'R' {
		t.Fatalf("expected AuthenticationOk first, got %q", types)
	}

	// Wrong password: valid proof shape for wrong password -> FATAL.
	c2 := pgDial(t, Options{Password: "s3cret"}, h)
	pgStartup(t, c2, "sujit")
	readMsg(t, c2) // SASL offer
	pgSend(t, c2, 'p', init)
	typ, p = readMsg(t, c2)
	serverFirst = string(p[4:])
	combined = scramAttr(serverFirst, 'r')
	salt, _ = base64.StdEncoding.DecodeString(scramAttr(serverFirst, 's'))
	salted = pbkdf2SHA256([]byte("wrong"), salt, iter, 32)
	clientKey = hmacSHA256(salted, "Client Key")
	storedKey = sha256.Sum256(clientKey)
	withoutProof = "c=biws,r=" + combined
	authMessage = clientFirstBare + "," + serverFirst + "," + withoutProof
	sig = hmacSHA256(storedKey[:], authMessage)
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	pgSend(t, c2, 'p', []byte(withoutProof+",p="+base64.StdEncoding.EncodeToString(proof)))
	typ, p = readMsg(t, c2)
	if typ != 'E' || !strings.Contains(string(p), "28P01") {
		t.Fatalf("wrong SCRAM password reply %q %q", typ, p)
	}
	_ = hmac.New
}

func TestMD5AuthAndCancel(t *testing.T) {
	cancelled := make(chan [2]uint32, 1)
	opts := Options{Password: "pw123", AuthMethod: "md5",
		OnCancel: func(pid, secret uint32) { cancelled <- [2]uint32{pid, secret} }}
	c := pgDial(t, opts, nil)
	pgStartup(t, c, "sujit")
	typ, p := readMsg(t, c)
	if typ != 'R' || binary.BigEndian.Uint32(p) != 5 || len(p) != 8 {
		t.Fatalf("md5 offer %q %v", typ, p)
	}
	salt := p[4:8]
	inner := md5.Sum([]byte("pw123sujit"))
	outer := md5.New()
	outer.Write([]byte(hex.EncodeToString(inner[:])))
	outer.Write(salt)
	pgSend(t, c, 'p', cstr(nil, "md5"+hex.EncodeToString(outer.Sum(nil))))
	types, _ := pgUntilReady(t, c)
	if types[0] != 'R' {
		t.Fatalf("md5 auth reply %q", types)
	}
	// Wrong md5 password rejected.
	c2 := pgDial(t, opts, nil)
	pgStartup(t, c2, "sujit")
	readMsg(t, c2)
	pgSend(t, c2, 'p', cstr(nil, "md5deadbeef"))
	typ, p = readMsg(t, c2)
	if typ != 'E' || !strings.Contains(string(p), "28P01") {
		t.Fatalf("wrong md5 reply %q %q", typ, p)
	}
	// CancelRequest on a fresh connection: recorded, closed gracefully.
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	cc.SetDeadline(time.Now().Add(5 * time.Second))
	cancel := make([]byte, 16)
	binary.BigEndian.PutUint32(cancel[0:4], 16)
	binary.BigEndian.PutUint32(cancel[4:8], cancelReq)
	binary.BigEndian.PutUint32(cancel[8:12], 12345)
	binary.BigEndian.PutUint32(cancel[12:16], 67890)
	cc.Write(cancel)
	if _, err := cc.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("cancel conn read err %v, want EOF", err)
	}
	select {
	case got := <-cancelled:
		if got != [2]uint32{12345, 67890} {
			t.Fatalf("cancel recorded %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OnCancel not called")
	}
}
