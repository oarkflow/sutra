package mysql

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// scrambleFromHandshake extracts the 20-byte scramble from handshake v10.
func scrambleFromHandshake(t *testing.T, hs []byte) []byte {
	t.Helper()
	off := 1
	for off < len(hs) && hs[off] != 0 {
		off++
	}
	off++    // NUL
	off += 4 // connection id
	part1 := hs[off : off+8]
	off += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
	part2 := hs[off : off+12]
	return append(append([]byte(nil), part1...), part2...)
}

func loginPacket(caps uint32, user string, authResp []byte, plugin string) []byte {
	var login []byte
	login = binary.LittleEndian.AppendUint32(login, caps)
	login = binary.LittleEndian.AppendUint32(login, 1<<24)
	login = append(login, 33)
	login = append(login, make([]byte, 23)...)
	login = append(login, user...)
	login = append(login, 0)
	login = append(login, lenencInt(uint64(len(authResp)))...)
	login = append(login, authResp...)
	login = append(login, plugin...)
	login = append(login, 0)
	return login
}

func myDial(t *testing.T, opts Options, h kernel.Handler) (net.Conn, []byte) {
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
	seq, hs, err := readPacket(c)
	if err != nil || seq != 0 {
		t.Fatalf("handshake seq=%d err=%v", seq, err)
	}
	return c, hs
}

func TestNativePasswordAuth(t *testing.T) {
	opts := Options{Username: "sujit", Password: "s3cret"}
	// Correct password, token computed client-side from the scramble.
	c, hs := myDial(t, opts, nil)
	scramble := scrambleFromHandshake(t, hs)
	stage1 := sha1.Sum([]byte("s3cret"))
	stage2 := sha1.Sum(stage1[:])
	h1 := sha1.New()
	h1.Write(scramble)
	h1.Write(stage2[:])
	sh := h1.Sum(nil)
	token := make([]byte, 20)
	for i := range token {
		token[i] = stage1[i] ^ sh[i]
	}
	writePacket(c, 1, loginPacket(serverCapsBase, "sujit", token, "mysql_native_password"))
	seq, p, err := readPacket(c)
	if err != nil || seq != 2 || p[0] != 0x00 {
		t.Fatalf("native login seq=%d p=%v err=%v", seq, p, err)
	}
	// Wrong password -> ERR 1045.
	c2, hs2 := myDial(t, opts, nil)
	scramble2 := scrambleFromHandshake(t, hs2)
	bad := nativeToken("wrong", scramble2)
	writePacket(c2, 1, loginPacket(serverCapsBase, "sujit", bad, "mysql_native_password"))
	_, p, err = readPacket(c2)
	if err != nil || p[0] != 0xff || binary.LittleEndian.Uint16(p[1:3]) != 1045 {
		t.Fatalf("wrong native password reply %v err=%v", p, err)
	}
}

func TestCachingSHA2FastAndFullAuth(t *testing.T) {
	opts := Options{Username: "sujit", Password: "s3cret", AuthPlugin: "caching_sha2_password"}
	c, hs := myDial(t, opts, nil)
	if !bytes.Contains(hs, []byte("caching_sha2_password")) {
		t.Fatalf("handshake plugin %q", hs)
	}
	scramble := scrambleFromHandshake(t, hs)
	stage1 := sha256.Sum256([]byte("s3cret"))
	stage2 := sha256.Sum256(stage1[:])
	h2 := sha256.New()
	h2.Write(stage2[:])
	h2.Write(scramble)
	sh := h2.Sum(nil)
	token := make([]byte, 32)
	for i := range token {
		token[i] = stage1[i] ^ sh[i]
	}
	writePacket(c, 1, loginPacket(serverCapsBase, "sujit", token, "caching_sha2_password"))
	seq, p, err := readPacket(c)
	if err != nil || seq != 2 || !bytes.Equal(p, []byte{0x01, 0x03}) {
		t.Fatalf("fast_auth_success seq=%d p=%v err=%v", seq, p, err)
	}
	seq, p, err = readPacket(c)
	if err != nil || seq != 3 || p[0] != 0x00 {
		t.Fatalf("caching OK seq=%d p=%v err=%v", seq, p, err)
	}
	// Wrong token -> full auth (4), wrong clear password -> ERR 1045.
	c2, hs2 := myDial(t, opts, nil)
	scramble2 := scrambleFromHandshake(t, hs2)
	writePacket(c2, 1, loginPacket(serverCapsBase, "sujit",
		cachingSHA2Token("wrong", scramble2), "caching_sha2_password"))
	_, p, err = readPacket(c2)
	if err != nil || !bytes.Equal(p, []byte{0x01, 0x04}) {
		t.Fatalf("full auth request p=%v err=%v", p, err)
	}
	writePacket(c2, 3, append([]byte("wrong"), 0))
	_, p, err = readPacket(c2)
	if err != nil || p[0] != 0xff || binary.LittleEndian.Uint16(p[1:3]) != 1045 {
		t.Fatalf("wrong clear password reply %v err=%v", p, err)
	}
}

func TestPreparedStatements(t *testing.T) {
	var gotSQL string
	var gotArgs []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotSQL, gotArgs = in.Target, in.Args
		return &kernel.Reply{Args: []string{"id", "name"}, Body: []byte("42\talice")}, nil
	})
	c, _ := myDial(t, Options{}, h)
	writePacket(c, 1, loginPacket(serverCapsBase, "sujit", nil, "mysql_native_password"))
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("login %v %v", p, err)
	}
	// COM_STMT_PREPARE
	writePacket(c, 0, append([]byte{comStmtPrepare}, "SELECT id, name FROM users WHERE id=? AND name=?"...))
	seq, p, err := readPacket(c)
	if err != nil || seq != 1 || p[0] != 0x00 {
		t.Fatalf("prepare ok seq=%d p=%v err=%v", seq, p, err)
	}
	stmtID := binary.LittleEndian.Uint32(p[1:5])
	numCols := binary.LittleEndian.Uint16(p[5:7])
	numParams := binary.LittleEndian.Uint16(p[7:9])
	if numCols != 0 || numParams != 2 {
		t.Fatalf("prepare cols=%d params=%d", numCols, numParams)
	}
	// Param definitions + EOF.
	for i := 0; i < 2; i++ {
		if _, p, err = readPacket(c); err != nil || !bytes.Contains(p, []byte("?")) {
			t.Fatalf("param def %q err=%v", p, err)
		}
	}
	if _, p, err = readPacket(c); err != nil || p[0] != 0xfe {
		t.Fatalf("param EOF %v err=%v", p, err)
	}
	// COM_STMT_EXECUTE: id, flags, iteration, null bitmap, bound flag,
	// types (LONG, VAR_STRING), values (42, "alice").
	var exec []byte
	exec = append(exec, comStmtExecute)
	exec = binary.LittleEndian.AppendUint32(exec, stmtID)
	exec = append(exec, 0)                              // flags
	exec = binary.LittleEndian.AppendUint32(exec, 1)    // iteration
	exec = append(exec, 0)                              // null bitmap
	exec = append(exec, 1)                              // new params bound
	exec = binary.LittleEndian.AppendUint16(exec, 0x03) // LONG
	exec = binary.LittleEndian.AppendUint16(exec, 0xfd) // VAR_STRING
	exec = binary.LittleEndian.AppendUint32(exec, 42)   // value 1
	exec = append(exec, lenencStr("alice")...)          // value 2
	writePacket(c, 0, exec)
	// Binary resultset: colcount, 2 defs, EOF, binary row, EOF.
	var packets [][]byte
	for len(packets) < 6 {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, p)
	}
	if packets[0][0] != 2 || packets[3][0] != 0xfe || packets[5][0] != 0xfe {
		t.Fatalf("binary resultset framing %v", packets)
	}
	row := packets[4]
	if row[0] != 0x00 {
		t.Fatalf("binary row header %v", row)
	}
	// null bitmap 1 byte for 2 cols; then lenenc "42", lenenc "alice".
	if row[1] != 0 || !bytes.Contains(row, []byte("42")) || !bytes.Contains(row, []byte("alice")) {
		t.Fatalf("binary row %q", row)
	}
	if !strings.Contains(gotSQL, "id=42") || !strings.Contains(gotSQL, "name='alice'") {
		t.Fatalf("substituted SQL %q", gotSQL)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "42" || gotArgs[1] != "alice" {
		t.Fatalf("handler args %v", gotArgs)
	}
	// COM_STMT_RESET -> OK; COM_STMT_CLOSE -> no reply, then PING proves sync.
	var reset []byte
	reset = append(reset, comStmtReset)
	reset = binary.LittleEndian.AppendUint32(reset, stmtID)
	writePacket(c, 0, reset)
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("reset %v %v", p, err)
	}
	var closePkt []byte
	closePkt = append(closePkt, comStmtClose)
	closePkt = binary.LittleEndian.AppendUint32(closePkt, stmtID)
	writePacket(c, 0, closePkt)
	writePacket(c, 0, []byte{comPing})
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("ping after close %v %v", p, err)
	}
	// Execute closed statement -> ERR 1243.
	writePacket(c, 0, exec)
	if _, p, err := readPacket(c); err != nil || p[0] != 0xff ||
		binary.LittleEndian.Uint16(p[1:3]) != 1243 {
		t.Fatalf("execute closed stmt %v %v", p, err)
	}
}

func TestTLSUpgrade(t *testing.T) {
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
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	opts := Options{Username: "sujit", Password: "s3cret",
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	c, hs := myDial(t, opts, nil)
	scramble := scrambleFromHandshake(t, hs)
	// SSL request packet: 32-byte fixed part with CLIENT_SSL.
	caps := uint32(serverCapsBase | clientSSL)
	var sslReq []byte
	sslReq = binary.LittleEndian.AppendUint32(sslReq, caps)
	sslReq = binary.LittleEndian.AppendUint32(sslReq, 1<<24)
	sslReq = append(sslReq, 33)
	sslReq = append(sslReq, make([]byte, 23)...)
	if len(sslReq) != 32 {
		t.Fatalf("ssl request len %d", len(sslReq))
	}
	writePacket(c, 1, sslReq)
	tlsConn := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // test cert
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	defer tlsConn.Close()
	token := nativeToken("s3cret", scramble)
	writePacket(tlsConn, 2, loginPacket(caps, "sujit", token, "mysql_native_password"))
	seq, p, err := readPacket(tlsConn)
	if err != nil || seq != 3 || p[0] != 0x00 {
		t.Fatalf("tls login seq=%d p=%v err=%v", seq, p, err)
	}
	writePacket(tlsConn, 0, []byte{comPing})
	if _, p, err := readPacket(tlsConn); err != nil || p[0] != 0x00 {
		t.Fatalf("tls ping %v %v", p, err)
	}
}
