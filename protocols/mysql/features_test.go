package mysql

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// loginOK performs a login with the given plugin/response and expects OK.
func loginExpect(t *testing.T, c net.Conn, user string, resp []byte, plugin string) []byte {
	t.Helper()
	writePacket(c, 1, loginPacket(serverCapsBase, user, resp, plugin))
	_, p, err := readPacket(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSHA256PasswordAuth(t *testing.T) {
	opts := Options{Username: "sujit", Password: "s3cret", AuthPlugin: "sha256_password"}
	// Scrambled token: SHA256(pw) XOR SHA256(scramble + SHA256(SHA256(pw))).
	c, hs := myDial(t, opts, nil)
	scramble := scrambleFromHandshake(t, hs)
	stage1 := sha256.Sum256([]byte("s3cret"))
	stage2 := sha256.Sum256(stage1[:])
	h := sha256.New()
	h.Write(scramble)
	h.Write(stage2[:])
	mask := h.Sum(nil)
	token := make([]byte, 32)
	for i := range token {
		token[i] = stage1[i] ^ mask[i]
	}
	if p := loginExpect(t, c, "sujit", token, "sha256_password"); p[0] != 0x00 {
		t.Fatalf("sha256 token login reply %v", p)
	}
	// Wrong token is denied (no TLS clear-password fallback).
	c2, _ := myDial(t, opts, nil)
	bad := make([]byte, 32)
	if p := loginExpect(t, c2, "sujit", bad, "sha256_password"); p[0] != 0xff {
		t.Fatalf("sha256 bad token reply %v", p)
	}
	// RSA request without a configured key is an error, not a hang.
	c3, _ := myDial(t, opts, nil)
	if p := loginExpect(t, c3, "sujit", []byte{0x01}, "sha256_password"); p[0] != 0xff {
		t.Fatalf("sha256 RSA without key reply %v", p)
	}
}

// rsaEncryptPassword encrypts password XOR scramble with the PEM
// public key the server sent, as a MySQL client does.
func rsaEncryptPassword(t *testing.T, pemBytes, scramble []byte, password string) []byte {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatalf("server did not send PEM public key: %q", pemBytes)
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(*rsa.PublicKey)
	plain := append([]byte(password), 0)
	for i := range plain {
		plain[i] ^= scramble[i%len(scramble)]
	}
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func TestRSAFullAuth(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// caching_sha2_password: bad fast-path token -> full auth ->
	// 0x02 requests RSA key -> encrypted password -> OK.
	opts := Options{Username: "sujit", Password: "s3cret",
		AuthPlugin: "caching_sha2_password", RSAPrivateKey: key}
	c, hs := myDial(t, opts, nil)
	scramble := scrambleFromHandshake(t, hs)
	p := loginExpect(t, c, "sujit", make([]byte, 32), "caching_sha2_password")
	if !bytes.Equal(p, []byte{0x01, 0x04}) {
		t.Fatalf("expected perform_full_authentication, got %v", p)
	}
	writePacket(c, 3, []byte{0x02}) // request RSA public key
	_, pemBytes, err := readPacket(c)
	if err != nil {
		t.Fatal(err)
	}
	writePacket(c, 5, rsaEncryptPassword(t, pemBytes, scramble, "s3cret"))
	_, p, err = readPacket(c)
	if err != nil || p[0] != 0x00 {
		t.Fatalf("caching_sha2 RSA login reply %v err=%v", p, err)
	}
	// sha256_password: 0x01 in the login response requests the key.
	opts.AuthPlugin = "sha256_password"
	c2, hs2 := myDial(t, opts, nil)
	scramble2 := scrambleFromHandshake(t, hs2)
	writePacket(c2, 1, loginPacket(serverCapsBase, "sujit", []byte{0x01}, "sha256_password"))
	_, pemBytes, err = readPacket(c2)
	if err != nil {
		t.Fatal(err)
	}
	writePacket(c2, 3, rsaEncryptPassword(t, pemBytes, scramble2, "s3cret"))
	_, p, err = readPacket(c2)
	if err != nil || p[0] != 0x00 {
		t.Fatalf("sha256 RSA login reply %v err=%v", p, err)
	}
	// Wrong password over RSA is denied.
	c3, hs3 := myDial(t, opts, nil)
	scramble3 := scrambleFromHandshake(t, hs3)
	writePacket(c3, 1, loginPacket(serverCapsBase, "sujit", []byte{0x01}, "sha256_password"))
	_, pemBytes, err = readPacket(c3)
	if err != nil {
		t.Fatal(err)
	}
	writePacket(c3, 3, rsaEncryptPassword(t, pemBytes, scramble3, "wrong"))
	_, p, err = readPacket(c3)
	if err != nil || p[0] != 0xff {
		t.Fatalf("sha256 RSA wrong password reply %v err=%v", p, err)
	}
}

// prepareStmt prepares sql and returns the statement id, consuming the
// parameter definitions.
func prepareStmt(t *testing.T, c net.Conn, sql string) uint32 {
	t.Helper()
	writePacket(c, 0, append([]byte{comStmtPrepare}, sql...))
	_, p, err := readPacket(c)
	if err != nil || p[0] != 0x00 {
		t.Fatalf("prepare reply %v err=%v", p, err)
	}
	id := binary.LittleEndian.Uint32(p[1:5])
	numParams := int(binary.LittleEndian.Uint16(p[7:9]))
	for i := 0; i < numParams; i++ {
		if _, _, err := readPacket(c); err != nil {
			t.Fatal(err)
		}
	}
	if numParams > 0 {
		if _, p, err := readPacket(c); err != nil || p[0] != 0xfe {
			t.Fatalf("prepare param EOF %v err=%v", p, err)
		}
	}
	return id
}

func executePacket(stmtID uint32, flags byte) []byte {
	p := []byte{comStmtExecute}
	p = binary.LittleEndian.AppendUint32(p, stmtID)
	p = append(p, flags)
	p = binary.LittleEndian.AppendUint32(p, 1) // iteration count
	return p
}

func TestStmtCursorFetch(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{
			Args: []string{"n:int"},
			Body: []byte("1\n2\n3\n4\n5"),
		}, nil
	})
	c, _ := myDial(t, Options{}, h)
	if p := loginExpect(t, c, "sujit", nil, "mysql_native_password"); p[0] != 0x00 {
		t.Fatalf("login %v", p)
	}
	id := prepareStmt(t, c, "SELECT n FROM nums")
	// Execute with CURSOR_TYPE_READ_ONLY: metadata + EOF(cursor exists).
	writePacket(c, 0, executePacket(id, cursorTypeReadOnly))
	_, p, err := readPacket(c)
	if err != nil || p[0] != 1 {
		t.Fatalf("cursor column count %v err=%v", p, err)
	}
	if _, _, err := readPacket(c); err != nil { // column definition
		t.Fatal(err)
	}
	_, p, err = readPacket(c)
	if err != nil || p[0] != 0xfe ||
		binary.LittleEndian.Uint16(p[3:5])&statusCursorExists == 0 {
		t.Fatalf("cursor EOF %v err=%v", p, err)
	}
	fetch := func(n uint32) (rows [][]byte, status uint16) {
		pkt := []byte{comStmtFetch}
		pkt = binary.LittleEndian.AppendUint32(pkt, id)
		pkt = binary.LittleEndian.AppendUint32(pkt, n)
		writePacket(c, 0, pkt)
		for {
			_, p, err := readPacket(c)
			if err != nil {
				t.Fatal(err)
			}
			if p[0] == 0xfe && len(p) == 5 {
				return rows, binary.LittleEndian.Uint16(p[3:5])
			}
			if p[0] == 0xff {
				t.Fatalf("fetch error %v", p)
			}
			rows = append(rows, p)
		}
	}
	rows, status := fetch(2)
	if len(rows) != 2 || status&statusCursorExists == 0 {
		t.Fatalf("fetch 2: rows=%d status=%#x", len(rows), status)
	}
	// Binary int row: 0x00, null bitmap, int32 LE.
	if got := binary.LittleEndian.Uint32(rows[0][2:6]); got != 1 {
		t.Fatalf("first cursor row value %d (%v)", got, rows[0])
	}
	rows, status = fetch(10)
	if len(rows) != 3 || status&statusLastRowSent == 0 {
		t.Fatalf("fetch rest: rows=%d status=%#x", len(rows), status)
	}
	if got := binary.LittleEndian.Uint32(rows[2][2:6]); got != 5 {
		t.Fatalf("last cursor row value %d", got)
	}
	// Cursor is closed after last row: further fetch errors.
	pkt := []byte{comStmtFetch}
	pkt = binary.LittleEndian.AppendUint32(pkt, id)
	pkt = binary.LittleEndian.AppendUint32(pkt, 1)
	writePacket(c, 0, pkt)
	_, p, err = readPacket(c)
	if err != nil || p[0] != 0xff {
		t.Fatalf("fetch after exhaustion %v err=%v", p, err)
	}
	// COM_STMT_RESET closes an open cursor.
	writePacket(c, 0, executePacket(id, cursorTypeReadOnly))
	for i := 0; i < 3; i++ {
		readPacket(c)
	}
	reset := []byte{comStmtReset}
	reset = binary.LittleEndian.AppendUint32(reset, id)
	writePacket(c, 0, reset)
	if _, p, err := readPacket(c); err != nil || p[0] != 0x00 {
		t.Fatalf("reset reply %v err=%v", p, err)
	}
	writePacket(c, 0, pkt)
	_, p, err = readPacket(c)
	if err != nil || p[0] != 0xff {
		t.Fatalf("fetch after reset %v err=%v", p, err)
	}
}

// parseColumnDefType extracts name and type code from a column
// definition packet.
func parseColumnDefType(t *testing.T, p []byte) (string, byte) {
	t.Helper()
	off := 0
	var name string
	for i := 0; i < 6; i++ {
		s, err := readLenencStr(p, &off)
		if err != nil {
			t.Fatal(err)
		}
		if i == 4 {
			name = s
		}
	}
	if _, _, err := readLenencInt(p, &off); err != nil { // fixed length
		t.Fatal(err)
	}
	off += 2 + 4 // charset + column length
	return name, p[off]
}

func TestTypedColumnsBinaryRows(t *testing.T) {
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{
			Args: []string{"id:int", "score:double", "created:datetime",
				"amount:decimal(10,2)", "name", "day:date"},
			Body: []byte("42\t3.5\t2026-12-25 10:30:00\t123.45\tsujit\t2026-12-25"),
		}, nil
	})
	c, _ := myDial(t, Options{}, h)
	loginExpect(t, c, "sujit", nil, "mysql_native_password")
	id := prepareStmt(t, c, "SELECT id, score, created, amount, name, day FROM t")
	writePacket(c, 0, executePacket(id, 0))
	_, p, err := readPacket(c)
	if err != nil || p[0] != 6 {
		t.Fatalf("column count %v err=%v", p, err)
	}
	wantTypes := []byte{mysqlTypeLong, mysqlTypeDouble, mysqlTypeDatetime,
		mysqlTypeNewDecimal, mysqlTypeVarString, mysqlTypeDate}
	wantNames := []string{"id", "score", "created", "amount", "name", "day"}
	for i := range wantTypes {
		_, def, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		name, typ := parseColumnDefType(t, def)
		if name != wantNames[i] || typ != wantTypes[i] {
			t.Fatalf("column %d: %q type %#x, want %q %#x", i, name, typ, wantNames[i], wantTypes[i])
		}
	}
	readPacket(c) // EOF after definitions
	_, row, err := readPacket(c)
	if err != nil {
		t.Fatal(err)
	}
	off := 1 + 1 // 0x00 + null bitmap ((6+7+2)/8 = 1)
	if got := int32(binary.LittleEndian.Uint32(row[off:])); got != 42 {
		t.Fatalf("id binary %d", got)
	}
	off += 4
	if got := math.Float64frombits(binary.LittleEndian.Uint64(row[off:])); got != 3.5 {
		t.Fatalf("score binary %v", got)
	}
	off += 8
	if row[off] != 7 || binary.LittleEndian.Uint16(row[off+1:]) != 2026 ||
		row[off+3] != 12 || row[off+4] != 25 || row[off+5] != 10 {
		t.Fatalf("datetime binary %v", row[off:off+8])
	}
	off += 8
	amount, err := readLenencStr(row, &off)
	if err != nil || amount != "123.45" {
		t.Fatalf("decimal binary %q err=%v", amount, err)
	}
	name, err := readLenencStr(row, &off)
	if err != nil || name != "sujit" {
		t.Fatalf("name binary %q err=%v", name, err)
	}
	if row[off] != 4 || binary.LittleEndian.Uint16(row[off+1:]) != 2026 {
		t.Fatalf("date binary %v", row[off:])
	}
	_, p, err = readPacket(c)
	if err != nil || p[0] != 0xfe {
		t.Fatalf("final EOF %v err=%v", p, err)
	}
}

func TestLargePacketSplitting(t *testing.T) {
	big := strings.Repeat("x", 17<<20) // > 0xffffff
	var gotSQLLen int
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotSQLLen = len(in.Target)
		if strings.HasPrefix(in.Target, "SELECT big") {
			return &kernel.Reply{Args: []string{"v"}, Body: []byte(big)}, nil
		}
		return &kernel.Reply{Args: []string{"v"}, Body: []byte(fmt.Sprint(len(in.Target)))}, nil
	})
	c, _ := myDial(t, Options{}, h)
	c.SetDeadline(time.Now().Add(30 * time.Second))
	loginExpect(t, c, "sujit", nil, "mysql_native_password")

	// Server -> client: a 17MB cell must arrive as continuation
	// packets of 0xffffff + remainder with consecutive sequences.
	writePacket(c, 0, append([]byte{comQuery}, "SELECT big"...))
	readRaw := func() (byte, []byte) {
		hdr := make([]byte, 4)
		if _, err := readFull(c, hdr); err != nil {
			t.Fatal(err)
		}
		length := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		payload := make([]byte, length)
		if _, err := readFull(c, payload); err != nil {
			t.Fatal(err)
		}
		return hdr[3], payload
	}
	seq, _ := readRaw() // column count
	if seq != 1 {
		t.Fatalf("column count seq %d", seq)
	}
	readRaw() // definition
	readRaw() // EOF
	seq, chunk1 := readRaw()
	if seq != 4 || len(chunk1) != maxPacketPayload {
		t.Fatalf("first row chunk seq=%d len=%d", seq, len(chunk1))
	}
	seq, chunk2 := readRaw()
	rowLen := len(lenencInt(uint64(len(big)))) + len(big)
	if seq != 5 || len(chunk1)+len(chunk2) != rowLen {
		t.Fatalf("second row chunk seq=%d total=%d want %d", seq, len(chunk1)+len(chunk2), rowLen)
	}
	seq, eof := readRaw()
	if seq != 6 || eof[0] != 0xfe {
		t.Fatalf("final EOF seq=%d %v", seq, eof)
	}

	// Client -> server: a >16MB query reassembles correctly.
	sql := "SELECT '" + big + "'"
	if _, err := writePacketSeq(c, 0, append([]byte{comQuery}, sql...)); err != nil {
		t.Fatal(err)
	}
	// Read the small resultset with the reassembling reader.
	var lastRow []byte
	eofs := 0
	for {
		_, p, err := readPacket(c)
		if err != nil {
			t.Fatal(err)
		}
		if p[0] == 0xfe && len(p) == 5 {
			eofs++
			if eofs == 2 {
				break
			}
			continue
		}
		lastRow = p
	}
	if gotSQLLen != len(sql) {
		t.Fatalf("server received SQL length %d, want %d", gotSQLLen, len(sql))
	}
	off := 0
	v, err := readLenencStr(lastRow, &off)
	if err != nil || v != fmt.Sprint(len(sql)) {
		t.Fatalf("big query result %q err=%v", v, err)
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
