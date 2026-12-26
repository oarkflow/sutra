package cassandra

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

type cassClient struct {
	t      *testing.T
	c      net.Conn
	stream int16
}

func dialCass(t *testing.T, opts Options, h kernel.Handler) *cassClient {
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
	return &cassClient{t: t, c: c}
}

func (cc *cassClient) rpc(opcode byte, body []byte) Frame {
	cc.t.Helper()
	cc.stream++
	if _, err := cc.c.Write(EncodeFrame(Frame{Version: 4, Stream: cc.stream, Opcode: opcode, Body: body})); err != nil {
		cc.t.Fatal(err)
	}
	rep, err := DecodeFrame(cc.c)
	if err != nil {
		cc.t.Fatal(err)
	}
	if rep.Stream != cc.stream || !rep.Response {
		cc.t.Fatalf("reply stream/response %+v", rep)
	}
	return rep
}

func (cc *cassClient) startup() Frame {
	return cc.rpc(OpStartup, EncodeStringMap(map[string]string{"CQL_VERSION": "3.4.5"}))
}

func queryBody(query string, qp []byte) []byte {
	b := writeLongString(nil, query)
	return append(b, qp...)
}

// parseRowsResult decodes RESULT rows: kind, meta flags, col count,
// [paging state], global ks/table, col specs, row count, cells.
func parseRowsResult(t *testing.T, body []byte) (cols []string, rows [][]string, pagingState []byte) {
	t.Helper()
	off := 0
	u32 := func() uint32 {
		v := binary.BigEndian.Uint32(body[off:])
		off += 4
		return v
	}
	if kind := u32(); kind != resultRows {
		t.Fatalf("result kind %d body %v", kind, body)
	}
	metaFlags := u32()
	nCols := int(u32())
	if metaFlags&metaHasMorePages != 0 {
		n := int(int32(u32()))
		pagingState = body[off : off+n]
		off += n
	}
	if metaFlags&metaGlobalSpec != 0 {
		readString(body, &off) // ks
		readString(body, &off) // table
	}
	for i := 0; i < nCols; i++ {
		if metaFlags&metaGlobalSpec == 0 {
			readString(body, &off)
			readString(body, &off)
		}
		name, err := readString(body, &off)
		if err != nil {
			t.Fatal(err)
		}
		typ := binary.BigEndian.Uint16(body[off:])
		off += 2
		if typ != typeVarchar {
			t.Fatalf("column type %#x", typ)
		}
		cols = append(cols, name)
	}
	nRows := int(u32())
	for r := 0; r < nRows; r++ {
		var row []string
		for i := 0; i < nCols; i++ {
			n := int(int32(u32()))
			if n < 0 {
				row = append(row, "")
				continue
			}
			row = append(row, string(body[off:off+n]))
			off += n
		}
		rows = append(rows, row)
	}
	return cols, rows, pagingState
}

func TestCassandraAuthFlow(t *testing.T) {
	opts := Options{Username: "sujit", Password: "s3cret"}
	cc := dialCass(t, opts, nil)
	rep := cc.startup()
	if rep.Opcode != OpAuthenticate {
		t.Fatalf("startup opcode %#x, want AUTHENTICATE", rep.Opcode)
	}
	off := 0
	authenticator, err := readString(rep.Body, &off)
	if err != nil || !strings.Contains(authenticator, "PasswordAuthenticator") {
		t.Fatalf("authenticator %q err %v", authenticator, err)
	}
	// Query before auth -> ERROR unauthorized.
	rep = cc.rpc(OpQuery, queryBody("SELECT * FROM t", []byte{0, 1, 0}))
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnauthorized {
		t.Fatalf("pre-auth query %+v", rep)
	}
	// Wrong password -> ERROR bad credentials.
	token := []byte("\x00sujit\x00wrong")
	body := binary.BigEndian.AppendUint32(nil, uint32(len(token)))
	body = append(body, token...)
	rep = cc.rpc(OpAuthResponse, body)
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errBadCredentials {
		t.Fatalf("wrong password %+v", rep)
	}
	// Correct password -> AUTH_SUCCESS, then query works (void, nil handler).
	token = []byte("\x00sujit\x00s3cret")
	body = binary.BigEndian.AppendUint32(nil, uint32(len(token)))
	body = append(body, token...)
	rep = cc.rpc(OpAuthResponse, body)
	if rep.Opcode != OpAuthSuccess {
		t.Fatalf("auth success opcode %#x", rep.Opcode)
	}
	rep = cc.rpc(OpQuery, queryBody("SELECT * FROM t", []byte{0, 1, 0}))
	if rep.Opcode != OpResult || binary.BigEndian.Uint32(rep.Body) != resultVoid {
		t.Fatalf("post-auth query %+v", rep)
	}
}

func TestCassandraPrepareExecuteRowsPaging(t *testing.T) {
	var gotQuery string
	var gotArgs []string
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotQuery, gotArgs = in.Target, in.Args
		return &kernel.Reply{Args: []string{"id", "name"},
			Body: []byte("1\talice\n2\tbob\n3\tcarol")}, nil
	})
	cc := dialCass(t, Options{}, h)
	if rep := cc.startup(); rep.Opcode != OpReady {
		t.Fatalf("startup %#x", rep.Opcode)
	}
	// PREPARE
	rep := cc.rpc(OpPrepare, writeLongString(nil, "SELECT id, name FROM users WHERE id=? AND name=?"))
	if rep.Opcode != OpResult {
		t.Fatalf("prepare opcode %#x", rep.Opcode)
	}
	off := 0
	if kind := binary.BigEndian.Uint32(rep.Body); kind != resultPrepared {
		t.Fatalf("prepared kind %d", kind)
	}
	off = 4
	id, err := readShortBytes(rep.Body, &off)
	if err != nil || len(id) != 16 {
		t.Fatalf("prepared id %v err %v", id, err)
	}
	// Variables metadata: flags, 2 columns.
	metaFlags := binary.BigEndian.Uint32(rep.Body[off:])
	off += 4
	nVars := binary.BigEndian.Uint32(rep.Body[off:])
	off += 4
	if metaFlags&metaGlobalSpec == 0 || nVars != 2 {
		t.Fatalf("prepared metadata flags=%d vars=%d", metaFlags, nVars)
	}
	// EXECUTE with int + text bound values.
	var exec []byte
	exec = binary.BigEndian.AppendUint16(exec, uint16(len(id)))
	exec = append(exec, id...)
	exec = binary.BigEndian.AppendUint16(exec, 1) // consistency ONE
	exec = append(exec, 0x01)                     // values flag
	exec = binary.BigEndian.AppendUint16(exec, 2) // n values
	exec = binary.BigEndian.AppendUint32(exec, 4) // int 42
	exec = binary.BigEndian.AppendUint32(exec, 42)
	exec = binary.BigEndian.AppendUint32(exec, 5) // "alice"
	exec = append(exec, "alice"...)
	rep = cc.rpc(OpExecute, exec)
	if rep.Opcode != OpResult {
		t.Fatalf("execute opcode %#x body %v", rep.Opcode, rep.Body)
	}
	cols, rows, _ := parseRowsResult(t, rep.Body)
	if strings.Join(cols, ",") != "id,name" || len(rows) != 3 || rows[0][1] != "alice" {
		t.Fatalf("execute rows cols=%v rows=%v", cols, rows)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "42" || gotArgs[1] != "alice" {
		t.Fatalf("bound args %v (query %q)", gotArgs, gotQuery)
	}
	// EXECUTE unknown id -> ERROR UNPREPARED with id echoed.
	var badExec []byte
	badExec = binary.BigEndian.AppendUint16(badExec, 4)
	badExec = append(badExec, 1, 2, 3, 4)
	badExec = append(badExec, 0, 1, 0)
	rep = cc.rpc(OpExecute, badExec)
	if rep.Opcode != OpError || binary.BigEndian.Uint32(rep.Body) != errUnprepared {
		t.Fatalf("unprepared %+v", rep)
	}
	// QUERY with page size 2 -> 2 rows + paging state; next page -> 1 row.
	var qp []byte
	qp = binary.BigEndian.AppendUint16(qp, 1) // consistency
	qp = append(qp, 0x04)                     // page size flag
	qp = binary.BigEndian.AppendUint32(qp, 2)
	rep = cc.rpc(OpQuery, queryBody("SELECT id, name FROM users", qp))
	_, rows, state := parseRowsResult(t, rep.Body)
	if len(rows) != 2 || len(state) != 4 {
		t.Fatalf("page1 rows=%v state=%v", rows, state)
	}
	qp = nil
	qp = binary.BigEndian.AppendUint16(qp, 1)
	qp = append(qp, 0x04|0x08) // page size + paging state
	qp = binary.BigEndian.AppendUint32(qp, 2)
	qp = binary.BigEndian.AppendUint32(qp, uint32(len(state)))
	qp = append(qp, state...)
	rep = cc.rpc(OpQuery, queryBody("SELECT id, name FROM users", qp))
	_, rows, state = parseRowsResult(t, rep.Body)
	if len(rows) != 1 || rows[0][1] != "carol" || state != nil {
		t.Fatalf("page2 rows=%v state=%v", rows, state)
	}
	// REGISTER -> READY; EVENT ignored (next OPTIONS proves sync).
	var reg []byte
	reg = binary.BigEndian.AppendUint16(reg, 1)
	reg = writeString(reg, "TOPOLOGY_CHANGE")
	if rep := cc.rpc(OpRegister, reg); rep.Opcode != OpReady {
		t.Fatalf("register %#x", rep.Opcode)
	}
	cc.stream++
	cc.c.Write(EncodeFrame(Frame{Version: 4, Stream: -1, Opcode: OpEvent, Body: writeString(nil, "TOPOLOGY_CHANGE")}))
	if rep := cc.rpc(OpOptions, nil); rep.Opcode != OpSupported {
		t.Fatalf("options after event %#x", rep.Opcode)
	}
}
