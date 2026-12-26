package smb2

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func negotiateBody(dialects ...uint16) []byte {
	b := make([]byte, 36)
	binary.LittleEndian.PutUint16(b[0:2], 36)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:6], 1) // signing enabled
	for _, d := range dialects {
		b = binary.LittleEndian.AppendUint16(b, d)
	}
	return b
}

func TestHeaderAndNegotiateCodec(t *testing.T) {
	hdr := Header{Command: CmdNegotiate, MessageID: 5, CreditRequest: 1}
	msg := append(hdr.EncodeHeader(), negotiateBody(Dialect202, Dialect210, Dialect311)...)
	got, body, err := DecodeHeader(msg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Command != CmdNegotiate || got.MessageID != 5 {
		t.Fatalf("header mismatch %+v", got)
	}
	req, err := ParseNegotiateRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Dialects) != 3 {
		t.Fatalf("dialects = %v", req.Dialects)
	}
	// Capped at 3.0.2 subset: 3.1.1 offered but 2.1 chosen (highest supported offered besides 3.1.1).
	d, ok := ChooseDialect(req.Dialects)
	if !ok || d != Dialect210 {
		t.Fatalf("dialect = 0x%04x ok=%v", d, ok)
	}
	if _, ok := ChooseDialect([]uint16{Dialect311}); ok {
		t.Fatal("3.1.1-only should not negotiate in this subset")
	}
	bad := append([]byte(nil), msg...)
	bad[0] = 0xff
	if _, _, err := DecodeHeader(bad); err == nil {
		t.Fatal("bad magic accepted")
	}
	if _, err := ParseNegotiateRequest(body[:10]); err == nil {
		t.Fatal("short negotiate accepted")
	}
}

func TestServeNegotiateEchoUnsupported(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	hdr := Header{Command: CmdNegotiate, MessageID: 0, CreditRequest: 1}
	if err := WriteMessage(c, append(hdr.EncodeHeader(),
		negotiateBody(Dialect202, Dialect210, Dialect300, Dialect302, Dialect311)...)); err != nil {
		t.Fatal(err)
	}
	resp, err := ReadMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	rh, rbody, err := DecodeHeader(resp)
	if err != nil {
		t.Fatal(err)
	}
	if rh.Flags&FlagServerToRedir == 0 || rh.Status != StatusSuccess || rh.MessageID != 0 {
		t.Fatalf("bad response header %+v", rh)
	}
	if ss := binary.LittleEndian.Uint16(rbody[0:2]); ss != 65 {
		t.Fatalf("negotiate response structure size = %d", ss)
	}
	if d := binary.LittleEndian.Uint16(rbody[4:6]); d != Dialect302 {
		t.Fatalf("chosen dialect = 0x%04x, want 0x0302", d)
	}

	// ECHO
	hdr = Header{Command: CmdEcho, MessageID: 1}
	if err := WriteMessage(c, append(hdr.EncodeHeader(), 4, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	resp, err = ReadMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	rh, _, err = DecodeHeader(resp)
	if err != nil || rh.Command != CmdEcho || rh.Status != StatusSuccess || rh.MessageID != 1 {
		t.Fatalf("echo response %+v err=%v", rh, err)
	}

	// Unsupported command -> STATUS_NOT_SUPPORTED, connection stays up.
	// (CREATE is implemented now; QUERY_INFO is not.)
	hdr = Header{Command: CmdQueryInfo, MessageID: 2}
	if err := WriteMessage(c, append(hdr.EncodeHeader(), make([]byte, 56)...)); err != nil {
		t.Fatal(err)
	}
	resp, err = ReadMessage(c)
	if err != nil {
		t.Fatal(err)
	}
	rh, _, err = DecodeHeader(resp)
	if err != nil || rh.Status != StatusNotSupported {
		t.Fatalf("query-info response status = 0x%08x err=%v", rh.Status, err)
	}
}
