package websocket

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func echoHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return &kernel.Reply{Status: 200, Body: append([]byte("echo:"), in.Body...),
			Metadata: map[string]string{"frame": in.Metadata["frame"]}}, nil
	})
}

func serveWS(t *testing.T, o Options) net.Listener {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", echoHandler(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// rawHandshake performs a manual upgrade with extra headers and returns
// the connection plus the raw response head.
func rawHandshake(t *testing.T, addr, extra string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n%s\r\n", addr, extra)
	r := bufio.NewReader(c)
	var sb strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("handshake read: %v (%q)", err, sb.String())
		}
		sb.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	if !strings.Contains(sb.String(), "101") {
		t.Fatalf("handshake head %q", sb.String())
	}
	return c, r, sb.String()
}

func writeRawFrame(t *testing.T, c net.Conn, fin, rsv1 bool, op byte, payload []byte) {
	t.Helper()
	b0 := op
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	mask := [4]byte{1, 2, 3, 4}
	var hdr []byte
	switch n := len(payload); {
	case n < 126:
		hdr = []byte{b0, 0x80 | byte(n)}
	case n <= 65535:
		hdr = []byte{b0, 0x80 | 126, byte(n >> 8), byte(n)}
	default:
		hdr = make([]byte, 10)
		hdr[0], hdr[1] = b0, 0x80|127
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
	}
	hdr = append(hdr, mask[:]...)
	data := make([]byte, len(payload))
	for i := range payload {
		data[i] = payload[i] ^ mask[i%4]
	}
	if _, err := c.Write(append(hdr, data...)); err != nil {
		t.Fatal(err)
	}
}

func readRawFrame(t *testing.T, r *bufio.Reader) (fin, rsv1 bool, op byte, payload []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatal(err)
	}
	fin, rsv1, op = hdr[0]&0x80 != 0, hdr[0]&0x40 != 0, hdr[0]&0x0F
	length := int64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var b [2]byte
		io.ReadFull(r, b[:])
		length = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		io.ReadFull(r, b[:])
		length = int64(binary.BigEndian.Uint64(b[:]))
	}
	var mask [4]byte
	if hdr[1]&0x80 != 0 {
		io.ReadFull(r, mask[:])
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatal(err)
	}
	if hdr[1]&0x80 != 0 {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, rsv1, op, payload
}

func expectClose(t *testing.T, r *bufio.Reader, wantCode int) string {
	t.Helper()
	_, _, op, payload := readRawFrame(t, r)
	if op != 0x8 {
		t.Fatalf("want close frame, got op %d payload %q", op, payload)
	}
	ce, err := parseClosePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if ce.Code != wantCode {
		t.Fatalf("close code %d (%q), want %d", ce.Code, ce.Reason, wantCode)
	}
	return ce.Reason
}

func TestSubprotocolNegotiation(t *testing.T) {
	ln := serveWS(t, Options{Subprotocols: []string{"chat", "super"}})
	// First client-offered match wins, not server order.
	cl, err := DialWithOptions(ln.Addr().String(), "/ws", DialOptions{Subprotocols: []string{"unknown", "super", "chat"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if cl.Subprotocol != "super" {
		t.Fatalf("subprotocol %q", cl.Subprotocol)
	}
	// No match: connection succeeds with no subprotocol.
	cl2, err := DialWithOptions(ln.Addr().String(), "/ws", DialOptions{Subprotocols: []string{"nope"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl2.Close()
	if cl2.Subprotocol != "" {
		t.Fatalf("subprotocol %q", cl2.Subprotocol)
	}
	// Default Serve offers none even when client asks.
	ln2, err := Serve("127.0.0.1:0", echoHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	cl3, err := DialWithOptions(ln2.Addr().String(), "/ws", DialOptions{Subprotocols: []string{"chat"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl3.Close()
	if cl3.Subprotocol != "" {
		t.Fatalf("subprotocol %q", cl3.Subprotocol)
	}
}

func TestPermessageDeflateNegotiationAndEcho(t *testing.T) {
	ln := serveWS(t, Options{})
	// Raw: check response header and RSV1 on the reply.
	c, r, head := rawHandshake(t, ln.Addr().String(),
		"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n")
	if !strings.Contains(head, "permessage-deflate") ||
		!strings.Contains(head, "server_no_context_takeover") ||
		!strings.Contains(head, "client_no_context_takeover") {
		t.Fatalf("head %q", head)
	}
	msg := strings.Repeat("hello websocket ", 100)
	compressed, err := deflateMessage([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	if len(compressed) >= len(msg) {
		t.Fatalf("compressed %d >= plain %d", len(compressed), len(msg))
	}
	writeRawFrame(t, c, true, true, 0x1, compressed)
	_, rsv1, op, payload := readRawFrame(t, r)
	if op != 0x1 || !rsv1 {
		t.Fatalf("reply op %d rsv1 %v", op, rsv1)
	}
	plain, err := inflateMessage(payload, maxPayload)
	if err != nil || string(plain) != "echo:"+msg {
		t.Fatalf("inflated %q %v", plain, err)
	}
	// Uncompressed message after negotiation is still legal.
	writeRawFrame(t, c, true, false, 0x1, []byte("plain"))
	_, rsv1, op, payload = readRawFrame(t, r)
	if op != 0x1 || !rsv1 {
		t.Fatalf("reply op %d rsv1 %v", op, rsv1)
	}
	plain, err = inflateMessage(payload, maxPayload)
	if err != nil || string(plain) != "echo:plain" {
		t.Fatalf("inflated %q %v", plain, err)
	}

	// Client helper negotiates and round-trips transparently.
	cl, err := DialWithOptions(ln.Addr().String(), "/ws", DialOptions{Compression: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if !cl.Compression {
		t.Fatal("compression not negotiated")
	}
	if err := cl.Send(msg); err != nil {
		t.Fatal(err)
	}
	got, err := cl.Recv()
	if err != nil || got != "echo:"+msg {
		t.Fatalf("got len %d %v", len(got), err)
	}
}

func TestPermessageDeflateDeclined(t *testing.T) {
	// Unknown parameter in the offer: extension declined, not fatal.
	ln := serveWS(t, Options{})
	_, _, head := rawHandshake(t, ln.Addr().String(),
		"Sec-WebSocket-Extensions: permessage-deflate; bogus_param=1\r\n")
	if strings.Contains(strings.ToLower(head), "sec-websocket-extensions") {
		t.Fatalf("head %q", head)
	}
	// DisableCompression refuses a clean offer.
	ln2 := serveWS(t, Options{DisableCompression: true})
	cl, err := DialWithOptions(ln2.Addr().String(), "/ws", DialOptions{Compression: true})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if cl.Compression {
		t.Fatal("compression negotiated despite DisableCompression")
	}
	cl.Send("hi")
	if got, err := cl.Recv(); err != nil || got != "echo:hi" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestRSV1WithoutNegotiationFails1002(t *testing.T) {
	ln := serveWS(t, Options{})
	c, r, _ := rawHandshake(t, ln.Addr().String(), "")
	compressed, _ := deflateMessage([]byte("hi"))
	writeRawFrame(t, c, true, true, 0x1, compressed)
	expectClose(t, r, CloseProtocolError)
}

func TestFragmentedCompressedMessage(t *testing.T) {
	ln := serveWS(t, Options{})
	c, r, _ := rawHandshake(t, ln.Addr().String(),
		"Sec-WebSocket-Extensions: permessage-deflate\r\n")
	msg := strings.Repeat("fragmented and compressed ", 50)
	compressed, err := deflateMessage([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	half := len(compressed) / 2
	writeRawFrame(t, c, false, true, 0x1, compressed[:half])
	writeRawFrame(t, c, true, false, 0x9, []byte("p")) // ping interleaved
	_, _, op, _ := readRawFrame(t, r)
	if op != 0xA {
		t.Fatalf("want pong, got op %d", op)
	}
	writeRawFrame(t, c, true, false, 0x0, compressed[half:])
	_, rsv1, op, payload := readRawFrame(t, r)
	if op != 0x1 || !rsv1 {
		t.Fatalf("reply op %d rsv1 %v", op, rsv1)
	}
	plain, err := inflateMessage(payload, maxPayload)
	if err != nil || string(plain) != "echo:"+msg {
		t.Fatalf("inflated len %d %v", len(plain), err)
	}
}

func TestCloseCodeReasonEcho(t *testing.T) {
	ln := serveWS(t, Options{})
	c, r, _ := rawHandshake(t, ln.Addr().String(), "")
	writeRawFrame(t, c, true, false, 0x8, closePayload(1001, "going away"))
	if reason := expectClose(t, r, 1001); reason != "going away" {
		t.Fatalf("reason %q", reason)
	}
	// Invalid wire code is a protocol error.
	c2, r2, _ := rawHandshake(t, ln.Addr().String(), "")
	writeRawFrame(t, c2, true, false, 0x8, []byte{0x03, 0xED}) // 1005 on wire
	expectClose(t, r2, CloseProtocolError)
}

func TestClientRecvCloseErrorAndCloseWithCode(t *testing.T) {
	// Fake server: handshake, then close with code+reason; the client
	// must surface a *CloseError and echo the close.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(c)
		_, headers, err := readHandshake(r)
		if err != nil {
			return
		}
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			acceptKey(headers["sec-websocket-key"]))
		writeFrame(c, 0x8, closePayload(1012, "restarting"), false)
		// Read the client's close echo.
		mr := &msgReader{r: r, st: connState{maxPayload: maxPayload}}
		mr.next()
	}()
	cl, err := Dial(ln.Addr().String(), "/ws")
	if err != nil {
		t.Fatal(err)
	}
	_, err = cl.Recv()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != 1012 || ce.Reason != "restarting" {
		t.Fatalf("err %v", err)
	}
	cl.c.Close()

	// CloseWithCode validates codes and reasons.
	ln2 := serveWS(t, Options{})
	cl2, err := Dial(ln2.Addr().String(), "/ws")
	if err != nil {
		t.Fatal(err)
	}
	if err := cl2.CloseWithCode(1005, ""); err == nil {
		t.Fatal("1005 must be rejected")
	}
	if err := cl2.CloseWithCode(1000, "\xff"); err == nil {
		t.Fatal("non-utf8 reason must be rejected")
	}
	if err := cl2.CloseWithCode(1000, "done"); err != nil {
		t.Fatal(err)
	}
}

func TestUTF8Validation(t *testing.T) {
	ln := serveWS(t, Options{})
	// Single-frame invalid UTF-8 text -> 1007.
	c, r, _ := rawHandshake(t, ln.Addr().String(), "")
	writeRawFrame(t, c, true, false, 0x1, []byte{0xff, 0xfe})
	expectClose(t, r, CloseInvalidPayload)
	// Fragmented: each fragment alone looks plausible, assembled is not.
	c2, r2, _ := rawHandshake(t, ln.Addr().String(), "")
	writeRawFrame(t, c2, false, false, 0x1, []byte("ok\xc3"))
	writeRawFrame(t, c2, true, false, 0x0, []byte("\x28bad"))
	expectClose(t, r2, CloseInvalidPayload)
	// Fragmented valid: multi-byte rune split across fragments is fine.
	c3, r3, _ := rawHandshake(t, ln.Addr().String(), "")
	full := []byte("héllo") // é is 0xC3 0xA9
	writeRawFrame(t, c3, false, false, 0x1, full[:2])
	writeRawFrame(t, c3, true, false, 0x0, full[2:])
	_, _, op, payload := readRawFrame(t, r3)
	if op != 0x1 || string(payload) != "echo:héllo" {
		t.Fatalf("op %d payload %q", op, payload)
	}
	// Binary payloads are not UTF-8 validated.
	c4, r4, _ := rawHandshake(t, ln.Addr().String(), "")
	writeRawFrame(t, c4, true, false, 0x2, []byte{0xff, 0x00, 0xfe})
	_, _, op, payload = readRawFrame(t, r4)
	if op != 0x2 || string(payload) != "echo:\xff\x00\xfe" {
		t.Fatalf("op %d payload %q", op, payload)
	}
}

func TestDeflateInflateRoundTrip(t *testing.T) {
	for _, msg := range [][]byte{
		[]byte("a"),
		[]byte(strings.Repeat("abcabcabc", 5000)),
		{0, 1, 2, 0xff, 0xfe, 0x00, 0x00, 0xff, 0xff},
	} {
		compressed, err := deflateMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(compressed); n >= 4 && compressed[n-4] == 0 && compressed[n-3] == 0 &&
			compressed[n-2] == 0xff && compressed[n-1] == 0xff {
			t.Fatal("00 00 ff ff tail not stripped")
		}
		plain, err := inflateMessage(compressed, maxPayload)
		if err != nil || string(plain) != string(msg) {
			t.Fatalf("round trip len %d -> %d, %v", len(msg), len(plain), err)
		}
	}
	// RFC 7692 §7.2.3 example: "Hello" compressed on the wire.
	plain, err := inflateMessage([]byte{0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00}, maxPayload)
	if err != nil || string(plain) != "Hello" {
		t.Fatalf("rfc vector: %q %v", plain, err)
	}
	// Corrupt compressed payload fails inflate.
	if _, err := inflateMessage([]byte{0xff, 0xff, 0xff, 0xff}, maxPayload); err == nil {
		t.Fatal("want inflate error")
	}
}
