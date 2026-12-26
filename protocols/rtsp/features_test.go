package rtsp

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

func TestInterleavedCodec(t *testing.T) {
	frame, err := EncodeInterleaved(1, []byte{0x80, 0x60, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame, []byte{'$', 1, 0, 4, 0x80, 0x60, 0, 1}) {
		t.Errorf("frame % x", frame)
	}
	// Two frames back to back, then an RTSP request: demux by Peek.
	r := bufio.NewReader(bytes.NewReader(append(append(frame, frame...),
		[]byte("OPTIONS rtsp://x/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")...)))
	for i := 0; i < 2; i++ {
		f, err := ReadInterleaved(r)
		if err != nil || f.Channel != 1 || len(f.Payload) != 4 {
			t.Fatalf("frame %d: %+v %v", i, f, err)
		}
	}
	req, err := ParseRequest(r)
	if err != nil || req.Method != "OPTIONS" {
		t.Errorf("request after frames: %+v %v", req, err)
	}
	var buf bytes.Buffer
	if err := WriteInterleaved(&buf, 0, []byte("rtp")); err != nil || buf.Len() != 7 {
		t.Errorf("write interleaved %v len %d", err, buf.Len())
	}
	if _, err := EncodeInterleaved(0, make([]byte, 65536)); err == nil {
		t.Error("oversized payload should error")
	}
	if _, err := ReadInterleaved(bufio.NewReader(strings.NewReader("PLAY"))); err == nil {
		t.Error("non-$ frame should error")
	}
	if _, err := ReadInterleaved(bufio.NewReader(bytes.NewReader([]byte{'$', 0, 0, 5, 1}))); err == nil {
		t.Error("truncated frame should error")
	}
}

func TestDigest(t *testing.T) {
	// RFC 7616 §3.9.1 example (MD5, qop=auth).
	got := DigestResponse("Mufasa", "http-auth@example.org", "Circle of Life",
		"GET", "/dir/index.html", "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
		"00000001", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", "auth")
	if got != "8ca523f5e9506fed4657c9700eebdbec" {
		t.Errorf("digest response %s", got)
	}
	hdr := ClientDigestAuthorization("alice", "sutra", "secret", "DESCRIBE",
		"rtsp://x/stream", "abc123", "xyz")
	user, ok := VerifyDigest(hdr, "DESCRIBE", "rtsp://x/stream", "sutra", "abc123",
		func(u string) (string, bool) { return "secret", u == "alice" })
	if !ok || user != "alice" {
		t.Errorf("verify %q %v", user, ok)
	}
	if _, ok := VerifyDigest(hdr, "PLAY", "rtsp://x/stream", "sutra", "abc123",
		func(string) (string, bool) { return "secret", true }); ok {
		t.Error("wrong method should not verify")
	}
	if _, err := ParseDigestAuthorization("Basic Zm9v"); err == nil {
		t.Error("Basic should not parse as Digest")
	}
}

func dialRTSP(t *testing.T, ln net.Listener) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c, bufio.NewReader(c)
}

func TestAnnounceRecordInterleaved(t *testing.T) {
	var frames []InterleavedFrame
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{
		OnInterleaved: func(ch uint8, payload []byte) {
			frames = append(frames, InterleavedFrame{ch, append([]byte(nil), payload...)})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, r := dialRTSP(t, ln)
	send := func(s string) {
		t.Helper()
		_, err := c.Write([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
	}

	// RECORD before SETUP -> 455.
	send("RECORD rtsp://x/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	if status, _, _ := readResponse(t, r); !strings.HasPrefix(status, "RTSP/1.0 455") {
		t.Errorf("early RECORD: %s", status)
	}
	sdp := "v=0\r\ns=announced\r\nm=video 0 RTP/AVP 96\r\n"
	send("ANNOUNCE rtsp://x/stream RTSP/1.0\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n" +
		"Content-Length: " + itoa(len(sdp)) + "\r\n\r\n" + sdp)
	if status, _, _ := readResponse(t, r); status != "RTSP/1.0 200 OK" {
		t.Errorf("ANNOUNCE: %s", status)
	}
	// DESCRIBE now returns the announced SDP.
	send("DESCRIBE rtsp://x/stream RTSP/1.0\r\nCSeq: 3\r\n\r\n")
	if _, _, body := readResponse(t, r); body != sdp {
		t.Errorf("DESCRIBE body %q want announced SDP", body)
	}
	// SETUP with interleaved transport: echo channels, no server_port.
	send("SETUP rtsp://x/stream/trackID=0 RTSP/1.0\r\nCSeq: 4\r\n" +
		"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n")
	_, hdrs, _ := readResponse(t, r)
	session := strings.Split(hdrs["Session"], ";")[0]
	if !strings.Contains(hdrs["Transport"], "interleaved=0-1") ||
		strings.Contains(hdrs["Transport"], "server_port") || session == "" {
		t.Errorf("SETUP interleaved: %v", hdrs)
	}
	send("RECORD rtsp://x/stream RTSP/1.0\r\nCSeq: 5\r\nSession: " + session + "\r\n\r\n")
	if status, hdrs, _ := readResponse(t, r); status != "RTSP/1.0 200 OK" || hdrs["Session"] != session {
		t.Errorf("RECORD: %s %v", status, hdrs)
	}
	// Client pushes interleaved RTP, then a normal request still works.
	if err := WriteInterleaved(c, 0, []byte{0x80, 0x60, 0, 1, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	send("OPTIONS rtsp://x/stream RTSP/1.0\r\nCSeq: 6\r\n\r\n")
	if status, hdrs, _ := readResponse(t, r); status != "RTSP/1.0 200 OK" ||
		!strings.Contains(hdrs["Public"], "RECORD") {
		t.Errorf("OPTIONS after frame: %s %v", status, hdrs)
	}
	if len(frames) != 1 || frames[0].Channel != 0 || len(frames[0].Payload) != 8 {
		t.Errorf("interleaved frames received: %+v", frames)
	}
}

func TestDigestAuthServer(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		&Options{Username: "alice", Password: "secret", Realm: "cam"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, r := dialRTSP(t, ln)
	uri := "rtsp://x/stream"
	if _, err := c.Write([]byte("DESCRIBE " + uri + " RTSP/1.0\r\nCSeq: 1\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	status, hdrs, _ := readResponse(t, r)
	if !strings.HasPrefix(status, "RTSP/1.0 401") {
		t.Fatalf("unauthenticated: %s", status)
	}
	challenge := hdrs["WWW-Authenticate"]
	params, err := ParseDigestAuthorization(strings.Replace(challenge, "Digest ", "Digest ", 1))
	_ = params
	nonce := ""
	for _, part := range strings.Split(challenge, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, `nonce="`) {
			nonce = strings.Trim(strings.TrimPrefix(part, "nonce="), `"`)
		}
	}
	if nonce == "" || !strings.Contains(challenge, `realm="cam"`) {
		t.Fatalf("challenge %q (parse err %v)", challenge, err)
	}
	auth := ClientDigestAuthorization("alice", "cam", "secret", "DESCRIBE", uri, nonce, "cnonce1")
	if _, err := c.Write([]byte("DESCRIBE " + uri + " RTSP/1.0\r\nCSeq: 2\r\nAuthorization: " + auth + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if status, _, body := readResponse(t, r); status != "RTSP/1.0 200 OK" || !strings.Contains(body, "m=video") {
		t.Errorf("authenticated DESCRIBE: %s body %q", status, body)
	}
	// Wrong password -> 401 again.
	bad := ClientDigestAuthorization("alice", "cam", "wrong", "DESCRIBE", uri, nonce, "cnonce1")
	if _, err := c.Write([]byte("DESCRIBE " + uri + " RTSP/1.0\r\nCSeq: 3\r\nAuthorization: " + bad + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := readResponse(t, r); !strings.HasPrefix(status, "RTSP/1.0 401") {
		t.Errorf("wrong password: %s", status)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
