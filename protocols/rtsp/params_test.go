package rtsp

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParametersAndSpeedScaleOverTCP(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{
		Parameters: map[string]string{"volume": "50"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(c)
	send := func(s string) (string, map[string]string, string) {
		t.Helper()
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		return readResponse(t, r)
	}

	status, headers, _ := send("OPTIONS rtsp://example.test/movie RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	if !strings.Contains(status, "200") ||
		!strings.Contains(headers["Public"], "SET_PARAMETER") {
		t.Fatalf("options %q public %q", status, headers["Public"])
	}
	// Seeded parameter readable.
	status, headers, body := send("GET_PARAMETER rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 2\r\nContent-Length: 8\r\n\r\nvolume\r\n")
	if !strings.Contains(status, "200") || body != "volume: 50\r\n" ||
		headers["Content-Type"] != "text/parameters" {
		t.Fatalf("get %q body %q headers %v", status, body, headers)
	}
	// Set then get all.
	setBody := "volume: 80\r\nbrightness: 10\r\n"
	status, _, _ = send("SET_PARAMETER rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 3\r\nContent-Type: text/parameters\r\nContent-Length: " +
		itoa(len(setBody)) + "\r\n\r\n" + setBody)
	if !strings.Contains(status, "200") {
		t.Fatalf("set %q", status)
	}
	status, _, body = send("GET_PARAMETER rtsp://example.test/movie RTSP/1.0\r\nCSeq: 4\r\nContent-Length: 0\r\n\r\n")
	if !strings.Contains(status, "200") ||
		body != "brightness: 10\r\nvolume: 80\r\n" {
		t.Fatalf("get all %q body %q", status, body)
	}
	// Unknown parameter: 451, known ones still returned.
	getBody := "volume\r\nnope\r\n"
	status, _, body = send("GET_PARAMETER rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 5\r\nContent-Length: " + itoa(len(getBody)) + "\r\n\r\n" + getBody)
	if !strings.Contains(status, "451") || body != "volume: 80\r\n" {
		t.Fatalf("get unknown %q body %q", status, body)
	}
	// Malformed SET_PARAMETER body: 400.
	status, _, _ = send("SET_PARAMETER rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 6\r\nContent-Length: 10\r\n\r\nno-colon\r\n")
	if !strings.Contains(status, "400") {
		t.Fatalf("malformed set %q", status)
	}
	// PLAY with Speed/Scale/Range echoes them; rate persists.
	status, headers, _ = send("PLAY rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 7\r\nSession: abc\r\nRange: npt=10.0-20.0\r\nSpeed: 2\r\nScale: 0.5\r\n\r\n")
	if !strings.Contains(status, "200") || headers["Speed"] != "2" ||
		headers["Scale"] != "0.5" || headers["Range"] != "npt=10.0-20.0" {
		t.Fatalf("play %q headers %v", status, headers)
	}
	status, headers, _ = send("PLAY rtsp://example.test/movie RTSP/1.0\r\nCSeq: 8\r\nSession: abc\r\n\r\n")
	if headers["Speed"] != "2" || headers["Scale"] != "0.5" {
		t.Fatalf("rate not persisted: %v", headers)
	}
	// Bad Speed: 400.
	status, _, _ = send("PLAY rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 9\r\nSession: abc\r\nSpeed: fast\r\n\r\n")
	if !strings.Contains(status, "400") {
		t.Fatalf("bad speed %q", status)
	}
	status, _, _ = send("PLAY rtsp://example.test/movie RTSP/1.0\r\n" +
		"CSeq: 10\r\nSession: abc\r\nScale: 0\r\n\r\n")
	if !strings.Contains(status, "400") {
		t.Fatalf("zero scale %q", status)
	}
}
