package rtsp

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func readResponse(t *testing.T, r *bufio.Reader) (string, map[string]string, string) {
	t.Helper()
	status, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		i := strings.Index(line, ":")
		headers[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	body := ""
	if cl, _ := strconv.Atoi(headers["Content-Length"]); cl > 0 {
		buf := make([]byte, cl)
		n := 0
		for n < cl {
			m, err := r.Read(buf[n:])
			if err != nil {
				t.Fatal(err)
			}
			n += m
		}
		body = string(buf)
	}
	return strings.TrimRight(status, "\r\n"), headers, body
}

func TestServeFlow(t *testing.T) {
	var ops []string
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		ops = append(ops, in.Operation)
		return nil, nil
	})
	ln, err := Serve("127.0.0.1:0", h)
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
	send := func(s string) {
		t.Helper()
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}

	send("OPTIONS rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	status, hdrs, _ := readResponse(t, r)
	if status != "RTSP/1.0 200 OK" || hdrs["CSeq"] != "1" || !strings.Contains(hdrs["Public"], "DESCRIBE") {
		t.Errorf("OPTIONS: %s %v", status, hdrs)
	}
	send("DESCRIBE rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n")
	status, hdrs, body := readResponse(t, r)
	if hdrs["CSeq"] != "2" || hdrs["Content-Type"] != "application/sdp" || !strings.Contains(body, "m=video") {
		t.Errorf("DESCRIBE: %s %v body %q", status, hdrs, body)
	}
	send("SETUP rtsp://127.0.0.1/stream/trackID=0 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/UDP;unicast;client_port=6970-6971\r\n\r\n")
	status, hdrs, _ = readResponse(t, r)
	session := strings.Split(hdrs["Session"], ";")[0]
	if status != "RTSP/1.0 200 OK" || session == "" || !strings.Contains(hdrs["Transport"], "server_port") {
		t.Errorf("SETUP: %s %v", status, hdrs)
	}
	send("PLAY rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 4\r\nSession: " + session + "\r\n\r\n")
	status, hdrs, _ = readResponse(t, r)
	if hdrs["CSeq"] != "4" || hdrs["Session"] != session {
		t.Errorf("PLAY: %s %v", status, hdrs)
	}
	send("TEARDOWN rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 5\r\nSession: " + session + "\r\n\r\n")
	status, hdrs, _ = readResponse(t, r)
	if status != "RTSP/1.0 200 OK" || hdrs["CSeq"] != "5" {
		t.Errorf("TEARDOWN: %s %v", status, hdrs)
	}
	send("FROBNICATE rtsp://127.0.0.1/stream RTSP/1.0\r\nCSeq: 6\r\n\r\n")
	status, _, _ = readResponse(t, r)
	if !strings.HasPrefix(status, "RTSP/1.0 501") {
		t.Errorf("unknown method: %s", status)
	}
	want := "media.options,media.describe,media.setup,media.play,media.teardown"
	if strings.Join(ops, ",") != want {
		t.Errorf("ops %v", ops)
	}
}

func TestMalformed(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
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
	_, _ = c.Write([]byte("garbage line here\r\n\r\n"))
	r := bufio.NewReader(c)
	status, _, _ := readResponse(t, r)
	if !strings.HasPrefix(status, "RTSP/1.0 400") {
		t.Errorf("malformed status %q", status)
	}
	if _, err := ParseRequest(bufio.NewReader(strings.NewReader("PLAY x HTTP/1.1\r\n\r\n"))); err == nil {
		t.Error("non-RTSP version should error")
	}
}
