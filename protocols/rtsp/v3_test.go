package rtsp

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGenerateSDPONVIFStyle(t *testing.T) {
	desc := ONVIFStreamDescription("rtsp://192.168.1.10/onvif/profile1",
		"Z2QAKKzZQFAFuwFqAgICgAAADAAEAAAMAAAMAAw==,aO48sA==", true)
	desc.Tracks[0].BitrateKbps = 4096
	desc.Tracks[0].Attributes = []string{"x-dimensions:1920,1080"}
	sdp, err := GenerateSDP(desc)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"v=0\r\n",
		"s=ONVIF stream\r\n",
		"c=IN IP4 0.0.0.0\r\n",
		"t=0 0\r\n",
		"a=control:rtsp://192.168.1.10/onvif/profile1\r\n",
		"m=video 0 RTP/AVP 96\r\n",
		"b=AS:4096\r\n",
		"a=rtpmap:96 H264/90000\r\n",
		"a=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z2QAKKzZQFAFuwFqAgICgAAADAAEAAAMAAAMAAw==,aO48sA==\r\n",
		"a=x-dimensions:1920,1080\r\n",
		"a=control:trackID=0\r\n",
		"m=audio 0 RTP/AVP 97\r\n",
		"a=rtpmap:97 MPEG4-GENERIC/48000/2\r\n",
		"a=fmtp:97 streamtype=5;profile-level-id=1;mode=AAC-hbr;",
		"a=control:trackID=1\r\n",
	}
	for _, w := range want {
		if !strings.Contains(sdp, w) {
			t.Fatalf("SDP missing %q:\n%s", w, sdp)
		}
	}
	// m=video precedes m=audio; CRLF everywhere.
	if strings.Index(sdp, "m=video") > strings.Index(sdp, "m=audio") {
		t.Fatal("track order wrong")
	}
	if strings.Contains(strings.ReplaceAll(sdp, "\r\n", ""), "\n") {
		t.Fatal("bare LF in SDP")
	}
}

func TestGenerateSDPDefaultsAndErrors(t *testing.T) {
	sdp, err := GenerateSDP(StreamDescription{Tracks: []TrackDescription{
		{Media: "video"},
		{Media: "audio", Codec: "PCMU", ClockRate: 8000, PayloadType: 0},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// PCMU payload type 0 is the static assignment; our 0=default
	// rule gives it a dynamic type instead (documented behaviour:
	// set PayloadType explicitly only for dynamic types; static
	// types need a non-zero placeholder in this subset).
	if !strings.Contains(sdp, "m=video 0 RTP/AVP 96\r\n") ||
		!strings.Contains(sdp, "a=rtpmap:96 H264/90000\r\n") ||
		!strings.Contains(sdp, "a=control:trackID=0\r\n") ||
		!strings.Contains(sdp, "a=control:*\r\n") ||
		!strings.Contains(sdp, "a=rtpmap:97 PCMU/8000\r\n") {
		t.Fatalf("defaults SDP:\n%s", sdp)
	}
	for _, bad := range []StreamDescription{
		{},
		{Tracks: []TrackDescription{{Media: "text"}}},
		{Tracks: []TrackDescription{{Media: "video", Codec: "H 264"}}},
		{Tracks: []TrackDescription{{Media: "video", PayloadType: 200}}},
	} {
		if _, err := GenerateSDP(bad); err == nil {
			t.Fatalf("bad SDP desc accepted: %+v", bad)
		}
	}
}

func TestDescribeServesGeneratedSDP(t *testing.T) {
	desc := ONVIFStreamDescription("rtsp://cam/profile1", "", false)
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{Stream: &desc})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "DESCRIBE rtsp://cam/profile1 RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n")
	r := bufio.NewReader(conn)
	status, _ := r.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q", status)
	}
	headers := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
		if i := strings.Index(line, ":"); i > 0 {
			headers[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	if headers["Content-Type"] != "application/sdp" {
		t.Fatalf("headers = %v", headers)
	}
	var body strings.Builder
	buf := make([]byte, 4096)
	for body.Len() < 200 {
		n, err := r.Read(buf)
		if n > 0 {
			body.Write(buf[:n])
		}
		if err != nil {
			break
		}
	}
	if !strings.Contains(body.String(), "m=video 0 RTP/AVP 96") ||
		!strings.Contains(body.String(), "a=control:trackID=0") ||
		strings.Contains(body.String(), "m=audio") {
		t.Fatalf("DESCRIBE body:\n%s", body.String())
	}
}
