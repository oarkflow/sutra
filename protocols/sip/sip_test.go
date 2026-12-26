package sip

import (
	"context"
	"strings"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

const invite = "INVITE sip:bob@example.com SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK776\r\n" +
	"From: Alice <sip:alice@example.com>;tag=1928301774\r\n" +
	"To: Bob <sip:bob@example.com>\r\n" +
	"Call-ID: a84b4c76e66710@example.com\r\n" +
	"CSeq: 314159 INVITE\r\n" +
	"Contact: <sip:alice@192.0.2.1>\r\n" +
	"Content-Type: application/sdp\r\n" +
	"Content-Length: 22\r\n\r\n" +
	"v=0\r\no=alice 1 1 IN IP4 x\r\n" // 22 bytes? counted in test below via parse

func TestParseInvite(t *testing.T) {
	// Fix Content-Length to the actual SDP length.
	sdp := "v=0\r\no=alice 1 1 IN IP4 x\r\n"
	raw := strings.Replace(invite, "Content-Length: 22", "Content-Length: "+itoa(len(sdp)), 1)
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "INVITE" || m.URI != "sip:bob@example.com" || m.IsResponse {
		t.Errorf("start line: %+v", m)
	}
	if m.Header("call-id") != "a84b4c76e66710@example.com" || m.Header("CSeq") != "314159 INVITE" {
		t.Errorf("headers: %v", m.Headers)
	}
	if string(m.Body) != sdp {
		t.Errorf("body %q", m.Body)
	}
	resp := BuildResponse(m, 200, m.Body, "application/sdp")
	enc := string(resp.Encode())
	for _, want := range []string{"SIP/2.0 200 OK", "Call-ID: a84b4c76e66710@example.com",
		"CSeq: 314159 INVITE", "Via: SIP/2.0/UDP", "tag=sutra-1", "Content-Type: application/sdp"} {
		if !strings.Contains(enc, want) {
			t.Errorf("response missing %q:\n%s", want, enc)
		}
	}
	parsed, err := Parse(resp.Encode())
	if err != nil || !parsed.IsResponse || parsed.StatusCode != 200 {
		t.Errorf("reparse response: %+v %v", parsed, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestParseMalformed(t *testing.T) {
	for _, raw := range []string{
		"", "INVITE sip:x\r\n\r\n", "SIP/2.0 abc OK\r\n\r\n",
		"INVITE sip:x SIP/2.0\r\nBadHeaderLine\r\n\r\n",
		"INVITE sip:x SIP/2.0\r\nContent-Length: 99\r\n\r\nshort",
		"INVITE sip:x SIP/2.0\r\nContent-Length: -1\r\n\r\n",
		"no separator at all",
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("Parse(%q) should error", raw)
		}
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto). Wire bytes are driven through processDatagram here;
// ServeUDP loopback needs verification on unrestricted hardware.
func TestServeUDPInvite(t *testing.T) {
	var gotOp string
	var gotBody []byte
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		gotOp, gotBody = in.Operation, in.Body
		return &kernel.Reply{Status: 200, Body: []byte("v=0 answer\r\n"),
			Metadata: map[string]string{"content_type": "application/sdp"}}, nil
	})
	conn, err := ServeUDP("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	sdp := "v=0\r\no=alice 1 1 IN IP4 x\r\n"
	raw := strings.Replace(invite, "Content-Length: 22", "Content-Length: "+itoa(len(sdp)), 1)
	resp, err := Parse(processDatagram([]byte(raw), h))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "v=0 answer\r\n" {
		t.Errorf("resp %d body %q", resp.StatusCode, resp.Body)
	}
	if resp.Header("Call-ID") != "a84b4c76e66710@example.com" || resp.Header("CSeq") != "314159 INVITE" ||
		!strings.Contains(resp.Header("Via"), "z9hG4bK776") ||
		!strings.Contains(resp.Header("From"), "alice") || !strings.Contains(resp.Header("To"), "bob") {
		t.Errorf("dialog headers not preserved: %v", resp.Headers)
	}
	if gotOp != "media.session_offer" || string(gotBody) != sdp {
		t.Errorf("handler op=%q body=%q", gotOp, gotBody)
	}
}
