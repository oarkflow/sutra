package rtsp

// Interleaved RTP-over-TCP framing (RFC 2326 §10.12 / RFC 7826 §14),
// HTTP Digest authentication subset (RFC 7616, MD5 + qop=auth), and
// ANNOUNCE/RECORD handling in serveConn. Honest limits: digest supports
// MD5 only (no SHA-256, no auth-int, no stale/nonce-count replay tracking
// beyond echoing nc into the hash); interleaved frames are delivered to
// the handler/callback, not demultiplexed into RTP sessions.

import (
	"bufio"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Options configures ServeWithOptions. The zero value matches Serve.
type Options struct {
	// Username/Password enable Digest auth for a single user;
	// Passwords (username -> password) enables it for several.
	Username  string
	Password  string
	Passwords map[string]string
	Realm     string // default "sutra"
	// OnInterleaved, if set, receives $-framed binary data from clients
	// (channel, payload). The kernel handler also receives it as a
	// media.interleaved interaction when non-nil.
	OnInterleaved func(channel uint8, payload []byte)
	// Parameters seeds the per-connection SET_PARAMETER/
	// GET_PARAMETER store (params.go).
	Parameters map[string]string
	// Stream, if set, is rendered with GenerateSDP as the DESCRIBE
	// body (unless the handler returns a body or an SDP was
	// ANNOUNCE'd). See sdp.go.
	Stream *StreamDescription
}

func (o *Options) passwordFor(user string) (string, bool) {
	if o == nil {
		return "", false
	}
	if o.Passwords != nil {
		pw, ok := o.Passwords[user]
		return pw, ok
	}
	if o.Username != "" && user == o.Username {
		return o.Password, true
	}
	return "", false
}

func (o *Options) authEnabled() bool {
	return o != nil && (o.Username != "" || len(o.Passwords) > 0)
}

func (o *Options) realm() string {
	if o != nil && o.Realm != "" {
		return o.Realm
	}
	return "sutra"
}

// ServeWithOptions is Serve with Digest auth and interleaved-frame options.
func ServeWithOptions(addr string, h kernel.Handler, opts *Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, opts)
		}
	}()
	return ln, nil
}

// InterleavedFrame is one $-framed binary packet (usually RTP on an even
// channel, RTCP on the odd channel above it).
type InterleavedFrame struct {
	Channel uint8
	Payload []byte
}

// MaxInterleavedPayload bounds one interleaved frame (16-bit length field).
const MaxInterleavedPayload = 65535

// EncodeInterleaved frames payload as $ <channel> <len:16> <payload>.
func EncodeInterleaved(channel uint8, payload []byte) ([]byte, error) {
	if len(payload) > MaxInterleavedPayload {
		return nil, malformed("interleaved payload %d > %d", len(payload), MaxInterleavedPayload)
	}
	out := []byte{'$', channel, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...), nil
}

// WriteInterleaved writes one interleaved frame to w.
func WriteInterleaved(w io.Writer, channel uint8, payload []byte) error {
	frame, err := EncodeInterleaved(channel, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// ReadInterleaved reads one interleaved frame from r. The next byte must
// be '$'; use r.Peek(1) to demultiplex frames from RTSP requests.
func ReadInterleaved(r *bufio.Reader) (*InterleavedFrame, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != '$' {
		return nil, malformed("interleaved frame starts with %#x, want '$'", head[0])
	}
	n := int(binary.BigEndian.Uint16(head[2:]))
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, malformed("truncated interleaved payload")
	}
	return &InterleavedFrame{Channel: head[1], Payload: payload}, nil
}

// --- Digest authentication (RFC 7616 subset, MD5) ---

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// DigestResponse computes the expected response hash. qop may be "" (legacy
// RFC 2069 style) or "auth"; nc/cnonce are used only when qop is set.
func DigestResponse(username, realm, password, method, uri, nonce, nc, cnonce, qop string) string {
	ha1 := md5hex(username + ":" + realm + ":" + password)
	ha2 := md5hex(method + ":" + uri)
	if qop == "" {
		return md5hex(ha1 + ":" + nonce + ":" + ha2)
	}
	return md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
}

// ParseDigestAuthorization parses an Authorization: Digest ... header into
// its parameters (username, realm, nonce, uri, response, qop, nc, cnonce).
func ParseDigestAuthorization(header string) (map[string]string, error) {
	rest, ok := strings.CutPrefix(header, "Digest ")
	if !ok {
		return nil, malformed("Authorization is not Digest")
	}
	params := map[string]string{}
	for _, part := range splitDigestParams(rest) {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, malformed("bad digest parameter %q", part)
		}
		params[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return params, nil
}

func splitDigestParams(s string) []string {
	var parts []string
	start, inQuote := 0, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// VerifyDigest checks an Authorization header for method/uri against the
// password returned by passwordFor(username). It returns the username.
func VerifyDigest(header, method, uri, realm, nonce string, passwordFor func(string) (string, bool)) (string, bool) {
	params, err := ParseDigestAuthorization(header)
	if err != nil {
		return "", false
	}
	user := params["username"]
	password, ok := passwordFor(user)
	if !ok || params["realm"] != realm || params["nonce"] != nonce || params["uri"] != uri {
		return "", false
	}
	qop := params["qop"]
	if qop != "" && qop != "auth" {
		return "", false
	}
	want := DigestResponse(user, realm, password, method, uri, nonce,
		params["nc"], params["cnonce"], qop)
	if subtle.ConstantTimeCompare([]byte(params["response"]), []byte(want)) != 1 {
		return "", false
	}
	return user, true
}

// DigestChallenge builds a WWW-Authenticate header value.
func DigestChallenge(realm, nonce string) string {
	return fmt.Sprintf(`Digest realm="%s", nonce="%s", qop="auth", algorithm=MD5`, realm, nonce)
}

// ClientDigestAuthorization builds an Authorization header value (client
// helper, qop=auth with nc=00000001).
func ClientDigestAuthorization(username, realm, password, method, uri, nonce, cnonce string) string {
	resp := DigestResponse(username, realm, password, method, uri, nonce, "00000001", cnonce, "auth")
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", `+
		`qop=auth, nc=00000001, cnonce="%s", response="%s"`,
		username, realm, nonce, uri, cnonce, resp)
}
