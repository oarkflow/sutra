// Package rtsp is an RTSP (RFC 2326/7826) TCP server subset:
// OPTIONS/DESCRIBE/SETUP/PLAY/PAUSE/TEARDOWN/ANNOUNCE/RECORD plus
// SET_PARAMETER/GET_PARAMETER and Speed/Scale on PLAY (params.go), CSeq echo,
// Session header issued on SETUP, SDP body on DESCRIBE (generated
// from Options.Stream, sdp.go, or the ANNOUNCE'd
// SDP), interleaved $-framing and Digest auth (features.go). Honest
// limits: aggregate-control state is only lightly enforced (RECORD needs
// a session), sessions are not expired, no media is actually streamed,
// RTSP/2.0 pipelining rules are not implemented.
package rtsp

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 2326 examples, ffplay/VLC clients
protocol rtsp {
  version "2326"
  bearer tcp
  security none
  framing header_body
  map describe -> media.describe
  map setup -> media.setup
  map play -> media.play
  map teardown -> media.teardown
}
`

// Request is a parsed RTSP request.
type Request struct {
	Method  string
	URI     string
	Version string
	Headers map[string]string // canonical-ish keys as sent, lookup via Header
	Body    []byte
}

// Header returns a header value case-insensitively.
func (r *Request) Header(name string) string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: rtsp: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// ParseRequest reads one RTSP request from r (headers + Content-Length body).
func ParseRequest(r *bufio.Reader) (*Request, error) {
	line, err := readLine(r)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "RTSP/") {
		return nil, malformed("bad request line %q", line)
	}
	req := &Request{Method: parts[0], URI: parts[1], Version: parts[2], Headers: map[string]string{}}
	for {
		line, err := readLine(r)
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			return nil, malformed("bad header line %q", line)
		}
		req.Headers[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		if len(req.Headers) > 128 {
			return nil, malformed("too many headers")
		}
	}
	if cl := req.Header("Content-Length"); cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 || n > 1<<20 {
			return nil, malformed("bad Content-Length %q", cl)
		}
		req.Body = make([]byte, n)
		if _, err := io.ReadFull(r, req.Body); err != nil {
			return nil, malformed("truncated body")
		}
	}
	return req, nil
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > 8192 {
		return "", malformed("line too long")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

var sessionCounter atomic.Uint64

const defaultSDP = "v=0\r\n" +
	"o=- 0 0 IN IP4 127.0.0.1\r\n" +
	"s=Sutra stream\r\n" +
	"c=IN IP4 0.0.0.0\r\n" +
	"t=0 0\r\n" +
	"m=video 0 RTP/AVP 96\r\n" +
	"a=rtpmap:96 H264/90000\r\n" +
	"a=control:trackID=0\r\n"

var methods = map[string]bool{
	"OPTIONS": true, "DESCRIBE": true, "SETUP": true,
	"PLAY": true, "PAUSE": true, "TEARDOWN": true, "ANNOUNCE": true, "RECORD": true,
	"SET_PARAMETER": true, "GET_PARAMETER": true,
}

// Serve binds addr (TCP) and serves RTSP in a goroutine until the listener
// is closed. The handler (may be nil) receives media.<method> interactions;
// its Reply.Body becomes the DESCRIBE SDP (or response body generally), and
// Reply.Status overrides 200. Handler error -> 500, unknown method -> 501.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, nil)
}

func serveConn(c net.Conn, h kernel.Handler, opts *Options) {
	defer c.Close()
	r := bufio.NewReader(c)
	session := ""
	announcedSDP := []byte(nil)
	params := map[string]string{}
	if opts != nil {
		for k, v := range opts.Parameters {
			params[k] = v
		}
	}
	speed, scale := 1.0, 1.0
	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	for {
		// Demultiplex interleaved $-frames from RTSP requests.
		if peek, err := r.Peek(1); err == nil && peek[0] == '$' {
			frame, err := ReadInterleaved(r)
			if err != nil {
				return
			}
			if opts != nil && opts.OnInterleaved != nil {
				opts.OnInterleaved(frame.Channel, frame.Payload)
			}
			if h != nil {
				_, _ = h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "rtsp", Kind: kernel.KindMediaFlow,
					Operation: "media.interleaved",
					Metadata:  map[string]string{"channel": fmt.Sprint(frame.Channel)},
					Body:      frame.Payload,
				})
			}
			continue
		}
		req, err := ParseRequest(r)
		if err != nil {
			if err != io.EOF {
				fmt.Fprintf(c, "RTSP/1.0 400 Bad Request\r\nCSeq: 0\r\nContent-Length: 0\r\n\r\n")
			}
			return
		}
		code, body, extra := 200, []byte(nil), map[string]string{}
		if opts.authEnabled() && req.Method != "OPTIONS" {
			if _, ok := VerifyDigest(req.Header("Authorization"), req.Method, req.URI,
				opts.realm(), nonce, opts.passwordFor); !ok {
				code = 401
				extra["WWW-Authenticate"] = DigestChallenge(opts.realm(), nonce)
			}
		}
		if code == 401 {
			// fall through to response writing below
		} else if !methods[req.Method] {
			code = 501
		} else {
			var reply *kernel.Reply
			if h != nil {
				reply, err = h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "rtsp", Kind: kernel.KindMediaFlow,
					Operation: "media." + strings.ToLower(req.Method), Target: req.URI,
					Metadata: map[string]string{"method": req.Method, "cseq": req.Header("CSeq"),
						"transport": req.Header("Transport"), "session": req.Header("Session")},
					Body: req.Body,
				})
				if err != nil {
					code = 500
				}
			}
			if code == 200 && reply != nil {
				if reply.Status != 0 {
					code = reply.Status
				}
				body = reply.Body
			}
			switch req.Method {
			case "OPTIONS":
				extra["Public"] = "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, ANNOUNCE, RECORD, SET_PARAMETER, GET_PARAMETER"
			case "DESCRIBE":
				if body == nil && announcedSDP != nil {
					body = announcedSDP
				}
				if body == nil && opts != nil && opts.Stream != nil {
					if sdp, err := GenerateSDP(*opts.Stream); err == nil {
						body = []byte(sdp)
					}
				}
				if body == nil {
					body = []byte(defaultSDP)
				}
				extra["Content-Type"] = "application/sdp"
				extra["Content-Base"] = req.URI
			case "SETUP":
				if session == "" {
					session = fmt.Sprintf("%08x", sessionCounter.Add(1))
				}
				extra["Session"] = session + ";timeout=60"
				transport := req.Header("Transport")
				if transport == "" {
					transport = "RTP/AVP/UDP;unicast;client_port=6970-6971"
				}
				if strings.Contains(transport, "interleaved") {
					// RTP-over-TCP: echo channel pair, no server_port.
					extra["Transport"] = transport + ";ssrc=00000001"
				} else {
					extra["Transport"] = transport + ";server_port=6970-6971;ssrc=00000001"
				}
			case "PLAY", "PAUSE":
				if s := req.Header("Session"); s != "" {
					extra["Session"] = s
				} else if session != "" {
					extra["Session"] = session
				}
				if req.Method == "PLAY" {
					if rng := req.Header("Range"); rng != "" {
						extra["Range"] = rng
					} else {
						extra["Range"] = "npt=0.000-"
					}
					sp, sc, spOK, scOK, perr := ParseSpeedScale(
						req.Header("Speed"), req.Header("Scale"))
					if perr != nil {
						code = 400
					} else {
						if spOK {
							speed = sp
						}
						if scOK {
							scale = sc
						}
						extra["Speed"] = FormatRate(speed)
						extra["Scale"] = FormatRate(scale)
					}
				}
			case "ANNOUNCE":
				// Client publishes an SDP description for later DESCRIBE/RECORD.
				if len(req.Body) > 0 {
					announcedSDP = append([]byte(nil), req.Body...)
				}
			case "RECORD":
				if session == "" && req.Header("Session") == "" {
					code = 455 // Method Not Valid in This State: SETUP first
				} else if s := req.Header("Session"); s != "" {
					extra["Session"] = s
				} else {
					extra["Session"] = session
				}
			case "SET_PARAMETER":
				if s := req.Header("Session"); s != "" {
					extra["Session"] = s
				} else if session != "" {
					extra["Session"] = session
				}
				parsed, perr := ParseParameters(req.Body)
				if perr != nil {
					if code == 200 {
						code = 400
					}
				} else {
					for k, v := range parsed {
						params[k] = v
					}
				}
			case "GET_PARAMETER":
				if s := req.Header("Session"); s != "" {
					extra["Session"] = s
				} else if session != "" {
					extra["Session"] = session
				}
				if body == nil {
					names := ParseParameterNames(req.Body)
					if len(names) == 0 {
						body = FormatParameters(params)
					} else {
						found := map[string]string{}
						for _, name := range names {
							if v, ok := params[name]; ok {
								found[name] = v
							} else if code == 200 {
								code = 451 // Parameter Not Understood
							}
						}
						body = FormatParameters(found)
					}
					extra["Content-Type"] = "text/parameters"
				}
			case "TEARDOWN":
				session = ""
			}
		}
		cseq := req.Header("CSeq")
		if cseq == "" {
			cseq = "0"
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "RTSP/1.0 %d %s\r\nCSeq: %s\r\n", code, reason(code), cseq)
		// Deterministic order for the common headers.
		for _, k := range []string{"Public", "WWW-Authenticate", "Content-Type", "Content-Base", "Session", "Transport", "Range", "Speed", "Scale"} {
			if v, ok := extra[k]; ok {
				fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
			}
		}
		fmt.Fprintf(&sb, "Content-Length: %d\r\n\r\n", len(body))
		if _, err := io.WriteString(c, sb.String()); err != nil {
			return
		}
		if len(body) > 0 {
			if _, err := c.Write(body); err != nil {
				return
			}
		}
	}
}

func reason(code int) string {
	switch code {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 404:
		return "Not Found"
	case 451:
		return "Parameter Not Understood"
	case 455:
		return "Method Not Valid in This State"
	case 457:
		return "Invalid Range"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	default:
		return "Unknown"
	}
}
