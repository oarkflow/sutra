package webrtc

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Fingerprint is a DTLS certificate fingerprint (RFC 5763).
type Fingerprint struct {
	Algorithm string // e.g. "sha-256"
	Value     string // colon-separated uppercase hex
}

// CertFingerprint computes the SHA-256 fingerprint of a DER cert.
func CertFingerprint(certDER []byte) Fingerprint {
	sum := sha256.Sum256(certDER)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return Fingerprint{"sha-256", strings.Join(parts, ":")}
}

// VerifyFingerprint checks a presented DER cert against the fingerprint
// signaled in SDP. Only sha-256 is supported.
func VerifyFingerprint(certDER []byte, want Fingerprint) error {
	if !strings.EqualFold(want.Algorithm, "sha-256") {
		return fmt.Errorf("webrtc: unsupported fingerprint algorithm %q", want.Algorithm)
	}
	if _, err := x509.ParseCertificate(certDER); err != nil {
		return fmt.Errorf("webrtc: parse peer certificate: %w", err)
	}
	got := CertFingerprint(certDER)
	if !strings.EqualFold(got.Value, want.Value) {
		return errors.New("webrtc: DTLS fingerprint mismatch")
	}
	return nil
}

// Transport is the DTLS transport seam: the protocols/dtls sibling
// package provides the handshake/record layer; WebRTC code here only
// needs datagram send/receive plus the verified peer fingerprint.
type Transport interface {
	Send(datagram []byte) error
	Recv() ([]byte, error)
	RemoteFingerprint() Fingerprint
}

// Media is one m= section with the WebRTC-relevant attributes parsed
// out; unrecognized a= lines are preserved in Extra for round-trip.
type Media struct {
	Type       string // audio, video, application
	Port       int
	Proto      string // e.g. UDP/TLS/RTP/SAVPF, UDP/DTLS/SCTP
	Formats    []string
	Connection string // c= value if present at media level

	Mid             string
	ICEUfrag        string
	ICEPwd          string
	ICEOptions      string
	Fingerprint     *Fingerprint
	Setup           string // actpass, active, passive
	Direction       string // sendrecv, sendonly, recvonly, inactive
	Candidates      []*Candidate
	EndOfCandidates bool
	RTPMap          map[string]string // payload type -> encoding/clock[/channels]
	Fmtp            map[string]string
	SCTPPort        int
	MaxMessageSize  int
	Extra           []string // raw a= values not parsed above
}

// Session is a parsed SDP description (subset).
type Session struct {
	Origin      string // o= value
	Name        string // s= value
	Connection  string // session-level c=
	ICEUfrag    string
	ICEPwd      string
	Fingerprint *Fingerprint
	BundleMids  []string
	Media       []*Media
	Extra       []string // session-level a= values not parsed
}

// Description is an offer or answer.
type Description struct {
	Type string // "offer" or "answer"
	SDP  *Session
}

// ParseSDP parses the WebRTC-relevant SDP subset. Unknown lines are
// preserved where possible; malformed known lines error.
func ParseSDP(text string) (*Session, error) {
	s := &Session{Name: "-"}
	var cur *Media
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		kind, val := line[0], line[2:]
		switch kind {
		case 'o':
			s.Origin = val
		case 's':
			s.Name = val
		case 'c':
			if cur == nil {
				s.Connection = val
			} else {
				cur.Connection = val
			}
		case 'm':
			f := strings.Fields(val)
			if len(f) < 4 {
				return nil, fmt.Errorf("webrtc: bad m= line %q", line)
			}
			port, err := strconv.Atoi(strings.Split(f[1], "/")[0])
			if err != nil {
				return nil, fmt.Errorf("webrtc: bad m= port: %w", err)
			}
			cur = &Media{Type: f[0], Port: port, Proto: f[2], Formats: f[3:],
				RTPMap: map[string]string{}, Fmtp: map[string]string{}}
			s.Media = append(s.Media, cur)
		case 'a':
			if err := parseAttr(s, cur, val); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func parseFingerprint(val string) (*Fingerprint, error) {
	f := strings.Fields(val)
	if len(f) != 2 {
		return nil, fmt.Errorf("webrtc: bad fingerprint %q", val)
	}
	return &Fingerprint{f[0], f[1]}, nil
}

func parseAttr(s *Session, cur *Media, val string) error {
	name, arg, _ := strings.Cut(val, ":")
	switch name {
	case "group":
		if strings.HasPrefix(arg, "BUNDLE ") {
			s.BundleMids = strings.Fields(arg[len("BUNDLE "):])
		} else {
			s.Extra = append(s.Extra, val)
		}
	case "ice-ufrag", "ice-pwd", "fingerprint":
		// may appear at session or media level
		if cur == nil {
			switch name {
			case "ice-ufrag":
				s.ICEUfrag = arg
			case "ice-pwd":
				s.ICEPwd = arg
			case "fingerprint":
				fp, err := parseFingerprint(arg)
				if err != nil {
					return err
				}
				s.Fingerprint = fp
			}
			return nil
		}
		switch name {
		case "ice-ufrag":
			cur.ICEUfrag = arg
		case "ice-pwd":
			cur.ICEPwd = arg
		case "fingerprint":
			fp, err := parseFingerprint(arg)
			if err != nil {
				return err
			}
			cur.Fingerprint = fp
		}
	case "mid":
		if cur != nil {
			cur.Mid = arg
		}
	case "ice-options":
		if cur != nil {
			cur.ICEOptions = arg
		}
	case "setup":
		if cur != nil {
			cur.Setup = arg
		}
	case "candidate":
		if cur == nil {
			return errors.New("webrtc: candidate outside media section")
		}
		c, err := ParseCandidate(val)
		if err != nil {
			return err
		}
		cur.Candidates = append(cur.Candidates, c)
	case "end-of-candidates":
		if cur != nil {
			cur.EndOfCandidates = true
		}
	case "rtpmap":
		if cur != nil {
			pt, enc, _ := strings.Cut(arg, " ")
			cur.RTPMap[pt] = enc
		}
	case "fmtp":
		if cur != nil {
			pt, params, _ := strings.Cut(arg, " ")
			cur.Fmtp[pt] = params
		}
	case "sctp-port":
		if cur != nil {
			cur.SCTPPort, _ = strconv.Atoi(arg)
		}
	case "max-message-size":
		if cur != nil {
			cur.MaxMessageSize, _ = strconv.Atoi(arg)
		}
	case "sendrecv", "sendonly", "recvonly", "inactive":
		if cur != nil {
			cur.Direction = name
		}
	default:
		if cur == nil {
			s.Extra = append(s.Extra, val)
		} else {
			cur.Extra = append(cur.Extra, val)
		}
	}
	return nil
}

// String renders the session as SDP (CRLF line endings).
func (s *Session) String() string {
	var b strings.Builder
	b.WriteString("v=0\r\n")
	origin := s.Origin
	if origin == "" {
		origin = "- 0 0 IN IP4 127.0.0.1"
	}
	fmt.Fprintf(&b, "o=%s\r\n", origin)
	name := s.Name
	if name == "" {
		name = "-"
	}
	fmt.Fprintf(&b, "s=%s\r\n", name)
	b.WriteString("t=0 0\r\n")
	if s.Connection != "" {
		fmt.Fprintf(&b, "c=%s\r\n", s.Connection)
	}
	if len(s.BundleMids) > 0 {
		fmt.Fprintf(&b, "a=group:BUNDLE %s\r\n", strings.Join(s.BundleMids, " "))
	}
	if s.ICEUfrag != "" {
		fmt.Fprintf(&b, "a=ice-ufrag:%s\r\n", s.ICEUfrag)
	}
	if s.ICEPwd != "" {
		fmt.Fprintf(&b, "a=ice-pwd:%s\r\n", s.ICEPwd)
	}
	if s.Fingerprint != nil {
		fmt.Fprintf(&b, "a=fingerprint:%s %s\r\n", s.Fingerprint.Algorithm, s.Fingerprint.Value)
	}
	for _, e := range s.Extra {
		fmt.Fprintf(&b, "a=%s\r\n", e)
	}
	for _, m := range s.Media {
		fmt.Fprintf(&b, "m=%s %d %s %s\r\n", m.Type, m.Port, m.Proto, strings.Join(m.Formats, " "))
		if m.Connection != "" {
			fmt.Fprintf(&b, "c=%s\r\n", m.Connection)
		}
		ufrag, pwd, fp := m.ICEUfrag, m.ICEPwd, m.Fingerprint
		if ufrag != "" {
			fmt.Fprintf(&b, "a=ice-ufrag:%s\r\n", ufrag)
		}
		if pwd != "" {
			fmt.Fprintf(&b, "a=ice-pwd:%s\r\n", pwd)
		}
		if m.ICEOptions != "" {
			fmt.Fprintf(&b, "a=ice-options:%s\r\n", m.ICEOptions)
		}
		if fp != nil {
			fmt.Fprintf(&b, "a=fingerprint:%s %s\r\n", fp.Algorithm, fp.Value)
		}
		if m.Setup != "" {
			fmt.Fprintf(&b, "a=setup:%s\r\n", m.Setup)
		}
		if m.Mid != "" {
			fmt.Fprintf(&b, "a=mid:%s\r\n", m.Mid)
		}
		if m.Direction != "" {
			fmt.Fprintf(&b, "a=%s\r\n", m.Direction)
		}
		// rtpmap/fmtp in format order for determinism
		for _, pt := range m.Formats {
			if enc, ok := m.RTPMap[pt]; ok {
				fmt.Fprintf(&b, "a=rtpmap:%s %s\r\n", pt, enc)
			}
			if params, ok := m.Fmtp[pt]; ok {
				fmt.Fprintf(&b, "a=fmtp:%s %s\r\n", pt, params)
			}
		}
		if m.SCTPPort != 0 {
			fmt.Fprintf(&b, "a=sctp-port:%d\r\n", m.SCTPPort)
		}
		if m.MaxMessageSize != 0 {
			fmt.Fprintf(&b, "a=max-message-size:%d\r\n", m.MaxMessageSize)
		}
		for _, c := range m.Candidates {
			fmt.Fprintf(&b, "a=%s\r\n", c.String())
		}
		if m.EndOfCandidates {
			b.WriteString("a=end-of-candidates\r\n")
		}
		for _, e := range m.Extra {
			fmt.Fprintf(&b, "a=%s\r\n", e)
		}
	}
	return b.String()
}

// NewDataChannelOffer builds a minimal datachannel-only offer session.
func NewDataChannelOffer(creds Credentials, fp Fingerprint, candidates []*Candidate) *Description {
	m := &Media{
		Type: "application", Port: 9, Proto: "UDP/DTLS/SCTP",
		Formats: []string{"webrtc-datachannel"}, Connection: "IN IP4 0.0.0.0",
		Mid: "0", ICEUfrag: creds.Ufrag, ICEPwd: creds.Pwd,
		ICEOptions: "trickle", Fingerprint: &fp, Setup: "actpass",
		SCTPPort: 5000, MaxMessageSize: 262144, Candidates: candidates,
		RTPMap: map[string]string{}, Fmtp: map[string]string{},
	}
	return &Description{Type: "offer", SDP: &Session{
		Name: "-", BundleMids: []string{"0"}, Media: []*Media{m},
	}}
}
