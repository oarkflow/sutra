package webrtc

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Credentials are ICE ufrag/pwd (RFC 8445 §5.3).
type Credentials struct {
	Ufrag string
	Pwd   string
}

const iceChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func randICEString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, c := range b {
		out[i] = iceChars[int(c)%len(iceChars)]
	}
	return string(out), nil
}

// GenerateCredentials creates ufrag (8 chars) and pwd (24 chars),
// above the RFC minimums of 4 and 22.
func GenerateCredentials() (Credentials, error) {
	u, err := randICEString(8)
	if err != nil {
		return Credentials{}, err
	}
	p, err := randICEString(24)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{u, p}, nil
}

// Candidate is one ICE candidate (RFC 8445 §5.1).
type Candidate struct {
	Foundation     string
	Component      int    // 1 = RTP, 2 = RTCP (usually rtcp-muxed to 1)
	Transport      string // "udp" or "tcp"
	Priority       uint32
	Address        string
	Port           int
	Type           string // host, srflx, prflx, relay
	RelatedAddress string // raddr, for srflx/prflx/relay
	RelatedPort    int    // rport
	TCPType        string // tcptype for tcp candidates
	Extensions     [][2]string
}

// ParseCandidate parses a candidate attribute value, with or without
// the leading "candidate:" / "a=candidate:".
func ParseCandidate(s string) (*Candidate, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "a=")
	s = strings.TrimPrefix(s, "candidate:")
	f := strings.Fields(s)
	if len(f) < 8 {
		return nil, fmt.Errorf("webrtc: candidate too short: %q", s)
	}
	c := &Candidate{Foundation: f[0], Transport: strings.ToLower(f[2]), Address: f[4]}
	var err error
	if c.Component, err = strconv.Atoi(f[1]); err != nil {
		return nil, fmt.Errorf("webrtc: candidate component: %w", err)
	}
	prio, err := strconv.ParseUint(f[3], 10, 32)
	if err != nil {
		return nil, fmt.Errorf("webrtc: candidate priority: %w", err)
	}
	c.Priority = uint32(prio)
	if c.Port, err = strconv.Atoi(f[5]); err != nil {
		return nil, fmt.Errorf("webrtc: candidate port: %w", err)
	}
	if f[6] != "typ" {
		return nil, fmt.Errorf("webrtc: candidate missing typ")
	}
	c.Type = f[7]
	rest := f[8:]
	for len(rest) >= 2 {
		k, v := rest[0], rest[1]
		rest = rest[2:]
		switch k {
		case "raddr":
			c.RelatedAddress = v
		case "rport":
			c.RelatedPort, _ = strconv.Atoi(v)
		case "tcptype":
			c.TCPType = v
		default:
			c.Extensions = append(c.Extensions, [2]string{k, v})
		}
	}
	return c, nil
}

// String formats the candidate attribute value (without "a=").
func (c *Candidate) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "candidate:%s %d %s %d %s %d typ %s",
		c.Foundation, c.Component, c.Transport, c.Priority, c.Address, c.Port, c.Type)
	if c.RelatedAddress != "" {
		fmt.Fprintf(&b, " raddr %s rport %d", c.RelatedAddress, c.RelatedPort)
	}
	if c.TCPType != "" {
		fmt.Fprintf(&b, " tcptype %s", c.TCPType)
	}
	for _, e := range c.Extensions {
		fmt.Fprintf(&b, " %s %s", e[0], e[1])
	}
	return b.String()
}

// TypePreference returns the recommended type preference (RFC 8445 §5.1.2).
func TypePreference(typ string) int {
	switch typ {
	case "host":
		return 126
	case "prflx":
		return 110
	case "srflx":
		return 100
	case "relay":
		return 0
	}
	return 0
}

// ComputePriority is the candidate priority formula (RFC 8445 §5.1.2):
// 2^24*typePref + 2^8*localPref + (256-component).
func ComputePriority(typ string, localPref, component int) uint32 {
	return uint32(TypePreference(typ))<<24 | uint32(localPref&0xffff)<<8 | uint32(256-component)
}

// PairPriority is the candidate-pair priority (RFC 8445 §6.1.2.3),
// from the controlling agent's perspective: G is controlling side's
// candidate priority, D the controlled side's.
func PairPriority(controllingPrio, controlledPrio uint32) uint64 {
	g, d := uint64(controllingPrio), uint64(controlledPrio)
	min, max := g, d
	if d < g {
		min, max = d, g
	}
	p := (min << 32) + 2*max
	if g > d {
		p++
	}
	return p
}

// BuildConnectivityCheck builds an ICE connectivity-check binding
// request (RFC 8445 §7.2.2): USERNAME remoteUfrag:localUfrag, signed
// with the remote password, PRIORITY of the local candidate as seen
// by the peer (peer-reflexive priority), ICE-CONTROLLING/CONTROLLED
// tie-breaker, and USE-CANDIDATE when nominating.
func BuildConnectivityCheck(local, remote Credentials, priority uint32, controlling bool, tieBreaker uint64, useCandidate bool) ([]byte, *Message, error) {
	req, err := NewBindingRequest()
	if err != nil {
		return nil, nil, err
	}
	req.AddString(AttrUsername, remote.Ufrag+":"+local.Ufrag)
	if controlling {
		req.AddUint64(AttrICEControlling, tieBreaker)
	} else {
		req.AddUint64(AttrICEControlled, tieBreaker)
	}
	req.AddUint32(AttrPriority, priority)
	if useCandidate {
		req.Add(AttrUseCandidate, nil)
	}
	return req.EncodeSigned(remote.Pwd), req, nil
}

// ValidateConnectivityCheckRequest verifies an inbound check against
// local credentials and returns the sender's ufrag and priority.
func ValidateConnectivityCheckRequest(raw []byte, local Credentials) (remoteUfrag string, priority uint32, useCandidate bool, err error) {
	if err := Verify(raw, local.Pwd); err != nil {
		return "", 0, false, err
	}
	m, err := ParseMessage(raw)
	if err != nil {
		return "", 0, false, err
	}
	if m.Type != BindingRequest {
		return "", 0, false, errors.New("webrtc: not a binding request")
	}
	user, ok := m.Get(AttrUsername)
	if !ok {
		return "", 0, false, errors.New("webrtc: check missing USERNAME")
	}
	parts := strings.SplitN(string(user), ":", 2)
	if len(parts) != 2 || parts[0] != local.Ufrag {
		return "", 0, false, errors.New("webrtc: check USERNAME ufrag mismatch")
	}
	if v, ok := m.Get(AttrPriority); ok && len(v) == 4 {
		priority = uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
	}
	_, useCandidate = m.Get(AttrUseCandidate)
	return parts[1], priority, useCandidate, nil
}

// ValidateBindingResponse checks a response to req: type, transaction
// ID, MESSAGE-INTEGRITY (remote password), and returns the mapped
// (server-reflexive) address.
func ValidateBindingResponse(raw []byte, req *Message, remote Credentials) (net.IP, int, error) {
	if err := Verify(raw, remote.Pwd); err != nil {
		return nil, 0, err
	}
	m, err := ParseMessage(raw)
	if err != nil {
		return nil, 0, err
	}
	if m.Type != BindingSuccess {
		return nil, 0, fmt.Errorf("webrtc: response type %#x, want success", m.Type)
	}
	if m.TransactionID != req.TransactionID {
		return nil, 0, errors.New("webrtc: response transaction ID mismatch")
	}
	return m.XORMappedAddress()
}
