package sip

import (
	"crypto/md5"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
)

// Digest authentication subset (RFC 3261 §22 / RFC 2617): MD5
// challenge (WWW-Authenticate / Proxy-Authenticate) and response
// (Authorization) computation + verification, qop=auth or no qop.
//
// Honest subset: algorithm MD5 only (no MD5-sess, SHA-256, AKA);
// qop auth-int is rejected; nonce freshness/replay tracking is the
// caller's (VerifyDigest can pin the expected nonce).

// DigestChallenge is a parsed Digest challenge.
type DigestChallenge struct {
	Realm     string
	Nonce     string
	Algorithm string // "" means MD5
	QOP       []string
	Opaque    string
	Stale     bool
}

// DigestAuthorization is a parsed/computed Digest response.
type DigestAuthorization struct {
	Username  string
	Realm     string
	Nonce     string
	URI       string
	Response  string
	Algorithm string
	QOP       string
	NC        string // nonce count, 8 hex digits
	CNonce    string
	Opaque    string
}

// parseAuthParams parses `key=value, key="quoted, value"` lists.
func parseAuthParams(s string) (map[string]string, error) {
	out := map[string]string{}
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ',' {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			return nil, malformed("bad auth parameter near %q", s[start:])
		}
		key := strings.ToLower(strings.TrimSpace(s[start:i]))
		i++
		for i < len(s) && s[i] == ' ' {
			i++
		}
		var val string
		if i < len(s) && s[i] == '"' {
			i++
			var sb strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				sb.WriteByte(s[i])
				i++
			}
			if i >= len(s) {
				return nil, malformed("unterminated quoted auth value")
			}
			i++
			val = sb.String()
		} else {
			start = i
			for i < len(s) && s[i] != ',' {
				i++
			}
			val = strings.TrimSpace(s[start:i])
		}
		out[key] = val
	}
	return out, nil
}

func stripDigestScheme(v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) < 6 || !strings.EqualFold(v[:6], "Digest") {
		return "", malformed("not a Digest header: %q", v)
	}
	rest := strings.TrimSpace(v[6:])
	if rest == "" {
		return "", malformed("empty Digest header")
	}
	return rest, nil
}

// ParseDigestChallenge parses a WWW-Authenticate header value.
func ParseDigestChallenge(v string) (*DigestChallenge, error) {
	rest, err := stripDigestScheme(v)
	if err != nil {
		return nil, err
	}
	p, err := parseAuthParams(rest)
	if err != nil {
		return nil, err
	}
	c := &DigestChallenge{
		Realm: p["realm"], Nonce: p["nonce"], Algorithm: p["algorithm"],
		Opaque: p["opaque"], Stale: strings.EqualFold(p["stale"], "true"),
	}
	if qop := p["qop"]; qop != "" {
		for _, q := range strings.Split(qop, ",") {
			c.QOP = append(c.QOP, strings.TrimSpace(q))
		}
	}
	if c.Nonce == "" {
		return nil, malformed("Digest challenge without nonce")
	}
	if c.Algorithm != "" && !strings.EqualFold(c.Algorithm, "MD5") {
		return nil, malformed("unsupported digest algorithm %q (MD5 only)", c.Algorithm)
	}
	return c, nil
}

// String renders the challenge as a WWW-Authenticate header value.
func (c *DigestChallenge) String() string {
	var sb strings.Builder
	sb.WriteString("Digest ")
	fmt.Fprintf(&sb, "realm=%q, nonce=%q", c.Realm, c.Nonce)
	alg := c.Algorithm
	if alg == "" {
		alg = "MD5"
	}
	fmt.Fprintf(&sb, ", algorithm=%s", alg)
	if len(c.QOP) > 0 {
		fmt.Fprintf(&sb, ", qop=%q", strings.Join(c.QOP, ","))
	}
	if c.Opaque != "" {
		fmt.Fprintf(&sb, ", opaque=%q", c.Opaque)
	}
	if c.Stale {
		sb.WriteString(", stale=true")
	}
	return sb.String()
}

// NewDigestChallenge builds an MD5 qop=auth challenge.
func NewDigestChallenge(realm, nonce string) *DigestChallenge {
	return &DigestChallenge{Realm: realm, Nonce: nonce, Algorithm: "MD5", QOP: []string{"auth"}}
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// DigestHA1 is MD5(username:realm:password).
func DigestHA1(username, realm, password string) string {
	return md5hex(username + ":" + realm + ":" + password)
}

func digestResponse(ha1, nonce, nc, cnonce, qop, method, uri string) string {
	ha2 := md5hex(method + ":" + uri)
	if qop == "" {
		return md5hex(ha1 + ":" + nonce + ":" + ha2)
	}
	return md5hex(strings.Join([]string{ha1, nonce, nc, cnonce, qop, ha2}, ":"))
}

// ComputeDigestAuthorization answers a challenge. If the challenge
// offers qop=auth, nc (e.g. "00000001") and cnonce are required;
// if it offers only auth-int, that is an error in this subset.
func ComputeDigestAuthorization(ch *DigestChallenge, username, password, method, uri, nc, cnonce string) (*DigestAuthorization, error) {
	if ch == nil {
		return nil, malformed("nil challenge")
	}
	a := &DigestAuthorization{
		Username: username, Realm: ch.Realm, Nonce: ch.Nonce, URI: uri,
		Algorithm: "MD5", Opaque: ch.Opaque,
	}
	if len(ch.QOP) > 0 {
		supportsAuth := false
		for _, q := range ch.QOP {
			if q == "auth" {
				supportsAuth = true
			}
		}
		if !supportsAuth {
			return nil, malformed("challenge qop %v: only auth supported", ch.QOP)
		}
		if nc == "" || cnonce == "" {
			return nil, malformed("qop=auth requires nc and cnonce")
		}
		a.QOP, a.NC, a.CNonce = "auth", nc, cnonce
	}
	a.Response = digestResponse(DigestHA1(username, ch.Realm, password),
		ch.Nonce, a.NC, a.CNonce, a.QOP, method, uri)
	return a, nil
}

// String renders the Authorization header value.
func (a *DigestAuthorization) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Digest username=%q, realm=%q, nonce=%q, uri=%q, response=%q",
		a.Username, a.Realm, a.Nonce, a.URI, a.Response)
	if a.Algorithm != "" {
		fmt.Fprintf(&sb, ", algorithm=%s", a.Algorithm)
	}
	if a.QOP != "" {
		fmt.Fprintf(&sb, ", qop=%s, nc=%s, cnonce=%q", a.QOP, a.NC, a.CNonce)
	}
	if a.Opaque != "" {
		fmt.Fprintf(&sb, ", opaque=%q", a.Opaque)
	}
	return sb.String()
}

// ParseDigestAuthorization parses an Authorization header value.
func ParseDigestAuthorization(v string) (*DigestAuthorization, error) {
	rest, err := stripDigestScheme(v)
	if err != nil {
		return nil, err
	}
	p, err := parseAuthParams(rest)
	if err != nil {
		return nil, err
	}
	a := &DigestAuthorization{
		Username: p["username"], Realm: p["realm"], Nonce: p["nonce"],
		URI: p["uri"], Response: p["response"], Algorithm: p["algorithm"],
		QOP: p["qop"], NC: p["nc"], CNonce: p["cnonce"], Opaque: p["opaque"],
	}
	if a.Username == "" || a.Nonce == "" || a.URI == "" || a.Response == "" {
		return nil, malformed("Digest authorization missing username/nonce/uri/response")
	}
	if a.Algorithm != "" && !strings.EqualFold(a.Algorithm, "MD5") {
		return nil, malformed("unsupported digest algorithm %q (MD5 only)", a.Algorithm)
	}
	if a.QOP != "" && a.QOP != "auth" {
		return nil, malformed("unsupported qop %q (auth only)", a.QOP)
	}
	return a, nil
}

// VerifyDigest checks a against the password for method (and the
// URI inside a). If expectedNonce is non-empty it must match a.Nonce
// (the caller's freshness check). Comparison is constant-time.
func VerifyDigest(a *DigestAuthorization, password, method, expectedNonce string) bool {
	if a == nil {
		return false
	}
	if expectedNonce != "" && subtle.ConstantTimeCompare([]byte(a.Nonce), []byte(expectedNonce)) != 1 {
		return false
	}
	want := digestResponse(DigestHA1(a.Username, a.Realm, password),
		a.Nonce, a.NC, a.CNonce, a.QOP, method, a.URI)
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a.Response)), []byte(want)) == 1
}

// VerifyDigestHA1 is VerifyDigest with a precomputed HA1 (so servers
// need not store plaintext passwords).
func VerifyDigestHA1(a *DigestAuthorization, ha1, method, expectedNonce string) bool {
	if a == nil {
		return false
	}
	if expectedNonce != "" && subtle.ConstantTimeCompare([]byte(a.Nonce), []byte(expectedNonce)) != 1 {
		return false
	}
	want := digestResponse(ha1, a.Nonce, a.NC, a.CNonce, a.QOP, method, a.URI)
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(a.Response)), []byte(want)) == 1
}
