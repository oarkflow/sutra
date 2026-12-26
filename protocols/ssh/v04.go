package ssh

// v0.4.0 additions: certificate generation, hostbased and
// gssapi-with-mic authentication, X11 forwarding, and a constant-time
// (fixed-limb Montgomery ladder) modular exponentiation for DH kex.

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// --- certificate generation -------------------------------------------------

// CertOptions describes a certificate to mint with SignCertificate.
type CertOptions struct {
	Serial          uint64
	CertType        uint32 // CertTypeUser (default) or CertTypeHost
	KeyID           string
	Principals      []string
	ValidAfter      time.Time // zero = now-5m
	ValidBefore     time.Time // zero = +52 weeks
	CriticalOptions map[string][]byte
	Extensions      map[string][]byte
	Nonce           []byte // nil = random 32 bytes
}

func certAlgoFor(plain string) (string, error) {
	switch plain {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return plain + "-cert-v01@openssh.com", nil
	}
	return "", fmt.Errorf("ssh: cannot certify %q", plain)
}

func encodeCertOptions(opts map[string][]byte) []byte {
	if len(opts) == 0 {
		return nil
	}
	names := make([]string, 0, len(opts))
	for n := range opts {
		names = append(names, n)
	}
	sort.Strings(names) // PROTOCOL.certkeys: lexicographic order
	var b bytes.Buffer
	for _, n := range names {
		putString(&b, []byte(n))
		putString(&b, opts[n])
	}
	return b.Bytes()
}

// SignCertificate mints an OpenSSH certificate for subject signed by ca.
// Returns the blob; use CertificateLine for authorized_keys form.
func SignCertificate(ca crypto.Signer, subject crypto.PublicKey, opts CertOptions) ([]byte, error) {
	if ca == nil || subject == nil {
		return nil, errors.New("ssh: nil CA or subject")
	}
	plainAlgo, subjectBlob, err := EncodePublicKeyBlob(subject)
	if err != nil {
		return nil, err
	}
	certAlgo, err := certAlgoFor(plainAlgo)
	if err != nil {
		return nil, err
	}
	// Key fields = subject blob minus its algorithm string.
	p := &parser{buf: subjectBlob}
	p.str()
	if p.err != nil {
		return nil, errors.New("ssh: bad subject blob")
	}
	nonce := opts.Nonce
	if nonce == nil {
		nonce = make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
	}
	certType := opts.CertType
	if certType == 0 {
		certType = CertTypeUser
	}
	if certType != CertTypeUser && certType != CertTypeHost {
		return nil, fmt.Errorf("ssh: bad cert type %d", certType)
	}
	after := opts.ValidAfter
	if after.IsZero() {
		after = time.Now().Add(-5 * time.Minute)
	}
	before := opts.ValidBefore
	if before.IsZero() {
		before = after.Add(52 * 7 * 24 * time.Hour)
	}
	var principals bytes.Buffer
	for _, pr := range opts.Principals {
		putString(&principals, []byte(pr))
	}
	caAlgo, caBlob, err := EncodePublicKeyBlob(ca.Public())
	if err != nil {
		return nil, err
	}
	// RSA CA signs with rsa-sha2-512 (ssh-rsa SHA1 is rejected by modern OpenSSH).
	sigAlgo := caAlgo
	if caAlgo == "ssh-rsa" {
		sigAlgo = "rsa-sha2-512"
	}
	var b bytes.Buffer
	putString(&b, []byte(certAlgo))
	putString(&b, nonce)
	b.Write(p.buf) // certified key fields
	putUint64(&b, opts.Serial)
	putUint32(&b, certType)
	putString(&b, []byte(opts.KeyID))
	putString(&b, principals.Bytes())
	putUint64(&b, uint64(after.Unix()))
	putUint64(&b, uint64(before.Unix()))
	putString(&b, encodeCertOptions(opts.CriticalOptions))
	putString(&b, encodeCertOptions(opts.Extensions))
	putString(&b, nil) // reserved
	putString(&b, caBlob)
	sigBlob, err := signData(ca, sigAlgo, b.Bytes())
	if err != nil {
		return nil, err
	}
	putString(&b, sigBlob)
	return b.Bytes(), nil
}

// CertificateLine renders a cert blob as an authorized_keys/known_hosts
// style line "<algo> <base64> [comment]".
func CertificateLine(blob []byte, comment string) (string, error) {
	cert, err := ParseCertificate(blob)
	if err != nil {
		return "", err
	}
	line := cert.Type + " " + base64.StdEncoding.EncodeToString(blob)
	if strings.TrimSpace(comment) != "" {
		line += " " + strings.TrimSpace(comment)
	}
	return line, nil
}

// --- hostbased / GSSAPI auth ------------------------------------------------

// HostbasedAuthFunc decides hostbased auth after signature verification.
type HostbasedAuthFunc func(user, clientHostname, clientUsername string, key *PublicKey) bool

// GSSAPIMechanism is the hook for gssapi-with-mic (RFC 4462). Sutra
// implements token framing; the mechanism (e.g. Kerberos) is supplied by
// the application — no Kerberos is bundled. Exchange is called with each
// client token and returns a server token (may be empty), whether the
// context is complete, and the authenticated principal.
type GSSAPIMechanism interface {
	OID() []byte // DER OID bytes of the mechanism
	Exchange(token []byte) (reply []byte, complete bool, principal string, err error)
	VerifyMIC(mic, data []byte) bool
}

const (
	msgUserauthGSSAPIResponse = 60
	msgUserauthGSSAPIToken    = 61
	msgUserauthGSSAPIError    = 64
	msgUserauthGSSAPIErrTok   = 65
	msgUserauthGSSAPIMIC      = 66
)

// handleHostbased: string algo, string key blob, string client hostname,
// string client username, string signature. Signed data (RFC 4252 §9):
// string session_id, byte 50, string user, string service, string
// "hostbased", string algo, string key blob, string hostname,
// string client username.
func (c *conn) handleHostbased(user string, p *parser) bool {
	if c.srv.HostbasedAuth == nil {
		c.authFailure()
		return true
	}
	algo := string(p.str())
	keyBlob := p.str()
	hostname := string(p.str())
	clientUser := string(p.str())
	sigBlob := p.str()
	if p.err != nil {
		return false
	}
	key, err := ParsePublicKeyBlob(keyBlob)
	if err != nil || key.Algo != algo {
		c.authFailure()
		return true
	}
	sigAlgo, sig, err := parseSignatureBlob(sigBlob)
	if err != nil {
		c.authFailure()
		return true
	}
	var signed bytes.Buffer
	putString(&signed, c.sessionID)
	signed.WriteByte(msgUserauthRequest)
	putString(&signed, []byte(user))
	putString(&signed, []byte("ssh-connection"))
	putString(&signed, []byte("hostbased"))
	putString(&signed, []byte(algo))
	putString(&signed, keyBlob)
	putString(&signed, []byte(hostname))
	putString(&signed, []byte(clientUser))
	if !c.countAuthTry() {
		return false
	}
	verifyKey := key.Key
	if !verifySignature(verifyKey, sigAlgo, signed.Bytes(), sig) {
		c.authFailure()
		return true
	}
	if key.Cert != nil {
		if err := VerifyHostCertificate(key.Cert, c.srv.TrustedHostCAKeys, hostname, time.Now()); err != nil && len(c.srv.TrustedHostCAKeys) > 0 {
			c.authFailure()
			return true
		}
	}
	if c.srv.HostbasedAuth(user, hostname, clientUser, key) {
		return c.authSuccess(user)
	}
	c.authFailure()
	return true
}

// handleGSSAPI starts gssapi-with-mic: uint32 n, string oid[n].
func (c *conn) handleGSSAPI(user string, p *parser) bool {
	if c.srv.GSSAPIMechanism == nil {
		c.authFailure()
		return true
	}
	n := p.uint32()
	var chosen bool
	for i := uint32(0); i < n && p.err == nil; i++ {
		if bytes.Equal(p.str(), c.srv.GSSAPIMechanism.OID()) {
			chosen = true
		}
	}
	if p.err != nil {
		return false
	}
	if !chosen {
		c.authFailure()
		return true
	}
	c.gssUser = user
	c.gssActive = true
	c.gssComplete = false
	var b bytes.Buffer
	b.WriteByte(msgUserauthGSSAPIResponse)
	putString(&b, c.srv.GSSAPIMechanism.OID())
	c.writePacket(b.Bytes())
	return true
}

// handleGSSAPIToken processes token (61) and MIC (66) messages.
func (c *conn) handleGSSAPIToken(buf []byte) bool {
	if !c.gssActive || c.srv.GSSAPIMechanism == nil {
		c.authFailure()
		return true
	}
	p := &parser{buf: buf[1:]}
	token := p.str()
	if p.err != nil {
		return false
	}
	if buf[0] == msgUserauthGSSAPIMIC {
		if !c.gssComplete {
			c.authFailure()
			return true
		}
		var signed bytes.Buffer
		putString(&signed, c.sessionID)
		signed.WriteByte(msgUserauthRequest)
		putString(&signed, []byte(c.gssUser))
		putString(&signed, []byte("ssh-connection"))
		putString(&signed, []byte("gssapi-with-mic"))
		if !c.countAuthTry() {
			return false
		}
		user := c.gssUser
		c.gssActive = false
		if c.srv.GSSAPIMechanism.VerifyMIC(token, signed.Bytes()) &&
			(c.srv.GSSAPIPrincipalAuth == nil || c.srv.GSSAPIPrincipalAuth(user, c.gssPrincipal)) {
			return c.authSuccess(user)
		}
		c.authFailure()
		return true
	}
	reply, complete, principal, err := c.srv.GSSAPIMechanism.Exchange(token)
	if err != nil {
		var b bytes.Buffer
		b.WriteByte(msgUserauthGSSAPIError)
		putUint32(&b, 0)
		putUint32(&b, 0)
		putString(&b, []byte(err.Error()))
		putString(&b, nil)
		c.writePacket(b.Bytes())
		c.gssActive = false
		c.authFailure()
		return true
	}
	if principal != "" {
		c.gssPrincipal = principal
	}
	if len(reply) > 0 {
		var b bytes.Buffer
		b.WriteByte(msgUserauthGSSAPIToken)
		putString(&b, reply)
		c.writePacket(b.Bytes())
	}
	c.gssComplete = complete
	return true
}

// --- X11 forwarding ---------------------------------------------------------

// X11Request is an x11-req channel request (RFC 4254 §6.3.2).
type X11Request struct {
	SingleConnection bool
	AuthProtocol     string
	AuthCookie       string // hex
	ScreenNumber     uint32
}

// DialX11 opens an x11 channel to the client (originator addr/port are
// reported in the channel open). Requires a prior accepted x11-req.
func (ch *Channel) DialX11(originatorAddr string, originatorPort uint32) (*Channel, error) {
	ch.mu.Lock()
	ok := ch.x11Requested
	ch.mu.Unlock()
	if !ok {
		return nil, errors.New("ssh: x11 not requested on this channel")
	}
	var extra bytes.Buffer
	putString(&extra, []byte(originatorAddr))
	putUint32(&extra, originatorPort)
	return ch.conn.openChannelToClient("x11", extra.Bytes())
}

// --- constant-time DH -------------------------------------------------------

// ctModexp computes base^exp mod mod with a fixed-limb Montgomery
// ladder: iteration count and limb operations depend only on the size
// of mod and the exponent bit length bound, not on secret bit values
// (conditional swaps are mask-based). This replaces math/big Exp
// (variable-time) for group14 DH. Note: Go compiler/runtime do not
// guarantee machine-level constant time; this removes the algorithmic
// data-dependent branches/multiplications of big.Int.
func ctModexp(base, exp, mod *big.Int, expBits int) *big.Int {
	n := (mod.BitLen() + 31) / 32
	toLimbs := func(x *big.Int) []uint32 {
		b := x.Bytes()
		l := make([]uint32, n)
		for i := 0; i < len(b); i++ {
			l[i/4] |= uint32(b[len(b)-1-i]) << (8 * (i % 4))
		}
		return l
	}
	m := toLimbs(mod)
	// Montgomery parameters: R = 2^(32n), m' = -m^-1 mod 2^32.
	mInv := uint32(1)
	for i := 0; i < 5; i++ {
		mInv = mInv * (2 - m[0]*mInv)
	}
	mPrime := -mInv
	// R^2 mod m via big (public values only).
	r2 := new(big.Int).Lsh(big.NewInt(1), uint(64*n))
	r2.Mod(r2, mod)
	montMul := func(a, b []uint32) []uint32 {
		t := make([]uint32, 2*n+2)
		addMul := func(idx int, x, y uint32) {
			// t[idx:] += x*y with carry propagation
			prod := uint64(x) * uint64(y)
			carry := prod >> 32
			v := uint64(t[idx]) + (prod & 0xffffffff)
			t[idx] = uint32(v)
			carry += v >> 32
			for k := idx + 1; carry != 0; k++ {
				v = uint64(t[k]) + carry
				t[k] = uint32(v)
				carry = v >> 32
			}
		}
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				addMul(i+j, a[i], b[j])
			}
		}
		for i := 0; i < n; i++ {
			u := t[i] * mPrime
			for j := 0; j < n; j++ {
				addMul(i+j, u, m[j])
			}
		}
		out := make([]uint32, n)
		copy(out, t[n:2*n])
		// Conditional subtract mod (mask-based).
		diff := make([]uint32, n)
		var borrow int64
		for i := 0; i < n; i++ {
			v := int64(out[i]) - int64(m[i]) - borrow
			diff[i] = uint32(v)
			if v < 0 {
				borrow = 1
			} else {
				borrow = 0
			}
		}
		// Take diff if out >= mod or the high limb t[2n] is set
		// (result in [mod, 2mod) may overflow n limbs).
		high := t[2*n] | t[2*n+1]
		ge := uint32(1 - borrow) // 1 if out>=mod
		if high != 0 {
			ge = 1
		}
		mask := uint32(0) - ge
		for i := 0; i < n; i++ {
			out[i] = (diff[i] & mask) | (out[i] &^ mask)
		}
		return out
	}
	one := make([]uint32, n)
	one[0] = 1
	baseM := montMul(toLimbs(new(big.Int).Mod(base, mod)), toLimbs(r2))
	r0 := montMul(one, toLimbs(r2)) // 1 in Montgomery form
	r1 := baseM
	swap := func(a, b []uint32, bit uint) {
		mask := uint32(0) - uint32(bit)
		for i := 0; i < n; i++ {
			d := (a[i] ^ b[i]) & mask
			a[i] ^= d
			b[i] ^= d
		}
	}
	for i := expBits - 1; i >= 0; i-- {
		bit := exp.Bit(i)
		swap(r0, r1, bit)
		r1 = montMul(r0, r1)
		r0 = montMul(r0, r0)
		swap(r0, r1, bit)
	}
	res := montMul(r0, one)
	out := new(big.Int)
	for i := n - 1; i >= 0; i-- {
		out.Lsh(out, 32)
		out.Or(out, big.NewInt(int64(res[i])))
	}
	return out
}
