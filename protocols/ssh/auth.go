package ssh

// User authentication (RFC 4252): none (only when no callbacks are set),
// password, keyboard-interactive with a single password prompt, and
// publickey with ed25519/RSA/ECDSA keys and OpenSSH user certificates.

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"time"
)

// handleAuth processes one USERAUTH_REQUEST. It returns false when the
// connection should be dropped.
func (c *conn) handleAuth(buf []byte) bool {
	p := &parser{buf: buf}
	user := string(p.str())
	p.str() // service ("ssh-connection")
	method := string(p.str())
	if p.err != nil {
		return false
	}
	switch method {
	case "none":
		if len(c.srv.authMethods()) == 0 {
			return c.authSuccess(user)
		}
		c.authFailure()
		return true
	case "password":
		if c.srv.PasswordAuth == nil {
			c.authFailure()
			return true
		}
		changing := p.boolean()
		pw := p.str()
		if p.err != nil {
			return false
		}
		if changing {
			// Password change not supported.
			c.authFailure()
			return true
		}
		if !c.countAuthTry() {
			return false
		}
		if c.srv.PasswordAuth(user, string(pw)) {
			return c.authSuccess(user)
		}
		c.authFailure()
		return true
	case "keyboard-interactive":
		if c.srv.PasswordAuth == nil {
			c.authFailure()
			return true
		}
		p.str() // language tag (obsolete)
		p.str() // submethods
		if p.err != nil {
			return false
		}
		// One password prompt, echo off.
		c.kbdPending = user
		c.kbdActive = true
		var b bytes.Buffer
		b.WriteByte(msgUserauthPKOK) // INFO_REQUEST shares number 60
		putString(&b, nil)           // name
		putString(&b, nil)           // instruction
		putString(&b, nil)           // language
		putUint32(&b, 1)             // num-prompts
		putString(&b, []byte("Password: "))
		b.WriteByte(0) // echo off
		c.writePacket(b.Bytes())
		return true
	case "publickey":
		return c.handlePublicKey(user, p)
	case "hostbased":
		return c.handleHostbased(user, p)
	case "gssapi-with-mic":
		return c.handleGSSAPI(user, p)
	default:
		c.authFailure()
		return true
	}
}

// handleKbdResponse processes a keyboard-interactive INFO_RESPONSE.
func (c *conn) handleKbdResponse(buf []byte) bool {
	if !c.kbdActive {
		c.authFailure()
		return true
	}
	user := c.kbdPending
	c.kbdActive = false
	c.kbdPending = ""
	p := &parser{buf: buf}
	n := p.uint32()
	var resp []byte
	for i := uint32(0); i < n && p.err == nil; i++ {
		s := p.str()
		if i == 0 {
			resp = s
		}
	}
	if p.err != nil || c.srv.PasswordAuth == nil {
		return false
	}
	if !c.countAuthTry() {
		return false
	}
	if n == 1 && c.srv.PasswordAuth(user, string(resp)) {
		return c.authSuccess(user)
	}
	c.authFailure()
	return true
}

// publicKeyAcceptable reports whether key may authenticate as user,
// applying certificate policy and the configured callbacks. It also
// returns the force-command from a certificate, if any. Called for
// both the unsigned query and the signed request; signature
// verification is separate.
func (c *conn) publicKeyAcceptable(user string, key *PublicKey) (forceCommand string, ok bool) {
	if key.Cert != nil {
		if len(c.srv.TrustedUserCAKeys) == 0 {
			return "", false
		}
		if err := VerifyCertificate(key.Cert, c.srv.TrustedUserCAKeys,
			CertTypeUser, user, time.Now()); err != nil {
			return "", false
		}
		fc, err := key.Cert.checkUserCert(c.nc.RemoteAddr())
		if err != nil {
			return "", false
		}
		forceCommand = fc
	}
	switch {
	case c.srv.PublicKeyAuthAny != nil:
		if !c.srv.PublicKeyAuthAny(user, key) {
			return "", false
		}
	case c.srv.PublicKeyAuth != nil:
		ed, isEd := key.Key.(ed25519.PublicKey)
		if !isEd || !c.srv.PublicKeyAuth(user, ed) {
			return "", false
		}
	case key.Cert != nil:
		// Certificate trust alone (no callbacks) is sufficient.
	default:
		return "", false
	}
	return forceCommand, true
}

func (c *conn) handlePublicKey(user string, p *parser) bool {
	if c.srv.PublicKeyAuth == nil && c.srv.PublicKeyAuthAny == nil &&
		len(c.srv.TrustedUserCAKeys) == 0 {
		c.authFailure()
		return true
	}
	hasSig := p.boolean()
	alg := string(p.str())
	blob := p.str()
	if p.err != nil {
		return false
	}
	key, err := ParsePublicKeyBlob(blob)
	if err != nil || !requestAlgMatchesKey(alg, key) {
		c.authFailure()
		return true
	}
	forceCommand, ok := c.publicKeyAcceptable(user, key)
	if !ok {
		c.authFailure()
		return true
	}
	if !hasSig {
		// Query: tell the client this key is acceptable (PK_OK).
		var b bytes.Buffer
		b.WriteByte(msgUserauthPKOK)
		putString(&b, []byte(alg))
		putString(&b, blob)
		c.writePacket(b.Bytes())
		return true
	}
	sigBlob := p.str()
	if p.err != nil {
		return false
	}
	if !c.countAuthTry() {
		return false
	}
	sigAlg, sig, err := parseSignatureBlob(sigBlob)
	if err != nil || !sigAlgAcceptable(alg, key, sigAlg) {
		c.authFailure()
		return true
	}
	// Signed data (RFC 4252 §7): session id, then the request fields.
	var signed bytes.Buffer
	putString(&signed, c.sessionID)
	signed.WriteByte(msgUserauthRequest)
	putString(&signed, []byte(user))
	putString(&signed, []byte("ssh-connection"))
	putString(&signed, []byte("publickey"))
	signed.WriteByte(1)
	putString(&signed, []byte(alg))
	putString(&signed, blob)
	if !verifySignature(key.Key, sigAlg, signed.Bytes(), sig) {
		c.authFailure()
		return true
	}
	c.forceCommand = forceCommand
	c.authCert = key.Cert
	return c.authSuccess(user)
}

// requestAlgMatchesKey checks the algorithm named in the auth request
// against the key blob. For plain RSA keys the request may name
// rsa-sha2-256/512 while the blob says ssh-rsa (RFC 8332); otherwise
// the names must be identical (including certificate types).
func requestAlgMatchesKey(alg string, key *PublicKey) bool {
	if alg == key.Algo {
		return true
	}
	// RSA keys/certificates may be named by their rsa-sha2 signature
	// variant (RFC 8332; OpenSSH also defines the -cert forms).
	if key.Algo == "ssh-rsa" &&
		(alg == "rsa-sha2-256" || alg == "rsa-sha2-512") {
		return true
	}
	return key.Algo == "ssh-rsa-cert-v01@openssh.com" &&
		(alg == "rsa-sha2-256-cert-v01@openssh.com" ||
			alg == "rsa-sha2-512-cert-v01@openssh.com")
}

// sigAlgAcceptable checks the signature algorithm against the key and
// the requested algorithm.
func sigAlgAcceptable(requestAlg string, key *PublicKey, sigAlg string) bool {
	acceptable := false
	for _, a := range sigAlgosForKey(key.Key) {
		if a == sigAlg {
			acceptable = true
		}
	}
	if !acceptable {
		return false
	}
	// If the client named an rsa-sha2 variant in the request, the
	// signature must use that variant.
	for _, variant := range []string{"rsa-sha2-256", "rsa-sha2-512"} {
		if requestAlg == variant ||
			requestAlg == variant+"-cert-v01@openssh.com" {
			return sigAlg == variant
		}
	}
	return true
}

// parseEd25519Blob extracts the key from an ssh-ed25519 public key blob.
func parseEd25519Blob(alg string, blob []byte) (ed25519.PublicKey, bool) {
	if alg != "ssh-ed25519" {
		return nil, false
	}
	p := &parser{buf: blob}
	blobAlg := string(p.str())
	key := p.str()
	if p.err != nil || blobAlg != "ssh-ed25519" || len(key) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(append([]byte(nil), key...)), true
}

func (c *conn) countAuthTry() bool {
	c.authTries++
	if c.authTries > maxAuthTries {
		c.disconnect("too many auth attempts")
		return false
	}
	return true
}

func (c *conn) authSuccess(user string) bool {
	c.authed = true
	c.user = user
	// Delayed compression (zlib@openssh.com) starts with the first
	// packet after auth success in both directions. The success
	// packet itself is uncompressed; enabling send compression under
	// sendMu together with writing it keeps concurrent writers from
	// slipping an uncompressed packet in after it. Receive
	// compression is enabled via pendingApply, which the reader runs
	// before reading the next packet. (A client that pipelines
	// uncompressed packets before seeing auth success would break
	// this; OpenSSH clients do not.)
	c.sendMu.Lock()
	err := c.writePacketLocked([]byte{msgUserauthSuccess})
	if err == nil && c.sendComp == nil && c.compS2C == "zlib@openssh.com" {
		c.sendComp = newCompressor()
	}
	c.sendMu.Unlock()
	if c.compC2S == "zlib@openssh.com" {
		c.pendingApply = func() {
			if c.recvComp == nil {
				c.recvComp = newDecompressor()
			}
		}
	}
	return err == nil
}

func (c *conn) authFailure() {
	var b bytes.Buffer
	b.WriteByte(msgUserauthFailure)
	putString(&b, []byte(strings.Join(c.srv.authMethods(), ",")))
	b.WriteByte(0) // partial success
	c.writePacket(b.Bytes())
}
