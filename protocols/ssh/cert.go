package ssh

// OpenSSH certificates (PROTOCOL.certkeys): parsing, verification, and
// the user/host acceptance checks. Supported certificate types:
// ssh-ed25519-cert-v01@openssh.com, ssh-rsa-cert-v01@openssh.com, and
// ecdsa-sha2-nistp{256,384,521}-cert-v01@openssh.com, signed by an
// ed25519, RSA, or ECDSA CA key.

import (
	"crypto"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Certificate types (PROTOCOL.certkeys).
const (
	CertTypeUser = 1
	CertTypeHost = 2
)

// Certificate is a parsed OpenSSH certificate.
type Certificate struct {
	// Type is the certificate algorithm, e.g.
	// "ssh-ed25519-cert-v01@openssh.com".
	Type string
	// Key is the certified public key.
	Key crypto.PublicKey
	// Nonce is the CA-chosen nonce from the certificate.
	Nonce []byte
	// Serial is the CA-assigned serial number.
	Serial uint64
	// CertType is CertTypeUser or CertTypeHost.
	CertType uint32
	// KeyID is the CA-assigned key identifier string.
	KeyID string
	// Principals are the valid user names (user cert) or host names
	// (host cert).
	Principals []string
	// ValidAfter and ValidBefore bound validity (Unix seconds). The
	// certificate is valid for ValidAfter <= t < ValidBefore; 0 and
	// math.MaxUint64 mean unbounded on that side.
	ValidAfter  uint64
	ValidBefore uint64
	// CriticalOptions and Extensions are the raw option values (each
	// value is the option's data string, itself usually a packed
	// string). Unknown critical options make a certificate invalid;
	// unknown extensions are ignored, per PROTOCOL.certkeys.
	CriticalOptions map[string][]byte
	Extensions      map[string][]byte
	// SignatureKey is the CA public key embedded in the certificate.
	SignatureKey crypto.PublicKey
	// SignatureAlgo and Signature are the CA signature over the
	// certificate fields preceding the signature.
	SignatureAlgo string
	Signature     []byte

	blob   []byte // exact wire encoding
	signed []byte // blob prefix covered by the CA signature
}

// Blob returns the exact wire encoding of the certificate.
func (c *Certificate) Blob() []byte { return append([]byte(nil), c.blob...) }

// ParseCertificate parses an OpenSSH certificate blob. It does not
// verify the CA signature; use Verify / VerifyCertificate for that.
func ParseCertificate(blob []byte) (*Certificate, error) {
	p := &parser{buf: blob}
	cert := &Certificate{blob: append([]byte(nil), blob...)}
	cert.Type = string(p.str())
	if p.err != nil || !IsCertAlgo(cert.Type) {
		return nil, fmt.Errorf("ssh: not a certificate blob (%q)", cert.Type)
	}
	cert.Nonce = append([]byte(nil), p.str()...)
	key, err := parsePlainKeyFields(plainAlgo(cert.Type), p)
	if err != nil {
		return nil, err
	}
	cert.Key = key
	cert.Serial = p.uint64()
	cert.CertType = p.uint32()
	cert.KeyID = string(p.str())
	principals := p.str()
	cert.Principals = parsePackedStrings(principals)
	cert.ValidAfter = p.uint64()
	cert.ValidBefore = p.uint64()
	critical := p.str()
	extensions := p.str()
	p.str() // reserved
	sigKeyBlob := p.str()
	if p.err != nil {
		return nil, errors.New("ssh: truncated certificate")
	}
	cert.CriticalOptions, err = parseCertOptions(critical)
	if err != nil {
		return nil, err
	}
	cert.Extensions, err = parseCertOptions(extensions)
	if err != nil {
		return nil, err
	}
	sigKey, err := ParsePublicKeyBlob(sigKeyBlob)
	if err != nil {
		return nil, fmt.Errorf("ssh: bad certificate signature key: %w", err)
	}
	if sigKey.Cert != nil {
		return nil, errors.New("ssh: certificate signature key is itself a certificate")
	}
	cert.SignatureKey = sigKey.Key
	// Everything before the signature string field is signed.
	cert.signed = blob[:len(blob)-len(p.buf)]
	sigBlob := p.str()
	if p.err != nil || len(p.buf) != 0 {
		return nil, errors.New("ssh: bad certificate signature field")
	}
	algo, sig, err := parseSignatureBlob(sigBlob)
	if err != nil {
		return nil, err
	}
	cert.SignatureAlgo = algo
	cert.Signature = append([]byte(nil), sig...)
	return cert, nil
}

func parsePackedStrings(b []byte) []string {
	var out []string
	p := &parser{buf: b}
	for len(p.buf) > 0 {
		s := p.str()
		if p.err != nil {
			return out
		}
		out = append(out, string(s))
	}
	return out
}

// parseCertOptions parses a packed options field: a sequence of
// (string name, string value) pairs. Names must be in lexical order
// per PROTOCOL.certkeys; that is not enforced here.
func parseCertOptions(b []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	p := &parser{buf: b}
	for len(p.buf) > 0 {
		name := string(p.str())
		value := p.str()
		if p.err != nil {
			return nil, errors.New("ssh: bad certificate options")
		}
		out[name] = append([]byte(nil), value...)
	}
	return out, nil
}

// optionString unwraps an option value that contains a single string
// (the encoding for force-command and source-address values).
func optionString(v []byte) (string, bool) {
	p := &parser{buf: v}
	s := p.str()
	if p.err != nil || len(p.buf) != 0 {
		return "", false
	}
	return string(s), true
}

// Verify reports whether the certificate's CA signature is valid and
// was made by caKey. It does not check type, principals, or validity.
func (c *Certificate) Verify(caKey crypto.PublicKey) bool {
	if caKey == nil || !publicKeysEqual(caKey, c.SignatureKey) {
		return false
	}
	return verifySignature(caKey, c.SignatureAlgo, c.signed, c.Signature)
}

// ValidAt reports whether t is inside the validity window.
func (c *Certificate) ValidAt(t time.Time) bool {
	now := uint64(t.Unix())
	return c.ValidAfter <= now && now < c.ValidBefore
}

// HasPrincipal reports whether principal is listed. An empty principal
// list on a host certificate matches any host (PROTOCOL.certkeys);
// on a user certificate it matches nobody.
func (c *Certificate) HasPrincipal(principal string) bool {
	if len(c.Principals) == 0 {
		return c.CertType == CertTypeHost
	}
	for _, p := range c.Principals {
		if p == principal {
			return true
		}
	}
	return false
}

// VerifyCertificate checks a certificate end to end: CA signature by
// one of caKeys, certificate type, principal, and validity at now.
// It returns a descriptive error on the first failed check.
func VerifyCertificate(cert *Certificate, caKeys []crypto.PublicKey,
	certType uint32, principal string, now time.Time) error {
	if cert == nil {
		return errors.New("ssh: nil certificate")
	}
	caOK := false
	for _, ca := range caKeys {
		if cert.Verify(ca) {
			caOK = true
			break
		}
	}
	if !caOK {
		return errors.New("ssh: certificate not signed by a trusted CA")
	}
	if cert.CertType != certType {
		return fmt.Errorf("ssh: certificate type %d, want %d", cert.CertType, certType)
	}
	if !cert.HasPrincipal(principal) {
		return fmt.Errorf("ssh: certificate not valid for principal %q", principal)
	}
	if !cert.ValidAt(now) {
		return errors.New("ssh: certificate expired or not yet valid")
	}
	return nil
}

// VerifyHostCertificate is VerifyCertificate for a host certificate
// presented for hostname.
func VerifyHostCertificate(cert *Certificate, caKeys []crypto.PublicKey,
	hostname string, now time.Time) error {
	return VerifyCertificate(cert, caKeys, CertTypeHost, hostname, now)
}

// checkUserCert applies the server-side user-certificate policy beyond
// VerifyCertificate: unknown critical options are rejected,
// source-address (if present) must match the client address, and
// force-command (if present) is returned for the caller to enforce.
// Extension (permit-*) options are NOT enforced except that
// permit-port-forwarding / permit-agent-forwarding absence is honored
// by the forwarding paths when a certificate was used (see conn).
func (c *Certificate) checkUserCert(remoteAddr net.Addr) (forceCommand string, err error) {
	for name, value := range c.CriticalOptions {
		switch name {
		case "force-command":
			cmd, ok := optionString(value)
			if !ok {
				return "", errors.New("ssh: bad force-command option")
			}
			forceCommand = cmd
		case "source-address":
			list, ok := optionString(value)
			if !ok || !sourceAddressMatches(list, remoteAddr) {
				return "", errors.New("ssh: certificate source-address does not match")
			}
		default:
			return "", fmt.Errorf("ssh: unknown critical option %q", name)
		}
	}
	return forceCommand, nil
}

func sourceAddressMatches(list string, remoteAddr net.Addr) bool {
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, entry := range strings.Split(list, ",") {
		entry = strings.TrimSpace(entry)
		if _, network, err := net.ParseCIDR(entry); err == nil {
			if network.Contains(ip) {
				return true
			}
		} else if entryIP := net.ParseIP(entry); entryIP != nil && entryIP.Equal(ip) {
			return true
		}
	}
	return false
}

// certExtensionPermitted reports whether a permit-* extension allows an
// action. Certificates with no extensions field at all (empty map from
// an empty field is indistinguishable here) — OpenSSH always writes the
// default permit-* set unless -O clear, so absence of the specific
// permit means denied when any extensions are present; when the map is
// empty we also deny, matching a cleared-extensions certificate.
func (c *Certificate) certExtensionPermitted(name string) bool {
	_, ok := c.Extensions[name]
	return ok
}
