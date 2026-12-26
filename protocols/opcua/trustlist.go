package opcua

// X.509 trust-list validation subset (OPC UA Part 4 §6.1 / Part 6):
// a peer application certificate is accepted when it is exactly a
// trusted certificate, or when it chains (through caller-supplied
// intermediates and/or trusted intermediates) to a trusted root,
// is within its validity window, is not on the rejected list, and
// satisfies the configured key-usage / DNS / URI checks.
//
// Honest limits: no CRL/OCSP revocation checking (the rejected list
// is a static thumbprint denylist), no trust-list directory watching
// or GDS push/pull, no application-URI extraction from the subject
// alternative name beyond the URI SANs Go exposes. Certificate
// validation here is Go crypto/x509 chain building, which is
// stricter than some OPC UA stacks about basic constraints on CA
// certificates.

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Certificate status codes (OPC UA Part 4).
const (
	StatusBadCertificateTimeInvalid       = 0x80140000
	StatusBadCertificateIssuerTimeInvalid = 0x80150000
	StatusBadCertificateHostNameInvalid   = 0x80160000
	StatusBadCertificateURIInvalid        = 0x80170000
	StatusBadCertificateUseNotAllowed     = 0x80180000
	StatusBadCertificateUntrusted         = 0x801A0000
	StatusBadCertificateRevoked           = 0x801B0000
	StatusBadCertificateInvalid           = 0x80120000
)

// CertValidationError is a certificate rejection carrying the OPC UA
// status code a server should report for it.
type CertValidationError struct {
	Status uint32
	Reason string
}

func (e *CertValidationError) Error() string {
	return fmt.Sprintf("opcua: certificate rejected (status %#x): %s", e.Status, e.Reason)
}

func certErr(status uint32, format string, args ...any) error {
	return &CertValidationError{Status: status, Reason: fmt.Sprintf(format, args...)}
}

// CertificateThumbprint is the OPC UA certificate thumbprint:
// SHA-1 over the DER encoding (20 bytes).
func CertificateThumbprint(der []byte) []byte {
	sum := sha1.Sum(der)
	return sum[:]
}

// TrustListOptions configures a TrustList. The zero value is usable:
// current time, any extended key usage, exact-trusted certificates
// accepted even when self-signed and not CA certificates.
type TrustListOptions struct {
	// Now supplies the validation time (default time.Now). Tests and
	// devices without a reliable clock inject their own.
	Now func() time.Time
	// KeyUsages, when non-empty, are the acceptable extended key
	// usages for the leaf (OPC UA application certificates normally
	// carry serverAuth+clientAuth). Empty means x509.ExtKeyUsageAny.
	KeyUsages []x509.ExtKeyUsage
	// DNSName, when set, must be valid for the leaf certificate.
	DNSName string
	// ApplicationURI, when set, must appear in the leaf's URI SANs.
	ApplicationURI string
	// AllowExpired accepts expired/not-yet-valid certificates. This
	// is off by default; OPC UA stacks expose it for commissioning
	// only, and it should not stay on in production.
	AllowExpired bool
	// RejectExactTrustedNonCA disables the exact-match fast path for
	// a trusted leaf that is not a CA certificate, forcing full
	// chain building (which then requires a CA issuer).
	RejectExactTrustedNonCA bool
}

// TrustList is a concurrency-safe set of trusted root/intermediate
// certificates plus a rejected-thumbprint denylist.
type TrustList struct {
	mu            sync.RWMutex
	opts          TrustListOptions
	trusted       []*x509.Certificate
	intermediates []*x509.Certificate
	rejected      map[string]bool // hex thumbprint
}

// NewTrustList returns an empty trust list. An empty list trusts
// nothing: Validate rejects every certificate as untrusted.
func NewTrustList(opts TrustListOptions) *TrustList {
	return &TrustList{opts: opts, rejected: map[string]bool{}}
}

func parseCertDER(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, certErr(StatusBadCertificateInvalid, "parse certificate: %v", err)
	}
	return cert, nil
}

// AddTrustedDER adds a trusted certificate (root CA, intermediate CA
// or an exact peer application certificate) from DER.
func (t *TrustList) AddTrustedDER(der []byte) error {
	cert, err := parseCertDER(der)
	if err != nil {
		return err
	}
	t.AddTrusted(cert)
	return nil
}

// AddTrusted adds a trusted certificate.
func (t *TrustList) AddTrusted(cert *x509.Certificate) {
	t.mu.Lock()
	t.trusted = append(t.trusted, cert)
	t.mu.Unlock()
}

// AddIntermediateDER adds an untrusted intermediate that may be used
// for chain building (it confers no trust by itself).
func (t *TrustList) AddIntermediateDER(der []byte) error {
	cert, err := parseCertDER(der)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.intermediates = append(t.intermediates, cert)
	t.mu.Unlock()
	return nil
}

// AddRejectedDER denylists a certificate by thumbprint. Rejected
// certificates fail validation even if also trusted or chaining to
// a trusted root.
func (t *TrustList) AddRejectedDER(der []byte) {
	t.mu.Lock()
	t.rejected[hex.EncodeToString(CertificateThumbprint(der))] = true
	t.mu.Unlock()
}

// IsTrusted reports whether der is byte-identical to a trusted
// certificate (no chain building, no validity check).
func (t *TrustList) IsTrusted(der []byte) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, c := range t.trusted {
		if bytes.Equal(c.Raw, der) {
			return true
		}
	}
	return false
}

func (t *TrustList) now() time.Time {
	if t.opts.Now != nil {
		return t.opts.Now()
	}
	return time.Now()
}

func (t *TrustList) checkValidity(cert *x509.Certificate, issuer bool) error {
	if t.opts.AllowExpired {
		return nil
	}
	now := t.now()
	status := uint32(StatusBadCertificateTimeInvalid)
	if issuer {
		status = StatusBadCertificateIssuerTimeInvalid
	}
	if now.Before(cert.NotBefore) {
		return certErr(status, "certificate %q not yet valid (notBefore %s)", cert.Subject, cert.NotBefore.Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return certErr(status, "certificate %q expired (notAfter %s)", cert.Subject, cert.NotAfter.Format(time.RFC3339))
	}
	return nil
}

func (t *TrustList) checkLeafExtras(cert *x509.Certificate) error {
	if t.opts.DNSName != "" {
		if err := cert.VerifyHostname(t.opts.DNSName); err != nil {
			return certErr(StatusBadCertificateHostNameInvalid, "%v", err)
		}
	}
	if t.opts.ApplicationURI != "" {
		found := false
		for _, u := range cert.URIs {
			if u.String() == t.opts.ApplicationURI {
				found = true
				break
			}
		}
		if !found {
			return certErr(StatusBadCertificateURIInvalid, "application URI %q not in certificate SANs", t.opts.ApplicationURI)
		}
	}
	if len(t.opts.KeyUsages) > 0 && len(cert.ExtKeyUsage) > 0 {
		ok := false
		for _, want := range t.opts.KeyUsages {
			for _, have := range cert.ExtKeyUsage {
				if have == want || have == x509.ExtKeyUsageAny {
					ok = true
				}
			}
		}
		if !ok {
			return certErr(StatusBadCertificateUseNotAllowed, "certificate extended key usage %v does not include %v", cert.ExtKeyUsage, t.opts.KeyUsages)
		}
	}
	return nil
}

// ValidateDER parses and validates a peer certificate, optionally
// with DER intermediates the peer presented. It returns the parsed
// leaf on success; on failure the error is a *CertValidationError.
func (t *TrustList) ValidateDER(der []byte, intermediatesDER [][]byte) (*x509.Certificate, error) {
	leaf, err := parseCertDER(der)
	if err != nil {
		return nil, err
	}
	var inters []*x509.Certificate
	for _, ider := range intermediatesDER {
		ic, err := parseCertDER(ider)
		if err != nil {
			return nil, err
		}
		inters = append(inters, ic)
	}
	if err := t.Validate(leaf, inters); err != nil {
		return nil, err
	}
	return leaf, nil
}

// Validate checks leaf against the trust list. intermediates are
// additional untrusted chain certificates presented by the peer.
func (t *TrustList) Validate(leaf *x509.Certificate, intermediates []*x509.Certificate) error {
	if leaf == nil {
		return certErr(StatusBadCertificateInvalid, "nil certificate")
	}
	t.mu.RLock()
	trusted := append([]*x509.Certificate(nil), t.trusted...)
	storedInters := append([]*x509.Certificate(nil), t.intermediates...)
	rejected := t.rejected[hex.EncodeToString(CertificateThumbprint(leaf.Raw))]
	t.mu.RUnlock()

	if rejected {
		return certErr(StatusBadCertificateRevoked, "certificate %q is on the rejected list", leaf.Subject)
	}
	if err := t.checkValidity(leaf, false); err != nil {
		return err
	}
	if err := t.checkLeafExtras(leaf); err != nil {
		return err
	}

	// Exact-trusted fast path: OPC UA trust lists commonly contain
	// the peer's self-signed application certificate itself.
	for _, c := range trusted {
		if bytes.Equal(c.Raw, leaf.Raw) {
			if t.opts.RejectExactTrustedNonCA && !leaf.IsCA {
				break
			}
			return nil
		}
	}
	if len(trusted) == 0 {
		return certErr(StatusBadCertificateUntrusted, "trust list is empty")
	}

	roots := x509.NewCertPool()
	for _, c := range trusted {
		roots.AddCert(c)
	}
	inters := x509.NewCertPool()
	for _, c := range storedInters {
		inters.AddCert(c)
	}
	for _, c := range intermediates {
		inters.AddCert(c)
	}
	usages := t.opts.KeyUsages
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	verifyTime := t.now()
	if t.opts.AllowExpired {
		// Clamp the verify time into the leaf's window so expiry
		// of the leaf itself does not fail chain building, while
		// staying as close to now as possible for issuers.
		if verifyTime.Before(leaf.NotBefore) {
			verifyTime = leaf.NotBefore
		}
		if verifyTime.After(leaf.NotAfter) {
			verifyTime = leaf.NotAfter
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   verifyTime,
		KeyUsages:     usages,
	})
	if err != nil {
		// Distinguish an expired issuer from a merely untrusted
		// chain when Go reports it.
		if strings.Contains(err.Error(), "expired") || strings.Contains(err.Error(), "not yet valid") {
			return certErr(StatusBadCertificateIssuerTimeInvalid, "%v", err)
		}
		return certErr(StatusBadCertificateUntrusted, "%v", err)
	}
	// Go has checked issuer validity at verifyTime; when AllowExpired
	// shifted verifyTime, issuer expiry is intentionally tolerated.
	_ = chains
	return nil
}

// ValidateApplicationCertificate is a convenience for callers without
// a TrustList object: validate der against trusted DER roots with
// default options.
func ValidateApplicationCertificate(der []byte, trustedDER [][]byte) (*x509.Certificate, error) {
	tl := NewTrustList(TrustListOptions{})
	for _, td := range trustedDER {
		if err := tl.AddTrustedDER(td); err != nil {
			return nil, err
		}
	}
	return tl.ValidateDER(der, nil)
}
