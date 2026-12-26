package matter

// Certificate chain and device-attestation validation subset
// (Matter Core Spec §6.5 certificates, §11.18 attestation):
//
//   - Operational chain: NOC <- ICAC <- trusted root (RCAC), and
//     attestation chain: DAC <- PAI <- PAA root. Validation checks
//     issuer/subject DN chaining, ECDSA-P256-SHA256 signatures over
//     the certificate TLV without its signature field, validity
//     windows (Matter epoch seconds), and CA basic constraints on
//     issuers when extensions are present.
//   - Attestation: the device signs
//     attestation_elements || attestation_challenge with its DAC
//     key; the commissioner verifies against the DAC public key
//     after validating the DAC/PAI chain to a trusted PAA.
//
// Honest limits: no CD (certification declaration) CMS/PKCS#7
// validation, no X.509 DER conversion of DAC/PAI (certificates are
// the Matter TLV form from credentials.go), no revocation, vendor/
// product id extraction from the DAC is by DN attributes only when
// present, and key-usage extension bits are not enforced.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// MatterEpochUnix is the Matter epoch (2000-01-01T00:00:00Z) as a
// Unix timestamp; certificate times are seconds since then.
const MatterEpochUnix = 946684800

// MatterEpochSeconds converts a time to Matter epoch seconds.
func MatterEpochSeconds(t time.Time) uint64 {
	if t.Unix() <= MatterEpochUnix {
		return 0
	}
	return uint64(t.Unix() - MatterEpochUnix)
}

// CertValidationOptions configures chain validation.
type CertValidationOptions struct {
	// NowMatterEpoch is the validation time in Matter epoch
	// seconds; 0 means the current time.
	NowMatterEpoch uint64
	// AllowExpired skips validity-window checks (commissioning
	// devices may lack a clock; leave off when a clock exists).
	AllowExpired bool
	// RequireCAExtensions requires issuers to carry basic
	// constraints with IsCA=true. Without it, issuers whose
	// extensions say IsCA=false are still rejected, but issuers
	// with no extensions at all are accepted.
	RequireCAExtensions bool
}

func (o CertValidationOptions) now() uint64 {
	if o.NowMatterEpoch != 0 {
		return o.NowMatterEpoch
	}
	return MatterEpochSeconds(time.Now())
}

// certificateTBS returns the to-be-signed bytes: the certificate
// TLV without the signature field.
func certificateTBS(c *OperationalCertificate) ([]byte, error) {
	clone := *c
	clone.Signature = nil
	return EncodeOperationalCertificate(&clone)
}

// SignCertificate signs cert with the issuer's operational private
// key (32-byte P-256 scalar), filling cert.Signature.
func SignCertificate(cert *OperationalCertificate, issuerPriv []byte, randSrc io.Reader) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", kernel.ErrMalformed)
	}
	tbs, err := certificateTBS(cert)
	if err != nil {
		return err
	}
	sig, err := signTBS(issuerPriv, tbs, randSrc)
	if err != nil {
		return err
	}
	cert.Signature = sig
	return nil
}

// VerifyCertificateSignature checks cert's signature against the
// issuer public key (65-byte uncompressed P-256 point).
func VerifyCertificateSignature(cert *OperationalCertificate, issuerPub []byte) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", kernel.ErrMalformed)
	}
	if len(cert.Signature) != 64 {
		return fmt.Errorf("%w: certificate signature %d bytes, want 64", kernel.ErrMalformed, len(cert.Signature))
	}
	x, y, err := decodePoint(issuerPub)
	if err != nil {
		return err
	}
	tbs, err := certificateTBS(cert)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(tbs)
	r := new(big.Int).SetBytes(cert.Signature[:32])
	s := new(big.Int).SetBytes(cert.Signature[32:])
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: p256, X: x, Y: y}, digest[:], r, s) {
		return fmt.Errorf("%w: certificate signature verification failed for subject %v", kernel.ErrMalformed, cert.Subject)
	}
	return nil
}

func dnEqual(a, b []DNAttribute) bool {
	ea, err1 := EncodeTLV(dnToTLV(1, a))
	eb, err2 := EncodeTLV(dnToTLV(1, b))
	return err1 == nil && err2 == nil && bytes.Equal(ea, eb)
}

func checkCertValidity(c *OperationalCertificate, opts CertValidationOptions) error {
	if opts.AllowExpired {
		return nil
	}
	now := opts.now()
	if c.NotBefore != 0 && now < c.NotBefore {
		return fmt.Errorf("%w: certificate not yet valid (notBefore %d, now %d)", kernel.ErrMalformed, c.NotBefore, now)
	}
	// NotAfter 0 is treated as "no expiry" in this subset.
	if c.NotAfter != 0 && now > c.NotAfter {
		return fmt.Errorf("%w: certificate expired (notAfter %d, now %d)", kernel.ErrMalformed, c.NotAfter, now)
	}
	return nil
}

func checkIssuerCA(c *OperationalCertificate, opts CertValidationOptions) error {
	if c.Extensions == nil || !c.Extensions.HasBasicConstraints {
		if opts.RequireCAExtensions {
			return fmt.Errorf("%w: issuer certificate lacks basic constraints", kernel.ErrMalformed)
		}
		return nil
	}
	if !c.Extensions.IsCA {
		return fmt.Errorf("%w: issuer certificate is not a CA", kernel.ErrMalformed)
	}
	return nil
}

// ValidateCertificateChain validates chain (leaf first, then
// intermediates in order) up to the trusted root. The root itself
// must be self-consistent (issuer == subject) when it carries a
// signature; trust in the root is the caller's decision.
func ValidateCertificateChain(chain []*OperationalCertificate, root *OperationalCertificate, opts CertValidationOptions) error {
	if len(chain) == 0 {
		return fmt.Errorf("%w: empty certificate chain", kernel.ErrMalformed)
	}
	if root == nil {
		return fmt.Errorf("%w: nil trusted root", kernel.ErrMalformed)
	}
	full := append(append([]*OperationalCertificate(nil), chain...), root)
	for i, cert := range full {
		if cert == nil {
			return fmt.Errorf("%w: nil certificate at chain position %d", kernel.ErrMalformed, i)
		}
		if err := checkCertValidity(cert, opts); err != nil {
			return err
		}
		if len(cert.PublicKey) != 65 {
			return fmt.Errorf("%w: certificate public key %d bytes, want 65", kernel.ErrMalformed, len(cert.PublicKey))
		}
	}
	for i := 0; i+1 < len(full); i++ {
		cert, issuer := full[i], full[i+1]
		if !dnEqual(cert.Issuer, issuer.Subject) {
			return fmt.Errorf("%w: certificate %d issuer DN does not match parent subject DN", kernel.ErrMalformed, i)
		}
		if err := checkIssuerCA(issuer, opts); err != nil {
			return err
		}
		if issuer.Extensions != nil && issuer.Extensions.PathLen != nil {
			// PathLen counts CA certificates below this issuer.
			if uint64(i) > *issuer.Extensions.PathLen && i > 0 {
				return fmt.Errorf("%w: path length constraint exceeded at chain position %d", kernel.ErrMalformed, i)
			}
		}
		if err := VerifyCertificateSignature(cert, issuer.PublicKey); err != nil {
			return err
		}
	}
	// Root self-signature, when present, must verify.
	if len(root.Signature) == 64 {
		if !dnEqual(root.Issuer, root.Subject) {
			return fmt.Errorf("%w: trusted root issuer DN != subject DN", kernel.ErrMalformed)
		}
		if err := VerifyCertificateSignature(root, root.PublicKey); err != nil {
			return err
		}
	}
	return nil
}

// ValidateOperationalChain validates a NOC (and optional ICAC)
// against a trusted fabric root, and checks the NOC carries node
// and fabric ids.
func ValidateOperationalChain(noc, icac, root *OperationalCertificate, opts CertValidationOptions) error {
	chain := []*OperationalCertificate{noc}
	if icac != nil {
		chain = append(chain, icac)
	}
	if err := ValidateCertificateChain(chain, root, opts); err != nil {
		return err
	}
	if noc.NodeID() == 0 || noc.FabricID() == 0 {
		return fmt.Errorf("%w: NOC missing node-id/fabric-id subject attributes", kernel.ErrMalformed)
	}
	return nil
}

// ValidateAttestationChain validates DAC <- PAI <- PAA root. The
// DAC must not be a CA; the PAI must be one (when extensions are
// present).
func ValidateAttestationChain(dac, pai, paaRoot *OperationalCertificate, opts CertValidationOptions) error {
	if dac == nil || pai == nil {
		return fmt.Errorf("%w: attestation chain needs DAC and PAI", kernel.ErrMalformed)
	}
	if dac.Extensions != nil && dac.Extensions.HasBasicConstraints && dac.Extensions.IsCA {
		return fmt.Errorf("%w: DAC must not be a CA certificate", kernel.ErrMalformed)
	}
	return ValidateCertificateChain([]*OperationalCertificate{dac, pai}, paaRoot, opts)
}

// --- attestation elements / challenge signing ------------------------

// AttestationElements is the signed attestation payload subset:
// {1: attestation_nonce (32), 2: timestamp (Matter epoch seconds)}.
// The full spec structure also carries the certification
// declaration and firmware information, carried opaquely here in
// Extra when present.
type AttestationElements struct {
	Nonce     []byte // 32
	Timestamp uint64
	Extra     []TLV
}

// EncodeAttestationElements encodes the elements TLV.
func EncodeAttestationElements(e AttestationElements) ([]byte, error) {
	if len(e.Nonce) != 32 {
		return nil, fmt.Errorf("%w: attestation nonce %d bytes, want 32", kernel.ErrMalformed, len(e.Nonce))
	}
	children := []TLV{TLVBytes(1, e.Nonce), TLVUint(2, e.Timestamp)}
	children = append(children, e.Extra...)
	return EncodeTLV(TLVStruct(-1, children...))
}

// DecodeAttestationElements parses the elements TLV.
func DecodeAttestationElements(b []byte) (AttestationElements, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return AttestationElements{}, err
	}
	var e AttestationElements
	nonce, err := reqBytes(t, 1, 32)
	if err != nil {
		return e, err
	}
	e.Nonce = nonce
	if c, ok := t.Child(2); ok {
		e.Timestamp = c.Uint
	}
	for _, child := range t.Children {
		if child.ContextTag != 1 && child.ContextTag != 2 {
			e.Extra = append(e.Extra, child)
		}
	}
	return e, nil
}

// SignAttestation signs attestationElements || attestationChallenge
// with the DAC private key (the OperationalCredentials
// attestation_signature construction).
func SignAttestation(dacPriv, attestationElements, attestationChallenge []byte, randSrc io.Reader) ([]byte, error) {
	if len(attestationChallenge) != 16 {
		return nil, fmt.Errorf("%w: attestation challenge %d bytes, want 16", kernel.ErrMalformed, len(attestationChallenge))
	}
	msg := append(append([]byte(nil), attestationElements...), attestationChallenge...)
	return signTBS(dacPriv, msg, randSrc)
}

// VerifyAttestation verifies an attestation signature against the
// DAC certificate's public key.
func VerifyAttestation(dac *OperationalCertificate, attestationElements, attestationChallenge, signature []byte) error {
	if dac == nil {
		return fmt.Errorf("%w: nil DAC", kernel.ErrMalformed)
	}
	if len(attestationChallenge) != 16 {
		return fmt.Errorf("%w: attestation challenge %d bytes, want 16", kernel.ErrMalformed, len(attestationChallenge))
	}
	if len(signature) != 64 {
		return fmt.Errorf("%w: attestation signature %d bytes, want 64", kernel.ErrMalformed, len(signature))
	}
	x, y, err := decodePoint(dac.PublicKey)
	if err != nil {
		return err
	}
	msg := append(append([]byte(nil), attestationElements...), attestationChallenge...)
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: p256, X: x, Y: y}, digest[:], r, s) {
		return fmt.Errorf("%w: attestation signature verification failed", kernel.ErrMalformed)
	}
	return nil
}

// --- OperationalCredentials attestation command codecs ---------------

// Certificate chain types for CertificateChainRequest.
const (
	CertChainDAC = 1
	CertChainPAI = 2
)

// AttestationRequest is the AttestationRequest command fields.
type AttestationRequest struct{ Nonce []byte } // 32

// EncodeAttestationRequest / DecodeAttestationRequest codec it.
func EncodeAttestationRequest(r AttestationRequest) ([]byte, error) {
	if len(r.Nonce) != 32 {
		return nil, fmt.Errorf("%w: attestation request nonce %d bytes, want 32", kernel.ErrMalformed, len(r.Nonce))
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(0, r.Nonce)))
}

func DecodeAttestationRequest(b []byte) (AttestationRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return AttestationRequest{}, err
	}
	nonce, err := reqBytes(t, 0, 32)
	return AttestationRequest{Nonce: nonce}, err
}

// AttestationResponse is the AttestationResponse command fields.
type AttestationResponse struct {
	AttestationElements  []byte
	AttestationSignature []byte
}

// EncodeAttestationResponse / DecodeAttestationResponse codec it.
func EncodeAttestationResponse(r AttestationResponse) ([]byte, error) {
	if len(r.AttestationElements) == 0 || len(r.AttestationSignature) != 64 {
		return nil, fmt.Errorf("%w: attestation response needs elements and 64-byte signature", kernel.ErrMalformed)
	}
	return EncodeTLV(TLVStruct(-1,
		TLVBytes(0, r.AttestationElements),
		TLVBytes(1, r.AttestationSignature),
	))
}

func DecodeAttestationResponse(b []byte) (AttestationResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return AttestationResponse{}, err
	}
	var r AttestationResponse
	if c, ok := t.Child(0); ok {
		r.AttestationElements = c.Bytes
	}
	if c, ok := t.Child(1); ok {
		r.AttestationSignature = c.Bytes
	}
	if len(r.AttestationElements) == 0 || len(r.AttestationSignature) != 64 {
		return r, fmt.Errorf("%w: attestation response missing elements/signature", kernel.ErrMalformed)
	}
	return r, nil
}

// CertificateChainRequest / Response command fields.
type CertificateChainRequest struct{ CertificateType byte }
type CertificateChainResponse struct{ Certificate []byte }

// EncodeCertificateChainRequest / Decode... codec them.
func EncodeCertificateChainRequest(r CertificateChainRequest) ([]byte, error) {
	return EncodeTLV(TLVStruct(-1, TLVUint(0, uint64(r.CertificateType))))
}

func DecodeCertificateChainRequest(b []byte) (CertificateChainRequest, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return CertificateChainRequest{}, err
	}
	v, err := reqUint(t, 0)
	return CertificateChainRequest{CertificateType: byte(v)}, err
}

func EncodeCertificateChainResponse(r CertificateChainResponse) ([]byte, error) {
	if len(r.Certificate) == 0 {
		return nil, fmt.Errorf("%w: certificate chain response empty", kernel.ErrMalformed)
	}
	return EncodeTLV(TLVStruct(-1, TLVBytes(0, r.Certificate)))
}

func DecodeCertificateChainResponse(b []byte) (CertificateChainResponse, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return CertificateChainResponse{}, err
	}
	cert, err := reqBytes(t, 0, -1)
	return CertificateChainResponse{Certificate: cert}, err
}

// MakeCertificate builds and signs a Matter certificate. It is the
// issuer-side helper commissioning and tests use for roots, ICACs,
// NOCs, PAIs and DACs.
func MakeCertificate(subject, issuer []DNAttribute, subjectPub []byte, serial []byte,
	notBefore, notAfter uint64, extensions *CertExtensions, issuerPriv []byte, randSrc io.Reader) (*OperationalCertificate, error) {
	cert := &OperationalCertificate{
		SerialNumber:       serial,
		SignatureAlgorithm: SigAlgECDSASHA256,
		Issuer:             issuer,
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		Subject:            subject,
		PublicKeyAlgorithm: PubKeyAlgEC,
		CurveID:            CurveIDP256,
		PublicKey:          subjectPub,
		Extensions:         extensions,
	}
	if err := SignCertificate(cert, issuerPriv, randSrc); err != nil {
		return nil, err
	}
	return cert, nil
}

// CAExtensions returns basic-constraints extensions for a CA cert.
func CAExtensions(pathLen *uint64) *CertExtensions {
	return &CertExtensions{HasBasicConstraints: true, IsCA: true, PathLen: pathLen}
}

// LeafExtensions returns basic-constraints extensions for a leaf.
func LeafExtensions() *CertExtensions {
	return &CertExtensions{HasBasicConstraints: true, IsCA: false}
}
