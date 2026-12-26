package dtls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"time"
)

// OCSP stapling (RFC 6066 status_request in DTLS 1.2; the same
// CertificateStatus structure inside the leaf CertificateEntry
// extension in DTLS 1.3) and OCSP response parsing/validation
// (RFC 6960). The standard library has no OCSP package (it lives in
// golang.org/x/crypto/ocsp) and this package is zero-dependency, so
// the ASN.1 is decoded here with encoding/asn1.

// OCSPStatusInfo is a parsed (and, when leaf/issuer were supplied,
// signature- and CertID-validated) stapled OCSP response.
type OCSPStatusInfo struct {
	// Status is "good", "revoked" or "unknown" (RFC 6960 CertStatus).
	Status string
	// SerialNumber is the certificate serial the response is about.
	SerialNumber *big.Int
	// ProducedAt is when the responder produced the response.
	ProducedAt time.Time
	// ThisUpdate / NextUpdate bound the status validity window.
	// NextUpdate is zero when the responder omitted it.
	ThisUpdate time.Time
	NextUpdate time.Time
	// RevokedAt and RevocationReason are set when Status is
	// "revoked"; RevocationReason is -1 when not provided.
	RevokedAt        time.Time
	RevocationReason int
	// ResponderName is the responderID name, when the responder
	// identified itself by name rather than by key hash.
	ResponderName string
}

var (
	oidOCSPBasicResponse = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidHashSHA1          = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidHashSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidHashSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidHashSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidExtKeyUsageOCSP   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
)

type ocspCertID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type ocspSingleResponse struct {
	CertID     ocspCertID
	Status     asn1.RawValue
	ThisUpdate time.Time
	NextUpdate time.Time `asn1:"explicit,tag:0,optional"`
}

type ocspResponseData struct {
	Raw         asn1.RawContent
	Version     int `asn1:"explicit,tag:0,optional,default:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time
	Responses   []ocspSingleResponse
	Extensions  asn1.RawValue `asn1:"explicit,tag:1,optional"`
}

type ocspBasicResponse struct {
	TBSResponseData    ocspResponseData
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type ocspResponse struct {
	Status        asn1.Enumerated
	ResponseBytes struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	} `asn1:"explicit,tag:0,optional"`
}

// hashForOID maps a digest OID to its constructor and crypto.Hash.
func hashForOID(oid asn1.ObjectIdentifier) (func() hash.Hash, crypto.Hash, bool) {
	switch {
	case oid.Equal(oidHashSHA1):
		return sha1.New, crypto.SHA1, true
	case oid.Equal(oidHashSHA256):
		return sha256.New, crypto.SHA256, true
	case oid.Equal(oidHashSHA384):
		return sha512.New384, crypto.SHA384, true
	case oid.Equal(oidHashSHA512):
		return sha512.New, crypto.SHA512, true
	}
	return nil, 0, false
}

// signatureHashForOID maps a signature-algorithm OID to the digest
// it uses and the signature family ("rsa", "rsa-pss", "ecdsa",
// "ed25519").
func signatureHashForOID(oid asn1.ObjectIdentifier) (crypto.Hash, string, bool) {
	switch {
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}): // sha256WithRSAEncryption
		return crypto.SHA256, "rsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}):
		return crypto.SHA384, "rsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}):
		return crypto.SHA512, "rsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}): // sha1WithRSAEncryption
		return crypto.SHA1, "rsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}): // RSASSA-PSS (hash from params, default SHA-1; refined by caller)
		return crypto.SHA256, "rsa-pss", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}): // ecdsa-with-SHA256
		return crypto.SHA256, "ecdsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}):
		return crypto.SHA384, "ecdsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}):
		return crypto.SHA512, "ecdsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}): // ecdsa-with-SHA1
		return crypto.SHA1, "ecdsa", true
	case oid.Equal(asn1.ObjectIdentifier{1, 3, 101, 112}): // Ed25519
		return crypto.Hash(0), "ed25519", true
	}
	return 0, "", false
}

// issuerKeyHashInput returns the bytes hashed for issuerKeyHash:
// the subjectPublicKey BIT STRING contents without tag, length or
// the unused-bits byte (RFC 6960 §4.1.1).
func issuerKeyHashInput(issuer *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, err
	}
	return spki.SubjectPublicKey.RightAlign(), nil
}

// ParseOCSPResponse parses a DER OCSPResponse (RFC 6960) holding a
// single BasicOCSPResponse. When leaf and issuer are non-nil it
// also validates: response status successful, exactly the
// SingleResponse for leaf (serial number and issuer name/key
// hashes), the signature (by issuer directly, or by an embedded
// responder certificate issued by issuer with the OCSP-signing
// EKU), and the thisUpdate/nextUpdate window against the current
// time (5 minutes of clock skew allowed). A revoked or unknown
// status is returned in the info together with a non-nil error, so
// callers can inspect why validation failed. With nil leaf/issuer
// only the structure is parsed and the first SingleResponse is
// reported, without signature or validity checks.
func ParseOCSPResponse(der []byte, leaf, issuer *x509.Certificate) (*OCSPStatusInfo, error) {
	var resp ocspResponse
	rest, err := asn1.Unmarshal(der, &resp)
	if err != nil {
		return nil, fmt.Errorf("dtls: malformed OCSP response: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("dtls: trailing data after OCSP response")
	}
	if resp.Status != 0 {
		return nil, fmt.Errorf("dtls: OCSP response status %d (not successful)", int(resp.Status))
	}
	if !resp.ResponseBytes.ResponseType.Equal(oidOCSPBasicResponse) {
		return nil, fmt.Errorf("dtls: OCSP response type %v, want id-pkix-ocsp-basic", resp.ResponseBytes.ResponseType)
	}
	var basic ocspBasicResponse
	if _, err := asn1.Unmarshal(resp.ResponseBytes.Response, &basic); err != nil {
		return nil, fmt.Errorf("dtls: malformed BasicOCSPResponse: %w", err)
	}
	if len(basic.TBSResponseData.Responses) == 0 {
		return nil, errors.New("dtls: OCSP response contains no SingleResponse")
	}

	// Pick the SingleResponse for our leaf when validating.
	single := basic.TBSResponseData.Responses[0]
	if leaf != nil {
		found := false
		for _, sr := range basic.TBSResponseData.Responses {
			if sr.CertID.SerialNumber != nil && sr.CertID.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				single, found = sr, true
				break
			}
		}
		if !found {
			return nil, errors.New("dtls: OCSP response has no status for the peer certificate serial")
		}
	}

	info := &OCSPStatusInfo{
		SerialNumber:     single.CertID.SerialNumber,
		ProducedAt:       basic.TBSResponseData.ProducedAt,
		ThisUpdate:       single.ThisUpdate,
		NextUpdate:       single.NextUpdate,
		RevocationReason: -1,
	}
	// responderID: [1] Name or [2] key hash.
	if basic.TBSResponseData.ResponderID.Class == 2 && basic.TBSResponseData.ResponderID.Tag == 1 {
		// [1] IMPLICIT Name: Bytes holds the RDNSequence content.
		var name pkix.RDNSequence
		der, err := asn1.Marshal(asn1.RawValue{Class: 0, Tag: 16, IsCompound: true,
			Bytes: basic.TBSResponseData.ResponderID.Bytes})
		if err == nil {
			if _, err := asn1.Unmarshal(der, &name); err == nil {
				info.ResponderName = name.String()
			}
		}
	}
	// CertStatus: good [0] IMPLICIT NULL, revoked [1] IMPLICIT
	// RevokedInfo, unknown [2] IMPLICIT UnknownInfo.
	switch {
	case single.Status.Class == 2 && single.Status.Tag == 0:
		info.Status = "good"
	case single.Status.Class == 2 && single.Status.Tag == 1:
		info.Status = "revoked"
		var revoked struct {
			RevocationTime time.Time
			Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
		}
		// [1] IMPLICIT RevokedInfo: Bytes holds the SEQUENCE content.
		der, merr := asn1.Marshal(asn1.RawValue{Class: 0, Tag: 16, IsCompound: true, Bytes: single.Status.Bytes})
		if merr == nil {
			if _, err := asn1.Unmarshal(der, &revoked); err == nil {
				info.RevokedAt = revoked.RevocationTime
				if revoked.Reason != 0 {
					info.RevocationReason = int(revoked.Reason)
				}
			}
		}
	case single.Status.Class == 2 && single.Status.Tag == 2:
		info.Status = "unknown"
	default:
		return nil, fmt.Errorf("dtls: unknown OCSP CertStatus tag %d", single.Status.Tag)
	}

	if leaf == nil || issuer == nil {
		return info, nil
	}

	// CertID issuer hashes.
	newHash, _, ok := hashForOID(single.CertID.HashAlgorithm.Algorithm)
	if !ok {
		return info, fmt.Errorf("dtls: unsupported OCSP CertID hash %v", single.CertID.HashAlgorithm.Algorithm)
	}
	h := newHash()
	h.Write(issuer.RawSubject)
	if !bytes.Equal(h.Sum(nil), single.CertID.IssuerNameHash) {
		return info, errors.New("dtls: OCSP issuerNameHash does not match the certificate issuer")
	}
	keyBytes, err := issuerKeyHashInput(issuer)
	if err != nil {
		return info, fmt.Errorf("dtls: cannot hash issuer key: %w", err)
	}
	h = newHash()
	h.Write(keyBytes)
	if !bytes.Equal(h.Sum(nil), single.CertID.IssuerKeyHash) {
		return info, errors.New("dtls: OCSP issuerKeyHash does not match the certificate issuer")
	}

	// Signature: by the issuer, or by an embedded responder cert
	// that the issuer signed and that carries OCSP-signing EKU.
	signerCert := issuer
	if len(basic.Certificates) > 0 {
		embedded, err := x509.ParseCertificate(basic.Certificates[0].FullBytes)
		if err != nil {
			return info, fmt.Errorf("dtls: unparsable OCSP responder certificate: %w", err)
		}
		if !bytes.Equal(embedded.Raw, issuer.Raw) {
			if err := embedded.CheckSignatureFrom(issuer); err != nil {
				return info, fmt.Errorf("dtls: OCSP responder certificate not issued by the certificate issuer: %w", err)
			}
			hasOCSP := false
			for _, eku := range embedded.ExtKeyUsage {
				if eku == x509.ExtKeyUsageOCSPSigning {
					hasOCSP = true
				}
			}
			if !hasOCSP {
				return info, errors.New("dtls: OCSP responder certificate lacks OCSP-signing EKU")
			}
			signerCert = embedded
		}
	}
	if err := verifyOCSPSignature(signerCert, basic); err != nil {
		return info, err
	}

	// Validity window.
	now := time.Now()
	if single.ThisUpdate.After(now.Add(5 * time.Minute)) {
		return info, errors.New("dtls: OCSP thisUpdate is in the future")
	}
	if !single.NextUpdate.IsZero() && single.NextUpdate.Before(now.Add(-5*time.Minute)) {
		return info, errors.New("dtls: OCSP response is expired (nextUpdate passed)")
	}
	switch info.Status {
	case "good":
		return info, nil
	case "revoked":
		return info, fmt.Errorf("dtls: peer certificate is revoked (OCSP, at %s)", info.RevokedAt.Format(time.RFC3339))
	default:
		return info, errors.New("dtls: OCSP responder does not know the peer certificate")
	}
}

func verifyOCSPSignature(signer *x509.Certificate, basic ocspBasicResponse) error {
	hashID, family, ok := signatureHashForOID(basic.SignatureAlgorithm.Algorithm)
	if !ok {
		return fmt.Errorf("dtls: unsupported OCSP signature algorithm %v", basic.SignatureAlgorithm.Algorithm)
	}
	tbs := basic.TBSResponseData.Raw
	sig := basic.Signature.RightAlign()
	if family == "ed25519" {
		pub, ok := signer.PublicKey.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, tbs, sig) {
			return errors.New("dtls: OCSP signature verification failed")
		}
		return nil
	}
	if !hashID.Available() {
		return fmt.Errorf("dtls: OCSP signature hash %v unavailable", hashID)
	}
	h := hashID.New()
	h.Write(tbs)
	digest := h.Sum(nil)
	switch pub := signer.PublicKey.(type) {
	case *rsa.PublicKey:
		if family == "rsa-pss" {
			// PSS parameters carry the hash; SHA-256 is the
			// overwhelmingly common choice and the one we
			// assumed above. Salt length is auto-detected.
			if err := rsa.VerifyPSS(pub, hashID, digest, sig,
				&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hashID}); err != nil {
				return errors.New("dtls: OCSP signature verification failed")
			}
			return nil
		}
		if err := rsa.VerifyPKCS1v15(pub, hashID, digest, sig); err != nil {
			return errors.New("dtls: OCSP signature verification failed")
		}
		return nil
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("dtls: OCSP signature verification failed")
		}
		return nil
	}
	return fmt.Errorf("dtls: unsupported OCSP signer key %T", signer.PublicKey)
}

// buildCertificateStatus builds a CertificateStatus body (RFC 6066
// §8): status_type ocsp(1) + vec24 OCSPResponse.
func buildCertificateStatus(ocspDER []byte) []byte {
	out := make([]byte, 1+3+len(ocspDER))
	out[0] = 1
	putUint24(out[1:4], len(ocspDER))
	copy(out[4:], ocspDER)
	return out
}

// parseCertificateStatus extracts the OCSPResponse DER from a
// CertificateStatus body.
func parseCertificateStatus(body []byte) ([]byte, error) {
	if len(body) < 4 {
		return nil, errors.New("dtls: short CertificateStatus")
	}
	if body[0] != 1 {
		return nil, fmt.Errorf("dtls: CertificateStatus type %d, want ocsp(1)", body[0])
	}
	l := uint24(body[1:4])
	if len(body) < 4+l {
		return nil, errors.New("dtls: truncated CertificateStatus")
	}
	return append([]byte(nil), body[4:4+l]...), nil
}

// validateStapledOCSP parses and validates a stapled response
// against the peer chain (leaf + issuer when present; a self-signed
// leaf is its own issuer) and records it on the connection.
func (c *Conn) validateStapledOCSP(der []byte, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("dtls: OCSP staple without a certificate")
	}
	issuer := certs[0]
	if len(certs) > 1 {
		issuer = certs[1]
	}
	info, err := ParseOCSPResponse(der, certs[0], issuer)
	c.ocspResponse = append([]byte(nil), der...)
	c.ocspInfo = info
	if err != nil {
		return err
	}
	return nil
}

// ocspStapleFor returns the staple the server should send: the
// configured Config.OCSPStaple, else the selected certificate's
// tls.Certificate.OCSPStaple.
func (cfg *Config) ocspStapleFor() []byte {
	if len(cfg.OCSPStaple) > 0 {
		return cfg.OCSPStaple
	}
	for i := range cfg.Certificates {
		if len(cfg.Certificates[i].OCSPStaple) > 0 {
			return cfg.Certificates[i].OCSPStaple
		}
	}
	return nil
}
