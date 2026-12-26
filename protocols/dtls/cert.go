package dtls

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net"
	"strings"
)

// Certificate-mode ECDHE support: chain encode/parse/verify,
// ServerKeyExchange signing/verification, CertificateRequest /
// CertificateVerify, and ECDH group handling.

// leafOf returns the parsed leaf of a tls.Certificate.
func leafOf(cert *tls.Certificate) (*x509.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("dtls: certificate has no chain")
	}
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	return x509.ParseCertificate(cert.Certificate[0])
}

// certKeyKind reports "ecdsa", "rsa", "ed25519" or "" for a leaf.
func certKeyKind(leaf *x509.Certificate) string {
	switch leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa"
	case *rsa.PublicKey:
		return "rsa"
	case ed25519.PublicKey:
		return "ed25519"
	}
	return ""
}

// serverCertFor picks a certificate usable for suite, honouring
// GetCertificate (SNI) first. It returns nil when none fits.
func (cfg *Config) serverCertFor(serverName string, suite uint16) (*tls.Certificate, error) {
	want := certKindForSuite(suite)
	var candidates []*tls.Certificate
	if cfg.GetCertificate != nil {
		cert, err := cfg.GetCertificate(serverName)
		if err != nil {
			return nil, err
		}
		if cert != nil {
			candidates = append(candidates, cert)
		}
	}
	for i := range cfg.Certificates {
		candidates = append(candidates, &cfg.Certificates[i])
	}
	for _, cert := range candidates {
		leaf, err := leafOf(cert)
		if err != nil {
			continue
		}
		if certKeyKind(leaf) != want {
			continue
		}
		if _, ok := cert.PrivateKey.(crypto.Signer); !ok {
			continue
		}
		return cert, nil
	}
	return nil, nil
}

// hasServerCert reports whether any configured certificate could
// serve suite (without calling GetCertificate with a real SNI yet:
// GetCertificate presence alone counts, it is consulted for real
// once the ClientHello arrives).
func (cfg *Config) hasServerCert(suite uint16) bool {
	if cfg.GetCertificate != nil {
		return true
	}
	cert, _ := cfg.serverCertFor("", suite)
	return cert != nil
}

// --- Certificate message ---

func buildCertificateMessage(cert *tls.Certificate) []byte {
	var list []byte
	if cert != nil {
		for _, der := range cert.Certificate {
			var hdr [3]byte
			putUint24(hdr[:], len(der))
			list = append(list, hdr[:]...)
			list = append(list, der...)
		}
	}
	out := make([]byte, 3+len(list))
	putUint24(out[0:3], len(list))
	copy(out[3:], list)
	return out
}

func parseCertificateMessage(body []byte) ([][]byte, []*x509.Certificate, error) {
	if len(body) < 3 {
		return nil, nil, errors.New("dtls: short Certificate message")
	}
	total := uint24(body[0:3])
	if len(body) < 3+total {
		return nil, nil, errors.New("dtls: truncated Certificate message")
	}
	rest := body[3 : 3+total]
	var raw [][]byte
	var certs []*x509.Certificate
	for len(rest) > 0 {
		if len(rest) < 3 {
			return nil, nil, errors.New("dtls: truncated certificate entry")
		}
		l := uint24(rest[0:3])
		if len(rest) < 3+l {
			return nil, nil, errors.New("dtls: truncated certificate")
		}
		der := append([]byte(nil), rest[3:3+l]...)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("dtls: unparsable peer certificate: %w", err)
		}
		raw = append(raw, der)
		certs = append(certs, cert)
		rest = rest[3+l:]
	}
	return raw, certs, nil
}

// verifyChain verifies certs[0] against roots with intermediates
// certs[1:], for the given usage and (server side) DNS name.
func verifyChain(certs []*x509.Certificate, roots *x509.CertPool, dnsName string, usage x509.ExtKeyUsage) ([][]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("dtls: peer sent no certificate")
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	return certs[0].Verify(x509.VerifyOptions{
		DNSName:       dnsName,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	})
}

// verifyServerCertificate is the client side of chain verification.
func (c *Conn) verifyServerCertificate(raw [][]byte, certs []*x509.Certificate) error {
	c.peerCertificates = certs
	if len(certs) == 0 {
		return errors.New("dtls: server sent no certificate")
	}
	// Leaf key type must match the suite family.
	kind := certKeyKind(certs[0])
	if isECDSASuite(c.suite) && kind != "ecdsa" {
		return fmt.Errorf("dtls: ECDHE-ECDSA suite with %s server certificate", kind)
	}
	if (isRSASuite(c.suite) || isDHESuite(c.suite)) && kind != "rsa" {
		return fmt.Errorf("dtls: RSA suite with %s server certificate", kind)
	}
	if c.cfg.InsecureSkipVerify {
		if c.cfg.VerifyPeerCertificate != nil {
			return c.cfg.VerifyPeerCertificate(raw, nil)
		}
		return nil
	}
	name := c.serverName
	if name == "" {
		name = c.cfg.ServerName
	}
	if name == "" {
		name = peerHost(c.peer)
	}
	chains, err := verifyChain(certs, c.cfg.RootCAs, name, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return fmt.Errorf("dtls: server certificate verification failed: %w", err)
	}
	c.verifiedChains = chains
	if c.cfg.VerifyPeerCertificate != nil {
		return c.cfg.VerifyPeerCertificate(raw, chains)
	}
	return nil
}

func peerHost(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return strings.Trim(s, "[]")
}

// verifyClientCertificate is the server side (mTLS). certs may be
// empty when the client sent an empty Certificate message.
func (c *Conn) verifyClientCertificate(certs []*x509.Certificate) error {
	c.peerCertificates = certs
	switch c.cfg.ClientAuth {
	case tls.NoClientCert, tls.RequestClientCert:
		return nil
	case tls.RequireAnyClientCert:
		if len(certs) == 0 {
			return errors.New("dtls: client certificate required but none sent")
		}
		return nil
	case tls.VerifyClientCertIfGiven:
		if len(certs) == 0 {
			return nil
		}
	case tls.RequireAndVerifyClientCert:
		if len(certs) == 0 {
			return errors.New("dtls: client certificate required but none sent")
		}
	default:
		return fmt.Errorf("dtls: unknown ClientAuth %d", c.cfg.ClientAuth)
	}
	roots := c.cfg.ClientCAs
	if roots == nil {
		roots = c.cfg.RootCAs
	}
	chains, err := verifyChain(certs, roots, "", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return fmt.Errorf("dtls: client certificate verification failed: %w", err)
	}
	c.verifiedChains = chains
	return nil
}

// --- ECDH groups ---

func curveForGroup(group uint16) (ecdh.Curve, bool) {
	switch group {
	case groupX25519:
		return ecdh.X25519(), true
	case groupP256:
		return ecdh.P256(), true
	case groupP384:
		return ecdh.P384(), true
	}
	return nil, false
}

// pickGroup chooses the first client-offered group we support. With
// no supported_groups extension it defaults to secp256r1 (the only
// group a pre-RFC-8422 peer is guaranteed to understand is actually
// none; P-256 is the interoperable choice). ok=false when the client
// offered groups and none match.
func pickGroup(offered []uint16, offeredPresent bool) (uint16, bool) {
	if !offeredPresent {
		return groupP256, true
	}
	for _, g := range offered {
		if _, ok := curveForGroup(g); ok {
			return g, true
		}
	}
	return 0, false
}

func generateECDH(group uint16) (*ecdh.PrivateKey, []byte, error) {
	curve, ok := curveForGroup(group)
	if !ok {
		return nil, nil, fmt.Errorf("dtls: unsupported group %d", group)
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func ecdhShared(priv *ecdh.PrivateKey, group uint16, peerPub []byte) ([]byte, error) {
	curve, ok := curveForGroup(group)
	if !ok {
		return nil, fmt.Errorf("dtls: unsupported group %d", group)
	}
	pub, err := curve.NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("dtls: invalid ECDHE public key: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("dtls: ECDHE failed: %w", err)
	}
	return secret, nil
}

// --- Signature schemes ---

func hashForSigAlg(alg uint16) (crypto.Hash, func() hash.Hash, bool) {
	switch alg {
	case sigRSAPKCS1SHA256, sigECDSASHA256, sigRSAPSSSHA256:
		return crypto.SHA256, sha256.New, true
	case sigRSAPKCS1SHA384, sigECDSASHA384, sigRSAPSSSHA384:
		return crypto.SHA384, sha512.New384, true
	case sigRSAPKCS1SHA512, sigECDSASHA512, sigRSAPSSSHA512:
		return crypto.SHA512, sha512.New, true
	}
	return 0, nil, false
}

// sigAlgForKey picks a signature scheme for signer key kind from the
// peer's offered list (nil offered = peer sent no list; default to
// SHA-256). Preference: SHA-256, then SHA-384, then SHA-512, matching
// what OpenSSL and Go peers accept for these suites.
func sigAlgForKey(kind string, offered []uint16) (uint16, bool) {
	var prefs []uint16
	switch kind {
	case "ecdsa":
		prefs = []uint16{sigECDSASHA256, sigECDSASHA384, sigECDSASHA512}
	case "rsa":
		prefs = []uint16{sigRSAPKCS1SHA256, sigRSAPKCS1SHA384, sigRSAPKCS1SHA512}
	case "ed25519":
		prefs = []uint16{sigEd25519}
	default:
		return 0, false
	}
	if offered == nil {
		return prefs[0], true
	}
	for _, want := range prefs {
		for _, got := range offered {
			if want == got {
				return want, true
			}
		}
	}
	return 0, false
}

// signWithAlg signs data (already the raw bytes to hash) and returns
// the TLS signature value: ASN.1 ECDSA-Sig-Value for ECDSA,
// PKCS#1 v1.5 for RSA, raw for Ed25519.
func signWithAlg(signer crypto.Signer, alg uint16, data []byte) ([]byte, error) {
	if alg == sigEd25519 {
		return signer.Sign(rand.Reader, data, crypto.Hash(0))
	}
	hashID, newHash, ok := hashForSigAlg(alg)
	if !ok {
		return nil, fmt.Errorf("dtls: unsupported signature algorithm %#04x", alg)
	}
	h := newHash()
	h.Write(data)
	digest := h.Sum(nil)
	switch signer.Public().(type) {
	case *ecdsa.PublicKey:
		return signer.Sign(rand.Reader, digest, hashID)
	case *rsa.PublicKey:
		if alg == sigRSAPSSSHA256 || alg == sigRSAPSSSHA384 || alg == sigRSAPSSSHA512 {
			return signer.Sign(rand.Reader, digest,
				&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hashID})
		}
		return signer.Sign(rand.Reader, digest, hashID)
	}
	return nil, fmt.Errorf("dtls: unsupported signing key %T", signer.Public())
}

// verifyWithAlg verifies a TLS signature value over data.
func verifyWithAlg(pub crypto.PublicKey, alg uint16, data, sig []byte) error {
	if alg == sigEd25519 {
		ed, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("dtls: Ed25519 signature with non-Ed25519 key")
		}
		if !ed25519.Verify(ed, data, sig) {
			return errors.New("dtls: Ed25519 signature verification failed")
		}
		return nil
	}
	hashID, newHash, ok := hashForSigAlg(alg)
	if !ok {
		return fmt.Errorf("dtls: unsupported signature algorithm %#04x", alg)
	}
	h := newHash()
	h.Write(data)
	digest := h.Sum(nil)
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		var parsed struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(sig, &parsed)
		if err != nil || len(rest) > 0 {
			return errors.New("dtls: malformed ECDSA signature")
		}
		if !ecdsa.Verify(pub, digest, parsed.R, parsed.S) {
			return errors.New("dtls: ECDSA signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		switch alg {
		case sigRSAPSSSHA256, sigRSAPSSSHA384, sigRSAPSSSHA512:
			return rsa.VerifyPSS(pub, hashID, digest, sig,
				&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hashID})
		default:
			return rsa.VerifyPKCS1v15(pub, hashID, digest, sig)
		}
	}
	return fmt.Errorf("dtls: unsupported verification key %T", pub)
}

// --- ServerKeyExchange (ECDHE params, RFC 4492 §5.4) ---

// buildServerKeyExchangeECDHE returns params||signature where params
// is curve_type(3)||named_curve||vec8(public) and the signature is
// over client_random||server_random||params.
func buildServerKeyExchangeECDHE(cert *tls.Certificate, group uint16, pub, clientRandom, serverRandom []byte, offeredSigAlgList []uint16) ([]byte, error) {
	leaf, err := leafOf(cert)
	if err != nil {
		return nil, err
	}
	alg, ok := sigAlgForKey(certKeyKind(leaf), offeredSigAlgList)
	if !ok {
		return nil, errors.New("dtls: no signature algorithm in common with client")
	}
	params := make([]byte, 0, 4+len(pub))
	params = append(params, 3) // named_curve
	var g [2]byte
	binary.BigEndian.PutUint16(g[:], group)
	params = append(params, g[:]...)
	params = append(params, byte(len(pub)))
	params = append(params, pub...)

	return signServerKeyExchange(cert, alg, params, clientRandom, serverRandom)
}

// signServerKeyExchange appends alg||vec16(signature over
// client_random||server_random||params) to params.
func signServerKeyExchange(cert *tls.Certificate, alg uint16, params, clientRandom, serverRandom []byte) ([]byte, error) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("dtls: certificate private key is not a crypto.Signer")
	}
	signed := append(append(append([]byte{}, clientRandom...), serverRandom...), params...)
	sig, err := signWithAlg(signer, alg, signed)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, params...)
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], alg)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(sig)))
	out = append(out, hdr[:]...)
	out = append(out, sig...)
	return out, nil
}

// parseServerKeyExchangeECDHE verifies the signature against the
// server leaf and returns group + public key.
func parseServerKeyExchangeECDHE(body []byte, leaf *x509.Certificate, clientRandom, serverRandom []byte) (uint16, []byte, error) {
	r := &reader{b: body}
	curveType := r.u8()
	group := r.u16()
	pub := r.vec8()
	if r.err != nil {
		return 0, nil, fmt.Errorf("dtls: malformed ServerKeyExchange: %w", r.err)
	}
	if curveType != 3 {
		return 0, nil, fmt.Errorf("dtls: unsupported EC curve type %d", curveType)
	}
	if _, ok := curveForGroup(group); !ok {
		return 0, nil, fmt.Errorf("dtls: server selected unsupported group %d", group)
	}
	paramsLen := 4 + len(pub)
	alg := r.u16()
	sig := r.vec16()
	if r.err != nil {
		return 0, nil, fmt.Errorf("dtls: malformed ServerKeyExchange signature: %w", r.err)
	}
	// The signature scheme family must match the leaf key.
	kind := certKeyKind(leaf)
	switch kind {
	case "ecdsa":
		if alg != sigECDSASHA256 && alg != sigECDSASHA384 && alg != sigECDSASHA512 {
			return 0, nil, fmt.Errorf("dtls: ECDSA certificate with signature algorithm %#04x", alg)
		}
	case "rsa":
		if alg != sigRSAPKCS1SHA256 && alg != sigRSAPKCS1SHA384 && alg != sigRSAPKCS1SHA512 &&
			alg != sigRSAPSSSHA256 && alg != sigRSAPSSSHA384 && alg != sigRSAPSSSHA512 {
			return 0, nil, fmt.Errorf("dtls: RSA certificate with signature algorithm %#04x", alg)
		}
	default:
		return 0, nil, fmt.Errorf("dtls: unsupported server certificate key %s", kind)
	}
	signed := append(append(append([]byte{}, clientRandom...), serverRandom...), body[:paramsLen]...)
	if err := verifyWithAlg(leaf.PublicKey, alg, signed, sig); err != nil {
		return 0, nil, fmt.Errorf("dtls: ServerKeyExchange signature: %w", err)
	}
	return group, pub, nil
}

// --- CertificateRequest / CertificateVerify ---

type certificateRequest struct {
	certTypes   []byte
	sigAlgs     []uint16 // nil when absent (pre-TLS-1.2 peer)
	authorities [][]byte // raw issuer DNs
}

func buildCertificateRequest(clientCAs *x509.CertPool) []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 64, 1}) // vec8 types: ECDSA sign, RSA sign
	algs := buildSignatureAlgorithms()
	b.Write(algs) // vec16 signature_algorithms (same encoding)
	// certificate_authorities: vec16 of vec16 DNs, from the client CA
	// pool when configured so clients can pick a suitable chain.
	// CertPool.Subjects is deprecated but is the only accessor (and
	// what crypto/tls uses for the same purpose).
	var authorities []byte
	if clientCAs != nil {
		for _, dn := range clientCAs.Subjects() { //nolint:staticcheck // only accessor available
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(dn)))
			authorities = append(authorities, hdr[:]...)
			authorities = append(authorities, dn...)
		}
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(authorities)))
	b.Write(hdr[:])
	b.Write(authorities)
	return b.Bytes()
}

func parseCertificateRequest(body []byte) (*certificateRequest, error) {
	r := &reader{b: body}
	cr := &certificateRequest{}
	cr.certTypes = r.vec8()
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed CertificateRequest: %w", r.err)
	}
	if r.remaining() >= 2 {
		raw := r.vec16()
		if r.err != nil {
			return nil, fmt.Errorf("dtls: malformed CertificateRequest sigalgs: %w", r.err)
		}
		if len(raw)%2 != 0 {
			return nil, errors.New("dtls: odd CertificateRequest sigalg list")
		}
		for i := 0; i < len(raw); i += 2 {
			cr.sigAlgs = append(cr.sigAlgs, binary.BigEndian.Uint16(raw[i:i+2]))
		}
	}
	if r.remaining() >= 2 {
		raw := r.vec16()
		if r.err != nil {
			return nil, fmt.Errorf("dtls: malformed CertificateRequest authorities: %w", r.err)
		}
		ar := &reader{b: raw}
		for ar.remaining() > 0 {
			dn := ar.vec16()
			if ar.err != nil {
				return nil, fmt.Errorf("dtls: malformed CertificateRequest authority: %w", ar.err)
			}
			cr.authorities = append(cr.authorities, dn)
		}
	}
	return cr, nil
}

// clientCertForRequest picks a client certificate acceptable to the
// request, or nil (send an empty Certificate message).
func (cfg *Config) clientCertForRequest(cr *certificateRequest) *tls.Certificate {
	for i := range cfg.Certificates {
		cert := &cfg.Certificates[i]
		leaf, err := leafOf(cert)
		if err != nil {
			continue
		}
		kind := certKeyKind(leaf)
		if len(cr.certTypes) > 0 {
			want := byte(0)
			switch kind {
			case "rsa":
				want = 1
			case "ecdsa":
				want = 64
			}
			if want == 0 {
				// Ed25519 has no TLS 1.2 certificate type; it is
				// negotiated purely via signature_algorithms.
				if kind != "ed25519" {
					continue
				}
			} else {
				found := false
				for _, t := range cr.certTypes {
					if t == want {
						found = true
					}
				}
				if !found {
					continue
				}
			}
		}
		if _, ok := sigAlgForKey(kind, cr.sigAlgs); !ok {
			continue
		}
		if len(cr.authorities) > 0 {
			found := false
			for _, dn := range cr.authorities {
				if bytes.Equal(dn, leaf.RawIssuer) {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		if _, ok := cert.PrivateKey.(crypto.Signer); !ok {
			continue
		}
		return cert
	}
	return nil
}

// buildCertificateVerify signs the transcript (ClientHello through
// ClientKeyExchange) per RFC 5246 §7.4.8.
func buildCertificateVerify(cert *tls.Certificate, transcript []byte, offeredSigAlgList []uint16) ([]byte, error) {
	leaf, err := leafOf(cert)
	if err != nil {
		return nil, err
	}
	alg, ok := sigAlgForKey(certKeyKind(leaf), offeredSigAlgList)
	if !ok {
		return nil, errors.New("dtls: no CertificateVerify signature algorithm in common")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("dtls: client certificate key is not a crypto.Signer")
	}
	sig, err := signWithAlg(signer, alg, transcript)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(out[0:2], alg)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(sig)))
	copy(out[4:], sig)
	return out, nil
}

func verifyCertificateVerify(body []byte, leaf *x509.Certificate, transcript []byte) error {
	r := &reader{b: body}
	alg := r.u16()
	sig := r.vec16()
	if r.err != nil {
		return fmt.Errorf("dtls: malformed CertificateVerify: %w", r.err)
	}
	if err := verifyWithAlg(leaf.PublicKey, alg, transcript, sig); err != nil {
		return fmt.Errorf("dtls: CertificateVerify: %w", err)
	}
	return nil
}
