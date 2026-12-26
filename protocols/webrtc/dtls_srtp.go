package webrtc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/oarkflow/sutra/protocols/dtls"
)

// RFC 5764 DTLS-SRTP keying for PeerConnection.
//
// Each PeerConnection owns an ECDSA P-256 certificate (generated, or
// supplied via PeerConnectionConfig.Certificate). Its SHA-256
// fingerprint is signaled in SDP (a=fingerprint, RFC 5763); the DTLS
// handshake (ECDHE-ECDSA AES-GCM, protocols/dtls) presents that exact
// certificate in both roles — the DTLS server sends it as its server
// certificate and the DTLS client answers the CertificateRequest
// with it (mTLS) — and each side pins the presented leaf against the
// fingerprint from the remote SDP. There is no CA chain: the
// fingerprint carried over the (assumed authenticated) signaling
// channel is the trust anchor, exactly as in browsers.
//
// The use_srtp extension (RFC 5764 §4.1) negotiates
// SRTP_AES128_CM_HMAC_SHA1_80 (0x0001), the only profile this
// package's SRTP transform implements, and the SRTP master key/salt
// pair for each direction comes from the RFC 5705 exporter with
// label "EXTRACTOR-dtls_srtp" (RFC 5764 §4.2). Session resumption is
// disabled: an abbreviated handshake presents no certificate, so the
// fingerprint could not be verified.
//
// The legacy ICE-password PSK derivation in srtp.go
// (SharedSecretFromICEPasswords / DeriveDTLSPSK / DeriveMediaKeys)
// is retained only as a secondary compatibility helper for existing
// tests/callers; PeerConnection no longer uses it.

// GenerateCertificate creates a self-signed ECDSA P-256 certificate
// suitable for DTLS-SRTP in either role, and returns it with the
// SDP fingerprint of its leaf. NewPeerConnection calls this when no
// certificate is configured; embedders that need a stable identity
// across PeerConnections can generate once and pass the result via
// PeerConnectionConfig.Certificate.
func GenerateCertificate() (tls.Certificate, Fingerprint, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, Fingerprint{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, Fingerprint{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "sutra-webrtc"},
		NotBefore:    time.Now().Add(-time.Hour),
		// Browsers cap DTLS cert validity; 30 days keeps a
		// long-lived PeerConnection usable without pretending
		// this is a CA-issued identity.
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, Fingerprint{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, Fingerprint{}, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return cert, CertFingerprint(der), nil
}

// certificateFingerprint validates a configured certificate and
// returns its leaf fingerprint.
func certificateFingerprint(cert *tls.Certificate) (Fingerprint, error) {
	if cert == nil || len(cert.Certificate) == 0 || len(cert.Certificate[0]) == 0 {
		return Fingerprint{}, errors.New("webrtc: configured certificate has no leaf")
	}
	if cert.PrivateKey == nil {
		return Fingerprint{}, errors.New("webrtc: configured certificate has no private key")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return Fingerprint{}, fmt.Errorf("webrtc: configured certificate leaf: %w", err)
	}
	if cert.Leaf == nil {
		cert.Leaf = leaf // suite selection keys off the leaf type
	}
	return CertFingerprint(cert.Certificate[0]), nil
}

// remoteFingerprint extracts the DTLS fingerprint from a remote SDP
// session (session level or any m-line). With BUNDLE every m-line
// shares one DTLS association, so conflicting fingerprints are an
// error rather than a choice.
func remoteFingerprint(s *Session) (Fingerprint, bool, error) {
	var found *Fingerprint
	consider := func(fp *Fingerprint) error {
		if fp == nil {
			return nil
		}
		if found == nil {
			cp := *fp
			found = &cp
			return nil
		}
		if !strings.EqualFold(found.Algorithm, fp.Algorithm) ||
			!strings.EqualFold(found.Value, fp.Value) {
			return errors.New("webrtc: conflicting DTLS fingerprints in remote SDP")
		}
		return nil
	}
	if err := consider(s.Fingerprint); err != nil {
		return Fingerprint{}, false, err
	}
	for _, m := range s.Media {
		if err := consider(m.Fingerprint); err != nil {
			return Fingerprint{}, false, err
		}
	}
	if found == nil {
		return Fingerprint{}, false, nil
	}
	return *found, true, nil
}

// answerSetup picks the a=setup value for an answer given the
// offer's (RFC 4145 / RFC 5763): an actpass offer lets the answerer
// choose, and we choose active (answerer is DTLS client, as browsers
// do); active/passive offers force the complementary role.
func answerSetup(offerSetup string) (string, error) {
	switch offerSetup {
	case "actpass", "passive", "":
		// "" (missing) is treated as actpass for minimal SDPs.
		return "active", nil
	case "active":
		return "passive", nil
	default:
		return "", fmt.Errorf("webrtc: unsupported remote a=setup %q", offerSetup)
	}
}

// dtlsClientRole resolves the DTLS role from the local and remote
// a=setup values. active = DTLS client, passive = DTLS server,
// actpass = either (resolved by the peer's choice). Both-actpass
// and active/active, passive/passive are invalid pairings.
func dtlsClientRole(localSetup, remoteSetup string, isOfferer bool) (bool, error) {
	switch localSetup {
	case "active":
		if remoteSetup == "active" {
			return false, errors.New("webrtc: both peers a=setup:active")
		}
		return true, nil
	case "passive":
		if remoteSetup == "passive" {
			return false, errors.New("webrtc: both peers a=setup:passive")
		}
		return false, nil
	case "actpass":
		switch remoteSetup {
		case "active":
			return false, nil
		case "passive":
			return true, nil
		case "actpass":
			return false, errors.New("webrtc: both peers a=setup:actpass (unresolved DTLS role)")
		case "":
			return !isOfferer, nil
		default:
			return false, fmt.Errorf("webrtc: unsupported remote a=setup %q", remoteSetup)
		}
	case "":
		// No local setup signaled (minimal/legacy SDP): fall back
		// to the peer's value, then to answerer-is-client.
		switch remoteSetup {
		case "active":
			return false, nil
		case "passive", "actpass":
			return true, nil
		case "":
			return !isOfferer, nil
		default:
			return false, fmt.Errorf("webrtc: unsupported remote a=setup %q", remoteSetup)
		}
	default:
		return false, fmt.Errorf("webrtc: unsupported local a=setup %q", localSetup)
	}
}

func localSetup(s *Session) string {
	if s == nil {
		return ""
	}
	for _, m := range s.Media {
		if m.Setup != "" {
			return m.Setup
		}
	}
	return ""
}

// dtlsConfig builds the protocols/dtls configuration for one
// PeerConnection handshake: certificate mode only (no PSK suites are
// offered, so a peer cannot downgrade us to PSK), use_srtp with the
// single implemented profile, and fingerprint pinning.
//
// Pinning mechanics differ by role because of the dtls API: the
// client verifies during the handshake via VerifyPeerCertificate
// (with InsecureSkipVerify set — "insecure" only in that CA chain
// verification is replaced by the SDP fingerprint pin, which is the
// WebRTC trust model). The server has no equivalent hook in
// protocols/dtls, so it requires a client certificate
// (RequireAnyClientCert: presence + CertificateVerify proof of key
// possession, no CA check) and the caller pins
// Conn.PeerCertificates immediately after the handshake, before any
// SCTP or media use.
func (pc *PeerConnection) dtlsConfig(remoteFP Fingerprint, dtlsClient bool) *dtls.Config {
	// Suites follow the leaf key type (generated certs are ECDSA;
	// a configured RSA cert gets the ECDHE-RSA suites). No PSK
	// suites either way.
	suites := []uint16{
		dtls.CipherECDHEECDSAWithAES128GCMSHA256,
		dtls.CipherECDHEECDSAWithAES256GCMSHA384,
	}
	if pc.cert.Leaf != nil {
		if _, isRSA := pc.cert.Leaf.PublicKey.(*rsa.PublicKey); isRSA {
			suites = []uint16{
				dtls.CipherECDHERSAWithAES128GCMSHA256,
				dtls.CipherECDHERSAWithAES256GCMSHA384,
			}
		}
	}
	cfg := &dtls.Config{
		Certificates:             []tls.Certificate{pc.cert},
		CipherSuites:             suites,
		SRTPProtectionProfiles:   []uint16{SRTPProfileAES128CMHMACSHA180},
		DisableSessionResumption: true,
		HandshakeTimeout:         pc.cfg.ConnectTimeout,
		RetransmitInterval:       200 * time.Millisecond,
	}
	if dtlsClient {
		cfg.InsecureSkipVerify = true // replaced by fingerprint pin below
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("webrtc: DTLS peer presented no certificate")
			}
			return VerifyFingerprint(rawCerts[0], remoteFP)
		}
	} else {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	return cfg
}

// verifyPeerFingerprint pins the certificate the peer actually
// presented in the completed handshake against the SDP fingerprint.
// It runs for both roles (the client already checked during the
// handshake; this keeps one uniform gate before key use, and is the
// server's only check — see dtlsConfig).
func verifyPeerFingerprint(conn *dtls.Conn, want Fingerprint) error {
	certs := conn.PeerCertificates()
	if len(certs) == 0 || certs[0] == nil {
		return errors.New("webrtc: DTLS peer presented no certificate")
	}
	return VerifyFingerprint(certs[0].Raw, want)
}

// srtpKeysFromExporter splits RFC 5764 §4.2 exporter output for
// SRTP_AES128_CM_HMAC_SHA1_80: client master key (16), server master
// key (16), client master salt (14), server master salt (14).
func srtpKeysFromExporter(km []byte) (client, server MediaKeys, err error) {
	const keyLen, saltLen = 16, 14
	if len(km) != 2*(keyLen+saltLen) {
		return MediaKeys{}, MediaKeys{},
			fmt.Errorf("webrtc: DTLS-SRTP exporter returned %d bytes, want %d", len(km), 2*(keyLen+saltLen))
	}
	off := 0
	client.MasterKey = append([]byte(nil), km[off:off+keyLen]...)
	off += keyLen
	server.MasterKey = append([]byte(nil), km[off:off+keyLen]...)
	off += keyLen
	client.MasterSalt = append([]byte(nil), km[off:off+saltLen]...)
	off += saltLen
	server.MasterSalt = append([]byte(nil), km[off:off+saltLen]...)
	return client, server, nil
}

// deriveSRTPKeysFromDTLS checks the negotiated use_srtp profile and
// derives this peer's send/receive SRTP master key/salt from the
// DTLS exporter. The two directions get different keys; which half
// is "send" depends on the DTLS role, not offer/answer.
func deriveSRTPKeysFromDTLS(conn *dtls.Conn, dtlsClient bool) (send, recv MediaKeys, err error) {
	profile, ok := conn.SelectedSRTPProfile()
	if !ok {
		return MediaKeys{}, MediaKeys{},
			errors.New("webrtc: use_srtp not negotiated (peer offered no common SRTP profile)")
	}
	if profile != SRTPProfileAES128CMHMACSHA180 {
		return MediaKeys{}, MediaKeys{},
			fmt.Errorf("webrtc: negotiated SRTP profile %#04x not implemented (only %#04x)",
				profile, SRTPProfileAES128CMHMACSHA180)
	}
	km, err := conn.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 2*(16+14))
	if err != nil {
		return MediaKeys{}, MediaKeys{}, fmt.Errorf("webrtc: DTLS-SRTP key export: %w", err)
	}
	client, server, err := srtpKeysFromExporter(km)
	if err != nil {
		return MediaKeys{}, MediaKeys{}, err
	}
	if bytes.Equal(client.MasterKey, server.MasterKey) ||
		bytes.Equal(client.MasterSalt, server.MasterSalt) {
		// Exporter output must differ per direction; identical
		// halves would mean a broken exporter, not a usable session.
		return MediaKeys{}, MediaKeys{},
			errors.New("webrtc: DTLS-SRTP exporter produced identical client/server keys")
	}
	if dtlsClient {
		return client, server, nil
	}
	return server, client, nil
}
