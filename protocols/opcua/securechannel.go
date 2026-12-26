package opcua

// Server-side OpenSecureChannel with SecurityPolicy
// Basic256Sha256 (OPC UA Part 6): the OPN request chunk is
// asymmetrically signed (and, for SignAndEncrypt, RSA-OAEP
// encrypted) with the client's application certificate, which is
// validated against the configured TrustList; the OPN response is
// protected the same way with the server certificate; subsequent
// MSG/CLO chunks use the symmetric HMAC-SHA256 / AES-256-CBC keys
// derived from the exchanged 32-byte nonces (security.go). Client
// helpers for building/parsing the protected OPN chunks are here
// too.
//
// Configure with SetSecurityConfig. Without a security config the
// server keeps its previous behaviour (policy None only). With a
// config, policy None is rejected unless AllowNone is set.
//
// Honest limits: single secure channel per server object (as
// before), single final chunk only (no reassembly), token renewal
// re-derives keys from fresh nonces but old-token chunks are not
// accepted during a grace period, no sequence-number replay
// window, and the client certificate chain is taken from the
// asymmetric header's sender certificate only (no intermediate
// chain transport — trust-list intermediates must be pre-loaded).

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// SecureChannelSecurityConfig configures Basic256Sha256 on a
// SecureChannelServer.
type SecureChannelSecurityConfig struct {
	// CertificateDER is the server application certificate (DER,
	// RSA key). Required.
	CertificateDER []byte
	// PrivateKey is the server RSA private key matching
	// CertificateDER. Required.
	PrivateKey *rsa.PrivateKey
	// TrustList validates client certificates. When nil, any
	// well-formed, unexpired client certificate is accepted
	// (documented subset default — set a trust list before
	// exposing the server).
	TrustList *TrustList
	// AllowNone also accepts policy-None channels.
	AllowNone bool
	// AllowedModes restricts SecurityMode values (Sign /
	// SignAndEncrypt). Empty allows both.
	AllowedModes []int32
	// Rand supplies server nonces and OAEP randomness
	// (default crypto/rand).
	Rand io.Reader
}

func (c *SecureChannelSecurityConfig) randSrc() io.Reader {
	if c != nil && c.Rand != nil {
		return c.Rand
	}
	return rand.Reader
}

func (c *SecureChannelSecurityConfig) modeAllowed(mode int32) bool {
	if len(c.AllowedModes) == 0 {
		return mode == SecurityModeSign || mode == SecurityModeSignAndEncrypt
	}
	for _, m := range c.AllowedModes {
		if m == mode {
			return true
		}
	}
	return false
}

// SetSecurityConfig installs (or, with nil, removes) the
// Basic256Sha256 server configuration. The certificate must parse
// and its RSA public key must match PrivateKey.
func (s *SecureChannelServer) SetSecurityConfig(cfg *SecureChannelSecurityConfig) error {
	if cfg == nil {
		s.mu.Lock()
		s.secCfg = nil
		s.mu.Unlock()
		return nil
	}
	if cfg.PrivateKey == nil {
		return fmt.Errorf("%w: security config without private key", kernel.ErrMalformed)
	}
	cert, err := x509.ParseCertificate(cfg.CertificateDER)
	if err != nil {
		return certErr(StatusBadCertificateInvalid, "server certificate: %v", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return certErr(StatusBadCertificateInvalid, "server certificate public key is not RSA")
	}
	if pub.N.Cmp(cfg.PrivateKey.PublicKey.N) != 0 || pub.E != cfg.PrivateKey.PublicKey.E {
		return certErr(StatusBadCertificateInvalid, "server private key does not match certificate")
	}
	s.mu.Lock()
	s.secCfg = cfg
	s.mu.Unlock()
	return nil
}

// DeriveChannelKeys derives both directions' symmetric keys from
// the OPN nonces: client keys use the client nonce as the P-SHA256
// secret, server keys the server nonce (Part 6 §6.7.6).
func DeriveChannelKeys(clientNonce, serverNonce []byte) (clientKeys, serverKeys SymmetricKeys, err error) {
	clientKeys, err = DeriveBasic256Sha256Keys(clientNonce, serverNonce)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	serverKeys, err = DeriveBasic256Sha256Keys(serverNonce, clientNonce)
	return clientKeys, serverKeys, err
}

// openSecureChannelRequestBody / response body codecs shared by the
// plain and protected OPN paths.
func decodeOpenSecureChannelRequestBody(body []byte) (OpenSecureChannelRequest, error) {
	sr, err := parseServiceBody(body, TypeOpenSecureChannelRequest)
	if err != nil {
		return OpenSecureChannelRequest{}, err
	}
	req := OpenSecureChannelRequest{Header: sr.requestHeader()}
	req.ClientProtocolVersion = sr.u32()
	req.RequestType = sr.i32()
	req.SecurityMode = sr.i32()
	req.ClientNonce = sr.bytes()
	req.RequestedLifetime = sr.u32()
	return req, sr.done()
}

func openSecureChannelResponseBody(resp OpenSecureChannelResponse) []byte {
	return serviceBody(TypeOpenSecureChannelResponse, func(w *writer) {
		w.responseHeader(resp.Header)
		w.u32(resp.ServerProtocolVersion)
		w.u32(resp.ChannelID)
		w.u32(resp.TokenID)
		w.i64(resp.CreatedAt)
		w.u32(resp.RevisedLifetime)
		w.bytes(resp.ServerNonce)
	})
}

func decodeOpenSecureChannelResponseBody(body []byte) (OpenSecureChannelResponse, error) {
	sr, err := parseServiceBody(body, TypeOpenSecureChannelResponse)
	if err != nil {
		return OpenSecureChannelResponse{}, err
	}
	resp := OpenSecureChannelResponse{Header: sr.responseHeader()}
	resp.ServerProtocolVersion = sr.u32()
	resp.ChannelID = sr.u32()
	resp.TokenID = sr.u32()
	resp.CreatedAt = sr.i64()
	resp.RevisedLifetime = sr.u32()
	resp.ServerNonce = sr.bytes()
	return resp, sr.done()
}

// peekAsymmetricHeader extracts the policy URI and certificates
// from an OPN chunk without unprotecting it.
func peekAsymmetricHeader(raw []byte) (AsymmetricSecurityHeader, error) {
	var header AsymmetricSecurityHeader
	c, err := DecodeChunk(raw)
	if err != nil {
		return header, err
	}
	if c.Type != MsgOpenSecure {
		return header, fmt.Errorf("%w: expected OPN chunk, got %q", kernel.ErrMalformed, c.Type)
	}
	r := &reader{b: c.Body}
	header.SecurityPolicyURI = r.str()
	header.SenderCertificate = r.bytes()
	header.ReceiverCertificateThumbprint = r.bytes()
	if r.err != nil {
		return header, r.err
	}
	return header, nil
}

// handleOpenSecureChannelBasic256 processes a Basic256Sha256 OPN
// chunk. Caller holds s.mu.
func (s *SecureChannelServer) handleOpenSecureChannelBasic256(raw []byte) ([]byte, error) {
	cfg := s.secCfg
	header, err := peekAsymmetricHeader(raw)
	if err != nil {
		return EncodeErrorMessage(StatusBadSecurityPolicyRejected, err.Error())
	}
	if len(header.SenderCertificate) == 0 {
		return EncodeErrorMessage(StatusBadCertificateInvalid, "missing client certificate")
	}
	// The thumbprint, when present, must name our certificate.
	if len(header.ReceiverCertificateThumbprint) > 0 &&
		!bytes.Equal(header.ReceiverCertificateThumbprint, CertificateThumbprint(cfg.CertificateDER)) {
		return EncodeErrorMessage(StatusBadCertificateInvalid, "receiver thumbprint does not match server certificate")
	}
	var clientCert *x509.Certificate
	if cfg.TrustList != nil {
		clientCert, err = cfg.TrustList.ValidateDER(header.SenderCertificate, nil)
		if err != nil {
			status := uint32(StatusBadCertificateUntrusted)
			if ce, ok := err.(*CertValidationError); ok {
				status = ce.Status
			}
			return EncodeErrorMessage(status, err.Error())
		}
	} else {
		// No trust list: still require a parseable, unexpired cert.
		tl := NewTrustList(TrustListOptions{})
		_ = tl.AddTrustedDER(header.SenderCertificate)
		clientCert, err = tl.ValidateDER(header.SenderCertificate, nil)
		if err != nil {
			return EncodeErrorMessage(StatusBadCertificateInvalid, err.Error())
		}
	}
	clientPub, ok := clientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return EncodeErrorMessage(StatusBadCertificateInvalid, "client certificate public key is not RSA")
	}

	// The SecurityMode is inside the protected body, so try the
	// allowed modes (SignAndEncrypt first) and check the body's
	// mode matches the one that unprotected successfully.
	var seq SequenceHeader
	var body []byte
	var mode int32
	var unprotectErr error
	for _, tryMode := range []int32{SecurityModeSignAndEncrypt, SecurityModeSign} {
		if !cfg.modeAllowed(tryMode) {
			continue
		}
		var hdr AsymmetricSecurityHeader
		hdr, seq, body, unprotectErr = UnprotectAsymmetricChunk(raw, cfg.PrivateKey, clientPub, tryMode)
		_ = hdr
		if unprotectErr == nil {
			mode = tryMode
			break
		}
	}
	if mode == 0 {
		return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
			fmt.Sprintf("cannot unprotect OPN chunk: %v", unprotectErr))
	}
	req, err := decodeOpenSecureChannelRequestBody(body)
	if err != nil {
		return EncodeErrorMessage(StatusBadSecurityPolicyRejected, err.Error())
	}
	if req.SecurityMode != mode {
		return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
			fmt.Sprintf("security mode %d does not match chunk protection %d", req.SecurityMode, mode))
	}
	if len(req.ClientNonce) != Basic256NonceLen {
		return EncodeErrorMessage(StatusBadSecurityPolicyRejected,
			fmt.Sprintf("client nonce %d bytes, want %d", len(req.ClientNonce), Basic256NonceLen))
	}
	serverNonce := make([]byte, Basic256NonceLen)
	if _, err := io.ReadFull(cfg.randSrc(), serverNonce); err != nil {
		return nil, err
	}
	clientKeys, serverKeys, err := DeriveChannelKeys(req.ClientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	if s.channelID == 0 {
		s.channelID = 1
	}
	s.tokenID++
	lifetime := req.RequestedLifetime
	if lifetime == 0 || lifetime > 3600000 {
		lifetime = 3600000
	}
	resp := OpenSecureChannelResponse{
		Header: respHeader(req.Header, StatusGood), ChannelID: s.channelID,
		TokenID: s.tokenID, CreatedAt: nowTicks(), RevisedLifetime: lifetime,
		ServerNonce: serverNonce,
	}
	// Commit channel state only after the response is protected.
	reply, err := ProtectAsymmetricChunk(AsymmetricSecurityHeader{
		SecurityPolicyURI:             SecurityPolicyBasic256Sha256,
		SenderCertificate:             cfg.CertificateDER,
		ReceiverCertificateThumbprint: CertificateThumbprint(header.SenderCertificate),
	}, s.nextSeq(seq.RequestID), openSecureChannelResponseBody(resp),
		cfg.PrivateKey, clientPub, mode, cfg.randSrc())
	if err != nil {
		return nil, err
	}
	s.channelMode = mode
	s.clientKeys = clientKeys
	s.serverKeys = serverKeys
	s.clientCertDER = append([]byte(nil), header.SenderCertificate...)
	return reply, nil
}

// --- client helpers ----------------------------------------------------

// EncodeOpenSecureChannelRequestBasic256 builds a protected
// Basic256Sha256 OPN request chunk. req.SecurityMode selects Sign
// or SignAndEncrypt; req.ClientNonce must be 32 bytes.
func EncodeOpenSecureChannelRequestBasic256(req OpenSecureChannelRequest, seq SequenceHeader,
	clientCertDER []byte, clientKey *rsa.PrivateKey, serverCertDER []byte, randSrc io.Reader) ([]byte, error) {
	if len(req.ClientNonce) != Basic256NonceLen {
		return nil, fmt.Errorf("%w: client nonce %d bytes, want %d", kernel.ErrMalformed, len(req.ClientNonce), Basic256NonceLen)
	}
	serverCert, err := x509.ParseCertificate(serverCertDER)
	if err != nil {
		return nil, certErr(StatusBadCertificateInvalid, "server certificate: %v", err)
	}
	serverPub, ok := serverCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, certErr(StatusBadCertificateInvalid, "server certificate public key is not RSA")
	}
	return ProtectAsymmetricChunk(AsymmetricSecurityHeader{
		SecurityPolicyURI:             SecurityPolicyBasic256Sha256,
		SenderCertificate:             clientCertDER,
		ReceiverCertificateThumbprint: CertificateThumbprint(serverCertDER),
	}, seq, openSecureChannelBody(req), clientKey, serverPub, req.SecurityMode, randSrc)
}

// DecodeOpenSecureChannelResponseBasic256 unprotects and parses a
// Basic256Sha256 OPN response chunk, verifying the server
// signature against serverCertDER.
func DecodeOpenSecureChannelResponseBasic256(raw []byte, clientKey *rsa.PrivateKey,
	serverCertDER []byte, mode int32) (OpenSecureChannelResponse, SequenceHeader, error) {
	serverCert, err := x509.ParseCertificate(serverCertDER)
	if err != nil {
		return OpenSecureChannelResponse{}, SequenceHeader{},
			certErr(StatusBadCertificateInvalid, "server certificate: %v", err)
	}
	serverPub, ok := serverCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return OpenSecureChannelResponse{}, SequenceHeader{},
			certErr(StatusBadCertificateInvalid, "server certificate public key is not RSA")
	}
	_, seq, body, err := UnprotectAsymmetricChunk(raw, clientKey, serverPub, mode)
	if err != nil {
		return OpenSecureChannelResponse{}, SequenceHeader{}, err
	}
	resp, err := decodeOpenSecureChannelResponseBody(body)
	return resp, seq, err
}
