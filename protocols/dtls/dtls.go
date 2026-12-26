// Package dtls implements DTLS 1.2 and a DTLS 1.3 subset from
// scratch using only the standard library: RFC 6347 (DTLS 1.2),
// RFC 9147 (DTLS 1.3, opt-in via Config.MaxVersion = VersionDTLS13;
// see DTLS13.md for the exact subset and its limits), RFC 4279 (PSK),
// RFC 5288 (AES-GCM suites), RFC 4492/8422 (ECDHE), RFC 7919 (DHE
// ffdhe2048), RFC 7905 (ChaCha20-Poly1305 suites, implemented
// in-package), CBC suites with optional encrypt-then-MAC (RFC 7366),
// RFC 5077 (session tickets), RFC 6520 (heartbeat, 1.2), RFC 7301
// (ALPN), RFC 5764 (DTLS-SRTP key export), RFC 9146 (connection IDs
// for 1.2; CIDs also in 1.3), secure renegotiation (RFC 5746, 1.2)
// and OCSP stapling (RFC 6066 status_request, 1.2).
//
// DTLS 1.2 suites: PSK/ECDHE-ECDSA/ECDHE-RSA/DHE-RSA with AES-GCM,
// ChaCha20-Poly1305 or AES-CBC+HMAC (EtM when negotiated), in the
// combinations listed in the Cipher* constants. Groups x25519,
// secp256r1, secp384r1 and ffdhe2048. Session resumption (ticket and
// session-ID), heartbeat, ALPN, SNI, use_srtp, extended master
// secret, fragmentation/reassembly, flight retransmission with
// backoff, stateless HelloVerifyRequest cookie, replay windows per
// epoch, a demultiplexing Listener (address- and CID-routed), and a
// Conn implementing net.Conn plus a record-boundary-preserving
// RecordConn (Conn.RecordConn) for SCTP-style consumers.
//
// DTLS 1.3 subset (MaxVersion = VersionDTLS13 on both sides; a 1.3
// client still falls back to 1.2 with a 1.2 server): unified header,
// record-number encryption, epochs 0/2/3+, ACK records and selective
// retransmission, KeyUpdate, connection IDs (+ NewConnectionId /
// RequestConnectionId), HelloRetryRequest cookie and group retry,
// TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 /
// TLS_CHACHA20_POLY1305_SHA256, x25519/secp256r1/secp384r1 key_share,
// certificate auth (ECDSA, RSA-PSS, Ed25519) with optional mTLS, and
// external-PSK auth (psk_dhe_ke and psk_ke, with binders; PSK
// selection is restricted to the SHA-256 suites, matching the
// binder hash). OCSP stapling travels in the leaf certificate
// entry. Heartbeat, use_srtp and session resumption are 1.2-only
// and are not negotiated in 1.3. No 0-RTT, no resumption
// tickets/PSK, no post-handshake client auth, and no external
// oracle was available here (OpenSSL 3.0.13 has no DTLS 1.3):
// validated own-client/own-server only. See DTLS13.md.
//
// Not implemented (documented gaps, not silent stubs):
//   - DTLS 1.0, static-RSA and ECDHE-PSK suites, signed certificate
//     timestamps, path MTU discovery, half-close.
//   - Renegotiation changes neither suite nor negotiated extensions
//     (same-suite rehandshake only) and simultaneous renegotiation
//     from both sides is refused.
//   - Heartbeat requests are answered from Read (and during the
//     handshake); an application that never reads will not answer.
package dtls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"time"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: native; oracle: openssl s_client/s_server -dtls1_2 (psk and cert);
// DTLS 1.3 own-peer only (no local oracle, see DTLS13.md)
protocol dtls {
  version "1.2" | "1.3-subset-opt-in"
  bearer <redacted>
  security psk | ecdhe_ecdsa | ecdhe_rsa | dhe_rsa
  ciphers aes_gcm | chacha20_poly1305 | aes_cbc_hmac_etm
  framing records12 { type version epoch seq48 cid? length }
        | unified13 { 001CSLEE cid? seq16 length }
  handshake cookie_verify | hrr_cookie | flights_retransmit_backoff
          | fragmentation | ack13 | key_update13 | renegotiation12
  extensions alpn | heartbeat | use_srtp | session_ticket | sni
           | connection_id | status_request_ocsp | encrypt_then_mac
  resumption session_ticket | session_id_cache
  map application_data -> datagram.bytes
  compliance { replay_window: 64, extended_master_secret: rfc7627 }
}
`

// Cipher suite identifiers. DTLS 1.2: RFC 5288 (AES-GCM), RFC 7905
// (ChaCha20-Poly1305), RFC 5246/5289/5487 (AES-CBC+HMAC).
const (
	CipherPSKWithAES128GCMSHA256        uint16 = 0x00a8
	CipherPSKWithAES256GCMSHA384        uint16 = 0x00a9
	CipherECDHEECDSAWithAES128GCMSHA256 uint16 = 0xc02b
	CipherECDHEECDSAWithAES256GCMSHA384 uint16 = 0xc02c
	CipherECDHERSAWithAES128GCMSHA256   uint16 = 0xc02f
	CipherECDHERSAWithAES256GCMSHA384   uint16 = 0xc030

	CipherECDHERSAWithChaCha20Poly1305SHA256   uint16 = 0xcca8
	CipherECDHEECDSAWithChaCha20Poly1305SHA256 uint16 = 0xcca9
	CipherDHERSAWithChaCha20Poly1305SHA256     uint16 = 0xccaa
	CipherPSKWithChaCha20Poly1305SHA256        uint16 = 0xccab

	CipherDHERSAWithAES128GCMSHA256 uint16 = 0x009e
	CipherDHERSAWithAES256GCMSHA384 uint16 = 0x009f

	CipherECDHEECDSAWithAES128CBCSHA256 uint16 = 0xc023
	CipherECDHEECDSAWithAES256CBCSHA384 uint16 = 0xc024
	CipherECDHERSAWithAES128CBCSHA256   uint16 = 0xc027
	CipherECDHERSAWithAES256CBCSHA384   uint16 = 0xc028
	CipherDHERSAWithAES128CBCSHA256     uint16 = 0x0067
	CipherDHERSAWithAES256CBCSHA256     uint16 = 0x006b
	CipherPSKWithAES128CBCSHA256        uint16 = 0x00ae
	CipherPSKWithAES256CBCSHA384        uint16 = 0x00af

	// DTLS 1.3 suites (RFC 8446 §B.4), usable only with
	// Config.MaxVersion = VersionDTLS13.
	CipherTLSAES128GCMSHA256        uint16 = 0x1301
	CipherTLSAES256GCMSHA384        uint16 = 0x1302
	CipherTLSChaCha20Poly1305SHA256 uint16 = 0x1303
)

// DTLS versions. DTLS 1.3 is opt-in: set Config.MaxVersion to
// VersionDTLS13 on both endpoints (see DTLS13.md for the subset).
const (
	VersionDTLS10 uint16 = 0xfeff
	VersionDTLS12 uint16 = 0xfefd
	VersionDTLS13 uint16 = 0xfefc
)

const (
	recordHeaderLen   = 13
	handshakeHdrLen   = 12
	versionDTLS12     = 0xfefd
	versionDTLS10     = 0xfeff
	maxHandshakeLen   = 1 << 20
	maxRecordPlain    = 16384
	defaultChunk      = 1200 // app-data plaintext per record
	defaultFragment   = 1024 // handshake body bytes per fragment
	cookieLen         = 16
	verifyDataLen     = 12
	masterSecretLen   = 48
	explicitNonceLen  = 8
	gcmTagLen         = 16
	gcmSaltLen        = 4
	retransmitCap     = 60 * time.Second
	duplicateThrottle = 50 * time.Millisecond
)

// Record content types.
const (
	contentChangeCipherSpec byte = 20
	contentAlert            byte = 21
	contentHandshake        byte = 22
	contentApplicationData  byte = 23
	contentHeartbeat        byte = 24
	contentTLS12CID         byte = 25   // RFC 9146
	contentACK              byte = 26   // RFC 9147
	contentUnified13        byte = 0xff // internal marker: raw DTLS 1.3 ciphertext record
)

// Handshake message types.
const (
	hsHelloRequest        byte = 0
	hsClientHello         byte = 1
	hsServerHello         byte = 2
	hsHelloVerifyRequest  byte = 3
	hsNewSessionTicket    byte = 4
	hsCertificate         byte = 11
	hsServerKeyExchange   byte = 12
	hsCertificateRequest  byte = 13
	hsServerHelloDone     byte = 14
	hsCertificateVerify   byte = 15
	hsClientKeyExchange   byte = 16
	hsFinished            byte = 20
	hsCertificateStatus   byte = 22
	hsKeyUpdate           byte = 24
	hsEncryptedExtensions byte = 8
	hsRequestConnectionID byte = 9
	hsNewConnectionID     byte = 10
)

// Alert descriptions used by this package.
const (
	alertCloseNotify        byte   = 0
	alertBadRecordMAC       byte   = 20
	alertHandshakeFailure   byte   = 40
	alertIllegalParameter   byte   = 47
	alertDecryptError       byte   = 51
	alertProtocolVersion    byte   = 70
	alertBadCertificate     byte   = 42
	alertCertificateUnknown byte   = 46
	alertUnknownPSKIdentity byte   = 115
	alertNoApplicationProto byte   = 120
	alertNoRenegotiation    byte   = 100
	extServerName           uint16 = 0x0000
	extSupportedGroups      uint16 = 0x000a
	extECPointFormats       uint16 = 0x000b
	extSignatureAlgorithms  uint16 = 0x000d
	extUseSRTP              uint16 = 0x000e
	extHeartbeat            uint16 = 0x000f
	extALPN                 uint16 = 0x0010
	extExtendedMasterSecret uint16 = 0x0017
	extSessionTicket        uint16 = 0x0023
	extRenegotiationInfo    uint16 = 0xff01
	extStatusRequest        uint16 = 0x0005
	extEncryptThenMAC       uint16 = 0x0016
	extSupportedVersions    uint16 = 0x002b
	extPSKKeyExchangeModes  uint16 = 0x002d
	extConnectionID         uint16 = 0x0036 // 54, RFC 9146/9147
	extCookie               uint16 = 0x002c
	extKeyShare             uint16 = 0x0033
	extPreSharedKey         uint16 = 0x0029
)

// Config configures a DTLS client or server. A Config must not be
// copied after first use (it lazily holds a session cache and ticket
// key so resumption works across Server calls sharing one Config).
type Config struct {
	// PSK is the pre-shared key. On the server it is used for any
	// identity unless GetPSK is set. On the client it enables the
	// PSK cipher suites.
	PSK []byte
	// Identity is the PSK identity. Client: sent in
	// ClientKeyExchange (defaults to "Client_identity", OpenSSL's
	// default; a server identity hint overrides the default but not
	// an explicitly set Identity). Server: sent as the
	// ServerKeyExchange identity hint when non-empty.
	Identity string
	// GetPSK, when set on the server, returns the PSK for a client
	// identity, or nil to reject it. It takes precedence over PSK.
	GetPSK func(identity string) []byte

	// Certificates are the certificate chains this endpoint can
	// present (server certificate, or client certificate for mTLS).
	// The leaf key type selects usable suites: ECDSA leaves enable
	// ECDHE-ECDSA suites, RSA leaves ECDHE-RSA suites. PrivateKey
	// must be a crypto.Signer. Leaf may be nil; it is parsed from
	// Certificate[0] when needed.
	Certificates []tls.Certificate
	// GetCertificate, when set on the server, is called with the
	// client's SNI (possibly empty) to choose a certificate,
	// overriding Certificates. Returning (nil, nil) falls back to
	// Certificates.
	GetCertificate func(serverName string) (*tls.Certificate, error)
	// RootCAs verifies the server certificate chain on the client.
	// Nil means the host root set.
	RootCAs *x509.CertPool
	// ClientCAs verifies client certificates on the server when
	// ClientAuth requires verification. Nil falls back to RootCAs,
	// then the host root set.
	ClientCAs *x509.CertPool
	// ClientAuth is the server's client-certificate policy
	// (crypto/tls semantics). Default NoClientCert.
	ClientAuth tls.ClientAuthType
	// InsecureSkipVerify disables server chain verification on the
	// client. The chain is still parsed and exposed via
	// Conn.PeerCertificates. For tests only.
	InsecureSkipVerify bool
	// ServerName is the SNI sent by the client and the DNS name the
	// server certificate is verified against. When empty the peer
	// address host is used for verification and no SNI is sent
	// unless it is set.
	ServerName string
	// VerifyPeerCertificate, when set on the client, is called after
	// normal verification (verifiedChains is nil when
	// InsecureSkipVerify is set). A non-nil error aborts.
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error

	// NextProtos is the ALPN protocol list, in preference order.
	// The server selects the first of its protocols the client
	// offered; no overlap when both sides configure ALPN is a
	// handshake failure (no_application_protocol).
	NextProtos []string
	// Heartbeat selects the RFC 6520 mode this endpoint advertises:
	// whether the peer is allowed to send heartbeat requests to us.
	// Default HeartbeatDisabled (extension not offered/negotiated).
	Heartbeat HeartbeatMode
	// SRTPProtectionProfiles, when non-empty, offers/accepts DTLS-SRTP
	// (use_srtp) with these profiles in preference order. See the
	// SRTPProfile* constants. Keying material is available from
	// Conn.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, n).
	SRTPProtectionProfiles []uint16

	// ClientSession is resumption state from a previous connection
	// (Conn.SessionState). When set, the client offers the session
	// ID and ticket; the server may answer with an abbreviated
	// handshake, reported by Conn.DidResume.
	ClientSession *SessionState
	// SessionCache is the server session-ID cache. When nil one is
	// created lazily and shared by all Server calls using this
	// Config. Share one cache (or one SessionTicketKey) across
	// Configs to resume across them.
	SessionCache *SessionCache
	// SessionTicketKey encrypts stateless session tickets. When nil
	// a random key is generated lazily per Config. Set the same key
	// on every server instance that must accept each other's
	// tickets. Any length is accepted; it is hashed to 32 bytes.
	SessionTicketKey []byte
	// SessionTicketsDisabled stops the client requesting tickets
	// and the server issuing/accepting them. Session-ID resumption
	// still works unless DisableSessionResumption is set.
	SessionTicketsDisabled bool
	// DisableSessionResumption disables both ticket and session-ID
	// resumption on this endpoint.
	DisableSessionResumption bool
	// SessionTicketLifetime bounds ticket/session-ID validity on the
	// server. Default 24h.
	SessionTicketLifetime time.Duration

	// MaxVersion is VersionDTLS12 (default when zero) or
	// VersionDTLS13. DTLS 1.3 is opt-in: with MaxVersion =
	// VersionDTLS13 the client offers supported_versions
	// [1.3, 1.2] and a server with MaxVersion = VersionDTLS13
	// negotiates the DTLS 1.3 subset in DTLS13.md; a 1.2-only
	// server still gets a 1.2 handshake from such a client.
	MaxVersion uint16
	// MinVersion, when VersionDTLS13, refuses DTLS 1.2 entirely
	// (client offers only 1.3 suites/versions; server rejects a
	// ClientHello without supported_versions 1.3). Requires
	// MaxVersion = VersionDTLS13.
	MinVersion uint16
	// EnableConnectionID negotiates connection IDs (RFC 9146 for
	// 1.2, RFC 9147 for 1.3). ConnectionID, when set, is the exact
	// CID this endpoint asks the peer to stamp on records sent to
	// it (and implies EnableConnectionID); when empty an 8-byte
	// random CID is generated per connection. CIDs are negotiated
	// only when both endpoints enable them.
	EnableConnectionID bool
	ConnectionID       []byte
	// DisableEncryptThenMAC turns off encrypt-then-MAC (RFC 7366)
	// for CBC suites; by default it is offered and negotiated
	// whenever a CBC suite is selected.
	DisableEncryptThenMAC bool
	// DisableRenegotiation refuses DTLS 1.2 renegotiation (client
	// Renegotiate and server HelloRequest / peer ClientHello).
	// Secure renegotiation (RFC 5746) is required either way.
	DisableRenegotiation bool
	// RequestOCSPStapling makes the client send status_request
	// (RFC 6066) in DTLS 1.2 and validate a stapled response when
	// one arrives (see Conn.OCSPResponse / OCSPStatus).
	RequestOCSPStapling bool
	// RequireOCSPStapling additionally fails the client handshake
	// when no valid stapled OCSP response is received. Implies
	// RequestOCSPStapling.
	RequireOCSPStapling bool
	// OCSPStaple is a DER OCSPResponse the server staples when the
	// client requests status_request and a certificate suite is
	// selected. When empty, the selected certificate's
	// tls.Certificate.OCSPStaple is used if set.
	OCSPStaple []byte
	// DisableHelloRetryCookie turns off the DTLS 1.3
	// HelloRetryRequest cookie exchange (on by default: the
	// server answers the first ClientHello with a stateless
	// cookie HRR before doing key-share work).
	DisableHelloRetryCookie bool

	// CipherSuites is the preference order. Defaults: ECDHE suites
	// when certificates are configured (or, on the client, when no
	// PSK is set), plus PSK suites when a PSK is configured. Unknown
	// or unusable values are ignored.
	CipherSuites []uint16
	// HandshakeTimeout bounds the whole handshake. Default 60s.
	HandshakeTimeout time.Duration
	// RetransmitInterval is the initial flight retransmission timer;
	// it doubles on each retransmit up to 60s. Default 1s (RFC 6347).
	RetransmitInterval time.Duration
	// CookieSecret keys the HelloVerifyRequest cookie HMAC. When nil
	// a random secret is generated per Server call. Set it to share
	// cookie validation across server instances.
	CookieSecret []byte
	// MaxHandshakeFragment caps handshake body bytes per fragment
	// record. Default 1024. Mainly useful for tests and small-MTU
	// links.
	MaxHandshakeFragment int

	mu         sync.Mutex
	lazyCache  *SessionCache
	lazyTktKey []byte

	// Test hooks (unexported): restrict DTLS 1.3 key_share groups
	// offered by the client, and PSK key-exchange modes offered.
	keyShareGroups []uint16
	pskModes13     []byte
}

func isPSKSuite(suite uint16) bool {
	switch suite {
	case CipherPSKWithAES128GCMSHA256, CipherPSKWithAES256GCMSHA384,
		CipherPSKWithChaCha20Poly1305SHA256,
		CipherPSKWithAES128CBCSHA256, CipherPSKWithAES256CBCSHA384:
		return true
	}
	return false
}
func isECDSASuite(suite uint16) bool {
	switch suite {
	case CipherECDHEECDSAWithAES128GCMSHA256, CipherECDHEECDSAWithAES256GCMSHA384,
		CipherECDHEECDSAWithChaCha20Poly1305SHA256,
		CipherECDHEECDSAWithAES128CBCSHA256, CipherECDHEECDSAWithAES256CBCSHA384:
		return true
	}
	return false
}
func isRSASuite(suite uint16) bool {
	// ECDHE-RSA suites (DHE-RSA is isDHESuite; both need an RSA cert).
	switch suite {
	case CipherECDHERSAWithAES128GCMSHA256, CipherECDHERSAWithAES256GCMSHA384,
		CipherECDHERSAWithChaCha20Poly1305SHA256,
		CipherECDHERSAWithAES128CBCSHA256, CipherECDHERSAWithAES256CBCSHA384:
		return true
	}
	return false
}
func isDHESuite(suite uint16) bool {
	switch suite {
	case CipherDHERSAWithAES128GCMSHA256, CipherDHERSAWithAES256GCMSHA384,
		CipherDHERSAWithChaCha20Poly1305SHA256,
		CipherDHERSAWithAES128CBCSHA256, CipherDHERSAWithAES256CBCSHA256:
		return true
	}
	return false
}

// isCertSuite reports whether the suite authenticates with a
// certificate (ECDHE-ECDSA, ECDHE-RSA or DHE-RSA).
func isCertSuite(suite uint16) bool {
	return isECDSASuite(suite) || isRSASuite(suite) || isDHESuite(suite)
}

// certKindForSuite is the leaf key kind a certificate suite needs.
func certKindForSuite(suite uint16) string {
	if isECDSASuite(suite) {
		return "ecdsa"
	}
	return "rsa"
}

func isDTLS13Suite(suite uint16) bool {
	return suite == CipherTLSAES128GCMSHA256 || suite == CipherTLSAES256GCMSHA384 ||
		suite == CipherTLSChaCha20Poly1305SHA256
}

func isKnownSuite(suite uint16) bool {
	if isDTLS13Suite(suite) {
		return true
	}
	_, ok := paramsFor(suite)
	return ok
}

// cidEnabled reports whether this config negotiates connection IDs.
func (cfg *Config) cidEnabled() bool {
	return cfg != nil && (cfg.EnableConnectionID || len(cfg.ConnectionID) > 0)
}

// localCIDFor returns the CID this endpoint wants to receive, or nil
// when CIDs are disabled. A configured ConnectionID is used verbatim;
// otherwise 8 random bytes are generated.
func (cfg *Config) localCIDFor() []byte {
	if !cfg.cidEnabled() {
		return nil
	}
	if len(cfg.ConnectionID) > 0 {
		return append([]byte(nil), cfg.ConnectionID...)
	}
	cid, err := randomBytes(8)
	if err != nil {
		return nil
	}
	return cid
}

// suites returns the configured suites filtered to known ones, or the
// default set for a client with this Config. Kept for internal and
// test use; clientSuites/serverSuites refine by usability.
func (cfg *Config) suites() []uint16 { return cfg.clientSuites() }

func (cfg *Config) configuredSuites() []uint16 {
	if cfg == nil || len(cfg.CipherSuites) == 0 {
		return nil
	}
	var out []uint16
	for _, s := range cfg.CipherSuites {
		if isKnownSuite(s) {
			out = append(out, s)
		}
	}
	return out
}

var (
	// Preference order: existing AES-GCM suites first (negotiation
	// with previously-working peers is unchanged), then ChaCha,
	// DHE, and CBC last.
	ecdheSuites = []uint16{
		CipherECDHEECDSAWithAES128GCMSHA256, CipherECDHERSAWithAES128GCMSHA256,
		CipherECDHEECDSAWithAES256GCMSHA384, CipherECDHERSAWithAES256GCMSHA384,
		CipherECDHEECDSAWithChaCha20Poly1305SHA256, CipherECDHERSAWithChaCha20Poly1305SHA256,
		CipherDHERSAWithAES128GCMSHA256, CipherDHERSAWithAES256GCMSHA384,
		CipherDHERSAWithChaCha20Poly1305SHA256,
		CipherECDHEECDSAWithAES128CBCSHA256, CipherECDHERSAWithAES128CBCSHA256,
		CipherECDHEECDSAWithAES256CBCSHA384, CipherECDHERSAWithAES256CBCSHA384,
		CipherDHERSAWithAES128CBCSHA256, CipherDHERSAWithAES256CBCSHA256,
	}
	pskSuites = []uint16{
		CipherPSKWithAES128GCMSHA256, CipherPSKWithAES256GCMSHA384,
		CipherPSKWithChaCha20Poly1305SHA256,
		CipherPSKWithAES128CBCSHA256, CipherPSKWithAES256CBCSHA384,
	}
	dtls13Suites = []uint16{
		CipherTLSAES128GCMSHA256, CipherTLSChaCha20Poly1305SHA256, CipherTLSAES256GCMSHA384,
	}
)

func (cfg *Config) clientSuites() []uint16 {
	if cfg == nil {
		return append([]uint16(nil), pskSuites...)
	}
	if conf := cfg.configuredSuites(); conf != nil {
		var out []uint16
		for _, s := range conf {
			if isDTLS13Suite(s) {
				continue // offered via suites13, not as a 1.2 suite
			}
			if isPSKSuite(s) && len(cfg.PSK) == 0 {
				continue // cannot use a PSK suite without a PSK
			}
			out = append(out, s)
		}
		return out
	}
	var out []uint16
	if len(cfg.Certificates) > 0 || len(cfg.PSK) == 0 {
		out = append(out, ecdheSuites...)
	}
	if len(cfg.PSK) > 0 {
		out = append(out, pskSuites...)
	}
	return out
}

func (cfg *Config) serverSuites() []uint16 {
	if conf := cfg.configuredSuites(); conf != nil {
		var out []uint16
		for _, s := range conf {
			if !isDTLS13Suite(s) {
				out = append(out, s)
			}
		}
		return out
	}
	var out []uint16
	if len(cfg.Certificates) > 0 || cfg.GetCertificate != nil {
		out = append(out, ecdheSuites...)
	}
	if len(cfg.PSK) > 0 || cfg.GetPSK != nil {
		out = append(out, pskSuites...)
	}
	return out
}

// suites13 is the DTLS 1.3 suite preference list: the configured
// 1.3 suites in CipherSuites order, or the default list.
func (cfg *Config) suites13() []uint16 {
	if conf := cfg.configuredSuites(); conf != nil {
		var out []uint16
		for _, s := range conf {
			if isDTLS13Suite(s) {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
		// CipherSuites named only 1.2 suites: no 1.3 suite is
		// usable, so 1.3 cannot be negotiated.
		return nil
	}
	return append([]uint16(nil), dtls13Suites...)
}

func (cfg *Config) ticketLifetime() time.Duration {
	if cfg != nil && cfg.SessionTicketLifetime > 0 {
		return cfg.SessionTicketLifetime
	}
	return 24 * time.Hour
}

func (cfg *Config) sessionCache() *SessionCache {
	if cfg.SessionCache != nil {
		return cfg.SessionCache
	}
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	if cfg.lazyCache == nil {
		cfg.lazyCache = NewSessionCache(1024)
	}
	return cfg.lazyCache
}

func (cfg *Config) ticketKey() []byte {
	if len(cfg.SessionTicketKey) > 0 {
		h := sha256.Sum256(cfg.SessionTicketKey)
		return h[:]
	}
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	if cfg.lazyTktKey == nil {
		k, err := randomBytes(32)
		if err != nil {
			// crypto/rand failure is effectively unreachable; a zero
			// key still authenticates tickets within this process.
			k = make([]byte, 32)
		}
		cfg.lazyTktKey = k
	}
	return cfg.lazyTktKey
}

func (cfg *Config) handshakeTimeout() time.Duration {
	if cfg != nil && cfg.HandshakeTimeout > 0 {
		return cfg.HandshakeTimeout
	}
	return 60 * time.Second
}

func (cfg *Config) retransmitInterval() time.Duration {
	if cfg != nil && cfg.RetransmitInterval > 0 {
		return cfg.RetransmitInterval
	}
	return time.Second
}

func (cfg *Config) maxFragment() int {
	if cfg != nil && cfg.MaxHandshakeFragment > 0 {
		return cfg.MaxHandshakeFragment
	}
	return defaultFragment
}

type cipherKind int

const (
	cipherGCM cipherKind = iota
	cipherChaCha
	cipherCBC
)

type suiteParams struct {
	keyLen  int
	macLen  int // CBC only; 0 for AEAD
	ivLen   int // GCM salt 4, ChaCha fixed IV 12, CBC IV 16
	kind    cipherKind
	newHash func() hash.Hash
}

func paramsFor(suite uint16) (suiteParams, bool) {
	switch suite {
	case CipherPSKWithAES128GCMSHA256, CipherECDHEECDSAWithAES128GCMSHA256,
		CipherECDHERSAWithAES128GCMSHA256, CipherDHERSAWithAES128GCMSHA256:
		return suiteParams{keyLen: 16, ivLen: gcmSaltLen, kind: cipherGCM, newHash: sha256.New}, true
	case CipherPSKWithAES256GCMSHA384, CipherECDHEECDSAWithAES256GCMSHA384,
		CipherECDHERSAWithAES256GCMSHA384, CipherDHERSAWithAES256GCMSHA384:
		return suiteParams{keyLen: 32, ivLen: gcmSaltLen, kind: cipherGCM, newHash: sha512.New384}, true
	case CipherECDHERSAWithChaCha20Poly1305SHA256, CipherECDHEECDSAWithChaCha20Poly1305SHA256,
		CipherDHERSAWithChaCha20Poly1305SHA256, CipherPSKWithChaCha20Poly1305SHA256:
		return suiteParams{keyLen: 32, ivLen: 12, kind: cipherChaCha, newHash: sha256.New}, true
	case CipherECDHEECDSAWithAES128CBCSHA256, CipherECDHERSAWithAES128CBCSHA256,
		CipherDHERSAWithAES128CBCSHA256, CipherPSKWithAES128CBCSHA256:
		return suiteParams{keyLen: 16, macLen: 32, ivLen: 16, kind: cipherCBC, newHash: sha256.New}, true
	case CipherECDHEECDSAWithAES256CBCSHA384, CipherECDHERSAWithAES256CBCSHA384,
		CipherPSKWithAES256CBCSHA384:
		return suiteParams{keyLen: 32, macLen: 48, ivLen: 16, kind: cipherCBC, newHash: sha512.New384}, true
	case CipherDHERSAWithAES256CBCSHA256:
		// PRF/MAC hash is SHA-256 for this suite (RFC 5246).
		return suiteParams{keyLen: 32, macLen: 32, ivLen: 16, kind: cipherCBC, newHash: sha256.New}, true
	}
	return suiteParams{}, false
}

// --- PRF and key derivation (RFC 5246 §5, RFC 4279 §2) ---

func prf(newHash func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	labelSeed := make([]byte, 0, len(label)+len(seed))
	labelSeed = append(labelSeed, label...)
	labelSeed = append(labelSeed, seed...)
	out := make([]byte, 0, length)
	a := labelSeed
	for len(out) < length {
		mac := hmac.New(newHash, secret)
		mac.Write(a)
		a = mac.Sum(nil)
		mac = hmac.New(newHash, secret)
		mac.Write(a)
		mac.Write(labelSeed)
		out = mac.Sum(out)
	}
	return out[:length]
}

// pskPremaster builds the RFC 4279 premaster secret: a zero string the
// same length as the PSK, then the PSK, each length-prefixed.
func pskPremaster(psk []byte) []byte {
	out := make([]byte, 0, 4+2*len(psk))
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(psk)))
	out = append(out, l[:]...)
	out = append(out, make([]byte, len(psk))...)
	out = append(out, l[:]...)
	out = append(out, psk...)
	return out
}

type keyMaterial struct {
	clientKey, serverKey []byte
	clientMAC, serverMAC []byte // CBC only
	clientIV, serverIV   []byte // GCM salt / ChaCha IV / CBC IV
}

// deriveKeys expands the TLS 1.2 key block: client MAC, server MAC,
// client key, server key, client IV, server IV (RFC 5246 §6.3).
func deriveKeys(suite uint16, master, clientRandom, serverRandom []byte) keyMaterial {
	p, _ := paramsFor(suite)
	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	block := prf(p.newHash, master, "key expansion", seed,
		2*p.macLen+2*p.keyLen+2*p.ivLen)
	km := keyMaterial{}
	off := 0
	take := func(n int) []byte {
		b := block[off : off+n]
		off += n
		return b
	}
	km.clientMAC = take(p.macLen)
	km.serverMAC = take(p.macLen)
	km.clientKey = take(p.keyLen)
	km.serverKey = take(p.keyLen)
	km.clientIV = take(p.ivLen)
	km.serverIV = take(p.ivLen)
	return km
}

func masterSecret(suite uint16, psk, clientRandom, serverRandom, sessionHash []byte, ems bool) []byte {
	return masterFromPremaster(suite, pskPremaster(psk), clientRandom, serverRandom, sessionHash, ems)
}

// masterFromPremaster is the TLS 1.2 PRF key schedule shared by PSK
// (premaster per RFC 4279) and ECDHE (premaster = ECDH shared secret).
func masterFromPremaster(suite uint16, premaster, clientRandom, serverRandom, sessionHash []byte, ems bool) []byte {
	p, _ := paramsFor(suite)
	if ems {
		return prf(p.newHash, premaster, "extended master secret", sessionHash, masterSecretLen)
	}
	seed := append(append([]byte{}, clientRandom...), serverRandom...)
	return prf(p.newHash, premaster, "master secret", seed, masterSecretLen)
}

func finishedVerifyData(suite uint16, master []byte, client bool, transcript []byte) []byte {
	p, _ := paramsFor(suite)
	h := p.newHash()
	h.Write(transcript)
	label := "server finished"
	if client {
		label = "client finished"
	}
	return prf(p.newHash, master, label, h.Sum(nil), verifyDataLen)
}

func sessionHash(suite uint16, transcript []byte) []byte {
	p, _ := paramsFor(suite)
	h := p.newHash()
	h.Write(transcript)
	return h.Sum(nil)
}

// --- Replay window (RFC 6347 §4.1.2.6) ---

type replayWindow struct {
	max    uint64
	bitmap uint64 // bit i set => seq max-i seen
	seen   bool
}

// check reports whether seq is acceptable (not a replay, not too old).
// It does not mark seq; call mark only after authentication succeeds.
func (w *replayWindow) check(seq uint64) bool {
	if !w.seen || seq > w.max {
		return true
	}
	diff := w.max - seq
	if diff >= 64 {
		return false
	}
	return w.bitmap&(1<<diff) == 0
}

func (w *replayWindow) mark(seq uint64) {
	if !w.seen {
		w.seen, w.max, w.bitmap = true, seq, 1
		return
	}
	if seq > w.max {
		shift := seq - w.max
		if shift >= 64 {
			w.bitmap = 0
		} else {
			w.bitmap <<= shift
		}
		w.max = seq
		w.bitmap |= 1
		return
	}
	w.bitmap |= 1 << (w.max - seq)
}

// --- Handshake messages and reassembly ---

type hsMessage struct {
	typ  byte
	seq  uint16
	body []byte
}

// canonical returns the unfragmented handshake encoding used for the
// Finished/EMS transcript hash.
func (m hsMessage) canonical() []byte {
	out := make([]byte, handshakeHdrLen+len(m.body))
	out[0] = m.typ
	putUint24(out[1:4], len(m.body))
	binary.BigEndian.PutUint16(out[4:6], m.seq)
	putUint24(out[6:9], 0)
	putUint24(out[9:12], len(m.body))
	copy(out[handshakeHdrLen:], m.body)
	return out
}

func putUint24(b []byte, v int) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}

func uint24(b []byte) int {
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

// fragments splits the message body into fragment payloads of at most
// maxFrag body bytes each.
func (m hsMessage) fragments(maxFrag int) [][]byte {
	if maxFrag <= 0 {
		maxFrag = defaultFragment
	}
	var out [][]byte
	for off := 0; ; off += maxFrag {
		end := off + maxFrag
		if end > len(m.body) {
			end = len(m.body)
		}
		frag := make([]byte, handshakeHdrLen+(end-off))
		frag[0] = m.typ
		putUint24(frag[1:4], len(m.body))
		binary.BigEndian.PutUint16(frag[4:6], m.seq)
		putUint24(frag[6:9], off)
		putUint24(frag[9:12], end-off)
		copy(frag[handshakeHdrLen:], m.body[off:end])
		out = append(out, frag)
		if end == len(m.body) {
			return out
		}
	}
}

type partialMessage struct {
	typ    byte
	total  int
	buf    []byte
	filled []bool
	got    int
}

// reassembler collects handshake fragments and delivers complete
// messages in message_seq order starting from nextSeq.
type reassembler struct {
	nextSeq   uint16
	partials  map[uint16]*partialMessage
	completed map[uint16]hsMessage
	ready     []hsMessage
}

func newReassembler(firstSeq uint16) *reassembler {
	return &reassembler{
		nextSeq:   firstSeq,
		partials:  make(map[uint16]*partialMessage),
		completed: make(map[uint16]hsMessage),
	}
}

// feed consumes one handshake record payload, which may contain several
// fragments. It returns duplicate=true if any fragment belonged to an
// already-delivered (or already-complete) message, signalling that the
// peer retransmitted a flight we have already processed.
func (r *reassembler) feed(payload []byte) (duplicate bool, err error) {
	for len(payload) > 0 {
		if len(payload) < handshakeHdrLen {
			return duplicate, errors.New("dtls: short handshake fragment header")
		}
		typ := payload[0]
		total := uint24(payload[1:4])
		seq := binary.BigEndian.Uint16(payload[4:6])
		off := uint24(payload[6:9])
		flen := uint24(payload[9:12])
		if total > maxHandshakeLen || off+flen > total {
			return duplicate, fmt.Errorf("dtls: invalid handshake fragment (total %d off %d len %d)", total, off, flen)
		}
		if len(payload) < handshakeHdrLen+flen {
			return duplicate, errors.New("dtls: truncated handshake fragment")
		}
		fragBody := payload[handshakeHdrLen : handshakeHdrLen+flen]
		payload = payload[handshakeHdrLen+flen:]

		if seq < r.nextSeq {
			duplicate = true
			continue
		}
		if _, done := r.completed[seq]; done {
			duplicate = true
			continue
		}
		pm, ok := r.partials[seq]
		if !ok {
			pm = &partialMessage{typ: typ, total: total, buf: make([]byte, total), filled: make([]bool, total)}
			r.partials[seq] = pm
		} else if pm.typ != typ || pm.total != total {
			return duplicate, errors.New("dtls: inconsistent handshake fragments")
		}
		newBytes := 0
		for i, b := range fragBody {
			if !pm.filled[off+i] {
				pm.filled[off+i] = true
				pm.buf[off+i] = b
				newBytes++
			}
		}
		if newBytes == 0 && flen > 0 {
			duplicate = true
		}
		pm.got += newBytes
		if pm.got == pm.total {
			delete(r.partials, seq)
			r.completed[seq] = hsMessage{typ: pm.typ, seq: seq, body: pm.buf}
			for {
				msg, ok := r.completed[r.nextSeq]
				if !ok {
					break
				}
				delete(r.completed, r.nextSeq)
				r.nextSeq++
				r.ready = append(r.ready, msg)
			}
		}
	}
	return duplicate, nil
}

func (r *reassembler) pop() (hsMessage, bool) {
	if len(r.ready) == 0 {
		return hsMessage{}, false
	}
	m := r.ready[0]
	r.ready = r.ready[1:]
	return m, true
}

// --- Records and Conn ---

type record struct {
	typ     byte
	version uint16
	epoch   uint16
	seq     uint64 // 48-bit
	payload []byte // plaintext for epoch 0; protected bytes otherwise
	cid     []byte // RFC 9146 CID carried by this record, if any
	src     net.Addr
	raw     []byte // contentUnified13: unparsed DTLS 1.3 ciphertext record
}

// flightRecord is one record of a handshake flight, kept in plaintext
// so retransmission can re-encode it with a fresh sequence number.
type flightRecord struct {
	typ     byte
	epoch   uint16
	version uint16 // 0 => versionDTLS12
	payload []byte
}

type flight []flightRecord

// Conn is a DTLS connection (1.2, or the 1.3 subset when negotiated).
// It implements net.Conn; see RecordConn for record-boundary access.
type Conn struct {
	pc       net.PacketConn
	peer     net.Addr
	cfg      *Config
	isClient bool

	suite  uint16
	master []byte
	ems    bool

	clientRandom []byte
	serverRandom []byte
	serverName   string // SNI sent (client) or received (server)

	negotiatedProtocol string
	srtpProfile        uint16
	srtpSelected       bool
	heartbeatMode      HeartbeatMode // mode we advertised
	heartbeatPeerMode  HeartbeatMode // mode the peer advertised
	heartbeatOK        bool          // extension negotiated both ways
	didResume          bool

	peerCertificates []*x509.Certificate
	verifiedChains   [][]*x509.Certificate
	sessionState     *SessionState
	pendingTicket    []byte
	pendingTicketTTL uint32

	hbMu        sync.Mutex
	hbResponses [][]byte

	// DTLS 1.2 record protection. Epochs advance on renegotiation;
	// pending keys are the next epoch's, installed at
	// ClientKeyExchange and promoted after Finished.
	curWriteKeys, curReadKeys   *recordKeys
	pendWriteKeys, pendReadKeys *recordKeys
	writeEpoch, readEpoch       uint16
	keysReady                   bool
	etm                         bool // encrypt-then-MAC negotiated (CBC)

	// Connection IDs (both versions). localCID is what the peer
	// stamps on records to us; peerCID is what we stamp on records
	// to the peer. cidNegotiated gates enforcement/sending.
	localCID, peerCID []byte
	sparePeerCIDs     [][]byte
	cidNegotiated     bool
	cidOffered        bool   // peer offered connection_id (server side)
	offeredPeerCID    []byte // CID the client asked us to send to it
	etmOffered        bool

	// OCSP stapling (1.2; also 1.3 certificate-entry extension).
	ocspRequested bool
	ocspExpected  bool
	ocspResponse  []byte
	ocspInfo      *OCSPStatusInfo
	ocspStaple    []byte // server: staple to send, decided at ServerHello

	// Secure renegotiation (1.2).
	secureReneg        bool
	prevClientFinished []byte
	prevServerFinished []byte
	renegotiating      bool

	version uint16 // negotiated: versionDTLS12 or versionDTLS13
	v13     *state13
	sendSeq uint16 // next handshake message_seq we send (both versions)

	writeMu  sync.Mutex
	writeSeq map[uint16]uint64 // per epoch (1.2; epoch 0 plaintext too)
	replays  map[uint16]*replayWindow

	recordQueue []record // parsed records from received datagrams
	// recordQueueApp holds whole app-data records buffered during a
	// handshake/renegotiation, for RecordConn boundary preservation.
	recordQueueApp [][]byte
	pendingEnc     []record // epoch-1 records received before keys were ready
	readBuf        []byte   // decrypted app data not yet returned by Read
	reasm          *reassembler

	lastFlight    flight
	lastResend    time.Time
	handshakeDone bool

	mu            sync.Mutex
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
}

var _ net.Conn = (*Conn)(nil)

func (c *Conn) LocalAddr() net.Addr  { return c.pc.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.peer }

// CipherSuite returns the negotiated cipher suite.
func (c *Conn) CipherSuite() uint16 { return c.suite }

// NegotiatedProtocol returns the ALPN protocol selected, or "".
func (c *Conn) NegotiatedProtocol() string { return c.negotiatedProtocol }

// ServerName returns the SNI name sent by the client or received by
// the server, or "".
func (c *Conn) ServerName() string { return c.serverName }

// DidResume reports whether this connection resumed a previous
// session (abbreviated handshake).
func (c *Conn) DidResume() bool { return c.didResume }

// PeerCertificates returns the peer's certificate chain, leaf first,
// or nil for PSK / resumed connections without a stored chain. On a
// resumed connection it is the chain from the original handshake
// when the client supplied it in its SessionState.
func (c *Conn) PeerCertificates() []*x509.Certificate { return c.peerCertificates }

// SelectedSRTPProfile returns the negotiated DTLS-SRTP protection
// profile and whether use_srtp was negotiated.
func (c *Conn) SelectedSRTPProfile() (uint16, bool) { return c.srtpProfile, c.srtpSelected }

// Version returns the negotiated DTLS version
// (VersionDTLS12 or VersionDTLS13).
func (c *Conn) Version() uint16 {
	if c.version != 0 {
		return c.version
	}
	return VersionDTLS12
}

// LocalConnectionID returns the CID the peer stamps on records sent
// to us, or nil when connection IDs were not negotiated.
func (c *Conn) LocalConnectionID() []byte {
	if !c.cidNegotiated {
		return nil
	}
	return append([]byte(nil), c.localCID...)
}

// PeerConnectionID returns the CID we stamp on records sent to the
// peer, or nil when connection IDs were not negotiated.
func (c *Conn) PeerConnectionID() []byte {
	if !c.cidNegotiated {
		return nil
	}
	return append([]byte(nil), c.peerCID...)
}

// OCSPResponse returns the stapled OCSP response DER received from
// the server (DTLS 1.2 status_request), or nil.
func (c *Conn) OCSPResponse() []byte { return append([]byte(nil), c.ocspResponse...) }

// OCSPStatus returns the parsed/validated stapled OCSP status, or
// nil when no staple was received.
func (c *Conn) OCSPStatus() *OCSPStatusInfo { return c.ocspInfo }

// SessionState returns resumption state for a future connection
// (Config.ClientSession), or nil when resumption is disabled or no
// session ID/ticket was issued. The state contains the master
// secret: treat it as a credential.
func (c *Conn) SessionState() *SessionState {
	if c.sessionState == nil {
		return nil
	}
	return c.sessionState.clone()
}

// ConnectionState summarises the negotiated connection.
type ConnectionState struct {
	Version            uint16
	CipherSuite        uint16
	NegotiatedProtocol string
	ServerName         string
	DidResume          bool
	PeerCertificates   []*x509.Certificate
	VerifiedChains     [][]*x509.Certificate
	SRTPProfile        uint16
	SRTPSelected       bool
	Heartbeat          bool // heartbeat extension negotiated
	LocalConnectionID  []byte
	PeerConnectionID   []byte
	OCSPResponse       []byte // stapled OCSP response, if any (1.2)
}

func (c *Conn) ConnectionState() ConnectionState {
	version := c.version
	if version == 0 {
		version = versionDTLS12
	}
	return ConnectionState{
		Version: version, CipherSuite: c.suite,
		NegotiatedProtocol: c.negotiatedProtocol, ServerName: c.serverName,
		DidResume: c.didResume, PeerCertificates: c.peerCertificates,
		VerifiedChains: c.verifiedChains, SRTPProfile: c.srtpProfile,
		SRTPSelected: c.srtpSelected, Heartbeat: c.heartbeatOK,
		LocalConnectionID: c.LocalConnectionID(), PeerConnectionID: c.PeerConnectionID(),
		OCSPResponse: c.OCSPResponse(),
	}
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline, c.writeDeadline = t, t
	c.mu.Unlock()
	return c.pc.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return c.pc.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.pc.SetWriteDeadline(t)
}

func (c *Conn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// Close sends a close_notify alert (best effort) and closes the
// underlying PacketConn.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	if c.handshakeDone && c.v13 != nil {
		_ = c.send13(contentAlert, []byte{1, alertCloseNotify})
	} else if c.handshakeDone && c.keysReady {
		_ = c.sendFlight(flight{{typ: contentAlert, epoch: c.writeEpoch, payload: []byte{1, alertCloseNotify}}})
	}
	return c.pc.Close()
}

// recordKeys is one direction's DTLS 1.2 record protection state.
type recordKeys struct {
	kind   cipherKind
	aead   cipher.AEAD // GCM or ChaCha20-Poly1305
	key    []byte      // CBC key
	macKey []byte      // CBC MAC key
	iv     []byte      // GCM salt / ChaCha fixed IV / CBC key-block IV
	params suiteParams
}

func makeRecordKeys(suite uint16, key, macKey, iv []byte) (*recordKeys, error) {
	p, _ := paramsFor(suite)
	rk := &recordKeys{kind: p.kind, key: key, macKey: macKey, iv: iv, params: p}
	switch p.kind {
	case cipherGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		if rk.aead, err = cipher.NewGCM(block); err != nil {
			return nil, err
		}
	case cipherChaCha:
		aead, err := newChaChaPoly1305(key)
		if err != nil {
			return nil, err
		}
		rk.aead = aead
	}
	return rk, nil
}

// setKeys installs the first epoch's keys (epoch 1).
func (c *Conn) setKeys(km keyMaterial) error {
	return c.installKeys(km, false)
}

// setPendingKeys installs the next epoch's keys during renegotiation.
func (c *Conn) setPendingKeys(km keyMaterial) error {
	return c.installKeys(km, true)
}

func (c *Conn) installKeys(km keyMaterial, pending bool) error {
	var wKey, rKey, wMAC, rMAC, wIV, rIV []byte
	if c.isClient {
		wKey, rKey = km.clientKey, km.serverKey
		wMAC, rMAC = km.clientMAC, km.serverMAC
		wIV, rIV = km.clientIV, km.serverIV
	} else {
		wKey, rKey = km.serverKey, km.clientKey
		wMAC, rMAC = km.serverMAC, km.clientMAC
		wIV, rIV = km.serverIV, km.clientIV
	}
	wk, err := makeRecordKeys(c.suite, wKey, wMAC, wIV)
	if err != nil {
		return err
	}
	rk, err := makeRecordKeys(c.suite, rKey, rMAC, rIV)
	if err != nil {
		return err
	}
	if pending {
		c.pendWriteKeys, c.pendReadKeys = wk, rk
	} else {
		c.curWriteKeys, c.curReadKeys = wk, rk
		if c.writeEpoch == 0 {
			c.writeEpoch, c.readEpoch = 1, 1
		}
		c.keysReady = true
	}
	return nil
}

func (c *Conn) keysForWriteEpoch(epoch uint16) *recordKeys {
	switch {
	case epoch == c.writeEpoch:
		return c.curWriteKeys
	case epoch == c.writeEpoch+1:
		return c.pendWriteKeys
	}
	return nil
}

func (c *Conn) keysForReadEpoch(epoch uint16) *recordKeys {
	switch {
	case epoch == c.readEpoch:
		return c.curReadKeys
	case epoch == c.readEpoch+1:
		return c.pendReadKeys
	}
	return nil
}

// promoteWriteKeys / promoteReadKeys advance to the pending epoch
// after a renegotiation Finished flight is sent / verified.
func (c *Conn) promoteWriteKeys() {
	if c.pendWriteKeys != nil {
		c.curWriteKeys, c.pendWriteKeys = c.pendWriteKeys, nil
		c.writeEpoch++
	}
}

func (c *Conn) promoteReadKeys() {
	if c.pendReadKeys != nil {
		c.curReadKeys, c.pendReadKeys = c.pendReadKeys, nil
		c.readEpoch++
	}
}

func (c *Conn) replayFor(epoch uint16) *replayWindow {
	if c.replays == nil {
		c.replays = make(map[uint16]*replayWindow)
	}
	w, ok := c.replays[epoch]
	if !ok {
		w = &replayWindow{}
		c.replays[epoch] = w
	}
	return w
}

func (c *Conn) nextWriteSeq(epoch uint16) uint64 {
	if c.writeSeq == nil {
		c.writeSeq = make(map[uint16]uint64)
	}
	seq := c.writeSeq[epoch]
	c.writeSeq[epoch]++
	return seq
}

// cidAAD builds the RFC 9146 §5 additional data / MAC prefix for a
// CID record: seq_num_placeholder || tls12_cid || cid_length ||
// tls12_cid || version || epoch || sequence_number || cid || length.
func cidAAD(version, epoch uint16, seq uint64, cid []byte, length int) []byte {
	aad := make([]byte, 0, 8+1+1+1+2+2+6+len(cid)+2)
	for i := 0; i < 8; i++ {
		aad = append(aad, 0xff)
	}
	aad = append(aad, contentTLS12CID, byte(len(cid)), contentTLS12CID)
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], version)
	aad = append(aad, tmp[:]...)
	binary.BigEndian.PutUint16(tmp[:], epoch)
	aad = append(aad, tmp[:]...)
	var seq48 [6]byte
	putUint48(seq48[:], seq)
	aad = append(aad, seq48[:]...)
	aad = append(aad, cid...)
	binary.BigEndian.PutUint16(tmp[:], uint16(length))
	aad = append(aad, tmp[:]...)
	return aad
}

// protectRecord encrypts content (already inner-wrapped when CID is
// in use) under rk. typ is the outer content type; cid is nil for a
// plain RFC 6347 record.
func (c *Conn) protectRecord(rk *recordKeys, epoch uint16, seq uint64, typ byte, version uint16, content, cid []byte) ([]byte, error) {
	aadFor := func(plainLen int) []byte {
		if cid != nil {
			return cidAAD(version, epoch, seq, cid, plainLen)
		}
		return recordAAD(epoch, seq, typ, version, plainLen)
	}
	switch rk.kind {
	case cipherGCM:
		explicit := make([]byte, explicitNonceLen)
		binary.BigEndian.PutUint16(explicit[0:2], epoch)
		putUint48(explicit[2:8], seq)
		nonce := append(append([]byte{}, rk.iv...), explicit...)
		ct := rk.aead.Seal(nil, nonce, content, aadFor(len(content)))
		return append(explicit, ct...), nil
	case cipherChaCha:
		// RFC 7905: nonce = fixed IV XOR (epoch||seq) right-aligned.
		nonce := append([]byte(nil), rk.iv...)
		var es [8]byte
		binary.BigEndian.PutUint16(es[0:2], epoch)
		putUint48(es[2:8], seq)
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= es[i]
		}
		return rk.aead.Seal(nil, nonce, content, aadFor(len(content))), nil
	case cipherCBC:
		return c.protectCBC(rk, epoch, seq, typ, version, content, cid)
	}
	return nil, fmt.Errorf("dtls: unknown cipher kind %d", rk.kind)
}

func (c *Conn) cbcMAC(rk *recordKeys, epoch uint16, seq uint64, typ byte, version uint16, cid, data []byte, macLenField int) []byte {
	mac := hmac.New(rk.params.newHash, rk.macKey)
	if cid != nil {
		// RFC 9146 §5 block-cipher MAC prefix; data follows.
		mac.Write(cidAAD(version, epoch, seq, cid, macLenField))
	} else {
		mac.Write(recordAAD(epoch, seq, typ, version, macLenField))
	}
	mac.Write(data)
	return mac.Sum(nil)
}

func cbcPad(content []byte) []byte {
	padLen := 16 - (len(content) % 16) // 1..16, last byte is padLen-1
	out := append(append([]byte(nil), content...), make([]byte, padLen)...)
	for i := len(content); i < len(out); i++ {
		out[i] = byte(padLen - 1)
	}
	return out
}

func (c *Conn) protectCBC(rk *recordKeys, epoch uint16, seq uint64, typ byte, version uint16, content, cid []byte) ([]byte, error) {
	block, err := aes.NewCipher(rk.key)
	if err != nil {
		return nil, err
	}
	iv, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	if c.etm {
		// Encrypt-then-MAC (RFC 7366, errata length): payload is
		// IV || ENC(content||pad) || MAC, MAC over the AAD prefix
		// with length = len(IV||ENC) followed by IV||ENC.
		padded := cbcPad(content)
		enc := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, padded)
		ivEnc := append(append([]byte{}, iv...), enc...)
		mac := c.cbcMAC(rk, epoch, seq, typ, version, cid, ivEnc, len(ivEnc))
		return append(ivEnc, mac...), nil
	}
	// MAC-then-encrypt: IV || ENC(content || MAC || pad).
	mac := c.cbcMAC(rk, epoch, seq, typ, version, cid, content, len(content))
	padded := cbcPad(append(append([]byte(nil), content...), mac...))
	enc := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, padded)
	return append(append([]byte{}, iv...), enc...), nil
}

func (c *Conn) unprotectRecord(rk *recordKeys, rec *record) ([]byte, error) {
	version := rec.version
	aadFor := func(plainLen int) []byte {
		if rec.cid != nil {
			return cidAAD(version, rec.epoch, rec.seq, rec.cid, plainLen)
		}
		return recordAAD(rec.epoch, rec.seq, rec.typ, version, plainLen)
	}
	switch rk.kind {
	case cipherGCM:
		if len(rec.payload) < explicitNonceLen+gcmTagLen {
			return nil, errors.New("dtls: short encrypted record")
		}
		explicit := rec.payload[:explicitNonceLen]
		ct := rec.payload[explicitNonceLen:]
		nonce := append(append([]byte{}, rk.iv...), explicit...)
		return rk.aead.Open(nil, nonce, ct, aadFor(len(ct)-gcmTagLen))
	case cipherChaCha:
		if len(rec.payload) < 16 {
			return nil, errors.New("dtls: short encrypted record")
		}
		nonce := append([]byte(nil), rk.iv...)
		var es [8]byte
		binary.BigEndian.PutUint16(es[0:2], rec.epoch)
		putUint48(es[2:8], rec.seq)
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= es[i]
		}
		return rk.aead.Open(nil, nonce, rec.payload, aadFor(len(rec.payload)-16))
	case cipherCBC:
		return c.unprotectCBC(rk, rec)
	}
	return nil, fmt.Errorf("dtls: unknown cipher kind %d", rk.kind)
}

func (c *Conn) unprotectCBC(rk *recordKeys, rec *record) ([]byte, error) {
	block, err := aes.NewCipher(rk.key)
	if err != nil {
		return nil, err
	}
	macLen := rk.params.macLen
	unpad := func(padded []byte) ([]byte, error) {
		if len(padded) == 0 || len(padded)%16 != 0 {
			return nil, errors.New("dtls: CBC plaintext not block aligned")
		}
		pad := int(padded[len(padded)-1]) + 1
		if pad > len(padded) {
			return nil, errors.New("dtls: CBC padding invalid")
		}
		for _, b := range padded[len(padded)-pad:] {
			if int(b) != pad-1 {
				return nil, errors.New("dtls: CBC padding invalid")
			}
		}
		return padded[:len(padded)-pad], nil
	}
	if c.etm {
		if len(rec.payload) < 16+16+macLen {
			return nil, errors.New("dtls: short CBC record")
		}
		ivEnc := rec.payload[:len(rec.payload)-macLen]
		mac := rec.payload[len(rec.payload)-macLen:]
		want := c.cbcMAC(rk, rec.epoch, rec.seq, rec.typ, rec.version, rec.cid, ivEnc, len(ivEnc))
		if subtleCompare(mac, want) != 1 {
			return nil, errors.New("dtls: CBC MAC verification failed")
		}
		iv, enc := ivEnc[:16], ivEnc[16:]
		if len(enc)%16 != 0 {
			return nil, errors.New("dtls: CBC ciphertext not block aligned")
		}
		padded := make([]byte, len(enc))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, enc)
		return unpad(padded)
	}
	if len(rec.payload) < 16+16 {
		return nil, errors.New("dtls: short CBC record")
	}
	iv, enc := rec.payload[:16], rec.payload[16:]
	if len(enc)%16 != 0 {
		return nil, errors.New("dtls: CBC ciphertext not block aligned")
	}
	padded := make([]byte, len(enc))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, enc)
	body, err := unpad(padded)
	if err != nil {
		return nil, err
	}
	if len(body) < macLen {
		return nil, errors.New("dtls: CBC plaintext shorter than MAC")
	}
	content, mac := body[:len(body)-macLen], body[len(body)-macLen:]
	want := c.cbcMAC(rk, rec.epoch, rec.seq, rec.typ, rec.version, rec.cid, content, len(content))
	if subtleCompare(mac, want) != 1 {
		return nil, errors.New("dtls: CBC MAC verification failed")
	}
	return content, nil
}

// encodeRecord serializes one DTLS 1.2 record, protecting epoch>0
// payloads (with a CID header when negotiated and the peer CID is
// non-empty). Caller must hold writeMu (sendFlight does).
func (c *Conn) encodeRecord(fr flightRecord) ([]byte, error) {
	seq := c.nextWriteSeq(fr.epoch)
	version := fr.version
	if version == 0 {
		version = versionDTLS12
	}
	typ := fr.typ
	payload := fr.payload
	var cid []byte
	if fr.epoch > 0 {
		rk := c.keysForWriteEpoch(fr.epoch)
		if rk == nil {
			return nil, fmt.Errorf("dtls: no keys for epoch %d", fr.epoch)
		}
		content := fr.payload
		if c.cidNegotiated && len(c.peerCID) > 0 {
			cid = c.peerCID
			typ = contentTLS12CID
			content = append(append([]byte(nil), fr.payload...), fr.typ)
		}
		protected, err := c.protectRecord(rk, fr.epoch, seq, typ, version, content, cid)
		if err != nil {
			return nil, err
		}
		payload = protected
	}
	out := make([]byte, 0, recordHeaderLen+len(cid)+len(payload))
	hdr := make([]byte, 11)
	hdr[0] = typ
	binary.BigEndian.PutUint16(hdr[1:3], version)
	binary.BigEndian.PutUint16(hdr[3:5], fr.epoch)
	putUint48(hdr[5:11], seq)
	out = append(out, hdr...)
	out = append(out, cid...)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	out = append(out, lb[:]...)
	out = append(out, payload...)
	return out, nil
}

func putUint48(b []byte, v uint64) {
	for i := 5; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

func uint48(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func recordAAD(epoch uint16, seq uint64, typ byte, version uint16, plainLen int) []byte {
	aad := make([]byte, 13)
	binary.BigEndian.PutUint16(aad[0:2], epoch)
	putUint48(aad[2:8], seq)
	aad[8] = typ
	binary.BigEndian.PutUint16(aad[9:11], version)
	binary.BigEndian.PutUint16(aad[11:13], uint16(plainLen))
	return aad
}

// sendFlight encodes and sends a flight, packing records into one
// datagram when they fit comfortably, else one record per datagram.
func (c *Conn) sendFlight(f flight) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var datagram []byte
	flush := func() error {
		if len(datagram) == 0 {
			return nil
		}
		_, err := c.pc.WriteTo(datagram, c.peer)
		datagram = nil
		return err
	}
	for _, fr := range f {
		enc, err := c.encodeRecord(fr)
		if err != nil {
			return err
		}
		if len(datagram)+len(enc) > 1400 {
			if err := flush(); err != nil {
				return err
			}
		}
		datagram = append(datagram, enc...)
	}
	return flush()
}

func (c *Conn) sendAlert(desc byte) {
	// Plaintext epoch-0 alert: readable by the peer even when the
	// failure is a PSK/key mismatch. Best effort only. (DTLS 1.3
	// alerts after the handshake are encrypted; sendAlert is only
	// used on handshake failure paths.)
	if c.v13 != nil && c.handshakeDone {
		_ = c.send13(contentAlert, []byte{2, desc})
		return
	}
	_ = c.sendFlight(flight{{typ: contentAlert, epoch: 0, payload: []byte{2, desc}}})
}

// decryptRecord authenticates and decrypts a protected record,
// enforcing the per-epoch replay window. For CID records it unwraps
// DTLSInnerPlaintext and rewrites rec.typ to the real content type.
// On success from a new source address with a matching CID, the peer
// address is updated (RFC 9146 §6: only after verification).
func (c *Conn) decryptRecord(rec *record) ([]byte, error) {
	if rec.epoch == 0 {
		if rec.typ == contentTLS12CID {
			return nil, errors.New("dtls: CID record at epoch 0")
		}
		return rec.payload, nil
	}
	rk := c.keysForReadEpoch(rec.epoch)
	if rk == nil {
		return nil, fmt.Errorf("dtls: no keys for epoch %d", rec.epoch)
	}
	if c.cidNegotiated && len(c.localCID) > 0 && rec.cid == nil {
		return nil, errors.New("dtls: record without negotiated CID")
	}
	if rec.cid != nil && c.cidNegotiated && !bytes.Equal(rec.cid, c.localCID) {
		return nil, errors.New("dtls: record with unknown CID")
	}
	replay := c.replayFor(rec.epoch)
	if !replay.check(rec.seq) {
		return nil, errReplay
	}
	pt, err := c.unprotectRecord(rk, rec)
	if err != nil {
		return nil, fmt.Errorf("dtls: record authentication failed: %w", err)
	}
	replay.mark(rec.seq)
	if rec.cid != nil {
		// DTLSInnerPlaintext: content || real_type || zeros.
		i := len(pt) - 1
		for i >= 0 && pt[i] == 0 {
			i--
		}
		if i < 0 {
			return nil, errors.New("dtls: CID inner plaintext has no content type")
		}
		rec.typ = pt[i]
		pt = pt[:i]
	}
	if rec.src != nil && c.peer != nil && rec.src.String() != c.peer.String() &&
		rec.cid != nil && bytes.Equal(rec.cid, c.localCID) {
		c.updatePeerAddr(rec.src)
	}
	return pt, nil
}

// updatePeerAddr records a verified peer address change (CID).
func (c *Conn) updatePeerAddr(addr net.Addr) {
	c.peer = addr
	if vc, ok := c.pc.(*virtualConn); ok {
		vc.setPeer(addr)
	}
	if l, ok := c.pc.(*virtualConn); ok && l.listener != nil && len(c.localCID) > 0 {
		l.listener.registerCID(c.localCID, l)
	}
}

var errReplay = errors.New("dtls: replayed record")

func subtleCompare(a, b []byte) int { return subtle.ConstantTimeCompare(a, b) }

func parseDatagram(data []byte) []record {
	return parseDatagramCID(data, 0, nil)
}

// parseDatagramCID parses a datagram of DTLS 1.2 records; cidLen is
// the negotiated local CID length needed to parse tls12_cid records
// (their header carries no CID length). A DTLS 1.3 unified-header
// record is returned as one contentUnified13 record holding the raw
// remainder for the 1.3 layer to reparse.
func parseDatagramCID(data []byte, cidLen int, src net.Addr) []record {
	var out []record
	for len(data) > 0 {
		if data[0] >= 0x20 && data[0] < 0x40 {
			out = append(out, record{typ: contentUnified13, raw: append([]byte(nil), data...), src: src})
			break
		}
		if len(data) < recordHeaderLen {
			break
		}
		typ := data[0]
		hdrLen := recordHeaderLen
		var cid []byte
		if typ == contentTLS12CID {
			if cidLen <= 0 || len(data) < 11+cidLen+2 {
				break
			}
			cid = append([]byte(nil), data[11:11+cidLen]...)
			hdrLen = 11 + cidLen + 2
		}
		length := int(binary.BigEndian.Uint16(data[hdrLen-2 : hdrLen]))
		if len(data) < hdrLen+length {
			break // truncated/malformed tail: drop it
		}
		rec := record{
			typ:     typ,
			version: binary.BigEndian.Uint16(data[1:3]),
			epoch:   binary.BigEndian.Uint16(data[3:5]),
			seq:     uint48(data[5:11]),
			payload: append([]byte(nil), data[hdrLen:hdrLen+length]...),
			cid:     cid,
			src:     src,
		}
		out = append(out, rec)
		data = data[hdrLen+length:]
	}
	return out
}

// datagramHasLocalCID reports whether a datagram's first record
// carries our local CID (1.2 tls12_cid or 1.3 unified header), for
// accepting records from a changed peer address.
func (c *Conn) datagramHasLocalCID(data []byte) bool {
	if len(c.localCID) == 0 || len(data) == 0 {
		return false
	}
	if data[0] == contentTLS12CID {
		return len(data) >= 11+len(c.localCID) &&
			bytes.Equal(data[11:11+len(c.localCID)], c.localCID)
	}
	if data[0] >= 0x20 && data[0] < 0x40 && data[0]&0x10 != 0 {
		return len(data) >= 1+len(c.localCID) &&
			bytes.Equal(data[1:1+len(c.localCID)], c.localCID)
	}
	return false
}

// readRecord returns the next record from the peer, reading datagrams
// as needed. Records from other peers are ignored unless they carry
// our negotiated CID (address change). If c.peer is nil (server,
// before the first packet) the first sender becomes the peer.
func (c *Conn) readRecord(deadline time.Time) (record, error) {
	for len(c.recordQueue) == 0 {
		if err := c.pc.SetReadDeadline(deadline); err != nil {
			return record{}, err
		}
		buf := make([]byte, 65535)
		n, addr, err := c.pc.ReadFrom(buf)
		if err != nil {
			return record{}, err
		}
		if c.peer == nil {
			c.peer = addr
		} else if addr.String() != c.peer.String() && !c.datagramHasLocalCID(buf[:n]) {
			continue
		}
		c.recordQueue = append(c.recordQueue,
			parseDatagramCID(buf[:n], len(c.localCID), addr)...)
	}
	rec := c.recordQueue[0]
	c.recordQueue = c.recordQueue[1:]
	return rec, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// --- Handshake event machinery ---

type hsEvent struct {
	msg     hsMessage
	isCCS   bool
	isAlert bool
	alert   byte
}

// flightTimer drives retransmission of one flight while waiting for
// the peer's next flight.
type flightTimer struct {
	interval time.Duration
	deadline time.Time // overall handshake deadline
}

func (c *Conn) newFlightTimer(deadline time.Time) *flightTimer {
	return &flightTimer{interval: c.cfg.retransmitInterval(), deadline: deadline}
}

// next waits for the next handshake message or ChangeCipherSpec,
// retransmitting f (when non-nil) on timer expiry or when the peer
// retransmits a flight we already processed. Application data that
// arrives early is buffered for Read. Fatal alerts are returned as
// errors.
func (c *Conn) next(timer *flightTimer, f flight) (hsEvent, error) {
	retransmitAt := time.Now().Add(timer.interval)
	for {
		if msg, ok := c.reasm.pop(); ok {
			return hsEvent{msg: msg}, nil
		}
		// Drain protected records stashed before keys were ready.
		if len(c.pendingEnc) > 0 && c.keysForReadEpoch(c.pendingEnc[0].epoch) != nil {
			rec := c.pendingEnc[0]
			c.pendingEnc = c.pendingEnc[1:]
			ev, handled, err := c.handleRecord(rec, timer, f)
			if err != nil {
				return hsEvent{}, err
			}
			if handled {
				return ev, nil
			}
			continue
		}
		now := time.Now()
		if now.After(timer.deadline) {
			return hsEvent{}, errors.New("dtls: handshake timeout")
		}
		wait := retransmitAt
		if f == nil || timer.deadline.Before(wait) {
			wait = timer.deadline
		}
		rec, err := c.readRecord(wait)
		if err != nil {
			if isTimeout(err) {
				if time.Now().After(timer.deadline) {
					return hsEvent{}, errors.New("dtls: handshake timeout")
				}
				if f != nil {
					if err := c.sendFlight(f); err != nil {
						return hsEvent{}, err
					}
					c.lastResend = time.Now()
					timer.interval *= 2
					if timer.interval > retransmitCap {
						timer.interval = retransmitCap
					}
					retransmitAt = time.Now().Add(timer.interval)
				}
				continue
			}
			return hsEvent{}, err
		}
		ev, handled, err := c.handleRecord(rec, timer, f)
		if err != nil {
			return hsEvent{}, err
		}
		if handled {
			return ev, nil
		}
	}
}

// handleRecord processes one record during the handshake. handled is
// true when ev should be returned to the state machine.
func (c *Conn) handleRecord(rec record, timer *flightTimer, f flight) (hsEvent, bool, error) {
	if rec.typ == contentUnified13 {
		// A DTLS 1.3 ciphertext record arrived while the 1.2 state
		// machine is reading (packed after a ServerHello). Stash it
		// for the 1.3 layer; the peer retransmits if we never switch.
		c.pendingEnc = append(c.pendingEnc, rec)
		return hsEvent{}, false, nil
	}
	if rec.version != versionDTLS12 && rec.version != versionDTLS10 {
		return hsEvent{}, false, fmt.Errorf("dtls: unsupported record version %#04x", rec.version)
	}
	if rec.epoch > 0 && c.keysForReadEpoch(rec.epoch) == nil {
		c.pendingEnc = append(c.pendingEnc, rec)
		return hsEvent{}, false, nil
	}
	payload, err := c.decryptRecord(&rec)
	if err != nil {
		if errors.Is(err, errReplay) {
			return hsEvent{}, false, nil // silently drop replays
		}
		return hsEvent{}, false, err
	}
	switch rec.typ {
	case contentHandshake:
		duplicate, err := c.reasm.feed(payload)
		if err != nil {
			return hsEvent{}, false, err
		}
		if duplicate && f != nil && time.Since(c.lastResend) > duplicateThrottle {
			// Peer retransmitted its flight: ours was probably lost.
			if err := c.sendFlight(f); err != nil {
				return hsEvent{}, false, err
			}
			c.lastResend = time.Now()
		}
		if msg, ok := c.reasm.pop(); ok {
			return hsEvent{msg: msg}, true, nil
		}
		return hsEvent{}, false, nil
	case contentChangeCipherSpec:
		if len(payload) != 1 || payload[0] != 1 {
			return hsEvent{}, false, errors.New("dtls: malformed ChangeCipherSpec")
		}
		return hsEvent{isCCS: true}, true, nil
	case contentAlert:
		if len(payload) >= 2 {
			if payload[1] == alertCloseNotify {
				return hsEvent{}, false, io.EOF
			}
			return hsEvent{}, false, fmt.Errorf("dtls: peer alert %d", payload[1])
		}
		return hsEvent{}, false, errors.New("dtls: malformed alert")
	case contentApplicationData:
		if rec.epoch > 0 {
			c.recordQueueApp = append(c.recordQueueApp, append([]byte(nil), payload...))
		}
		return hsEvent{}, false, nil
	case contentHeartbeat:
		if rec.epoch == 0 {
			return hsEvent{}, false, nil
		}
		if err := c.handleHeartbeat(payload); err != nil {
			return hsEvent{}, false, err
		}
		return hsEvent{}, false, nil
	default:
		return hsEvent{}, false, nil // ignore unknown content types
	}
}

// handshakeFlight builds a flight from handshake messages (fragmented
// as configured) plus optional raw records appended after them.
func (c *Conn) handshakeFlight(msgs []hsMessage, epoch uint16, extra ...flightRecord) flight {
	var f flight
	for _, m := range msgs {
		for _, frag := range m.fragments(c.cfg.maxFragment()) {
			f = append(f, flightRecord{typ: contentHandshake, epoch: epoch, payload: frag})
		}
	}
	return append(f, extra...)
}

func ccsRecord() flightRecord {
	return flightRecord{typ: contentChangeCipherSpec, epoch: 0, payload: []byte{1}}
}

// --- Handshake message bodies ---

type clientHello struct {
	version    uint16
	random     []byte
	sessionID  []byte
	cookie     []byte
	suites     []uint16
	extensions map[uint16][]byte
}

func parseExtensions(b []byte) (map[uint16][]byte, error) {
	exts := make(map[uint16][]byte)
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("dtls: truncated extension header")
		}
		typ := binary.BigEndian.Uint16(b[0:2])
		l := int(binary.BigEndian.Uint16(b[2:4]))
		if len(b) < 4+l {
			return nil, errors.New("dtls: truncated extension")
		}
		exts[typ] = append([]byte(nil), b[4:4+l]...)
		b = b[4+l:]
	}
	return exts, nil
}

func buildExtensions(exts [][2]any) []byte {
	// exts entries: {uint16 type, []byte value}
	var body []byte
	for _, e := range exts {
		typ := e[0].(uint16)
		val := e[1].([]byte)
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
		body = append(body, hdr[:]...)
		body = append(body, val...)
	}
	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(body)))
	copy(out[2:], body)
	return out
}

func parseClientHello(body []byte) (*clientHello, error) {
	ch := &clientHello{extensions: map[uint16][]byte{}}
	r := &reader{b: body}
	ch.version = r.u16()
	ch.random = r.bytes(32)
	ch.sessionID = r.vec8()
	ch.cookie = r.vec8()
	suites := r.vec16()
	_ = r.vec8() // compression methods
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed ClientHello: %w", r.err)
	}
	if len(suites)%2 != 0 {
		return nil, errors.New("dtls: odd cipher suite list length")
	}
	for i := 0; i < len(suites); i += 2 {
		ch.suites = append(ch.suites, binary.BigEndian.Uint16(suites[i:i+2]))
	}
	if r.remaining() >= 2 {
		extBytes := r.vec16()
		if r.err != nil {
			return nil, fmt.Errorf("dtls: malformed ClientHello extensions: %w", r.err)
		}
		exts, err := parseExtensions(extBytes)
		if err != nil {
			return nil, err
		}
		ch.extensions = exts
	}
	return ch, nil
}

func buildClientHello(random, cookie []byte, suites []uint16) []byte {
	return buildClientHelloCfg(random, cookie, suites, nil, nil, "", nil, nil)
}

// buildClientHelloCfg builds a ClientHello honouring cfg extensions
// (SNI, ALPN, heartbeat, use_srtp, session ticket) and offering
// resumption state sess when non-nil. signature_algorithms and
// supported_groups are always sent: they are what make ECDHE suites
// negotiable, and PSK-only peers ignore them.
func buildClientHelloCfg(random, cookie []byte, suites []uint16, cfg *Config, sess *SessionState, serverName string, localCID, renegInfo []byte) []byte {
	var b bytes.Buffer
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], versionDTLS12)
	b.Write(tmp[:])
	b.Write(random)
	if sess != nil && len(sess.SessionID) > 0 && len(sess.SessionID) <= 32 {
		b.WriteByte(byte(len(sess.SessionID)))
		b.Write(sess.SessionID)
	} else {
		b.WriteByte(0) // session id
	}
	b.WriteByte(byte(len(cookie)))
	b.Write(cookie)
	binary.BigEndian.PutUint16(tmp[:], uint16(2*len(suites)))
	b.Write(tmp[:])
	for _, s := range suites {
		binary.BigEndian.PutUint16(tmp[:], s)
		b.Write(tmp[:])
	}
	b.Write([]byte{1, 0}) // compression: null only
	renegVal := []byte{0}
	if renegInfo != nil {
		renegVal = append([]byte{byte(len(renegInfo))}, renegInfo...)
	}
	exts := [][2]any{
		{extRenegotiationInfo, renegVal},
		{extExtendedMasterSecret, []byte{}},
		{extSupportedGroups, buildSupportedGroups()},
		{extECPointFormats, []byte{1, 0}}, // uncompressed only
		{extSignatureAlgorithms, buildSignatureAlgorithms()},
	}
	if cfg != nil {
		name := serverName
		if name == "" {
			name = cfg.ServerName
		}
		if name != "" && net.ParseIP(name) == nil {
			exts = append(exts, [2]any{extServerName, buildSNI(name)})
		}
		if len(cfg.NextProtos) > 0 {
			exts = append(exts, [2]any{extALPN, buildALPN(cfg.NextProtos)})
		}
		if cfg.Heartbeat != HeartbeatDisabled {
			exts = append(exts, [2]any{extHeartbeat, []byte{byte(cfg.Heartbeat)}})
		}
		if len(cfg.SRTPProtectionProfiles) > 0 {
			exts = append(exts, [2]any{extUseSRTP, buildUseSRTP(cfg.SRTPProtectionProfiles, nil)})
		}
		if !cfg.DisableSessionResumption && !cfg.SessionTicketsDisabled {
			var ticket []byte
			if sess != nil {
				ticket = sess.Ticket
			}
			exts = append(exts, [2]any{extSessionTicket, ticket})
		}
		if !cfg.DisableEncryptThenMAC {
			for _, suite := range suites {
				if params, ok := paramsFor(suite); ok && params.kind == cipherCBC {
					exts = append(exts, [2]any{extEncryptThenMAC, []byte{}})
					break
				}
			}
		}
		if cfg.RequestOCSPStapling || cfg.RequireOCSPStapling {
			// status_request: OCSPStatusRequest{type=1, empty
			// responder list, empty extensions}.
			exts = append(exts, [2]any{extStatusRequest, []byte{1, 0, 0, 0, 0}})
		}
		if localCID != nil {
			exts = append(exts, [2]any{extConnectionID, buildConnectionID(localCID)})
		}
	}
	b.Write(buildExtensions(exts))
	return b.Bytes()
}

type serverHello struct {
	version    uint16
	random     []byte
	sessionID  []byte
	suite      uint16
	extensions map[uint16][]byte
}

func parseServerHello(body []byte) (*serverHello, error) {
	sh := &serverHello{extensions: map[uint16][]byte{}}
	r := &reader{b: body}
	sh.version = r.u16()
	sh.random = r.bytes(32)
	sh.sessionID = r.vec8()
	sh.suite = r.u16()
	_ = r.u8() // compression
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed ServerHello: %w", r.err)
	}
	if r.remaining() >= 2 {
		extBytes := r.vec16()
		if r.err != nil {
			return nil, fmt.Errorf("dtls: malformed ServerHello extensions: %w", r.err)
		}
		exts, err := parseExtensions(extBytes)
		if err != nil {
			return nil, err
		}
		sh.extensions = exts
	}
	return sh, nil
}

func buildServerHello(random []byte, suite uint16, reneg, ems bool) []byte {
	return buildServerHelloExt(random, nil, suite, reneg, ems, nil)
}

// buildServerHelloExt additionally carries a session ID and negotiated
// extension values (ALPN, heartbeat, use_srtp, session_ticket, ...).
func buildServerHelloExt(random, sessionID []byte, suite uint16, reneg, ems bool, extra [][2]any) []byte {
	var b bytes.Buffer
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], versionDTLS12)
	b.Write(tmp[:])
	b.Write(random)
	b.WriteByte(byte(len(sessionID)))
	b.Write(sessionID)
	binary.BigEndian.PutUint16(tmp[:], suite)
	b.Write(tmp[:])
	b.WriteByte(0) // compression null
	var exts [][2]any
	if reneg {
		exts = append(exts, [2]any{extRenegotiationInfo, []byte{0}})
	}
	if ems {
		exts = append(exts, [2]any{extExtendedMasterSecret, []byte{}})
	}
	exts = append(exts, extra...)
	if len(exts) > 0 {
		b.Write(buildExtensions(exts))
	}
	return b.Bytes()
}

type reader struct {
	b   []byte
	off int
	err error
}

func (r *reader) remaining() int { return len(r.b) - r.off }

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if r.remaining() < n {
		r.err = io.ErrUnexpectedEOF
		return nil
	}
	out := append([]byte(nil), r.b[r.off:r.off+n]...)
	r.off += n
	return out
}

func (r *reader) u8() byte {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *reader) vec8() []byte { return r.bytes(int(r.u8())) }

func (r *reader) vec16() []byte { return r.bytes(int(r.u16())) }

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// --- Application data ---

// writeAppRecord sends exactly one application-data record.
func (c *Conn) writeAppRecord(p []byte) error {
	if c.v13 != nil {
		return c.writeAppRecord13(p)
	}
	return c.sendFlight(flight{{typ: contentApplicationData, epoch: c.writeEpoch,
		payload: append([]byte(nil), p...)}})
}

// Write encrypts p as one or more application-data records. It
// returns len(p) on success; datagram loss is not retransmitted
// (DTLS application data is unreliable, like UDP). Use
// Conn.RecordConn().WriteRecord to preserve record boundaries.
func (c *Conn) Write(p []byte) (int, error) {
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	if !c.handshakeDone {
		return 0, errors.New("dtls: Write before handshake")
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > defaultChunk {
			n = defaultChunk
		}
		if err := c.writeAppRecord(p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	if total == 0 {
		// Zero-length writes send an empty record so the peer's Read
		// observes activity; still return 0.
		if err := c.writeAppRecord(nil); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// readAppRecord returns exactly one application-data record's
// plaintext (possibly empty), processing control records
// (heartbeat, alerts, renegotiation / KeyUpdate / ACK / CID
// updates, retransmitted flights) along the way. This is the
// record-boundary primitive behind Read and RecordConn.ReadRecord.
func (c *Conn) readAppRecord() ([]byte, error) {
	if len(c.readBuf) > 0 {
		out := c.readBuf
		c.readBuf = nil
		return out, nil
	}
	if len(c.recordQueueApp) > 0 {
		out := c.recordQueueApp[0]
		c.recordQueueApp = c.recordQueueApp[1:]
		return out, nil
	}
	if c.v13 != nil {
		return c.readAppRecord13()
	}
	for {
		if c.isClosed() {
			return nil, net.ErrClosed
		}
		c.mu.Lock()
		deadline := c.readDeadline
		c.mu.Unlock()
		var rec record
		var err error
		if len(c.pendingEnc) > 0 {
			rec = c.pendingEnc[0]
			c.pendingEnc = c.pendingEnc[1:]
			if rec.typ == contentUnified13 {
				continue
			}
		} else {
			rec, err = c.readRecord(deadline)
			if err != nil {
				return nil, err
			}
		}
		if rec.typ == contentUnified13 {
			continue
		}
		if rec.version != versionDTLS12 && rec.version != versionDTLS10 {
			continue
		}
		payload, err := c.decryptRecord(&rec)
		if err != nil {
			continue // replay or unauthenticated garbage: drop
		}
		switch rec.typ {
		case contentApplicationData:
			if rec.epoch > 0 {
				return payload, nil
			}
		case contentHandshake:
			// Renegotiation triggers, or a retransmitted final
			// flight (resend ours, throttled).
			if len(payload) >= 1 && rec.epoch > 0 && !c.renegotiating {
				switch payload[0] {
				case hsHelloRequest:
					if c.isClient {
						if err := c.handleHelloRequestPayload(payload); err != nil {
							return nil, err
						}
						continue
					}
				case hsClientHello:
					if !c.isClient {
						if err := c.handleRenegClientHello(payload); err != nil {
							return nil, err
						}
						continue
					}
				}
			}
			if c.lastFlight != nil && time.Since(c.lastResend) > duplicateThrottle {
				_ = c.sendFlight(c.lastFlight)
				c.lastResend = time.Now()
			}
		case contentChangeCipherSpec:
			if c.lastFlight != nil && time.Since(c.lastResend) > duplicateThrottle {
				_ = c.sendFlight(c.lastFlight)
				c.lastResend = time.Now()
			}
		case contentHeartbeat:
			if rec.epoch > 0 {
				if err := c.handleHeartbeat(payload); err != nil {
					return nil, err
				}
			}
		case contentAlert:
			if len(payload) >= 2 && payload[1] == alertCloseNotify {
				return nil, io.EOF
			}
			if len(payload) >= 2 && payload[0] == 2 {
				return nil, fmt.Errorf("dtls: peer fatal alert %d", payload[1])
			}
		}
		if len(c.recordQueueApp) > 0 {
			out := c.recordQueueApp[0]
			c.recordQueueApp = c.recordQueueApp[1:]
			return out, nil
		}
	}
}

// Read returns decrypted application data (stream semantics over
// records). Retransmitted handshake flights from the peer trigger a
// retransmission of our last flight and are otherwise ignored;
// renegotiation (1.2) and KeyUpdate/CID updates (1.3) are processed
// transparently. Replayed/unauthenticated records are silently
// dropped. A peer close_notify yields io.EOF.
func (c *Conn) Read(p []byte) (int, error) {
	for len(c.readBuf) == 0 {
		rec, err := c.readAppRecord()
		if err != nil {
			return 0, err
		}
		if len(rec) == 0 {
			continue
		}
		c.readBuf = rec
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

// --- Listener: demultiplexing UDP server ---

// Listener accepts DTLS PSK connections on a UDP socket, demultiplexing
// datagrams by peer address. Each accepted Conn owns a virtual
// PacketConn; closing it does not close the listener socket.
type Listener struct {
	pc     net.PacketConn
	cfg    *Config
	accept chan acceptResult
	done   chan struct{}
	once   sync.Once

	mu    sync.Mutex
	peers map[string]*virtualConn
	cids  map[string]*virtualConn // local CID -> conn (CID routing)
}

type acceptResult struct {
	conn *Conn
	err  error
}

// Listen creates a UDP Listener on addr (e.g. ":4433").
func Listen(addr string, cfg *Config) (*Listener, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	return NewListener(pc, cfg), nil
}

// NewListener demultiplexes an existing PacketConn.
func NewListener(pc net.PacketConn, cfg *Config) *Listener {
	l := &Listener{
		pc: pc, cfg: cfg,
		accept: make(chan acceptResult, 16),
		done:   make(chan struct{}),
		peers:  make(map[string]*virtualConn),
		cids:   make(map[string]*virtualConn),
	}
	go l.loop()
	return l
}

func (l *Listener) Addr() net.Addr { return l.pc.LocalAddr() }

// Accept waits for the next completed handshake. Failed handshakes are
// reported as errors and do not stop the listener.
func (l *Listener) Accept() (*Conn, error) {
	select {
	case r := <-l.accept:
		return r.conn, r.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.pc.Close()
	})
	return err
}

func (l *Listener) loop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		data := append([]byte(nil), buf[:n]...)
		key := addr.String()
		l.mu.Lock()
		vc, ok := l.peers[key]
		if !ok {
			// CID routing: a record carrying a registered local
			// CID belongs to that association even from a new
			// address (NAT rebinding). The Conn still verifies
			// the record cryptographically before trusting the
			// new address.
			if routed := l.routeByCID(data); routed != nil {
				vc, ok = routed, true
			}
		}
		if !ok {
			vc = newVirtualConn(l, addr)
			l.peers[key] = vc
			go func(vc *virtualConn) {
				conn, err := Server(vc, l.cfg)
				select {
				case l.accept <- acceptResult{conn, err}:
				case <-l.done:
				}
				if err != nil {
					vc.Close()
				}
			}(vc)
		}
		l.mu.Unlock()
		select {
		case vc.inbox <- packet{data: data, addr: addr}:
		default:
			// Peer is flooding or stalled; drop. DTLS retransmission
			// recovers handshake flights.
		}
	}
}

func (l *Listener) remove(key string, vc *virtualConn) {
	l.mu.Lock()
	if l.peers[key] == vc {
		delete(l.peers, key)
	}
	for cid, v := range l.cids {
		if v == vc {
			delete(l.cids, cid)
		}
	}
	l.mu.Unlock()
}

// registerCID associates a local CID with a virtual conn for routing.
func (l *Listener) registerCID(cid []byte, vc *virtualConn) {
	if len(cid) == 0 {
		return
	}
	l.mu.Lock()
	if l.cids == nil {
		l.cids = make(map[string]*virtualConn)
	}
	l.cids[string(cid)] = vc
	l.mu.Unlock()
}

// routeByCID extracts a candidate CID from a datagram's first record
// for each registered CID length. Caller holds l.mu.
func (l *Listener) routeByCID(data []byte) *virtualConn {
	if len(data) == 0 || len(l.cids) == 0 {
		return nil
	}
	lengths := make(map[int]bool)
	for cid := range l.cids {
		lengths[len(cid)] = true
	}
	for n := range lengths {
		var cand []byte
		switch {
		case data[0] == contentTLS12CID && len(data) >= 11+n:
			cand = data[11 : 11+n]
		case data[0] >= 0x20 && data[0] < 0x40 && data[0]&0x10 != 0 && len(data) >= 1+n:
			cand = data[1 : 1+n]
		}
		if cand != nil {
			if vc, ok := l.cids[string(cand)]; ok {
				return vc
			}
		}
	}
	return nil
}

type packet struct {
	data []byte
	addr net.Addr
}

// virtualConn is a per-peer PacketConn fed by the Listener.
type virtualConn struct {
	listener *Listener
	peer     net.Addr
	inbox    chan packet
	closed   chan struct{}
	once     sync.Once

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
}

func newVirtualConn(l *Listener, peer net.Addr) *virtualConn {
	return &virtualConn{
		listener: l, peer: peer,
		inbox: make(chan packet, 64), closed: make(chan struct{}),
	}
}

func (v *virtualConn) ReadFrom(p []byte) (int, net.Addr, error) {
	v.mu.Lock()
	deadline := v.readDeadline
	v.mu.Unlock()
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, timeoutError{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-v.inbox:
		return copy(p, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, nil, timeoutError{}
	case <-v.closed:
		return 0, nil, net.ErrClosed
	}
}

func (v *virtualConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-v.closed:
		return 0, net.ErrClosed
	default:
	}
	v.mu.Lock()
	peer := v.peer
	v.mu.Unlock()
	if addr != nil {
		peer = addr
	}
	return v.listener.pc.WriteTo(p, peer)
}

func (v *virtualConn) setPeer(addr net.Addr) {
	v.mu.Lock()
	v.peer = addr
	v.mu.Unlock()
}

func (v *virtualConn) Close() error {
	v.once.Do(func() {
		close(v.closed)
		v.mu.Lock()
		peer := v.peer
		v.mu.Unlock()
		v.listener.remove(peer.String(), v)
	})
	return nil
}

func (v *virtualConn) LocalAddr() net.Addr { return v.listener.pc.LocalAddr() }

func (v *virtualConn) SetDeadline(t time.Time) error {
	v.mu.Lock()
	v.readDeadline, v.writeDeadline = t, t
	v.mu.Unlock()
	return nil
}

func (v *virtualConn) SetReadDeadline(t time.Time) error {
	v.mu.Lock()
	v.readDeadline = t
	v.mu.Unlock()
	return nil
}

func (v *virtualConn) SetWriteDeadline(t time.Time) error {
	v.mu.Lock()
	v.writeDeadline = t
	v.mu.Unlock()
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "dtls: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
