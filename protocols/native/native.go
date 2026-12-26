// Package native covers Sutra's native tier: protocols whose security or
// transport machinery cannot be expressed as declarative BCL definitions
// over a generic kernel and instead need a real, dedicated implementation.
//
// What is actually implemented here, using only the standard library:
//   - TLS listeners (crypto/tls): ServeTLS / ServeTLSConfig.
//   - HTTP/2 over TLS (net/http): ServeHTTP2 / ServeHTTP2Config. The
//     standard library negotiates "h2" via ALPN and serves HTTP/2; this
//     package only wires certificates and the listener. HTTP/2 cleartext
//     (h2c) and HTTP/2 server push are not provided.
//
// QUIC/HTTP3, SSH, WireGuard, WebRTC, and DTLS now have real (subset)
// implementations in sibling packages, built from stdlib primitives:
//   - protocols/ssh       SSH transport: certs (parse/verify/mint),
//     curve25519/ecdh/group14 (constant-time DH) kex,
//     chacha20-poly1305/ctr/gcm + EtM MACs, forwarding, X11, agent,
//     hostbased + gssapi-with-mic framing, zlib; OpenSSH oracle-tested.
//   - protocols/dtls      DTLS 1.2 (PSK/ECDHE/DHE, AES-GCM/ChaCha/CBC,
//     renegotiation, CID, OCSP stapling, resumption, RecordConn) and
//     DTLS 1.3 subset (see protocols/dtls/DTLS13.md); OpenSSL oracle.
//   - protocols/quic      QUIC v1/v2-subset + HTTP/3: NewReno/BBR CC,
//     ChaCha20-Poly1305, stateless reset, ECN hook, 0-RTT, Retry,
//     migration with old-path fallback, key update, datagrams, QPACK.
//   - protocols/wireguard Noise IK + transport, multi-peer Device,
//     fwmark, DNS re-resolution, netlink subset, wg-quick parser,
//     previous-keypair grace, constant-time Poly1305.
//   - protocols/webrtc    ICE agent (TCP/mDNS candidates, restart),
//     TURN client, SCTP (PR-SCTP + CC) over DTLS records, DTLS-SRTP,
//     PeerConnection subset, simulcast SDP, renegotiation.
//
// The Serve* stubs below remain only for API compatibility: their
// signatures cannot carry the configuration those protocols require
// (host keys, PSKs, TLS configs, peer keys), so they fail loudly with
// kernel.ErrNativeCore and point at the real package instead of
// pretending to serve. The *Definition constants are BCL sketches
// describing each protocol's planes for the registry/generator.
package native

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for the native tier as a whole.
const Definition = `
// tier: native; oracle: Go stdlib crypto/tls, net/http
protocol native {
  version "tier"
  bearer tcp_tls | udp_native
  security tls | native_core
  framing native_core
  map tls.listen -> session.open
  map http2.request -> rpc.call
  compliance { note: see_sibling_packages_ssh_dtls_quic_wireguard_webrtc }
}
`

// QUICDefinition sketches QUIC (RFC 9000). Not implemented: see ServeQUIC.
const QUICDefinition = `
// tier: native; oracle: quic-go, ngtcp2, browsers
protocol quic {
  version "1"
  bearer udp:443
  security tls13_integrated
  framing long_short_header_packets_streams
  map stream.open -> stream.open
  map datagram -> datagram.send
  compliance { note: subset_in_sibling_package }
}
`

// HTTP3Definition sketches HTTP/3 (RFC 9114) over QUIC. Not implemented.
const HTTP3Definition = `
// tier: native; oracle: browsers, curl --http3
protocol http3 {
  version "3"
  bearer quic_udp:443
  security tls13_integrated
  framing qpack_frames_over_quic_streams
  map request -> rpc.call
  compliance { note: subset_in_sibling_package }
}
`

// SSHDefinition sketches SSH (RFC 4253). Not implemented: see ServeSSH.
// Note protocols/sftp speaks raw SFTP packets; without this SSH transport
// it is not reachable by a stock sftp client.
const SSHDefinition = `
// tier: native; oracle: OpenSSH
protocol ssh {
  version "2.0"
  bearer tcp:22
  security kex_hostkey_userauth_native
  framing binary_packet_channels
  map channel.open -> session.open
  map subsystem.sftp -> file.session
  compliance { note: subset_in_sibling_package }
}
`

// WireGuardDefinition sketches WireGuard. Not implemented.
const WireGuardDefinition = `
// tier: native; oracle: wireguard-go, kernel module
protocol wireguard {
  version "1"
  bearer udp:51820
  security noise_ik_psk2_native
  framing handshake_then_encrypted_ip_packets
  map tunnel.packet -> datagram.send
  compliance { note: subset_in_sibling_package }
}
`

// WebRTCDefinition sketches WebRTC. Not implemented.
const WebRTCDefinition = `
// tier: native; oracle: browsers, pion
protocol webrtc {
  version "1"
  bearer udp_ice_dtls_srtp
  security dtls_srtp_native
  framing sctp_datachannels_rtp_media
  map datachannel.message -> messaging.publish
  map media.track -> media.flow
  compliance { note: subset_in_sibling_package }
}
`

// DTLSDefinition sketches DTLS (RFC 9147). Not implemented.
const DTLSDefinition = `
// tier: native; oracle: OpenSSL s_server -dtls
protocol dtls {
  version "1.2"
  bearer udp
  security dtls_native
  framing records_over_datagrams
  map datagram -> datagram.send
  compliance { note: subset_in_sibling_package }
}
`

// ConnHandler handles one accepted TLS connection. It owns the
// connection and must close it.
type ConnHandler func(net.Conn)

// ServeTLS loads the certificate/key pair and serves TLS connections to
// connHandler in a goroutine. The caller closes the listener. Minimum
// TLS version is 1.2.
func ServeTLS(addr, certFile, keyFile string, connHandler ConnHandler) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return ServeTLSConfig(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, connHandler)
}

// ServeTLSConfig is ServeTLS with a caller-supplied tls.Config (cloned;
// MinVersion defaults to TLS 1.2 if unset).
func ServeTLSConfig(addr string, cfg *tls.Config, connHandler ConnHandler) (net.Listener, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nil tls config", kernel.ErrMalformed)
	}
	if connHandler == nil {
		return nil, fmt.Errorf("%w: nil connection handler", kernel.ErrMalformed)
	}
	cfg = cfg.Clone()
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go connHandler(c)
		}
	}()
	return ln, nil
}

// ServeHTTP2 serves h over HTTPS with HTTP/2 negotiated via ALPN ("h2",
// falling back to "http/1.1") using the standard library's net/http
// HTTP/2 implementation. Returns the listener; the caller closes it.
// Note: closing the listener does not gracefully drain the http.Server.
func ServeHTTP2(addr, certFile, keyFile string, h http.Handler) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return ServeHTTP2Config(addr, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, h)
}

// ServeHTTP2Config is ServeHTTP2 with a caller-supplied tls.Config.
func ServeHTTP2Config(addr string, cfg *tls.Config, h http.Handler) (net.Listener, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nil tls config", kernel.ErrMalformed)
	}
	if h == nil {
		return nil, fmt.Errorf("%w: nil http handler", kernel.ErrMalformed)
	}
	cfg = cfg.Clone()
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	cfg.NextProtos = []string{"h2", "http/1.1"}
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	go func() { _ = srv.Serve(ln) }()
	return ln, nil
}

// --- Native-core stubs ------------------------------------------------------
// Each returns kernel.ErrNativeCore. They exist so callers and the
// registry can name the protocol and fail explicitly, rather than the
// protocol silently missing or a fake implementation claiming support.

// ServeQUIC is a compatibility stub: use protocols/quic (Server.Serve /
// ServeAddr with a TLS config) instead.
func ServeQUIC(addr string, h kernel.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("quic %s: use protocols/quic: %w", addr, kernel.ErrNativeCore)
}

// ServeHTTP3 is a compatibility stub: HTTP/3 is in protocols/quic.
func ServeHTTP3(addr string, h http.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("http3 %s: use protocols/quic: %w", addr, kernel.ErrNativeCore)
}

// ServeSSH is a compatibility stub: use protocols/ssh (Server with host
// key + auth callbacks; SFTP subsystem runs over its channels).
func ServeSSH(addr string, h kernel.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("ssh %s: use protocols/ssh: %w", addr, kernel.ErrNativeCore)
}

// ServeWireGuard is a compatibility stub: use protocols/wireguard.
func ServeWireGuard(addr string, h kernel.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("wireguard %s: use protocols/wireguard: %w", addr, kernel.ErrNativeCore)
}

// ServeWebRTC is a compatibility stub: use protocols/webrtc (+ protocols/dtls).
func ServeWebRTC(addr string, h kernel.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("webrtc %s: use protocols/webrtc: %w", addr, kernel.ErrNativeCore)
}

// ServeDTLS is a compatibility stub: use protocols/dtls (PSK config required).
func ServeDTLS(addr string, h kernel.Handler) (net.Listener, error) {
	return nil, fmt.Errorf("dtls %s: use protocols/dtls: %w", addr, kernel.ErrNativeCore)
}
