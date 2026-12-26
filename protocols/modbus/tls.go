package modbus

// Modbus/TCP Security (TLS) subset (v0.3.0): the same MBAP/PDU
// protocol inside TLS, conventionally on port 802 (plain Modbus/TCP
// is 502), ALPN "mbaps", TLS 1.2+.
//
// Role-based authorization (role extension OID
// 1.3.6.1.4.1.50316.802.1 enforced per function code) is in
// roles.go (ServeTLSWithRoles, v0.4.0). Certificate provisioning
// remains the caller's job.

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// SecurePort is the conventional Modbus/TCP Security port.
const SecurePort = 802

// ALPNProtocol is the Modbus/TCP Security ALPN identifier.
const ALPNProtocol = "mbaps"

// secureConfig clones cfg, applying the subset defaults: TLS 1.2
// minimum and the "mbaps" ALPN protocol when unset.
func secureConfig(cfg *tls.Config) *tls.Config {
	out := cfg.Clone()
	if out.MinVersion == 0 {
		out.MinVersion = tls.VersionTLS12
	}
	if len(out.NextProtos) == 0 {
		out.NextProtos = []string{ALPNProtocol}
	}
	return out
}

// ServeTLS binds addr and serves Modbus/TCP Security with a fresh
// bank. cfg must carry a server certificate. The caller closes the
// returned listener. Use ":802" for the conventional port.
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeBankTLS(addr, h, NewBank(), cfg)
}

// ServeBankTLS is ServeTLS with a caller-supplied bank.
func ServeBankTLS(addr string, h kernel.Handler, bank *Bank, cfg *tls.Config) (net.Listener, error) {
	if cfg == nil || (len(cfg.Certificates) == 0 && cfg.GetCertificate == nil) {
		return nil, fmt.Errorf("modbus: ServeTLS needs a tls.Config with a server certificate: %w", kernel.ErrMalformed)
	}
	if bank == nil {
		bank = NewBank()
	}
	ln, err := tls.Listen("tcp", addr, secureConfig(cfg))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, bank)
		}
	}()
	return ln, nil
}

// DialTLS connects to a Modbus/TCP Security server for the given
// unit id, performing the TLS handshake before returning (so
// certificate errors surface here, not on first request). cfg may
// be nil for system roots; ServerName is derived from addr by
// crypto/tls when unset. For mutual TLS, set Certificates.
func DialTLS(addr string, unit byte, cfg *tls.Config) (*Client, error) {
	if cfg == nil {
		cfg = &tls.Config{}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, secureConfig(cfg))
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := c.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return &Client{conn: c, unit: unit}, nil
}

// DialClientTLS is an alias for DialTLS matching DialClient's name.
func DialClientTLS(addr string, unit byte, cfg *tls.Config) (*Client, error) {
	return DialTLS(addr, unit, cfg)
}
