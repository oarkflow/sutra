// Package compliance provides the oracle-interop fixture: Sutra servers
// for every protocol that has a real external client on a typical dev
// machine, started on loopback for testing against curl, Python stdlib
// clients, dig, openssl, and friends. It is test infrastructure, not a
// production server bundle.
package compliance

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/dns"
	"github.com/oarkflow/sutra/protocols/dtls"
	"github.com/oarkflow/sutra/protocols/ftp"
	"github.com/oarkflow/sutra/protocols/http1"
	"github.com/oarkflow/sutra/protocols/imap"
	"github.com/oarkflow/sutra/protocols/memcached"
	"github.com/oarkflow/sutra/protocols/modbus"
	"github.com/oarkflow/sutra/protocols/mqtt"
	"github.com/oarkflow/sutra/protocols/mysql"
	"github.com/oarkflow/sutra/protocols/native"
	"github.com/oarkflow/sutra/protocols/pop3"
	"github.com/oarkflow/sutra/protocols/postgresql"
	"github.com/oarkflow/sutra/protocols/resp"
	"github.com/oarkflow/sutra/protocols/s3"
	"github.com/oarkflow/sutra/protocols/sftp"
	"github.com/oarkflow/sutra/protocols/smtp"
	"github.com/oarkflow/sutra/protocols/ssh"
	"github.com/oarkflow/sutra/protocols/webdav"
	"github.com/oarkflow/sutra/protocols/websocket"
)

// SigV4 test credentials for the s3sigv4 server.
const (
	S3AccessKey = "sutratestkey"
	S3SecretKey = "sutratestsecret"
	S3Region    = "us-east-1"
	SSHUser     = "oracle"
	SSHPass     = "sutra-oracle-pass"
	DTLSPSKHex  = "0123456789abcdef0123456789abcdef"
)

// Servers is a running set of Sutra protocol servers.
type Servers struct {
	// Addrs maps protocol name to its bound loopback address.
	Addrs   map[string]string
	closers []io.Closer
}

// Names returns the sorted protocol names.
func (s *Servers) Names() []string {
	names := make([]string, 0, len(s.Addrs))
	for n := range s.Addrs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Addr returns the address for a protocol, or "" if not running.
func (s *Servers) Addr(name string) string { return s.Addrs[name] }

// Port returns the numeric port for a protocol, or "" if not running.
func (s *Servers) Port(name string) string {
	_, port, err := net.SplitHostPort(s.Addrs[name])
	if err != nil {
		return ""
	}
	return port
}

// Close shuts every server down.
func (s *Servers) Close() {
	for _, c := range s.closers {
		_ = c.Close()
	}
}

func echoHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if len(in.Body) > 0 {
			return kernel.OKReply(in.Body), nil
		}
		return kernel.TextReply("hello sutra " + in.Target), nil
	})
}

func queryHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		// Convention (postgresql/mysql packages): Args = column names,
		// Body = rows separated by \n, cells by \t.
		return &kernel.Reply{Status: 200, Args: []string{"result"}, Body: []byte("42")}, nil
	})
}

func dnsHandler() kernel.Handler {
	return kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if strings.HasPrefix(in.Target, "nx.") || strings.Contains(in.Target, "nonexistent") {
			return nil, kernel.ErrNotFound
		}
		return kernel.TextReply("127.0.0.1"), nil
	})
}

func selfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// StartAll starts every oracle-testable Sutra server on loopback.
// basePort 0 means ephemeral ports; otherwise servers bind sequentially
// from basePort in the order listed in the source. On any failure all
// already-started servers are closed.
func StartAll(basePort int) (*Servers, error) {
	s := &Servers{Addrs: map[string]string{}}
	next := basePort
	addr := func() string {
		if basePort == 0 {
			return "127.0.0.1:0"
		}
		a := fmt.Sprintf("127.0.0.1:%d", next)
		next++
		return a
	}
	add := func(name string, ln net.Listener, err error) error {
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		s.Addrs[name] = ln.Addr().String()
		s.closers = append(s.closers, ln)
		return nil
	}
	fail := func(err error) (*Servers, error) {
		s.Close()
		return nil, err
	}

	steps := []func() error{
		func() error { ln, err := http1.Serve(addr(), echoHandler()); return add("http1", ln, err) },
		func() error { ln, err := websocket.Serve(addr(), echoHandler()); return add("websocket", ln, err) },
		func() error { ln, err := s3.Serve(addr(), nil); return add("s3", ln, err) },
		func() error {
			ln, err := s3.ServeWithOptions(addr(), nil, s3.Options{AccessKey: S3AccessKey, SecretKey: S3SecretKey, Region: S3Region})
			return add("s3sigv4", ln, err)
		},
		func() error { ln, err := webdav.Serve(addr(), nil); return add("webdav", ln, err) },
		func() error { ln, err := ftp.Serve(addr(), nil); return add("ftp", ln, err) },
		func() error { ln, err := smtp.Serve(addr(), nil); return add("smtp", ln, err) },
		func() error { ln, err := pop3.Serve(addr(), nil); return add("pop3", ln, err) },
		func() error { ln, err := imap.Serve(addr(), nil); return add("imap", ln, err) },
		func() error { ln, err := resp.Serve(addr(), nil); return add("resp", ln, err) },
		func() error { ln, err := memcached.Serve(addr(), nil); return add("memcached", ln, err) },
		func() error {
			conn, err := dns.Serve(addr(), dnsHandler())
			if err != nil {
				return fmt.Errorf("dns: %w", err)
			}
			s.Addrs["dns"] = conn.LocalAddr().String()
			s.closers = append(s.closers, conn)
			return nil
		},
		func() error { ln, err := postgresql.Serve(addr(), queryHandler()); return add("postgresql", ln, err) },
		func() error { ln, err := mysql.Serve(addr(), queryHandler()); return add("mysql", ln, err) },
		func() error { ln, err := mqtt.Serve(addr(), nil); return add("mqtt", ln, err) },
		func() error {
			bank := modbus.NewBank()
			bank.SetHolding(0, 4242)
			bank.SetHolding(1, 7)
			ln, err := modbus.ServeBank(addr(), nil, bank)
			return add("modbus", ln, err)
		},
		func() error {
			cfg, err := selfSignedTLS()
			if err != nil {
				return fmt.Errorf("tls cert: %w", err)
			}
			ln, err := native.ServeTLSConfig(addr(), cfg, func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c) // echo
			})
			return add("tls", ln, err)
		},
	}
	steps = append(steps,
		func() error {
			files := sftp.NewServer(nil, sftp.Options{Files: map[string][]byte{
				"/hello.txt": []byte("hello sftp oracle\n"),
			}})
			ln, err := ssh.Serve(addr(), &ssh.Server{
				PasswordAuth: func(user, pass string) bool {
					return user == SSHUser && pass == SSHPass
				},
				PublicKeyAuth: func(user string, key ed25519.PublicKey) bool { return user == SSHUser },
				SubsystemHandler: func(name string, ch *ssh.Channel) {
					if name == "sftp" {
						files.ServeConn(ch)
					}
				},
				ExecHandler: func(cmd string, ch *ssh.Channel) {
					fmt.Fprintf(ch, "exec:%s\n", cmd)
					ch.SendExitStatus(0)
				},
			})
			return add("ssh", ln, err)
		},
		func() error {
			psk := make([]byte, 16)
			for i := range psk {
				fmt.Sscanf(DTLSPSKHex[i*2:i*2+2], "%02x", &psk[i])
			}
			ln, err := dtls.Listen(addr(), &dtls.Config{PSK: psk})
			if err != nil {
				return fmt.Errorf("dtls: %w", err)
			}
			s.Addrs["dtls"] = ln.Addr().String()
			s.closers = append(s.closers, ln)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						continue
					}
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
			return nil
		},
	)
	for _, step := range steps {
		if err := step(); err != nil {
			return fail(err)
		}
	}
	return s, nil
}
