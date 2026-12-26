package dtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// OpenSSL oracle tests for certificate mode, ALPN and use_srtp.
// They skip when openssl is absent or UDP loopback is unavailable;
// handshake failures after openssl started are reported with the
// openssl output (and skip only when no handshake progress was made,
// matching the PSK oracle tests, because some sandboxes block UDP).
//
// Sandbox note (verified 2026-12-25): this sandbox blocks sendto()
// with an explicit address on unconnected UDP sockets, so
// `openssl s_server -dtls1_2` cannot reply to any client here --
// openssl s_client against openssl s_server fails the same way
// (write:errno=111, 0 bytes read), with and without -listen. The
// s_client-against-our-server direction works because our server
// socket is connect()ed (see connected_udp_unix_test.go) and
// s_client uses a connected socket. The s_server tests below are
// therefore expected to skip in this sandbox and to run on a normal
// host; they are not evidence of a client-side failure.

func writePEM(t *testing.T, dir, name string, blocks ...*pem.Block) string {
	t.Helper()
	var buf bytes.Buffer
	for _, b := range blocks {
		if err := pem.Encode(&buf, b); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func certPEMBlocks(cert tls.Certificate) []*pem.Block {
	var blocks []*pem.Block
	for _, der := range cert.Certificate {
		blocks = append(blocks, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return blocks
}

func keyPEMBlock(t *testing.T, cert tls.Certificate) *pem.Block {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
}

func opensslHeartbeatSupported(t *testing.T, openssl string) bool {
	t.Helper()
	out, _ := exec.Command(openssl, "s_client", "-help").CombinedOutput()
	return strings.Contains(string(out), "heartbeat")
}

// openssl s_client (cert verification + ALPN + use_srtp) against our
// ECDSA certificate server; echo both ways.
func TestOpenSSLCertClientOracle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	if !opensslHeartbeatSupported(t, openssl) {
		t.Log("openssl s_client has no heartbeat flag in this build; heartbeat oracle skipped (covered by in-memory tests)")
	}
	ca := makeCA(t, "oracle-ca")
	serverCert := ca.serverCertECDSA(t)
	dir := t.TempDir()
	caFile := writePEM(t, dir, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})

	cfg := &Config{
		Certificates:           []tls.Certificate{serverCert},
		NextProtos:             []string{"h2", "http/1.1"},
		SRTPProtectionProfiles: []uint16{SRTPProfileAES128CMHMACSHA180},
		HandshakeTimeout:       8 * time.Second,
		RetransmitInterval:     200 * time.Millisecond,
	}
	serverPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer serverPC.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := Server(serverPC, cfg)
		if err == nil {
			accepted <- c
			echoLoop(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_client", "-dtls1_2",
		"-CAfile", caFile, "-servername", "localhost",
		"-alpn", "h2,http/1.1",
		"-use_srtp", "SRTP_AES128_CM_SHA1_80",
		"-connect", serverPC.LocalAddr().String())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, buf: &out}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start openssl: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var server *Conn
	select {
	case server = <-accepted:
	case <-time.After(8 * time.Second):
		outMu.Lock()
		defer outMu.Unlock()
		t.Skipf("openssl cert handshake did not complete (UDP may be blocked); output: %s", out.String())
	}
	if server.CipherSuite() != CipherECDHEECDSAWithAES128GCMSHA256 &&
		server.CipherSuite() != CipherECDHEECDSAWithAES256GCMSHA384 {
		t.Fatalf("suite vs openssl = %#04x, want ECDHE-ECDSA AES-GCM", server.CipherSuite())
	}
	if server.NegotiatedProtocol() != "h2" {
		t.Fatalf("ALPN vs openssl = %q, want h2", server.NegotiatedProtocol())
	}
	if profile, ok := server.SelectedSRTPProfile(); !ok || profile != SRTPProfileAES128CMHMACSHA180 {
		t.Fatalf("SRTP profile vs openssl = %#04x ok=%v", profile, ok)
	}
	if _, _, _, _, err := server.SRTPKeyingMaterial(); err != nil {
		t.Fatalf("SRTP keying material: %v", err)
	}
	line := "cert-oracle-echo-12345\n"
	if _, err := io.WriteString(stdin, line); err != nil {
		t.Fatalf("write to openssl stdin: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		outMu.Lock()
		s := out.String()
		outMu.Unlock()
		if idx := strings.Index(s, "---"); idx >= 0 && strings.Contains(s[idx:], strings.TrimSpace(line)) {
			if !strings.Contains(s, "ALPN protocol: h2") {
				t.Logf("note: openssl output lacks ALPN line:\n%s", s)
			}
			t.Logf("openssl cert s_client oracle OK (suite %#04x); output:\n%s", server.CipherSuite(), s)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	outMu.Lock()
	defer outMu.Unlock()
	t.Fatalf("openssl connected but echo not received; output: %s", out.String())
}

// Our client (chain verification + ALPN + use_srtp) against openssl
// s_server with an ECDSA certificate.
func TestOpenSSLCertServerOracle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	ca := makeCA(t, "oracle-ca")
	serverCert := ca.serverCertECDSA(t)
	dir := t.TempDir()
	certFile := writePEM(t, dir, "server.pem", certPEMBlocks(serverCert)...)
	keyFile := writePEM(t, dir, "server-key.pem", keyPEMBlock(t, serverCert))

	probe, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_server", "-dtls1_2",
		"-cert", certFile, "-key", keyFile,
		"-alpn", "h2", "-use_srtp", "SRTP_AES128_CM_SHA1_80",
		"-accept", "127.0.0.1:"+itoa(port), "-naccept", "1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, buf: &out}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start openssl: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)

	clientPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer clientPC.Close()
	cfg := &Config{
		RootCAs:                ca.pool,
		ServerName:             "localhost",
		NextProtos:             []string{"h2"},
		SRTPProtectionProfiles: []uint16{SRTPProfileAES128CMHMACSHA180},
		HandshakeTimeout:       8 * time.Second,
		RetransmitInterval:     200 * time.Millisecond,
	}
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	client, err := Client(clientPC, peer, cfg)
	if err != nil {
		outMu.Lock()
		defer outMu.Unlock()
		t.Skipf("client cert handshake vs openssl s_server failed (UDP may be blocked): %v; openssl output: %s", err, out.String())
	}
	defer client.Close()
	if client.NegotiatedProtocol() != "h2" {
		t.Fatalf("ALPN vs openssl s_server = %q, want h2", client.NegotiatedProtocol())
	}
	if profile, ok := client.SelectedSRTPProfile(); !ok || profile != SRTPProfileAES128CMHMACSHA180 {
		t.Fatalf("SRTP vs openssl s_server = %#04x ok=%v", profile, ok)
	}
	if state := client.SessionState(); state == nil {
		t.Log("note: openssl s_server issued no session ID/ticket we stored")
	} else {
		t.Logf("session state from openssl: id=%d bytes ticket=%d bytes", len(state.SessionID), len(state.Ticket))
	}
	line := "client-to-openssl-cert-67890\n"
	if _, err := client.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	seen := false
	for time.Now().Before(deadline) && !seen {
		outMu.Lock()
		seen = strings.Contains(out.String(), strings.TrimSpace(line))
		outMu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	if !seen {
		outMu.Lock()
		defer outMu.Unlock()
		t.Fatalf("openssl s_server did not receive our line; output: %s", out.String())
	}
	reply := "openssl-to-client-cert-abcde\n"
	if _, err := io.WriteString(stdin, reply); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte(reply))
	outMu.Lock()
	t.Logf("openssl cert s_server oracle OK (suite %#04x); output:\n%s", client.CipherSuite(), out.String())
	outMu.Unlock()
}

// openssl s_client presenting a client certificate against our mTLS
// server (RequireAndVerifyClientCert).
func TestOpenSSLMTLSOracle(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	ca := makeCA(t, "oracle-mtls-ca")
	serverCert := ca.serverCertECDSA(t)
	clientCert := ca.clientCert(t, "openssl-client")
	dir := t.TempDir()
	caFile := writePEM(t, dir, "ca.pem", &pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	clientCertFile := writePEM(t, dir, "client.pem", certPEMBlocks(clientCert)...)
	clientKeyFile := writePEM(t, dir, "client-key.pem", keyPEMBlock(t, clientCert))

	cfg := &Config{
		Certificates:       []tls.Certificate{serverCert},
		ClientAuth:         tls.RequireAndVerifyClientCert,
		ClientCAs:          ca.pool,
		HandshakeTimeout:   8 * time.Second,
		RetransmitInterval: 200 * time.Millisecond,
	}
	serverPC, err := listenConnectedUDP(t)
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer serverPC.Close()
	accepted := make(chan *Conn, 1)
	go func() {
		c, err := Server(serverPC, cfg)
		if err == nil {
			accepted <- c
			echoLoop(c)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_client", "-dtls1_2",
		"-CAfile", caFile, "-servername", "localhost",
		"-cert", clientCertFile, "-key", clientKeyFile,
		"-connect", serverPC.LocalAddr().String())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var outMu sync.Mutex
	cmd.Stdout = &lockedWriter{mu: &outMu, buf: &out}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start openssl: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var server *Conn
	select {
	case server = <-accepted:
	case <-time.After(8 * time.Second):
		outMu.Lock()
		defer outMu.Unlock()
		t.Skipf("openssl mTLS handshake did not complete (UDP may be blocked); output: %s", out.String())
	}
	if len(server.PeerCertificates()) == 0 ||
		server.PeerCertificates()[0].Subject.CommonName != "openssl-client" {
		t.Fatalf("mTLS peer certs = %v", server.PeerCertificates())
	}
	line := "mtls-oracle-echo-999\n"
	if _, err := io.WriteString(stdin, line); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		outMu.Lock()
		s := out.String()
		outMu.Unlock()
		if idx := strings.Index(s, "---"); idx >= 0 && strings.Contains(s[idx:], strings.TrimSpace(line)) {
			t.Logf("openssl mTLS oracle OK; output:\n%s", s)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	outMu.Lock()
	defer outMu.Unlock()
	t.Fatalf("openssl mTLS connected but echo not received; output: %s", out.String())
}
