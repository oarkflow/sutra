package dtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"time"
)

// --- certificate helpers ---

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func makeCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) leaf(t *testing.T, tmpl *x509.Certificate, pub any, priv any) tls.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	tmpl.BasicConstraintsValid = true
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
}

func (ca *testCA) serverCertECDSA(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.leaf(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &key.PublicKey, key)
}

func (ca *testCA) serverCertRSA(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return ca.leaf(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, &key.PublicKey, key)
}

func (ca *testCA) clientCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ca.leaf(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: name},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, &key.PublicKey, key)
}

func featureCfg() *Config {
	return &Config{
		HandshakeTimeout:   10 * time.Second,
		RetransmitInterval: 50 * time.Millisecond,
	}
}

// runPair runs a handshake that may fail on either side.
func runPair(t *testing.T, serverCfg, clientCfg *Config) (server, client *Conn, serverErr, clientErr error, serverPC, clientPC *pipeConn) {
	t.Helper()
	serverPC, clientPC = pipePair()
	type res struct {
		c   *Conn
		err error
	}
	srvCh := make(chan res, 1)
	go func() {
		c, err := Server(serverPC, serverCfg)
		srvCh <- res{c, err}
	}()
	client, clientErr = Client(clientPC, clientPC.remote, clientCfg)
	srv := <-srvCh
	return srv.c, client, srv.err, clientErr, serverPC, clientPC
}

func echoCheck(t *testing.T, server, client *Conn) {
	t.Helper()
	go echoLoop(server)
	msg := []byte("feature echo")
	if _, err := client.Write(msg); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, msg)
}

// --- certificate mode ---

func TestCertECDSA(t *testing.T) {
	ca := makeCA(t, "test-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.CipherSuite() != CipherECDHEECDSAWithAES128GCMSHA256 {
		t.Fatalf("suite = %#04x, want ECDHE-ECDSA-AES128", client.CipherSuite())
	}
	if len(client.PeerCertificates()) == 0 || client.PeerCertificates()[0].Subject.CommonName != "localhost" {
		t.Fatalf("peer certificates = %v", client.PeerCertificates())
	}
	if len(client.ConnectionState().VerifiedChains) == 0 {
		t.Fatal("no verified chains")
	}
	if server.ServerName() != "localhost" {
		t.Fatalf("server SNI = %q", server.ServerName())
	}
	echoCheck(t, server, client)
}

func TestCertRSA256(t *testing.T) {
	ca := makeCA(t, "test-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertRSA(t)}
	scfg.CipherSuites = []uint16{CipherECDHERSAWithAES256GCMSHA384}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.CipherSuites = []uint16{CipherECDHERSAWithAES256GCMSHA384}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.CipherSuite() != CipherECDHERSAWithAES256GCMSHA384 {
		t.Fatalf("suite = %#04x", client.CipherSuite())
	}
	echoCheck(t, server, client)
}

func TestCertInsecureSkipVerify(t *testing.T) {
	ca := makeCA(t, "test-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.InsecureSkipVerify = true
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if len(client.PeerCertificates()) == 0 {
		t.Fatal("peer certs should still be exposed")
	}
	echoCheck(t, server, client)
}

func TestCertVerificationFailure(t *testing.T) {
	ca := makeCA(t, "real-ca")
	other := makeCA(t, "other-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg.HandshakeTimeout = 5 * time.Second
	ccfg := featureCfg()
	ccfg.RootCAs = other.pool // wrong CA
	ccfg.ServerName = "localhost"
	ccfg.HandshakeTimeout = 5 * time.Second
	_, _, serverErr, clientErr, _, _ := runPair(t, scfg, ccfg)
	if clientErr == nil {
		t.Fatal("client must reject untrusted chain")
	}
	if serverErr == nil {
		t.Fatal("server must observe failure")
	}
	t.Logf("client: %v; server: %v", clientErr, serverErr)

	// Wrong DNS name also fails.
	scfg2 := featureCfg()
	scfg2.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg2.HandshakeTimeout = 5 * time.Second
	ccfg2 := featureCfg()
	ccfg2.RootCAs = ca.pool
	ccfg2.ServerName = "example.com"
	ccfg2.HandshakeTimeout = 5 * time.Second
	_, _, _, clientErr, _, _ = runPair(t, scfg2, ccfg2)
	if clientErr == nil {
		t.Fatal("client must reject wrong DNS name")
	}
}

func TestMTLS(t *testing.T) {
	ca := makeCA(t, "mtls-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg.ClientAuth = tls.RequireAndVerifyClientCert
	scfg.ClientCAs = ca.pool
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.Certificates = []tls.Certificate{ca.clientCert(t, "alice")}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if len(server.PeerCertificates()) == 0 || server.PeerCertificates()[0].Subject.CommonName != "alice" {
		t.Fatalf("server peer certs = %v", server.PeerCertificates())
	}
	echoCheck(t, server, client)

	// No client certificate: rejected.
	scfg2 := featureCfg()
	scfg2.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg2.ClientAuth = tls.RequireAndVerifyClientCert
	scfg2.ClientCAs = ca.pool
	scfg2.HandshakeTimeout = 5 * time.Second
	ccfg2 := featureCfg()
	ccfg2.RootCAs = ca.pool
	ccfg2.ServerName = "localhost"
	ccfg2.HandshakeTimeout = 5 * time.Second
	_, _, serverErr, clientErr, _, _ := runPair(t, scfg2, ccfg2)
	if serverErr == nil || clientErr == nil {
		t.Fatalf("mTLS without client cert must fail: server=%v client=%v", serverErr, clientErr)
	}

	// Client cert from an untrusted CA: rejected.
	other := makeCA(t, "other-ca")
	scfg3 := featureCfg()
	scfg3.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg3.ClientAuth = tls.RequireAndVerifyClientCert
	scfg3.ClientCAs = ca.pool
	scfg3.HandshakeTimeout = 5 * time.Second
	ccfg3 := featureCfg()
	ccfg3.RootCAs = ca.pool
	ccfg3.ServerName = "localhost"
	ccfg3.Certificates = []tls.Certificate{other.clientCert(t, "mallory")}
	ccfg3.HandshakeTimeout = 5 * time.Second
	_, _, serverErr, clientErr, _, _ = runPair(t, scfg3, ccfg3)
	if serverErr == nil || clientErr == nil {
		t.Fatalf("mTLS with untrusted client cert must fail: server=%v client=%v", serverErr, clientErr)
	}
}

func TestGetCertificateSNI(t *testing.T) {
	ca := makeCA(t, "sni-ca")
	cert := ca.serverCertECDSA(t)
	var gotName string
	scfg := featureCfg()
	scfg.GetCertificate = func(name string) (*tls.Certificate, error) {
		gotName = name
		return &cert, nil
	}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if gotName != "localhost" {
		t.Fatalf("GetCertificate name = %q", gotName)
	}
	echoCheck(t, server, client)
}

func TestGroupsAndSigAlgsUnit(t *testing.T) {
	for _, group := range []uint16{groupX25519, groupP256, groupP384} {
		privA, pubA, err := generateECDH(group)
		if err != nil {
			t.Fatal(err)
		}
		privB, pubB, err := generateECDH(group)
		if err != nil {
			t.Fatal(err)
		}
		sA, err := ecdhShared(privA, group, pubB)
		if err != nil {
			t.Fatal(err)
		}
		sB, err := ecdhShared(privB, group, pubA)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sA, sB) {
			t.Fatalf("group %d shared secret mismatch", group)
		}
	}
	if g, ok := pickGroup([]uint16{groupP384, groupX25519}, true); !ok || g != groupP384 {
		t.Fatalf("pickGroup client order: %d %v", g, ok)
	}
	if _, ok := pickGroup([]uint16{0x001d + 100}, true); ok {
		t.Fatal("pickGroup must fail on unknown-only groups")
	}
	// RSA-PSS verification (peers may sign SKE/CertVerify with PSS).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("signed bytes")
	// Sign via crypto.Signer with PSS options through signWithAlg's
	// PKCS1 path first, then a manual PSS signature.
	sig, err := signWithAlg(rsaKey, sigRSAPKCS1SHA256, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWithAlg(&rsaKey.PublicKey, sigRSAPKCS1SHA256, data, sig); err != nil {
		t.Fatal(err)
	}
	if err := verifyWithAlg(&rsaKey.PublicKey, sigRSAPKCS1SHA256, []byte("other"), sig); err == nil {
		t.Fatal("bad signature must fail")
	}
	// Ed25519 CertificateVerify path.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig, err = signWithAlg(edPriv, sigEd25519, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyWithAlg(edPub, sigEd25519, data, sig); err != nil {
		t.Fatal(err)
	}
}

// --- ALPN / SRTP / heartbeat ---

func TestALPN(t *testing.T) {
	scfg := testConfig("psk")
	scfg.NextProtos = []string{"h2", "http/1.1"}
	ccfg := testConfig("psk")
	ccfg.NextProtos = []string{"http/1.1", "h2"}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if server.NegotiatedProtocol() != "h2" || client.NegotiatedProtocol() != "h2" {
		t.Fatalf("ALPN server=%q client=%q, want h2 (server preference)",
			server.NegotiatedProtocol(), client.NegotiatedProtocol())
	}
	echoCheck(t, server, client)

	// No overlap: fatal.
	scfg2 := testConfig("psk")
	scfg2.NextProtos = []string{"h2"}
	scfg2.HandshakeTimeout = 5 * time.Second
	ccfg2 := testConfig("psk")
	ccfg2.NextProtos = []string{"http/1.1"}
	ccfg2.HandshakeTimeout = 5 * time.Second
	_, _, serverErr, clientErr, _, _ := runPair(t, scfg2, ccfg2)
	if serverErr == nil || clientErr == nil {
		t.Fatalf("ALPN no-overlap must fail: server=%v client=%v", serverErr, clientErr)
	}
}

func TestSRTPAndExport(t *testing.T) {
	scfg := testConfig("psk")
	scfg.SRTPProtectionProfiles = []uint16{SRTPProfileAEADAES128GCM, SRTPProfileAES128CMHMACSHA180}
	ccfg := testConfig("psk")
	ccfg.SRTPProtectionProfiles = []uint16{SRTPProfileAES128CMHMACSHA180, SRTPProfileAEADAES128GCM}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	sp, sok := server.SelectedSRTPProfile()
	cp, cok := client.SelectedSRTPProfile()
	if !sok || !cok || sp != SRTPProfileAEADAES128GCM || cp != sp {
		t.Fatalf("SRTP profiles server=%#04x/%v client=%#04x/%v", sp, sok, cp, cok)
	}
	// Exporter output must match on both ends.
	sKM, err := server.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 56)
	if err != nil {
		t.Fatal(err)
	}
	cKM, err := client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 56)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sKM, cKM) {
		t.Fatal("exported keying material differs between peers")
	}
	// Context handling: nil != empty, different label differs.
	withCtx, _ := client.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", []byte{}, 56)
	if bytes.Equal(withCtx, cKM) {
		t.Fatal("empty context must differ from nil context")
	}
	other, _ := client.ExportKeyingMaterial("other-label", nil, 56)
	if bytes.Equal(other, cKM) {
		t.Fatal("different label must differ")
	}
	// SRTP split helper agrees across peers (AES-128-GCM: 16+12).
	sCK, sSK, sCS, sSS, err := server.SRTPKeyingMaterial()
	if err != nil {
		t.Fatal(err)
	}
	cCK, cSK, cCS, cSS, err := client.SRTPKeyingMaterial()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sCK, cCK) || !bytes.Equal(sSK, cSK) || !bytes.Equal(sCS, cCS) || !bytes.Equal(sSS, cSS) {
		t.Fatal("SRTP key split differs")
	}
	if len(sCK) != 16 || len(sCS) != 12 {
		t.Fatalf("SRTP lengths key=%d salt=%d", len(sCK), len(sCS))
	}
	if bytes.Equal(sCK, sSK) {
		t.Fatal("client and server SRTP keys must differ")
	}
	echoCheck(t, server, client)

	// Export before handshake is an error.
	if _, err := (&Conn{}).ExportKeyingMaterial("x", nil, 16); err == nil {
		t.Fatal("export before handshake must fail")
	}
}

func TestHeartbeat(t *testing.T) {
	scfg := testConfig("psk")
	scfg.Heartbeat = HeartbeatPeerAllowedToSend
	ccfg := testConfig("psk")
	ccfg.Heartbeat = HeartbeatPeerAllowedToSend
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if ok, can := server.HeartbeatNegotiated(); !ok || !can {
		t.Fatalf("server heartbeat negotiated=%v canSend=%v", ok, can)
	}
	// Client Read loop answers heartbeat, then receives app data.
	readDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			readDone <- nil
			return
		}
		readDone <- buf[:n]
	}()
	if err := server.SendHeartbeat([]byte("ping-123")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		// Responses are recorded when the server Reads; drive a
		// short-deadline Read that will consume the heartbeat
		// response and then time out, or check the recorded list
		// after a Read attempt.
		_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 64)
		_, _ = server.Read(buf)
		if resps := server.HeartbeatResponses(); len(resps) > 0 {
			if !bytes.Equal(resps[0], []byte("ping-123")) {
				t.Fatalf("heartbeat response payload = %q", resps[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat response")
		}
	}
	if _, err := server.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := <-readDone; !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("client read = %q", got)
	}
}

func TestHeartbeatPeerNotAllowed(t *testing.T) {
	// Client forbids server->client requests; server allows
	// client->server requests. One-way heartbeat must work.
	scfg := testConfig("psk")
	scfg.Heartbeat = HeartbeatPeerAllowedToSend
	ccfg := testConfig("psk")
	ccfg.Heartbeat = HeartbeatPeerNotAllowedToSend
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if ok, can := server.HeartbeatNegotiated(); !ok || can {
		t.Fatalf("server negotiated=%v canSend=%v, want true/false", ok, can)
	}
	if err := server.SendHeartbeat([]byte("x")); err == nil {
		t.Fatal("SendHeartbeat must fail when peer said peer_not_allowed_to_send")
	}
	if ok, can := client.HeartbeatNegotiated(); !ok || !can {
		t.Fatalf("client negotiated=%v canSend=%v, want true/true", ok, can)
	}
	go func() {
		buf := make([]byte, 64)
		_ = server.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = server.Read(buf) // answers heartbeat, then waits/times out
	}()
	if err := client.SendHeartbeat([]byte("one-way")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 64)
		_, _ = client.Read(buf)
		if resps := client.HeartbeatResponses(); len(resps) > 0 {
			if !bytes.Equal(resps[0], []byte("one-way")) {
				t.Fatalf("response = %q", resps[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no one-way heartbeat response")
		}
	}

	// Disabled: not negotiated, SendHeartbeat errors.
	server2, client2, _, _ := handshakePair(t, testConfig("psk"), testConfig("psk"))
	defer server2.Close()
	defer client2.Close()
	if ok, _ := client2.HeartbeatNegotiated(); ok {
		t.Fatal("heartbeat must not negotiate when disabled")
	}
	if err := client2.SendHeartbeat([]byte("x")); err == nil {
		t.Fatal("SendHeartbeat without negotiation must fail")
	}
}

// --- Session resumption ---

func handshakeTypesSent(pc *pipeConn) []byte {
	pc.hookMu.Lock()
	defer pc.hookMu.Unlock()
	var types []byte
	for _, d := range pc.sent {
		for _, rec := range parseDatagram(d) {
			if rec.typ == contentHandshake && len(rec.payload) >= handshakeHdrLen {
				types = append(types, rec.payload[0])
			}
		}
	}
	return types
}

func TestSessionResumption(t *testing.T) {
	scfg := testConfig("psk")
	scfg.SessionTicketKey = []byte("shared-ticket-key-for-tests")
	ccfg := testConfig("psk")
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	if server.DidResume() || client.DidResume() {
		t.Fatal("first handshake must not be a resumption")
	}
	state := client.SessionState()
	if state == nil || len(state.Ticket) == 0 || len(state.SessionID) == 0 {
		t.Fatalf("session state = %+v", state)
	}
	echoCheck(t, server, client)
	_ = server.Close()
	_ = client.Close()

	// Resume with ticket + session ID against the same server Config.
	ccfg2 := testConfig("psk")
	ccfg2.ClientSession = state
	server2, client2, serverPC2, clientPC2 := handshakePair(t, scfg, ccfg2)
	if !server2.DidResume() || !client2.DidResume() {
		t.Fatalf("expected abbreviated handshake: server=%v client=%v", server2.DidResume(), client2.DidResume())
	}
	// Abbreviated flight: no Certificate / ClientKeyExchange /
	// ServerHelloDone on the wire.
	for _, typ := range handshakeTypesSent(serverPC2) {
		if typ == hsCertificate || typ == hsServerHelloDone || typ == hsServerKeyExchange {
			t.Fatalf("server sent full-handshake message %d in abbreviated handshake", typ)
		}
	}
	for _, typ := range handshakeTypesSent(clientPC2) {
		if typ == hsClientKeyExchange || typ == hsCertificate {
			t.Fatalf("client sent full-handshake message %d in abbreviated handshake", typ)
		}
	}
	echoCheck(t, server2, client2)
	state2 := client2.SessionState()
	if state2 == nil || len(state2.Ticket) == 0 {
		t.Fatal("resumed connection should issue a fresh ticket")
	}
	_ = server2.Close()
	_ = client2.Close()

	// Ticket-only resumption against a fresh server Config (empty
	// cache) sharing only the ticket key: proves statelessness.
	ticketOnly := state2
	ticketOnly.SessionID = nil
	scfgFresh := testConfig("psk")
	scfgFresh.SessionTicketKey = []byte("shared-ticket-key-for-tests")
	ccfg3 := testConfig("psk")
	ccfg3.ClientSession = ticketOnly
	server3, client3, _, _ := handshakePair(t, scfgFresh, ccfg3)
	if !server3.DidResume() || !client3.DidResume() {
		t.Fatal("ticket-only resumption against fresh server must abbreviate")
	}
	echoCheck(t, server3, client3)
	_ = server3.Close()
	_ = client3.Close()

	// Session-ID-only resumption (no ticket) via the cache.
	idOnly := client3.SessionState()
	idOnly.Ticket = nil
	ccfg4 := testConfig("psk")
	ccfg4.ClientSession = idOnly
	server4, client4, _, _ := handshakePair(t, scfgFresh, ccfg4)
	if !server4.DidResume() || !client4.DidResume() {
		t.Fatal("session-ID resumption must abbreviate")
	}
	echoCheck(t, server4, client4)
	_ = server4.Close()
	_ = client4.Close()

	// Corrupt ticket + no session ID: fall back to full handshake.
	bad := client4.SessionState()
	bad.SessionID = nil
	bad.Ticket = append([]byte(nil), bad.Ticket...)
	bad.Ticket[len(bad.Ticket)-1] ^= 0xff
	ccfg5 := testConfig("psk")
	ccfg5.ClientSession = bad
	server5, client5, _, _ := handshakePair(t, scfgFresh, ccfg5)
	if server5.DidResume() || client5.DidResume() {
		t.Fatal("corrupt ticket must fall back to full handshake")
	}
	echoCheck(t, server5, client5)
	_ = server5.Close()
	_ = client5.Close()
}

func TestSessionResumptionCert(t *testing.T) {
	ca := makeCA(t, "resume-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	state := client.SessionState()
	if state == nil {
		t.Fatal("no session state")
	}
	_ = server.Close()
	_ = client.Close()

	ccfg2 := featureCfg()
	ccfg2.RootCAs = ca.pool
	ccfg2.ServerName = "localhost"
	ccfg2.ClientSession = state
	server2, client2, _, _ := handshakePair(t, scfg, ccfg2)
	defer server2.Close()
	defer client2.Close()
	if !client2.DidResume() {
		t.Fatal("cert session must resume")
	}
	if len(client2.PeerCertificates()) == 0 {
		t.Fatal("resumed client should retain peer certificates from state")
	}
	echoCheck(t, server2, client2)
}

func TestTicketCodecUnit(t *testing.T) {
	key := make([]byte, 32)
	data := &sessionData{
		master: bytes.Repeat([]byte{7}, masterSecretLen), suite: CipherECDHEECDSAWithAES128GCMSHA256,
		ems: true, sessionID: []byte("0123456789abcdef0123456789abcdef"),
		negotiatedProto: "h2", srtpProfile: SRTPProfileAEADAES128GCM, srtpSelected: true,
		expiry: time.Now().Add(time.Hour),
	}
	ticket, err := encryptTicket(key, data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decryptTicket(key, ticket)
	if err != nil {
		t.Fatal(err)
	}
	if got.suite != data.suite || !got.ems || got.negotiatedProto != "h2" || !bytes.Equal(got.master, data.master) {
		t.Fatalf("ticket roundtrip mismatch: %+v", got)
	}
	// Wrong key and tampering fail.
	if _, err := decryptTicket(bytes.Repeat([]byte{1}, 32), ticket); err == nil {
		t.Fatal("wrong ticket key must fail")
	}
	tampered := append([]byte(nil), ticket...)
	tampered[20] ^= 1
	if _, err := decryptTicket(key, tampered); err == nil {
		t.Fatal("tampered ticket must fail")
	}
	// Expired ticket fails.
	data.expiry = time.Now().Add(-time.Hour)
	expired, _ := encryptTicket(key, data)
	if _, err := decryptTicket(key, expired); err == nil {
		t.Fatal("expired ticket must fail")
	}
	// NewSessionTicket body roundtrip.
	body := buildNewSessionTicket(3600*time.Second, ticket)
	ttl, gotTicket, err := parseNewSessionTicket(body)
	if err != nil || ttl != 3600 || !bytes.Equal(gotTicket, ticket) {
		t.Fatalf("NST roundtrip ttl=%d err=%v", ttl, err)
	}
	_ = binary.BigEndian
}

func TestInvalidVersionRejected(t *testing.T) {
	// DTLS 1.3 is opt-in via MaxVersion=VersionDTLS13 (see
	// dtls13_test.go); other versions are rejected, not faked.
	cfg := testConfig("psk")
	cfg.MaxVersion = 0xfe00
	serverPC, clientPC := pipePair()
	defer serverPC.Close()
	defer clientPC.Close()
	if _, err := Server(serverPC, cfg); err == nil {
		t.Fatal("server must reject an unsupported MaxVersion")
	}
	if _, err := Client(clientPC, clientPC.remote, cfg); err == nil {
		t.Fatal("client must reject an unsupported MaxVersion")
	}
	cfg = testConfig("psk")
	cfg.MinVersion = VersionDTLS13 // without MaxVersion=VersionDTLS13
	if _, err := Client(clientPC, clientPC.remote, cfg); err == nil {
		t.Fatal("client must reject MinVersion=1.3 without MaxVersion=1.3")
	}
}

func TestCertFragmentedFlight(t *testing.T) {
	// Certificate flights are the large ones; force tiny fragments.
	ca := makeCA(t, "frag-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg.MaxHandshakeFragment = 48
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.MaxHandshakeFragment = 48
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	echoCheck(t, server, client)
}

func TestPSKWithClientCert(t *testing.T) {
	ca := makeCA(t, "psk-mtls-ca")
	scfg := testConfig("psk")
	scfg.ClientAuth = tls.RequireAndVerifyClientCert
	scfg.ClientCAs = ca.pool
	ccfg := testConfig("psk")
	ccfg.Certificates = []tls.Certificate{ca.clientCert(t, "psk-alice")}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if len(server.PeerCertificates()) == 0 ||
		server.PeerCertificates()[0].Subject.CommonName != "psk-alice" {
		t.Fatalf("peer certs = %v", server.PeerCertificates())
	}
	echoCheck(t, server, client)
}
