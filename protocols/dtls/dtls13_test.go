package dtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"sync"
	"testing"
	"time"
)

func cfg13PSK() *Config {
	cfg := testConfig("secret-psk")
	cfg.MaxVersion = VersionDTLS13
	return cfg
}

func TestDTLS13PSKHandshakeEcho(t *testing.T) {
	server, client, _, _ := handshakePair(t, cfg13PSK(), cfg13PSK())
	defer server.Close()
	defer client.Close()
	if client.Version() != VersionDTLS13 || server.Version() != VersionDTLS13 {
		t.Fatalf("versions client=%#04x server=%#04x", client.Version(), server.Version())
	}
	if client.CipherSuite() != CipherTLSAES128GCMSHA256 {
		t.Fatalf("suite = %#04x", client.CipherSuite())
	}
	echoCheck(t, server, client)
	// Exporter must agree on both sides and differ by label/context.
	a, err := client.ExportKeyingMaterial("test-exporter", []byte("ctx"), 32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := server.ExportKeyingMaterial("test-exporter", []byte("ctx"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("exporter mismatch between peers")
	}
	c, _ := client.ExportKeyingMaterial("test-exporter", []byte("other"), 32)
	if bytes.Equal(a, c) {
		t.Fatal("exporter ignores context")
	}
}

func TestDTLS13ChaChaPSK(t *testing.T) {
	scfg, ccfg := cfg13PSK(), cfg13PSK()
	scfg.CipherSuites = []uint16{CipherTLSChaCha20Poly1305SHA256}
	ccfg.CipherSuites = []uint16{CipherTLSChaCha20Poly1305SHA256}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.CipherSuite() != CipherTLSChaCha20Poly1305SHA256 {
		t.Fatalf("suite = %#04x", client.CipherSuite())
	}
	echoCheck(t, server, client)
}

func TestDTLS13PSKKEOnly(t *testing.T) {
	// psk_ke only, no key shares: no ECDHE in the handshake secret.
	scfg, ccfg := cfg13PSK(), cfg13PSK()
	ccfg.pskModes13 = []byte{0}
	ccfg.keyShareGroups = []uint16{}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	echoCheck(t, server, client)
}

func TestDTLS13CertECDSA(t *testing.T) {
	ca := makeCA(t, "dtls13-ca")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.Version() != VersionDTLS13 {
		t.Fatalf("version = %#04x", client.Version())
	}
	if len(client.PeerCertificates()) == 0 {
		t.Fatal("no peer certificates")
	}
	echoCheck(t, server, client)
}

func TestDTLS13CertRSAAndAES256(t *testing.T) {
	ca := makeCA(t, "dtls13-rsa-ca")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.CipherSuites = []uint16{CipherTLSAES256GCMSHA384}
	scfg.Certificates = []tls.Certificate{ca.serverCertRSA(t)}
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.CipherSuites = []uint16{CipherTLSAES256GCMSHA384}
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.CipherSuite() != CipherTLSAES256GCMSHA384 {
		t.Fatalf("suite = %#04x", client.CipherSuite())
	}
	echoCheck(t, server, client)
}

func TestDTLS13MTLS(t *testing.T) {
	ca := makeCA(t, "dtls13-mtls-ca")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg.ClientAuth = tls.RequireAndVerifyClientCert
	scfg.ClientCAs = ca.pool
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.Certificates = []tls.Certificate{ca.clientCert(t, "alice13")}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if len(server.PeerCertificates()) == 0 || server.PeerCertificates()[0].Subject.CommonName != "alice13" {
		t.Fatalf("server peer certs = %v", server.PeerCertificates())
	}
	echoCheck(t, server, client)
}

func TestDTLS13GroupRetryHRR(t *testing.T) {
	// Client sends no key shares; server must HelloRetryRequest
	// for a group (cookie is also on by default).
	ca := makeCA(t, "dtls13-hrr-ca")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.keyShareGroups = []uint16{}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	echoCheck(t, server, client)
}

func TestDTLS13FallbackTo12(t *testing.T) {
	// 1.3-capable client, 1.2-only server: DTLS 1.2 handshake.
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), cfg13PSK())
	defer server.Close()
	defer client.Close()
	if client.Version() != VersionDTLS12 {
		t.Fatalf("version = %#04x, want 1.2 fallback", client.Version())
	}
	echoCheck(t, server, client)
}

func TestDTLS13MinVersionRejects12(t *testing.T) {
	ccfg := cfg13PSK()
	ccfg.MinVersion = VersionDTLS13
	server, client, serverErr, clientErr, _, _ := runPair(t, testConfig("secret-psk"), ccfg)
	if clientErr == nil {
		t.Fatal("MinVersion=1.3 client accepted a 1.2 server")
	}
	if server != nil {
		server.Close()
	}
	if client != nil {
		client.Close()
	}
	_ = serverErr
}

func TestDTLS13KeyUpdate(t *testing.T) {
	server, client, _, _ := handshakePair(t, cfg13PSK(), cfg13PSK())
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	roundTrip := func(msg string) {
		t.Helper()
		if _, err := client.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		readExact(t, client, []byte(msg))
	}
	roundTrip("before")
	if err := client.KeyUpdate(true); err != nil {
		t.Fatal(err)
	}
	roundTrip("after-client-update")
	if client.v13.writeEpoch != 4 {
		t.Fatalf("client write epoch = %d, want 4", client.v13.writeEpoch)
	}
	// Second update rotates again (epoch 5; low bits wrap past 4).
	if err := client.KeyUpdate(false); err != nil {
		t.Fatal(err)
	}
	roundTrip("after-second-update")
	if client.v13.writeEpoch != 5 {
		t.Fatalf("client write epoch = %d, want 5", client.v13.writeEpoch)
	}
}

func TestDTLS13ConnectionID(t *testing.T) {
	scfg, ccfg := cfg13PSK(), cfg13PSK()
	scfg.ConnectionID = []byte("server-cid")
	ccfg.ConnectionID = []byte("client-cid")
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if string(client.LocalConnectionID()) != "client-cid" || string(client.PeerConnectionID()) != "server-cid" {
		t.Fatalf("client CIDs local=%q peer=%q", client.LocalConnectionID(), client.PeerConnectionID())
	}
	if string(server.LocalConnectionID()) != "server-cid" || string(server.PeerConnectionID()) != "client-cid" {
		t.Fatalf("server CIDs local=%q peer=%q", server.LocalConnectionID(), server.PeerConnectionID())
	}
	go echoLoop(server)
	if _, err := client.Write([]byte("cid echo")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("cid echo"))

	// NewConnectionId: client switches the CID the server stamps.
	if err := client.SendNewConnectionID([]byte("client-cid-2")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("after new cid")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("after new cid"))
	if string(server.PeerConnectionID()) != "client-cid-2" {
		t.Fatalf("server peer CID = %q, want client-cid-2", server.PeerConnectionID())
	}

	// RequestConnectionId: server provides a fresh CID for itself.
	if err := client.RequestConnectionID(1); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("after request cid")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("after request cid"))
	if string(client.PeerConnectionID()) == "server-cid" {
		t.Fatal("peer CID did not change after RequestConnectionId")
	}
	if string(server.LocalConnectionID()) != string(client.PeerConnectionID()) {
		t.Fatalf("CID mismatch server local=%q client peer=%q",
			server.LocalConnectionID(), client.PeerConnectionID())
	}
}

func TestDTLS13ServerFlightLoss(t *testing.T) {
	// Drop the first encrypted server flight datagram; the client
	// retransmits ClientHello and the server resends its flight.
	serverPC, clientPC := pipePair()
	var mu sync.Mutex
	dropped := false
	serverPC.hook = func(data []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if !dropped && len(data) > 0 && data[0]&0xe0 == 0x20 {
			dropped = true
			return true
		}
		return false
	}
	type res struct {
		c   *Conn
		err error
	}
	srvCh := make(chan res, 1)
	go func() {
		c, err := Server(serverPC, cfg13PSK())
		srvCh <- res{c, err}
	}()
	client, err := Client(clientPC, clientPC.remote, cfg13PSK())
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server: %v", srv.err)
	}
	defer srv.c.Close()
	defer client.Close()
	if !dropped {
		t.Fatal("test never dropped a datagram")
	}
	echoCheck(t, srv.c, client)
}

func TestDTLS13ClientFinishedLoss(t *testing.T) {
	// Drop the client's ACK and Finished; the server retransmits
	// its flight, the client (in Read) resends Finished.
	serverPC, clientPC := pipePair()
	var mu sync.Mutex
	unifiedSeen := 0
	clientPC.hook = func(data []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if len(data) > 0 && data[0]&0xe0 == 0x20 {
			unifiedSeen++
			if unifiedSeen <= 2 {
				return true
			}
		}
		return false
	}
	type res struct {
		c   *Conn
		err error
	}
	srvCh := make(chan res, 1)
	go func() {
		c, err := Server(serverPC, cfg13PSK())
		if err == nil {
			go echoLoop(c)
		}
		srvCh <- res{c, err}
	}()
	client, err := Client(clientPC, clientPC.remote, cfg13PSK())
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	defer client.Close()
	// Reading drives the duplicate-flight retransmission.
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("ping"))
	srv := <-srvCh
	if srv.err != nil {
		t.Fatalf("server: %v", srv.err)
	}
	defer srv.c.Close()
}

func TestDTLS13FragmentedCertFlight(t *testing.T) {
	ca := makeCA(t, "dtls13-frag-ca")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	scfg.MaxHandshakeFragment = 48
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.MaxHandshakeFragment = 48
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	echoCheck(t, server, client)
}

// --- DTLS 1.2 ChaCha / CBC / DHE suites ---

func TestSuites12ChaChaCBCDHE(t *testing.T) {
	ca := makeCA(t, "suites-ca")
	ecdsaCert := ca.serverCertECDSA(t)
	rsaCert := ca.serverCertRSA(t)
	cases := []struct {
		name  string
		suite uint16
		cert  *tls.Certificate // nil => PSK
		etm   bool
	}{
		{"PSK-ChaCha", CipherPSKWithChaCha20Poly1305SHA256, nil, false},
		{"PSK-CBC128-EtM", CipherPSKWithAES128CBCSHA256, nil, true},
		{"PSK-CBC256-EtM", CipherPSKWithAES256CBCSHA384, nil, true},
		{"ECDHE-ECDSA-ChaCha", CipherECDHEECDSAWithChaCha20Poly1305SHA256, &ecdsaCert, false},
		{"ECDHE-ECDSA-CBC128", CipherECDHEECDSAWithAES128CBCSHA256, &ecdsaCert, true},
		{"ECDHE-ECDSA-CBC256", CipherECDHEECDSAWithAES256CBCSHA384, &ecdsaCert, true},
		{"ECDHE-RSA-ChaCha", CipherECDHERSAWithChaCha20Poly1305SHA256, &rsaCert, false},
		{"ECDHE-RSA-CBC128", CipherECDHERSAWithAES128CBCSHA256, &rsaCert, true},
		{"DHE-RSA-AES128GCM", CipherDHERSAWithAES128GCMSHA256, &rsaCert, false},
		{"DHE-RSA-AES256GCM", CipherDHERSAWithAES256GCMSHA384, &rsaCert, false},
		{"DHE-RSA-ChaCha", CipherDHERSAWithChaCha20Poly1305SHA256, &rsaCert, false},
		{"DHE-RSA-CBC128", CipherDHERSAWithAES128CBCSHA256, &rsaCert, true},
		{"DHE-RSA-CBC256-SHA256", CipherDHERSAWithAES256CBCSHA256, &rsaCert, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scfg := featureCfg()
			ccfg := featureCfg()
			scfg.CipherSuites = []uint16{tc.suite}
			ccfg.CipherSuites = []uint16{tc.suite}
			if tc.cert != nil {
				scfg.Certificates = []tls.Certificate{*tc.cert}
				ccfg.RootCAs = ca.pool
				ccfg.ServerName = "localhost"
			} else {
				scfg.PSK = []byte("secret-psk")
				ccfg.PSK = []byte("secret-psk")
			}
			server, client, _, _ := handshakePair(t, scfg, ccfg)
			defer server.Close()
			defer client.Close()
			if client.CipherSuite() != tc.suite {
				t.Fatalf("suite = %#04x, want %#04x", client.CipherSuite(), tc.suite)
			}
			if client.etm != tc.etm || server.etm != tc.etm {
				t.Fatalf("etm client=%v server=%v, want %v", client.etm, server.etm, tc.etm)
			}
			echoCheck(t, server, client)
		})
	}
}

func TestCBCWithoutEtM(t *testing.T) {
	scfg := testConfig("secret-psk")
	ccfg := testConfig("secret-psk")
	scfg.CipherSuites = []uint16{CipherPSKWithAES128CBCSHA256}
	ccfg.CipherSuites = []uint16{CipherPSKWithAES128CBCSHA256}
	scfg.DisableEncryptThenMAC = true
	ccfg.DisableEncryptThenMAC = true
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.etm || server.etm {
		t.Fatal("EtM negotiated despite DisableEncryptThenMAC")
	}
	echoCheck(t, server, client)
}

func TestChaChaPoly1305Vector(t *testing.T) {
	// RFC 8439 §A.5 test vector.
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	plain := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")
	aead, err := newChaChaPoly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(nil, nonce, plain, aad)
	if !bytes.Equal(sealed[:len(wantCT)], wantCT) || !bytes.Equal(sealed[len(wantCT):], wantTag) {
		t.Fatalf("sealed mismatch:\n got %x\nwant %x%x", sealed, wantCT, wantTag)
	}
	opened, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("open: %v %q", err, opened)
	}
}

// --- Connection IDs (1.2), RecordConn, renegotiation ---

func TestConnectionID12(t *testing.T) {
	scfg := testConfig("secret-psk")
	ccfg := testConfig("secret-psk")
	scfg.ConnectionID = []byte("srv-cid-12")
	ccfg.ConnectionID = []byte("cli-cid-12")
	server, client, serverPC, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if string(client.LocalConnectionID()) != "cli-cid-12" || string(client.PeerConnectionID()) != "srv-cid-12" {
		t.Fatalf("client CIDs local=%q peer=%q", client.LocalConnectionID(), client.PeerConnectionID())
	}
	go echoLoop(server)
	if _, err := client.Write([]byte("cid12 echo")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("cid12 echo"))
	// Server application records must be tls12_cid records carrying
	// the client's CID.
	serverPC.hookMu.Lock()
	defer serverPC.hookMu.Unlock()
	found := false
	for _, dgram := range serverPC.sent {
		if len(dgram) > 11 && dgram[0] == contentTLS12CID &&
			bytes.Equal(dgram[11:11+len("cli-cid-12")], []byte("cli-cid-12")) {
			found = true
		}
	}
	if !found {
		t.Fatal("no tls12_cid record carrying the client CID was sent by the server")
	}
}

func TestRecordConn(t *testing.T) {
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	src := server.RecordConn()
	crc := client.RecordConn()
	go func() {
		for {
			rec, err := src.ReadRecord()
			if err != nil {
				return
			}
			// Echo each record back as its own record, prefixed.
			_ = src.WriteRecord(append([]byte("re:"), rec...))
		}
	}()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	for _, msg := range []string{"one", "", "three-three-three"} {
		if err := crc.WriteRecord([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		got, err := crc.ReadRecord()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "re:"+msg {
			t.Fatalf("record boundary lost: got %q want %q", got, "re:"+msg)
		}
	}
	if err := crc.WriteRecord(make([]byte, maxRecordPlain+1)); err == nil {
		t.Fatal("oversize WriteRecord accepted")
	}
	if crc.Conn() != client {
		t.Fatal("RecordConn.Conn mismatch")
	}
}

func TestRecordConn13(t *testing.T) {
	server, client, _, _ := handshakePair(t, cfg13PSK(), cfg13PSK())
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	rc := client.RecordConn()
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := rc.WriteRecord([]byte("record13")); err != nil {
		t.Fatal(err)
	}
	got, err := rc.ReadRecord()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "record13" {
		t.Fatalf("got %q", got)
	}
}

func TestRenegotiationClientInitiated(t *testing.T) {
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	if _, err := client.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("before"))
	epochBefore := client.writeEpoch
	if err := client.Renegotiate(); err != nil {
		t.Fatalf("Renegotiate: %v", err)
	}
	if client.writeEpoch != epochBefore+1 || client.readEpoch != epochBefore+1 {
		t.Fatalf("epochs write=%d read=%d, want %d", client.writeEpoch, client.readEpoch, epochBefore+1)
	}
	if _, err := client.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("after"))
	// Renegotiate again (prev Finished chain must advance).
	if err := client.Renegotiate(); err != nil {
		t.Fatalf("second Renegotiate: %v", err)
	}
	if _, err := client.Write([]byte("after2")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("after2"))
}

func TestRenegotiationServerInitiated(t *testing.T) {
	server, client, _, _ := handshakePair(t, testConfig("secret-psk"), testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	errCh := make(chan error, 1)
	go func() { errCh <- server.Renegotiate() }()
	// Client Read processes HelloRequest, renegotiates, then waits
	// for application data.
	readCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			readCh <- []byte("err: " + err.Error())
			return
		}
		readCh <- buf[:n]
	}()
	if err := <-errCh; err != nil {
		t.Fatalf("server Renegotiate: %v", err)
	}
	if _, err := server.Write([]byte("post-reneg")); err != nil {
		t.Fatal(err)
	}
	if got := <-readCh; string(got) != "post-reneg" {
		t.Fatalf("client read %q", got)
	}
}

func TestRenegotiationCert(t *testing.T) {
	ca := makeCA(t, "reneg-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	if err := client.Renegotiate(); err != nil {
		t.Fatalf("Renegotiate: %v", err)
	}
	if _, err := client.Write([]byte("cert reneg echo")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("cert reneg echo"))
}

func TestRenegotiationDisabled(t *testing.T) {
	scfg := testConfig("secret-psk")
	scfg.DisableRenegotiation = true
	server, client, _, _ := handshakePair(t, scfg, testConfig("secret-psk"))
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	if err := client.Renegotiate(); err == nil {
		t.Fatal("renegotiation succeeded against DisableRenegotiation server")
	}
	// Connection continues under the old keys.
	if _, err := client.Write([]byte("still works")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("still works"))
}

// --- OCSP ---

// buildOCSPResponse creates a signed BasicOCSPResponse for leaf
// issued by ca, with the given status ("good" or "revoked").
func buildOCSPResponse(t *testing.T, ca *testCA, leaf *x509.Certificate, status string) []byte {
	t.Helper()
	nameHash := sha256.Sum256(ca.cert.RawSubject)
	keyBytes, err := issuerKeyHashInput(ca.cert)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256(keyBytes)
	var statusRaw asn1.RawValue
	if status == "revoked" {
		revokedInfo, err := asn1.Marshal(struct {
			RevocationTime time.Time
			Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
		}{time.Now().Add(-time.Hour), 1})
		if err != nil {
			t.Fatal(err)
		}
		// Strip SEQUENCE header for IMPLICIT tagging.
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(revokedInfo, &seq); err != nil {
			t.Fatal(err)
		}
		statusRaw = asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: seq.Bytes}
	} else {
		statusRaw = asn1.RawValue{Class: 2, Tag: 0}
	}
	type certID struct {
		HashAlgorithm  pkix.AlgorithmIdentifier
		IssuerNameHash []byte
		IssuerKeyHash  []byte
		SerialNumber   *big.Int
	}
	type singleResponse struct {
		CertID     certID
		Status     asn1.RawValue
		ThisUpdate time.Time
		NextUpdate time.Time `asn1:"explicit,tag:0,optional"`
	}
	// responderID byName [1] IMPLICIT.
	var subj asn1.RawValue
	if _, err := asn1.Unmarshal(ca.cert.RawSubject, &subj); err != nil {
		t.Fatal(err)
	}
	tbs, err := asn1.Marshal(struct {
		ResponderID asn1.RawValue
		ProducedAt  time.Time
		Responses   []singleResponse
	}{
		ResponderID: asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: subj.Bytes},
		ProducedAt:  time.Now(),
		Responses: []singleResponse{{
			CertID: certID{
				HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidHashSHA256},
				IssuerNameHash: nameHash[:],
				IssuerKeyHash:  keyHash[:],
				SerialNumber:   leaf.SerialNumber,
			},
			Status:     statusRaw,
			ThisUpdate: time.Now().Add(-time.Minute),
			NextUpdate: time.Now().Add(24 * time.Hour),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	sig, err := ecdsa.SignASN1(rand.Reader, ca.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	basic, err := asn1.Marshal(struct {
		TBSResponseData    asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		TBSResponseData:    asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	outer, err := asn1.Marshal(struct {
		Status        asn1.Enumerated
		ResponseBytes struct {
			ResponseType asn1.ObjectIdentifier
			Response     []byte
		} `asn1:"explicit,tag:0,optional"`
	}{
		Status: 0,
		ResponseBytes: struct {
			ResponseType asn1.ObjectIdentifier
			Response     []byte
		}{oidOCSPBasicResponse, basic},
	})
	if err != nil {
		t.Fatal(err)
	}
	return outer
}

func TestOCSPParse(t *testing.T) {
	ca := makeCA(t, "ocsp-ca")
	cert := ca.serverCertECDSA(t)
	leaf := cert.Leaf

	good := buildOCSPResponse(t, ca, leaf, "good")
	info, err := ParseOCSPResponse(good, leaf, ca.cert)
	if err != nil {
		t.Fatalf("good OCSP: %v", err)
	}
	if info.Status != "good" || info.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("info = %+v", info)
	}
	if info.ResponderName == "" {
		t.Fatal("responder name not parsed")
	}
	if info.NextUpdate.IsZero() {
		t.Fatal("nextUpdate not parsed")
	}

	revoked := buildOCSPResponse(t, ca, leaf, "revoked")
	info, err = ParseOCSPResponse(revoked, leaf, ca.cert)
	if err == nil {
		t.Fatal("revoked OCSP accepted")
	}
	if info == nil || info.Status != "revoked" || info.RevokedAt.IsZero() {
		t.Fatalf("revoked info = %+v", info)
	}

	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-10] ^= 0xff
	if _, err := ParseOCSPResponse(tampered, leaf, ca.cert); err == nil {
		t.Fatal("tampered OCSP accepted")
	}
	if _, err := ParseOCSPResponse([]byte{0x30, 0x03, 0x02, 0x01, 0x05}, leaf, ca.cert); err == nil {
		t.Fatal("garbage OCSP accepted")
	}
	// Parse-only mode (no leaf/issuer) reports status.
	info, err = ParseOCSPResponse(good, nil, nil)
	if err != nil || info.Status != "good" {
		t.Fatalf("parse-only: info=%+v err=%v", info, err)
	}
}

func TestOCSPStapling12(t *testing.T) {
	ca := makeCA(t, "ocsp-staple-ca")
	cert := ca.serverCertECDSA(t)
	staple := buildOCSPResponse(t, ca, cert.Leaf, "good")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{cert}
	scfg.OCSPStaple = staple
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.RequireOCSPStapling = true
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if !bytes.Equal(client.OCSPResponse(), staple) {
		t.Fatal("stapled OCSP response not recorded")
	}
	if st := client.OCSPStatus(); st == nil || st.Status != "good" {
		t.Fatalf("OCSPStatus = %+v", st)
	}
	echoCheck(t, server, client)
}

func TestOCSPStaplingRequiredButMissing(t *testing.T) {
	ca := makeCA(t, "ocsp-missing-ca")
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{ca.serverCertECDSA(t)}
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.RequireOCSPStapling = true
	server, client, _, clientErr, _, _ := runPair(t, scfg, ccfg)
	if clientErr == nil {
		t.Fatal("RequireOCSPStapling client accepted handshake without staple")
	}
	if server != nil {
		server.Close()
	}
	if client != nil {
		client.Close()
	}
}

func TestOCSPStapling13(t *testing.T) {
	ca := makeCA(t, "ocsp13-ca")
	cert := ca.serverCertECDSA(t)
	staple := buildOCSPResponse(t, ca, cert.Leaf, "good")
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{cert}
	scfg.OCSPStaple = staple
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.RequireOCSPStapling = true
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if st := client.OCSPStatus(); st == nil || st.Status != "good" {
		t.Fatalf("OCSPStatus = %+v", st)
	}
	echoCheck(t, server, client)
}

func TestDTLS13CertEd25519AndALPN(t *testing.T) {
	ca := makeCA(t, "dtls13-ed-ca")
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := ca.leaf(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "localhost"},
		DNSNames:    []string{"localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, edKey.Public(), edKey)
	scfg := featureCfg()
	scfg.MaxVersion = VersionDTLS13
	scfg.Certificates = []tls.Certificate{cert}
	scfg.NextProtos = []string{"h3", "echo"}
	ccfg := featureCfg()
	ccfg.MaxVersion = VersionDTLS13
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.NextProtos = []string{"echo"}
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	if client.NegotiatedProtocol() != "echo" || server.NegotiatedProtocol() != "echo" {
		t.Fatalf("ALPN client=%q server=%q", client.NegotiatedProtocol(), server.NegotiatedProtocol())
	}
	// Large write is chunked into records and reassembled by Read.
	go echoLoop(server)
	bigMsg := bytes.Repeat([]byte("dtls13-"), 1000)
	if _, err := client.Write(bigMsg); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, bigMsg)
	if err := client.Renegotiate(); err == nil {
		t.Fatal("Renegotiate accepted on DTLS 1.3")
	}
}

func TestDTLS13CloseNotify(t *testing.T) {
	server, client, _, _ := handshakePair(t, cfg13PSK(), cfg13PSK())
	defer server.Close()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	if _, err := server.Read(buf); err == nil {
		t.Fatal("server Read after client close_notify succeeded")
	}
}

func TestRenegotiationWithCID(t *testing.T) {
	scfg := testConfig("secret-psk")
	ccfg := testConfig("secret-psk")
	scfg.EnableConnectionID = true
	ccfg.EnableConnectionID = true
	server, client, _, _ := handshakePair(t, scfg, ccfg)
	defer server.Close()
	defer client.Close()
	go echoLoop(server)
	if err := client.Renegotiate(); err != nil {
		t.Fatalf("Renegotiate with CID: %v", err)
	}
	if _, err := client.Write([]byte("cid reneg echo")); err != nil {
		t.Fatal(err)
	}
	readExact(t, client, []byte("cid reneg echo"))
	if err := client.KeyUpdate(false); err == nil {
		t.Fatal("KeyUpdate accepted on DTLS 1.2")
	}
}

func TestOCSPRevokedStapleFailsHandshake(t *testing.T) {
	ca := makeCA(t, "ocsp-revoked-ca")
	cert := ca.serverCertECDSA(t)
	scfg := featureCfg()
	scfg.Certificates = []tls.Certificate{cert}
	scfg.OCSPStaple = buildOCSPResponse(t, ca, cert.Leaf, "revoked")
	ccfg := featureCfg()
	ccfg.RootCAs = ca.pool
	ccfg.ServerName = "localhost"
	ccfg.RequestOCSPStapling = true
	server, client, _, clientErr, _, _ := runPair(t, scfg, ccfg)
	if clientErr == nil {
		t.Fatal("client accepted revoked OCSP staple")
	}
	if server != nil {
		server.Close()
	}
	if client != nil {
		client.Close()
	}
}
