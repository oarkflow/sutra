package dns

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

func testTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &tls.Config{Certificates: []tls.Certificate{cert}},
		&tls.Config{RootCAs: pool, ServerName: "localhost"}
}

func TestDoTLoopback(t *testing.T) {
	srvCfg, cliCfg := testTLSConfig(t)
	ln, err := ServeTLS("127.0.0.1:0", handler(), srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	resp, err := QueryDoT(ln.Addr().String(), cliCfg, buildQuery(0x2222, "example.test"))
	if err != nil {
		t.Fatal(err)
	}
	answers, _ := parseSections(t, resp)
	if len(answers) != 1 || net.IP(answers[0].rdata).String() != "192.0.2.7" {
		t.Fatalf("answers %+v", answers)
	}
	if _, err := ServeTLS("127.0.0.1:0", handler(), nil); err == nil {
		t.Fatal("ServeTLS without config should fail")
	}
}

func TestDoHGetPost(t *testing.T) {
	ln, err := ServeHTTP("127.0.0.1:0", handler())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	base := "http://" + ln.Addr().String() + "/dns-query"
	q := buildQuery(0x3333, "example.test")

	resp, err := http.Get(base + "?dns=" + base64.RawURLEncoding.EncodeToString(q))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("GET status %d ct %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if answers, _ := parseSections(t, body); len(answers) != 1 {
		t.Fatalf("GET answers %+v", answers)
	}

	resp, err = http.Post(base, "application/dns-message", bytes.NewReader(q))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if answers, _ := parseSections(t, body); len(answers) != 1 {
		t.Fatalf("POST answers %+v", answers)
	}

	resp, err = http.Post(base, "text/plain", bytes.NewReader(q))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong CT status %d", resp.StatusCode)
	}
	resp, err = http.Get(base + "?dns=!!!")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad dns param status %d", resp.StatusCode)
	}
}

func TestDoHOverTLS(t *testing.T) {
	srvCfg, cliCfg := testTLSConfig(t)
	ln, err := ServeHTTPS("127.0.0.1:0", handler(), srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}}
	q := buildQuery(0x4444, "example.test")
	resp, err := client.Post("https://"+ln.Addr().String()+"/dns-query",
		"application/dns-message", bytes.NewReader(q))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if answers, _ := parseSections(t, body); len(answers) != 1 {
		t.Fatalf("answers %+v", answers)
	}
}

func appendOPTDO(pkt []byte) []byte {
	pkt = appendOPT(pkt, 1232, 0)
	// Set DO bit in OPT TTL (last 6 bytes: ttl(4) rdlen(2); DO is bit 15 of low half).
	pkt[len(pkt)-4] |= 0x80
	return pkt
}

func TestDNSSECSigningAndDNSKEY(t *testing.T) {
	priv, err := GenerateDNSSECKey()
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{DNSSECKey: priv, DNSSECOrigin: "example.test"}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return kernel.TextReply("192.0.2.7\n192.0.2.8"), nil
	})
	// Without DO: no RRSIG.
	resp := handleAll(buildQuery(1, "example.test"), h, false, opts)[0]
	if answers, _ := parseSections(t, resp); len(answers) != 2 {
		t.Fatalf("no-DO answers %d", len(answers))
	}
	// With DO: 2 A + 1 RRSIG, DO echoed in OPT.
	resp = handleAll(appendOPTDO(buildQuery(2, "example.test")), h, false, opts)[0]
	answers, additional := parseSections(t, resp)
	if len(answers) != 3 || answers[2].typ != TypeRRSIG {
		t.Fatalf("DO answers %+v", answers)
	}
	if len(additional) != 1 || additional[0].ttl&0x8000 == 0 {
		t.Fatalf("DO not echoed: %+v", additional)
	}
	// Independently verify the signature over canonical data.
	rrsig := answers[2].rdata
	if binary.BigEndian.Uint16(rrsig[0:2]) != TypeA || rrsig[2] != 15 {
		t.Fatalf("rrsig header %v", rrsig[:4])
	}
	signer, end, err := decodeName(rrsig, 18)
	if err != nil || signer != "example.test" {
		t.Fatalf("signer %q %v", signer, err)
	}
	sig := rrsig[end:]
	signed := append([]byte(nil), rrsig[:end]...)
	for _, ip := range []string{"192.0.2.7", "192.0.2.8"} { // sorted RDATA
		signed = append(signed, canonicalName("example.test")...)
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], TypeA)
		binary.BigEndian.PutUint16(hdr[2:4], 1)
		binary.BigEndian.PutUint32(hdr[4:8], answers[0].ttl)
		binary.BigEndian.PutUint16(hdr[8:10], 4)
		signed = append(signed, hdr[:]...)
		signed = append(signed, net.ParseIP(ip).To4()...)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, signed, sig) {
		t.Fatal("RRSIG does not verify")
	}
	if got := binary.BigEndian.Uint16(rrsig[16:18]); got != KeyTag(DNSKEYRDATA(priv)) {
		t.Fatalf("key tag %d", got)
	}
	// DNSKEY query.
	resp = handleAll(buildQueryType(3, "example.test", TypeDNSKEY), h, false, opts)[0]
	answers, _ = parseSections(t, resp)
	if len(answers) != 1 || answers[0].typ != TypeDNSKEY ||
		!bytes.Equal(answers[0].rdata, DNSKEYRDATA(priv)) {
		t.Fatalf("dnskey answers %+v", answers)
	}
}

func TestAXFRAndZone(t *testing.T) {
	zone := []ZoneRecord{
		{Name: "example.test", Type: "SOA", TTL: 3600, Data: "ns1.example.test hostmaster.example.test 2026010101 7200 3600 1209600 3600"},
		{Name: "example.test", Type: "NS", Data: "ns1.example.test"},
		{Name: "www.example.test", Type: "A", Data: "192.0.2.9"},
		{Name: "other.test", Type: "A", Data: "192.0.2.10"},
	}
	opts := Options{Zone: zone}
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		return nil, kernel.ErrNotFound
	})
	// Zone answers locally.
	resp := handleAll(buildQuery(1, "www.example.test"), h, false, opts)[0]
	if answers, _ := parseSections(t, resp); len(answers) != 1 ||
		net.IP(answers[0].rdata).String() != "192.0.2.9" {
		t.Fatalf("zone answer %+v", answers)
	}
	// AXFR over UDP refused.
	resp = handleAll(buildQueryType(2, "example.test", TypeAXFR), h, true, opts)[0]
	if rcodeOf(resp) != rcodeRefused {
		t.Fatalf("udp axfr rcode %d", rcodeOf(resp))
	}
	// AXFR over TCP: SOA, middle, SOA.
	ln, err := ServeTCPWithOptions("127.0.0.1:0", h, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	q := buildQueryType(3, "example.test", TypeAXFR)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
	conn.Write(append(lb[:], q...))
	var types []uint16
	for i := 0; i < 3; i++ {
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			t.Fatal(err)
		}
		answers, _ := parseSections(t, msg)
		for _, a := range answers {
			types = append(types, a.typ)
		}
	}
	want := []uint16{TypeSOA, TypeNS, TypeA, TypeSOA}
	if len(types) != len(want) {
		t.Fatalf("axfr types %v want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("axfr types %v want %v", types, want)
		}
	}
}
