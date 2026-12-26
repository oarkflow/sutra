package modbus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

// roleTestCA creates a CA plus a server config trusting it for
// client certificates.
func roleTestCA(t *testing.T) (caCert *x509.Certificate, caKey *ecdsa.PrivateKey, serverCfg *tls.Config, pool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "role-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IsCA: true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(caCert)
	serverCert := issueCert(t, caCert, caKey, "localhost", "", true)
	serverCfg = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientCAs: pool}
	return caCert, caKey, serverCfg, pool
}

func issueCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn, role string, server bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if role != "" {
		ext, err := RoleExtension(role)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{ext}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestRoleFromCertificateAndPolicy(t *testing.T) {
	caCert, caKey, _, _ := roleTestCA(t)
	cert := issueCert(t, caCert, caKey, "hmi-1", "operator", false)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	role, ok := RoleFromCertificate(leaf)
	if !ok || role != "operator" {
		t.Fatalf("role %q %v", role, ok)
	}
	auth := DefaultRoleAuthorizer()
	if !auth.Authorize("viewer", FuncReadHolding) || auth.Authorize("viewer", FuncWriteSingle) {
		t.Fatal("viewer policy wrong")
	}
	if !auth.Authorize("operator", FuncWriteMultiple) || auth.Authorize("operator", FuncDiagnostics) {
		t.Fatal("operator policy wrong")
	}
	if !auth.Authorize("admin", FuncDiagnostics) {
		t.Fatal("admin policy wrong")
	}
	if auth.Authorize("", FuncReadHolding) || auth.Authorize("unknown-role", FuncReadHolding) {
		t.Fatal("unknown/no role allowed")
	}
	// CN fallback.
	auth.CNRoles = map[string]string{"legacy-hmi": "viewer"}
	legacy := issueCert(t, caCert, caKey, "legacy-hmi", "", false)
	legacyLeaf, _ := x509.ParseCertificate(legacy.Certificate[0])
	if role, ok := auth.RoleForCertificate(legacyLeaf); !ok || role != "viewer" {
		t.Fatalf("CN role %q %v", role, ok)
	}
}

func TestServeTLSWithRolesEnforces(t *testing.T) {
	caCert, caKey, serverCfg, pool := roleTestCA(t)
	bank := NewBank()
	bank.SetHolding(0, 0x1234)
	auth := DefaultRoleAuthorizer()
	auth.CNRoles = map[string]string{"legacy-hmi": "viewer"}
	ln, err := ServeTLSWithRoles("127.0.0.1:0", nil, bank, serverCfg, auth)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	dial := func(cn, role string) *Client {
		cert := issueCert(t, caCert, caKey, cn, role, false)
		cl, err := DialTLS(addr, 1, &tls.Config{
			RootCAs: pool, ServerName: "localhost",
			Certificates: []tls.Certificate{cert},
		})
		if err != nil {
			t.Fatalf("dial %s/%s: %v", cn, role, err)
		}
		return cl
	}
	writePDU := []byte{FuncWriteSingle, 0, 0, 0, 0x2A}

	// Viewer: read ok, write -> exception 0x01, bank unchanged.
	viewer := dial("hmi-view", "viewer")
	if vals, err := viewer.ReadHoldingRegs(0, 1); err != nil || vals[0] != 0x1234 {
		t.Fatalf("viewer read %v %v", vals, err)
	}
	_, err = viewer.Do(writePDU)
	var exc *ExceptionError
	if !errors.As(err, &exc) || exc.Code != ExcIllegalFunction {
		t.Fatalf("viewer write err %v", err)
	}
	if bank.GetHolding(0) != 0x1234 {
		t.Fatal("viewer write reached the bank")
	}
	viewer.Close()

	// Operator: write ok.
	operator := dial("hmi-op", "operator")
	if _, err := operator.Do(writePDU); err != nil {
		t.Fatalf("operator write: %v", err)
	}
	if bank.GetHolding(0) != 0x2A {
		t.Fatal("operator write not applied")
	}
	operator.Close()

	// No role extension, no CN mapping: everything denied.
	norole := dial("mystery", "")
	if _, err := norole.ReadHoldingRegs(0, 1); err == nil {
		t.Fatal("role-less client read allowed")
	} else if !errors.As(err, &exc) || exc.Code != ExcIllegalFunction {
		t.Fatalf("role-less read err %v", err)
	}
	norole.Close()

	// CN-mapped legacy client gets viewer rights.
	legacy := dial("legacy-hmi", "")
	if _, err := legacy.ReadHoldingRegs(0, 1); err != nil {
		t.Fatalf("legacy CN read: %v", err)
	}
	if _, err := legacy.Do(writePDU); err == nil {
		t.Fatal("legacy CN write allowed")
	}
	legacy.Close()

	// No client certificate at all: the server rejects it (with
	// TLS 1.3 that surfaces on the first request, not the dial).
	if cl, err := DialTLS(addr, 1, &tls.Config{RootCAs: pool, ServerName: "localhost"}); err == nil {
		defer cl.Close()
		if _, err := cl.ReadHoldingRegs(0, 1); err == nil {
			t.Fatal("cert-less client read from role server")
		}
	}
}
