package ldap

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

func seedDirectory() *Directory {
	return NewDirectory(
		Entry{DN: "dc=example,dc=com", Attrs: map[string][]string{"objectClass": {"domain"}}},
		Entry{DN: "ou=people,dc=example,dc=com", Attrs: map[string][]string{"objectClass": {"organizationalUnit"}}},
		Entry{DN: "cn=Alice,ou=people,dc=example,dc=com", Attrs: map[string][]string{
			"objectClass": {"person"}, "cn": {"Alice"}, "mail": {"alice@example.com"}, "uid": {"alice"}}},
		Entry{DN: "cn=Bob,ou=people,dc=example,dc=com", Attrs: map[string][]string{
			"objectClass": {"person"}, "cn": {"Bob"}, "uid": {"bob"}}},
	)
}

func TestDirectoryOps(t *testing.T) {
	d := seedDirectory()
	// Search: subtree + equality, one-level, base, substrings.
	entries, code := d.Search("dc=example,dc=com", 2,
		&Filter{Tag: FilterEquality, Attribute: "objectClass", Value: "person"}, nil, 0)
	if code != ResultSuccess || len(entries) != 2 {
		t.Fatalf("subtree person search: %d entries code %d", len(entries), code)
	}
	entries, _ = d.Search("ou=people,dc=example,dc=com", 1,
		&Filter{Tag: FilterSubstrings, Attribute: "mail", Any: []string{"@example"}}, []string{"cn"}, 0)
	if len(entries) != 1 || entries[0].Attrs["cn"][0] != "Alice" || entries[0].Attrs["mail"] != nil {
		t.Errorf("substring+projection: %+v", entries)
	}
	entries, _ = d.Search("cn=Alice,ou=people,dc=example,dc=com", 0, nil, nil, 0)
	if len(entries) != 1 {
		t.Errorf("base search: %+v", entries)
	}
	if _, code := d.Search("dc=missing", 2, nil, nil, 0); code != ResultNoSuchObject {
		t.Errorf("missing base code %d", code)
	}
	entries, code = d.Search("dc=example,dc=com", 2, nil, nil, 2)
	if len(entries) != 2 || code != ResultSizeLimitExceeded {
		t.Errorf("size limit: %d entries code %d", len(entries), code)
	}

	// Add: duplicate, missing parent, success.
	if code := d.Add("cn=Alice,ou=people,dc=example,dc=com", nil); code != ResultEntryAlreadyExists {
		t.Errorf("duplicate add code %d", code)
	}
	if code := d.Add("cn=X,ou=missing,dc=example,dc=com", nil); code != ResultNoSuchObject {
		t.Errorf("orphan add code %d", code)
	}
	if code := d.Add("cn=Carol,ou=people,dc=example,dc=com",
		map[string][]string{"cn": {"Carol"}, "objectClass": {"person"}}); code != ResultSuccess {
		t.Fatalf("add Carol code %d", code)
	}
	// Modify: add value, replace, delete value, errors are atomic.
	dn := "cn=Carol,ou=people,dc=example,dc=com"
	if code := d.Modify(dn, []ModifyChange{
		{Operation: ModifyAdd, Type: "mail", Values: []string{"carol@example.com"}},
		{Operation: ModifyReplace, Type: "cn", Values: []string{"Caroline"}},
	}); code != ResultSuccess {
		t.Fatalf("modify code %d", code)
	}
	if code := d.Modify(dn, []ModifyChange{
		{Operation: ModifyAdd, Type: "mail", Values: []string{"carol@example.com"}},
	}); code != ResultAttributeOrValueExists {
		t.Errorf("duplicate value code %d", code)
	}
	if code := d.Modify(dn, []ModifyChange{
		{Operation: ModifyDelete, Type: "mail", Values: []string{"nope@example.com"}},
		{Operation: ModifyReplace, Type: "cn", Values: []string{"Changed"}},
	}); code != ResultNoSuchAttribute {
		t.Errorf("delete missing value code %d", code)
	}
	if e, _ := d.Get(dn); e.Attrs["cn"][0] != "Caroline" {
		t.Errorf("failed modify was not atomic: %+v", e.Attrs)
	}
	if code := d.Modify("cn=Ghost,dc=example,dc=com", nil); code != ResultNoSuchObject {
		t.Errorf("modify ghost code %d", code)
	}
	// Delete: non-leaf refused, leaf ok, missing refused.
	if code := d.Delete("ou=people,dc=example,dc=com"); code != ResultNotAllowedOnNonLeaf {
		t.Errorf("delete non-leaf code %d", code)
	}
	if code := d.Delete(dn); code != ResultSuccess {
		t.Errorf("delete leaf code %d", code)
	}
	if code := d.Delete(dn); code != ResultNoSuchObject {
		t.Errorf("delete missing code %d", code)
	}
}

func TestWriteCodec(t *testing.T) {
	add, err := Decode(EncodeAddRequest(1, "cn=X,dc=example,dc=com",
		map[string][]string{"cn": {"X"}, "mail": {"x@example.com", "x2@example.com"}}))
	if err != nil || add.Op != TagAddRequest || add.EntryDN != "cn=X,dc=example,dc=com" ||
		len(add.EntryAttrs["mail"]) != 2 {
		t.Errorf("add codec %+v %v", add, err)
	}
	mod, err := Decode(EncodeModifyRequest(2, "cn=X,dc=example,dc=com", []ModifyChange{
		{Operation: ModifyAdd, Type: "mail", Values: []string{"y@example.com"}},
		{Operation: ModifyDelete, Type: "telephoneNumber"},
	}))
	if err != nil || mod.Op != TagModifyRequest || len(mod.ModifyChanges) != 2 ||
		mod.ModifyChanges[0].Operation != ModifyAdd ||
		mod.ModifyChanges[1].Type != "telephoneNumber" {
		t.Errorf("modify codec %+v %v", mod, err)
	}
	del, err := Decode(EncodeDeleteRequest(3, "cn=X,dc=example,dc=com"))
	if err != nil || del.Op != TagDeleteRequest || del.EntryDN != "cn=X,dc=example,dc=com" {
		t.Errorf("delete codec %+v %v", del, err)
	}
	ext, err := Decode(EncodeStartTLSRequest(4))
	if err != nil || ext.Op != TagExtendedRequest || ext.ExtendedName != OIDStartTLS {
		t.Errorf("starttls codec %+v %v", ext, err)
	}
	resp, err := Decode(EncodeExtendedResponse(4, ResultSuccess, "", OIDStartTLS))
	if err != nil || resp.Op != TagExtendedResponse || resp.ExtendedName != OIDStartTLS {
		t.Errorf("extended resp %+v %v", resp, err)
	}
	bind, err := Decode(EncodeSASLPlainBindRequest(5, "", "alice", "secret"))
	if err != nil || bind.SASLMechanism != "PLAIN" {
		t.Fatalf("sasl bind %+v %v", bind, err)
	}
	authzid, authcid, pw, err := ParseSASLPlain(bind.SASLCredentials)
	if err != nil || authzid != "" || authcid != "alice" || pw != "secret" {
		t.Errorf("sasl plain %q %q %q %v", authzid, authcid, pw, err)
	}
	// Substring filter codec.
	search, _ := EncodeSearchRequest(6, "dc=example,dc=com", 2,
		&Filter{Tag: FilterSubstrings, Attribute: "cn", Initial: "Al", Any: []string{"ic"}, Final: "e"}, nil)
	m, err := Decode(search)
	if err != nil || m.Filter.Initial != "Al" || m.Filter.Any[0] != "ic" || m.Filter.Final != "e" {
		t.Errorf("substring codec %+v %v", m.Filter, err)
	}
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestServeDirectorySASLStartTLS(t *testing.T) {
	dir := seedDirectory()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, &Options{
		Directory: dir, TLSConfig: testTLSConfig(t), RequireTLS: true,
		Users: map[string]string{"alice": "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	readMsg := func() *Message {
		t.Helper()
		raw, err := readMessage(r)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Before StartTLS, bind is refused with strongAuthRequired.
	if _, err := c.Write(EncodeSASLPlainBindRequest(1, "", "alice", "secret")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.ResultCode != ResultStrongAuthRequired {
		t.Fatalf("pre-TLS bind code %d", m.ResultCode)
	}
	// StartTLS upgrade.
	if _, err := c.Write(EncodeStartTLSRequest(2)); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.Op != TagExtendedResponse || m.ResultCode != ResultSuccess {
		t.Fatalf("starttls resp %+v", m)
	}
	tlsConn := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}) //nolint:gosec // test cert
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	c = tlsConn
	r = bufio.NewReader(c)
	// SASL PLAIN: wrong password -> 49, right -> 0.
	if _, err := c.Write(EncodeSASLPlainBindRequest(3, "", "alice", "wrong")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.ResultCode != ResultInvalidCredentials {
		t.Errorf("bad SASL bind code %d", m.ResultCode)
	}
	if _, err := c.Write(EncodeSASLPlainBindRequest(4, "", "alice", "secret")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.ResultCode != ResultSuccess {
		t.Fatalf("SASL bind code %d", m.ResultCode)
	}
	// Add + Modify + Search + Delete over the wire.
	if _, err := c.Write(EncodeAddRequest(5, "cn=Carol,ou=people,dc=example,dc=com",
		map[string][]string{"objectClass": {"person"}, "cn": {"Carol"}})); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.Op != TagAddResponse || m.ResultCode != ResultSuccess {
		t.Fatalf("add resp %+v", m)
	}
	if _, err := c.Write(EncodeModifyRequest(6, "cn=Carol,ou=people,dc=example,dc=com",
		[]ModifyChange{{Operation: ModifyAdd, Type: "mail", Values: []string{"carol@example.com"}}})); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.Op != TagModifyResponse || m.ResultCode != ResultSuccess {
		t.Fatalf("modify resp %+v", m)
	}
	search, _ := EncodeSearchRequest(7, "dc=example,dc=com", 2,
		&Filter{Tag: FilterEquality, Attribute: "mail", Value: "carol@example.com"}, []string{"cn", "mail"})
	if _, err := c.Write(search); err != nil {
		t.Fatal(err)
	}
	entry := readMsg()
	if entry.Op != TagSearchResultEntry || entry.EntryAttrs["cn"][0] != "Carol" ||
		entry.EntryAttrs["mail"][0] != "carol@example.com" {
		t.Fatalf("search entry %+v", entry)
	}
	if done := readMsg(); done.Op != TagSearchResultDone || done.ResultCode != ResultSuccess {
		t.Fatalf("search done %+v", done)
	}
	if _, err := c.Write(EncodeDeleteRequest(8, "cn=Carol,ou=people,dc=example,dc=com")); err != nil {
		t.Fatal(err)
	}
	if m := readMsg(); m.Op != TagDeleteResponse || m.ResultCode != ResultSuccess {
		t.Fatalf("delete resp %+v", m)
	}
	if _, ok := dir.Get("cn=Carol,ou=people,dc=example,dc=com"); ok {
		t.Error("entry still in directory after delete")
	}
}

func TestStartTLSNotConfigured(t *testing.T) {
	ln, err := Serve("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(EncodeStartTLSRequest(1)); err != nil {
		t.Fatal(err)
	}
	raw, err := readMessage(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(raw)
	if err != nil || m.ResultCode != ResultUnwillingToPerform {
		t.Errorf("unconfigured StartTLS %+v %v", m, err)
	}
}
