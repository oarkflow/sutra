package smb2

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

// RFC 3962 Appendix B string-to-key vectors.
func TestKrbStringToKeyVectors(t *testing.T) {
	cases := []struct {
		etype      int
		password   string
		salt       string
		iterations int
		want       string
	}{
		{ETypeAES128CTSHMACSHA196, "password", "ATHENA.MIT.EDUraeburn", 1,
			"42263c6e89f4fc28b8df68ee09799f15"},
		{ETypeAES256CTSHMACSHA196, "password", "ATHENA.MIT.EDUraeburn", 1,
			"fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"},
		{ETypeAES128CTSHMACSHA196, "password", "ATHENA.MIT.EDUraeburn", 2,
			"c651bf29e2300ac27fa469d693bdd a13"},
		{ETypeAES256CTSHMACSHA196, "password", "ATHENA.MIT.EDUraeburn", 1200,
			"55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"},
	}
	// Fix the intentionally spaced vector above.
	cases[2].want = "c651bf29e2300ac27fa469d693bdda13"
	for _, c := range cases {
		key, err := KrbStringToKey(c.etype, c.password, c.salt, c.iterations)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(key); got != c.want {
			t.Errorf("S2K etype %d iter %d = %s want %s",
				c.etype, c.iterations, got, c.want)
		}
	}
}

// RFC 3962 Appendix B CBC-CTS vectors, AES-128 key "chicken teriyaki".
func TestKrbCTSVectors(t *testing.T) {
	key := []byte("chicken teriyaki")
	cases := []struct{ in, want string }{
		{"I would like the ",
			"c6353568f2bf8cb4d8a580362da7ff7f97"},
		{"I would like the General Gau's ",
			"fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5"},
		{"I would like the General Gau's C",
			"39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584"},
		{"I would like the General Gau's Chicken, please,",
			"97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5"},
		{"I would like the General Gau's Chicken, please, ",
			"97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8"},
		{"I would like the General Gau's Chicken, please, and wonton soup.",
			"97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8"},
	}
	for _, c := range cases {
		ct, err := ctsEncrypt(key, []byte(c.in))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ct); got != c.want {
			t.Errorf("CTS(%q) = %s want %s", c.in, got, c.want)
		}
		pt, err := ctsDecrypt(key, ct)
		if err != nil || string(pt) != c.in {
			t.Errorf("CTS decrypt(%q) = %q err %v", c.in, pt, err)
		}
	}
}

func TestKrbEncryptRoundTripAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	for _, msg := range []string{"", "x", "hello kerberos world, this is longer than a block"} {
		ct, err := KrbEncrypt(key, KeyUsageAPReqAuthenticator, []byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := KrbDecrypt(key, KeyUsageAPReqAuthenticator, ct)
		if err != nil || string(pt) != msg {
			t.Fatalf("round trip %q -> %q err %v", msg, pt, err)
		}
		ct[len(ct)-1] ^= 1
		if _, err := KrbDecrypt(key, KeyUsageAPReqAuthenticator, ct); err == nil {
			t.Fatalf("tampered ciphertext for %q decrypted", msg)
		}
		if _, err := KrbDecrypt(key, KeyUsageASRepTicket, ct); err == nil {
			t.Fatal("wrong usage decrypted")
		}
	}
}

func testKerbTicket(t *testing.T, serviceKey, sessionKey []byte) []byte {
	t.Helper()
	now := time.Now()
	sname, _ := ParseKerbPrincipal("cifs/files.example@EXAMPLE.COM")
	cname, _ := ParseKerbPrincipal("alice@EXAMPLE.COM")
	ticket, err := IssueTicket(serviceKey, ETypeAES256CTSHMACSHA196,
		"EXAMPLE.COM", sname, &EncTicketPart{
			Flags:           0x40000000,
			SessionKeyEType: ETypeAES256CTSHMACSHA196,
			SessionKey:      sessionKey,
			CRealm:          "EXAMPLE.COM",
			CName:           cname,
			AuthTime:        now.Add(-time.Minute),
			EndTime:         now.Add(time.Hour),
		})
	if err != nil {
		t.Fatal(err)
	}
	return ticket
}

func TestKerbAPExchangeAndSPNEGO(t *testing.T) {
	serviceKey := bytes.Repeat([]byte{0x11}, 32)
	sessionKey := bytes.Repeat([]byte{0x22}, 32)
	ticket := testKerbTicket(t, serviceKey, sessionKey)
	cname, _ := ParseKerbPrincipal("alice@EXAMPLE.COM")
	bindingsHash := ChannelBindings{ApplicationData: []byte("tls-server-end-point:abc")}.Hash()
	auth := &KerbAuthenticator{
		CRealm: "EXAMPLE.COM", CName: cname,
		ChecksumType: CksumGSSChannelBind,
		Checksum:     GSSChannelBindingChecksum(bindingsHash, 0),
		Cusec:        123456, CTime: time.Now().Truncate(time.Second),
	}
	apReq, err := BuildAPReq(sessionKey, ETypeAES256CTSHMACSHA196, ticket,
		APOptionMutualRequired, auth)
	if err != nil {
		t.Fatal(err)
	}
	// SPNEGO wrap/unwrap.
	spnegoToken, err := BuildSPNEGOKerberosInit(apReq, true)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, ok := UnwrapKerberosToken(spnegoToken)
	if !ok || !bytes.Equal(unwrapped, apReq) {
		t.Fatalf("spnego unwrap ok=%v equal=%v", ok, bytes.Equal(unwrapped, apReq))
	}
	// Verify with EPA + replay cache.
	cache := NewKerbReplayCache()
	result, err := VerifyAPReq(serviceKey, apReq, VerifyAPReqOptions{
		ExpectedPrincipal:   "cifs/files.example@EXAMPLE.COM",
		ChannelBindingsHash: bindingsHash,
		ReplayCache:         cache,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Principal.String() != "alice@EXAMPLE.COM" || !result.MutualAuth ||
		!bytes.Equal(result.SessionKey, sessionKey) {
		t.Fatalf("result %+v", result)
	}
	// Replay rejected.
	if _, err := VerifyAPReq(serviceKey, apReq, VerifyAPReqOptions{
		ChannelBindingsHash: bindingsHash, ReplayCache: cache,
	}); err == nil {
		t.Fatal("replayed AP-REQ accepted")
	}
	// Wrong bindings (relay) rejected.
	if _, err := VerifyAPReq(serviceKey, apReq, VerifyAPReqOptions{
		ChannelBindingsHash: bytes.Repeat([]byte{9}, 16),
	}); err == nil {
		t.Fatal("wrong channel bindings accepted")
	}
	// Wrong service key rejected.
	if _, err := VerifyAPReq(bytes.Repeat([]byte{0x33}, 32), apReq,
		VerifyAPReqOptions{}); err == nil {
		t.Fatal("wrong service key accepted")
	}
	// AP-REP mutual auth round trip.
	apRep, err := BuildAPRep(sessionKey, ETypeAES256CTSHMACSHA196,
		&EncAPRepPart{CTime: auth.CTime, Cusec: auth.Cusec})
	if err != nil {
		t.Fatal(err)
	}
	part, err := DecryptAPRep(sessionKey, apRep)
	if err != nil || part.Cusec != auth.Cusec || !part.CTime.Equal(auth.CTime) {
		t.Fatalf("ap-rep %+v err %v", part, err)
	}
}

func TestKerbKDCReqRepRoundTrip(t *testing.T) {
	clientKey, err := KrbStringToKey(ETypeAES256CTSHMACSHA196,
		"alice-password", "EXAMPLE.COMalice", 4096)
	if err != nil {
		t.Fatal(err)
	}
	serviceKey := bytes.Repeat([]byte{0x11}, 32)
	sessionKey := bytes.Repeat([]byte{0x22}, 32)
	cname, _ := ParseKerbPrincipal("alice@EXAMPLE.COM")
	sname, _ := ParseKerbPrincipal("krbtgt/EXAMPLE.COM@EXAMPLE.COM")

	// AS-REQ build/parse.
	asReq := BuildKDCReq(10, &KDCReq{
		CName: cname, Realm: "EXAMPLE.COM", SName: sname,
		Nonce: 4242, ETypes: []int{ETypeAES256CTSHMACSHA196, ETypeAES128CTSHMACSHA196},
		PAData: []PAData{{Type: 2, Value: []byte("enc-timestamp-placeholder")}},
	})
	parsed, err := ParseKDCReq(asReq)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.MsgType != 10 || parsed.Nonce != 4242 ||
		parsed.CName.String() != "alice@EXAMPLE.COM" ||
		len(parsed.ETypes) != 2 || len(parsed.PAData) != 1 {
		t.Fatalf("as-req %+v", parsed)
	}
	// AS-REP build/parse/decrypt.
	ticket := testKerbTicket(t, serviceKey, sessionKey)
	now := time.Now()
	asRep, err := BuildKDCRep(11, clientKey, ETypeAES256CTSHMACSHA196,
		cname, ticket, &EncKDCRepPart{
			SessionKeyEType: ETypeAES256CTSHMACSHA196,
			SessionKey:      sessionKey,
			Nonce:           4242,
			AuthTime:        now, EndTime: now.Add(time.Hour),
			SRealm: "EXAMPLE.COM", SName: sname,
		})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ParseKDCRep(asRep)
	if err != nil {
		t.Fatal(err)
	}
	if rep.MsgType != 11 || rep.CName.String() != "alice@EXAMPLE.COM" ||
		rep.Ticket.SName.String() != "cifs/files.example@EXAMPLE.COM" {
		t.Fatalf("as-rep %+v ticket %+v", rep, rep.Ticket)
	}
	encPart, err := DecryptKDCRepPart(clientKey, rep)
	if err != nil {
		t.Fatal(err)
	}
	if encPart.Nonce != 4242 || !bytes.Equal(encPart.SessionKey, sessionKey) {
		t.Fatalf("enc-part %+v", encPart)
	}
	// TGS-REQ with AP-REQ in PA-DATA (type 1 = PA-TGS-REQ).
	tgsReq := BuildKDCReq(12, &KDCReq{
		Realm: "EXAMPLE.COM", SName: sname, Nonce: 7,
		ETypes: []int{ETypeAES256CTSHMACSHA196},
		PAData: []PAData{{Type: 1, Value: []byte("ap-req-placeholder")}},
	})
	parsed, err = ParseKDCReq(tgsReq)
	if err != nil || parsed.MsgType != 12 || len(parsed.PAData) != 1 {
		t.Fatalf("tgs-req %+v err %v", parsed, err)
	}
}

func TestKerbSessionSetupOverSMB(t *testing.T) {
	serviceKey := bytes.Repeat([]byte{0x11}, 32)
	sessionKey := bytes.Repeat([]byte{0x22}, 32)
	cl := dialSMB(t, Options{
		Files:              map[string][]byte{"a.txt": []byte("data")},
		KerberosServiceKey: serviceKey,
		KerberosPrincipal:  "cifs/files.example@EXAMPLE.COM",
	})
	ticket := testKerbTicket(t, serviceKey, sessionKey)
	cname, _ := ParseKerbPrincipal("alice@EXAMPLE.COM")
	auth := &KerbAuthenticator{CRealm: "EXAMPLE.COM", CName: cname,
		Cusec: 999, CTime: time.Now().Truncate(time.Second)}
	apReq, err := BuildAPReq(sessionKey, ETypeAES256CTSHMACSHA196, ticket,
		APOptionMutualRequired, auth)
	if err != nil {
		t.Fatal(err)
	}
	token, err := BuildSPNEGOKerberosInit(apReq, false)
	if err != nil {
		t.Fatal(err)
	}
	rh, body := cl.call(CmdSessionSetup, sessionSetupBody(token))
	if rh.Status != StatusSuccess {
		t.Fatalf("kerberos session setup status 0x%08x", rh.Status)
	}
	cl.sessionID = rh.SessionID
	// Reply carries SPNEGO NegTokenResp with AP-REP.
	buf := securityBuffer(t, body)
	tok, err := ParseSPNEGO(buf)
	if err != nil || tok.NegState != SPNEGOAcceptCompleted ||
		tok.MechOID != OIDKerberos5 {
		t.Fatalf("spnego reply %+v err %v", tok, err)
	}
	apRep, ok := UnwrapKerberosToken(tok.MechToken)
	if !ok {
		t.Fatal("no AP-REP in reply")
	}
	part, err := DecryptAPRep(sessionKey, apRep)
	if err != nil || part.Cusec != 999 {
		t.Fatalf("ap-rep part %+v err %v", part, err)
	}
	// Tree + create works as alice.
	cl.treeConnect("share")
	if rh, _ := cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0)); rh.Status != StatusSuccess {
		t.Fatalf("create after kerberos 0x%08x", rh.Status)
	}
	// Same AP-REQ replayed on a new connection is rejected.
	cl2 := dialSMB(t, Options{
		KerberosServiceKey: serviceKey,
		KerberosPrincipal:  "cifs/files.example@EXAMPLE.COM",
	})
	// Note: separate server instance => separate replay cache, so
	// use the same listener instead for a true replay check.
	_ = cl2
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(token))
	if rh.Status != StatusLogonFailure {
		t.Fatalf("replayed kerberos setup status 0x%08x want logon failure", rh.Status)
	}
}
