package smb2

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

// RFC 1320 Appendix A.5 MD4 test suite.
func TestMD4Vectors(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
			"043f8582f241db351ce627e153e7f0e4"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
			"e33b4ddc9c38f2199c3e7b164fcc0536"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(func() []byte { s := md4Sum([]byte(c.in)); return s[:] }()); got != c.want {
			t.Errorf("MD4(%q) = %s want %s", c.in, got, c.want)
		}
	}
}

// MS-NLMP §4.2.4 worked example: User/Domain/Password, server
// challenge 0123456789abcdef, client challenge aaaaaaaaaaaaaaaa,
// target info NbDomainName=Domain, NbComputerName=Server, timestamp 0.
func TestNTLMv2MSNLMPVector(t *testing.T) {
	hash := NTHash("Password")
	if got := hex.EncodeToString(hash[:]); got != "a4f49c406510bdcab6824ee7c30fd852" {
		t.Fatalf("NTHash(Password) = %s", got)
	}
	key := NTOWFv2(hash, "User", "Domain")
	if got := hex.EncodeToString(key); got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2 = %s", got)
	}
	serverChallenge := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	clientChallenge := [8]byte{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	info := EncodeAVPairs([]AVPair{
		{ID: AVMsvAvNbDomainName, Value: EncodeUTF16LE("Domain")},
		{ID: AVMsvAvNbComputerName, Value: EncodeUTF16LE("Server")},
	})
	// BuildNTLMv2Response stamps filetime(timestamp); the MS-NLMP
	// example blob has timestamp 0, so construct via a zero-time
	// equivalent: filetime(epoch-1601 offset) — instead build manually
	// through Build with the time that maps to FILETIME 0.
	resp := BuildNTLMv2Response(hash, "User", "Domain", serverChallenge,
		clientChallenge, time.Unix(-11644473600, 0).UTC(), info)
	proof, blob, err := ParseNTLMv2Response(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(proof); got != "68cd0ab851e51c96aabc927bebef6a1c" {
		t.Fatalf("NTProofStr = %s", got)
	}
	if blob.ClientChallenge != clientChallenge || blob.Timestamp != 0 {
		t.Fatalf("blob %+v", blob)
	}
	pairs, err := ParseAVPairs(blob.TargetInfo)
	if err != nil || len(pairs) != 3 || pairs[0].ID != AVMsvAvNbDomainName {
		t.Fatalf("av pairs %+v err %v", pairs, err)
	}
	base, err := VerifyNTLMv2(hash, "User", "Domain", serverChallenge, resp)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(base); got != "8de40ccadbc14a82f15cb0ad0de95ca3" {
		t.Fatalf("SessionBaseKey = %s", got)
	}
	// Wrong password, wrong domain, wrong challenge: all fail.
	if _, err := VerifyNTLMv2(NTHash("WrongPassword"), "User", "Domain", serverChallenge, resp); err == nil {
		t.Fatal("wrong password verified")
	}
	if _, err := VerifyNTLMv2(hash, "User", "Other", serverChallenge, resp); err == nil {
		t.Fatal("wrong domain verified")
	}
	if _, err := VerifyNTLMv2(hash, "User", "Domain", [8]byte{9}, resp); err == nil {
		t.Fatal("wrong server challenge verified")
	}
	// NTLMv1-shaped response (24 bytes) is rejected, not verified.
	if _, err := VerifyNTLMv2(hash, "User", "Domain", serverChallenge, make([]byte, 24)); err == nil {
		t.Fatal("NTLMv1 response accepted")
	}
}

// RFC 4493 AES-CMAC examples.
func TestAESCMACVectors(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	cases := []struct{ msg, want string }{
		{"", "bb1d6929e95937287fa37d129b756746"},
		{"6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
			"30c81c46a35ce411", "dfa66747de9ae63030ca32611497c827"},
		{"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
			"30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
			"51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, c := range cases {
		msg, _ := hex.DecodeString(c.msg)
		got, err := AESCMAC(key, msg)
		if err != nil || hex.EncodeToString(got) != c.want {
			t.Errorf("CMAC(%s) = %x err %v want %s", c.msg, got, err, c.want)
		}
	}
}

func TestSigningRoundTrip(t *testing.T) {
	hdr := Header{Command: CmdEcho, MessageID: 5, SessionID: 9}
	msg := append(hdr.EncodeHeader(), 4, 0, 0, 0)
	for _, alg := range []SigningAlgorithm{SigningHMACSHA256, SigningAESCMAC} {
		key := []byte("0123456789abcdef")
		signed, err := SignMessage(alg, key, msg)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifySignature(alg, key, signed) {
			t.Fatalf("alg %d signature does not verify", alg)
		}
		if VerifySignature(alg, []byte("fedcba9876543210"), signed) {
			t.Fatalf("alg %d wrong key verified", alg)
		}
		tampered := append([]byte(nil), signed...)
		tampered[len(tampered)-1] ^= 1
		if VerifySignature(alg, key, tampered) {
			t.Fatalf("alg %d tampered message verified", alg)
		}
		if VerifySignature(alg, key, msg) {
			t.Fatalf("alg %d unsigned message verified", alg)
		}
	}
	if SigningAlgorithmForDialect(Dialect202) != SigningHMACSHA256 ||
		SigningAlgorithmForDialect(Dialect302) != SigningAESCMAC ||
		SigningAlgorithmForDialect(Dialect311) != SigningNone {
		t.Fatal("dialect signing mapping wrong")
	}
}

// --- authenticated client helpers ---

func ntlmAuthenticateV2(user, domain string, ntResponse []byte) []byte {
	b := make([]byte, 64)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], NTLMAuthenticate)
	put := func(at int, data []byte) {
		binary.LittleEndian.PutUint16(b[at:], uint16(len(data)))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(b[at+4:], uint32(len(b)))
		b = append(b, data...)
	}
	put(12, nil) // LM response empty (ignored)
	put(20, ntResponse)
	put(28, EncodeUTF16LE(domain))
	put(36, EncodeUTF16LE(user))
	put(44, EncodeUTF16LE("WS1"))
	binary.LittleEndian.PutUint32(b[60:64], NTLMFlagUnicode|NTLMFlagNTLM|NTLMFlagTargetInfo)
	return b
}

func dialSMBDialects(t *testing.T, opts Options, dialects ...uint16) *smbClient {
	t.Helper()
	ln, err := ServeWithOptions("127.0.0.1:0", nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &smbClient{t: t, c: c}
	rh, _ := cl.call(CmdNegotiate, negotiateBody(dialects...))
	if rh.Status != StatusSuccess {
		t.Fatalf("negotiate status 0x%08x", rh.Status)
	}
	return cl
}

func securityBuffer(t *testing.T, body []byte) []byte {
	t.Helper()
	off := int(binary.LittleEndian.Uint16(body[4:6])) - HeaderLen
	length := int(binary.LittleEndian.Uint16(body[6:8]))
	if off < 0 || off+length > len(body) {
		t.Fatalf("bad security buffer off %d len %d body %d", off, length, len(body))
	}
	return body[off : off+length]
}

// loginVerified runs SESSION_SETUP with a real NTLMv2 response
// (optionally SPNEGO-wrapped) and returns the exported session key.
func (cl *smbClient) loginVerified(user, domain, password string, spnego bool) []byte {
	cl.t.Helper()
	neg := ntlmNegotiate()
	if spnego {
		var err error
		neg, err = BuildSPNEGONegTokenInit([]string{OIDNTLMSSP}, neg)
		if err != nil {
			cl.t.Fatal(err)
		}
	}
	rh, body := cl.call(CmdSessionSetup, sessionSetupBody(neg))
	if rh.Status != StatusMoreProcessingRequired {
		cl.t.Fatalf("setup step1 status 0x%08x", rh.Status)
	}
	cl.sessionID = rh.SessionID
	buf := securityBuffer(cl.t, body)
	if spnego {
		tok, err := ParseSPNEGO(buf)
		if err != nil || tok.IsInit || tok.NegState != SPNEGOAcceptIncomplete ||
			tok.MechOID != OIDNTLMSSP {
			cl.t.Fatalf("spnego challenge %+v err %v", tok, err)
		}
		buf = tok.MechToken
	}
	challenge, err := ParseNTLMSSP(buf)
	if err != nil {
		cl.t.Fatal(err)
	}
	hash := NTHash(password)
	resp := BuildNTLMv2Response(hash, user, domain, challenge.ServerChallenge,
		[8]byte{1, 2, 3, 4, 5, 6, 7, 8}, time.Now(), challenge.TargetInfo)
	auth := ntlmAuthenticateV2(user, domain, resp)
	if spnego {
		// Second leg is a NegTokenResp carrying the authenticate token.
		auth, err = BuildSPNEGONegTokenResp(SPNEGOAcceptIncomplete, "", auth)
		if err != nil {
			cl.t.Fatal(err)
		}
	}
	rh, body = cl.call(CmdSessionSetup, sessionSetupBody(auth))
	if rh.Status != StatusSuccess {
		cl.t.Fatalf("setup step2 status 0x%08x", rh.Status)
	}
	if spnego {
		tok, err := ParseSPNEGO(securityBuffer(cl.t, body))
		if err != nil || tok.NegState != SPNEGOAcceptCompleted {
			cl.t.Fatalf("spnego final %+v err %v", tok, err)
		}
	}
	base, err := VerifyNTLMv2(hash, user, domain, challenge.ServerChallenge, resp)
	if err != nil {
		cl.t.Fatal(err)
	}
	return ExportedSessionKey(base, nil)
}

func (cl *smbClient) treeConnect(share string) {
	cl.t.Helper()
	rh, _ := cl.call(CmdTreeConnect, treeConnectBody(`\\server\`+share))
	if rh.Status != StatusSuccess {
		cl.t.Fatalf("tree connect 0x%08x", rh.Status)
	}
	cl.treeID = rh.TreeID
}

func TestServeVerifiedAuthWrongPasswordFails(t *testing.T) {
	opts := Options{Passwords: map[string]string{"alice": "correct horse"},
		Files: map[string][]byte{"a.txt": []byte("x")}}
	// Correct password (raw NTLMSSP) succeeds.
	cl := dialSMB(t, opts)
	cl.loginVerified("alice", "WORKGROUP", "correct horse", false)
	cl.treeConnect("share")
	if rh, _ := cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0)); rh.Status != StatusSuccess {
		t.Fatalf("verified create 0x%08x", rh.Status)
	}
	// Correct password via SPNEGO wrapping succeeds.
	cl = dialSMB(t, opts)
	cl.loginVerified("alice", "WORKGROUP", "correct horse", true)
	cl.treeConnect("share")
	// Wrong password fails at SESSION_SETUP step 2.
	cl = dialSMB(t, opts)
	rh, body := cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl.sessionID = rh.SessionID
	challenge, err := ParseNTLMSSP(securityBuffer(t, body))
	if err != nil {
		t.Fatal(err)
	}
	resp := BuildNTLMv2Response(NTHash("wrong password"), "alice", "WORKGROUP",
		challenge.ServerChallenge, [8]byte{9}, time.Now(), challenge.TargetInfo)
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticateV2("alice", "WORKGROUP", resp)))
	if rh.Status != StatusLogonFailure {
		t.Fatalf("wrong password status 0x%08x want logon failure", rh.Status)
	}
	// Unknown user and anonymous/bogus response also fail.
	cl = dialSMB(t, opts)
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl.sessionID = rh.SessionID
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate("mallory", "")))
	if rh.Status != StatusLogonFailure {
		t.Fatalf("bogus response status 0x%08x", rh.Status)
	}
	cl = dialSMB(t, opts)
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmNegotiate()))
	cl.sessionID = rh.SessionID
	rh, _ = cl.call(CmdSessionSetup, sessionSetupBody(ntlmAuthenticate("", "")))
	if rh.Status != StatusLogonFailure {
		t.Fatalf("anonymous status 0x%08x", rh.Status)
	}
}

func TestServeSigningEnforcedWithKey(t *testing.T) {
	for _, tc := range []struct {
		dialect uint16
		alg     SigningAlgorithm
	}{
		{Dialect202, SigningHMACSHA256},
		{Dialect302, SigningAESCMAC},
	} {
		opts := Options{Passwords: map[string]string{"alice": "pw123456"},
			RequireSigning: true,
			Files:          map[string][]byte{"a.txt": []byte("hello")}}
		cl := dialSMBDialects(t, opts, tc.dialect)
		key := cl.loginVerified("alice", "WG", "pw123456", false)
		// Signed TREE_CONNECT + CREATE; responses must be signed.
		sendSigned := func(cmd uint16, body []byte) (Header, []byte) {
			t.Helper()
			hdr := Header{Command: cmd, MessageID: cl.msgID, CreditRequest: 1,
				SessionID: cl.sessionID, TreeID: cl.treeID}
			cl.msgID++
			msg, err := SignMessage(tc.alg, key, append(hdr.EncodeHeader(), body...))
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteMessage(cl.c, msg); err != nil {
				t.Fatal(err)
			}
			resp, err := ReadMessage(cl.c)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifySignature(tc.alg, key, resp) {
				t.Fatalf("dialect %x response signature invalid", tc.dialect)
			}
			rh, rbody, err := DecodeHeader(resp)
			if err != nil {
				t.Fatal(err)
			}
			return rh, rbody
		}
		rh, _ := sendSigned(CmdTreeConnect, treeConnectBody(`\\server\share`))
		if rh.Status != StatusSuccess {
			t.Fatalf("dialect %x signed tree connect 0x%08x", tc.dialect, rh.Status)
		}
		cl.treeID = rh.TreeID
		rh, _ = sendSigned(CmdCreate, createBody("a.txt", CreateOpen, 0))
		if rh.Status != StatusSuccess {
			t.Fatalf("dialect %x signed create 0x%08x", tc.dialect, rh.Status)
		}
		// Unsigned request rejected.
		rh, _ = cl.call(CmdCreate, createBody("a.txt", CreateOpen, 0))
		if rh.Status != StatusAccessDenied {
			t.Fatalf("dialect %x unsigned create 0x%08x", tc.dialect, rh.Status)
		}
		// Signed with the wrong key rejected.
		hdr := Header{Command: CmdCreate, MessageID: cl.msgID, SessionID: cl.sessionID, TreeID: cl.treeID}
		cl.msgID++
		msg, _ := SignMessage(tc.alg, []byte("wrong-key-wrong!"),
			append(hdr.EncodeHeader(), createBody("a.txt", CreateOpen, 0)...))
		if err := WriteMessage(cl.c, msg); err != nil {
			t.Fatal(err)
		}
		resp, err := ReadMessage(cl.c)
		if err != nil {
			t.Fatal(err)
		}
		rh, _, _ = DecodeHeader(resp)
		if rh.Status != StatusAccessDenied {
			t.Fatalf("dialect %x wrong-key create 0x%08x", tc.dialect, rh.Status)
		}
	}
}

func TestSPNEGOCodec(t *testing.T) {
	init, err := BuildSPNEGONegTokenInit([]string{OIDKerberos5, OIDNTLMSSP}, ntlmNegotiate())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseSPNEGO(init)
	if err != nil || !tok.IsInit || len(tok.MechTypes) != 2 ||
		tok.MechTypes[1] != OIDNTLMSSP || FindNTLMSSP(tok.MechToken) != 0 {
		t.Fatalf("init %+v err %v", tok, err)
	}
	if extracted, ok := ExtractNTLMSSP(init); !ok || FindNTLMSSP(extracted) != 0 {
		t.Fatal("extract from SPNEGO failed")
	}
	resp, err := BuildSPNEGONegTokenResp(SPNEGOAcceptIncomplete, OIDNTLMSSP,
		BuildNTLMChallenge([8]byte{1}, "SRV"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err = ParseSPNEGO(resp)
	if err != nil || tok.IsInit || tok.NegState != SPNEGOAcceptIncomplete ||
		tok.MechOID != OIDNTLMSSP {
		t.Fatalf("resp %+v err %v", tok, err)
	}
	if _, err := ParseSPNEGO(ntlmNegotiate()); err == nil {
		t.Fatal("raw NTLMSSP parsed as SPNEGO")
	}
	if _, err := ParseSPNEGO([]byte{0x60, 0x03, 0x06, 0x01, 0x2a}); err == nil {
		t.Fatal("non-SPNEGO OID accepted")
	}
}

func TestCompoundRelatedAndUnrelated(t *testing.T) {
	cl := dialSMB(t, Options{Files: map[string][]byte{"a.txt": []byte("compound-data")}})
	cl.login("alice", "share")

	sendCompound := func(msgs [][]byte) []CompoundMessage {
		t.Helper()
		if err := WriteMessage(cl.c, JoinCompound(msgs)); err != nil {
			t.Fatal(err)
		}
		resp, err := ReadMessage(cl.c)
		if err != nil {
			t.Fatal(err)
		}
		subs, err := SplitCompound(resp)
		if err != nil {
			t.Fatal(err)
		}
		return subs
	}
	mk := func(cmd uint16, flags uint32, sessionID uint64, treeID uint32, body []byte) []byte {
		hdr := Header{Command: cmd, MessageID: cl.msgID, Flags: flags,
			SessionID: sessionID, TreeID: treeID}
		cl.msgID++
		return append(hdr.EncodeHeader(), body...)
	}

	// Related: CREATE + READ (all-ones file id, zero session/tree) + CLOSE.
	subs := sendCompound([][]byte{
		mk(CmdCreate, 0, cl.sessionID, cl.treeID, createBody("a.txt", CreateOpen, 0)),
		mk(CmdRead, FlagRelatedOps, 0, 0xFFFFFFFF, readBody(0xFFFFFFFFFFFFFFFF, 0, 64)),
		mk(CmdClose, FlagRelatedOps, 0, 0xFFFFFFFF, closeBody(0xFFFFFFFFFFFFFFFF)),
	})
	if len(subs) != 3 {
		t.Fatalf("compound responses %d", len(subs))
	}
	for i, sub := range subs {
		if sub.Header.Status != StatusSuccess {
			t.Fatalf("related sub %d status 0x%08x", i, sub.Header.Status)
		}
	}
	readBodyResp := subs[1].Body
	dataOff := int(readBodyResp[2]) - HeaderLen
	dataLen := int(binary.LittleEndian.Uint32(readBodyResp[4:8]))
	if got := string(readBodyResp[dataOff : dataOff+dataLen]); got != "compound-data" {
		t.Fatalf("compound read %q", got)
	}
	if subs[0].Header.NextCommand == 0 || subs[1].Header.NextCommand == 0 ||
		subs[2].Header.NextCommand != 0 {
		t.Fatal("NextCommand chaining wrong")
	}

	// Related after failure: CREATE missing file, related READ must
	// fail with INVALID_PARAMETER without executing.
	subs = sendCompound([][]byte{
		mk(CmdCreate, 0, cl.sessionID, cl.treeID, createBody("missing.txt", CreateOpen, 0)),
		mk(CmdRead, FlagRelatedOps, 0, 0xFFFFFFFF, readBody(0xFFFFFFFFFFFFFFFF, 0, 64)),
	})
	if subs[0].Header.Status != StatusObjectNameNotFound ||
		subs[1].Header.Status != StatusInvalidParam {
		t.Fatalf("related failure statuses 0x%08x 0x%08x",
			subs[0].Header.Status, subs[1].Header.Status)
	}

	// Unrelated: ECHO + CREATE in one message, independent ids.
	subs = sendCompound([][]byte{
		mk(CmdEcho, 0, cl.sessionID, 0, []byte{4, 0, 0, 0}),
		mk(CmdCreate, 0, cl.sessionID, cl.treeID, createBody("a.txt", CreateOpen, 0)),
	})
	if len(subs) != 2 || subs[0].Header.Status != StatusSuccess ||
		subs[1].Header.Status != StatusSuccess {
		t.Fatalf("unrelated compound %+v", subs)
	}
	fileID := binary.LittleEndian.Uint64(subs[1].Body[72:80])
	cl.call(CmdClose, closeBody(fileID))
}

func createBodyOplock(name string, disposition uint32, level byte) []byte {
	b := createBody(name, disposition, 0)
	b[3] = level
	return b
}

func createBodyLease(name string, disposition uint32, key [16]byte, state uint32) []byte {
	b := createBody(name, disposition, 0)
	b[3] = OplockLease
	ctx := encodeLeaseContext(LeaseGrant{Key: key, State: state})
	// Context offset is from the SMB2 header start.
	binary.LittleEndian.PutUint32(b[48:52], uint32(HeaderLen+len(b)))
	binary.LittleEndian.PutUint32(b[52:56], uint32(len(ctx)))
	return append(b, ctx...)
}

func dialSMBConn(t *testing.T, addr string) *smbClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	cl := &smbClient{t: t, c: c}
	if rh, _ := cl.call(CmdNegotiate, negotiateBody(Dialect202, Dialect302)); rh.Status != StatusSuccess {
		t.Fatalf("negotiate 0x%08x", rh.Status)
	}
	return cl
}

func TestOplockBreakAndLease(t *testing.T) {
	ln, err := ServeWithOptions("127.0.0.1:0", nil,
		Options{Files: map[string][]byte{"a.txt": []byte("data"), "b.txt": []byte("data")}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	holder := dialSMBConn(t, ln.Addr().String())
	holder.login("alice", "share")
	// Exclusive oplock granted when uncontended.
	rh, body := holder.call(CmdCreate, createBodyOplock("a.txt", CreateOpen, OplockExclusive))
	if rh.Status != StatusSuccess || body[2] != OplockExclusive {
		t.Fatalf("exclusive grant status 0x%08x level %d", rh.Status, body[2])
	}
	holderFile := binary.LittleEndian.Uint64(body[72:80])

	// Second session opens the same file: holder gets an unsolicited
	// break notification downgrading to II; opener also gets II.
	other := dialSMBConn(t, ln.Addr().String())
	other.login("bob", "share")
	rh, body = other.call(CmdCreate, createBodyOplock("a.txt", CreateOpen, OplockExclusive))
	if rh.Status != StatusSuccess || body[2] != OplockLevelII {
		t.Fatalf("contended grant status 0x%08x level %d", rh.Status, body[2])
	}
	otherFile := binary.LittleEndian.Uint64(body[72:80])
	// Break notification arrives on the holder connection.
	resp, err := ReadMessage(holder.c)
	if err != nil {
		t.Fatal(err)
	}
	bh, bbody, err := DecodeHeader(resp)
	if err != nil || bh.Command != CmdCreate || bh.MessageID != 0xFFFFFFFFFFFFFFFF {
		t.Fatalf("break header %+v err %v", bh, err)
	}
	if level, fid, ok := parseOplockBreakAck(bbody); !ok || level != OplockLevelII || fid != holderFile {
		t.Fatalf("break body level %d fid %d ok %v", level, fid, ok)
	}
	// Holder acks the break; server answers success.
	rh, _ = holder.call(CmdCreate, EncodeOplockBreakNotification(OplockLevelII, holderFile))
	if rh.Status != StatusSuccess {
		t.Fatalf("break ack status 0x%08x", rh.Status)
	}
	other.call(CmdClose, closeBody(otherFile))
	holder.call(CmdClose, closeBody(holderFile))

	// Lease: RWH granted uncontended; contended open breaks W.
	leaseKey := [16]byte{1, 2, 3, 4}
	rh, body = holder.call(CmdCreate, createBodyLease("b.txt", CreateOpen, leaseKey,
		LeaseRead|LeaseHandle|LeaseWrite))
	if rh.Status != StatusSuccess || body[2] != OplockLease {
		t.Fatalf("lease grant status 0x%08x level %d", rh.Status, body[2])
	}
	holderFile = binary.LittleEndian.Uint64(body[72:80])
	ctxOff := int(binary.LittleEndian.Uint32(body[80:84])) - HeaderLen
	ctxLen := int(binary.LittleEndian.Uint32(body[84:88]))
	if ctxOff < 0 || ctxLen == 0 || ctxOff+ctxLen > len(body) {
		t.Fatalf("lease context off %d len %d", ctxOff, ctxLen)
	}
	probe := &CreateRequest{}
	parseCreateContexts(body[ctxOff:ctxOff+ctxLen], probe)
	if !probe.HasLease || probe.LeaseKey != leaseKey ||
		probe.LeaseState != LeaseRead|LeaseHandle|LeaseWrite {
		t.Fatalf("lease context %+v", probe)
	}
	otherKey := [16]byte{9, 9, 9}
	rh, body = other.call(CmdCreate, createBodyLease("b.txt", CreateOpen, otherKey,
		LeaseRead|LeaseWrite))
	if rh.Status != StatusSuccess {
		t.Fatalf("contended lease create 0x%08x", rh.Status)
	}
	otherFile = binary.LittleEndian.Uint64(body[72:80])
	probe = &CreateRequest{}
	ctxOff = int(binary.LittleEndian.Uint32(body[80:84])) - HeaderLen
	ctxLen = int(binary.LittleEndian.Uint32(body[84:88]))
	parseCreateContexts(body[ctxOff:ctxOff+ctxLen], probe)
	if probe.LeaseState != LeaseRead {
		t.Fatalf("contended lease state %d want R only", probe.LeaseState)
	}
	// Lease break notification on holder: W dropped.
	resp, err = ReadMessage(holder.c)
	if err != nil {
		t.Fatal(err)
	}
	_, bbody, err = DecodeHeader(resp)
	if err != nil {
		t.Fatal(err)
	}
	key, state, ok := parseLeaseBreakAck(bbody)
	// Notification body carries current state at [24:28], new at [28:32].
	newState := binary.LittleEndian.Uint32(bbody[28:32])
	if !ok || key != leaseKey || state != LeaseRead|LeaseHandle|LeaseWrite ||
		newState != LeaseRead|LeaseHandle {
		t.Fatalf("lease break key %v state %d new %d ok %v", key, state, newState, ok)
	}
	// Lease break ack accepted.
	ack := EncodeLeaseBreakNotification(leaseKey, LeaseRead|LeaseHandle, LeaseRead|LeaseHandle)
	if rh, _ := holder.call(CmdCreate, ack); rh.Status != StatusSuccess {
		t.Fatalf("lease ack status 0x%08x", rh.Status)
	}
	other.call(CmdClose, closeBody(otherFile))
	holder.call(CmdClose, closeBody(holderFile))
}
