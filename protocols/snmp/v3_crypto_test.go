package snmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

// Password-to-key/localization vectors computed independently
// (Python hashlib) for password "maplesyrup", engineID
// 000000000000000000000002 (the RFC 3414 Appendix A example engine).
func TestPasswordToKeySHA2Vectors(t *testing.T) {
	engineID := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	cases := []struct {
		alg AuthProtocol
		ku  string
		kul string
	}{
		{AuthSHA224,
			"282a5867ee9aac639ad59df9572c7d3ac0fbc13a905b6df07dbbf00b",
			"0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674"},
		{AuthSHA256,
			"ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac",
			"8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"},
		{AuthSHA384,
			"e06eccdf2c68a06ed034723c9c26e0db3b669e1e2efed49150b55377a2e98f383c86fb836857444654b287c93f51ff64",
			"3b298f16164a11184279d5432bf169e2d2a48307de02b3d3f7e2b4f36eb6f0455a53689a3937eea07319a633d2ccba78"},
		{AuthSHA512,
			"7e4396de5aadc77be853819b98c9406265b3a9c37cc3176569847a4e4f6fba63dd3a73d04924d31a63f95a601f9385af6be4ed1b37f87d040f7c6ed6f8d38a91",
			"22a5a36cedfcc085807a128d7bc6c2382167ad6c0dbc5fdff856740f3d84c099ad1ea87a8db096714d9788bd544047c9021e4229ce27e4c0a69250adfcffbb0b"},
	}
	for _, c := range cases {
		ku, err := PasswordToKu(c.alg, "maplesyrup")
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(ku) != c.ku {
			t.Errorf("alg %d Ku %x want %s", c.alg, ku, c.ku)
		}
		kul, err := PasswordToKey(c.alg, "maplesyrup", engineID)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(kul) != c.kul {
			t.Errorf("alg %d Kul %x want %s", c.alg, kul, c.kul)
		}
		if len(kul) != c.alg.KeyLen() {
			t.Errorf("alg %d key len %d", c.alg, len(kul))
		}
	}
	// RFC 7860 truncation lengths.
	for alg, want := range map[AuthProtocol]int{
		AuthSHA1: 12, AuthSHA224: 16, AuthSHA256: 24, AuthSHA384: 32, AuthSHA512: 48,
	} {
		if got := alg.AuthParamsLen(); got != want {
			t.Errorf("alg %d authParamsLen %d want %d", alg, got, want)
		}
	}
}

// Blumenthal extension vectors (independent hashlib computation):
// SHA-1 localized key for maplesyrup extended to 24/32 bytes.
func TestExtendPrivKeyBlumenthal(t *testing.T) {
	kul, _ := hex.DecodeString("6695febc9288e36282235fc7151f128497b38f3f")
	ext24, err := ExtendPrivKey(AuthSHA1, kul, 24)
	if err != nil || hex.EncodeToString(ext24) != "6695febc9288e36282235fc7151f128497b38f3f505e07eb" {
		t.Errorf("ext24 %x err %v", ext24, err)
	}
	ext32, err := ExtendPrivKey(AuthSHA1, kul, 32)
	if err != nil || hex.EncodeToString(ext32) != "6695febc9288e36282235fc7151f128497b38f3f505e07eb9af25568fa1f5dbe" {
		t.Errorf("ext32 %x err %v", ext32, err)
	}
	// Long key truncates; SHA-224 (28-byte Kul) extends to 32.
	kul224, _ := hex.DecodeString("0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674")
	ext, _ := ExtendPrivKey(AuthSHA224, kul224, 32)
	if hex.EncodeToString(ext) != "0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674e82d9bf0" {
		t.Errorf("sha224 ext32 %x", ext)
	}
	if got, _ := ExtendPrivKey(AuthSHA256, kul224, 16); !bytes.Equal(got, kul224[:16]) {
		t.Errorf("truncate %x", got)
	}
}

func TestV3SHA2AES192256RoundTrip(t *testing.T) {
	for _, auth := range []AuthProtocol{AuthSHA256, AuthSHA384, AuthSHA512} {
		for _, priv := range []PrivProtocol{PrivAES128, PrivAES192, PrivAES256} {
			user := &V3User{Name: "alice", AuthPassword: "authpassword123",
				PrivPassword: "privpassword123", AuthProtocol: auth, PrivProtocol: priv}
			m := &V3Message{MsgID: 7, Level: LevelAuthPriv, Reportable: true,
				EngineID: testEngineID, Boots: 1, EngineTime: 99, UserName: "alice",
				PrivParams: []byte{8, 7, 6, 5, 4, 3, 2, 1},
				PDUType:    GetRequest, RequestID: 3,
				VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.5.0", Value: "secret-router"}}}
			enc, err := EncodeV3(m, user)
			if err != nil {
				t.Fatalf("auth %d priv %d encode: %v", auth, priv, err)
			}
			if bytes.Contains(enc, []byte("secret-router")) {
				t.Fatalf("auth %d priv %d leaked plaintext", auth, priv)
			}
			dec, err := DecodeV3(enc, func(string) (*V3User, bool) { return user, true })
			if err != nil {
				t.Fatalf("auth %d priv %d decode: %v", auth, priv, err)
			}
			if len(dec.AuthParams) != auth.AuthParamsLen() {
				t.Errorf("auth %d authParams %d bytes want %d", auth, len(dec.AuthParams), auth.AuthParamsLen())
			}
			if dec.VarBinds[0].Value != "secret-router" {
				t.Errorf("auth %d priv %d value %v", auth, priv, dec.VarBinds[0].Value)
			}
			// Wrong auth protocol configured on the receiver: digest
			// length/content mismatch must fail, not silently accept.
			other := *user
			other.AuthProtocol = AuthSHA1
			if _, err := DecodeV3(enc, func(string) (*V3User, bool) { return &other, true }); !errors.Is(err, ErrWrongDigest) {
				t.Errorf("auth %d wrong-protocol decode err %v", auth, err)
			}
			// Wrong priv protocol: decrypts to garbage -> ErrDecrypt.
			otherPriv := *user
			if priv == PrivAES128 {
				otherPriv.PrivProtocol = PrivAES256
			} else {
				otherPriv.PrivProtocol = PrivAES128
			}
			if _, err := DecodeV3(enc, func(string) (*V3User, bool) { return &otherPriv, true }); !errors.Is(err, ErrDecrypt) {
				t.Errorf("priv %d wrong-protocol decode err %v", priv, err)
			}
		}
	}
	// SHA-1 auth + AES-256 priv (extension actually exercised: 20-byte
	// localized key stretched to 32).
	user := &V3User{Name: "bob", AuthPassword: "authpassword123",
		PrivPassword: "privpassword123", PrivProtocol: PrivAES256}
	m := &V3Message{MsgID: 1, Level: LevelAuthPriv, EngineID: testEngineID,
		Boots: 1, EngineTime: 5, UserName: "bob", PDUType: GetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0", Value: "x"}}}
	enc, err := EncodeV3(m, user)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeV3(enc, func(string) (*V3User, bool) { return user, true }); err != nil {
		t.Fatalf("sha1+aes256 decode: %v", err)
	}
	if got := user.privKey(testEngineID); len(got) != 32 {
		t.Fatalf("privKey len %d", len(got))
	}
}

func testVACM() *VACM {
	return &VACM{
		Views: []VACMView{
			{Name: "system", Subtrees: []VACMSubtree{
				{OID: "1.3.6.1.2.1.1"},
				{OID: "1.3.6.1.2.1.1.5", Exclude: true}, // sysName excluded
			}},
			{Name: "all", Subtrees: []VACMSubtree{{OID: "1.3"}}},
			{Name: "masked", Subtrees: []VACMSubtree{
				// 1.3.6.1.2.1.<any>.1 : mask bits for 7 arcs, arc 7 wildcard.
				{OID: "1.3.6.1.2.1.0.1", Mask: []byte{0xfd}}, // 11111101
			}},
		},
		Groups: []VACMGroup{
			{SecurityModel: 3, SecurityName: "alice", GroupName: "ro"},
			{SecurityModel: 3, SecurityName: "admin", GroupName: "rw"},
			{SecurityModel: 2, SecurityName: "public", GroupName: "ro"},
		},
		Access: []VACMAccess{
			{GroupName: "ro", SecurityModel: 0, SecurityLevel: LevelNoAuthNoPriv,
				ReadView: "system", NotifyView: "system"},
			{GroupName: "rw", SecurityModel: 3, SecurityLevel: LevelAuthPriv,
				ReadView: "all", WriteView: "all", NotifyView: "all"},
			// Context-specific row beats the general one for "ctx".
			{GroupName: "ro", ContextPrefix: "ctx", SecurityModel: 3,
				SecurityLevel: LevelNoAuthNoPriv, ReadView: "masked"},
		},
	}
}

func TestVACMCheck(t *testing.T) {
	v := testVACM()
	cases := []struct {
		model   int
		name    string
		level   int
		ctx     string
		oid     string
		access  int
		allowed bool
	}{
		{3, "alice", LevelAuthPriv, "", "1.3.6.1.2.1.1.1.0", VACMAccessRead, true},
		{3, "alice", LevelAuthPriv, "", "1.3.6.1.2.1.1.5.0", VACMAccessRead, false}, // excluded subtree
		{3, "alice", LevelAuthPriv, "", "1.3.6.1.2.1.2.1.0", VACMAccessRead, false}, // outside view
		{3, "alice", LevelAuthPriv, "", "1.3.6.1.2.1.1.1.0", VACMAccessWrite, false},
		{3, "alice", LevelAuthPriv, "", "1.3.6.1.2.1.1.1.0", VACMAccessNotify, true},
		{3, "mallory", LevelAuthPriv, "", "1.3.6.1.2.1.1.1.0", VACMAccessRead, false},
		{2, "public", LevelNoAuthNoPriv, "", "1.3.6.1.2.1.1.3.0", VACMAccessRead, true},
		{3, "admin", LevelAuthPriv, "", "1.3.6.1.4.1.9999.1", VACMAccessWrite, true},
		// admin row requires authPriv; authNoPriv falls to no row.
		{3, "admin", LevelAuthNoPriv, "", "1.3.6.1.2.1.1.1.0", VACMAccessRead, false},
		// Context row: masked view allows 1.3.6.1.2.1.9.1.0, not ...9.2.0.
		{3, "alice", LevelAuthPriv, "ctx1", "1.3.6.1.2.1.9.1.0", VACMAccessRead, true},
		{3, "alice", LevelAuthPriv, "ctx1", "1.3.6.1.2.1.9.2.0", VACMAccessRead, false},
		{3, "alice", LevelAuthPriv, "ctx1", "1.3.6.1.2.1.1.1.0", VACMAccessRead, true}, // wildcard arc matches
	}
	for i, c := range cases {
		if got := v.Check(c.model, c.name, c.level, c.ctx, c.oid, c.access); got != c.allowed {
			t.Errorf("case %d: Check(%d,%q,%d,%q,%q,%d)=%v want %v",
				i, c.model, c.name, c.level, c.ctx, c.oid, c.access, got, c.allowed)
		}
	}
	if v.ViewAllows("", "1.3.6.1") || v.ViewAllows("nope", "1.3.6.1") {
		t.Error("empty/unknown view must deny")
	}
}

func TestVACMEnforcedInEngine(t *testing.T) {
	user := &V3User{Name: "alice", AuthPassword: "authpassword123",
		PrivPassword: "privpassword123", AuthProtocol: AuthSHA256, PrivProtocol: PrivAES256}
	engine := NewV3Engine(testEngineID, map[string]*V3User{"alice": user})
	engine.VACM = testVACM()
	called := 0
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		called++
		return &kernel.Reply{Args: []string{"ok"}}, nil
	})
	lookup := func(string) (*V3User, bool) { return user, true }
	send := func(pdu byte, oid string) *V3Message {
		t.Helper()
		m := &V3Message{MsgID: 1, Level: LevelAuthPriv, Reportable: true,
			EngineID: testEngineID, Boots: 1, EngineTime: engine.EngineTime(),
			UserName: "alice", PDUType: pdu, RequestID: 9,
			VarBinds: []VarBind{{OID: oid}}}
		enc, err := EncodeV3(m, user)
		if err != nil {
			t.Fatal(err)
		}
		out := engine.processDatagram(enc, h)
		if out == nil {
			return nil
		}
		resp, err := DecodeV3(out, lookup)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	// Allowed read reaches handler.
	if resp := send(GetRequest, "1.3.6.1.2.1.1.1.0"); resp.ErrorStatus != 0 || called != 1 {
		t.Fatalf("allowed get resp %+v called %d", resp, called)
	}
	// Excluded OID: noAccess, handler not called.
	if resp := send(GetRequest, "1.3.6.1.2.1.1.5.0"); resp.ErrorStatus != 6 || resp.ErrorIndex != 1 || called != 1 {
		t.Fatalf("denied get resp %+v called %d", resp, called)
	}
	// Write denied for read-only group.
	if resp := send(SetRequest, "1.3.6.1.2.1.1.1.0"); resp.ErrorStatus != 6 || called != 1 {
		t.Fatalf("denied set resp %+v called %d", resp, called)
	}
	// Denied trap dropped silently, handler not notified.
	if resp := send(TrapV2, "1.3.6.1.4.1.9999.1"); resp != nil || called != 1 {
		t.Fatalf("denied trap resp %+v called %d", resp, called)
	}

	// v2c path enforcement via Options.VACM.
	called = 0
	req, _ := Encode(&Message{Version: 1, Community: "public", PDUType: GetRequest,
		RequestID: 4, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.5.0"}}})
	out := processDatagramOpts(req, h, &Options{VACM: testVACM()})
	resp, err := Decode(out)
	if err != nil || resp.ErrorStatus != 6 || called != 0 {
		t.Fatalf("v2c denied resp %+v err %v called %d", resp, err, called)
	}
	req, _ = Encode(&Message{Version: 1, Community: "public", PDUType: GetRequest,
		RequestID: 4, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}})
	out = processDatagramOpts(req, h, &Options{VACM: testVACM()})
	resp, err = Decode(out)
	if err != nil || resp.ErrorStatus != 0 || called != 1 {
		t.Fatalf("v2c allowed resp %+v err %v called %d", resp, err, called)
	}
}
