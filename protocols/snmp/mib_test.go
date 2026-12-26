package snmp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 3414 Appendix A.3.1 MD5 password-to-key vector:
// password "maplesyrup", engineID 00:00:00:00:00:00:00:00:00:00:00:02
// Ku = 9faf3283884e92834ebc9847d8edd963... localized Kul below.
func TestMD5PasswordToKeyVector(t *testing.T) {
	engineID, _ := hex.DecodeString("000000000000000000000002")
	ku, err := PasswordToKu(AuthMD5, "maplesyrup")
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ku); got != "9faf3283884e92834ebc9847d8edd963" {
		// RFC 3414 A.3.1 gives Ku for maplesyrup; if this differs the
		// MD5 hashFunc wiring is wrong.
		t.Fatalf("Ku = %s", got)
	}
	kul, err := PasswordToKey(AuthMD5, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(kul); got != "526f5eed9fcce26f8964c2930787d82b" {
		t.Fatalf("Kul = %s", got)
	}
	if AuthMD5.AuthParamsLen() != 12 || AuthMD5.KeyLen() != 16 {
		t.Fatalf("MD5 lens %d %d", AuthMD5.AuthParamsLen(), AuthMD5.KeyLen())
	}
}

func TestMD5DESRoundTrip(t *testing.T) {
	user := &V3User{Name: "legacy", AuthPassword: "authpass1", PrivPassword: "privpass1",
		AuthProtocol: AuthMD5, PrivProtocol: PrivDES}
	msg := &V3Message{MsgID: 7, Level: LevelAuthPriv, Reportable: true,
		EngineID: testEngineID, Boots: 1, EngineTime: 42, UserName: "legacy",
		PDUType: GetRequest, RequestID: 99,
		VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}}
	raw, err := EncodeV3(msg, user)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeV3(raw, func(name string) (*V3User, bool) { return user, name == "legacy" })
	if err != nil {
		t.Fatal(err)
	}
	if dec.PDUType != GetRequest || len(dec.VarBinds) != 1 ||
		dec.VarBinds[0].OID != "1.3.6.1.2.1.1.1.0" || len(dec.AuthParams) != 12 {
		t.Fatalf("decoded %+v", dec)
	}
	// Tampered ciphertext must not decode to the same PDU (digest
	// covers it, so wrong-digest is the expected failure).
	raw[len(raw)-1] ^= 0xff
	if _, err := DecodeV3(raw, func(string) (*V3User, bool) { return user, true }); err == nil {
		t.Fatal("tampered MD5/DES message decoded")
	}
	// Wrong priv password fails.
	raw2, err := EncodeV3(msg, user)
	if err != nil {
		t.Fatal(err)
	}
	other := &V3User{Name: "legacy", AuthPassword: "authpass1", PrivPassword: "wrongpass",
		AuthProtocol: AuthMD5, PrivProtocol: PrivDES}
	if _, err := DecodeV3(raw2, func(string) (*V3User, bool) { return other, true }); err == nil {
		t.Fatal("wrong DES priv password decoded")
	}
}

func TestKeyChangeRoundTrip(t *testing.T) {
	oldKey, _ := PasswordToKey(AuthMD5, "oldpassword", testEngineID)
	newKey, _ := PasswordToKey(AuthMD5, "newpassword", testEngineID)
	random := bytes.Repeat([]byte{0x5a}, len(oldKey))
	value, err := ComputeKeyChange(AuthMD5, oldKey, newKey, random)
	if err != nil {
		t.Fatal(err)
	}
	if len(value) != 2*len(oldKey) || !bytes.Equal(value[:len(oldKey)], random) {
		t.Fatalf("keyChange value shape %x", value)
	}
	got, err := ApplyKeyChange(AuthMD5, oldKey, value)
	if err != nil || !bytes.Equal(got, newKey) {
		t.Fatalf("apply = %x err %v", got, err)
	}
	if _, err := ApplyKeyChange(AuthMD5, oldKey, value[:10]); err == nil {
		t.Fatal("short keyChange accepted")
	}
	if _, err := ComputeKeyChange(AuthSHA1, oldKey, newKey[:10], nil); err == nil {
		t.Fatal("mismatched key lengths accepted")
	}
}

func TestVacmMIBGetAndWalk(t *testing.T) {
	m := testVACM().MIB()
	// vacmAccessTable row for group "readers" (alice/public group in
	// testVACM): find via walk from the table root.
	first, ok := m.Next(OIDVacmAccessTable)
	if !ok {
		t.Fatal("no vacmAccess rows")
	}
	if first.OID[:len(OIDVacmAccessTable)] != OIDVacmAccessTable {
		t.Fatalf("first access row %s", first.OID)
	}
	// Exact GET of that row works; GET of a nonexistent instance is
	// noSuchInstance; walk terminates with endOfMIBView.
	out, es, _ := m.Answer(GetRequest, 0, 0, []VarBind{{OID: first.OID}, {OID: OIDVacmAccessTable + ".1.5.99"}})
	if es != 0 || out[0].OID != first.OID || out[1].Tag != TagNoSuchInstance {
		t.Fatalf("get answer %+v es %d", out, es)
	}
	seen := map[string]bool{}
	cur := "1.3.6.1.6.3.16"
	for i := 0; i < 1000; i++ {
		nxt, ok := m.Next(cur)
		if !ok {
			break
		}
		if seen[nxt.OID] {
			t.Fatalf("walk loop at %s", nxt.OID)
		}
		seen[nxt.OID] = true
		cur = nxt.OID
	}
	if len(seen) < 20 {
		t.Fatalf("walk saw only %d objects", len(seen))
	}
	// Read view name column (.5.) for some row must be present.
	foundReadView := false
	for oid := range seen {
		if len(oid) > len(OIDVacmAccessTable)+5 &&
			oid[:len(OIDVacmAccessTable)+5] == OIDVacmAccessTable+".1.5." {
			foundReadView = true
		}
	}
	if !foundReadView {
		t.Fatal("no vacmAccessReadViewName objects")
	}
	// GETBULK from access table root returns repetitions.
	bulk, es, _ := m.Answer(GetBulkRequest, 0, 3, []VarBind{{OID: OIDVacmAccessTable}})
	if es != 0 || len(bulk) != 3 {
		t.Fatalf("bulk %+v es %d", bulk, es)
	}
	// SET on a vacm row is notWritable.
	_, es, ei := m.Answer(SetRequest, 0, 0, []VarBind{{OID: first.OID, Tag: TagOctetString, Value: "x"}})
	if es != ErrStatusNotWritable || ei != 1 {
		t.Fatalf("set vacm es %d ei %d", es, ei)
	}
}

func TestEngineMIBAndKeyChangeSET(t *testing.T) {
	user := &V3User{Name: "alice", AuthPassword: "aliceauth", PrivPassword: "alicepriv"}
	engine := NewV3Engine(testEngineID, map[string]*V3User{"alice": user})
	engine.BuildMIB()

	send := func(pdu byte, vbs []VarBind) *V3Message {
		t.Helper()
		req := &V3Message{MsgID: 1, Level: LevelAuthPriv, Reportable: true,
			EngineID: testEngineID, Boots: engine.boots(), EngineTime: engine.EngineTime(),
			UserName: "alice", PDUType: pdu, RequestID: 5, VarBinds: vbs}
		raw, err := EncodeV3(req, user)
		if err != nil {
			t.Fatal(err)
		}
		respRaw := engine.processDatagram(raw, nil)
		if respRaw == nil {
			t.Fatal("no response")
		}
		resp, err := DecodeV3(respRaw, func(string) (*V3User, bool) { return user, true })
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// GETNEXT into usmUserTable finds alice's row.
	resp := send(GetNextRequest, []VarBind{{OID: OIDUsmUserTable}})
	if resp.ErrorStatus != 0 || len(resp.VarBinds) != 1 ||
		resp.VarBinds[0].OID[:len(OIDUsmUserTable)] != OIDUsmUserTable {
		t.Fatalf("getnext usm %+v", resp)
	}
	// Locate AuthKeyChange OID for alice and SET a new auth key.
	idx := oidIndexBytes(testEngineID) + "." + oidIndexString("alice")
	kcOID := OIDUsmUserTable + ".1.6." + idx
	oldKey := user.authKey(testEngineID)
	newKey, _ := PasswordToKey(AuthSHA1, "brandnewauth", testEngineID)
	value, err := ComputeKeyChange(AuthSHA1, oldKey, newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = send(SetRequest, []VarBind{{OID: kcOID, Tag: TagOctetString, Value: value}})
	if resp.ErrorStatus != 0 {
		t.Fatalf("keyChange SET errorStatus %d index %d", resp.ErrorStatus, resp.ErrorIndex)
	}
	if !bytes.Equal(user.AuthKey, newKey) || user.AuthPassword != "" {
		t.Fatal("user auth key not replaced by keyChange SET")
	}
	// A subsequent request authenticated with the new key works
	// (send() encodes with the mutated user), and the keyChange
	// column reads back zero-length.
	resp = send(GetRequest, []VarBind{{OID: kcOID}})
	if resp.ErrorStatus != 0 || len(resp.VarBinds) != 1 {
		t.Fatalf("get keychange col %+v", resp)
	}
	if v, ok := resp.VarBinds[0].Value.([]byte); !ok || len(v) != 0 {
		if s, ok := resp.VarBinds[0].Value.(string); !ok || s != "" {
			t.Fatalf("keychange col value %#v", resp.VarBinds[0].Value)
		}
	}
}
