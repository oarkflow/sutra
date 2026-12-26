package snmp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

var testEngineID = []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04}

func testUser() *V3User {
	return &V3User{Name: "alice", AuthPassword: "authpassword123", PrivPassword: "privpassword123"}
}

// RFC 3414 Appendix A.3.2: SHA password "maplesyrup", engineID
// 000000000000000000000002 -> localized key 6695fe...b38f3f.
func TestPasswordToKeyVector(t *testing.T) {
	engineID := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	got := PasswordToKeySHA("maplesyrup", engineID)
	want, _ := hex.DecodeString("6695febc9288e36282235fc7151f128497b38f3f")
	if !bytes.Equal(got, want) {
		t.Errorf("localized key %x want %x", got, want)
	}
}

func TestV3AuthPrivRoundTrip(t *testing.T) {
	user := testUser()
	for _, level := range []int{LevelNoAuthNoPriv, LevelAuthNoPriv, LevelAuthPriv} {
		m := &V3Message{MsgID: 42, Level: level, Reportable: true,
			EngineID: testEngineID, Boots: 3, EngineTime: 12345, UserName: "alice",
			PrivParams: []byte{1, 2, 3, 4, 5, 6, 7, 8},
			PDUType:    GetRequest, RequestID: 77,
			VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}, {OID: "1.3.6.1.2.1.1.5.0", Value: "router"}}}
		enc, err := EncodeV3(m, user)
		if err != nil {
			t.Fatalf("level %d encode: %v", level, err)
		}
		if level == LevelAuthPriv && bytes.Contains(enc, []byte("router")) {
			t.Errorf("authPriv leaked plaintext varbind value")
		}
		dec, err := DecodeV3(enc, func(name string) (*V3User, bool) {
			return user, name == "alice"
		})
		if err != nil {
			t.Fatalf("level %d decode: %v", level, err)
		}
		if dec.MsgID != 42 || dec.Level != level || !dec.Reportable ||
			!bytes.Equal(dec.EngineID, testEngineID) || dec.Boots != 3 ||
			dec.EngineTime != 12345 || dec.UserName != "alice" ||
			dec.PDUType != GetRequest || dec.RequestID != 77 ||
			len(dec.VarBinds) != 2 || dec.VarBinds[1].Value != "router" {
			t.Errorf("level %d round-trip %+v", level, dec)
		}
		if level >= LevelAuthNoPriv && len(dec.AuthParams) != 12 {
			t.Errorf("level %d authParams %d bytes", level, len(dec.AuthParams))
		}
		if level == LevelAuthPriv && !bytes.Equal(dec.PrivParams, m.PrivParams) {
			t.Errorf("privParams %x", dec.PrivParams)
		}
	}
	// Tampering breaks the digest; wrong password too.
	m := &V3Message{MsgID: 1, Level: LevelAuthPriv, EngineID: testEngineID,
		Boots: 1, EngineTime: 10, UserName: "alice", PDUType: GetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}}
	enc, _ := EncodeV3(m, testUser())
	tampered := append([]byte(nil), enc...)
	tampered[len(tampered)-1] ^= 1
	lookup := func(string) (*V3User, bool) { return testUser(), true }
	if _, err := DecodeV3(tampered, lookup); !errors.Is(err, ErrWrongDigest) {
		t.Errorf("tampered: err %v want ErrWrongDigest", err)
	}
	bad := &V3User{Name: "alice", AuthPassword: "wrongpassword", PrivPassword: "privpassword123"}
	if _, err := DecodeV3(enc, func(string) (*V3User, bool) { return bad, true }); !errors.Is(err, ErrWrongDigest) {
		t.Errorf("wrong password: err %v", err)
	}
	if _, err := DecodeV3(enc, func(string) (*V3User, bool) { return nil, false }); !errors.Is(err, ErrUnknownUser) {
		t.Errorf("unknown user: err %v", err)
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox; the engine
// is driven through processDatagram, ServeUDPWithOptions bind is checked.
func TestV3DiscoveryAndGet(t *testing.T) {
	user := testUser()
	engine := NewV3Engine(testEngineID, map[string]*V3User{"alice": user})
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Principal != "alice" {
			t.Errorf("principal %q", in.Principal)
		}
		return &kernel.Reply{Args: []string{"SutraOS 2.0"}}, nil
	})
	conn, err := ServeUDPWithOptions("127.0.0.1:0", h, &Options{V3: engine})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	lookup := func(name string) (*V3User, bool) { return user, name == "alice" }
	send := func(m *V3Message, u *V3User) *V3Message {
		t.Helper()
		enc, err := EncodeV3(m, u)
		if err != nil {
			t.Fatal(err)
		}
		out := engine.processDatagram(enc, h)
		if out == nil {
			t.Fatal("no reply")
		}
		resp, err := DecodeV3(out, lookup)
		if err != nil {
			t.Fatalf("decode reply: %v", err)
		}
		return resp
	}
	get := func(level int, boots, etime int64) *V3Message {
		return &V3Message{MsgID: 1, Level: level, Reportable: true,
			EngineID: testEngineID, Boots: boots, EngineTime: etime, UserName: "alice",
			PDUType: GetRequest, RequestID: 5,
			VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}}
	}

	// 1. Discovery: empty engineID/user -> Report unknownEngineIDs with
	// the authoritative engineID/boots/time filled in.
	disc := &V3Message{MsgID: 1, Level: LevelNoAuthNoPriv, Reportable: true,
		PDUType: GetRequest, RequestID: 5, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}}
	resp := send(disc, nil)
	if resp.PDUType != Report || !bytes.Equal(resp.EngineID, testEngineID) ||
		resp.Boots != 1 || len(resp.VarBinds) != 1 ||
		resp.VarBinds[0].OID != OIDUsmStatsUnknownEngineIDs {
		t.Fatalf("discovery report %+v", resp)
	}
	// 2. Authenticated but boots/time zero -> authenticated Report
	// notInTimeWindows carrying the real boots/time.
	resp = send(get(LevelAuthPriv, 0, 0), user)
	if resp.PDUType != Report || resp.Level != LevelAuthNoPriv ||
		resp.VarBinds[0].OID != OIDUsmStatsNotInTimeWindows || resp.Boots != 1 {
		t.Fatalf("time-sync report %+v", resp)
	}
	// 3. Correct boots/time at authPriv -> GetResponse, encrypted.
	resp = send(get(LevelAuthPriv, resp.Boots, resp.EngineTime), user)
	if resp.PDUType != GetResponse || resp.Level != LevelAuthPriv ||
		resp.VarBinds[0].Value != "SutraOS 2.0" {
		t.Fatalf("authPriv get %+v", resp)
	}
	// Downgrade attempt (noAuth for an authPriv user) -> Report.
	resp = send(get(LevelNoAuthNoPriv, 1, engine.EngineTime()), nil)
	if resp.PDUType != Report || resp.VarBinds[0].OID != OIDUsmStatsUnsupportedSecLevels {
		t.Errorf("downgrade report %+v", resp)
	}
	// Unknown user -> Report unknownUserNames.
	unknown := get(LevelAuthNoPriv, 1, engine.EngineTime())
	unknown.UserName = "mallory"
	enc, _ := EncodeV3(unknown, &V3User{Name: "mallory", AuthPassword: "whatever123"})
	out := engine.processDatagram(enc, h)
	resp, err = DecodeV3(out, lookup)
	if err != nil || resp.PDUType != Report ||
		resp.VarBinds[0].OID != OIDUsmStatsUnknownUserNames {
		t.Errorf("unknown user report %+v %v", resp, err)
	}
	if engine.Stat(OIDUsmStatsUnknownEngineIDs) != 1 {
		t.Errorf("stats %d", engine.Stat(OIDUsmStatsUnknownEngineIDs))
	}
}

func TestTrapInform(t *testing.T) {
	enc, err := EncodeTrap("public", 9, 123456, "1.3.6.1.4.1.9999.1",
		[]VarBind{{OID: "1.3.6.1.2.1.1.5.0", Value: "router"}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.PDUType != TrapV2 || len(dec.VarBinds) != 3 ||
		dec.VarBinds[0].OID != OIDSysUpTime || dec.VarBinds[0].Tag != TagTimeTicks ||
		dec.VarBinds[0].Value != uint64(123456) ||
		dec.VarBinds[1].OID != OIDSnmpTrapOID || dec.VarBinds[1].Tag != TagOID ||
		dec.VarBinds[1].Value != "1.3.6.1.4.1.9999.1" {
		t.Errorf("trap %+v", dec.VarBinds)
	}
	// Trap through the server path: handler notified, no reply.
	notified := ""
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		notified = in.Operation
		return nil, nil
	})
	if out := processDatagram(enc, h); out != nil || notified != "control.trap" {
		t.Errorf("trap process out=%v op=%q", out, notified)
	}
	// Inform is acknowledged with GetResponse.
	enc, _ = EncodeInform("public", 10, 123456, "1.3.6.1.4.1.9999.1", nil)
	resp, err := Decode(processDatagram(enc, h))
	if err != nil || resp.PDUType != GetResponse || resp.RequestID != 10 || notified != "control.inform" {
		t.Errorf("inform resp %+v %v op %q", resp, err, notified)
	}
	// Exception values round-trip.
	enc, _ = Encode(&Message{Version: 1, Community: "public", PDUType: GetResponse,
		RequestID: 1, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0", Tag: TagNoSuchInstance}}})
	dec, err = Decode(enc)
	if err != nil || dec.VarBinds[0].Tag != TagNoSuchInstance || dec.VarBinds[0].Value != nil {
		t.Errorf("exception value %+v %v", dec, err)
	}
}
