package snmp

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestCodec(t *testing.T) {
	req := &Message{Version: 1, Community: "public", PDUType: GetRequest, RequestID: 0x1234,
		VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}, {OID: "1.3.6.1.2.1.1.3.0"}}}
	enc, err := Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	// sysDescr.0 OID content must appear: 2b 06 01 02 01 01 01 00
	if !contains(enc, []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}) {
		t.Errorf("OID bytes missing in %s", hex.EncodeToString(enc))
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Version != 1 || dec.Community != "public" || dec.PDUType != GetRequest ||
		dec.RequestID != 0x1234 || len(dec.VarBinds) != 2 ||
		dec.VarBinds[0].OID != "1.3.6.1.2.1.1.1.0" || dec.VarBinds[0].Value != nil {
		t.Errorf("round-trip %+v", dec)
	}
	resp := MakeResponse(dec, []VarBind{
		{OID: "1.3.6.1.2.1.1.1.0", Value: "Sutra router"},
		{OID: "1.3.6.1.2.1.1.3.0", Tag: TagTimeTicks, Value: uint64(123456)},
		{OID: "1.3.6.1.2.1.1.5.0", Value: int64(-42)},
	})
	enc, _ = Encode(resp)
	decResp, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	if decResp.PDUType != GetResponse || decResp.RequestID != 0x1234 ||
		decResp.VarBinds[0].Value != "Sutra router" ||
		decResp.VarBinds[1].Value != uint64(123456) || decResp.VarBinds[1].Tag != TagTimeTicks ||
		decResp.VarBinds[2].Value != int64(-42) {
		t.Errorf("response %+v", decResp.VarBinds)
	}
	// Multi-byte OID arc.
	if _, err := EncodeOID("1.3.6.1.4.1.99999.1"); err != nil {
		t.Error(err)
	}
	content, _ := EncodeOID("2.999.3")
	if oid, err := DecodeOID(content); err != nil || oid != "2.999.3" {
		t.Errorf("OID 2.999.3 -> %q %v", oid, err)
	}
}

func contains(b, sub []byte) bool {
	for i := 0; i+len(sub) <= len(b); i++ {
		ok := true
		for j := range sub {
			if b[i+j] != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestMalformed(t *testing.T) {
	good, _ := Encode(&Message{Version: 1, Community: "public", PDUType: GetRequest,
		RequestID: 1, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}})
	for _, b := range [][]byte{
		{}, {0x30}, {0x30, 0x80, 0x00}, // indefinite length unsupported
		{0x31, 0x00},       // not SEQUENCE
		good[:len(good)-3], // truncated
		append(append([]byte(nil), good...), 0x00), // trailing
		{0x30, 0x03, 0x02, 0x01, 0x01},             // missing community/PDU
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("Decode(%x) should error", b)
		}
	}
	if _, err := EncodeOID("3.1"); err == nil {
		t.Error("OID 3.1 should error")
	}
	if _, err := EncodeOID("1"); err == nil {
		t.Error("single-arc OID should error")
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto). Wire bytes are driven through processDatagram here;
// ServeUDP loopback needs verification on unrestricted hardware.
func TestServeUDP(t *testing.T) {
	h := kernel.HandlerFunc(func(_ context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		if in.Operation != "control.get" || len(in.Args) != 1 {
			t.Errorf("interaction %+v", in)
		}
		return &kernel.Reply{Args: []string{"SutraOS 1.0"}}, nil
	})
	conn, err := ServeUDP("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	enc, _ := Encode(&Message{Version: 1, Community: "public", PDUType: GetRequest,
		RequestID: 77, VarBinds: []VarBind{{OID: "1.3.6.1.2.1.1.1.0"}}})
	resp, err := Decode(processDatagram(enc, h))
	if err != nil {
		t.Fatal(err)
	}
	if resp.PDUType != GetResponse || resp.RequestID != 77 || resp.Community != "public" ||
		resp.VarBinds[0].Value != "SutraOS 1.0" {
		t.Errorf("resp %+v", resp)
	}
}
