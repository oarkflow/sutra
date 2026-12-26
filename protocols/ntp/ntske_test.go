package ntp

import (
	"bytes"
	"errors"
	"testing"

	"github.com/oarkflow/sutra/kernel"
)

func TestNTSKEClientRequestWire(t *testing.T) {
	// Critical Next Protocol [0], critical AEAD [15, 30], EOM:
	// 8001 0002 0000 | 8004 0004 000f 001e | 8000 0000
	enc, err := EncodeNTSKERecords(NTSKEClientRequest(
		[]uint16{NTSAEADAESSIVCMAC256, NTSAEADAES128GCMSIV}))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x80, 0x01, 0x00, 0x02, 0x00, 0x00,
		0x80, 0x04, 0x00, 0x04, 0x00, 0x0f, 0x00, 0x1e,
		0x80, 0x00, 0x00, 0x00,
	}
	if !bytes.Equal(enc, want) {
		t.Fatalf("client request %x, want %x", enc, want)
	}
	records, err := DecodeNTSKERecords(enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateNTSKEMessage(records); err != nil {
		t.Fatal(err)
	}
	if !records[0].Critical || records[0].Type != NTSKENextProtocol {
		t.Fatalf("record0 %+v", records[0])
	}
	ids, err := records[0].NextProtocolIDs()
	if err != nil || len(ids) != 1 || ids[0] != NTSProtocolNTPv4 {
		t.Fatalf("next protocol %v %v", ids, err)
	}
	aead, err := records[1].AEADAlgorithmIDs()
	if err != nil || len(aead) != 2 || aead[0] != 15 || aead[1] != 30 {
		t.Fatalf("aead %v %v", aead, err)
	}
	// Default AEAD is AES-SIV-CMAC-256.
	def := NTSKEClientRequest(nil)
	aead, _ = def[1].AEADAlgorithmIDs()
	if len(aead) != 1 || aead[0] != NTSAEADAESSIVCMAC256 {
		t.Fatalf("default aead %v", aead)
	}
}

func TestNTSKEServerResponseRoundTrip(t *testing.T) {
	cookies := [][]byte{bytes.Repeat([]byte{0xaa}, 32), []byte("cookie2")}
	records, err := NTSKEServerResponse(NTSAEADAESSIVCMAC256, cookies,
		"ntp.example.com", 8123)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncodeNTSKERecords(records)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeNTSKERecords(enc)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateNTSKEMessage(back); err != nil {
		t.Fatal(err)
	}
	gotCookies := FindNTSKERecords(back, NTSKENewCookie)
	if len(gotCookies) != 2 || !bytes.Equal(gotCookies[0].Body, cookies[0]) ||
		gotCookies[0].Critical {
		t.Fatalf("cookies %+v", gotCookies)
	}
	server := FindNTSKERecords(back, NTSKEServer)
	name, err := server[0].ServerName()
	if err != nil || name != "ntp.example.com" {
		t.Fatalf("server %q %v", name, err)
	}
	portRec := FindNTSKERecords(back, NTSKEPort)
	port, err := portRec[0].Port()
	if err != nil || port != 8123 {
		t.Fatalf("port %d %v", port, err)
	}
	// No redirection records when server/port omitted.
	records, err = NTSKEServerResponse(15, cookies, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(FindNTSKERecords(records, NTSKEServer)) != 0 ||
		len(FindNTSKERecords(records, NTSKEPort)) != 0 {
		t.Fatalf("unexpected redirection in %+v", records)
	}
	if _, err := NTSKEServerResponse(15, [][]byte{{}}, "", 0); err == nil {
		t.Fatal("empty cookie accepted")
	}
	if _, err := NTSKEServerRecord("bad host"); err == nil {
		t.Fatal("server with space accepted")
	}
}

func TestNTSKEValidationAndErrors(t *testing.T) {
	eom := NTSKEEndOfMessageRecord()
	for name, records := range map[string][]NTSKERecord{
		"empty":           {},
		"no EOM":          {NTSKENextProtocolRecord(true, 0)},
		"EOM not last":    {eom, NTSKECookieRecord([]byte("c"))},
		"EOM noncritical": {{Type: NTSKEEndOfMessage}},
		"EOM with body":   {{Critical: true, Type: NTSKEEndOfMessage, Body: []byte{1}}},
		"odd AEAD body":   {{Type: NTSKEAEADAlgorithm, Body: []byte{1}}, eom},
		"critical cookie": {{Critical: true, Type: NTSKENewCookie, Body: []byte("c")}, eom},
		"empty cookie":    {{Type: NTSKENewCookie}, eom},
		"short port":      {{Type: NTSKEPort, Body: []byte{1}}, eom},
		"short error":     {{Type: NTSKEError, Body: []byte{1, 2, 3}}, eom},
	} {
		if err := ValidateNTSKEMessage(records); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Error/warning codes round trip.
	for _, rec := range []NTSKERecord{
		NTSKEErrorRecord(NTSKEErrorUnrecognizedCritical),
		NTSKEWarningRecord(7),
	} {
		code, err := rec.Code()
		if err != nil || !rec.Critical {
			t.Fatalf("code record %+v %v", rec, err)
		}
		if rec.Type == NTSKEError && code != 0 {
			t.Fatalf("error code %d", code)
		}
		if err := ValidateNTSKEMessage([]NTSKERecord{rec, eom}); err != nil {
			t.Fatal(err)
		}
	}
	// Framing errors.
	if _, err := DecodeNTSKERecords([]byte{0x80, 0x01, 0x00}); err == nil {
		t.Error("truncated header accepted")
	}
	if _, err := DecodeNTSKERecords([]byte{0x00, 0x05, 0x00, 0x04, 0x01}); err == nil {
		t.Error("truncated body accepted")
	}
	if _, err := EncodeNTSKERecords([]NTSKERecord{{Type: 0x8000}}); err == nil {
		t.Error("type exceeding 15 bits encoded")
	}
	// Unknown critical detection; unknown non-critical is fine.
	records := []NTSKERecord{
		{Type: 99, Body: []byte{1}}, // unknown, non-critical
		{Critical: true, Type: 100}, // unknown, critical
		NTSKEEndOfMessageRecord(),
	}
	if err := ValidateNTSKEMessage(records); err != nil {
		t.Fatal(err)
	}
	unknown := UnrecognizedCritical(records, KnownNTSKETypes())
	if unknown == nil || unknown.Type != 100 {
		t.Fatalf("unrecognized critical %+v", unknown)
	}
	if UnrecognizedCritical(NTSKEClientRequest(nil), KnownNTSKETypes()) != nil {
		t.Fatal("known records flagged unrecognized")
	}
	// Autokey placeholder is explicit.
	if !errors.Is(ErrAutokeyNotImplemented, kernel.ErrNativeCore) {
		t.Fatal("autokey placeholder error broken")
	}
}
