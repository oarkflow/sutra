package atcommands

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGSM7Packing(t *testing.T) {
	// Canonical TS 23.038 example: "hellohello" -> E8329BFD4697D9EC37.
	packed, n, err := EncodeGSM7("hellohello")
	if err != nil || n != 10 || !bytes.Equal(packed, []byte{0xe8, 0x32, 0x9b, 0xfd, 0x46, 0x97, 0xd9, 0xec, 0x37}) {
		t.Fatalf("packed %x n=%d %v", packed, n, err)
	}
	if s, err := DecodeGSM7(packed, n); err != nil || s != "hellohello" {
		t.Errorf("decoded %q %v", s, err)
	}
	// Extension table + non-ASCII basic alphabet.
	for _, s := range []string{"€100 {ok} [x] ~|\\^", "ÅåÄöÜßÉ ΔΦΩ", "@£$¥¡¿§¤", "a"} {
		p, n, err := EncodeGSM7(s)
		if err != nil {
			t.Fatalf("encode %q: %v", s, err)
		}
		back, err := DecodeGSM7(p, n)
		if err != nil || back != s {
			t.Errorf("round trip %q -> %q (%v)", s, back, err)
		}
	}
	if _, _, err := EncodeGSM7("हेलो"); err == nil {
		t.Error("non-GSM rune encoded")
	}
	if _, err := DecodeGSM7([]byte{0x00}, 10); err == nil {
		t.Error("over-long septet count decoded")
	}
}

func TestSMSSubmitKnownPDU(t *testing.T) {
	// Widely published example: "hellohello" to +46708251358,
	// relative VP 0xAA.
	vp := byte(0xaa)
	hexPDU, tpduLen, err := EncodeSMSSubmitHex(&SMSSubmit{
		Destination: "+46708251358", Text: "hellohello", ValidityPeriod: &vp,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "0011000B916407281553F80000AA0AE8329BFD4697D9EC37"
	if hexPDU != want {
		t.Errorf("PDU %s\nwant %s", hexPDU, want)
	}
	if tpduLen != len(want)/2-1 {
		t.Errorf("tpduLen %d", tpduLen)
	}
	raw, _ := hex.DecodeString(want)
	back, err := DecodeSMSSubmit(raw)
	if err != nil || back.Destination != "+46708251358" || back.Text != "hellohello" ||
		back.ValidityPeriod == nil || *back.ValidityPeriod != 0xaa {
		t.Fatalf("decode back %+v %v", back, err)
	}
}

func TestSMSSubmitRoundTrips(t *testing.T) {
	vp := RelativeValidityPeriod(24 * time.Hour)
	cases := []*SMSSubmit{
		{Destination: "+9779812345678", Text: "Namaste! Meeting at 5 €", StatusReportRequest: true},
		{ServiceCentre: "+9779800000000", Destination: "9812345678", Text: "national number", ValidityPeriod: &vp, MessageReference: 7},
		{Destination: "+1234", Text: ""},
		{Destination: "+46708251358", Text: strings.Repeat("a", 160)},
		// Concatenation UDH (ref 0x2a, part 1 of 2): fill-bit alignment.
		{Destination: "+46708251358", Text: "part one", UserDataHeader: []byte{0x00, 0x03, 0x2a, 0x02, 0x01}},
	}
	for _, m := range cases {
		pdu, n, err := EncodeSMSSubmit(m)
		if err != nil {
			t.Fatalf("encode %+v: %v", m, err)
		}
		// TPDU length excludes only the SMSC field.
		smscLen := 1
		if m.ServiceCentre != "" {
			smscLen = 1 + int(pdu[0])
		}
		if n != len(pdu)-smscLen {
			t.Errorf("tpdu len %d, pdu %d smsc %d", n, len(pdu), smscLen)
		}
		back, err := DecodeSMSSubmit(pdu)
		if err != nil {
			t.Fatalf("decode %+v: %v", m, err)
		}
		if back.Destination != m.Destination || back.Text != m.Text ||
			back.ServiceCentre != m.ServiceCentre || back.MessageReference != m.MessageReference ||
			back.StatusReportRequest != m.StatusReportRequest ||
			!bytes.Equal(back.UserDataHeader, m.UserDataHeader) {
			t.Errorf("round trip %+v -> %+v", m, back)
		}
	}
	if _, _, err := EncodeSMSSubmit(&SMSSubmit{Destination: "+1234", Text: strings.Repeat("a", 161)}); err == nil {
		t.Error("161-septet message encoded")
	}
	if _, _, err := EncodeSMSSubmit(&SMSSubmit{Destination: "call-me", Text: "x"}); err == nil {
		t.Error("non-numeric destination encoded")
	}
	// Relative VP steps.
	if RelativeValidityPeriod(5*time.Minute) != 0 || RelativeValidityPeriod(12*time.Hour) != 143 ||
		RelativeValidityPeriod(24*time.Hour) != 167 || RelativeValidityPeriod(7*24*time.Hour) != 173 {
		t.Error("relative VP mapping wrong")
	}
}

func TestSMSDeliverDecode(t *testing.T) {
	// Assemble: SMSC +358501234567? Use default SMSC (00), first octet
	// 0x04 (MMS=0 more waiting... bit2 set means no more; use 0x00),
	// originator +46708251358, PID 0, DCS 0, SCTS 2024-01-15
	// 10:30:00 +02:00, UDL 10, "hellohello".
	pdu := []byte{0x00, 0x00, 0x0b, 0x91, 0x64, 0x07, 0x28, 0x15, 0x53, 0xf8,
		0x00, 0x00, 0x42, 0x10, 0x51, 0x01, 0x03, 0x00, 0x80, 0x0a,
		0xe8, 0x32, 0x9b, 0xfd, 0x46, 0x97, 0xd9, 0xec, 0x37}
	m, err := DecodeSMSDeliver(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if m.Originator != "+46708251358" || m.Text != "hellohello" || !m.MoreMessages {
		t.Errorf("deliver %+v", m)
	}
	if m.Timestamp.Year() != 2024 || m.Timestamp.Month() != 1 || m.Timestamp.Day() != 15 ||
		m.Timestamp.Hour() != 10 || m.Timestamp.Minute() != 30 {
		t.Errorf("timestamp %v", m.Timestamp)
	}
	if _, off := m.Timestamp.Zone(); off != 2*3600 {
		t.Errorf("tz offset %d", off)
	}
	// Hex entry point.
	if m2, err := DecodeSMSDeliverHex(strings.ToUpper(hex.EncodeToString(pdu))); err != nil || m2.Text != "hellohello" {
		t.Errorf("hex deliver %+v %v", m2, err)
	}
	// Wrong MTI / truncated / bad DCS are errors.
	submit, _, _ := EncodeSMSSubmit(&SMSSubmit{Destination: "+1234", Text: "hi"})
	if _, err := DecodeSMSDeliver(submit); err == nil {
		t.Error("submit PDU decoded as deliver")
	}
	if _, err := DecodeSMSDeliver(pdu[:10]); err == nil {
		t.Error("truncated deliver decoded")
	}
	bad := append([]byte(nil), pdu...)
	bad[11] = 0x04 // DCS 8-bit data: unsupported
	if _, err := DecodeSMSDeliver(bad); err == nil {
		t.Error("8-bit DCS decoded")
	}
}

func TestSMSDeliverUCS2AndAlphanumericSender(t *testing.T) {
	// Alphanumeric originator "Sutra" (TON=5 => 0xD0), UCS2 text "हि".
	packed, _, err := EncodeGSM7("Sutra")
	if err != nil {
		t.Fatal(err)
	}
	pdu := []byte{0x00, 0x00, 0x09, 0xd0}
	pdu = append(pdu, packed...)
	pdu = append(pdu, 0x00, 0x08)                               // PID, DCS=UCS2
	pdu = append(pdu, 0x42, 0x10, 0x51, 0x01, 0x03, 0x00, 0x00) // SCTS UTC
	pdu = append(pdu, 0x04, 0x09, 0x39, 0x09, 0x3f)             // UDL + ह ि
	m, err := DecodeSMSDeliver(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if m.Originator != "Sutra" || m.Text != "हि" {
		t.Errorf("deliver %+v", m)
	}
}

func TestURCRouterLongestPrefix(t *testing.T) {
	r := NewURCRouter()
	var got []string
	r.Register("+CM", func(l string) { got = append(got, "generic:"+l) })
	r.Register("+CMTI:", func(l string) { got = append(got, "cmti:"+l) })
	r.Register("RING", func(l string) { got = append(got, "ring") })
	if !r.Dispatch("+CMTI: \"SM\",3") || !r.Dispatch("+CMGS: 12") || !r.Dispatch("RING") {
		t.Fatal("dispatch missed")
	}
	if r.Dispatch("+CREG: 1") {
		t.Error("unregistered prefix dispatched")
	}
	want := []string{`cmti:+CMTI: "SM",3`, "generic:+CMGS: 12", "ring"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %v want %v", got, want)
	}
	r.Unregister("+CMTI:")
	if !r.Dispatch("+CMTI: \"SM\",4") || got[len(got)-1] != `generic:+CMTI: "SM",4` {
		t.Errorf("after unregister %v", got)
	}
	// Concurrent register/dispatch (race detector).
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				r.Register("+X:", func(string) {})
				r.Dispatch("+X: 1")
				r.Prefixes()
			}
		}()
	}
	wg.Wait()
}

func TestClientURCRouting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		conn.Read(buf) // AT+CSQ
		// URCs interleaved with the command response, then idle URCs
		// followed by an unrouted line for ReadEvent to return.
		conn.Write([]byte("+CREG: 1\r\n+CMTI: \"SM\",1\r\n+CSQ: 17,0\r\nOK\r\n"))
		conn.Write([]byte("+CREG: 2\r\n+WIND: 4\r\n"))
		time.Sleep(100 * time.Millisecond)
	}()
	c := dialClient(t, ln)
	var creg, cmti []string
	c.RegisterURC("+CREG:", func(l string) { creg = append(creg, l) })
	c.RegisterURC("+CMTI:", func(l string) { cmti = append(cmti, l) })

	resp, err := c.SendCommand("AT+CSQ")
	if err != nil || !resp.OK || resp.Info("+CSQ:") != "+CSQ: 17,0" || len(resp.Lines) != 1 {
		t.Fatalf("resp %+v %v", resp, err)
	}
	if len(creg) != 1 || len(cmti) != 1 {
		t.Fatalf("routed creg=%v cmti=%v", creg, cmti)
	}
	// Idle: +CREG: 2 is dispatched to its handler; ReadEvent returns
	// the unrouted +WIND line.
	ev, err := c.ReadEvent()
	if err != nil || ev != "+WIND: 4" {
		t.Fatalf("ReadEvent %q %v", ev, err)
	}
	if len(creg) != 2 || creg[1] != "+CREG: 2" {
		t.Errorf("creg %v", creg)
	}
	c.UnregisterURC("+CREG:")
}
