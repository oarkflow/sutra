package ntp

import (
	"testing"
	"time"
)

func TestCodec(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 500_000_000, time.UTC)
	p := &Packet{LeapIndicator: 0, Version: 4, Mode: 3, Stratum: 0, Poll: 6, Precision: -20,
		TransmitTime: TimeToNTP(now)}
	enc, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != 48 || enc[0] != 0x23 { // LI0 VN4 mode3
		t.Errorf("header % x len %d", enc[:4], len(enc))
	}
	dec, err := Decode(enc)
	if err != nil || *dec != *p {
		t.Errorf("round-trip %+v %v", dec, err)
	}
	if got := NTPToTime(TimeToNTP(now)); got.Sub(now) > time.Millisecond || now.Sub(got) > time.Millisecond {
		t.Errorf("time conversion %v vs %v", got, now)
	}
	for _, b := range [][]byte{{}, make([]byte, 47), make([]byte, 49)} {
		if _, err := Decode(b); err == nil {
			t.Errorf("len %d should error", len(b))
		}
	}
	if _, err := Encode(&Packet{Mode: 9}); err == nil {
		t.Error("mode 9 should error")
	}
}

// NOTE: UDP loopback replies are blocked in the build sandbox (EPERM on
// unconnected sendto). Wire bytes are driven through processDatagram here;
// ServeUDP loopback needs verification on unrestricted hardware.
func TestServeUDP(t *testing.T) {
	conn, err := ServeUDP("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	tx := TimeToNTP(time.Now())
	req, _ := Encode(&Packet{Version: 4, Mode: 3, Poll: 6, TransmitTime: tx})
	resp, err := Decode(processDatagram(req, "127.0.0.1:12345", nil))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Mode != 4 || resp.Stratum != 2 || resp.Version != 4 {
		t.Errorf("reply mode/stratum/vn = %d/%d/%d", resp.Mode, resp.Stratum, resp.Version)
	}
	if resp.OriginateTime != tx {
		t.Errorf("originate not echoed: %x vs %x", resp.OriginateTime, tx)
	}
	if resp.TransmitTime == 0 || resp.ReceiveTime == 0 {
		t.Error("server timestamps zero")
	}
	if processDatagram([]byte{1, 2, 3}, "x", nil) != nil {
		t.Error("malformed datagram should be dropped")
	}
}
