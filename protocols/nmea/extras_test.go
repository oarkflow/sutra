package nmea

import (
	"math"
	"strings"
	"testing"
)

// Classic example sentences with their published checksums.
const (
	vtgLine = "$GPVTG,054.7,T,034.4,M,005.5,N,010.2,K*48"
	gsaLine = "$GPGSA,A,3,,,,,,16,18,,22,24,,,3.6,2.1,2.2*3C"
	gsvLine = "$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75"
	gllLine = "$GPGLL,4916.45,N,12311.12,W,225444,A,*1D"
	// gpsd AIS example: type 1, MMSI 477553000.
	aivdmLine = "!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C"
)

func TestParseVTG_GSA_GSV_GLL(t *testing.T) {
	s, err := Parse(vtgLine)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseVTG(s)
	if err != nil || v.CourseTrueDeg != 54.7 || v.CourseMagDeg != 34.4 ||
		v.SpeedKnots != 5.5 || v.SpeedKmh != 10.2 {
		t.Fatalf("vtg = %+v, %v", v, err)
	}

	s, _ = Parse(gsaLine)
	g, err := ParseGSA(s)
	if err != nil || g.Mode != "A" || g.FixType != 3 || g.PDOP != 3.6 ||
		g.HDOP != 2.1 || g.VDOP != 2.2 || len(g.Satellite) != 4 || g.Satellite[0] != 16 {
		t.Fatalf("gsa = %+v, %v", g, err)
	}

	s, _ = Parse(gsvLine)
	gsv, err := ParseGSV(s)
	if err != nil || gsv.TotalMessages != 2 || gsv.MessageNumber != 1 ||
		gsv.InView != 8 || len(gsv.Satellites) != 4 {
		t.Fatalf("gsv = %+v, %v", gsv, err)
	}
	if sat := gsv.Satellites[0]; sat.PRN != 1 || sat.ElevationDeg != 40 ||
		sat.AzimuthDeg != 83 || sat.SNR != 46 {
		t.Fatalf("gsv sat0 = %+v", sat)
	}
	if sat := gsv.Satellites[3]; sat.PRN != 14 || sat.SNR != 45 {
		t.Fatalf("gsv sat3 = %+v", sat)
	}
	// NMEA 4.1 signal id trailing field.
	s, _ = Parse(strings.TrimRight(Format("GPGSV", "1", "1", "01", "05", "30", "120", "40", "1"), "\r\n"))
	gsv, err = ParseGSV(s)
	if err != nil || gsv.SignalID != "1" || len(gsv.Satellites) != 1 {
		t.Fatalf("gsv signal id = %+v, %v", gsv, err)
	}

	s, _ = Parse(gllLine)
	gll, err := ParseGLL(s)
	if err != nil || gll.Status != "A" || gll.TimeUTC != "225444" {
		t.Fatalf("gll = %+v, %v", gll, err)
	}
	if math.Abs(gll.Latitude-49.274167) > 1e-4 || math.Abs(gll.Longitude+123.185333) > 1e-4 {
		t.Fatalf("gll coords = %f,%f", gll.Latitude, gll.Longitude)
	}
	// Type mismatches rejected.
	if _, err := ParseVTG(&Sentence{Type: "GGA"}); err == nil {
		t.Error("ParseVTG accepted GGA")
	}
	if _, err := ParseGSV(&Sentence{Type: "GSV", Fields: []string{"1", "1", "2", "01", "40"}}); err == nil {
		t.Error("ParseGSV accepted ragged satellite group")
	}
}

func TestAISPositionReport(t *testing.T) {
	s, err := Parse(aivdmLine)
	if err != nil {
		t.Fatal(err)
	}
	if s.Talker != "AI" || s.Type != "VDM" {
		t.Fatalf("address = %s/%s", s.Talker, s.Type)
	}
	rep, err := DecodeAIVDM(s)
	if err != nil {
		t.Fatal(err)
	}
	if rep.MessageType != 1 || rep.MMSI != 477553000 || rep.NavStatus != 5 {
		t.Fatalf("ais head = %+v", rep)
	}
	if math.Abs(rep.Latitude-47.582833) > 1e-5 || math.Abs(rep.Longitude+122.345833) > 1e-5 {
		t.Fatalf("ais coords = %f,%f", rep.Latitude, rep.Longitude)
	}
	if !rep.PositionAvailable || rep.SpeedOverGroundKn != 0 || rep.HeadingDeg != 181 ||
		rep.TimestampSecond != 15 || math.Abs(rep.CourseOverGroundDeg-51.0) > 1e-9 {
		t.Fatalf("ais fields = %+v", rep)
	}
	typ, mmsi, err := AISMessageType("177KQJ5000G?tO`K>RA1wUbN0TKH", 0)
	if err != nil || typ != 1 || mmsi != 477553000 {
		t.Fatalf("type/mmsi = %d/%d, %v", typ, mmsi, err)
	}
	// Invalid armoured characters (gap range X-_) and short payload.
	if _, err := DecodeAISPositionReport("177KQJ5000G?tO`K>RA1wUbN0TKX", 0); err == nil {
		t.Error("invalid AIS character X accepted")
	}
	if _, err := DecodeAISPositionReport("177KQJ5", 0); err == nil {
		t.Error("short AIS payload accepted")
	}
}

func TestAISAssembler(t *testing.T) {
	// Split the known payload into two fragments.
	payload := "177KQJ5000G?tO`K>RA1wUbN0TKH"
	half := len(payload) / 2
	mk := func(num int, part string, fill string) *Sentence {
		line := Format("AIVDM", "2", string(rune('0'+num)), "7", "B", part, fill)
		// Format emits $; AIS uses ! — Parse accepts both.
		s, err := Parse(strings.TrimRight(line, "\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	asm := NewAISAssembler()
	// Out of order: fragment 2 first.
	if _, _, complete, err := asm.Add(mk(2, payload[half:], "0")); err != nil || complete {
		t.Fatalf("frag2 = complete %v, %v", complete, err)
	}
	got, fill, complete, err := asm.Add(mk(1, payload[:half], "0"))
	if err != nil || !complete || got != payload || fill != 0 {
		t.Fatalf("assembled = %q fill %d complete %v, %v", got, fill, complete, err)
	}
	rep, err := DecodeAISPositionReport(got, fill)
	if err != nil || rep.MMSI != 477553000 {
		t.Fatalf("assembled report = %+v, %v", rep, err)
	}
	// Single fragment passes straight through; multi-fragment via
	// DecodeAIVDM is an error directing to the assembler.
	s, _ := Parse(aivdmLine)
	if got, _, complete, err := asm.Add(s); err != nil || !complete || got != payload {
		t.Fatalf("single = %q %v %v", got, complete, err)
	}
	if _, err := DecodeAIVDM(mk(1, payload[:half], "0")); err == nil {
		t.Error("DecodeAIVDM accepted one fragment of two")
	}
}
