package nmea

import (
	"math"
	"testing"
	"time"
)

func gsvSentence(t *testing.T, fields ...string) *Sentence {
	t.Helper()
	s, err := Parse(Format("GPGSV", fields...))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGSVAssembler(t *testing.T) {
	a := NewGSVAssembler()
	// 6 satellites in view over 2 messages, delivered out of order.
	m2 := gsvSentence(t, "2", "2", "6", "14", "20", "100", "35", "15", "10", "200", "")
	m1 := gsvSentence(t, "2", "1", "6",
		"3", "40", "83", "46", "4", "17", "308", "41",
		"6", "25", "123", "42", "8", "60", "45", "48")
	if set, done, err := a.Add(m2); err != nil || done || set != nil {
		t.Fatalf("first add set=%v done=%v err=%v", set, done, err)
	}
	set, done, err := a.Add(m1)
	if err != nil || !done || set == nil {
		t.Fatalf("second add done=%v err=%v", done, err)
	}
	if set.Talker != "GP" || set.InView != 6 || len(set.Satellites) != 6 {
		t.Fatalf("set %+v", set)
	}
	// Message order preserved: PRN 3 first despite arriving second.
	if set.Satellites[0].PRN != 3 || set.Satellites[5].PRN != 15 {
		t.Fatalf("order %+v", set.Satellites)
	}
	sorted := set.SortedSatellites()
	if sorted[0].PRN != 8 || sorted[0].SNR != 48 {
		t.Fatalf("strongest %+v", sorted[0])
	}
	// Single-message set completes immediately.
	one := gsvSentence(t, "1", "1", "1", "3", "40", "83", "46")
	if set, done, err := a.Add(one); err != nil || !done || len(set.Satellites) != 1 {
		t.Fatalf("single done=%v err=%v set=%+v", done, err, set)
	}
	// Bad numbering rejected.
	bad := gsvSentence(t, "2", "3", "6", "3", "40", "83", "46")
	if _, _, err := a.Add(bad); err == nil {
		t.Fatal("message 3 of 2 accepted")
	}
	// A changed total restarts the set (new epoch).
	a.Add(gsvSentence(t, "3", "1", "9", "3", "40", "83", "46"))
	set, done, err = a.Add(gsvSentence(t, "1", "1", "2", "4", "17", "308", "41", "6", "25", "123", "42"))
	if err != nil || !done || len(set.Satellites) != 2 {
		t.Fatalf("epoch restart done=%v err=%v set=%+v", done, err, set)
	}
}

func TestAISBaseStationType4(t *testing.T) {
	w := &aisBitWriter{}
	w.uint(4, 6)
	w.uint(0, 2)
	w.uint(123456789, 30)
	w.uint(2026, 14)
	w.uint(12, 4)
	w.uint(26, 5)
	w.uint(8, 5)
	w.uint(47, 6)
	w.uint(30, 6)
	w.uint(1, 1) // accuracy
	w.int(int32(85.324*600000), 28)
	w.int(int32(27.717*600000), 27)
	w.uint(1, 4)  // EPFD GPS
	w.uint(0, 10) // spare
	w.uint(1, 1)  // RAIM
	w.uint(0, 19)
	payload, fill := w.armour()
	b, err := DecodeAISBaseStation(payload, fill)
	if err != nil {
		t.Fatal(err)
	}
	if b.MMSI != 123456789 || !b.PositionAvailable || !b.RAIM {
		t.Fatalf("base station %+v", b)
	}
	if math.Abs(b.Longitude-85.324) > 0.001 || math.Abs(b.Latitude-27.717) > 0.001 {
		t.Fatalf("position %f %f", b.Longitude, b.Latitude)
	}
	when, ok := b.Time()
	if !ok || !when.Equal(time.Date(2026, 12, 26, 8, 47, 30, 0, time.UTC)) {
		t.Fatalf("time %v ok=%v", when, ok)
	}
	// Wrong type rejected.
	if _, err := DecodeAISSARAircraft(payload, fill); err == nil {
		t.Fatal("type 4 decoded as type 9")
	}
}

func TestAISSARAircraftType9(t *testing.T) {
	w := &aisBitWriter{}
	w.uint(9, 6)
	w.uint(0, 2)
	w.uint(111222333, 30)
	w.uint(1200, 12) // altitude m
	w.uint(140, 10)  // SOG kn
	w.uint(0, 1)
	w.int(int32(-0.5*600000), 28)
	w.int(int32(51.5*600000), 27)
	w.uint(900, 12) // COG 90.0
	w.uint(15, 6)
	w.uint(1, 1) // barometric
	w.uint(0, 7)
	w.uint(0, 1) // DTE available
	w.uint(0, 3)
	w.uint(0, 1) // assigned
	w.uint(1, 1) // RAIM
	w.uint(0, 1) // comm state selector: SOTDMA
	w.uint(7, 19)
	payload, fill := w.armour()
	a, err := DecodeAISSARAircraft(payload, fill)
	if err != nil {
		t.Fatal(err)
	}
	if a.MMSI != 111222333 || a.AltitudeMetres != 1200 || !a.AltitudeAvailable ||
		a.SpeedOverGroundKn != 140 || a.CourseOverGroundDeg != 90 ||
		a.AltitudeSensor != 1 || !a.DTEAvailable || !a.RAIM {
		t.Fatalf("SAR %+v", a)
	}
	if math.Abs(a.Longitude+0.5) > 0.001 || math.Abs(a.Latitude-51.5) > 0.001 {
		t.Fatalf("position %f %f", a.Longitude, a.Latitude)
	}
}

func TestAISAidToNavigationType21(t *testing.T) {
	w := &aisBitWriter{}
	w.uint(21, 6)
	w.uint(0, 2)
	w.uint(998877665, 30)
	w.uint(5, 5) // light
	w.text("HARBOUR LIGHT", 20)
	w.uint(1, 1)
	w.int(int32(85.0*600000), 28)
	w.int(int32(27.0*600000), 27)
	w.uint(10, 9)
	w.uint(10, 9)
	w.uint(5, 6)
	w.uint(5, 6)
	w.uint(1, 4)
	w.uint(30, 6)
	w.uint(1, 1) // off position
	w.uint(0, 8)
	w.uint(0, 1) // RAIM
	w.uint(1, 1) // virtual
	w.uint(0, 1) // assigned
	w.uint(0, 1) // spare
	w.text("NORTH", 5)
	payload, fill := w.armour()
	a, err := DecodeAISAidToNavigation(payload, fill)
	if err != nil {
		t.Fatal(err)
	}
	if a.MMSI != 998877665 || a.AidType != 5 || a.Name != "HARBOUR LIGHTNORTH" ||
		!a.OffPosition || !a.VirtualAid || a.DimBow != 10 || a.DimPort != 5 {
		t.Fatalf("AtoN %+v", a)
	}
	if math.Abs(a.Longitude-85) > 0.001 || math.Abs(a.Latitude-27) > 0.001 {
		t.Fatalf("position %f %f", a.Longitude, a.Latitude)
	}
}
