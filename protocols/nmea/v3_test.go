package nmea

import (
	"strings"
	"testing"
)

// aisBitWriter builds armoured AIS payloads for test vectors.
type aisBitWriter struct{ bits []byte }

func (w *aisBitWriter) uint(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.bits = append(w.bits, byte(v>>i)&1)
	}
}
func (w *aisBitWriter) int(v int32, n int) {
	w.uint(uint32(v)&((1<<n)-1), n)
}
func (w *aisBitWriter) text(s string, chars int) {
	for i := 0; i < chars; i++ {
		var v byte
		if i < len(s) {
			c := s[i]
			switch {
			case c >= 'A' && c <= '_':
				v = c - 64
			default:
				v = c // space, digits, punctuation map to themselves
			}
		}
		w.uint(uint32(v), 6)
	}
}

// armour returns the 6-bit armoured payload and fill-bit count.
func (w *aisBitWriter) armour() (string, int) {
	bits := append([]byte(nil), w.bits...)
	fill := (6 - len(bits)%6) % 6
	for i := 0; i < fill; i++ {
		bits = append(bits, 0)
	}
	var sb strings.Builder
	for i := 0; i < len(bits); i += 6 {
		var v int
		for j := 0; j < 6; j++ {
			v = v<<1 | int(bits[i+j])
		}
		c := v + 48
		if c > 87 {
			c += 8
		}
		sb.WriteByte(byte(c))
	}
	return sb.String(), fill
}

func TestAISStaticVoyageType5(t *testing.T) {
	w := &aisBitWriter{}
	w.uint(5, 6)
	w.uint(0, 2)
	w.uint(123456789, 30) // MMSI
	w.uint(1, 2)          // AIS version
	w.uint(9074729, 30)   // IMO
	w.text("WDA1234", 7)
	w.text("EVER GIVEN", 20)
	w.uint(70, 8) // cargo
	w.uint(200, 9)
	w.uint(200, 9)
	w.uint(30, 6)
	w.uint(29, 6)
	w.uint(1, 4) // GPS
	w.uint(12, 4)
	w.uint(25, 5)
	w.uint(14, 5)
	w.uint(30, 6)
	w.uint(152, 8) // 15.2 m draught
	w.text("ROTTERDAM", 20)
	w.uint(0, 1) // DTE available
	w.uint(0, 1) // spare
	if len(w.bits) != 424 {
		t.Fatalf("type5 bits = %d", len(w.bits))
	}
	payload, fill := w.armour()
	// Verify through a checksummed sentence + assembler-free parse.
	sentence := BuildAIVDMSentence(payload, fill, "B")
	parsed, err := Parse(sentence)
	if err != nil {
		t.Fatalf("sentence checksum/parse: %v (%q)", err, sentence)
	}
	frag, err := ParseAISFragment(parsed)
	if err != nil || frag.Payload != payload || frag.FillBits != fill {
		t.Fatalf("fragment = %+v %v", frag, err)
	}
	m, err := DecodeAISStaticVoyage(payload, fill)
	if err != nil {
		t.Fatal(err)
	}
	if m.MMSI != 123456789 || m.IMONumber != 9074729 || m.CallSign != "WDA1234" ||
		m.ShipName != "EVER GIVEN" || m.ShipType != 70 ||
		m.DimBow != 200 || m.DimStarboard != 29 || m.EPFDType != 1 ||
		m.ETAMonth != 12 || m.ETADay != 25 || m.ETAHour != 14 || m.ETAMinute != 30 ||
		m.DraughtMetres != 15.2 || m.Destination != "ROTTERDAM" || !m.DTEAvailable {
		t.Fatalf("type5 = %+v", m)
	}
	if _, err := DecodeAISStaticVoyage(payload[:10], 0); err == nil {
		t.Fatal("truncated type5 accepted")
	}
}

func TestAISClassBType18(t *testing.T) {
	w := &aisBitWriter{}
	w.uint(18, 6)
	w.uint(0, 2)
	w.uint(987654321, 30)
	w.uint(0, 8)                  // reserved
	w.uint(123, 10)               // 12.3 kn
	w.uint(1, 1)                  // accuracy
	w.int(int32(-0.5*600000), 28) // lon -0.5
	w.int(int32(51.5*600000), 27) // lat 51.5
	w.uint(900, 12)               // COG 90.0
	w.uint(91, 9)                 // heading
	w.uint(42, 6)                 // timestamp
	w.uint(0, 2)
	w.uint(1, 1) // CS unit
	w.uint(0, 1)
	w.uint(1, 1) // DSC
	w.uint(0, 1)
	w.uint(0, 1)
	w.uint(0, 1) // autonomous
	w.uint(1, 1) // RAIM
	w.uint(0x12345, 20)
	if len(w.bits) != 168 {
		t.Fatalf("type18 bits = %d", len(w.bits))
	}
	payload, fill := w.armour()
	sentence := BuildAIVDMSentence(payload, fill, "A")
	if _, err := Parse(sentence); err != nil {
		t.Fatalf("checksum: %v", err)
	}
	m, err := DecodeAISClassBPosition(payload, fill)
	if err != nil {
		t.Fatal(err)
	}
	if m.MMSI != 987654321 || m.SpeedOverGroundKn != 12.3 || !m.SOGAvailable ||
		m.Longitude != -0.5 || m.Latitude != 51.5 || !m.PositionAvailable ||
		m.CourseOverGroundDeg != 90.0 || m.HeadingDeg != 91 ||
		m.TimestampSecond != 42 || !m.UnitFlagCS || !m.DSCFlag || !m.RAIM ||
		m.RadioStatus != 0x12345 {
		t.Fatalf("type18 = %+v", m)
	}
	// Wrong-type dispatch is rejected.
	if _, err := DecodeAISStaticVoyage(payload, fill); err == nil {
		t.Fatal("type18 decoded as type5")
	}
}

func TestAISStaticDataType24(t *testing.T) {
	// Part A: name only, 160 bits.
	w := &aisBitWriter{}
	w.uint(24, 6)
	w.uint(0, 2)
	w.uint(555000111, 30)
	w.uint(0, 2) // part A
	w.text("LITTLE BOAT", 20)
	if len(w.bits) != 160 {
		t.Fatalf("24A bits = %d", len(w.bits))
	}
	payload, fill := w.armour()
	if _, err := Parse(BuildAIVDMSentence(payload, fill, "B")); err != nil {
		t.Fatal(err)
	}
	a, err := DecodeAISStaticData(payload, fill)
	if err != nil || a.PartNumber != 0 || a.ShipName != "LITTLE BOAT" || a.MMSI != 555000111 {
		t.Fatalf("24A = %+v %v", a, err)
	}
	// Part B: type/vendor/callsign/dimensions, 168 bits.
	w = &aisBitWriter{}
	w.uint(24, 6)
	w.uint(0, 2)
	w.uint(555000111, 30)
	w.uint(1, 2)  // part B
	w.uint(36, 8) // sailing
	w.text("ABC1234", 7)
	w.text("CALL123", 7)
	w.uint(6, 9)
	w.uint(4, 9)
	w.uint(2, 6)
	w.uint(2, 6)
	w.uint(0, 6) // spare
	if len(w.bits) != 168 {
		t.Fatalf("24B bits = %d", len(w.bits))
	}
	payload, fill = w.armour()
	b, err := DecodeAISStaticData(payload, fill)
	if err != nil || b.PartNumber != 1 || b.ShipType != 36 ||
		b.VendorID != "ABC1234" || b.CallSign != "CALL123" ||
		b.DimBow != 6 || b.DimStern != 4 || b.DimPort != 2 {
		t.Fatalf("24B = %+v %v", b, err)
	}
	// Auxiliary craft part B carries mothership MMSI instead.
	w = &aisBitWriter{}
	w.uint(24, 6)
	w.uint(0, 2)
	w.uint(981234567, 30)
	w.uint(1, 2)
	w.uint(0, 8)
	w.text("", 7)
	w.text("", 7)
	w.uint(123456789, 30) // mothership
	w.uint(0, 6)
	payload, fill = w.armour()
	aux, err := DecodeAISStaticData(payload, fill)
	if err != nil || aux.MotherShipMMSI != 123456789 {
		t.Fatalf("24B aux = %+v %v", aux, err)
	}
	// Bad part number rejected.
	w = &aisBitWriter{}
	w.uint(24, 6)
	w.uint(0, 2)
	w.uint(555000111, 30)
	w.uint(2, 2)
	w.text("X", 20)
	payload, fill = w.armour()
	if _, err := DecodeAISStaticData(payload, fill); err == nil {
		t.Fatal("part number 2 accepted")
	}
}
