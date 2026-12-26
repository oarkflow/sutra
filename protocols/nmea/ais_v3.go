package nmea

// AIS message types 5 (static and voyage related data, 424 bits,
// normally two AIVDM fragments), 18 (Class B position report,
// 168 bits) and 24 (static data report, parts A/B) — v0.3.0 subset,
// ITU-R M.1371 layouts. Decode only; 6-bit text fields are trimmed
// of '@'/space padding. Sentinel "not available" values are
// reported via the *Available flags where the layout has them.

import (
	"fmt"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// aisText decodes n 6-bit characters (AIS text encoding: 0='@'
// padding, 1-26 A-Z, 32 space, 48-57 digits, punctuation between).
func (r *aisBitReader) text(chars int) (string, error) {
	var sb strings.Builder
	for i := 0; i < chars; i++ {
		v, err := r.uint(6)
		if err != nil {
			return "", err
		}
		switch {
		case v == 0:
			sb.WriteByte('@')
		case v < 32:
			sb.WriteByte(byte(v) + 64) // 1-26 A-Z, 27-31 [\]^_
		default:
			sb.WriteByte(byte(v)) // 32 space ... 63 '?'
		}
	}
	return strings.TrimRight(sb.String(), "@ "), nil
}

// AISStaticVoyage is a decoded type 5 message.
type AISStaticVoyage struct {
	MessageType int // 5
	Repeat      int
	MMSI        uint32
	AISVersion  int    // 0 = M.1371-1, etc.
	IMONumber   uint32 // 0 = not available
	CallSign    string // 7 chars
	ShipName    string // 20 chars
	ShipType    int    // e.g. 70-79 cargo, 80-89 tanker
	// Dimensions in metres from the reference point; 0 = not available.
	DimBow, DimStern      int // 9 bits each
	DimPort, DimStarboard int // 6 bits each
	EPFDType              int // position-fixing device: 1=GPS, etc.
	// ETA (UTC); zero fields are "not available" sentinels.
	ETAMonth, ETADay, ETAHour, ETAMinute int
	DraughtMetres                        float64 // 0.1 m units; 0 = not available
	Destination                          string  // 20 chars
	DTEAvailable                         bool    // data terminal equipment ready
}

// DecodeAISStaticVoyage decodes a complete (reassembled) type 5 payload.
func DecodeAISStaticVoyage(payload string, fillBits int) (*AISStaticVoyage, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 424 {
		return nil, fmt.Errorf("%w: AIS type 5 is %d bits, want 424", kernel.ErrMalformed, len(r.bits))
	}
	m := &AISStaticVoyage{}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	m.MessageType = int(u(6))
	if m.MessageType != 5 {
		return nil, fmt.Errorf("%w: AIS message type %d is not static/voyage (5)", kernel.ErrMalformed, m.MessageType)
	}
	m.Repeat = int(u(2))
	m.MMSI = u(30)
	m.AISVersion = int(u(2))
	m.IMONumber = u(30)
	if m.CallSign, err = r.text(7); err != nil {
		return nil, err
	}
	if m.ShipName, err = r.text(20); err != nil {
		return nil, err
	}
	m.ShipType = int(u(8))
	m.DimBow, m.DimStern = int(u(9)), int(u(9))
	m.DimPort, m.DimStarboard = int(u(6)), int(u(6))
	m.EPFDType = int(u(4))
	m.ETAMonth, m.ETADay = int(u(4)), int(u(5))
	m.ETAHour, m.ETAMinute = int(u(5)), int(u(6))
	m.DraughtMetres = float64(u(8)) / 10
	if m.Destination, err = r.text(20); err != nil {
		return nil, err
	}
	m.DTEAvailable = u(1) == 0 // 0 = DTE available, 1 = not
	_ = u(1)                   // spare
	return m, nil
}

// AISClassBPosition is a decoded type 18 message.
type AISClassBPosition struct {
	MessageType         int // 18
	Repeat              int
	MMSI                uint32
	SpeedOverGroundKn   float64
	SOGAvailable        bool
	PositionAccuracy    bool
	Longitude           float64
	Latitude            float64
	PositionAvailable   bool
	CourseOverGroundDeg float64
	COGAvailable        bool
	HeadingDeg          int // 511 = not available
	TimestampSecond     int // 60+ = not available/special
	// Class B capability flags.
	UnitFlagCS    bool // true = CS unit, false = SOTDMA
	DisplayFlag   bool
	DSCFlag       bool
	BandFlag      bool
	Message22Flag bool
	AssignedMode  bool
	RAIM          bool
	RadioStatus   uint32 // 20 bits, opaque
}

// DecodeAISClassBPosition decodes a type 18 payload.
func DecodeAISClassBPosition(payload string, fillBits int) (*AISClassBPosition, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 168 {
		return nil, fmt.Errorf("%w: AIS type 18 is %d bits, want 168", kernel.ErrMalformed, len(r.bits))
	}
	m := &AISClassBPosition{}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	m.MessageType = int(u(6))
	if m.MessageType != 18 {
		return nil, fmt.Errorf("%w: AIS message type %d is not Class B position (18)", kernel.ErrMalformed, m.MessageType)
	}
	m.Repeat = int(u(2))
	m.MMSI = u(30)
	_ = u(8) // reserved
	sogRaw := u(10)
	m.SOGAvailable = sogRaw != 1023
	m.SpeedOverGroundKn = float64(sogRaw) / 10
	m.PositionAccuracy = u(1) != 0
	lonRaw, _ := r.int(28)
	latRaw, _ := r.int(27)
	m.Longitude = float64(lonRaw) / 600000
	m.Latitude = float64(latRaw) / 600000
	m.PositionAvailable = lonRaw != 181*600000 && latRaw != 91*600000
	cogRaw := u(12)
	m.COGAvailable = cogRaw != 3600
	m.CourseOverGroundDeg = float64(cogRaw) / 10
	m.HeadingDeg = int(u(9))
	m.TimestampSecond = int(u(6))
	_ = u(2) // reserved
	m.UnitFlagCS = u(1) != 0
	m.DisplayFlag = u(1) != 0
	m.DSCFlag = u(1) != 0
	m.BandFlag = u(1) != 0
	m.Message22Flag = u(1) != 0
	m.AssignedMode = u(1) != 0
	m.RAIM = u(1) != 0
	m.RadioStatus = u(20)
	return m, nil
}

// AISStaticData is a decoded type 24 message. Part A (PartNumber 0)
// carries ShipName; part B (1) carries type/vendor/call sign/
// dimensions (or MotherShipMMSI for auxiliary craft, MMSI 98xxxxxx).
type AISStaticData struct {
	MessageType           int // 24
	Repeat                int
	MMSI                  uint32
	PartNumber            int    // 0 = A, 1 = B
	ShipName              string // part A, 20 chars
	ShipType              int    // part B
	VendorID              string // part B, 7 chars
	CallSign              string // part B, 7 chars
	DimBow, DimStern      int    // part B, metres
	DimPort, DimStarboard int
	MotherShipMMSI        uint32 // part B auxiliary craft only
}

// DecodeAISStaticData decodes a type 24 payload (either part).
func DecodeAISStaticData(payload string, fillBits int) (*AISStaticData, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 160 {
		return nil, fmt.Errorf("%w: AIS type 24 is %d bits, want >= 160", kernel.ErrMalformed, len(r.bits))
	}
	m := &AISStaticData{}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	m.MessageType = int(u(6))
	if m.MessageType != 24 {
		return nil, fmt.Errorf("%w: AIS message type %d is not static data (24)", kernel.ErrMalformed, m.MessageType)
	}
	m.Repeat = int(u(2))
	m.MMSI = u(30)
	m.PartNumber = int(u(2))
	switch m.PartNumber {
	case 0: // part A: 160 bits
		if m.ShipName, err = r.text(20); err != nil {
			return nil, err
		}
	case 1: // part B: 168 bits
		if len(r.bits) < 168 {
			return nil, fmt.Errorf("%w: AIS type 24B is %d bits, want 168", kernel.ErrMalformed, len(r.bits))
		}
		m.ShipType = int(u(8))
		if m.VendorID, err = r.text(7); err != nil {
			return nil, err
		}
		if m.CallSign, err = r.text(7); err != nil {
			return nil, err
		}
		if m.MMSI >= 980000000 && m.MMSI < 990000000 {
			m.MotherShipMMSI = u(30)
		} else {
			m.DimBow, m.DimStern = int(u(9)), int(u(9))
			m.DimPort, m.DimStarboard = int(u(6)), int(u(6))
		}
		_ = u(6) // spare
	default:
		return nil, fmt.Errorf("%w: AIS type 24 part number %d", kernel.ErrMalformed, m.PartNumber)
	}
	return m, nil
}

// BuildAIVDMSentence builds a single-fragment !AIVDM sentence with
// checksum for a payload (test/vector helper; multi-fragment
// splitting for type 5 is the caller's job).
func BuildAIVDMSentence(payload string, fillBits int, channel string) string {
	body := fmt.Sprintf("AIVDM,1,1,,%s,%s,%d", channel, payload, fillBits)
	return fmt.Sprintf("!%s*%02X\r\n", body, Checksum(body))
}
