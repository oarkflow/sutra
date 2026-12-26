package nmea

// VTG / GSA / GSV / GLL sentence extraction, following the same
// conventions as GGA/RMC in nmea.go: empty numeric fields decode as
// zero (no fix), coordinates as signed decimal degrees.

import (
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// VTG is course/speed over ground.
type VTG struct {
	CourseTrueDeg float64
	CourseMagDeg  float64
	SpeedKnots    float64
	SpeedKmh      float64
	Mode          string // optional FAA mode indicator
}

// ParseVTG extracts VTG fields: course,T,course,M,knots,N,kmh,K[,mode].
func ParseVTG(s *Sentence) (*VTG, error) {
	if s == nil || s.Type != "VTG" {
		return nil, fmt.Errorf("%w: not a VTG sentence", kernel.ErrMalformed)
	}
	v := &VTG{Mode: field(s.Fields, 8)}
	var err error
	if v.CourseTrueDeg, err = parseFloat(field(s.Fields, 0)); err != nil {
		return nil, err
	}
	if v.CourseMagDeg, err = parseFloat(field(s.Fields, 2)); err != nil {
		return nil, err
	}
	if v.SpeedKnots, err = parseFloat(field(s.Fields, 4)); err != nil {
		return nil, err
	}
	if v.SpeedKmh, err = parseFloat(field(s.Fields, 6)); err != nil {
		return nil, err
	}
	return v, nil
}

// GSA is GNSS DOP and active satellites.
type GSA struct {
	Mode      string // "A" automatic, "M" manual
	FixType   int    // 1 = no fix, 2 = 2D, 3 = 3D
	Satellite []int  // PRNs used in solution (up to 12, empties dropped)
	PDOP      float64
	HDOP      float64
	VDOP      float64
	SystemID  string // optional NMEA 4.1 GNSS system id, may be empty
}

// ParseGSA extracts GSA fields: mode,fix,12xPRN,PDOP,HDOP,VDOP[,system].
func ParseGSA(s *Sentence) (*GSA, error) {
	if s == nil || s.Type != "GSA" {
		return nil, fmt.Errorf("%w: not a GSA sentence", kernel.ErrMalformed)
	}
	g := &GSA{Mode: field(s.Fields, 0), SystemID: field(s.Fields, 17)}
	var err error
	if g.FixType, err = parseInt(field(s.Fields, 1)); err != nil {
		return nil, err
	}
	for i := 0; i < 12; i++ {
		raw := field(s.Fields, 2+i)
		if raw == "" {
			continue
		}
		prn, err := parseInt(raw)
		if err != nil {
			return nil, err
		}
		g.Satellite = append(g.Satellite, prn)
	}
	if g.PDOP, err = parseFloat(field(s.Fields, 14)); err != nil {
		return nil, err
	}
	if g.HDOP, err = parseFloat(field(s.Fields, 15)); err != nil {
		return nil, err
	}
	if g.VDOP, err = parseFloat(field(s.Fields, 16)); err != nil {
		return nil, err
	}
	return g, nil
}

// GSVSatellite is one satellite in view.
type GSVSatellite struct {
	PRN          int
	ElevationDeg int
	AzimuthDeg   int
	SNR          int // dB-Hz; 0 when not tracked/empty
}

// GSV is satellites in view (one message of a multi-message set).
type GSV struct {
	TotalMessages int
	MessageNumber int
	InView        int
	Satellites    []GSVSatellite
	SignalID      string // optional NMEA 4.1 trailing signal id
}

// ParseGSV extracts GSV fields: total,number,inview, then repeating
// PRN,elevation,azimuth,SNR groups (up to 4), optional signal id.
func ParseGSV(s *Sentence) (*GSV, error) {
	if s == nil || s.Type != "GSV" {
		return nil, fmt.Errorf("%w: not a GSV sentence", kernel.ErrMalformed)
	}
	g := &GSV{}
	var err error
	if g.TotalMessages, err = parseInt(field(s.Fields, 0)); err != nil {
		return nil, err
	}
	if g.MessageNumber, err = parseInt(field(s.Fields, 1)); err != nil {
		return nil, err
	}
	if g.InView, err = parseInt(field(s.Fields, 2)); err != nil {
		return nil, err
	}
	rest := []string{}
	if len(s.Fields) > 3 {
		rest = s.Fields[3:]
	}
	// A trailing field that does not complete a group of 4 is the
	// NMEA 4.1 signal ID.
	if len(rest)%4 == 1 && len(rest) > 0 {
		g.SignalID = rest[len(rest)-1]
		rest = rest[:len(rest)-1]
	}
	if len(rest)%4 != 0 {
		return nil, fmt.Errorf("%w: GSV satellite fields %d not a multiple of 4", kernel.ErrMalformed, len(rest))
	}
	for i := 0; i < len(rest); i += 4 {
		if rest[i] == "" && rest[i+1] == "" && rest[i+2] == "" && rest[i+3] == "" {
			continue // empty slot
		}
		var sat GSVSatellite
		if sat.PRN, err = parseInt(rest[i]); err != nil {
			return nil, err
		}
		if sat.ElevationDeg, err = parseInt(rest[i+1]); err != nil {
			return nil, err
		}
		if sat.AzimuthDeg, err = parseInt(rest[i+2]); err != nil {
			return nil, err
		}
		if sat.SNR, err = parseInt(rest[i+3]); err != nil {
			return nil, err
		}
		g.Satellites = append(g.Satellites, sat)
	}
	return g, nil
}

// GLL is geographic position with time and status.
type GLL struct {
	Latitude  float64
	Longitude float64
	TimeUTC   string // hhmmss.ss as sent
	Status    string // "A" valid, "V" invalid
	Mode      string // optional FAA mode indicator
}

// ParseGLL extracts GLL fields: lat,N/S,lon,E/W,time,status[,mode].
func ParseGLL(s *Sentence) (*GLL, error) {
	if s == nil || s.Type != "GLL" {
		return nil, fmt.Errorf("%w: not a GLL sentence", kernel.ErrMalformed)
	}
	g := &GLL{
		TimeUTC: field(s.Fields, 4),
		Status:  field(s.Fields, 5),
		Mode:    field(s.Fields, 6),
	}
	var err error
	if g.Latitude, err = parseCoord(field(s.Fields, 0), field(s.Fields, 1)); err != nil {
		return nil, err
	}
	if g.Longitude, err = parseCoord(field(s.Fields, 2), field(s.Fields, 3)); err != nil {
		return nil, err
	}
	return g, nil
}
