package nmea

// GSV multi-message assembly and AIS message types 4 (base station
// report), 9 (SAR aircraft position report) and 21 (aid-to-
// navigation report), ITU-R M.1371 layouts. Decode only, like the
// rest of the AIS subset; sentinel "not available" values are
// reported via *Available flags where the layout has them.

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// --- GSV assembly ---

// GSVSet is one complete GSV message set: all satellites in view
// for one talker (and signal ID, NMEA 4.1).
type GSVSet struct {
	Talker     string
	SignalID   string
	InView     int
	Satellites []GSVSatellite // in message order
}

// GSVAssembler reassembles multi-message GSV sets keyed by
// talker+signal ID. Safe for concurrent use. A set whose total
// message count changes mid-assembly (new epoch) restarts.
type GSVAssembler struct {
	mu      sync.Mutex
	pending map[string]map[int]*GSV // key -> message number -> GSV
	totals  map[string]int
}

// NewGSVAssembler creates an empty assembler.
func NewGSVAssembler() *GSVAssembler {
	return &GSVAssembler{pending: map[string]map[int]*GSV{},
		totals: map[string]int{}}
}

// Reset drops all incomplete sets.
func (a *GSVAssembler) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = map[string]map[int]*GSV{}
	a.totals = map[string]int{}
}

// Add feeds one GSV sentence. It returns the complete set and true
// when every message of the set has arrived; otherwise nil, false.
// Duplicate message numbers overwrite (latest epoch wins).
func (a *GSVAssembler) Add(s *Sentence) (*GSVSet, bool, error) {
	g, err := ParseGSV(s)
	if err != nil {
		return nil, false, err
	}
	if g.TotalMessages < 1 || g.MessageNumber < 1 ||
		g.MessageNumber > g.TotalMessages {
		return nil, false, fmt.Errorf(
			"%w: GSV message %d of %d", kernel.ErrMalformed,
			g.MessageNumber, g.TotalMessages)
	}
	key := s.Talker + "|" + g.SignalID
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		a.pending = map[string]map[int]*GSV{}
		a.totals = map[string]int{}
	}
	if a.totals[key] != g.TotalMessages {
		a.pending[key] = map[int]*GSV{}
		a.totals[key] = g.TotalMessages
	}
	a.pending[key][g.MessageNumber] = g
	if len(a.pending[key]) < g.TotalMessages {
		return nil, false, nil
	}
	set := &GSVSet{Talker: s.Talker, SignalID: g.SignalID, InView: g.InView}
	for n := 1; n <= g.TotalMessages; n++ {
		part := a.pending[key][n]
		set.Satellites = append(set.Satellites, part.Satellites...)
		if part.InView > set.InView {
			set.InView = part.InView
		}
	}
	delete(a.pending, key)
	delete(a.totals, key)
	return set, true, nil
}

// SortedSatellites returns the set's satellites sorted by SNR
// descending (strongest first), ties by PRN.
func (s *GSVSet) SortedSatellites() []GSVSatellite {
	out := append([]GSVSatellite(nil), s.Satellites...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].SNR != out[j].SNR {
			return out[i].SNR > out[j].SNR
		}
		return out[i].PRN < out[j].PRN
	})
	return out
}

// --- AIS type 4: base station report (168 bits) ---

// AISBaseStation is a decoded type 4 message.
type AISBaseStation struct {
	MessageType       int // 4
	Repeat            int
	MMSI              uint32
	Year              int // 0 = not available
	Month             int // 0 = not available, 1-12
	Day               int // 0 = not available, 1-31
	Hour              int // 24 = not available
	Minute            int // 60 = not available
	Second            int // 60 = not available
	PositionAccuracy  bool
	Longitude         float64
	Latitude          float64
	PositionAvailable bool
	EPFDType          int
	RAIM              bool
	RadioStatus       uint32
}

// Time returns the report time in UTC; ok is false when any field
// is a not-available sentinel.
func (b *AISBaseStation) Time() (time.Time, bool) {
	if b.Year == 0 || b.Month == 0 || b.Day == 0 ||
		b.Hour >= 24 || b.Minute >= 60 || b.Second >= 60 {
		return time.Time{}, false
	}
	return time.Date(b.Year, time.Month(b.Month), b.Day,
		b.Hour, b.Minute, b.Second, 0, time.UTC), true
}

// DecodeAISBaseStation decodes a type 4 payload.
func DecodeAISBaseStation(payload string, fillBits int) (*AISBaseStation, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 168 {
		return nil, fmt.Errorf("%w: AIS base station report %d bits, want 168",
			kernel.ErrMalformed, len(r.bits))
	}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	b := &AISBaseStation{}
	b.MessageType = int(u(6))
	if b.MessageType != 4 {
		return nil, fmt.Errorf("%w: AIS message type %d is not a base station report",
			kernel.ErrMalformed, b.MessageType)
	}
	b.Repeat = int(u(2))
	b.MMSI = u(30)
	b.Year = int(u(14))
	b.Month = int(u(4))
	b.Day = int(u(5))
	b.Hour = int(u(5))
	b.Minute = int(u(6))
	b.Second = int(u(6))
	b.PositionAccuracy = u(1) != 0
	lonRaw, _ := r.int(28)
	latRaw, _ := r.int(27)
	b.Longitude = float64(lonRaw) / 600000
	b.Latitude = float64(latRaw) / 600000
	b.PositionAvailable = lonRaw != 181*600000 && latRaw != 91*600000
	b.EPFDType = int(u(4))
	_ = u(10) // spare
	b.RAIM = u(1) != 0
	b.RadioStatus = u(19)
	return b, nil
}

// --- AIS type 9: SAR aircraft position report (168 bits) ---

// AISSARAircraft is a decoded type 9 message.
type AISSARAircraft struct {
	MessageType         int // 9
	Repeat              int
	MMSI                uint32
	AltitudeMetres      int // 4095 = not available, 4094 = >= 4094
	AltitudeAvailable   bool
	SpeedOverGroundKn   int // 1023 = not available, 1022 = >= 1022
	SOGAvailable        bool
	PositionAccuracy    bool
	Longitude           float64
	Latitude            float64
	PositionAvailable   bool
	CourseOverGroundDeg float64
	COGAvailable        bool
	TimestampSecond     int
	AltitudeSensor      int // 0 = GNSS, 1 = barometric
	DTEAvailable        bool
	AssignedMode        bool
	RAIM                bool
	CommStateITDMA      bool // selector flag: false = SOTDMA state, true = ITDMA
	RadioStatus         uint32
}

// DecodeAISSARAircraft decodes a type 9 payload.
func DecodeAISSARAircraft(payload string, fillBits int) (*AISSARAircraft, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 168 {
		return nil, fmt.Errorf("%w: AIS SAR aircraft report %d bits, want 168",
			kernel.ErrMalformed, len(r.bits))
	}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	a := &AISSARAircraft{}
	a.MessageType = int(u(6))
	if a.MessageType != 9 {
		return nil, fmt.Errorf("%w: AIS message type %d is not a SAR aircraft report",
			kernel.ErrMalformed, a.MessageType)
	}
	a.Repeat = int(u(2))
	a.MMSI = u(30)
	alt := u(12)
	a.AltitudeMetres = int(alt)
	a.AltitudeAvailable = alt != 4095
	sog := u(10)
	a.SpeedOverGroundKn = int(sog)
	a.SOGAvailable = sog != 1023
	a.PositionAccuracy = u(1) != 0
	lonRaw, _ := r.int(28)
	latRaw, _ := r.int(27)
	a.Longitude = float64(lonRaw) / 600000
	a.Latitude = float64(latRaw) / 600000
	a.PositionAvailable = lonRaw != 181*600000 && latRaw != 91*600000
	cog := u(12)
	a.COGAvailable = cog != 3600
	a.CourseOverGroundDeg = float64(cog) / 10
	a.TimestampSecond = int(u(6))
	a.AltitudeSensor = int(u(1))
	_ = u(7)                   // spare
	a.DTEAvailable = u(1) == 0 // 0 = DTE available (inverted, as type 5)
	_ = u(3)                   // spare
	a.AssignedMode = u(1) != 0
	a.RAIM = u(1) != 0
	a.CommStateITDMA = u(1) != 0
	a.RadioStatus = u(19)
	return a, nil
}

// --- AIS type 21: aid-to-navigation report (272+ bits) ---

// AISAidToNavigation is a decoded type 21 message.
type AISAidToNavigation struct {
	MessageType       int // 21
	Repeat            int
	MMSI              uint32
	AidType           int    // 0 unspecified, 1 reference point, 5 light, ... (M.1371 table)
	Name              string // 20 chars + optional extension
	PositionAccuracy  bool
	Longitude         float64
	Latitude          float64
	PositionAvailable bool
	// Dimensions in metres from the reference point.
	DimBow, DimStern      int
	DimPort, DimStarboard int
	EPFDType              int
	TimestampSecond       int
	OffPosition           bool // floating aid off its charted position
	Regional              int
	RAIM                  bool
	VirtualAid            bool // virtual (no physical aid)
	AssignedMode          bool
}

// DecodeAISAidToNavigation decodes a type 21 payload, including the
// variable-length name extension when present.
func DecodeAISAidToNavigation(payload string, fillBits int) (*AISAidToNavigation, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 272 {
		return nil, fmt.Errorf("%w: AIS aid-to-navigation report %d bits, want >= 272",
			kernel.ErrMalformed, len(r.bits))
	}
	u := func(n int) uint32 { v, _ := r.uint(n); return v }
	a := &AISAidToNavigation{}
	a.MessageType = int(u(6))
	if a.MessageType != 21 {
		return nil, fmt.Errorf("%w: AIS message type %d is not an aid-to-navigation report",
			kernel.ErrMalformed, a.MessageType)
	}
	a.Repeat = int(u(2))
	a.MMSI = u(30)
	a.AidType = int(u(5))
	name, err := r.text(20)
	if err != nil {
		return nil, err
	}
	a.Name = name
	a.PositionAccuracy = u(1) != 0
	lonRaw, _ := r.int(28)
	latRaw, _ := r.int(27)
	a.Longitude = float64(lonRaw) / 600000
	a.Latitude = float64(latRaw) / 600000
	a.PositionAvailable = lonRaw != 181*600000 && latRaw != 91*600000
	a.DimBow = int(u(9))
	a.DimStern = int(u(9))
	a.DimPort = int(u(6))
	a.DimStarboard = int(u(6))
	a.EPFDType = int(u(4))
	a.TimestampSecond = int(u(6))
	a.OffPosition = u(1) != 0
	a.Regional = int(u(8))
	a.RAIM = u(1) != 0
	a.VirtualAid = u(1) != 0
	a.AssignedMode = u(1) != 0
	_ = u(1) // spare
	// Name extension: remaining 6-bit characters.
	if remaining := len(r.bits) - r.pos; remaining >= 6 {
		ext, err := r.text(remaining / 6)
		if err == nil && ext != "" {
			a.Name += ext
		}
	}
	return a, nil
}
