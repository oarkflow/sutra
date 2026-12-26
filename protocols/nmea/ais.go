package nmea

// AIS AIVDM subset: 6-bit armoured payload decoding, the Class A
// position report (types 1/2/3), types 5/18/24 (ais_v3.go),
// types 4/9/21 (gsv_ais_v4.go), and
// multi-fragment reassembly. Other AIS message types are identified
// (type + MMSI) but their bodies are not decoded; no AIVDO own-ship
// distinction beyond the sentence type, no encoding of other types.

import (
	"fmt"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// AISFragment is one AIVDM/AIVDO sentence's payload fragment:
// !AIVDM,total,number,seqID,channel,payload,fillBits*CS
type AISFragment struct {
	TotalFragments int
	FragmentNumber int
	SequentialID   string // may be empty for single-fragment
	Channel        string // "A", "B", or empty
	Payload        string // 6-bit armoured
	FillBits       int    // padding bits in the final character, 0-5
	OwnShip        bool   // AIVDO rather than AIVDM
}

// ParseAISFragment extracts the fragment fields from a parsed
// AIVDM/AIVDO sentence.
func ParseAISFragment(s *Sentence) (*AISFragment, error) {
	if s == nil || (s.Type != "VDM" && s.Type != "VDO") {
		return nil, fmt.Errorf("%w: not an AIVDM/AIVDO sentence", kernel.ErrMalformed)
	}
	f := &AISFragment{
		SequentialID: field(s.Fields, 2),
		Channel:      field(s.Fields, 3),
		Payload:      field(s.Fields, 4),
		OwnShip:      s.Type == "VDO",
	}
	var err error
	if f.TotalFragments, err = parseInt(field(s.Fields, 0)); err != nil {
		return nil, err
	}
	if f.FragmentNumber, err = parseInt(field(s.Fields, 1)); err != nil {
		return nil, err
	}
	if f.FillBits, err = parseInt(field(s.Fields, 5)); err != nil {
		return nil, err
	}
	if f.TotalFragments < 1 || f.FragmentNumber < 1 || f.FragmentNumber > f.TotalFragments {
		return nil, fmt.Errorf("%w: AIS fragment %d of %d", kernel.ErrMalformed, f.FragmentNumber, f.TotalFragments)
	}
	if f.FillBits < 0 || f.FillBits > 5 {
		return nil, fmt.Errorf("%w: AIS fill bits %d", kernel.ErrMalformed, f.FillBits)
	}
	if f.Payload == "" {
		return nil, fmt.Errorf("%w: AIS empty payload", kernel.ErrMalformed)
	}
	return f, nil
}

// aisBitReader reads MSB-first bit fields from a 6-bit armoured
// payload.
type aisBitReader struct {
	bits []byte // one 0/1 byte per bit; payloads are small
	pos  int
}

// decodeAISPayload converts armoured characters to bits, dropping
// fillBits padding bits from the end. Each character encodes 6 bits:
// value = c - 48, minus 8 more when that exceeds 40.
func decodeAISPayload(payload string, fillBits int) (*aisBitReader, error) {
	if fillBits < 0 || fillBits > 5 {
		return nil, fmt.Errorf("%w: AIS fill bits %d", kernel.ErrMalformed, fillBits)
	}
	bits := make([]byte, 0, len(payload)*6)
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		// Valid armoured characters: '0'-'W' (48-87) and '`'-'w'
		// (96-119); the gap 88-95 would alias and is invalid.
		if c < 48 || c > 119 || (c > 87 && c < 96) {
			return nil, fmt.Errorf("%w: AIS payload character %q", kernel.ErrMalformed, c)
		}
		v := int(c) - 48
		if v > 40 {
			v -= 8
		}
		for shift := 5; shift >= 0; shift-- {
			bits = append(bits, byte(v>>shift)&1)
		}
	}
	if fillBits > len(bits) {
		return nil, fmt.Errorf("%w: AIS fill bits exceed payload", kernel.ErrMalformed)
	}
	return &aisBitReader{bits: bits[:len(bits)-fillBits]}, nil
}

func (r *aisBitReader) uint(n int) (uint32, error) {
	if r.pos+n > len(r.bits) {
		return 0, fmt.Errorf("%w: AIS payload truncated at bit %d", kernel.ErrMalformed, r.pos)
	}
	var v uint32
	for i := 0; i < n; i++ {
		v = v<<1 | uint32(r.bits[r.pos+i])
	}
	r.pos += n
	return v, nil
}

func (r *aisBitReader) int(n int) (int32, error) {
	v, err := r.uint(n)
	if err != nil {
		return 0, err
	}
	if v&(1<<(n-1)) != 0 {
		return int32(v) - (1 << n), nil
	}
	return int32(v), nil
}

// AISPositionReport is a decoded type 1/2/3 Class A position report
// (168 bits). Scaled fields carry their availability separately
// because AIS uses sentinel values for "not available".
type AISPositionReport struct {
	MessageType int // 1, 2 or 3
	Repeat      int
	MMSI        uint32
	// NavStatus: 0 underway (engine), 1 at anchor, 5 moored,
	// 15 undefined, etc. (ITU-R M.1371 table).
	NavStatus int
	// RateOfTurnDegPerMin is signed; ROTAvailable is false for the
	// +/-127 "no turn indicator" sentinel. Raw ROT is encoded as
	// 4.733*sqrt(deg/min) — decoded here approximately.
	RateOfTurnDegPerMin float64
	ROTAvailable        bool
	SpeedOverGroundKn   float64 // 0.1 kn units; >=102.2 means >=102.2
	SOGAvailable        bool    // false when raw = 1023
	PositionAccuracy    bool    // true = high (<10 m, DGPS)
	Longitude           float64 // degrees, east positive
	Latitude            float64 // degrees, north positive
	PositionAvailable   bool    // false for the 181/91 degree sentinels
	CourseOverGroundDeg float64 // 0.1 degree units
	COGAvailable        bool    // false when raw = 3600
	HeadingDeg          int     // 511 = not available
	TimestampSecond     int     // UTC second, 60+ = not available/special
	ManeuverIndicator   int
	RAIM                bool
	RadioStatus         uint32 // 19 bits, opaque here
}

// AISMessageType returns just the message type and MMSI of an
// armoured payload, for dispatch before full decoding.
func AISMessageType(payload string, fillBits int) (msgType int, mmsi uint32, err error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return 0, 0, err
	}
	t, err := r.uint(6)
	if err != nil {
		return 0, 0, err
	}
	if _, err := r.uint(2); err != nil { // repeat indicator
		return 0, 0, err
	}
	m, err := r.uint(30)
	if err != nil {
		return 0, 0, err
	}
	return int(t), m, nil
}

// DecodeAISPositionReport decodes a complete (reassembled) type
// 1/2/3 payload.
func DecodeAISPositionReport(payload string, fillBits int) (*AISPositionReport, error) {
	r, err := decodeAISPayload(payload, fillBits)
	if err != nil {
		return nil, err
	}
	if len(r.bits) < 168 {
		return nil, fmt.Errorf("%w: AIS position report %d bits, want 168", kernel.ErrMalformed, len(r.bits))
	}
	rep := &AISPositionReport{}
	u := func(n int) uint32 {
		v, _ := r.uint(n) // length checked above
		return v
	}
	rep.MessageType = int(u(6))
	if rep.MessageType < 1 || rep.MessageType > 3 {
		return nil, fmt.Errorf("%w: AIS message type %d is not a Class A position report", kernel.ErrMalformed, rep.MessageType)
	}
	rep.Repeat = int(u(2))
	rep.MMSI = u(30)
	rep.NavStatus = int(u(4))
	rotRaw, _ := r.int(8)
	if rotRaw == 127 || rotRaw == -127 || rotRaw == -128 {
		rep.ROTAvailable = false
	} else {
		rep.ROTAvailable = true
		// ROT = 4.733 * sqrt(deg/min), sign preserved.
		x := float64(rotRaw) / 4.733
		rep.RateOfTurnDegPerMin = x * x
		if rotRaw < 0 {
			rep.RateOfTurnDegPerMin = -rep.RateOfTurnDegPerMin
		}
	}
	sogRaw := u(10)
	rep.SOGAvailable = sogRaw != 1023
	rep.SpeedOverGroundKn = float64(sogRaw) / 10
	rep.PositionAccuracy = u(1) != 0
	lonRaw, _ := r.int(28) // 1/10000 arc-minute
	latRaw, _ := r.int(27)
	rep.Longitude = float64(lonRaw) / 600000
	rep.Latitude = float64(latRaw) / 600000
	rep.PositionAvailable = lonRaw != 181*600000 && latRaw != 91*600000
	cogRaw := u(12)
	rep.COGAvailable = cogRaw != 3600
	rep.CourseOverGroundDeg = float64(cogRaw) / 10
	rep.HeadingDeg = int(u(9))
	rep.TimestampSecond = int(u(6))
	rep.ManeuverIndicator = int(u(2))
	_ = u(3) // spare
	rep.RAIM = u(1) != 0
	rep.RadioStatus = u(19)
	return rep, nil
}

// DecodeAIVDM decodes a single-fragment AIVDM sentence directly to a
// position report. Multi-fragment messages need AISAssembler.
func DecodeAIVDM(s *Sentence) (*AISPositionReport, error) {
	f, err := ParseAISFragment(s)
	if err != nil {
		return nil, err
	}
	if f.TotalFragments != 1 {
		return nil, fmt.Errorf("%w: AIS message has %d fragments; use AISAssembler", kernel.ErrMalformed, f.TotalFragments)
	}
	return DecodeAISPositionReport(f.Payload, f.FillBits)
}

// AISAssembler reassembles multi-fragment AIVDM messages keyed by
// sequential id + channel. Safe for concurrent use. Incomplete sets
// are held until completed or Reset; there is no timeout eviction.
type AISAssembler struct {
	mu      sync.Mutex
	pending map[string]map[int]*AISFragment
	totals  map[string]int
}

// NewAISAssembler creates an empty assembler.
func NewAISAssembler() *AISAssembler {
	return &AISAssembler{
		pending: map[string]map[int]*AISFragment{},
		totals:  map[string]int{},
	}
}

// Reset drops all incomplete fragment sets.
func (a *AISAssembler) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = map[string]map[int]*AISFragment{}
	a.totals = map[string]int{}
}

// Add feeds one AIVDM/AIVDO sentence. When the set completes it
// returns the reassembled payload and fill bits with complete=true.
func (a *AISAssembler) Add(s *Sentence) (payload string, fillBits int, complete bool, err error) {
	f, err := ParseAISFragment(s)
	if err != nil {
		return "", 0, false, err
	}
	if f.TotalFragments == 1 {
		return f.Payload, f.FillBits, true, nil
	}
	key := f.SequentialID + "|" + f.Channel
	a.mu.Lock()
	defer a.mu.Unlock()
	set, ok := a.pending[key]
	if !ok || a.totals[key] != f.TotalFragments {
		set = map[int]*AISFragment{}
		a.pending[key] = set
		a.totals[key] = f.TotalFragments
	}
	set[f.FragmentNumber] = f
	if len(set) < f.TotalFragments {
		return "", 0, false, nil
	}
	var sb strings.Builder
	for i := 1; i <= f.TotalFragments; i++ {
		frag, ok := set[i]
		if !ok {
			return "", 0, false, nil
		}
		sb.WriteString(frag.Payload)
		if i == f.TotalFragments {
			fillBits = frag.FillBits
		}
	}
	delete(a.pending, key)
	delete(a.totals, key)
	return sb.String(), fillBits, true, nil
}
