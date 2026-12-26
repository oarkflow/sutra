// Package nmea implements NMEA 0183 sentence parsing with checksum
// validation, typed GGA/RMC/VTG/GSA/GSV/GLL extraction, an AIS
// AIVDM subset (6-bit payload, Class A position reports, fragment
// reassembly — see ais.go), and a TCP line server that maps
// sentences to device.telemetry interactions.
//
// Honest subset: $/! sentences with XOR checksum, talker+type split;
// other sentence types are passed through as raw fields. No NMEA
// 2000, AIS types 1/2/3/4/5/9/18/21/24 bodies (GSV assembly in gsv_ais_v4.go), no proprietary semantics.
package nmea

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: A; oracle: NMEA 0183, gpsd sample sentences
protocol nmea {
  version "0183"
  bearer tcp | serial
  security none
  framing lines
  map sentence -> device.telemetry
  map gga -> device.telemetry
  map rmc -> device.telemetry
}
`

// DefaultMaxLine bounds one sentence line (NMEA 0183 caps at 82 chars;
// AIS and some vendors exceed it, so the default is generous).
const DefaultMaxLine = 4096

// Options configures the server. Zero values use defaults.
type Options struct {
	MaxLine int
}

func (o Options) maxLine() int {
	if o.MaxLine > 0 {
		return o.MaxLine
	}
	return DefaultMaxLine
}

// Sentence is one parsed NMEA sentence. Fields excludes the address
// field (talker+type) and the checksum.
type Sentence struct {
	Raw      string // full line as received, without CRLF
	Talker   string // e.g. "GP", "GN"
	Type     string // e.g. "GGA", "RMC"
	Fields   []string
	Checksum byte
}

// Address returns talker+type, e.g. "GPGGA".
func (s *Sentence) Address() string { return s.Talker + s.Type }

// Checksum computes the NMEA XOR checksum over the body between the
// leading $/! and the * delimiter.
func Checksum(body string) byte {
	var c byte
	for i := 0; i < len(body); i++ {
		c ^= body[i]
	}
	return c
}

// Format builds a complete sentence with checksum and CRLF, e.g.
// Format("GPGGA", "123519", "4807.038", "N", ...).
func Format(address string, fields ...string) string {
	body := address
	if len(fields) > 0 {
		body += "," + strings.Join(fields, ",")
	}
	return fmt.Sprintf("$%s*%02X\r\n", body, Checksum(body))
}

// Parse validates and splits one sentence line (CRLF optional).
func Parse(line string) (*Sentence, error) {
	raw := strings.TrimRight(line, "\r\n")
	if len(raw) < 4 || (raw[0] != '$' && raw[0] != '!') {
		return nil, fmt.Errorf("%w: sentence must start with $ or !", kernel.ErrMalformed)
	}
	star := strings.LastIndexByte(raw, '*')
	if star < 0 || star+3 != len(raw) {
		return nil, fmt.Errorf("%w: missing or misplaced *XX checksum", kernel.ErrMalformed)
	}
	want, err := strconv.ParseUint(raw[star+1:], 16, 8)
	if err != nil {
		return nil, fmt.Errorf("%w: checksum not hex", kernel.ErrMalformed)
	}
	body := raw[1:star]
	if got := Checksum(body); got != byte(want) {
		return nil, fmt.Errorf("%w: checksum %02X, sentence claims %02X", kernel.ErrMalformed, got, want)
	}
	parts := strings.Split(body, ",")
	address := parts[0]
	if len(address) < 5 {
		return nil, fmt.Errorf("%w: address %q too short for talker+type", kernel.ErrMalformed, address)
	}
	return &Sentence{
		Raw:      raw,
		Talker:   address[:2],
		Type:     address[2:],
		Fields:   parts[1:],
		Checksum: byte(want),
	}, nil
}

func field(fields []string, i int) string {
	if i < len(fields) {
		return fields[i]
	}
	return ""
}

// parseCoord converts ddmm.mmmm / dddmm.mmmm plus hemisphere to signed
// decimal degrees. Empty input yields 0 (no fix).
func parseCoord(v, hemi string) (float64, error) {
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: coordinate %q", kernel.ErrMalformed, v)
	}
	deg := float64(int(f / 100))
	minutes := f - deg*100
	if minutes < 0 || minutes >= 60 {
		return 0, fmt.Errorf("%w: coordinate minutes in %q", kernel.ErrMalformed, v)
	}
	dec := deg + minutes/60
	switch hemi {
	case "N", "E", "":
	case "S", "W":
		dec = -dec
	default:
		return 0, fmt.Errorf("%w: hemisphere %q", kernel.ErrMalformed, hemi)
	}
	return dec, nil
}

func parseFloat(v string) (float64, error) {
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: number %q", kernel.ErrMalformed, v)
	}
	return f, nil
}

func parseInt(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%w: integer %q", kernel.ErrMalformed, v)
	}
	return n, nil
}

// GGA is the extracted fix data from a GGA sentence.
type GGA struct {
	TimeUTC    string // hhmmss.ss as sent
	Latitude   float64
	Longitude  float64
	FixQuality int
	Satellites int
	HDOP       float64
	AltitudeM  float64
	GeoidSepM  float64
}

// ParseGGA extracts GGA fields from a parsed sentence.
func ParseGGA(s *Sentence) (*GGA, error) {
	if s == nil || s.Type != "GGA" {
		return nil, fmt.Errorf("%w: not a GGA sentence", kernel.ErrMalformed)
	}
	g := &GGA{TimeUTC: field(s.Fields, 0)}
	var err error
	if g.Latitude, err = parseCoord(field(s.Fields, 1), field(s.Fields, 2)); err != nil {
		return nil, err
	}
	if g.Longitude, err = parseCoord(field(s.Fields, 3), field(s.Fields, 4)); err != nil {
		return nil, err
	}
	if g.FixQuality, err = parseInt(field(s.Fields, 5)); err != nil {
		return nil, err
	}
	if g.Satellites, err = parseInt(field(s.Fields, 6)); err != nil {
		return nil, err
	}
	if g.HDOP, err = parseFloat(field(s.Fields, 7)); err != nil {
		return nil, err
	}
	if g.AltitudeM, err = parseFloat(field(s.Fields, 8)); err != nil {
		return nil, err
	}
	if g.GeoidSepM, err = parseFloat(field(s.Fields, 10)); err != nil {
		return nil, err
	}
	return g, nil
}

// RMC is the extracted recommended-minimum data from an RMC sentence.
type RMC struct {
	TimeUTC    string
	Status     string // "A" active, "V" void
	Latitude   float64
	Longitude  float64
	SpeedKnots float64
	CourseDeg  float64
	Date       string // ddmmyy as sent
	MagVarDeg  float64
	Mode       string // optional FAA mode indicator, may be empty
}

// ParseRMC extracts RMC fields from a parsed sentence.
func ParseRMC(s *Sentence) (*RMC, error) {
	if s == nil || s.Type != "RMC" {
		return nil, fmt.Errorf("%w: not an RMC sentence", kernel.ErrMalformed)
	}
	r := &RMC{
		TimeUTC: field(s.Fields, 0),
		Status:  field(s.Fields, 1),
		Date:    field(s.Fields, 8),
		Mode:    field(s.Fields, 11),
	}
	var err error
	if r.Latitude, err = parseCoord(field(s.Fields, 2), field(s.Fields, 3)); err != nil {
		return nil, err
	}
	if r.Longitude, err = parseCoord(field(s.Fields, 4), field(s.Fields, 5)); err != nil {
		return nil, err
	}
	if r.SpeedKnots, err = parseFloat(field(s.Fields, 6)); err != nil {
		return nil, err
	}
	if r.CourseDeg, err = parseFloat(field(s.Fields, 7)); err != nil {
		return nil, err
	}
	if r.MagVarDeg, err = parseFloat(field(s.Fields, 9)); err != nil {
		return nil, err
	}
	if field(s.Fields, 10) == "W" {
		r.MagVarDeg = -r.MagVarDeg
	}
	return r, nil
}

// Serve binds addr and serves NMEA lines over TCP in a goroutine,
// returning the listener; the caller closes it. Each valid sentence
// becomes an Interaction{Protocol:"nmea", Kind:stream,
// Operation:"device.telemetry", Target:address, Args:fields,
// Body:raw line}. Invalid lines are skipped (devices do not NAK).
// If the handler reply has a non-empty Body it is written back as a
// line (CRLF appended if missing).
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with custom limits.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: nil handler", kernel.ErrMalformed)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(conn, h, opts)
		}
	}()
	return ln, nil
}

func serveConn(conn net.Conn, h kernel.Handler, opts Options) {
	defer conn.Close()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 512), opts.maxLine())
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		s, err := Parse(line)
		if err != nil {
			continue
		}
		in := &kernel.Interaction{
			Protocol:  "nmea",
			Kind:      kernel.KindStream,
			Operation: "device.telemetry",
			Target:    s.Address(),
			Metadata: map[string]string{
				"talker":   s.Talker,
				"type":     s.Type,
				"checksum": fmt.Sprintf("%02X", s.Checksum),
				"remote":   conn.RemoteAddr().String(),
			},
			Args:     append([]string(nil), s.Fields...),
			Body:     []byte(s.Raw),
			Deadline: time.Now().Add(30 * time.Second),
		}
		ctx, cancel := context.WithDeadline(context.Background(), in.Deadline)
		reply, err := h.Handle(ctx, in)
		cancel()
		if err == nil && reply != nil && len(reply.Body) > 0 {
			out := string(reply.Body)
			if !strings.HasSuffix(out, "\n") {
				out += "\r\n"
			}
			if _, err := conn.Write([]byte(out)); err != nil {
				return
			}
		}
	}
}
