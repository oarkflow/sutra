package nmea

import (
	"bufio"
	"context"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Classic gpsd example sentences with known checksums.
const (
	ggaLine = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47"
	rmcLine = "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A"
)

func TestParseGGA(t *testing.T) {
	s, err := Parse(ggaLine + "\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if s.Talker != "GP" || s.Type != "GGA" || s.Address() != "GPGGA" {
		t.Fatalf("address %q/%q", s.Talker, s.Type)
	}
	g, err := ParseGGA(s)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(g.Latitude-48.1173) > 1e-4 || math.Abs(g.Longitude-11.516667) > 1e-4 {
		t.Errorf("coords %f,%f", g.Latitude, g.Longitude)
	}
	if g.FixQuality != 1 || g.Satellites != 8 || g.AltitudeM != 545.4 {
		t.Errorf("gga %+v", g)
	}
}

func TestParseRMC(t *testing.T) {
	s, err := Parse(rmcLine)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRMC(s)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "A" || r.SpeedKnots != 22.4 || r.CourseDeg != 84.4 || r.Date != "230394" {
		t.Errorf("rmc %+v", r)
	}
	if r.MagVarDeg != -3.1 {
		t.Errorf("magvar %f, want -3.1 (W)", r.MagVarDeg)
	}
}

func TestParseMalformed(t *testing.T) {
	for _, line := range []string{
		"",
		"GPGGA,123519*00",  // no $
		"$GPGGA,123519",    // no checksum
		"$GPGGA,123519*ZZ", // non-hex checksum
		"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*00", // wrong checksum
		"$GP,*00", // address too short (checksum also wrong; either error ok)
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", line)
		}
	}
	// South/West hemispheres negate.
	s, err := Parse(strings.TrimRight(Format("GPGGA", "000000", "3345.000", "S", "15112.000", "W", "1", "08", "1.0", "10", "M", "0", "M", "", ""), "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := ParseGGA(s)
	if err != nil {
		t.Fatal(err)
	}
	if g.Latitude >= 0 || g.Longitude >= 0 {
		t.Errorf("S/W coords should be negative: %f,%f", g.Latitude, g.Longitude)
	}
	if _, err := ParseGGA(&Sentence{Type: "RMC"}); err == nil {
		t.Error("ParseGGA accepted RMC")
	}
}

func TestServeOverTCP(t *testing.T) {
	seen := make(chan *kernel.Interaction, 4)
	h := kernel.HandlerFunc(func(ctx context.Context, in *kernel.Interaction) (*kernel.Reply, error) {
		seen <- in
		return kernel.TextReply("$GPACK,1*00"), nil // body written back verbatim
	})
	ln, err := Serve("127.0.0.1:0", h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// One bad line (skipped), then GGA and RMC.
	conn.Write([]byte("garbage line\r\n" + ggaLine + "\r\n" + rmcLine + "\r\n"))

	r := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		ack, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("reading ack %d: %v", i, err)
		}
		if !strings.HasPrefix(ack, "$GPACK") {
			t.Fatalf("ack %q", ack)
		}
	}
	first := <-seen
	if first.Protocol != "nmea" || first.Operation != "device.telemetry" || first.Target != "GPGGA" {
		t.Errorf("interaction %+v", first)
	}
	if len(first.Args) == 0 || first.Args[0] != "123519" {
		t.Errorf("args %v", first.Args)
	}
	second := <-seen
	if second.Target != "GPRMC" {
		t.Errorf("second target %q", second.Target)
	}
}
