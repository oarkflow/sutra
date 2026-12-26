package canbus

import (
	"bytes"
	"testing"
)

func TestClassicRoundTrip(t *testing.T) {
	f := &Frame{ID: 0x123, Data: []byte{0xde, 0xad, 0xbe, 0xef}}
	b, err := EncodeFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 16 {
		t.Fatalf("classic frame %d bytes, want 16", len(b))
	}
	// can_id little-endian, len at [4], data at [8:].
	if b[0] != 0x23 || b[1] != 0x01 || b[4] != 4 || b[8] != 0xde {
		t.Fatalf("wire %x", b)
	}
	got, err := DecodeFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 0x123 || got.Extended || got.FD || !bytes.Equal(got.Data, f.Data) {
		t.Errorf("round trip %+v", got)
	}
}

func TestExtendedRemoteAndFD(t *testing.T) {
	ext := &Frame{ID: 0x18DAF110, Extended: true, Data: []byte{1, 2, 3}}
	b, err := EncodeFrame(ext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeFrame(b)
	if err != nil || got.ID != ext.ID || !got.Extended {
		t.Fatalf("extended %+v %v", got, err)
	}

	remote := &Frame{ID: 0x456, Remote: true, Length: 8}
	b, err = EncodeFrame(remote)
	if err != nil {
		t.Fatal(err)
	}
	got, err = DecodeFrame(b)
	if err != nil || !got.Remote || got.Length != 8 || len(got.Data) != 0 {
		t.Fatalf("remote %+v %v", got, err)
	}

	fdData := make([]byte, 64)
	for i := range fdData {
		fdData[i] = byte(i)
	}
	fd := &Frame{ID: 0x7FF, FD: true, BitRateSwitch: true, Data: fdData}
	b, err = EncodeFrame(fd)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 72 {
		t.Fatalf("FD frame %d bytes, want 72", len(b))
	}
	got, err = DecodeFrame(b)
	if err != nil || !got.FD || !got.BitRateSwitch || !bytes.Equal(got.Data, fdData) {
		t.Fatalf("fd %+v %v", got, err)
	}
}

func TestDLC(t *testing.T) {
	for length, want := range map[int]int{0: 0, 8: 8, 12: 9, 16: 10, 64: 15} {
		code, ok := DLC(length, true)
		if !ok || code != want {
			t.Errorf("DLC(%d,fd) = %d,%v want %d", length, code, ok, want)
		}
		back, ok := LengthFromDLC(code, true)
		if !ok || back != length {
			t.Errorf("LengthFromDLC(%d,fd) = %d,%v want %d", code, back, ok, length)
		}
	}
	if _, ok := DLC(9, true); ok {
		t.Error("FD length 9 accepted")
	}
	if _, ok := DLC(12, false); ok {
		t.Error("classic length 12 accepted")
	}
	if l, ok := LengthFromDLC(15, false); !ok || l != 8 {
		t.Errorf("classic DLC15 = %d,%v want 8", l, ok)
	}
}

func TestMalformed(t *testing.T) {
	for _, f := range []*Frame{
		{ID: 0x800},                                   // standard id too big
		{ID: 0x20000000, Extended: true},              // extended id too big
		{ID: 1, Data: make([]byte, 9)},                // classic payload 9
		{ID: 1, FD: true, Data: make([]byte, 9)},      // FD payload 9 illegal
		{ID: 1, FD: true, Remote: true, Length: 8},    // FD remote
		{ID: 1, Remote: true, Data: []byte{1}},        // remote with data
		{ID: 1, BitRateSwitch: true, Data: []byte{1}}, // BRS without FD
	} {
		if _, err := EncodeFrame(f); err == nil {
			t.Errorf("EncodeFrame(%+v) succeeded, want error", f)
		}
	}
	for _, b := range [][]byte{
		nil,
		make([]byte, 15),
		make([]byte, 17),
		// error frame flag set
		{0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		// classic len 9
		{1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, err := DecodeFrame(b); err == nil {
			t.Errorf("DecodeFrame(%x) succeeded, want error", b)
		}
	}
}
