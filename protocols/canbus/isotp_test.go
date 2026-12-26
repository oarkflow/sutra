package canbus

import (
	"bytes"
	"testing"
	"time"
)

func TestISOTPSingleFrame(t *testing.T) {
	frames, err := SegmentISOTP([]byte{0x22, 0xF1, 0x90}, ISOTPOptions{})
	if err != nil || len(frames) != 1 {
		t.Fatalf("frames = %x, %v", frames, err)
	}
	if !bytes.Equal(frames[0], []byte{0x03, 0x22, 0xF1, 0x90}) {
		t.Fatalf("SF = % x", frames[0])
	}
	r, _ := NewISOTPReassembler(ISOTPOptions{})
	payload, complete, fc, err := r.Feed(frames[0])
	if err != nil || !complete || fc != nil || !bytes.Equal(payload, []byte{0x22, 0xF1, 0x90}) {
		t.Fatalf("reassembled = % x complete %v fc %x, %v", payload, complete, fc, err)
	}
	// Padded SF: padding ignored.
	frames, _ = SegmentISOTP([]byte{0x3E, 0x00}, ISOTPOptions{Pad: true, Padding: 0xCC})
	if len(frames[0]) != 8 || frames[0][3] != 0xCC {
		t.Fatalf("padded SF = % x", frames[0])
	}
	payload, complete, _, err = r.Feed(frames[0])
	if err != nil || !complete || !bytes.Equal(payload, []byte{0x3E, 0x00}) {
		t.Fatalf("padded reassembly = % x, %v", payload, err)
	}
	if _, err := SegmentISOTP(nil, ISOTPOptions{}); err == nil {
		t.Error("empty payload segmented")
	}
}

func TestISOTPMultiFrame(t *testing.T) {
	payload := make([]byte, 20)
	for i := range payload {
		payload[i] = byte(i + 1)
	}
	frames, err := SegmentISOTP(payload, ISOTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// FF carries 6, CFs carry 7+7: 3 frames total.
	if len(frames) != 3 {
		t.Fatalf("%d frames: % x", len(frames), frames)
	}
	if !bytes.Equal(frames[0], []byte{0x10, 20, 1, 2, 3, 4, 5, 6}) {
		t.Fatalf("FF = % x", frames[0])
	}
	if frames[1][0] != 0x21 || frames[2][0] != 0x22 {
		t.Fatalf("CF PCIs = %02x %02x", frames[1][0], frames[2][0])
	}
	r, _ := NewISOTPReassembler(ISOTPOptions{})
	_, complete, fc, err := r.Feed(frames[0])
	if err != nil || complete || !bytes.Equal(fc, []byte{0x30, 0x00, 0x00}) {
		t.Fatalf("after FF: complete %v fc % x, %v", complete, fc, err)
	}
	if _, complete, _, err = r.Feed(frames[1]); err != nil || complete {
		t.Fatalf("after CF1: complete %v, %v", complete, err)
	}
	got, complete, _, err := r.Feed(frames[2])
	if err != nil || !complete || !bytes.Equal(got, payload) {
		t.Fatalf("reassembled = % x, %v", got, err)
	}
	// Out-of-sequence CF rejected and resets.
	r.Feed(frames[0])
	if _, _, _, err := r.Feed(frames[2]); err == nil {
		t.Error("out-of-sequence CF accepted")
	}
	if _, _, _, err := r.Feed(frames[1]); err == nil {
		t.Error("CF after reset accepted")
	}
}

func TestISOTPFlowControlBlocks(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 100)
	opts := ISOTPOptions{BlockSize: 2, STmin: 5}
	sender, err := NewISOTPSender(payload, opts)
	if err != nil {
		t.Fatal(err)
	}
	receiver, _ := NewISOTPReassembler(opts)
	_, _, fcBytes, err := receiver.Feed(sender.FirstFrame())
	if err != nil || fcBytes == nil {
		t.Fatalf("FF feed fc = %x, %v", fcBytes, err)
	}
	fc, err := ParseFlowControl(fcBytes, opts)
	if err != nil || fc.Status != FlowContinueToSend || fc.BlockSize != 2 || fc.STmin != 5 {
		t.Fatalf("fc = %+v, %v", fc, err)
	}
	// Drive block by block until complete.
	var got []byte
	complete := false
	for rounds := 0; !complete && rounds < 20; rounds++ {
		frames, stmin, err := sender.NextFrames(fc)
		if err != nil {
			t.Fatal(err)
		}
		if stmin != 5*time.Millisecond {
			t.Fatalf("stmin = %v", stmin)
		}
		if len(frames) > 2 {
			t.Fatalf("block of %d frames exceeds block size 2", len(frames))
		}
		for _, f := range frames {
			var nextFC []byte
			got, complete, nextFC, err = receiver.Feed(f)
			if err != nil {
				t.Fatal(err)
			}
			if nextFC != nil {
				fc, err = ParseFlowControl(nextFC, opts)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if !complete || !bytes.Equal(got, payload) {
		t.Fatalf("block transfer complete=%v len=%d", complete, len(got))
	}
	if !sender.Done() {
		t.Fatal("sender not done")
	}
	// Wait / overflow handling.
	s2, _ := NewISOTPSender(payload, ISOTPOptions{})
	s2.FirstFrame()
	frames, _, err := s2.NextFrames(FlowControl{Status: FlowWait})
	if err != nil || len(frames) != 0 {
		t.Fatalf("wait = %d frames, %v", len(frames), err)
	}
	if _, _, err := s2.NextFrames(FlowControl{Status: FlowOverflow}); err == nil {
		t.Error("overflow not an error")
	}
	// STmin codec.
	for d, want := range map[time.Duration]byte{
		0: 0, 5 * time.Millisecond: 5, 127 * time.Millisecond: 0x7F,
		100 * time.Microsecond: 0xF1, 900 * time.Microsecond: 0xF9,
	} {
		b, err := EncodeSTmin(d)
		if err != nil || b != want || DecodeSTmin(b) != d {
			t.Errorf("STmin %v -> 0x%02x, %v", d, b, err)
		}
	}
	if DecodeSTmin(0x80) != 127*time.Millisecond {
		t.Error("reserved STmin should decode as 127ms")
	}
}

func TestISOTPSequenceWrapAndExtended(t *testing.T) {
	// 200 bytes => FF(6) + 28 CFs: sequence wraps 15 -> 0 -> 1.
	payload := make([]byte, 200)
	for i := range payload {
		payload[i] = byte(i)
	}
	frames, err := SegmentISOTP(payload, ISOTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if frames[15][0] != 0x2F || frames[16][0] != 0x20 || frames[17][0] != 0x21 {
		t.Fatalf("seq wrap PCIs = %02x %02x %02x", frames[15][0], frames[16][0], frames[17][0])
	}
	r, _ := NewISOTPReassembler(ISOTPOptions{})
	var got []byte
	var complete bool
	for _, f := range frames {
		got, complete, _, err = r.Feed(f)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !complete || !bytes.Equal(got, payload) {
		t.Fatal("wrap reassembly failed")
	}
	// Extended addressing: address byte precedes every PCI.
	opts := ISOTPOptions{ExtendedAddressing: true, Address: 0xF1}
	frames, err = SegmentISOTP(payload[:20], opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if f[0] != 0xF1 {
			t.Fatalf("extended frame = % x", f)
		}
	}
	if frames[0][1] != 0x10 || frames[1][1] != 0x21 {
		t.Fatalf("extended PCIs = % x", frames)
	}
	r, _ = NewISOTPReassembler(opts)
	for _, f := range frames {
		got, complete, _, err = r.Feed(f)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !complete || !bytes.Equal(got, payload[:20]) {
		t.Fatal("extended reassembly failed")
	}
	// Wrong address rejected.
	bad := append([]byte(nil), frames[0]...)
	bad[0] = 0xF2
	if _, _, _, err := r.Feed(bad); err == nil {
		t.Error("frame for wrong address accepted")
	}
}

func TestISOTPFDAndLongLength(t *testing.T) {
	// CAN FD single-frame escape: 20-byte payload in a 64-byte frame.
	payload := bytes.Repeat([]byte{0x11}, 20)
	frames, err := SegmentISOTP(payload, ISOTPOptions{FrameLength: 64})
	if err != nil || len(frames) != 1 {
		t.Fatalf("fd frames = %d, %v", len(frames), err)
	}
	if frames[0][0] != 0x00 || frames[0][1] != 20 {
		t.Fatalf("fd SF header = % x", frames[0][:2])
	}
	r, _ := NewISOTPReassembler(ISOTPOptions{FrameLength: 64})
	got, complete, _, err := r.Feed(frames[0])
	if err != nil || !complete || !bytes.Equal(got, payload) {
		t.Fatalf("fd SF reassembly = %v %v", complete, err)
	}
	// >4095 bytes uses the 32-bit FF length escape.
	big := make([]byte, 5000)
	for i := range big {
		big[i] = byte(i * 7)
	}
	frames, err = SegmentISOTP(big, ISOTPOptions{FrameLength: 64})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frames[0][:6], []byte{0x10, 0x00, 0x00, 0x00, 0x13, 0x88}) {
		t.Fatalf("long FF header = % x", frames[0][:6])
	}
	for _, f := range frames {
		got, complete, _, err = r.Feed(f)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !complete || !bytes.Equal(got, big) {
		t.Fatal("long payload reassembly failed")
	}
	// Illegal frame length rejected.
	if _, err := SegmentISOTP(payload, ISOTPOptions{FrameLength: 9}); err == nil {
		t.Error("frame length 9 accepted")
	}
}
