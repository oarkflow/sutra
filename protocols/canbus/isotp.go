package canbus

// ISO-TP (ISO 15765-2) transport subset: segmentation and reassembly
// of payloads over classic CAN (8-byte) or CAN FD frames, including
// flow-control frames, block size / STmin handling, extended
// addressing (one address byte), the CAN FD single-frame escape and
// the >4095-byte first-frame escape.
//
// This works on frame *payloads* ([]byte); wrapping them in Frame /
// SocketCAN layout is the caller's job. Timers (N_As/N_Bs/N_Cr),
// STmin delay enforcement and bus I/O are not implemented — the
// sender returns the STmin the caller should honour between
// consecutive frames.

import (
	"fmt"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// ISO-TP PCI frame types (high nibble of the first PCI byte).
const (
	ISOTPSingleFrame      byte = 0x0
	ISOTPFirstFrame       byte = 0x1
	ISOTPConsecutiveFrame byte = 0x2
	ISOTPFlowControl      byte = 0x3
)

// Flow-control status values (low nibble of the FC PCI byte).
const (
	FlowContinueToSend byte = 0x0
	FlowWait           byte = 0x1
	FlowOverflow       byte = 0x2
)

// MaxISOTPPayload is the largest payload the 32-bit length escape
// can describe; this subset additionally caps reassembly buffering.
const MaxISOTPPayload = 1 << 20

// ISOTPOptions configures segmentation/reassembly. Zero values:
// 8-byte classic frames, no padding, normal addressing, flow control
// block size 0 (unlimited) and STmin 0.
type ISOTPOptions struct {
	FrameLength int  // payload bytes per CAN frame: 8 classic, or a legal FD length up to 64
	Pad         bool // pad frames to FrameLength with Padding
	Padding     byte
	// ExtendedAddressing prepends Address to every frame (ISO-TP
	// extended addressing); the PCI follows it.
	ExtendedAddressing bool
	Address            byte
	// BlockSize and STmin are advertised in flow-control frames the
	// reassembler emits. BlockSize 0 = sender may send all remaining
	// consecutive frames. STmin is the raw wire byte (see
	// EncodeSTmin).
	BlockSize byte
	STmin     byte
}

func (o ISOTPOptions) frameLength() int {
	if o.FrameLength > 0 {
		return o.FrameLength
	}
	return 8
}

func (o ISOTPOptions) headerLen() int {
	if o.ExtendedAddressing {
		return 1
	}
	return 0
}

func (o ISOTPOptions) validate() error {
	fl := o.frameLength()
	if _, ok := DLC(fl, fl > 8); !ok {
		return fmt.Errorf("%w: ISO-TP frame length %d is not a legal CAN/FD length", kernel.ErrMalformed, fl)
	}
	if fl-o.headerLen() < 2 {
		return fmt.Errorf("%w: ISO-TP frame length %d too small", kernel.ErrMalformed, fl)
	}
	return nil
}

func (o ISOTPOptions) finish(frame []byte) []byte {
	if o.Pad {
		for len(frame) < o.frameLength() {
			frame = append(frame, o.Padding)
		}
	}
	return frame
}

func (o ISOTPOptions) prefix() []byte {
	if o.ExtendedAddressing {
		return []byte{o.Address}
	}
	return nil
}

// EncodeSTmin encodes a separation time as the FC STmin byte:
// 0-127 ms directly, 100-900 µs in 100 µs steps as 0xF1-0xF9.
func EncodeSTmin(d time.Duration) (byte, error) {
	switch {
	case d < 0:
		return 0, fmt.Errorf("%w: negative STmin", kernel.ErrMalformed)
	case d == 0:
		return 0, nil
	case d < time.Millisecond:
		steps := int(d / (100 * time.Microsecond))
		if steps < 1 || steps > 9 || time.Duration(steps)*100*time.Microsecond != d {
			return 0, fmt.Errorf("%w: STmin %v not representable (100-900us in 100us steps, or whole ms)", kernel.ErrMalformed, d)
		}
		return 0xF0 + byte(steps), nil
	case d <= 127*time.Millisecond && d%time.Millisecond == 0:
		return byte(d / time.Millisecond), nil
	default:
		return 0, fmt.Errorf("%w: STmin %v not representable (max 127ms)", kernel.ErrMalformed, d)
	}
}

// DecodeSTmin decodes an FC STmin byte. Reserved values
// (0x80-0xF0, 0xFA-0xFF) are treated as 127 ms per ISO 15765-2.
func DecodeSTmin(b byte) time.Duration {
	switch {
	case b <= 0x7F:
		return time.Duration(b) * time.Millisecond
	case b >= 0xF1 && b <= 0xF9:
		return time.Duration(b-0xF0) * 100 * time.Microsecond
	default:
		return 127 * time.Millisecond
	}
}

// FlowControl is a parsed flow-control frame.
type FlowControl struct {
	Status    byte // FlowContinueToSend / FlowWait / FlowOverflow
	BlockSize byte // 0 = unlimited consecutive frames
	STmin     byte // raw byte; use DecodeSTmin
}

// EncodeFlowControl builds an FC frame payload.
func EncodeFlowControl(fc FlowControl, opts ISOTPOptions) ([]byte, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if fc.Status > FlowOverflow {
		return nil, fmt.Errorf("%w: flow status %d", kernel.ErrMalformed, fc.Status)
	}
	frame := opts.prefix()
	frame = append(frame, ISOTPFlowControl<<4|fc.Status, fc.BlockSize, fc.STmin)
	return opts.finish(frame), nil
}

// ParseFlowControl parses an FC frame payload.
func ParseFlowControl(frame []byte, opts ISOTPOptions) (FlowControl, error) {
	body, err := stripAddress(frame, opts)
	if err != nil {
		return FlowControl{}, err
	}
	if len(body) < 3 || body[0]>>4 != ISOTPFlowControl {
		return FlowControl{}, fmt.Errorf("%w: not a flow-control frame", kernel.ErrMalformed)
	}
	status := body[0] & 0x0F
	if status > FlowOverflow {
		return FlowControl{}, fmt.Errorf("%w: flow status %d", kernel.ErrMalformed, status)
	}
	return FlowControl{Status: status, BlockSize: body[1], STmin: body[2]}, nil
}

func stripAddress(frame []byte, opts ISOTPOptions) ([]byte, error) {
	if opts.ExtendedAddressing {
		if len(frame) < 1 {
			return nil, fmt.Errorf("%w: ISO-TP frame missing address byte", kernel.ErrMalformed)
		}
		if frame[0] != opts.Address {
			return nil, fmt.Errorf("%w: ISO-TP frame for address 0x%02x, want 0x%02x",
				kernel.ErrMalformed, frame[0], opts.Address)
		}
		return frame[1:], nil
	}
	return frame, nil
}

// SegmentISOTP splits payload into frame payloads ignoring flow
// control (single frame, or first + all consecutive frames). Use
// ISOTPSender when the receiver's block size must be honoured.
func SegmentISOTP(payload []byte, opts ISOTPOptions) ([][]byte, error) {
	s, err := NewISOTPSender(payload, opts)
	if err != nil {
		return nil, err
	}
	frames := [][]byte{s.FirstFrame()}
	if s.Done() {
		return frames, nil
	}
	rest, _, err := s.NextFrames(FlowControl{Status: FlowContinueToSend})
	if err != nil {
		return nil, err
	}
	return append(frames, rest...), nil
}

// ISOTPSender segments one payload honouring flow control: send
// FirstFrame, wait for the peer's FC, then NextFrames per FC.
type ISOTPSender struct {
	opts    ISOTPOptions
	payload []byte
	offset  int  // payload bytes already framed
	seq     byte // next consecutive-frame sequence number
	single  bool
	started bool
}

// NewISOTPSender prepares to send payload (1..MaxISOTPPayload bytes).
func NewISOTPSender(payload []byte, opts ISOTPOptions) (*ISOTPSender, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: ISO-TP empty payload", kernel.ErrMalformed)
	}
	if len(payload) > MaxISOTPPayload {
		return nil, fmt.Errorf("%w: ISO-TP payload %d bytes", kernel.ErrTooLarge, len(payload))
	}
	usable := opts.frameLength() - opts.headerLen()
	s := &ISOTPSender{opts: opts, payload: append([]byte(nil), payload...), seq: 1}
	// Single frame: 1 PCI byte + data, or FD escape 2 PCI bytes + data
	// when the length does not fit the low nibble (>7) but fits the
	// frame. Classic 8-byte frames cap SF payload at 7.
	if len(payload) <= 7 && len(payload) <= usable-1 {
		s.single = true
	} else if usable > 8 && len(payload) <= usable-2 {
		s.single = true // FD escape form
	}
	return s, nil
}

// Done reports whether every payload byte has been framed.
func (s *ISOTPSender) Done() bool {
	return s.started && s.offset >= len(s.payload)
}

// FirstFrame returns the single frame or first frame. Call once.
func (s *ISOTPSender) FirstFrame() []byte {
	opts := s.opts
	usable := opts.frameLength() - opts.headerLen()
	frame := opts.prefix()
	s.started = true
	if s.single {
		if len(s.payload) <= 7 {
			frame = append(frame, ISOTPSingleFrame<<4|byte(len(s.payload)))
		} else {
			// CAN FD escape: 0x00, length byte.
			frame = append(frame, 0x00, byte(len(s.payload)))
		}
		frame = append(frame, s.payload...)
		s.offset = len(s.payload)
		return opts.finish(frame)
	}
	if len(s.payload) <= 0xFFF {
		frame = append(frame,
			ISOTPFirstFrame<<4|byte(len(s.payload)>>8),
			byte(len(s.payload)))
	} else {
		// Length escape: 0x10 0x00, u32be length.
		frame = append(frame, ISOTPFirstFrame<<4, 0x00,
			byte(len(s.payload)>>24), byte(len(s.payload)>>16),
			byte(len(s.payload)>>8), byte(len(s.payload)))
	}
	dataCap := usable - (len(frame) - opts.headerLen())
	if dataCap > len(s.payload) {
		dataCap = len(s.payload)
	}
	frame = append(frame, s.payload[:dataCap]...)
	s.offset = dataCap
	return opts.finish(frame)
}

// NextFrames returns the consecutive frames allowed by one flow-
// control frame, plus the STmin the caller should observe between
// them. FlowWait returns no frames (wait for the next FC);
// FlowOverflow is an error.
func (s *ISOTPSender) NextFrames(fc FlowControl) (frames [][]byte, stmin time.Duration, err error) {
	if !s.started {
		return nil, 0, fmt.Errorf("%w: ISO-TP sender not started", kernel.ErrMalformed)
	}
	switch fc.Status {
	case FlowWait:
		return nil, DecodeSTmin(fc.STmin), nil
	case FlowOverflow:
		return nil, 0, fmt.Errorf("%w: ISO-TP receiver overflow", kernel.ErrTooLarge)
	case FlowContinueToSend:
	default:
		return nil, 0, fmt.Errorf("%w: flow status %d", kernel.ErrMalformed, fc.Status)
	}
	usable := s.opts.frameLength() - s.opts.headerLen()
	dataCap := usable - 1 // one PCI byte
	allowed := int(fc.BlockSize)
	for s.offset < len(s.payload) {
		if fc.BlockSize != 0 && allowed == 0 {
			break
		}
		n := dataCap
		if n > len(s.payload)-s.offset {
			n = len(s.payload) - s.offset
		}
		frame := s.opts.prefix()
		frame = append(frame, ISOTPConsecutiveFrame<<4|(s.seq&0x0F))
		frame = append(frame, s.payload[s.offset:s.offset+n]...)
		frames = append(frames, s.opts.finish(frame))
		s.offset += n
		s.seq = (s.seq + 1) & 0x0F
		allowed--
	}
	return frames, DecodeSTmin(fc.STmin), nil
}

// ISOTPReassembler reassembles one payload at a time from inbound
// frame payloads, emitting flow-control frames the caller must send
// back after a first frame and after each exhausted block.
type ISOTPReassembler struct {
	opts      ISOTPOptions
	buf       []byte
	total     int
	expectSeq byte
	blockLeft int // CFs remaining in current block; -1 = unlimited
	active    bool
}

// NewISOTPReassembler creates a reassembler.
func NewISOTPReassembler(opts ISOTPOptions) (*ISOTPReassembler, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	return &ISOTPReassembler{opts: opts}, nil
}

// Reset abandons any partial reassembly.
func (r *ISOTPReassembler) Reset() {
	r.buf, r.total, r.active = nil, 0, false
}

func (r *ISOTPReassembler) flowControl() []byte {
	fc, _ := EncodeFlowControl(FlowControl{
		Status: FlowContinueToSend, BlockSize: r.opts.BlockSize, STmin: r.opts.STmin,
	}, r.opts)
	if r.opts.BlockSize == 0 {
		r.blockLeft = -1
	} else {
		r.blockLeft = int(r.opts.BlockSize)
	}
	return fc
}

// Feed consumes one inbound frame payload. It returns the completed
// payload (complete=true) when reassembly finishes, and/or a
// flow-control frame to transmit. Sequence errors reset the
// reassembler.
func (r *ISOTPReassembler) Feed(frame []byte) (payload []byte, complete bool, flowControl []byte, err error) {
	body, err := stripAddress(frame, r.opts)
	if err != nil {
		return nil, false, nil, err
	}
	if len(body) == 0 {
		return nil, false, nil, fmt.Errorf("%w: empty ISO-TP frame", kernel.ErrMalformed)
	}
	switch body[0] >> 4 {
	case ISOTPSingleFrame:
		var length, hdr int
		if body[0]&0x0F != 0 {
			length, hdr = int(body[0]&0x0F), 1
		} else {
			// FD escape: length in second byte.
			if len(body) < 2 {
				return nil, false, nil, fmt.Errorf("%w: truncated FD single frame", kernel.ErrMalformed)
			}
			length, hdr = int(body[1]), 2
			if length <= 7 {
				return nil, false, nil, fmt.Errorf("%w: FD single-frame escape with length %d", kernel.ErrMalformed, length)
			}
		}
		if length == 0 || len(body) < hdr+length {
			return nil, false, nil, fmt.Errorf("%w: single frame length %d, frame %d bytes",
				kernel.ErrMalformed, length, len(body))
		}
		r.Reset()
		return append([]byte(nil), body[hdr:hdr+length]...), true, nil, nil
	case ISOTPFirstFrame:
		if len(body) < 2 {
			return nil, false, nil, fmt.Errorf("%w: truncated first frame", kernel.ErrMalformed)
		}
		length := int(body[0]&0x0F)<<8 | int(body[1])
		hdr := 2
		if length == 0 {
			// 32-bit length escape.
			if len(body) < 6 {
				return nil, false, nil, fmt.Errorf("%w: truncated first-frame length escape", kernel.ErrMalformed)
			}
			length = int(body[2])<<24 | int(body[3])<<16 | int(body[4])<<8 | int(body[5])
			hdr = 6
		}
		if length == 0 || length > MaxISOTPPayload {
			return nil, false, nil, fmt.Errorf("%w: ISO-TP payload length %d", kernel.ErrTooLarge, length)
		}
		// A first frame must actually need segmentation: its payload
		// must not fit a single frame of this size... receivers are
		// lenient in practice; only the length sanity is enforced.
		r.buf = append([]byte(nil), body[hdr:]...)
		if len(r.buf) > length {
			r.buf = r.buf[:length]
		}
		r.total = length
		r.expectSeq = 1
		r.active = true
		if len(r.buf) >= r.total {
			out := r.buf
			r.Reset()
			return out, true, nil, nil
		}
		return nil, false, r.flowControl(), nil
	case ISOTPConsecutiveFrame:
		if !r.active {
			return nil, false, nil, fmt.Errorf("%w: consecutive frame without first frame", kernel.ErrMalformed)
		}
		seq := body[0] & 0x0F
		if seq != r.expectSeq {
			r.Reset()
			return nil, false, nil, fmt.Errorf("%w: ISO-TP sequence %d, expected %d", kernel.ErrMalformed, seq, r.expectSeq)
		}
		r.expectSeq = (r.expectSeq + 1) & 0x0F
		need := r.total - len(r.buf)
		data := body[1:]
		if len(data) > need {
			data = data[:need] // trailing padding
		}
		r.buf = append(r.buf, data...)
		if len(r.buf) >= r.total {
			out := r.buf
			r.Reset()
			return out, true, nil, nil
		}
		if r.blockLeft > 0 {
			r.blockLeft--
			if r.blockLeft == 0 {
				return nil, false, r.flowControl(), nil
			}
		}
		return nil, false, nil, nil
	case ISOTPFlowControl:
		return nil, false, nil, fmt.Errorf("%w: flow-control frame fed to reassembler", kernel.ErrMalformed)
	default:
		return nil, false, nil, fmt.Errorf("%w: ISO-TP PCI type 0x%x", kernel.ErrMalformed, body[0]>>4)
	}
}
