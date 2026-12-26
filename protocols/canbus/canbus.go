// Package canbus is a CAN / CAN FD frame codec using the Linux
// SocketCAN in-memory frame layout (struct can_frame / canfd_frame).
//
// Honest subset: frame serialization, an ISO-TP (ISO 15765-2)
// segmentation/reassembly codec (isotp.go), and a CANopen subset
// (SDO/PDO/NMT, canopen.go) over frame payloads —
// there is no portable CAN wire to speak from userspace, so no bus
// access, arbitration, bit timing, or error frames on a real bus.
// The layout matches what a SocketCAN socket reads/writes on Linux,
// so encoded frames can be handed to such a socket by
// platform-specific code.
package canbus

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: C; oracle: Linux SocketCAN documentation, ISO 11898
protocol canbus {
  version "CAN FD"
  bearer can_bus
  security none
  framing fixed_frame
  map frame -> device.telemetry
  map frame -> device.command
}
`

// SocketCAN can_id flag bits.
const (
	flagEFF uint32 = 0x80000000 // extended frame format (29-bit id)
	flagRTR uint32 = 0x40000000 // remote transmission request
	flagERR uint32 = 0x20000000 // error frame (decode rejected: not data)
	maskSFF uint32 = 0x000007FF // 11-bit standard id
	maskEFF uint32 = 0x1FFFFFFF // 29-bit extended id
)

// CAN FD flag bits (canfd_frame.flags).
const (
	fdBRS byte = 0x01 // bit rate switch
	fdESI byte = 0x02 // error state indicator
	fdFDF byte = 0x04 // FD frame marker in some stacks; set on encode
)

// Frame is one CAN or CAN FD data/remote frame.
type Frame struct {
	ID            uint32 // 11-bit (standard) or 29-bit (Extended)
	Extended      bool
	Remote        bool // RTR: Data must be empty; Length carries requested DLC length
	FD            bool
	BitRateSwitch bool // FD only
	ErrorState    bool // FD only, usually set by hardware
	Length        int  // payload length; for Remote, the requested length. Ignored on encode when Data present.
	Data          []byte
}

// fdLengths are the legal CAN FD payload lengths by DLC code 9..15.
var fdLengths = []int{12, 16, 20, 24, 32, 48, 64}

// DLC returns the data length code for a payload length: 0-8 map to
// themselves, FD lengths map to 9-15. ok is false for illegal lengths.
func DLC(length int, fd bool) (code int, ok bool) {
	if length < 0 {
		return 0, false
	}
	if length <= 8 {
		return length, true
	}
	if !fd {
		return 0, false
	}
	for i, l := range fdLengths {
		if length == l {
			return 9 + i, true
		}
	}
	return 0, false
}

// LengthFromDLC maps a DLC code to payload length. Codes 9-15 on a
// classic frame still mean 8 data bytes on the wire (ISO 11898), which
// is what this returns when fd is false.
func LengthFromDLC(code int, fd bool) (int, bool) {
	switch {
	case code < 0 || code > 15:
		return 0, false
	case code <= 8:
		return code, true
	case fd:
		return fdLengths[code-9], true
	default:
		return 8, true
	}
}

func (f *Frame) payloadLen() int {
	if len(f.Data) > 0 {
		return len(f.Data)
	}
	return f.Length
}

func (f *Frame) validate() error {
	if f == nil {
		return fmt.Errorf("%w: nil frame", kernel.ErrMalformed)
	}
	if f.Extended {
		if f.ID > maskEFF {
			return fmt.Errorf("%w: extended id %#x exceeds 29 bits", kernel.ErrMalformed, f.ID)
		}
	} else if f.ID > maskSFF {
		return fmt.Errorf("%w: standard id %#x exceeds 11 bits", kernel.ErrMalformed, f.ID)
	}
	if f.Remote && len(f.Data) > 0 {
		return fmt.Errorf("%w: remote frame carries data", kernel.ErrMalformed)
	}
	if f.FD && f.Remote {
		return fmt.Errorf("%w: CAN FD has no remote frames", kernel.ErrMalformed)
	}
	if (f.BitRateSwitch || f.ErrorState) && !f.FD {
		return fmt.Errorf("%w: BRS/ESI require CAN FD", kernel.ErrMalformed)
	}
	if _, ok := DLC(f.payloadLen(), f.FD); !ok {
		return fmt.Errorf("%w: illegal payload length %d (fd=%v)", kernel.ErrMalformed, f.payloadLen(), f.FD)
	}
	return nil
}

// EncodeFrame serializes f in SocketCAN layout: classic frames are
// 16 bytes (can_id u32le with flags, len, pad, res0, len8_dlc,
// data[8]); FD frames are 72 bytes (can_id, len, flags, res0, res1,
// data[64]). Note can_id is host-endian in the kernel struct; this
// codec fixes little-endian, matching x86/ARM SocketCAN hosts.
func EncodeFrame(f *Frame) ([]byte, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	id := f.ID
	if f.Extended {
		id |= flagEFF
	}
	if f.Remote {
		id |= flagRTR
	}
	length := f.payloadLen()
	if f.FD {
		out := make([]byte, 72)
		binary.LittleEndian.PutUint32(out, id)
		out[4] = byte(length)
		out[5] = fdFDF
		if f.BitRateSwitch {
			out[5] |= fdBRS
		}
		if f.ErrorState {
			out[5] |= fdESI
		}
		copy(out[8:], f.Data)
		return out, nil
	}
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out, id)
	out[4] = byte(length)
	dlc, _ := DLC(length, false)
	out[7] = byte(dlc)
	copy(out[8:], f.Data)
	return out, nil
}

// DecodeFrame parses a 16-byte classic or 72-byte FD SocketCAN frame.
// Padding bytes beyond the payload are ignored on decode (the kernel
// does not guarantee them zero) but the length must be legal.
func DecodeFrame(b []byte) (*Frame, error) {
	if len(b) != 16 && len(b) != 72 {
		return nil, fmt.Errorf("%w: frame size %d, want 16 or 72", kernel.ErrMalformed, len(b))
	}
	id := binary.LittleEndian.Uint32(b)
	if id&flagERR != 0 {
		return nil, fmt.Errorf("%w: error frame, not a data frame", kernel.ErrMalformed)
	}
	f := &Frame{
		Extended: id&flagEFF != 0,
		Remote:   id&flagRTR != 0,
		FD:       len(b) == 72,
		Length:   int(b[4]),
	}
	if f.Extended {
		f.ID = id & maskEFF
	} else {
		f.ID = id & maskSFF
		if id&^uint32(maskSFF|flagEFF|flagRTR) != 0 {
			return nil, fmt.Errorf("%w: standard frame id %#x has reserved bits", kernel.ErrMalformed, id)
		}
	}
	if _, ok := DLC(f.Length, f.FD); !ok {
		return nil, fmt.Errorf("%w: illegal payload length %d (fd=%v)", kernel.ErrMalformed, f.Length, f.FD)
	}
	if f.FD {
		if f.Remote {
			return nil, fmt.Errorf("%w: CAN FD remote frame", kernel.ErrMalformed)
		}
		f.BitRateSwitch = b[5]&fdBRS != 0
		f.ErrorState = b[5]&fdESI != 0
	}
	if !f.Remote && f.Length > 0 {
		f.Data = append([]byte(nil), b[8:8+f.Length]...)
	}
	return f, nil
}

// Encode is an alias for EncodeFrame.
func Encode(f *Frame) ([]byte, error) { return EncodeFrame(f) }

// Decode is an alias for DecodeFrame.
func Decode(b []byte) (*Frame, error) { return DecodeFrame(b) }
