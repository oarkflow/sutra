package libp2p

// yamux stream-muxer subset: the 12-byte frame codec plus a stream
// state/window tracker. The full session I/O loop with flow control,
// ping, goaway and reset is in yamux_session.go.

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// YamuxProtocolID is the multistream-select id for yamux.
const YamuxProtocolID = "/yamux/1.0.0"

// Yamux frame types.
const (
	YamuxData         byte = 0
	YamuxWindowUpdate byte = 1
	YamuxPing         byte = 2
	YamuxGoAway       byte = 3
)

// Yamux flags.
const (
	YamuxFlagSYN uint16 = 0x1
	YamuxFlagACK uint16 = 0x2
	YamuxFlagFIN uint16 = 0x4
	YamuxFlagRST uint16 = 0x8
)

// YamuxHeaderSize is the fixed frame header size.
const YamuxHeaderSize = 12

// YamuxInitialWindow is the per-stream initial flow-control window.
const YamuxInitialWindow = 256 * 1024

// MaxYamuxFrame bounds a data frame payload this codec will read.
const MaxYamuxFrame = 16 << 20

// Yamux GoAway codes (carried in Length).
const (
	YamuxGoAwayNormal        uint32 = 0
	YamuxGoAwayProtocolError uint32 = 1
	YamuxGoAwayInternalError uint32 = 2
)

// YamuxFrame is one yamux frame. Length semantics by Type: data =
// len(Payload); window update = window delta; ping = ping value
// (echoed in the ACK); go away = YamuxGoAway* code. On encode for
// data frames Length is derived from Payload.
type YamuxFrame struct {
	Type     byte
	Flags    uint16
	StreamID uint32
	Length   uint32
	Payload  []byte // data frames only
}

// EncodeYamuxFrame serialises header + payload:
// version(0) type flags u16be stream-id u32be length u32be.
func EncodeYamuxFrame(f *YamuxFrame) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil yamux frame", kernel.ErrMalformed)
	}
	if f.Type > YamuxGoAway {
		return nil, fmt.Errorf("%w: yamux frame type %d", kernel.ErrMalformed, f.Type)
	}
	if f.Flags&^(YamuxFlagSYN|YamuxFlagACK|YamuxFlagFIN|YamuxFlagRST) != 0 {
		return nil, fmt.Errorf("%w: yamux flags 0x%04x", kernel.ErrMalformed, f.Flags)
	}
	length := f.Length
	if f.Type == YamuxData {
		length = uint32(len(f.Payload))
	} else if len(f.Payload) > 0 {
		return nil, fmt.Errorf("%w: yamux non-data frame carries payload", kernel.ErrMalformed)
	}
	if (f.Type == YamuxPing || f.Type == YamuxGoAway) && f.StreamID != 0 {
		return nil, fmt.Errorf("%w: yamux ping/goaway must use stream 0", kernel.ErrMalformed)
	}
	out := make([]byte, YamuxHeaderSize, YamuxHeaderSize+len(f.Payload))
	out[0] = 0 // version
	out[1] = f.Type
	binary.BigEndian.PutUint16(out[2:4], f.Flags)
	binary.BigEndian.PutUint32(out[4:8], f.StreamID)
	binary.BigEndian.PutUint32(out[8:12], length)
	return append(out, f.Payload...), nil
}

// DecodeYamuxFrame parses exactly one frame (header + payload).
func DecodeYamuxFrame(b []byte) (*YamuxFrame, error) {
	if len(b) < YamuxHeaderSize {
		return nil, fmt.Errorf("%w: yamux frame %d bytes", kernel.ErrMalformed, len(b))
	}
	if b[0] != 0 {
		return nil, fmt.Errorf("%w: yamux version %d", kernel.ErrMalformed, b[0])
	}
	f := &YamuxFrame{
		Type:     b[1],
		Flags:    binary.BigEndian.Uint16(b[2:4]),
		StreamID: binary.BigEndian.Uint32(b[4:8]),
		Length:   binary.BigEndian.Uint32(b[8:12]),
	}
	if f.Type > YamuxGoAway {
		return nil, fmt.Errorf("%w: yamux frame type %d", kernel.ErrMalformed, f.Type)
	}
	if f.Type == YamuxData {
		if int(f.Length) != len(b)-YamuxHeaderSize {
			return nil, fmt.Errorf("%w: yamux data length %d, payload %d",
				kernel.ErrMalformed, f.Length, len(b)-YamuxHeaderSize)
		}
		f.Payload = append([]byte(nil), b[YamuxHeaderSize:]...)
	} else if len(b) != YamuxHeaderSize {
		return nil, fmt.Errorf("%w: yamux non-data frame with %d trailing bytes",
			kernel.ErrMalformed, len(b)-YamuxHeaderSize)
	}
	return f, nil
}

// WriteYamuxFrame writes one frame to w.
func WriteYamuxFrame(w io.Writer, f *YamuxFrame) error {
	b, err := EncodeYamuxFrame(f)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadYamuxFrame reads one frame from r, byte-exactly.
func ReadYamuxFrame(r io.Reader) (*YamuxFrame, error) {
	hdr := make([]byte, YamuxHeaderSize)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	f, err := DecodeYamuxFrame(hdr)
	if err != nil {
		// Data frames fail the length check here by design; only a
		// header-level error (version/type) is fatal at this point.
		if hdr[1] != YamuxData {
			return nil, err
		}
	}
	if f == nil {
		// Re-parse header fields manually for the data case.
		f = &YamuxFrame{
			Type:     hdr[1],
			Flags:    binary.BigEndian.Uint16(hdr[2:4]),
			StreamID: binary.BigEndian.Uint32(hdr[4:8]),
			Length:   binary.BigEndian.Uint32(hdr[8:12]),
		}
		if hdr[0] != 0 {
			return nil, fmt.Errorf("%w: yamux version %d", kernel.ErrMalformed, hdr[0])
		}
	}
	if f.Type == YamuxData && f.Length > 0 {
		if f.Length > MaxYamuxFrame {
			return nil, fmt.Errorf("%w: yamux data frame %d bytes", kernel.ErrTooLarge, f.Length)
		}
		f.Payload = make([]byte, f.Length)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// --- stream state tracking -------------------------------------------

// YamuxStreamState is the lifecycle state of one stream.
type YamuxStreamState int

const (
	YamuxIdle             YamuxStreamState = iota // not yet opened
	YamuxOpen                                     // both directions open
	YamuxHalfClosedLocal                          // we sent FIN
	YamuxHalfClosedRemote                         // peer sent FIN
	YamuxClosed                                   // both FINs exchanged
	YamuxReset                                    // RST sent or received
)

// String names the state.
func (s YamuxStreamState) String() string {
	switch s {
	case YamuxIdle:
		return "idle"
	case YamuxOpen:
		return "open"
	case YamuxHalfClosedLocal:
		return "half-closed-local"
	case YamuxHalfClosedRemote:
		return "half-closed-remote"
	case YamuxClosed:
		return "closed"
	case YamuxReset:
		return "reset"
	}
	return "unknown"
}

type yamuxStream struct {
	state       YamuxStreamState
	recvWindow  int64 // bytes the peer may still send us
	sendWindow  int64 // bytes we may still send the peer
	ackReceived bool
}

// YamuxTracker validates inbound frames against stream state and
// accounts flow-control windows. The client side opens odd stream
// ids, the server even ids. Safe for concurrent use.
type YamuxTracker struct {
	mu      sync.Mutex
	client  bool
	nextID  uint32
	streams map[uint32]*yamuxStream
	goAway  bool
}

// NewYamuxTracker creates a tracker; client=true for the dialer side
// of the connection (odd stream ids).
func NewYamuxTracker(client bool) *YamuxTracker {
	next := uint32(2)
	if client {
		next = 1
	}
	return &YamuxTracker{client: client, nextID: next, streams: map[uint32]*yamuxStream{}}
}

// OpenStream allocates a local stream id and marks it open. The
// caller sends the SYN frame (data or window-update with FlagSYN).
func (t *YamuxTracker) OpenStream() (uint32, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.goAway {
		return 0, fmt.Errorf("%w: yamux session is going away", kernel.ErrMalformed)
	}
	id := t.nextID
	t.nextID += 2
	t.streams[id] = &yamuxStream{
		state: YamuxOpen, recvWindow: YamuxInitialWindow, sendWindow: YamuxInitialWindow,
	}
	return id, nil
}

// State returns the state of a stream (YamuxIdle when unknown).
func (t *YamuxTracker) State(id uint32) YamuxStreamState {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.streams[id]; ok {
		return s.state
	}
	return YamuxIdle
}

// SendWindow returns bytes we may still send on the stream.
func (t *YamuxTracker) SendWindow(id uint32) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.streams[id]; ok {
		return s.sendWindow
	}
	return 0
}

// ConsumeSendWindow accounts n payload bytes we are about to send,
// erroring when they exceed the peer's advertised window.
func (t *YamuxTracker) ConsumeSendWindow(id uint32, n int) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.streams[id]
	if !ok || (s.state != YamuxOpen && s.state != YamuxHalfClosedRemote) {
		return fmt.Errorf("%w: yamux send on stream %d in state %s", kernel.ErrMalformed, id, t.stateLocked(id))
	}
	if int64(n) > s.sendWindow {
		return fmt.Errorf("%w: yamux stream %d send window %d < %d", kernel.ErrTooLarge, id, s.sendWindow, n)
	}
	s.sendWindow -= int64(n)
	return nil
}

func (t *YamuxTracker) stateLocked(id uint32) YamuxStreamState {
	if s, ok := t.streams[id]; ok {
		return s.state
	}
	return YamuxIdle
}

// MarkLocalFIN records that we sent FIN on the stream.
func (t *YamuxTracker) MarkLocalFIN(id uint32) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.streams[id]
	if !ok {
		return fmt.Errorf("%w: yamux FIN on unknown stream %d", kernel.ErrMalformed, id)
	}
	switch s.state {
	case YamuxOpen:
		s.state = YamuxHalfClosedLocal
	case YamuxHalfClosedRemote:
		s.state = YamuxClosed
	default:
		return fmt.Errorf("%w: yamux local FIN in state %s", kernel.ErrMalformed, s.state)
	}
	return nil
}

// ApplyInbound validates one frame received from the peer and updates
// state/windows. It returns the stream state after the frame (for
// ping/goaway, YamuxIdle). A SYN on a peer-parity id opens a new
// stream; data/window frames on unknown or closed streams, data
// beyond the receive window, and duplicate SYNs are errors.
func (t *YamuxTracker) ApplyInbound(f *YamuxFrame) (YamuxStreamState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch f.Type {
	case YamuxPing:
		return YamuxIdle, nil
	case YamuxGoAway:
		t.goAway = true
		return YamuxIdle, nil
	case YamuxData, YamuxWindowUpdate:
	default:
		return YamuxIdle, fmt.Errorf("%w: yamux frame type %d", kernel.ErrMalformed, f.Type)
	}
	id := f.StreamID
	if id == 0 {
		return YamuxIdle, fmt.Errorf("%w: yamux data/window on stream 0", kernel.ErrMalformed)
	}
	s, known := t.streams[id]
	if f.Flags&YamuxFlagSYN != 0 {
		peerParityOdd := id%2 == 1
		if peerParityOdd == t.client {
			// Peer must use the opposite parity to us.
			return YamuxIdle, fmt.Errorf("%w: yamux SYN with wrong-parity stream id %d", kernel.ErrMalformed, id)
		}
		if known && s.state != YamuxIdle {
			return s.state, fmt.Errorf("%w: yamux duplicate SYN on stream %d", kernel.ErrMalformed, id)
		}
		s = &yamuxStream{state: YamuxOpen, recvWindow: YamuxInitialWindow, sendWindow: YamuxInitialWindow}
		t.streams[id] = s
		known = true
	}
	if !known {
		return YamuxIdle, fmt.Errorf("%w: yamux frame for unknown stream %d", kernel.ErrMalformed, id)
	}
	if f.Flags&YamuxFlagRST != 0 {
		s.state = YamuxReset
		return s.state, nil
	}
	if s.state == YamuxClosed || s.state == YamuxReset {
		return s.state, fmt.Errorf("%w: yamux frame on %s stream %d", kernel.ErrMalformed, s.state, id)
	}
	if f.Flags&YamuxFlagACK != 0 {
		s.ackReceived = true
	}
	switch f.Type {
	case YamuxData:
		if s.state == YamuxHalfClosedRemote {
			return s.state, fmt.Errorf("%w: yamux data after peer FIN on stream %d", kernel.ErrMalformed, id)
		}
		if int64(len(f.Payload)) > s.recvWindow {
			return s.state, fmt.Errorf("%w: yamux stream %d data %d exceeds receive window %d",
				kernel.ErrTooLarge, id, len(f.Payload), s.recvWindow)
		}
		s.recvWindow -= int64(len(f.Payload))
	case YamuxWindowUpdate:
		s.sendWindow += int64(f.Length)
	}
	if f.Flags&YamuxFlagFIN != 0 {
		switch s.state {
		case YamuxOpen:
			s.state = YamuxHalfClosedRemote
		case YamuxHalfClosedLocal:
			s.state = YamuxClosed
		}
	}
	return s.state, nil
}
