package libp2p

// Full yamux session over a net.Conn: stream multiplexing with
// per-stream flow control (window updates as the application
// consumes), ping/keepalive, goaway and stream reset, on top of the
// frame codec and tracker in yamux.go.
//
// Honest limits: no session-level (connection) flow-control window
// beyond per-stream windows, no accept backlog limit beyond the
// configured channel, no write deadline support (set deadlines on
// the underlying conn), and stream writes block when the peer's
// window is exhausted until a window update / reset / close.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// ErrYamuxClosed is returned by session/stream operations after the
// session or stream has closed.
var ErrYamuxClosed = errors.New("libp2p: yamux session closed")

// ErrYamuxReset is returned by reads/writes on a reset stream.
var ErrYamuxReset = errors.New("libp2p: yamux stream reset")

// YamuxConfig tunes a YamuxSession. Zero values get defaults.
type YamuxConfig struct {
	// InitialWindow is the per-stream receive window advertised to
	// the peer (default YamuxInitialWindow). Values above the
	// protocol initial window are advertised with an initial
	// window-update delta on stream open/accept; values below it
	// cannot shrink the peer's protocol-granted initial window and
	// are raised to YamuxInitialWindow for receive accounting.
	InitialWindow int64
	// MaxFramePayload caps one data frame's payload (default 16KiB).
	MaxFramePayload int
	// AcceptBacklog bounds queued inbound streams (default 128).
	AcceptBacklog int
}

func (c YamuxConfig) window() int64 {
	if c.InitialWindow <= 0 {
		return YamuxInitialWindow
	}
	return c.InitialWindow
}
func (c YamuxConfig) framePayload() int {
	if c.MaxFramePayload <= 0 {
		return 16 << 10
	}
	return c.MaxFramePayload
}
func (c YamuxConfig) backlog() int {
	if c.AcceptBacklog <= 0 {
		return 128
	}
	return c.AcceptBacklog
}

// YamuxSession is one yamux connection. Safe for concurrent use.
type YamuxSession struct {
	conn   net.Conn
	client bool
	cfg    YamuxConfig

	writeMu sync.Mutex // serialises frames on the wire

	mu       sync.Mutex
	streams  map[uint32]*YamuxStream
	nextID   uint32
	goAway   bool // peer sent goaway: no new outbound streams
	localGA  bool // we sent goaway
	closed   bool
	closeErr error
	pingSeq  uint32
	pings    map[uint32]chan struct{}

	acceptCh chan *YamuxStream
	done     chan struct{}
}

// NewYamuxSession starts a yamux session over conn (already
// multistream-negotiated to /yamux/1.0.0). client=true for the
// dialer (odd stream ids). A read-loop goroutine runs until the
// connection fails or Close is called.
func NewYamuxSession(conn net.Conn, client bool, cfg YamuxConfig) *YamuxSession {
	next := uint32(2)
	if client {
		next = 1
	}
	s := &YamuxSession{
		conn: conn, client: client, cfg: cfg,
		streams: map[uint32]*YamuxStream{}, nextID: next,
		pings:    map[uint32]chan struct{}{},
		acceptCh: make(chan *YamuxStream, cfg.backlog()),
		done:     make(chan struct{}),
	}
	go s.readLoop()
	return s
}

func (s *YamuxSession) writeFrame(f *YamuxFrame) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return WriteYamuxFrame(s.conn, f)
}

func (s *YamuxSession) newStreamLocked(id uint32) *YamuxStream {
	st := &YamuxStream{
		id: id, sess: s,
		sendWindow: YamuxInitialWindow,
		recvWindow: max(s.cfg.window(), int64(YamuxInitialWindow)),
	}
	st.cond = sync.NewCond(&st.mu)
	s.streams[id] = st
	return st
}

// OpenStream opens a new outbound stream, sending SYN (with an
// initial window-update delta when the configured window exceeds
// the protocol initial window).
func (s *YamuxSession) OpenStream() (*YamuxStream, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrYamuxClosed
	}
	if s.goAway {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: peer sent goaway", ErrYamuxClosed)
	}
	id := s.nextID
	s.nextID += 2
	st := s.newStreamLocked(id)
	s.mu.Unlock()

	delta := uint32(0)
	if extra := s.cfg.window() - YamuxInitialWindow; extra > 0 {
		delta = uint32(extra)
	}
	if err := s.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagSYN, StreamID: id, Length: delta}); err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

// AcceptStream waits for the next inbound stream.
func (s *YamuxSession) AcceptStream() (*YamuxStream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.done:
		// Drain any already-queued stream before failing.
		select {
		case st := <-s.acceptCh:
			return st, nil
		default:
		}
		s.mu.Lock()
		err := s.closeErr
		s.mu.Unlock()
		if err == nil {
			err = ErrYamuxClosed
		}
		return nil, err
	}
}

// Ping sends a yamux ping and waits for the peer's ACK, returning
// the round-trip time. The peer's read loop answers automatically.
func (s *YamuxSession) Ping() (time.Duration, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, ErrYamuxClosed
	}
	s.pingSeq++
	seq := s.pingSeq
	ch := make(chan struct{})
	s.pings[seq] = ch
	s.mu.Unlock()

	start := time.Now()
	if err := s.writeFrame(&YamuxFrame{Type: YamuxPing, Flags: YamuxFlagSYN, Length: seq}); err != nil {
		s.mu.Lock()
		delete(s.pings, seq)
		s.mu.Unlock()
		return 0, err
	}
	select {
	case <-ch:
		return time.Since(start), nil
	case <-s.done:
		return 0, ErrYamuxClosed
	}
}

// GoAway sends a goaway frame: no new inbound streams will be
// accepted (they are reset); existing streams keep working.
func (s *YamuxSession) GoAway(code uint32) error {
	s.mu.Lock()
	if s.closed || s.localGA {
		s.mu.Unlock()
		return ErrYamuxClosed
	}
	s.localGA = true
	s.mu.Unlock()
	return s.writeFrame(&YamuxFrame{Type: YamuxGoAway, Length: code})
}

// Close terminates the session and the underlying connection.
func (s *YamuxSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	err := s.conn.Close()
	s.shutdown(ErrYamuxClosed)
	return err
}

func (s *YamuxSession) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *YamuxSession) shutdown(err error) {
	s.mu.Lock()
	if s.closeErr == nil {
		s.closeErr = err
	}
	streams := make([]*YamuxStream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	for _, st := range streams {
		st.fail(err)
	}
}

func (s *YamuxSession) readLoop() {
	for {
		f, err := ReadYamuxFrame(s.conn)
		if err != nil {
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
			s.shutdown(err)
			return
		}
		if err := s.handleFrame(f); err != nil {
			// Protocol error: goaway + close, per yamux spec spirit.
			_ = s.writeFrame(&YamuxFrame{Type: YamuxGoAway, Length: YamuxGoAwayProtocolError})
			_ = s.conn.Close()
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
			s.shutdown(err)
			return
		}
	}
}

func (s *YamuxSession) handleFrame(f *YamuxFrame) error {
	switch f.Type {
	case YamuxPing:
		if f.Flags&YamuxFlagACK != 0 {
			s.mu.Lock()
			ch := s.pings[f.Length]
			delete(s.pings, f.Length)
			s.mu.Unlock()
			if ch != nil {
				close(ch)
			}
			return nil
		}
		return s.writeFrame(&YamuxFrame{Type: YamuxPing, Flags: YamuxFlagACK, Length: f.Length})
	case YamuxGoAway:
		s.mu.Lock()
		s.goAway = true
		s.mu.Unlock()
		return nil
	}
	if f.StreamID == 0 {
		return fmt.Errorf("%w: yamux data/window on stream 0", kernel.ErrMalformed)
	}

	s.mu.Lock()
	st, known := s.streams[f.StreamID]
	if f.Flags&YamuxFlagSYN != 0 {
		peerOdd := f.StreamID%2 == 1
		if peerOdd == s.client {
			s.mu.Unlock()
			return fmt.Errorf("%w: yamux SYN wrong-parity stream %d", kernel.ErrMalformed, f.StreamID)
		}
		if known {
			s.mu.Unlock()
			return fmt.Errorf("%w: yamux duplicate SYN stream %d", kernel.ErrMalformed, f.StreamID)
		}
		if s.localGA {
			s.mu.Unlock()
			// Refuse new streams after our goaway with a reset.
			return s.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagRST, StreamID: f.StreamID})
		}
		st = s.newStreamLocked(f.StreamID)
		known = true
		s.mu.Unlock()
		// ACK the SYN, advertising any extra receive window.
		delta := uint32(0)
		if extra := s.cfg.window() - YamuxInitialWindow; extra > 0 {
			delta = uint32(extra)
		}
		if err := s.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagACK, StreamID: f.StreamID, Length: delta}); err != nil {
			return err
		}
		select {
		case s.acceptCh <- st:
		default:
			// Backlog full: reset rather than block the read loop.
			st.resetLocal()
			_ = s.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagRST, StreamID: f.StreamID})
			s.removeStream(f.StreamID)
			return nil
		}
		// Fall through to process this frame's payload/flags too.
	} else {
		s.mu.Unlock()
	}
	if !known {
		// Frame for unknown stream: reset it (unless it is a reset).
		if f.Flags&YamuxFlagRST == 0 {
			_ = s.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagRST, StreamID: f.StreamID})
		}
		return nil
	}
	return st.handleInbound(f)
}

// YamuxStream is one yamux stream: an io.ReadWriteCloser with flow
// control. Close sends FIN (half-close: reads continue until peer
// FIN); Reset sends RST and discards buffered data.
type YamuxStream struct {
	id   uint32
	sess *YamuxSession

	mu         sync.Mutex
	cond       *sync.Cond
	readBuf    []byte
	sendWindow int64
	recvWindow int64 // bytes peer may still send before we top up
	remoteFIN  bool
	localFIN   bool
	reset      bool
	failErr    error
}

// ID returns the yamux stream id.
func (st *YamuxStream) ID() uint32 { return st.id }

func (st *YamuxStream) fail(err error) {
	st.mu.Lock()
	if st.failErr == nil {
		st.failErr = err
	}
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *YamuxStream) resetLocal() {
	st.mu.Lock()
	st.reset = true
	st.readBuf = nil
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *YamuxStream) handleInbound(f *YamuxFrame) error {
	st.mu.Lock()
	if f.Flags&YamuxFlagRST != 0 {
		st.reset = true
		st.readBuf = nil
		st.cond.Broadcast()
		st.mu.Unlock()
		st.sess.removeStream(st.id)
		return nil
	}
	switch f.Type {
	case YamuxData:
		if st.remoteFIN {
			st.mu.Unlock()
			return fmt.Errorf("%w: yamux data after FIN on stream %d", kernel.ErrMalformed, st.id)
		}
		if int64(len(f.Payload)) > st.recvWindow {
			st.mu.Unlock()
			return fmt.Errorf("%w: yamux stream %d data exceeds receive window", kernel.ErrTooLarge, st.id)
		}
		st.recvWindow -= int64(len(f.Payload))
		st.readBuf = append(st.readBuf, f.Payload...)
	case YamuxWindowUpdate:
		st.sendWindow += int64(f.Length)
		if st.sendWindow > 1<<31 {
			st.mu.Unlock()
			return fmt.Errorf("%w: yamux stream %d send window overflow", kernel.ErrTooLarge, st.id)
		}
	}
	if f.Flags&YamuxFlagFIN != 0 {
		st.remoteFIN = true
	}
	st.cond.Broadcast()
	closed := st.remoteFIN && st.localFIN
	st.mu.Unlock()
	if closed {
		st.sess.removeStream(st.id)
	}
	return nil
}

// Read consumes buffered data, topping up the peer's send window
// with a window-update for every byte consumed.
func (st *YamuxStream) Read(p []byte) (int, error) {
	st.mu.Lock()
	for len(st.readBuf) == 0 {
		if st.reset {
			st.mu.Unlock()
			return 0, ErrYamuxReset
		}
		if st.remoteFIN {
			st.mu.Unlock()
			return 0, io.EOF
		}
		if st.failErr != nil {
			err := st.failErr
			st.mu.Unlock()
			return 0, err
		}
		st.cond.Wait()
	}
	n := copy(p, st.readBuf)
	st.readBuf = append(st.readBuf[:0], st.readBuf[n:]...)
	st.recvWindow += int64(n)
	remoteFIN := st.remoteFIN
	st.mu.Unlock()
	if n > 0 && !remoteFIN {
		// Best-effort window top-up; a dead session surfaces on
		// the next Read/Write via failErr.
		_ = st.sess.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, StreamID: st.id, Length: uint32(n)})
	}
	return n, nil
}

// Write sends p, blocking while the peer's flow-control window is
// exhausted. Frames are capped at the session's MaxFramePayload.
func (st *YamuxStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		st.mu.Lock()
		for st.sendWindow == 0 && !st.reset && !st.localFIN && st.failErr == nil {
			st.cond.Wait()
		}
		if st.reset {
			st.mu.Unlock()
			return total, ErrYamuxReset
		}
		if st.localFIN {
			st.mu.Unlock()
			return total, ErrYamuxClosed
		}
		if st.failErr != nil {
			err := st.failErr
			st.mu.Unlock()
			return total, err
		}
		n := len(p)
		if int64(n) > st.sendWindow {
			n = int(st.sendWindow)
		}
		if max := st.sess.cfg.framePayload(); n > max {
			n = max
		}
		st.sendWindow -= int64(n)
		chunk := append([]byte(nil), p[:n]...)
		st.mu.Unlock()
		if err := st.sess.writeFrame(&YamuxFrame{Type: YamuxData, StreamID: st.id, Payload: chunk}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// CloseWrite half-closes the stream (FIN); reads continue.
func (st *YamuxStream) CloseWrite() error {
	st.mu.Lock()
	if st.localFIN || st.reset {
		st.mu.Unlock()
		return nil
	}
	st.localFIN = true
	closed := st.remoteFIN
	st.cond.Broadcast()
	st.mu.Unlock()
	err := st.sess.writeFrame(&YamuxFrame{Type: YamuxData, Flags: YamuxFlagFIN, StreamID: st.id})
	if closed {
		st.sess.removeStream(st.id)
	}
	return err
}

// Close half-closes the write side (yamux has no full-close frame;
// the stream is fully closed once both FINs are exchanged).
func (st *YamuxStream) Close() error { return st.CloseWrite() }

// Reset aborts the stream in both directions (RST).
func (st *YamuxStream) Reset() error {
	st.resetLocal()
	st.sess.removeStream(st.id)
	return st.sess.writeFrame(&YamuxFrame{Type: YamuxWindowUpdate, Flags: YamuxFlagRST, StreamID: st.id})
}
