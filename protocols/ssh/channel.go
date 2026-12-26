package ssh

// Connection protocol (RFC 4254): session channels with window flow
// control, subsystem/exec/shell requests, exit-status, EOF, and close.

import (
	"bytes"
	"io"
	"sync"
)

const (
	initialWindow   = 1 << 21 // 2 MiB advertised to the peer
	adjustThreshold = 1 << 20 // replenish after 1 MiB consumed
	maxChannelPkt   = 32768
)

// Channel is one session channel. It implements io.ReadWriteCloser:
// Read returns data the client sent (io.EOF after client EOF/close),
// Write sends stdout data respecting the client's window (blocking until
// window is available), and Close sends exit-status (0 if none was sent),
// EOF, and channel close. Stderr returns a writer for extended data.
// Write, Stderr writes, SendExitStatus, and Close are serialized against
// each other; Read may run concurrently with them.
type Channel struct {
	conn       *conn
	kind       string // "session", "direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com"
	id         uint32 // our channel number
	peerID     uint32 // client's channel number (recipient of our packets)
	peerMaxPkt uint32
	user       string
	in         *dataBuffer
	started    bool // shell/exec/subsystem already started (serve goroutine only)

	mu             sync.Mutex
	cond           *sync.Cond
	peerWindow     int64
	recvWindow     int64
	consumed       int64 // bytes read since last window-adjust
	peerClosed     bool
	exitSent       bool
	eofSent        bool
	closeSent      bool
	agentForwarded bool
	x11Requested   bool
	x11Req         X11Request
	env            map[string]string

	writeMu sync.Mutex
}

// User returns the authenticated user name.
func (ch *Channel) User() string { return ch.user }

// Env returns an environment variable the client sent via an env request
// before starting the shell/exec/subsystem, or "".
func (ch *Channel) Env(name string) string {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.env[name]
}

func (ch *Channel) Read(p []byte) (int, error) {
	n, err := ch.in.Read(p)
	if n > 0 {
		ch.mu.Lock()
		ch.consumed += int64(n)
		ch.recvWindow += int64(n)
		var adjust uint32
		if ch.consumed >= adjustThreshold && !ch.peerClosed && !ch.closeSent {
			adjust = uint32(ch.consumed)
			ch.consumed = 0
		}
		ch.mu.Unlock()
		if adjust > 0 {
			var b bytes.Buffer
			b.WriteByte(msgChannelWindow)
			putUint32(&b, ch.peerID)
			putUint32(&b, adjust)
			ch.conn.writePacket(b.Bytes())
		}
	}
	return n, err
}

func (ch *Channel) Write(p []byte) (int, error) {
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	return ch.writeDataLocked(p, false)
}

// Stderr returns a writer that sends extended data (stderr) to the client.
func (ch *Channel) Stderr() io.Writer { return stderrWriter{ch} }

type stderrWriter struct{ ch *Channel }

func (w stderrWriter) Write(p []byte) (int, error) {
	w.ch.writeMu.Lock()
	defer w.ch.writeMu.Unlock()
	return w.ch.writeDataLocked(p, true)
}

// writeDataLocked sends p in window-sized chunks. Caller holds writeMu.
func (ch *Channel) writeDataLocked(p []byte, stderr bool) (int, error) {
	total := len(p)
	for len(p) > 0 {
		ch.mu.Lock()
		if ch.closeSent {
			ch.mu.Unlock()
			return total - len(p), errClosed
		}
		for ch.peerWindow <= 0 && !ch.peerClosed {
			ch.cond.Wait()
		}
		if ch.peerClosed {
			ch.mu.Unlock()
			return total - len(p), errClosed
		}
		chunk := len(p)
		if max := int(ch.peerMaxPkt); max > 0 && chunk > max {
			chunk = max
		}
		if chunk > maxChannelPkt {
			chunk = maxChannelPkt
		}
		if int64(chunk) > ch.peerWindow {
			chunk = int(ch.peerWindow)
		}
		ch.peerWindow -= int64(chunk)
		ch.mu.Unlock()

		var b bytes.Buffer
		if stderr {
			b.WriteByte(msgChannelExtData)
			putUint32(&b, ch.peerID)
			putUint32(&b, 1) // SSH_EXTENDED_DATA_STDERR
		} else {
			b.WriteByte(msgChannelData)
			putUint32(&b, ch.peerID)
		}
		putString(&b, p[:chunk])
		if err := ch.conn.writePacket(b.Bytes()); err != nil {
			return total - len(p), err
		}
		p = p[chunk:]
	}
	return total, nil
}

// SendExitStatus sends an exit-status request. Only the first call (or the
// implicit 0 sent by Close/handler return) takes effect. Call it before
// Close for a non-zero status.
func (ch *Channel) SendExitStatus(code uint32) error {
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	return ch.sendExitStatusLocked(code)
}

func (ch *Channel) sendExitStatusLocked(code uint32) error {
	ch.mu.Lock()
	if ch.exitSent || ch.closeSent || ch.peerClosed {
		ch.mu.Unlock()
		return nil
	}
	ch.exitSent = true
	ch.mu.Unlock()
	var b bytes.Buffer
	b.WriteByte(msgChannelRequest)
	putUint32(&b, ch.peerID)
	putString(&b, []byte("exit-status"))
	b.WriteByte(0) // want-reply
	putUint32(&b, code)
	return ch.conn.writePacket(b.Bytes())
}

// CloseWrite sends channel EOF without closing the channel; the client
// sees end of stdout but exit-status/close still follow from Close or
// handler return.
func (ch *Channel) CloseWrite() error {
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	return ch.sendEOFLocked()
}

func (ch *Channel) sendEOFLocked() error {
	ch.mu.Lock()
	if ch.eofSent || ch.closeSent || ch.peerClosed {
		ch.mu.Unlock()
		return nil
	}
	ch.eofSent = true
	ch.mu.Unlock()
	var b bytes.Buffer
	b.WriteByte(msgChannelEOF)
	putUint32(&b, ch.peerID)
	return ch.conn.writePacket(b.Bytes())
}

// Close sends exit-status (0 if none sent yet), EOF, and channel close.
// It is idempotent. The framework also closes the channel when the
// handler returns, so handlers need not call it.
func (ch *Channel) Close() error {
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	return ch.closeLocked()
}

func (ch *Channel) closeLocked() error {
	ch.mu.Lock()
	if ch.closeSent {
		ch.mu.Unlock()
		return nil
	}
	peerClosed := ch.peerClosed
	ch.mu.Unlock()
	if peerClosed {
		ch.mu.Lock()
		ch.closeSent = true
		ch.mu.Unlock()
		ch.in.Close()
		return nil
	}
	var firstErr error
	if ch.kind == "session" {
		if err := ch.sendExitStatusLocked(0); err != nil {
			firstErr = err
		}
	}
	if err := ch.sendEOFLocked(); err != nil && firstErr == nil {
		firstErr = err
	}
	ch.mu.Lock()
	ch.closeSent = true
	ch.mu.Unlock()
	var b bytes.Buffer
	b.WriteByte(msgChannelClose)
	putUint32(&b, ch.peerID)
	if err := ch.conn.writePacket(b.Bytes()); err != nil && firstErr == nil {
		firstErr = err
	}
	ch.in.Close()
	ch.conn.removeChannel(ch.id)
	return firstErr
}

// deliver queues inbound data; false means the peer exceeded our window.
func (ch *Channel) deliver(data []byte) bool {
	ch.mu.Lock()
	if int64(len(data)) > ch.recvWindow {
		ch.mu.Unlock()
		return false
	}
	ch.recvWindow -= int64(len(data))
	ch.mu.Unlock()
	ch.in.Write(data)
	return true
}

func (ch *Channel) addWindow(add uint32) {
	ch.mu.Lock()
	ch.peerWindow += int64(add)
	if ch.peerWindow > 1<<31-1 {
		ch.peerWindow = 1<<31 - 1
	}
	ch.cond.Broadcast()
	ch.mu.Unlock()
}

func (ch *Channel) peerEOF() { ch.in.Close() }

// peerClose records the client's channel close (or connection teardown):
// reads see EOF, blocked writes fail, and we reply with our own close if
// we have not sent one.
func (ch *Channel) peerClose() {
	ch.mu.Lock()
	already := ch.peerClosed
	ch.peerClosed = true
	ch.cond.Broadcast()
	ch.mu.Unlock()
	ch.in.Close()
	if already {
		return
	}
	ch.writeMu.Lock()
	ch.mu.Lock()
	send := !ch.closeSent
	ch.closeSent = true
	ch.mu.Unlock()
	if send {
		var b bytes.Buffer
		b.WriteByte(msgChannelClose)
		putUint32(&b, ch.peerID)
		ch.conn.writePacket(b.Bytes())
	}
	ch.writeMu.Unlock()
}

// --- channel open / requests (serve goroutine) -----------------------------

// newChannel builds a Channel; caller registers it in c.channels.
func newChannel(c *conn, kind string, id, peerID, window, maxPkt uint32) *Channel {
	if maxPkt == 0 || maxPkt > maxPacketLen {
		maxPkt = maxChannelPkt
	}
	ch := &Channel{
		conn:       c,
		kind:       kind,
		id:         id,
		peerID:     peerID,
		peerMaxPkt: maxPkt,
		user:       c.user,
		in:         newDataBuffer(),
		peerWindow: int64(window),
		recvWindow: initialWindow,
		env:        map[string]string{},
	}
	ch.cond = sync.NewCond(&ch.mu)
	return ch
}

// registerChannel allocates and registers an inbound channel, or
// returns a failure reason/message for CHANNEL_OPEN_FAILURE.
func (c *conn) registerChannel(kind string, sender, window, maxPkt uint32) (*Channel, uint32, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, 1, "connection closing"
	}
	if len(c.channels) >= maxChannels {
		return nil, 4, "too many channels"
	}
	for _, ch := range c.channels {
		if ch.peerID == sender && ch.kind != "forwarded-tcpip" &&
			ch.kind != "auth-agent@openssh.com" {
			return nil, 1, "duplicate channel number"
		}
	}
	ch := newChannel(c, kind, c.nextChan, sender, window, maxPkt)
	c.nextChan++
	c.channels[ch.id] = ch
	return ch, 0, ""
}

func (c *conn) confirmChannel(ch *Channel) {
	var b bytes.Buffer
	b.WriteByte(msgChannelOpenConf)
	putUint32(&b, ch.peerID)
	putUint32(&b, ch.id)
	putUint32(&b, initialWindow)
	putUint32(&b, maxChannelPkt)
	c.writePacket(b.Bytes())
}

func (c *conn) handleChannelOpen(buf []byte) {
	p := &parser{buf: buf}
	chanType := string(p.str())
	sender := p.uint32()
	window := p.uint32()
	maxPkt := p.uint32()
	if p.err != nil {
		return
	}
	fail := func(reason uint32, msg string) {
		var b bytes.Buffer
		b.WriteByte(msgChannelOpenFail)
		putUint32(&b, sender)
		putUint32(&b, reason)
		putString(&b, []byte(msg))
		putString(&b, nil)
		c.writePacket(b.Bytes())
	}
	if !c.authed {
		fail(1, "not authenticated")
		return
	}
	switch chanType {
	case "session":
		ch, reason, msg := c.registerChannel("session", sender, window, maxPkt)
		if ch == nil {
			fail(reason, msg)
			return
		}
		c.confirmChannel(ch)
	case "direct-tcpip":
		c.openDirectTCPIP(sender, window, maxPkt, p, fail)
	default:
		fail(3, "unsupported channel type: "+chanType)
	}
}

func (c *conn) handleChannelRequest(buf []byte) {
	p := &parser{buf: buf}
	id := p.uint32()
	reqType := string(p.str())
	wantReply := p.boolean()
	if p.err != nil {
		return
	}
	ch := c.channel(id)
	if ch == nil {
		return
	}
	reply := func(ok bool) {
		if !wantReply {
			return
		}
		var b bytes.Buffer
		if ok {
			b.WriteByte(msgChannelSuccess)
		} else {
			b.WriteByte(msgChannelFailure)
		}
		putUint32(&b, ch.peerID)
		c.writePacket(b.Bytes())
	}
	// start runs fn as the channel's handler after a success reply.
	start := func(fn func()) {
		if ch.started {
			reply(false)
			return
		}
		ch.started = true
		reply(true)
		go func() {
			defer func() {
				if recover() != nil {
					ch.SendExitStatus(1)
				}
				ch.Close()
			}()
			fn()
		}()
	}
	// A certificate force-command overrides shell/exec/subsystem:
	// whatever the client asked for, the forced command runs instead.
	forced := c.forceCommand
	switch reqType {
	case "auth-agent-req@openssh.com":
		if ch.kind != "session" || !c.agentPermitted() {
			reply(false)
			return
		}
		ch.mu.Lock()
		ch.agentForwarded = true
		ch.mu.Unlock()
		reply(true)
	case "env":
		name := string(p.str())
		value := string(p.str())
		if p.err != nil {
			reply(false)
			return
		}
		ch.mu.Lock()
		ch.env[name] = value
		ch.mu.Unlock()
		reply(true)
	case "pty-req":
		// Accept and ignore: term, cols, rows, width, height, modes.
		p.str()
		p.uint32()
		p.uint32()
		p.uint32()
		p.uint32()
		p.str()
		reply(p.err == nil)
	case "window-change", "signal", "break":
		reply(true)
	case "shell":
		switch {
		case forced != "" && c.srv.ExecHandler != nil:
			h := c.srv.ExecHandler
			start(func() { h(forced, ch) })
		case c.srv.ShellHandler != nil:
			h := c.srv.ShellHandler
			start(func() { h(ch) })
		case c.srv.ExecHandler != nil:
			h := c.srv.ExecHandler
			start(func() { h("", ch) })
		default:
			reply(false)
		}
	case "exec":
		cmd := string(p.str())
		if p.err != nil || c.srv.ExecHandler == nil {
			reply(false)
			return
		}
		if forced != "" {
			cmd = forced
		}
		h := c.srv.ExecHandler
		start(func() { h(cmd, ch) })
	case "subsystem":
		name := string(p.str())
		if p.err != nil {
			reply(false)
			return
		}
		if forced != "" && c.srv.ExecHandler != nil {
			h := c.srv.ExecHandler
			start(func() { h(forced, ch) })
			return
		}
		if c.srv.SubsystemHandler == nil {
			reply(false)
			return
		}
		h := c.srv.SubsystemHandler
		start(func() { h(name, ch) })
	case "x11-req":
		single := p.boolean()
		proto := string(p.str())
		cookie := string(p.str())
		screen := p.uint32()
		if p.err != nil || ch.kind != "session" || !c.srv.AllowX11Forwarding {
			reply(false)
			return
		}
		req := X11Request{SingleConnection: single, AuthProtocol: proto,
			AuthCookie: cookie, ScreenNumber: screen}
		ch.mu.Lock()
		ch.x11Requested = true
		ch.x11Req = req
		ch.mu.Unlock()
		reply(true)
		if c.srv.X11Handler != nil {
			c.srv.X11Handler(req, ch)
		}
	default:
		// exit-status, ...
		reply(false)
	}
}

// dataBuffer is an unbounded blocking byte queue between the serve
// goroutine and a channel handler. Unbounded is safe because the peer is
// limited by the window we advertise and only replenish as the handler
// consumes via Read.
type dataBuffer struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newDataBuffer() *dataBuffer {
	d := &dataBuffer{}
	d.cond = sync.NewCond(&d.mu)
	return d
}

func (d *dataBuffer) Write(p []byte) {
	d.mu.Lock()
	if !d.closed {
		d.buf = append(d.buf, p...)
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *dataBuffer) Close() {
	d.mu.Lock()
	d.closed = true
	d.cond.Broadcast()
	d.mu.Unlock()
}

func (d *dataBuffer) Read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.buf) == 0 && !d.closed {
		d.cond.Wait()
	}
	if len(d.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	if len(d.buf) == 0 {
		d.buf = nil
	}
	return n, nil
}
