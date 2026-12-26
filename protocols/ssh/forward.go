package ssh

// TCP forwarding (RFC 4254 §7) and agent forwarding
// (auth-agent-req@openssh.com / auth-agent@openssh.com channels):
//
//   - direct-tcpip: client -L/-D; the server dials the target.
//   - tcpip-forward + forwarded-tcpip: client -R; the server listens
//     and opens a channel back to the client per connection.
//   - agent: the client asks on a session channel; handlers reach the
//     client's agent via Channel.DialAgent, which opens an
//     auth-agent@openssh.com channel to the client.
//
// All three are off unless the corresponding Server.Allow* flag is
// set, and a user certificate without the matching permit-* extension
// disables them for that connection.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

type openResult struct {
	peerID uint32
	window uint32
	maxPkt uint32
	err    error
}

func (c *conn) forwardingPermitted() bool {
	return c.authCert == nil ||
		c.authCert.certExtensionPermitted("permit-port-forwarding")
}

func (c *conn) agentPermitted() bool {
	return c.srv.AllowAgentForwarding &&
		(c.authCert == nil ||
			c.authCert.certExtensionPermitted("permit-agent-forwarding"))
}

func (c *conn) dialTarget(addr string) (net.Conn, error) {
	if c.srv.DialFunc != nil {
		return c.srv.DialFunc("tcp", addr)
	}
	return net.DialTimeout("tcp", addr, 30*time.Second)
}

func (c *conn) listenForward(addr string) (net.Listener, error) {
	if c.srv.ListenFunc != nil {
		return c.srv.ListenFunc("tcp", addr)
	}
	return net.Listen("tcp", addr)
}

// --- global requests -------------------------------------------------------

func (c *conn) handleGlobalRequest(buf []byte) {
	p := &parser{buf: buf}
	name := string(p.str())
	wantReply := p.boolean()
	if p.err != nil {
		return
	}
	reply := func(ok bool, extra []byte) {
		if !wantReply {
			return
		}
		var b bytes.Buffer
		if ok {
			b.WriteByte(msgRequestSuccess)
		} else {
			b.WriteByte(msgRequestFailure)
		}
		b.Write(extra)
		c.writePacket(b.Bytes())
	}
	switch name {
	case "keepalive@openssh.com":
		reply(true, nil)
	case "tcpip-forward":
		addr := string(p.str())
		port := p.uint32()
		if p.err != nil || !c.authed || !c.srv.AllowRemoteForwarding ||
			!c.forwardingPermitted() {
			reply(false, nil)
			return
		}
		key := addr + "/" + strconv.Itoa(int(port))
		c.mu.Lock()
		_, exists := c.listeners[key]
		c.mu.Unlock()
		if exists {
			reply(false, nil)
			return
		}
		ln, err := c.listenForward(net.JoinHostPort(addr, strconv.Itoa(int(port))))
		if err != nil {
			reply(false, nil)
			return
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			ln.Close()
			reply(false, nil)
			return
		}
		c.listeners[key] = ln
		c.mu.Unlock()
		go c.forwardAcceptLoop(ln)
		var extra []byte
		if port == 0 {
			// RFC 4254 §7.1: report the allocated port.
			_, allocated := splitAddrPort(ln.Addr())
			var b bytes.Buffer
			putUint32(&b, allocated)
			extra = b.Bytes()
		}
		reply(true, extra)
	case "cancel-tcpip-forward":
		addr := string(p.str())
		port := p.uint32()
		if p.err != nil {
			reply(false, nil)
			return
		}
		key := addr + "/" + strconv.Itoa(int(port))
		c.mu.Lock()
		ln, exists := c.listeners[key]
		delete(c.listeners, key)
		c.mu.Unlock()
		if !exists {
			reply(false, nil)
			return
		}
		ln.Close()
		reply(true, nil)
	default:
		reply(false, nil)
	}
}

func splitAddrPort(addr net.Addr) (string, uint32) {
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, uint32(port)
}

func (c *conn) forwardAcceptLoop(ln net.Listener) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		go c.handleForwardedConn(ln, nc)
	}
}

func (c *conn) handleForwardedConn(ln net.Listener, nc net.Conn) {
	connHost, connPort := splitAddrPort(ln.Addr())
	origHost, origPort := splitAddrPort(nc.RemoteAddr())
	var extra bytes.Buffer
	putString(&extra, []byte(connHost))
	putUint32(&extra, connPort)
	putString(&extra, []byte(origHost))
	putUint32(&extra, origPort)
	ch, err := c.openChannelToClient("forwarded-tcpip", extra.Bytes())
	if err != nil {
		nc.Close()
		return
	}
	proxyChannel(ch, nc)
}

// --- server-initiated channels ---------------------------------------------

// openChannelToClient opens a channel of the given type to the client
// and waits for confirmation.
func (c *conn) openChannelToClient(chanType string, extra []byte) (*Channel, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("ssh: connection closed")
	}
	if len(c.channels) >= maxChannels {
		c.mu.Unlock()
		return nil, errors.New("ssh: too many channels")
	}
	ch := newChannel(c, chanType, c.nextChan, 0, 0, maxChannelPkt)
	c.nextChan++
	c.channels[ch.id] = ch
	resultCh := make(chan openResult, 1)
	c.pendingOpens[ch.id] = resultCh
	c.mu.Unlock()

	var b bytes.Buffer
	b.WriteByte(msgChannelOpen)
	putString(&b, []byte(chanType))
	putUint32(&b, ch.id)
	putUint32(&b, initialWindow)
	putUint32(&b, maxChannelPkt)
	b.Write(extra)
	if err := c.writePacket(b.Bytes()); err != nil {
		c.removeChannel(ch.id)
		c.mu.Lock()
		delete(c.pendingOpens, ch.id)
		c.mu.Unlock()
		return nil, err
	}
	select {
	case res := <-resultCh:
		if res.err != nil {
			c.removeChannel(ch.id)
			return nil, res.err
		}
		ch.mu.Lock()
		ch.peerID = res.peerID
		ch.peerWindow = int64(res.window)
		if res.maxPkt > 0 && res.maxPkt <= maxPacketLen {
			ch.peerMaxPkt = res.maxPkt
		}
		ch.cond.Broadcast()
		ch.mu.Unlock()
		return ch, nil
	case <-time.After(30 * time.Second):
		c.removeChannel(ch.id)
		c.mu.Lock()
		delete(c.pendingOpens, ch.id)
		c.mu.Unlock()
		return nil, errors.New("ssh: channel open timed out")
	case <-c.done:
		return nil, errors.New("ssh: connection closed")
	}
}

func (c *conn) handleOpenResult(pkt []byte) {
	p := &parser{buf: pkt[1:]}
	recipient := p.uint32()
	var res openResult
	if pkt[0] == msgChannelOpenConf {
		res.peerID = p.uint32()
		res.window = p.uint32()
		res.maxPkt = p.uint32()
		if p.err != nil {
			res.err = errors.New("ssh: bad channel open confirmation")
		}
	} else {
		reason := p.uint32()
		msg := string(p.str())
		res.err = fmt.Errorf("ssh: channel open failed (%d): %s", reason, msg)
	}
	c.mu.Lock()
	resultCh, ok := c.pendingOpens[recipient]
	delete(c.pendingOpens, recipient)
	c.mu.Unlock()
	if ok {
		select {
		case resultCh <- res:
		default:
		}
	}
}

// --- direct-tcpip ------------------------------------------------------------

// openDirectTCPIP handles a direct-tcpip channel open (client -L/-D).
// The target is dialed asynchronously so a slow dial does not stall
// the serve loop; confirmation is sent once connected.
func (c *conn) openDirectTCPIP(sender, window, maxPkt uint32, p *parser,
	fail func(reason uint32, msg string)) {
	host := string(p.str())
	port := p.uint32()
	p.str()    // originator IP
	p.uint32() // originator port
	if p.err != nil {
		fail(1, "bad direct-tcpip request")
		return
	}
	if !c.srv.AllowDirectTCPIP || !c.forwardingPermitted() {
		fail(1, "TCP forwarding not allowed")
		return
	}
	ch, reason, msg := c.registerChannel("direct-tcpip", sender, window, maxPkt)
	if ch == nil {
		fail(reason, msg)
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	go func() {
		nc, err := c.dialTarget(addr)
		if err != nil {
			c.removeChannel(ch.id)
			fail(2, "connect failed: "+err.Error())
			return
		}
		c.confirmChannel(ch)
		proxyChannel(ch, nc)
	}()
}

// proxyChannel copies between a channel and a TCP connection with
// half-close semantics in both directions.
func proxyChannel(ch *Channel, nc net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(nc, ch)
		if cw, ok := nc.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(ch, nc)
		ch.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
	nc.Close()
	ch.Close()
}

// --- agent forwarding --------------------------------------------------------

// AgentForwarded reports whether the client requested agent forwarding
// on this channel and it was accepted.
func (ch *Channel) AgentForwarded() bool {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return ch.agentForwarded
}

// DialAgent opens a connection to the client's SSH agent over an
// auth-agent@openssh.com channel. The client must have requested agent
// forwarding on this channel (ssh -A) and the server must allow it
// (Server.AllowAgentForwarding). The returned connection speaks the
// SSH agent protocol; deadlines are accepted but not enforced.
func (ch *Channel) DialAgent() (net.Conn, error) {
	if !ch.AgentForwarded() {
		return nil, errors.New("ssh: agent forwarding not requested on this channel")
	}
	agentCh, err := ch.conn.openChannelToClient("auth-agent@openssh.com", nil)
	if err != nil {
		return nil, err
	}
	return &channelConn{ch: agentCh}, nil
}

// channelConn adapts a Channel to net.Conn.
type channelConn struct{ ch *Channel }

func (c *channelConn) Read(p []byte) (int, error)  { return c.ch.Read(p) }
func (c *channelConn) Write(p []byte) (int, error) { return c.ch.Write(p) }
func (c *channelConn) Close() error                { return c.ch.Close() }
func (c *channelConn) CloseWrite() error           { return c.ch.CloseWrite() }
func (c *channelConn) LocalAddr() net.Addr         { return channelAddr{"ssh", "local"} }
func (c *channelConn) RemoteAddr() net.Addr        { return channelAddr{"ssh", "remote"} }

// Deadlines are not enforced on channel connections.
func (c *channelConn) SetDeadline(time.Time) error      { return nil }
func (c *channelConn) SetReadDeadline(time.Time) error  { return nil }
func (c *channelConn) SetWriteDeadline(time.Time) error { return nil }

type channelAddr struct{ network, addr string }

func (a channelAddr) Network() string { return a.network }
func (a channelAddr) String() string  { return a.addr }
