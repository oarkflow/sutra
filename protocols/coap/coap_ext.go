package coap

// v0.3.0 extensions: CoAP over DTLS (via protocols/dtls, PSK) and
// CoAP over TCP with BERT block-wise transfer (RFC 8323 subset).
//
// TCP subset: Len/TKL framing, CSM (Max-Message-Size +
// Block-Wise-Transfer), Ping/Pong (Custody echo), Release (reply +
// close), Abort (close). BERT Block1/Block2 (SZX 7, payloads of
// consecutive 1024-byte blocks) are translated onto the UDP
// block-wise machinery, so handler/ETag/precondition semantics are
// shared. Limits: no TLS/WebSocket transports, no extended token
// length (RFC 8974), Max-Message-Size is advertised but not
// enforced against peers, and Observe notifications over TCP are
// sent as plain messages (no CON retransmission — TCP is reliable).

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
	"github.com/oarkflow/sutra/protocols/dtls"
)

// ---- DTLS ----

// ServeDTLS starts a CoAP-over-DTLS server (PSK, via
// protocols/dtls). Caller closes the returned listener.
func ServeDTLS(addr string, h kernel.Handler, cfg *dtls.Config) (*dtls.Listener, error) {
	return ServeDTLSWithOptions(addr, h, Options{}, cfg)
}

// ServeDTLSPSK is ServeDTLS with a single pre-shared key.
func ServeDTLSPSK(addr string, h kernel.Handler, psk []byte, identity string) (*dtls.Listener, error) {
	return ServeDTLS(addr, h, &dtls.Config{PSK: psk, Identity: identity})
}

// ServeDTLSWithOptions is ServeDTLS with server Options.
func ServeDTLSWithOptions(addr string, h kernel.Handler, opts Options, cfg *dtls.Config) (*dtls.Listener, error) {
	if h == nil {
		return nil, errors.New("coap: nil handler")
	}
	if cfg == nil {
		return nil, errors.New("coap: ServeDTLS requires a dtls.Config")
	}
	ln, err := dtls.Listen(addr, cfg)
	if err != nil {
		return nil, err
	}
	s := &server{handler: h, opts: opts, observers: map[string][]*observer{}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveDTLSConn(s, conn)
		}
	}()
	return ln, nil
}

func serveDTLSConn(s *server, conn *dtls.Conn) {
	defer conn.Close()
	addr, _ := conn.RemoteAddr().(*net.UDPAddr)
	if addr == nil {
		addr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		data := append([]byte(nil), buf[:n]...)
		s.handleDatagram(data, addr, func(resp []byte) {
			conn.Write(resp)
		})
	}
}

// GetDTLS performs a DTLS GET with CON retransmission.
func GetDTLS(addr, path string, cfg *dtls.Config) (int, []byte, error) {
	return doDTLS(addr, CodeGET, path, nil, cfg, ClientOptions{})
}

// PutDTLS performs a DTLS PUT with CON retransmission.
func PutDTLS(addr, path string, payload []byte, cfg *dtls.Config) (int, []byte, error) {
	return doDTLS(addr, CodePUT, path, payload, cfg, ClientOptions{})
}

func doDTLS(addr string, code int, path string, payload []byte, cfg *dtls.Config, o ClientOptions) (int, []byte, error) {
	conn, err := dtls.Dial(addr, cfg)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	t := &udpTransport{conn: conn, ackTimeout: o.ackTimeout(), maxRetransmit: o.maxRetransmit()}
	token, mid := randomTokenMID()
	m, err := t.roundTrip(buildRequest(code, mid, token, path, payload))
	if err != nil {
		return 0, nil, err
	}
	return m.code, m.payload, nil
}

// ---- CoAP over TCP (RFC 8323 subset) ----

type tcpMessage struct {
	code    int
	token   []byte
	options []option
	payload []byte
}

// encodeTCPMessage frames one message: Len counts options+payload
// (payload marker included), not header/code/token.
func encodeTCPMessage(code int, token []byte, opts []option, payload []byte) []byte {
	sorted := append([]option(nil), opts...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].num < sorted[j].num })
	var body []byte
	prev := 0
	for _, o := range sorted {
		var enc []byte
		enc, prev = encodeOption(o.num, o.val, prev)
		body = append(body, enc...)
	}
	if len(payload) > 0 {
		body = append(body, 0xFF)
		body = append(body, payload...)
	}
	var out []byte
	switch n := len(body); {
	case n < 13:
		out = append(out, byte(n)<<4|byte(len(token)))
	case n < 269:
		out = append(out, 13<<4|byte(len(token)), byte(n-13))
	case n < 65805:
		out = append(out, 14<<4|byte(len(token)), byte((n-269)>>8), byte(n-269))
	default:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n-65805))
		out = append(out, 15<<4|byte(len(token)))
		out = append(out, b[:]...)
	}
	out = append(out, byte(code))
	out = append(out, token...)
	return append(out, body...)
}

func readTCPMessage(r *bufio.Reader) (*tcpMessage, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	length := int(first >> 4)
	tkl := int(first & 0xF)
	if tkl > 8 {
		return nil, kernel.ErrMalformed
	}
	switch length {
	case 13:
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		length = int(b) + 13
	case 14:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		length = int(binary.BigEndian.Uint16(b[:])) + 269
	case 15:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		length = int(binary.BigEndian.Uint32(b[:])) + 65805
	}
	if length > 16<<20 {
		return nil, kernel.ErrTooLarge
	}
	code, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	token := make([]byte, tkl)
	if _, err := io.ReadFull(r, token); err != nil {
		return nil, err
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	opts, payload, err := parseOptions(body)
	if err != nil {
		return nil, err
	}
	return &tcpMessage{code: int(code), token: token, options: opts, payload: payload}, nil
}

// parseOptions decodes an options+payload section (shared format).
func parseOptions(body []byte) ([]option, []byte, error) {
	var opts []option
	optNum := 0
	pos := 0
	for pos < len(body) {
		if body[pos] == 0xFF {
			if pos+1 == len(body) {
				return nil, nil, kernel.ErrMalformed
			}
			return opts, append([]byte(nil), body[pos+1:]...), nil
		}
		delta := int(body[pos] >> 4)
		length := int(body[pos] & 0xF)
		pos++
		var err error
		delta, pos, err = extVal(body, pos, delta)
		if err != nil {
			return nil, nil, err
		}
		length, pos, err = extVal(body, pos, length)
		if err != nil {
			return nil, nil, err
		}
		if pos+length > len(body) {
			return nil, nil, kernel.ErrMalformed
		}
		optNum += delta
		opts = append(opts, option{optNum, append([]byte(nil), body[pos:pos+length]...)})
		pos += length
	}
	return opts, nil, nil
}

func csmOptions() []option {
	// Signaling option numbers: Max-Message-Size=2,
	// Block-Wise-Transfer=4 (empty value = BERT supported).
	return []option{{2, encodeUint(1 << 20)}, {4, nil}}
}

// ServeTCP starts a CoAP-over-TCP server (RFC 8323 subset incl.
// BERT). Caller closes the returned listener.
func ServeTCP(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if h == nil {
		return nil, errors.New("coap: nil handler")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{handler: h, opts: opts, observers: map[string][]*observer{}}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go (&tcpConn{nc: nc, srv: s}).serve()
		}
	}()
	return ln, nil
}

type tcpConn struct {
	nc  net.Conn
	srv *server
	wmu sync.Mutex
	mid uint16

	mu         sync.Mutex
	collecting bool
	collected  [][]byte
}

func (c *tcpConn) writeTCP(code int, token []byte, opts []option, payload []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.nc.Write(encodeTCPMessage(code, token, opts, payload))
}

// sendUDP is the processSend sender: translates UDP responses to
// TCP messages, or collects them during BERT translation.
func (c *tcpConn) sendUDP(resp []byte) {
	c.mu.Lock()
	if c.collecting {
		c.collected = append(c.collected, append([]byte(nil), resp...))
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	m, err := parse(resp)
	if err != nil || m.code == 0 {
		return // empty ACK has no TCP equivalent
	}
	c.writeTCP(m.code, m.token, m.options, m.payload)
}

func (c *tcpConn) collect(fn func()) [][]byte {
	c.mu.Lock()
	c.collecting = true
	c.collected = nil
	c.mu.Unlock()
	fn()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.collecting = false
	return c.collected
}

func (c *tcpConn) nextMID() uint16 {
	c.mid++
	return c.mid
}

func (c *tcpConn) serve() {
	defer c.nc.Close()
	addr, _ := c.nc.RemoteAddr().(*net.TCPAddr)
	udpAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}
	if addr != nil {
		udpAddr = &net.UDPAddr{IP: addr.IP, Port: addr.Port}
	}
	c.writeTCP(CodeCSM, nil, csmOptions(), nil)
	r := bufio.NewReader(c.nc)
	for {
		msg, err := readTCPMessage(r)
		if err != nil {
			return
		}
		switch msg.code {
		case CodeCSM, CodePong:
			continue
		case CodePing:
			var opts []option
			for _, o := range msg.options {
				if o.num == 2 { // Custody echo
					opts = append(opts, o)
				}
			}
			c.writeTCP(CodePong, msg.token, opts, nil)
			continue
		case CodeRelease:
			c.writeTCP(CodeRelease, nil, nil, nil)
			return
		case CodeAbort:
			return
		}
		if msg.code < 1 || msg.code > 31 {
			continue
		}
		c.handleRequest(msg, udpAddr)
	}
}

// bertBlock extracts a BERT (SZX 7) Block1/Block2 option, if any.
func bertBlock(opts []option, num int) (base int, more bool, found bool) {
	for _, o := range opts {
		if o.num != num {
			continue
		}
		v := decodeUint(o.val)
		if v&0x7 == 7 {
			return int(v >> 4), v&(1<<3) != 0, true
		}
	}
	return 0, false, false
}

func withoutOption(opts []option, num int) []option {
	var out []option
	for _, o := range opts {
		if o.num != num {
			out = append(out, o)
		}
	}
	return out
}

func bertOptionValue(num int, more bool) []byte {
	v := uint32(num)<<4 | 7
	if more {
		v |= 1 << 3
	}
	return encodeUint(v)
}

func (c *tcpConn) handleRequest(msg *tcpMessage, addr *net.UDPAddr) {
	// BERT Block1 upload: split payload into 1024-byte blocks and
	// feed the UDP Block1 machinery.
	if base, more, ok := bertBlock(msg.options, optBlock1); ok {
		payload := msg.payload
		chunks := [][]byte{}
		for len(payload) > 1024 {
			chunks = append(chunks, payload[:1024])
			payload = payload[1024:]
		}
		chunks = append(chunks, payload)
		opts := withoutOption(msg.options, optBlock1)
		var final [][]byte
		for i, chunk := range chunks {
			b := blockOption{num: base + i, more: i < len(chunks)-1 || more, szx: 6}
			chunkOpts := append(append([]option(nil), opts...),
				option{optBlock1, b.encode()})
			req := buildMsg(typeCON, msg.code, c.nextMID(), msg.token, chunkOpts, chunk)
			final = c.collect(func() { c.srv.processSend(req, addr, c.sendUDP) })
		}
		// Translate final response, converting Block1 to BERT form.
		for _, resp := range final {
			m, err := parse(resp)
			if err != nil || m.code == 0 {
				continue
			}
			ropts := withoutOption(m.options, optBlock1)
			ropts = append(ropts, option{optBlock1, bertOptionValue(base, more)})
			c.writeTCP(m.code, m.token, ropts, m.payload)
		}
		return
	}
	// BERT Block2 download: fetch 1024-byte blocks until complete,
	// combine into one BERT response.
	if base, _, ok := bertBlock(msg.options, optBlock2); ok {
		opts := withoutOption(msg.options, optBlock2)
		var body []byte
		var finalMsg *message
		for num := base; ; num++ {
			b := blockOption{num: num, szx: 6}
			reqOpts := append(append([]option(nil), opts...),
				option{optBlock2, b.encode()})
			req := buildMsg(typeCON, msg.code, c.nextMID(), msg.token, reqOpts, msg.payload)
			resps := c.collect(func() { c.srv.processSend(req, addr, c.sendUDP) })
			var m *message
			for _, resp := range resps {
				if parsed, err := parse(resp); err == nil && parsed.code != 0 {
					m = parsed
				}
			}
			if m == nil {
				return
			}
			finalMsg = m
			if m.code < 64 || m.code >= 96 {
				break
			}
			body = append(body, m.payload...)
			if len(body) > c.srv.maxPayload() {
				c.writeTCP(CodeRequestTooLarge, msg.token, nil, nil)
				return
			}
			if m.block2 == nil || !m.block2.more {
				break
			}
		}
		ropts := withoutOption(finalMsg.options, optBlock2)
		ropts = withoutOption(ropts, optSize2)
		if finalMsg.code >= 64 && finalMsg.code < 96 {
			ropts = append(ropts,
				option{optBlock2, bertOptionValue(base, false)},
				option{optSize2, encodeUint(uint32(len(body)))})
			c.writeTCP(finalMsg.code, msg.token, ropts, body)
		} else {
			c.writeTCP(finalMsg.code, msg.token, ropts, finalMsg.payload)
		}
		return
	}
	// Plain request: translate to a synthetic CON datagram.
	req := buildMsg(typeCON, msg.code, c.nextMID(), msg.token, msg.options, msg.payload)
	c.srv.processSend(req, addr, c.sendUDP)
}

// ---- TCP client ----

// TCPClient is a CoAP-over-TCP client connection.
type TCPClient struct {
	nc    net.Conn
	r     *bufio.Reader
	token uint32
}

// DialTCP connects and exchanges CSMs.
func DialTCP(addr string) (*TCPClient, error) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	cl := &TCPClient{nc: nc, r: bufio.NewReader(nc)}
	if _, err := nc.Write(encodeTCPMessage(CodeCSM, nil, csmOptions(), nil)); err != nil {
		nc.Close()
		return nil, err
	}
	msg, err := cl.readSignaling()
	if err != nil {
		nc.Close()
		return nil, err
	}
	if msg.code != CodeCSM {
		nc.Close()
		return nil, fmt.Errorf("coap: expected CSM, got code %d", msg.code)
	}
	return cl, nil
}

func (cl *TCPClient) readSignaling() (*tcpMessage, error) {
	for {
		msg, err := readTCPMessage(cl.r)
		if err != nil {
			return nil, err
		}
		if msg.code == CodePing {
			cl.nc.Write(encodeTCPMessage(CodePong, msg.token, msg.options, nil))
			continue
		}
		return msg, nil
	}
}

func (cl *TCPClient) nextToken() []byte {
	cl.token++
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], cl.token)
	return append([]byte(nil), b[:]...)
}

func pathOptions(path string) []option {
	var opts []option
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg != "" {
			opts = append(opts, option{optURIPath, []byte(seg)})
		}
	}
	return opts
}

// Request sends one request and waits for its response.
func (cl *TCPClient) Request(code int, path string, payload []byte, extra []option) (int, []byte, error) {
	token := cl.nextToken()
	opts := append(pathOptions(path), extra...)
	if _, err := cl.nc.Write(encodeTCPMessage(code, token, opts, payload)); err != nil {
		return 0, nil, err
	}
	for {
		msg, err := cl.readSignaling()
		if err != nil {
			return 0, nil, err
		}
		if msg.code >= 224 {
			continue // CSM/Pong etc.
		}
		return msg.code, msg.payload, nil
	}
}

// Ping sends a Ping with Custody and waits for Pong.
func (cl *TCPClient) Ping() error {
	token := cl.nextToken()
	if _, err := cl.nc.Write(encodeTCPMessage(CodePing, token,
		[]option{{2, nil}}, nil)); err != nil {
		return err
	}
	msg, err := readTCPMessage(cl.r)
	if err != nil {
		return err
	}
	if msg.code != CodePong {
		return fmt.Errorf("coap: expected Pong, got %d", msg.code)
	}
	return nil
}

// Close sends Release and closes.
func (cl *TCPClient) Close() error {
	cl.nc.Write(encodeTCPMessage(CodeRelease, nil, nil, nil))
	return cl.nc.Close()
}

// GetTCP performs a one-shot TCP GET.
func GetTCP(addr, path string) (int, []byte, error) {
	cl, err := DialTCP(addr)
	if err != nil {
		return 0, nil, err
	}
	defer cl.Close()
	return cl.Request(CodeGET, path, nil, nil)
}

// PutTCP performs a one-shot TCP PUT.
func PutTCP(addr, path string, payload []byte) (int, []byte, error) {
	cl, err := DialTCP(addr)
	if err != nil {
		return 0, nil, err
	}
	defer cl.Close()
	return cl.Request(CodePUT, path, payload, nil)
}

// PutBERT uploads payload with BERT Block1 (messages of up to 8
// consecutive 1024-byte blocks).
func PutBERT(addr, path string, payload []byte) (int, []byte, error) {
	cl, err := DialTCP(addr)
	if err != nil {
		return 0, nil, err
	}
	defer cl.Close()
	if len(payload) == 0 {
		return cl.Request(CodePUT, path, nil, nil)
	}
	sentBlocks := 0
	for sent := 0; sent < len(payload); {
		end := min(sent+8*1024, len(payload))
		more := end < len(payload)
		extra := []option{{optBlock1, bertOptionValue(sentBlocks, more)}}
		if sent == 0 {
			extra = append(extra, option{optSize1, encodeUint(uint32(len(payload)))})
		}
		code, resp, err := cl.Request(CodePUT, path, payload[sent:end], extra)
		if err != nil {
			return 0, nil, err
		}
		if more && code != CodeContinue {
			return code, resp, fmt.Errorf("coap: BERT expected 2.31, got %d", code)
		}
		if !more {
			return code, resp, nil
		}
		sentBlocks += (end - sent + 1023) / 1024
		sent = end
	}
	return CodeChanged, nil, nil
}

// GetBERT downloads with a BERT Block2 request.
func GetBERT(addr, path string) (int, []byte, error) {
	cl, err := DialTCP(addr)
	if err != nil {
		return 0, nil, err
	}
	defer cl.Close()
	return cl.Request(CodeGET, path, nil,
		[]option{{optBlock2, bertOptionValue(0, false)}})
}
