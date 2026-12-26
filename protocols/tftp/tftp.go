// Package tftp implements a TFTP server over UDP: RRQ/WRQ with DATA/ACK
// stop-and-wait (RFC 1350), octet mode, ERROR packets, and option
// extensions blksize (RFC 2348), timeout and tsize (RFC 2349) negotiated
// via OACK (RFC 2347). netascii mode translates CRLF<->LF and CR NUL<->CR
// in both directions. By default replies come from the server port on a
// connected socket rather than a fresh TID (documented deviation;
// standard clients accept this, and it works in sandboxes that only
// permit replies from the contacted port); set Options.SeparateTID for
// RFC 1350 behaviour where each transfer is served from a new ephemeral
// port (the TID) and the client must reply to that port. Unknown or
// malformed options fail with ERROR code 8.
package tftp

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol tftp {
  bearer udp
  framing fixed { opcode: u16be, block: u16be, data: bytes[512] }
  reliability { ack: stop_and_wait, retransmit: timer }
  map RRQ -> file.read
  map WRQ -> file.write
}`

const (
	opRRQ   = 1
	opWRQ   = 2
	opDATA  = 3
	opACK   = 4
	opERROR = 5
	opOACK  = 6
)

type Options struct {
	MaxBody int
	Timeout time.Duration // per-block retransmit timeout
	Retries int
	// SeparateTID serves each transfer from a new ephemeral UDP port
	// (RFC 1350 TID change): the first reply (DATA/ACK/OACK/ERROR)
	// comes from that port and the client must continue there.
	// Default false keeps replies on the server port.
	SeparateTID bool
}

type server struct {
	h    kernel.Handler
	opts Options
	mu   sync.Mutex
	data map[string][]byte
}

// Serve binds a UDP socket and serves in a goroutine. Unlike TCP protocols
// it returns net.PacketConn (UDP has no Listener); caller closes it.
func Serve(addr string, h kernel.Handler) (net.PacketConn, error) {
	return ServeWithOptions(addr, h, Options{})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.PacketConn, error) {
	if opts.MaxBody <= 0 {
		opts.MaxBody = 64 << 20
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Retries <= 0 {
		opts.Retries = 5
	}
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	s := &server{h: h, opts: opts, data: map[string][]byte{}}
	go s.loop(pc)
	return pc, nil
}

func (s *server) loop(pc net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.transfer(pc.LocalAddr(), pkt, addr)
	}
}

// request is a parsed RRQ/WRQ including RFC 2347 options (lowercased keys,
// in wire order).
type request struct {
	op       int
	filename string
	mode     string
	optKeys  []string
	opts     map[string]string
}

func parseRequest(pkt []byte) (*request, error) {
	if len(pkt) < 4 {
		return nil, fmt.Errorf("short packet")
	}
	r := &request{op: int(binary.BigEndian.Uint16(pkt[:2])), opts: map[string]string{}}
	parts := strings.Split(string(pkt[2:]), "\x00")
	// Trailing NUL produces a final empty element; drop exactly one.
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) < 2 || parts[0] == "" {
		return nil, fmt.Errorf("malformed request")
	}
	r.filename, r.mode = parts[0], strings.ToLower(parts[1])
	rest := parts[2:]
	if len(rest)%2 != 0 {
		return nil, fmt.Errorf("malformed option list")
	}
	for i := 0; i < len(rest); i += 2 {
		k := strings.ToLower(rest[i])
		if k == "" {
			return nil, fmt.Errorf("empty option name")
		}
		if _, dup := r.opts[k]; dup {
			return nil, fmt.Errorf("duplicate option %q", k)
		}
		r.optKeys = append(r.optKeys, k)
		r.opts[k] = rest[i+1]
	}
	return r, nil
}

// negotiate validates requested options and returns the accepted set in
// request order plus the effective blksize/timeout. tsizeValue is the value
// to echo for tsize (file size for RRQ, client-declared size for WRQ).
func (s *server) negotiate(r *request, tsizeValue int64) (accepted [][2]string, blksize int, timeout time.Duration, err error) {
	blksize, timeout = 512, s.opts.Timeout
	for _, k := range r.optKeys {
		v := r.opts[k]
		switch k {
		case "blksize":
			n, e := strconv.Atoi(v)
			if e != nil || n < 8 || n > 65464 {
				return nil, 0, 0, fmt.Errorf("invalid blksize %q", v)
			}
			blksize = n
			accepted = append(accepted, [2]string{k, strconv.Itoa(n)})
		case "timeout":
			n, e := strconv.Atoi(v)
			if e != nil || n < 1 || n > 255 {
				return nil, 0, 0, fmt.Errorf("invalid timeout %q", v)
			}
			timeout = time.Duration(n) * time.Second
			accepted = append(accepted, [2]string{k, strconv.Itoa(n)})
		case "tsize":
			n, e := strconv.ParseInt(v, 10, 64)
			if e != nil || n < 0 {
				return nil, 0, 0, fmt.Errorf("invalid tsize %q", v)
			}
			accepted = append(accepted, [2]string{k, strconv.FormatInt(tsizeValue, 10)})
		default:
			return nil, 0, 0, fmt.Errorf("unsupported option %q", k)
		}
	}
	return accepted, blksize, timeout, nil
}

func oackPacket(accepted [][2]string) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, opOACK)
	for _, kv := range accepted {
		b = append(b, kv[0]...)
		b = append(b, 0)
		b = append(b, kv[1]...)
		b = append(b, 0)
	}
	return b
}

func errorPacket(code int, msg string) []byte {
	b := make([]byte, 4+len(msg)+1)
	binary.BigEndian.PutUint16(b[0:2], opERROR)
	binary.BigEndian.PutUint16(b[2:4], uint16(code))
	copy(b[4:], msg)
	return b
}

func ackPacket(block uint16) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:2], opACK)
	binary.BigEndian.PutUint16(b[2:4], block)
	return b
}

func (s *server) call(op, target string, body []byte) (*kernel.Reply, error) {
	return s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "tftp", Kind: kernel.KindDatagram, Operation: op,
		Target: target, Args: []string{target}, Body: body,
	})
}

func (s *server) readFile(name string) ([]byte, bool) {
	if s.h != nil {
		rep, err := s.call("file.read", name, nil)
		if err == nil && rep != nil && rep.Status != 404 {
			return rep.Body, true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[name]
	return append([]byte(nil), b...), ok
}

func (s *server) writeFile(name string, b []byte) {
	if s.h != nil {
		s.call("file.write", name, b)
	}
	s.mu.Lock()
	s.data[name] = append([]byte(nil), b...)
	s.mu.Unlock()
}

// dialTransfer creates the connected UDP socket a transfer runs on.
// Default: bound to the server address (SO_REUSEPORT where available) so
// replies come from the server port. SeparateTID: plain dial from an
// ephemeral port, which becomes the transfer's TID per RFC 1350; the
// client must address ACK/DATA to that port. Note some sandboxes/NATs
// only permit traffic with the originally contacted port, which is why
// SeparateTID is opt-in.
func (s *server) dialTransfer(local, client net.Addr) (net.Conn, error) {
	if s.opts.SeparateTID {
		return net.Dial("udp", client.String())
	}
	d := net.Dialer{LocalAddr: local, Control: reuseControl}
	conn, err := d.Dial("udp", client.String())
	if err != nil {
		// Fall back to an ephemeral TID socket.
		return net.Dial("udp", client.String())
	}
	return conn, nil
}

func (s *server) transfer(local net.Addr, pkt []byte, client net.Addr) {
	conn, err := s.dialTransfer(local, client)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		r, perr := parseRequest(pkt)
		if perr != nil || (r.op != opRRQ && r.op != opWRQ) {
			if perr != nil && r == nil {
				// Could be a malformed option list on a real request.
				if len(pkt) >= 2 {
					op := int(binary.BigEndian.Uint16(pkt[:2]))
					if op == opRRQ || op == opWRQ {
						conn.Write(errorPacket(8, "option negotiation failed: "+perr.Error()))
						return
					}
				}
			}
			conn.Write(errorPacket(4, "illegal TFTP operation"))
			return
		}
		if r.mode != "octet" && r.mode != "netascii" {
			conn.Write(errorPacket(4, "unsupported mode"))
			return
		}
		if r.op == opRRQ {
			data, ok := s.readFile(r.filename)
			if ok && r.mode == "netascii" {
				data = toNetascii(data)
			}
			if !ok {
				conn.Write(errorPacket(1, "file not found"))
			} else {
				accepted, blksize, timeout, nerr := s.negotiate(r, int64(len(data)))
				if nerr != nil {
					conn.Write(errorPacket(8, "option negotiation failed: "+nerr.Error()))
				} else if len(accepted) > 0 {
					if s.sendOACK(conn, accepted, timeout) {
						s.sendData(conn, data, blksize, timeout)
					}
				} else {
					s.sendData(conn, data, blksize, timeout)
				}
			}
		} else {
			// WRQ tsize: client declares the size; echo it back.
			var declared int64
			if v, ok := r.opts["tsize"]; ok {
				declared, _ = strconv.ParseInt(v, 10, 64)
			}
			accepted, blksize, timeout, nerr := s.negotiate(r, declared)
			if nerr != nil {
				conn.Write(errorPacket(8, "option negotiation failed: "+nerr.Error()))
			} else {
				initial := ackPacket(0)
				if len(accepted) > 0 {
					initial = oackPacket(accepted)
				}
				data, ok := s.recvData(conn, blksize, timeout, initial)
				if ok {
					if r.mode == "netascii" {
						data = fromNetascii(data)
					}
					s.writeFile(r.filename, data)
				}
			}
		}
		// Linger briefly: a follow-up request from this client may have
		// been queued on this connected socket instead of the listener.
		// Handle it here rather than dropping it on close.
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		pkt = append([]byte(nil), buf[:n]...)
	}
}

// sendOACK sends the OACK and waits for the client's ACK of block 0,
// retransmitting on timeout. Returns false if the client errors/aborts.
func (s *server) sendOACK(conn net.Conn, accepted [][2]string, timeout time.Duration) bool {
	pkt := oackPacket(accepted)
	for attempt := 0; attempt < s.opts.Retries; attempt++ {
		conn.Write(pkt)
		conn.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == opACK &&
			binary.BigEndian.Uint16(buf[2:4]) == 0 {
			return true
		}
		if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == opERROR {
			return false
		}
	}
	return false
}

func (s *server) sendData(conn net.Conn, data []byte, blksize int, timeout time.Duration) {
	block := uint16(1)
	offset := 0
	for {
		end := offset + blksize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		pkt := make([]byte, 4+len(chunk))
		binary.BigEndian.PutUint16(pkt[0:2], opDATA)
		binary.BigEndian.PutUint16(pkt[2:4], block)
		copy(pkt[4:], chunk)
		acked := false
		for attempt := 0; attempt < s.opts.Retries; attempt++ {
			conn.Write(pkt)
			conn.SetReadDeadline(time.Now().Add(timeout))
			buf := make([]byte, 2048)
			n, err := conn.Read(buf)
			if err != nil {
				continue
			}
			if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == opACK &&
				binary.BigEndian.Uint16(buf[2:4]) == block {
				acked = true
				break
			}
			if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == opERROR {
				return
			}
		}
		if !acked {
			return
		}
		if len(chunk) < blksize {
			return
		}
		offset = end
		block++
	}
}

// recvData receives a WRQ upload. initial is the packet that opens the
// transfer: ACK block 0, or an OACK when options were negotiated; it is
// retransmitted until DATA block 1 arrives.
func (s *server) recvData(conn net.Conn, blksize int, timeout time.Duration, initial []byte) ([]byte, bool) {
	ack := initial
	var data []byte
	expected := uint16(1)
	bufSize := blksize + 4
	if bufSize < 2048 {
		bufSize = 2048
	}
	for {
		acked := false
		for attempt := 0; attempt < s.opts.Retries; attempt++ {
			conn.Write(ack)
			conn.SetReadDeadline(time.Now().Add(timeout))
			buf := make([]byte, bufSize)
			n, err := conn.Read(buf)
			if err != nil {
				continue
			}
			if n >= 4 && binary.BigEndian.Uint16(buf[0:2]) == opERROR {
				return nil, false
			}
			if n < 4 || binary.BigEndian.Uint16(buf[0:2]) != opDATA {
				continue
			}
			blk := binary.BigEndian.Uint16(buf[2:4])
			if blk == expected {
				chunk := buf[4:n]
				data = append(data, chunk...)
				if len(data) > s.opts.MaxBody {
					conn.Write(errorPacket(3, "disk full"))
					return nil, false
				}
				ack = ackPacket(blk)
				expected++
				acked = true
				if len(chunk) < blksize {
					conn.Write(ack)
					return data, true
				}
				break
			}
			// Duplicate old block: re-ACK it.
			if blk == expected-1 {
				conn.Write(ackPacket(blk))
				continue
			}
		}
		if !acked {
			return nil, false
		}
	}
}
