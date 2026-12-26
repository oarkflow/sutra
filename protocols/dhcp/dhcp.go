// Package dhcp is a DHCPv4 (RFC 2131) subset: BOOTP fixed-format packet
// codec with magic cookie and TLV options, Discover/Offer builders, a UDP
// server, and (lease.go) relay-agent giaddr/option-82 handling,
// DECLINE/RELEASE/INFORM, and an in-memory lease-table pool server.
// DHCPv6 (Solicit/Advertise/Request/Reply/Renew/Release, IA_NA, DUID,
// lease table) lives in dhcpv6.go. Honest limits: leases are not
// persisted, replies are unicast to the datagram sender rather than
// broadcast or to giaddr:67, option overload (file/sname) not decoded.
package dhcp

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `// tier: B; oracle: RFC 2131/2132, dhclient captures
protocol dhcp {
  version "2131"
  bearer udp
  security none
  framing fixed_plus_tlv
  map discover -> lease.request
  map request -> lease.request
}
`

// MagicCookie precedes the options field.
const MagicCookie = 0x63825363

// Message types (option 53).
const (
	Discover = 1
	Offer    = 2
	Request  = 3
	Decline  = 4
	Ack      = 5
	Nak      = 6
	Release  = 7
	Inform   = 8
)

// Common option codes.
const (
	OptSubnetMask  = 1
	OptRouter      = 3
	OptDNS         = 6
	OptRequestedIP = 50
	OptLeaseTime   = 51
	OptMessageType = 53
	OptServerID    = 54
	OptParamList   = 55
	OptClientID    = 61
	OptEnd         = 255
	OptPad         = 0
)

// Packet is a DHCPv4/BOOTP packet.
type Packet struct {
	Op      uint8 // 1=request, 2=reply
	Htype   uint8 // 1=Ethernet
	Hlen    uint8
	Hops    uint8
	XID     uint32
	Secs    uint16
	Flags   uint16 // 0x8000 = broadcast
	Ciaddr  net.IP
	Yiaddr  net.IP
	Siaddr  net.IP
	Giaddr  net.IP
	Chaddr  net.HardwareAddr // client hardware address (padded to 16 on wire)
	Sname   string           // 64 bytes
	File    string           // 128 bytes
	Options map[uint8][]byte
	Order   []uint8 // option codes in wire/insertion order
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: dhcp: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// SetOption sets an option, recording insertion order.
func (p *Packet) SetOption(code uint8, value []byte) {
	if p.Options == nil {
		p.Options = map[uint8][]byte{}
	}
	if _, ok := p.Options[code]; !ok {
		p.Order = append(p.Order, code)
	}
	p.Options[code] = append([]byte(nil), value...)
}

// MessageType returns option 53, or 0 if absent.
func (p *Packet) MessageType() uint8 {
	if v := p.Options[OptMessageType]; len(v) == 1 {
		return v[0]
	}
	return 0
}

func ip4(b []byte) net.IP {
	if ip := net.IP(b).To4(); ip != nil {
		return append(net.IP(nil), ip...)
	}
	return net.IPv4zero
}

func putIP(dst []byte, ip net.IP) {
	if v4 := ip.To4(); v4 != nil {
		copy(dst, v4)
	}
}

// Encode encodes the packet (236-byte fixed part + cookie + options + End,
// padded to at least 300 bytes total as many clients expect).
func Encode(p *Packet) ([]byte, error) {
	if p == nil {
		return nil, malformed("nil packet")
	}
	if len(p.Chaddr) > 16 {
		return nil, malformed("chaddr too long")
	}
	b := make([]byte, 240)
	b[0], b[1], b[2], b[3] = p.Op, p.Htype, p.Hlen, p.Hops
	binary.BigEndian.PutUint32(b[4:], p.XID)
	binary.BigEndian.PutUint16(b[8:], p.Secs)
	binary.BigEndian.PutUint16(b[10:], p.Flags)
	putIP(b[12:], p.Ciaddr)
	putIP(b[16:], p.Yiaddr)
	putIP(b[20:], p.Siaddr)
	putIP(b[24:], p.Giaddr)
	copy(b[28:44], p.Chaddr)
	copy(b[44:108], p.Sname)
	copy(b[108:236], p.File)
	binary.BigEndian.PutUint32(b[236:], MagicCookie)
	seen := map[uint8]bool{}
	writeOpt := func(code uint8) error {
		v, ok := p.Options[code]
		if !ok || seen[code] {
			return nil
		}
		seen[code] = true
		if len(v) > 255 {
			return malformed("option %d too long", code)
		}
		b = append(b, code, byte(len(v)))
		b = append(b, v...)
		return nil
	}
	for _, code := range p.Order {
		if err := writeOpt(code); err != nil {
			return nil, err
		}
	}
	for code := range p.Options {
		if err := writeOpt(code); err != nil {
			return nil, err
		}
	}
	b = append(b, OptEnd)
	for len(b) < 300 {
		b = append(b, OptPad)
	}
	return b, nil
}

// Decode parses a DHCP packet, validating the magic cookie and option TLVs.
func Decode(b []byte) (*Packet, error) {
	if len(b) < 240 {
		return nil, malformed("packet too short (%d < 240)", len(b))
	}
	if cookie := binary.BigEndian.Uint32(b[236:]); cookie != MagicCookie {
		return nil, malformed("bad magic cookie %#08x", cookie)
	}
	p := &Packet{
		Op: b[0], Htype: b[1], Hlen: b[2], Hops: b[3],
		XID: binary.BigEndian.Uint32(b[4:]), Secs: binary.BigEndian.Uint16(b[8:]),
		Flags:  binary.BigEndian.Uint16(b[10:]),
		Ciaddr: ip4(b[12:16]), Yiaddr: ip4(b[16:20]), Siaddr: ip4(b[20:24]), Giaddr: ip4(b[24:28]),
		Sname: trimZero(b[44:108]), File: trimZero(b[108:236]),
		Options: map[uint8][]byte{},
	}
	hlen := int(p.Hlen)
	if hlen > 16 {
		return nil, malformed("hlen %d > 16", hlen)
	}
	if hlen > 0 {
		p.Chaddr = append(net.HardwareAddr(nil), b[28:28+hlen]...)
	}
	opts := b[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		i++
		if code == OptPad {
			continue
		}
		if code == OptEnd {
			break
		}
		if i >= len(opts) {
			return nil, malformed("truncated option %d length", code)
		}
		l := int(opts[i])
		i++
		if i+l > len(opts) {
			return nil, malformed("option %d length %d exceeds packet", code, l)
		}
		p.SetOption(code, opts[i:i+l])
		i += l
	}
	return p, nil
}

func trimZero(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// NewDiscover builds a DHCPDISCOVER for mac with transaction id xid.
func NewDiscover(mac net.HardwareAddr, xid uint32) *Packet {
	p := &Packet{Op: 1, Htype: 1, Hlen: uint8(len(mac)), XID: xid,
		Flags: 0x8000, Chaddr: mac, Ciaddr: net.IPv4zero, Yiaddr: net.IPv4zero,
		Siaddr: net.IPv4zero, Giaddr: net.IPv4zero}
	p.SetOption(OptMessageType, []byte{Discover})
	p.SetOption(OptParamList, []byte{OptSubnetMask, OptRouter, OptDNS})
	return p
}

// MakeOffer builds a DHCPOFFER answering discover, offering yiaddr from
// serverIP with a /24 mask, router/DNS = serverIP, 1h lease. For a Request
// it builds an Ack instead (same fields, type 5).
func MakeOffer(req *Packet, yiaddr, serverIP net.IP) *Packet {
	msgType := byte(Offer)
	if req.MessageType() == Request {
		msgType = Ack
	}
	p := &Packet{Op: 2, Htype: req.Htype, Hlen: req.Hlen, XID: req.XID,
		Flags: req.Flags, Yiaddr: yiaddr, Siaddr: serverIP, Giaddr: req.Giaddr,
		Chaddr: req.Chaddr, Ciaddr: net.IPv4zero}
	p.SetOption(OptMessageType, []byte{msgType})
	p.SetOption(OptServerID, ipBytes(serverIP))
	lease := make([]byte, 4)
	binary.BigEndian.PutUint32(lease, uint32(time.Hour/time.Second))
	p.SetOption(OptLeaseTime, lease)
	p.SetOption(OptSubnetMask, []byte{255, 255, 255, 0})
	p.SetOption(OptRouter, ipBytes(serverIP))
	p.SetOption(OptDNS, ipBytes(serverIP))
	echoRelay(req, p)
	return p
}

func ipBytes(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return append([]byte(nil), v4...)
	}
	return []byte{0, 0, 0, 0}
}

// Options configures ServeUDP.
type Options struct {
	OfferIP  net.IP // default 192.168.1.100 (single-address mode)
	ServerIP net.IP // default 192.168.1.1
	// Table, or PoolStart/PoolEnd, enables lease-table server mode
	// (Discover/Request/Decline/Release/Inform over a pool). In this
	// mode handler Reply.Args address overrides do not apply.
	Table         *LeaseTable
	PoolStart     net.IP
	PoolEnd       net.IP
	LeaseDuration time.Duration // pool mode; default 1h
}

// ServeUDP binds addr and answers Discover with Offer and Request with Ack
// in a goroutine until the conn is closed. If h is non-nil it receives a
// lease.request interaction; Reply.Args[0], if a valid IPv4 string,
// overrides the offered address; a handler error drops the request.
func ServeUDP(addr string, h kernel.Handler, opts *Options) (*net.UDPConn, error) {
	offerIP, serverIP := net.IPv4(192, 168, 1, 100), net.IPv4(192, 168, 1, 1)
	var server *Server
	if opts != nil {
		if opts.OfferIP != nil {
			offerIP = opts.OfferIP
		}
		if opts.ServerIP != nil {
			serverIP = opts.ServerIP
		}
		table := opts.Table
		if table == nil && opts.PoolStart != nil && opts.PoolEnd != nil {
			var err error
			if table, err = NewLeaseTable(opts.PoolStart, opts.PoolEnd, opts.LeaseDuration); err != nil {
				return nil, err
			}
		}
		if table != nil {
			server = &Server{Table: table, ServerIP: serverIP}
		}
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var out []byte
			if server != nil {
				out = processDatagramServer(buf[:n], h, server)
			} else {
				out = processDatagram(buf[:n], h, offerIP, serverIP)
			}
			if out != nil {
				_, _ = conn.WriteToUDP(out, src)
			}
		}
	}()
	return conn, nil
}

// processDatagram maps one Discover/Request datagram to Offer/Ack bytes,
// or nil to drop.
func processDatagram(raw []byte, h kernel.Handler, offerIP, serverIP net.IP) []byte {
	req, err := Decode(raw)
	if err != nil || req.Op != 1 {
		return nil
	}
	if mt := req.MessageType(); mt != Discover && mt != Request && mt != Inform {
		return nil // Decline/Release need a lease table to mean anything
	}
	if req.MessageType() == Inform {
		// Configuration only: yiaddr zero, no lease time.
		srv := &Server{ServerIP: serverIP} // Table unused: no lease time on INFORM
		out, err := Encode(srv.configPacket(req, Ack, net.IPv4zero, false))
		if err != nil {
			return nil
		}
		return out
	}
	yiaddr := offerIP
	if h != nil {
		reply, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "dhcp", Kind: kernel.KindLease, Operation: "lease.request",
			Target: req.Chaddr.String(),
			Metadata: map[string]string{
				"xid": fmt.Sprint(req.XID), "message_type": fmt.Sprint(req.MessageType()),
			},
		})
		if err != nil {
			return nil
		}
		if reply != nil && len(reply.Args) > 0 {
			if ip := net.ParseIP(reply.Args[0]); ip != nil && ip.To4() != nil {
				yiaddr = ip
			}
		}
	}
	out, err := Encode(MakeOffer(req, yiaddr, serverIP))
	if err != nil {
		return nil
	}
	return out
}

// processDatagramServer drives the lease-table Server; the handler (if
// any) is notified per packet and an error drops it.
func processDatagramServer(raw []byte, h kernel.Handler, server *Server) []byte {
	req, err := Decode(raw)
	if err != nil || req.Op != 1 {
		return nil
	}
	if h != nil {
		if _, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "dhcp", Kind: kernel.KindLease, Operation: "lease.request",
			Target: req.Chaddr.String(),
			Metadata: map[string]string{
				"xid": fmt.Sprint(req.XID), "message_type": fmt.Sprint(req.MessageType()),
				"giaddr": req.Giaddr.String(),
			},
		}); err != nil {
			return nil
		}
	}
	resp := server.HandlePacket(req)
	if resp == nil {
		return nil
	}
	out, err := Encode(resp)
	if err != nil {
		return nil
	}
	return out
}
