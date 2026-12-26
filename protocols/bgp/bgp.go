// Package bgp implements a subset of BGP-4 (RFC 4271): the OPEN, UPDATE,
// NOTIFICATION and KEEPALIVE message codec and a session server that
// completes the OPEN/KEEPALIVE handshake and echoes KEEPALIVEs.
//
// Path attributes (ORIGIN/AS_PATH/NEXT_HOP/MED/LOCAL_PREF/communities),
// prefixes, NOTIFICATION codes and a small route Table live in attrs.go /
// rib.go; the server can fold UPDATEs into a Table (Options.Table).
//
// Adj-RIB-Out + export policy, a fuller best-path process, route
// reflection and graceful restart live in rib.go/rib_out.go.
// Honest subset: no MP-BGP semantics (IPv6
// NLRI in MP_REACH_NLRI is preserved raw, not interpreted), no
// capabilities negotiation in the session server beyond preserving
// optional-parameter bytes (capability codecs exist; AS4 must still be
// declared via Options.FourByteAS, not negotiated), no
// MD5/TCP-AO, no hold-timer enforcement, and the 4096-byte classic
// message limit (no extended-message support). NOTIFICATION is sent for
// a bad OPEN version and for messages before OPEN; other malformed input
// just closes the connection. It is a wire/session subset, not a
// compliant BGP speaker.
package bgp

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: GoBGP, FRRouting bgpd, raw-wire tests
protocol bgp {
  version "4"
  bearer tcp:179
  security none | tcp_ao_native
  framing marker16_length_u16be_type_u8
  message open { version u8; asn u16be; hold_time u16be; router_id ipv4; opt_params opaque }
  message update { withdrawn opaque; path_attrs opaque; nlri opaque }
  message keepalive {}
  message notification { code u8; subcode u8; data opaque }
  map open -> session.open
  map keepalive -> session.keepalive
  map update -> routing.update
  compliance { max_message: 4096 }
}
`

// Message types (RFC 4271 section 4.1).
const (
	TypeOpen         = 1
	TypeUpdate       = 2
	TypeNotification = 3
	TypeKeepalive    = 4
)

// HeaderLen is marker(16) + length(2) + type(1).
const HeaderLen = 19

// MaxMessageLen is the classic BGP message size limit.
const MaxMessageLen = 4096

// Open is the OPEN message body.
type Open struct {
	Version   uint8
	ASN       uint16 // 2-byte AS; AS4 travels in a capability we preserve raw
	HoldTime  uint16 // seconds
	RouterID  [4]byte
	OptParams []byte // raw optional parameters
}

// Update is the UPDATE message body split into its three raw sections.
// Prefix/attribute semantics are deliberately not interpreted.
type Update struct {
	Withdrawn []byte // raw withdrawn-route prefixes
	PathAttrs []byte // raw path attributes
	NLRI      []byte // raw network-layer reachability information
}

// Notification is the NOTIFICATION message body.
type Notification struct {
	Code    uint8
	Subcode uint8
	Data    []byte
}

// Message is one BGP message. Exactly one of Open/Update/Notification is
// set for those types; KEEPALIVE has no body.
type Message struct {
	Type         uint8
	Open         *Open
	Update       *Update
	Notification *Notification
}

// EncodeMessage serializes m, including the 16-byte all-ones marker.
func EncodeMessage(m *Message) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil bgp message", kernel.ErrMalformed)
	}
	var body []byte
	switch m.Type {
	case TypeOpen:
		if m.Open == nil {
			return nil, fmt.Errorf("%w: OPEN without body", kernel.ErrMalformed)
		}
		o := m.Open
		if len(o.OptParams) > 255 {
			return nil, fmt.Errorf("%w: optional parameters too long", kernel.ErrTooLarge)
		}
		body = make([]byte, 10, 10+len(o.OptParams))
		body[0] = o.Version
		binary.BigEndian.PutUint16(body[1:3], o.ASN)
		binary.BigEndian.PutUint16(body[3:5], o.HoldTime)
		copy(body[5:9], o.RouterID[:])
		body[9] = uint8(len(o.OptParams))
		body = append(body, o.OptParams...)
	case TypeUpdate:
		if m.Update == nil {
			return nil, fmt.Errorf("%w: UPDATE without body", kernel.ErrMalformed)
		}
		u := m.Update
		if len(u.Withdrawn) > 0xffff || len(u.PathAttrs) > 0xffff {
			return nil, fmt.Errorf("%w: UPDATE section too long", kernel.ErrTooLarge)
		}
		body = make([]byte, 0, 4+len(u.Withdrawn)+len(u.PathAttrs)+len(u.NLRI))
		body = binary.BigEndian.AppendUint16(body, uint16(len(u.Withdrawn)))
		body = append(body, u.Withdrawn...)
		body = binary.BigEndian.AppendUint16(body, uint16(len(u.PathAttrs)))
		body = append(body, u.PathAttrs...)
		body = append(body, u.NLRI...)
	case TypeNotification:
		if m.Notification == nil {
			return nil, fmt.Errorf("%w: NOTIFICATION without body", kernel.ErrMalformed)
		}
		body = append([]byte{m.Notification.Code, m.Notification.Subcode}, m.Notification.Data...)
	case TypeKeepalive:
		// No body.
	default:
		return nil, fmt.Errorf("%w: unknown bgp message type %d", kernel.ErrMalformed, m.Type)
	}
	total := HeaderLen + len(body)
	if total > MaxMessageLen {
		return nil, fmt.Errorf("%w: bgp message %d bytes exceeds %d", kernel.ErrTooLarge, total, MaxMessageLen)
	}
	out := make([]byte, HeaderLen, total)
	for i := 0; i < 16; i++ {
		out[i] = 0xff
	}
	binary.BigEndian.PutUint16(out[16:18], uint16(total))
	out[18] = m.Type
	return append(out, body...), nil
}

// DecodeMessage parses exactly one message from b. Trailing bytes are an
// error; use ReadMessage for streams.
func DecodeMessage(b []byte) (*Message, error) {
	if len(b) < HeaderLen {
		return nil, fmt.Errorf("%w: bgp message shorter than header", kernel.ErrMalformed)
	}
	for i := 0; i < 16; i++ {
		if b[i] != 0xff {
			return nil, fmt.Errorf("%w: bad bgp marker", kernel.ErrMalformed)
		}
	}
	length := int(binary.BigEndian.Uint16(b[16:18]))
	if length < HeaderLen || length > MaxMessageLen {
		return nil, fmt.Errorf("%w: bad bgp length %d", kernel.ErrMalformed, length)
	}
	if len(b) != length {
		return nil, fmt.Errorf("%w: bgp length %d, buffer %d", kernel.ErrMalformed, length, len(b))
	}
	return parseBody(b[18], b[HeaderLen:])
}

func parseBody(typ uint8, body []byte) (*Message, error) {
	m := &Message{Type: typ}
	switch typ {
	case TypeOpen:
		if len(body) < 10 {
			return nil, fmt.Errorf("%w: short OPEN", kernel.ErrMalformed)
		}
		o := &Open{Version: body[0], ASN: binary.BigEndian.Uint16(body[1:3]),
			HoldTime: binary.BigEndian.Uint16(body[3:5])}
		copy(o.RouterID[:], body[5:9])
		optLen := int(body[9])
		if len(body)-10 < optLen {
			return nil, fmt.Errorf("%w: OPEN optional parameters truncated", kernel.ErrMalformed)
		}
		o.OptParams = append([]byte(nil), body[10:10+optLen]...)
		m.Open = o
	case TypeUpdate:
		if len(body) < 4 {
			return nil, fmt.Errorf("%w: short UPDATE", kernel.ErrMalformed)
		}
		wLen := int(binary.BigEndian.Uint16(body[0:2]))
		if len(body) < 2+wLen+2 {
			return nil, fmt.Errorf("%w: UPDATE withdrawn routes truncated", kernel.ErrMalformed)
		}
		rest := body[2+wLen:]
		aLen := int(binary.BigEndian.Uint16(rest[0:2]))
		if len(rest) < 2+aLen {
			return nil, fmt.Errorf("%w: UPDATE path attributes truncated", kernel.ErrMalformed)
		}
		m.Update = &Update{
			Withdrawn: append([]byte(nil), body[2:2+wLen]...),
			PathAttrs: append([]byte(nil), rest[2:2+aLen]...),
			NLRI:      append([]byte(nil), rest[2+aLen:]...),
		}
	case TypeNotification:
		if len(body) < 2 {
			return nil, fmt.Errorf("%w: short NOTIFICATION", kernel.ErrMalformed)
		}
		m.Notification = &Notification{Code: body[0], Subcode: body[1],
			Data: append([]byte(nil), body[2:]...)}
	case TypeKeepalive:
		if len(body) != 0 {
			return nil, fmt.Errorf("%w: KEEPALIVE with body", kernel.ErrMalformed)
		}
	default:
		return nil, fmt.Errorf("%w: unknown bgp message type %d", kernel.ErrMalformed, typ)
	}
	return m, nil
}

// ReadMessage reads one message from a stream.
func ReadMessage(r io.Reader) (*Message, error) {
	hdr := make([]byte, HeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	for i := 0; i < 16; i++ {
		if hdr[i] != 0xff {
			return nil, fmt.Errorf("%w: bad bgp marker", kernel.ErrMalformed)
		}
	}
	length := int(binary.BigEndian.Uint16(hdr[16:18]))
	if length < HeaderLen || length > MaxMessageLen {
		return nil, fmt.Errorf("%w: bad bgp length %d", kernel.ErrMalformed, length)
	}
	body := make([]byte, length-HeaderLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return parseBody(hdr[18], body)
}

// WriteMessage encodes and writes one message.
func WriteMessage(w io.Writer, m *Message) error {
	b, err := EncodeMessage(m)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Options configures the session server.
type Options struct {
	ASN      uint16  // default 65000 (private AS)
	HoldTime uint16  // seconds, default 90
	RouterID [4]byte // default 127.0.0.1
	// ReadTimeout bounds each read; zero means no deadline. Default 0
	// because a real session is long-lived; tests set their own deadlines
	// on the client side.
	ReadTimeout time.Duration
	// Table, if non-nil, receives every UPDATE from established peers
	// (keyed by peer router-id) and has the peer's routes removed when
	// the session ends. Parse failures are reported to the handler
	// metadata as table_error and otherwise ignored (no NOTIFICATION;
	// see package doc).
	Table *Table
	// FourByteAS declares that peers encode AS_PATH/AGGREGATOR ASNs in
	// 4 bytes (RFC 6793). It is not negotiated from OPEN capabilities.
	FourByteAS bool
}

func (o Options) withDefaults() Options {
	if o.ASN == 0 {
		o.ASN = 65000
	}
	if o.HoldTime == 0 {
		o.HoldTime = 90
	}
	if o.RouterID == ([4]byte{}) {
		o.RouterID = [4]byte{127, 0, 0, 1}
	}
	return o
}

// Serve binds addr and serves BGP sessions in a goroutine. On OPEN it
// replies OPEN + KEEPALIVE, echoes KEEPALIVEs, and forwards UPDATEs to h
// (if non-nil) as Operation "routing.update" with the raw sections in
// Metadata lengths and Body = path-attrs||NLRI. A NOTIFICATION or any
// malformed message ends the session. The caller closes the listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with explicit session parameters.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	opts = opts.withDefaults()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, opts)
		}
	}()
	return ln, nil
}

func serveConn(c net.Conn, h kernel.Handler, opts Options) {
	defer c.Close()
	peer := ""
	established := false
	defer func() {
		if opts.Table != nil && peer != "" {
			opts.Table.RemovePeer(peer)
		}
	}()
	for {
		if opts.ReadTimeout > 0 {
			_ = c.SetReadDeadline(time.Now().Add(opts.ReadTimeout))
		}
		m, err := ReadMessage(c)
		if err != nil {
			return
		}
		switch m.Type {
		case TypeOpen:
			if m.Open.Version != 4 {
				_ = WriteMessage(c, NewNotification(NotifyOpenMessage,
					NotifySubUnsupportedVersion, []byte{4}))
				return
			}
			peer = net.IP(m.Open.RouterID[:]).String()
			own := &Message{Type: TypeOpen, Open: &Open{
				Version: 4, ASN: opts.ASN, HoldTime: opts.HoldTime, RouterID: opts.RouterID}}
			if err := WriteMessage(c, own); err != nil {
				return
			}
			if err := WriteMessage(c, &Message{Type: TypeKeepalive}); err != nil {
				return
			}
			established = true
			if h != nil {
				_, _ = h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "bgp", Kind: kernel.KindSession, Operation: "session.open",
					Target: peer, Principal: peer,
					Metadata: map[string]string{
						"peer_asn": fmt.Sprint(m.Open.ASN), "hold_time": fmt.Sprint(m.Open.HoldTime)}})
			}
		case TypeKeepalive:
			if !established {
				_ = WriteMessage(c, NewNotification(NotifyFSMError,
					NotifySubFSMUnexpectedOpenSent, nil))
				return
			}
			if err := WriteMessage(c, &Message{Type: TypeKeepalive}); err != nil {
				return
			}
		case TypeUpdate:
			if !established {
				_ = WriteMessage(c, NewNotification(NotifyFSMError,
					NotifySubFSMUnexpectedOpenSent, nil))
				return
			}
			meta := map[string]string{
				"withdrawn_len":  fmt.Sprint(len(m.Update.Withdrawn)),
				"path_attrs_len": fmt.Sprint(len(m.Update.PathAttrs)),
				"nlri_len":       fmt.Sprint(len(m.Update.NLRI))}
			if opts.Table != nil {
				installed, withdrawn, err := opts.Table.ApplyRaw(peer, m.Update, opts.FourByteAS)
				if err != nil {
					meta["table_error"] = err.Error()
				} else {
					meta["routes_installed"] = fmt.Sprint(installed)
					meta["routes_withdrawn"] = fmt.Sprint(withdrawn)
				}
			}
			if h != nil {
				body := append(append([]byte(nil), m.Update.PathAttrs...), m.Update.NLRI...)
				_, _ = h.Handle(context.Background(), &kernel.Interaction{
					Protocol: "bgp", Kind: kernel.KindControl, Operation: "routing.update",
					Target: peer, Principal: peer, Body: body, Metadata: meta})
			}
		default: // NOTIFICATION and anything else ends the session
			return
		}
	}
}
