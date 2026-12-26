package ntp

// Symmetric/client mode handling, Kiss-o'-Death replies (RFC 5905 §7.4),
// and the extension-field codec including NTS extension types (RFC 8915
// §5). NTS proper (NTS-KE over TLS, cookies, AES-SIV
// authenticator) is in nts.go/aessiv.go; requests carrying an NTS
// Authenticator are verified and answered authenticated when
// Options.NTSMasterKey is set, and dropped rather than answered
// unauthenticated when it is not. No clock discipline.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// NTP modes.
const (
	ModeReserved         = 0
	ModeSymmetricActive  = 1
	ModeSymmetricPassive = 2
	ModeClient           = 3
	ModeServer           = 4
	ModeBroadcast        = 5
)

// Kiss-o'-Death reference IDs (RFC 5905 §7.4).
const (
	KissRate = "RATE" // rate exceeded; back off
	KissDeny = "DENY" // access denied
	KissRstr = "RSTR" // access restricted
	KissStep = "STEP" // step time; re-resolve association
	KissAcst = "ACST" // association belongs to anycast server
	KissAuth = "AUTH" // authentication failed
	KissCryp = "CRYP" // cryptographic authentication/identification failed
	KissXerr = "XERR" // experimental field error
)

// Options configures ServeUDPWithOptions.
type Options struct {
	Stratum     uint8  // default 2
	ReferenceID uint32 // default "LOCL"
	// KissCode, if set, makes handler errors answer Kiss-o'-Death with
	// this code instead of dropping the request.
	KissCode string
	// NTSMasterKey enables authenticated NTS replies: requests
	// with an NTS Authenticator are verified against cookies
	// minted under this key (shared with the NTS-KE server) and
	// answered with a fresh-cookie Authenticator. Nil drops
	// authenticated requests (never answer them in the clear).
	NTSMasterKey []byte
}

// KissReply builds a Kiss-o'-Death packet: stratum 0, ReferenceID = code
// (ASCII, truncated/padded to 4), originate echoed, poll copied as the
// minimum-poll hint. Mode mirrors the request class: symmetric active
// gets symmetric passive, everything else server mode.
func KissReply(req *Packet, code string, now time.Time) *Packet {
	vn := req.Version
	if vn == 0 {
		vn = 4
	}
	mode := uint8(ModeServer)
	if req.Mode == ModeSymmetricActive {
		mode = ModeSymmetricPassive
	}
	var ref [4]byte
	copy(ref[:], code)
	ts := TimeToNTP(now)
	return &Packet{
		Version: vn, Mode: mode, Stratum: 0, Poll: req.Poll, Precision: -20,
		ReferenceID:   binary.BigEndian.Uint32(ref[:]),
		ReferenceTime: ts, OriginateTime: req.TransmitTime,
		ReceiveTime: ts, TransmitTime: ts,
	}
}

// IsKiss reports whether p is a Kiss-o'-Death packet and returns its code.
func IsKiss(p *Packet) (string, bool) {
	if p == nil || p.Stratum != 0 || (p.Mode != ModeServer && p.Mode != ModeSymmetricPassive) {
		return "", false
	}
	var ref [4]byte
	binary.BigEndian.PutUint32(ref[:], p.ReferenceID)
	code := string(ref[:])
	for len(code) > 0 && code[len(code)-1] == 0 {
		code = code[:len(code)-1]
	}
	return code, code != ""
}

// HandlePacket maps a request packet to a reply, or nil to drop:
// client (3) -> server (4), symmetric active (1) -> symmetric passive
// (2). Broadcast, reserved, server and symmetric-passive packets are not
// answered (they are not requests to this server).
func HandlePacket(req *Packet, now time.Time, opts *Options) *Packet {
	if req == nil || req.Version > 4 {
		return nil
	}
	var mode uint8
	switch req.Mode {
	case ModeClient:
		mode = ModeServer
	case ModeSymmetricActive:
		mode = ModeSymmetricPassive
	default:
		return nil
	}
	reply := ServerReply(req, now)
	reply.Mode = mode
	if opts != nil {
		if opts.Stratum != 0 {
			reply.Stratum = opts.Stratum
		}
		if opts.ReferenceID != 0 {
			reply.ReferenceID = opts.ReferenceID
		}
	}
	return reply
}

// --- Extension fields (RFC 5905 §7.5, RFC 8915 §5) ---

// Extension field types.
const (
	ExtNTSCookiePlaceholder = 0x0304
	ExtNTSUniqueID          = 0x0104
	ExtNTSCookie            = 0x0204
	ExtNTSAuthenticator     = 0x0404
)

// Extension is one NTP extension field. Value excludes the 4-byte header
// but, after DecodeWithExtensions, may include trailing zero padding
// (padding is indistinguishable from value zeroes); on the wire the field length (header+value+padding)
// is a multiple of 4 and at least 16 for NTS fields per RFC 8915, which
// this codec does not enforce beyond the multiple-of-4 rule.
type Extension struct {
	Type  uint16
	Value []byte
}

// ExtendedPacket is a packet plus extension fields.
type ExtendedPacket struct {
	Packet
	Extensions []Extension
}

// EncodeWithExtensions encodes the 48-byte packet followed by extensions.
func EncodeWithExtensions(p *Packet, exts []Extension) ([]byte, error) {
	out, err := Encode(p)
	if err != nil {
		return nil, err
	}
	for _, e := range exts {
		total := 4 + len(e.Value)
		total = (total + 3) &^ 3
		var head [4]byte
		binary.BigEndian.PutUint16(head[0:], e.Type)
		binary.BigEndian.PutUint16(head[2:], uint16(total))
		out = append(out, head[:]...)
		out = append(out, e.Value...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	return out, nil
}

// DecodeWithExtensions parses a packet with optional extension fields.
// Unlike Decode it accepts >48 bytes. A trailing legacy MAC (20/24 bytes,
// RFC 5905 §7.3) is not distinguished: it parses only if it happens to
// form valid extension fields, otherwise it errors.
func DecodeWithExtensions(b []byte) (*ExtendedPacket, error) {
	if len(b) < PacketSize {
		return nil, malformed("packet length %d < %d", len(b), PacketSize)
	}
	base, err := Decode(b[:PacketSize])
	if err != nil {
		return nil, err
	}
	ep := &ExtendedPacket{Packet: *base}
	rest := b[PacketSize:]
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, malformed("truncated extension header (%d bytes)", len(rest))
		}
		typ := binary.BigEndian.Uint16(rest)
		length := int(binary.BigEndian.Uint16(rest[2:]))
		if length < 4 || length%4 != 0 || length > len(rest) {
			return nil, malformed("extension %#04x length %d invalid", typ, length)
		}
		ep.Extensions = append(ep.Extensions, Extension{
			Type: typ, Value: append([]byte(nil), rest[4:length]...),
		})
		rest = rest[length:]
	}
	return ep, nil
}

// FindExtension returns the first extension of the given type, or nil.
func (ep *ExtendedPacket) FindExtension(typ uint16) *Extension {
	for i := range ep.Extensions {
		if ep.Extensions[i].Type == typ {
			return &ep.Extensions[i]
		}
	}
	return nil
}

// HasNTSAuthenticator reports whether the packet claims NTS protection.
// Such packets must not be answered without AEAD verification.
func (ep *ExtendedPacket) HasNTSAuthenticator() bool {
	return ep.FindExtension(ExtNTSAuthenticator) != nil
}

// OffsetDelay computes clock offset and round-trip delay from the four
// NTP timestamps (client send t1, server receive t2, server send t3,
// client receive t4), RFC 5905 §8.
func OffsetDelay(t1, t2, t3, t4 time.Time) (offset, delay time.Duration) {
	delay = t4.Sub(t1) - t3.Sub(t2)
	offset = (t2.Sub(t1) + t3.Sub(t4)) / 2
	return offset, delay
}

// ServeUDPWithOptions is ServeUDP with stratum/reference/Kiss options.
func ServeUDPWithOptions(addr string, h kernel.Handler, opts *Options) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 4096) // room for NTS extensions
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if out := processDatagramOpts(buf[:n], src.String(), h, opts); out != nil {
				_, _ = conn.WriteToUDP(out, src)
			}
		}
	}()
	return conn, nil
}

func processDatagramOpts(raw []byte, src string, h kernel.Handler, opts *Options) []byte {
	ep, err := DecodeWithExtensions(raw)
	if err != nil {
		return nil
	}
	req := &ep.Packet
	if ep.HasNTSAuthenticator() {
		if opts == nil || len(opts.NTSMasterKey) == 0 {
			return nil // cannot verify AEAD; do not answer unauthenticated
		}
		return processNTSRequest(raw, req, h, opts)
	}
	if req.Mode != ModeClient && req.Mode != ModeSymmetricActive {
		return nil
	}
	now := time.Now()
	if h != nil {
		_, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "ntp", Kind: kernel.KindDatagram, Operation: "time.query",
			Target: src, Metadata: map[string]string{
				"stratum": fmt.Sprint(req.Stratum), "mode": fmt.Sprint(req.Mode),
				"extensions": fmt.Sprint(len(ep.Extensions)),
			},
		})
		if err != nil {
			if opts != nil && opts.KissCode != "" {
				out, _ := Encode(KissReply(req, opts.KissCode, now))
				return out
			}
			return nil
		}
	}
	reply := HandlePacket(req, now, opts)
	if reply == nil {
		return nil
	}
	out, err := Encode(reply)
	if err != nil {
		return nil
	}
	return out
}

// processNTSRequest verifies an authenticated request and builds
// the authenticated reply with fresh cookies (one per placeholder,
// at least one, at most eight).
func processNTSRequest(raw []byte, req *Packet, h kernel.Handler, opts *Options) []byte {
	if req.Mode != ModeClient && req.Mode != ModeSymmetricActive {
		return nil
	}
	verified, err := VerifyNTSRequest(raw, opts.NTSMasterKey)
	if err != nil {
		return nil // unauthenticated garbage: drop, as NTP servers do
	}
	now := time.Now()
	if h != nil {
		_, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "ntp", Kind: kernel.KindDatagram, Operation: "time.query",
			Target: "nts", Metadata: map[string]string{
				"stratum": fmt.Sprint(req.Stratum), "mode": fmt.Sprint(req.Mode),
				"nts": "authenticated",
			},
		})
		if err != nil {
			if opts.KissCode != "" {
				out, _ := Encode(KissReply(req, opts.KissCode, now))
				return out
			}
			return nil
		}
	}
	reply := HandlePacket(req, now, opts)
	if reply == nil {
		return nil
	}
	nCookies := verified.Placeholders
	if nCookies < 1 {
		nCookies = 1
	}
	if nCookies > 8 {
		nCookies = 8
	}
	cookies := make([][]byte, 0, nCookies)
	for i := 0; i < nCookies; i++ {
		cookie, err := MintNTSCookie(opts.NTSMasterKey, verified.Keys)
		if err != nil {
			return nil
		}
		cookies = append(cookies, cookie)
	}
	out, err := BuildNTSResponse(reply, verified.UniqueID, verified.Keys.S2CKey, cookies)
	if err != nil {
		return nil
	}
	return out
}
