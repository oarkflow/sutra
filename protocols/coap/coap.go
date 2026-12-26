// Package coap is a CoAP subset (RFC 7252 + RFC 7959 block-wise) over UDP:
// CON/NON GET/PUT/POST/DELETE, tokens, Uri-Path/Uri-Query options, ACK
// (piggybacked) responses, an Observe registration subset (notifications on
// PUT/POST to the resource), Block1 request reassembly (2.31 Continue),
// Block2 response splitting (stateless: the handler is re-invoked per block,
// ETags let clients detect a representation change mid-transfer), ETag
// validation (GET + ETag -> 2.03 Valid) and If-Match / If-None-Match
// preconditions (4.12 Precondition Failed), and separate responses.
//
// ETag convention: if Reply.Metadata["etag"] is set it is used as the
// representation ETag (raw bytes, 1-8); otherwise the server derives one
// from a truncated SHA-256 of the representation and caches it per path.
// Preconditions on mutating methods are checked against the cached ETag;
// on a cache miss the server probes the handler once with a coap.get
// interaction (Metadata["coap.probe"]="true") to learn existence/ETag.
//
// Separate responses: enable Options.Separate on ServeWithOptions to ACK a
// CON request immediately and send the response later as a new CON message
// (same token; the client ACKs it). A handler can also trigger this per
// request by calling RequestSeparate(ctx), or by returning
// Reply.Metadata["coap.separate"]="true" (in that case the empty ACK is
// only sent after the handler returns). Separate responses apply to CON
// requests only; NON requests always get a NON response.
//
// v0.3.0 adds DTLS server/client via protocols/dtls (ServeDTLS,
// GetDTLS/PutDTLS), CON retransmission in the client (backoff until
// ACK/RST/response) and server-side dedup by endpoint+MID with a
// cached response, Observe CON notifications (Options.ObserveCON),
// CoAP-over-TCP with BERT block-wise transfer and CSM/Ping/Pong/
// Release/Abort signaling (ServeTCP, RFC 8323 subset), and
// Proxy-Uri/Proxy-Scheme handling (Options.AllowProxy forwards the
// target path/query to the handler with proxy metadata; otherwise
// 5.05 Proxying Not Supported). See coap_ext.go.
//
// v0.4.0 adds an OSCORE subset (RFC 8613, see oscore.go) and
// multicast discovery (RFC 7252 §8 / RFC 6690 / RFC 7967, see
// multicast.go).
//
// Limits: Observe retransmission only on
// the UDP server path, no response caching beyond ETags, Block1
// reassembly is keyed by endpoint+method+path (concurrent uploads
// to the same path from one endpoint interfere), and dedup applies
// at the datagram entry points (UDP/DTLS), not to the internal
// process() test path.
package coap

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol coap {
  version "7252" tier "B" oracle "libcoap"
  bearer udp
  security none
  framing fixed { version: bits(2), type: bits(2), token_length: bits(4), code: u8, message_id: u16be }
  map GET -> kv.get(uri_path)
  map PUT -> kv.put(uri_path)
  reliability { confirmable: ack_retransmit, dedup: message_id }
  compliance { unknown_fields: ignore }
}`

// Codes
const (
	CodeGET    = 1
	CodePOST   = 2
	CodePUT    = 3
	CodeDELETE = 4

	CodeCreated              = 65  // 2.01
	CodeDeleted              = 66  // 2.02
	CodeValid                = 67  // 2.03
	CodeChanged              = 68  // 2.04
	CodeContent              = 69  // 2.05
	CodeContinue             = 95  // 2.31
	CodeBadRequest           = 128 // 4.00
	CodeUnauthorized         = 129 // 4.01
	CodeBadOption            = 130 // 4.02
	CodeNotFound             = 132 // 4.04
	CodeMethodNotAllowed     = 133 // 4.05
	CodeRequestIncomplete    = 136 // 4.08 Request Entity Incomplete
	CodePreconditionFailed   = 140 // 4.12
	CodeRequestTooLarge      = 141 // 4.13 Request Entity Too Large
	CodeError                = 160 // 5.00
	CodeProxyingNotSupported = 165 // 5.05

	// Signaling codes (RFC 8323, TCP only).
	CodeCSM     = 225 // 7.01
	CodePing    = 226 // 7.02
	CodePong    = 227 // 7.03
	CodeRelease = 228 // 7.04
	CodeAbort   = 229 // 7.05
)

const (
	typeCON = 0
	typeNON = 1
	typeACK = 2
	typeRST = 3
)

// Option numbers used by this package.
const (
	optIfMatch       = 1
	optETag          = 4
	optIfNoneMatch   = 5
	optObserve       = 6
	optURIPath       = 11
	optContentFormat = 12
	optURIQuery      = 15
	optBlock2        = 23
	optBlock1        = 27
	optSize2         = 28
	optSize1         = 60
	optProxyURI      = 35
	optProxyScheme   = 39
	optOSCORE        = 9
	optNoResponse    = 258 // RFC 7967
)

// recognisedOptions are option numbers this implementation understands well
// enough to accept; unknown critical (odd) options get 4.02 Bad Option,
// unknown elective (even) options are ignored (RFC 7252 §5.4.1).
var recognisedOptions = map[int]bool{
	1: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true,
	9: true, 11: true, 12: true, 14: true, 15: true, 17: true, 20: true,
	23: true, 27: true, 28: true, 35: true, 39: true, 60: true,
	258: true,
}

// singletonOptions must not repeat in one message.
var singletonOptions = map[int]bool{
	3: true, 5: true, 6: true, 7: true, 9: true, 12: true, 14: true, 17: true,
	23: true, 27: true, 28: true, 35: true, 39: true, 60: true, 258: true,
}

var errBadOption = errors.New("coap: bad option")

type option struct {
	num int
	val []byte
}

// blockOption is a decoded Block1/Block2 option (RFC 7959 §2.2):
// value = NUM<<4 | M<<3 | SZX, block size = 16<<SZX (SZX 0..6).
type blockOption struct {
	num  int
	more bool
	szx  int
}

func (b blockOption) size() int { return 16 << b.szx }

func (b blockOption) encode() []byte {
	v := uint32(b.num)<<4 | uint32(b.szx)
	if b.more {
		v |= 1 << 3
	}
	return encodeUint(v)
}

func decodeBlock(val []byte) (blockOption, error) {
	if len(val) > 3 {
		return blockOption{}, errBadOption
	}
	v := decodeUint(val)
	b := blockOption{num: int(v >> 4), more: v&(1<<3) != 0, szx: int(v & 0x7)}
	if b.szx == 7 { // BERT, TCP only; not supported
		return blockOption{}, errBadOption
	}
	return b, nil
}

func encodeUint(v uint32) []byte {
	if v == 0 {
		return nil
	}
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	i := 0
	for tmp[i] == 0 {
		i++
	}
	return append([]byte(nil), tmp[i:]...)
}

func decodeUint(val []byte) uint32 {
	var v uint32
	for _, b := range val {
		v = v<<8 | uint32(b)
	}
	return v
}

func szxFromSize(size int) (int, bool) {
	for szx := 0; szx <= 6; szx++ {
		if 16<<szx == size {
			return szx, true
		}
	}
	return 0, false
}

type message struct {
	typ           int
	code          int
	mid           uint16
	token         []byte
	path          string
	query         string
	observe       *int
	payload       []byte
	options       []option
	etags         [][]byte // ETag options
	ifMatch       [][]byte // If-Match options; empty value means "*"
	ifNoneMatch   bool
	block1        *blockOption
	block2        *blockOption
	proxyURI      string
	proxyScheme   string
	size1         *uint32
	contentFormat *int
	oscore        []byte // OSCORE option value; nil = absent
	noResponse    *int   // No-Response option (RFC 7967)
}

// optionValues returns all values for an option number.
func (m *message) optionValues(num int) [][]byte {
	var out [][]byte
	for _, o := range m.options {
		if o.num == num {
			out = append(out, o.val)
		}
	}
	return out
}

// parse decodes one datagram. Structural errors return (nil, err); option
// errors return the partially decoded message with errBadOption so the
// server can answer 4.02.
func parse(data []byte) (*message, error) {
	if len(data) < 4 {
		return nil, kernel.ErrMalformed
	}
	if data[0]>>6 != 1 {
		return nil, kernel.ErrMalformed
	}
	m := &message{typ: int(data[0] >> 4 & 0x3), code: int(data[1]), mid: binary.BigEndian.Uint16(data[2:4])}
	tkl := int(data[0] & 0xF)
	if tkl > 8 || len(data) < 4+tkl {
		return nil, kernel.ErrMalformed
	}
	m.token = append([]byte(nil), data[4:4+tkl]...)
	pos := 4 + tkl
	optNum := 0
	var segments, queries []string
	seen := map[int]bool{}
	for pos < len(data) {
		if data[pos] == 0xFF {
			if pos+1 == len(data) {
				// Payload marker with zero-length payload is a format
				// error (RFC 7252 §3).
				return nil, kernel.ErrMalformed
			}
			m.payload = append([]byte(nil), data[pos+1:]...)
			break
		}
		delta := int(data[pos] >> 4)
		length := int(data[pos] & 0xF)
		pos++
		var err error
		delta, pos, err = extVal(data, pos, delta)
		if err != nil {
			return nil, err
		}
		length, pos, err = extVal(data, pos, length)
		if err != nil {
			return nil, err
		}
		if pos+length > len(data) {
			return nil, kernel.ErrMalformed
		}
		val := append([]byte(nil), data[pos:pos+length]...)
		pos += length
		optNum += delta
		m.options = append(m.options, option{optNum, val})
		if !recognisedOptions[optNum] && optNum%2 == 1 {
			return m, errBadOption // unknown critical option
		}
		if singletonOptions[optNum] && seen[optNum] {
			return m, errBadOption
		}
		seen[optNum] = true
		switch optNum {
		case optURIPath:
			segments = append(segments, string(val))
		case optURIQuery:
			queries = append(queries, string(val))
		case optObserve:
			if len(val) > 3 {
				return m, errBadOption
			}
			v := int(decodeUint(val))
			m.observe = &v
		case optETag:
			if len(val) == 0 || len(val) > 8 {
				return m, errBadOption
			}
			m.etags = append(m.etags, val)
		case optIfMatch:
			if len(val) > 8 {
				return m, errBadOption
			}
			m.ifMatch = append(m.ifMatch, val)
		case optIfNoneMatch:
			if len(val) != 0 {
				return m, errBadOption
			}
			m.ifNoneMatch = true
		case optBlock1, optBlock2:
			b, err := decodeBlock(val)
			if err != nil {
				return m, err
			}
			if optNum == optBlock1 {
				m.block1 = &b
			} else {
				m.block2 = &b
			}
		case optProxyURI:
			m.proxyURI = string(val)
		case optProxyScheme:
			m.proxyScheme = string(val)
		case optSize1:
			if len(val) > 4 {
				return m, errBadOption
			}
			v := decodeUint(val)
			m.size1 = &v
		case optContentFormat:
			if len(val) > 2 {
				return m, errBadOption
			}
			v := int(decodeUint(val))
			m.contentFormat = &v
		case optOSCORE:
			if val == nil {
				val = []byte{} // empty OSCORE option (responses) is present
			}
			m.oscore = val
		case optNoResponse:
			if len(val) > 1 {
				return m, errBadOption
			}
			v := int(decodeUint(val))
			m.noResponse = &v
		}
	}
	m.path = "/" + strings.Join(segments, "/")
	m.query = strings.Join(queries, "&")
	return m, nil
}

func extVal(data []byte, pos, v int) (int, int, error) {
	switch v {
	case 13:
		if pos >= len(data) {
			return 0, pos, kernel.ErrMalformed
		}
		return int(data[pos]) + 13, pos + 1, nil
	case 14:
		if pos+2 > len(data) {
			return 0, pos, kernel.ErrMalformed
		}
		return int(binary.BigEndian.Uint16(data[pos:])) + 269, pos + 2, nil
	case 15:
		return 0, pos, kernel.ErrMalformed
	}
	return v, pos, nil
}

func encodeOption(num int, val []byte, prev int) ([]byte, int) {
	delta := num - prev
	var out []byte
	enc := func(v int) (byte, []byte) {
		switch {
		case v < 13:
			return byte(v), nil
		case v < 269:
			return 13, []byte{byte(v - 13)}
		default:
			b := make([]byte, 2)
			binary.BigEndian.PutUint16(b, uint16(v-269))
			return 14, b
		}
	}
	dn, dext := enc(delta)
	ln, lext := enc(len(val))
	out = append(out, dn<<4|ln)
	out = append(out, dext...)
	out = append(out, lext...)
	out = append(out, val...)
	return out, num
}

// buildMsg encodes a message with options sorted by number.
func buildMsg(typ, code int, mid uint16, token []byte, opts []option, payload []byte) []byte {
	out := []byte{1<<6 | byte(typ)<<4 | byte(len(token)), byte(code), byte(mid >> 8), byte(mid)}
	out = append(out, token...)
	sorted := append([]option(nil), opts...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].num < sorted[j].num })
	prev := 0
	for _, o := range sorted {
		var enc []byte
		enc, prev = encodeOption(o.num, o.val, prev)
		out = append(out, enc...)
	}
	if len(payload) > 0 {
		out = append(out, 0xFF)
		out = append(out, payload...)
	}
	return out
}

func build(typ, code int, mid uint16, token []byte, observe *int, payload []byte) []byte {
	var opts []option
	if observe != nil {
		opts = append(opts, option{optObserve, encodeUint(uint32(*observe))})
	}
	return buildMsg(typ, code, mid, token, opts, payload)
}

func buildRequest(code int, mid uint16, token []byte, path string, payload []byte) []byte {
	return buildRequestOpts(typeCON, code, mid, token, path, payload, nil)
}

func buildRequestOpts(typ, code int, mid uint16, token []byte, path string, payload []byte, extra []option) []byte {
	var opts []option
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "" {
			continue
		}
		opts = append(opts, option{optURIPath, []byte(seg)})
	}
	opts = append(opts, extra...)
	return buildMsg(typ, code, mid, token, opts, payload)
}

// Options tunes ServeWithOptions. The zero value is the default server.
type Options struct {
	// BlockSize is the largest block the server sends (Block2) and the
	// largest it asks clients to send (Block1): a power of two from 16 to
	// 1024. Zero means 1024.
	BlockSize int
	// MaxPayload caps a reassembled Block1 body. Zero means 1 MiB.
	MaxPayload int
	// Separate makes the server answer every CON request with an empty ACK
	// followed by a separate CON response (RFC 7252 §5.2.2).
	Separate bool
	// ObserveCON sends Observe notifications as CON (with ACK
	// tracking; retransmission on the UDP path) instead of NON.
	ObserveCON bool
	// AllowProxy forwards Proxy-Uri/Proxy-Scheme requests to the
	// handler (target path/query extracted, proxy_uri/proxy_scheme
	// in Metadata). Without it they get 5.05.
	AllowProxy bool
	// DedupTTL is the CON dedup cache lifetime. Zero means the
	// RFC 7252 EXCHANGE_LIFETIME of 247s.
	DedupTTL time.Duration
	// OSCORE, when set, unprotects OSCORE requests (RFC 8613
	// subset, oscore.go) and protects their responses. Plain
	// requests are still served unless RequireOSCORE is set.
	OSCORE *OSCOREContext
	// RequireOSCORE rejects plain (unprotected) requests with
	// 4.01 when OSCORE is configured.
	RequireOSCORE bool
	// DiscoveryResources lists resource paths served at
	// /.well-known/core (RFC 6690 link format). The discovery
	// resource itself is always listed.
	DiscoveryResources []string
	// MulticastLeisure bounds the random response delay for
	// multicast requests (RFC 7252 §8.2 leisure). Zero means no
	// delay (useful in tests; set a few seconds in production
	// multicast deployments to avoid response implosion).
	MulticastLeisure time.Duration
}

type observer struct {
	addr  *net.UDPAddr
	token []byte
	seq   int
	con   bool
	send  func([]byte) // transport-specific sender (UDP/DTLS/TCP)
	key   string       // endpoint identity for deregistration
}

type block1State struct {
	buf     []byte
	updated time.Time
}

type server struct {
	conn      *net.UDPConn
	handler   kernel.Handler
	opts      Options
	mu        sync.Mutex
	observers map[string][]*observer
	mid       uint16
	block1    map[string]*block1State
	etags     map[string][]byte
	pending   map[uint16]string // separate CON responses awaiting ACK/RST
	now       func() time.Time
	dedup     map[string]dedupEntry
	multicast bool // this server instance joined a multicast group
}

type dedupEntry struct {
	responses [][]byte
	expires   time.Time
}

func (s *server) blockSize() int {
	if s.opts.BlockSize == 0 {
		return 1024
	}
	return s.opts.BlockSize
}

func (s *server) serverSZX() int {
	szx, _ := szxFromSize(s.blockSize())
	return szx
}

func (s *server) maxPayload() int {
	if s.opts.MaxPayload == 0 {
		return 1 << 20
	}
	return s.opts.MaxPayload
}

func (s *server) nextMID() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mid++
	return s.mid
}

// Serve starts a UDP CoAP server with default Options. UDP has no
// net.Listener; the returned *net.UDPConn is closed by the caller to stop
// serving.
func Serve(addr string, h kernel.Handler) (*net.UDPConn, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with explicit Options.
func ServeWithOptions(addr string, h kernel.Handler, opts Options) (*net.UDPConn, error) {
	if h == nil {
		return nil, errors.New("coap: nil handler")
	}
	if opts.BlockSize != 0 {
		if _, ok := szxFromSize(opts.BlockSize); !ok {
			return nil, fmt.Errorf("coap: BlockSize %d is not a power of two in [16,1024]", opts.BlockSize)
		}
	}
	if opts.MaxPayload < 0 {
		return nil, errors.New("coap: negative MaxPayload")
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	s := &server{conn: conn, handler: h, opts: opts, observers: map[string][]*observer{}}
	go s.loop()
	return conn, nil
}

func (s *server) loop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := append([]byte(nil), buf[:n]...)
		go s.handle(data, addr)
	}
}

func opName(code int) string {
	switch code {
	case CodeGET:
		return "coap.get"
	case CodePUT:
		return "coap.put"
	case CodePOST:
		return "coap.post"
	case CodeDELETE:
		return "coap.delete"
	}
	return "coap.unknown"
}

func (s *server) handle(data []byte, addr *net.UDPAddr) {
	s.handleDatagram(data, addr, func(resp []byte) {
		s.conn.WriteToUDP(resp, addr)
	})
}

// handleDatagram is the datagram entry point (UDP/DTLS) with CON
// deduplication: a retransmitted CON request (same endpoint+MID
// within DedupTTL) replays the cached response(s) without
// re-running the handler.
func (s *server) handleDatagram(data []byte, addr *net.UDPAddr, send func([]byte)) {
	s.handleDatagramMode(data, addr, send, s.multicast)
}

// handleDatagramMode is handleDatagram with explicit multicast
// marking (multicast.go). Multicast NON requests are deduplicated
// too (RFC 7252 §8.2: a server must not answer the same multicast
// request twice), including when the response was suppressed by
// No-Response, so the handler runs at most once per endpoint+MID.
func (s *server) handleDatagramMode(data []byte, addr *net.UDPAddr, send func([]byte), multicast bool) {
	m, err := parse(data)
	dedupable := err == nil && m.code >= 1 && m.code <= 31 &&
		(m.typ == typeCON || (multicast && m.typ == typeNON))
	if !dedupable {
		s.processSendMode(data, addr, send, multicast)
		return
	}
	ttl := s.opts.DedupTTL
	if ttl <= 0 {
		ttl = 247 * time.Second
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	key := addrString(addr) + "|" + strconv.Itoa(int(m.mid))
	s.mu.Lock()
	if s.dedup == nil {
		s.dedup = map[string]dedupEntry{}
	}
	for k, e := range s.dedup {
		if now.After(e.expires) {
			delete(s.dedup, k)
		}
	}
	cached, hit := s.dedup[key]
	s.mu.Unlock()
	if hit {
		for _, resp := range cached.responses {
			send(resp)
		}
		return
	}
	if multicast && s.opts.MulticastLeisure > 0 {
		// RFC 7252 §8.2 leisure delay before answering multicast.
		delay := time.Duration(randInt63n(int64(s.opts.MulticastLeisure)))
		time.Sleep(delay)
	}
	var responses [][]byte
	s.processSendMode(data, addr, func(resp []byte) {
		responses = append(responses, append([]byte(nil), resp...))
		send(resp)
	}, multicast)
	if len(responses) > 0 || multicast {
		s.mu.Lock()
		s.dedup[key] = dedupEntry{responses: responses, expires: now.Add(ttl)}
		s.mu.Unlock()
	}
}

// process maps one request datagram to the first response datagram
// (nil = drop). Use processAll when a request can yield several datagrams
// (separate responses).
func (s *server) process(data []byte, addr *net.UDPAddr) []byte {
	all := s.processAll(data, addr)
	if len(all) == 0 {
		return nil
	}
	return all[0]
}

func (s *server) processAll(data []byte, addr *net.UDPAddr) [][]byte {
	var out [][]byte
	s.processSend(data, addr, func(resp []byte) { out = append(out, resp) })
	return out
}

// exchange carries per-request state through processSend.
type exchange struct {
	s         *server
	addr      *net.UDPAddr
	send      func([]byte)
	req       *message
	ackSent   bool // empty ACK already sent (separate response in progress)
	multicast bool // request arrived via a multicast group
}

type separateCtxKey struct{}

// RequestSeparate asks the server to answer the current CON request with a
// separate response: an empty ACK is sent immediately and the handler's
// reply follows as a new CON message with the same token. It returns false
// when not applicable (non-CON request, or not called from a CoAP handler).
// Calling it more than once is a no-op.
func RequestSeparate(ctx context.Context) bool {
	fn, ok := ctx.Value(separateCtxKey{}).(func() bool)
	if !ok {
		return false
	}
	return fn()
}

func (e *exchange) sendEmptyACK() bool {
	if e.req.typ != typeCON {
		return false
	}
	if !e.ackSent {
		e.ackSent = true
		e.send(buildMsg(typeACK, 0, e.req.mid, nil, nil, nil))
	}
	return true
}

// respond sends a response honouring piggybacked vs separate delivery.
func (e *exchange) respond(code int, opts []option, payload []byte, separate bool) {
	m := e.req
	if noResponseSuppresses(m.noResponse, code) {
		return // RFC 7967: client asked for no response of this class
	}
	if e.multicast {
		// Multicast answers are unicast NON messages with a fresh
		// MID, never ACKs of the multicast request (RFC 7252 §8.2).
		e.send(buildMsg(typeNON, code, e.s.nextMID(), m.token, opts, payload))
		return
	}
	switch {
	case m.typ == typeNON:
		e.send(buildMsg(typeNON, code, e.s.nextMID(), m.token, opts, payload))
	case separate || e.ackSent:
		e.sendEmptyACK()
		mid := e.s.nextMID()
		e.s.mu.Lock()
		if e.s.pending == nil {
			e.s.pending = map[uint16]string{}
		}
		e.s.pending[mid] = addrString(e.addr)
		e.s.mu.Unlock()
		e.send(buildMsg(typeCON, code, mid, m.token, opts, payload))
	default:
		e.send(buildMsg(typeACK, code, m.mid, m.token, opts, payload))
	}
}

func addrString(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

func deriveETag(body []byte) []byte {
	sum := sha256.Sum256(body)
	return append([]byte(nil), sum[:8]...)
}

func etagEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func etagInList(etag []byte, list [][]byte) bool {
	for _, e := range list {
		if len(e) > 0 && etagEqual(etag, e) {
			return true
		}
	}
	return false
}

// currentETag returns the cached ETag for path, probing the handler with a
// coap.get on a cache miss. exists=false means the resource is not there
// (or the probe failed with not-found); err is a non-not-found probe error.
func (s *server) currentETag(path string) (etag []byte, exists bool, err error) {
	s.mu.Lock()
	etag, ok := s.etags[path]
	s.mu.Unlock()
	if ok {
		return etag, true, nil
	}
	reply, herr := s.handler.Handle(context.Background(), &kernel.Interaction{
		Protocol: "coap", Kind: kernel.KindDatagram, Operation: "coap.get",
		Target: path, Metadata: map[string]string{"coap.probe": "true"},
	})
	if herr != nil {
		var ke *kernel.Error
		if errors.As(herr, &ke) && ke.Status == 404 {
			return nil, false, nil
		}
		return nil, false, herr
	}
	if reply == nil {
		return nil, false, nil
	}
	etag = replyETag(reply, reply.Body)
	s.cacheETag(path, etag)
	return etag, true, nil
}

func replyETag(reply *kernel.Reply, body []byte) []byte {
	if reply != nil {
		if v := reply.Metadata["etag"]; v != "" && len(v) <= 8 {
			return []byte(v)
		}
	}
	if len(body) == 0 {
		return nil
	}
	return deriveETag(body)
}

func (s *server) cacheETag(path string, etag []byte) {
	if etag == nil {
		return
	}
	s.mu.Lock()
	if s.etags == nil {
		s.etags = map[string][]byte{}
	}
	s.etags[path] = etag
	s.mu.Unlock()
}

func (s *server) processSend(data []byte, addr *net.UDPAddr, send func([]byte)) {
	s.processSendMode(data, addr, send, false)
}

func (s *server) processSendMode(data []byte, addr *net.UDPAddr, send func([]byte), multicast bool) {
	s.processSendInner(data, addr, send, multicast, false)
}

// processSendInner is processSendMode; fromOSCORE marks the
// decrypted inner request so RequireOSCORE does not reject it.
func (s *server) processSendInner(data []byte, addr *net.UDPAddr, send func([]byte), multicast, fromOSCORE bool) {
	m, err := parse(data)
	if err != nil {
		if errors.Is(err, errBadOption) && m != nil && m.code >= 1 && m.code <= 31 &&
			(m.typ == typeCON || m.typ == typeNON) {
			e := &exchange{s: s, addr: addr, send: send, req: m}
			e.respond(CodeBadOption, nil, nil, false)
		}
		return // drop malformed datagrams
	}
	if m.typ == typeACK || m.typ == typeRST {
		// ACK/RST of a separate response or Observe CON
		// notification. RST also deregisters observers of that
		// endpoint (RFC 7641).
		s.mu.Lock()
		delete(s.pending, m.mid)
		if m.typ == typeRST {
			for path, obs := range s.observers {
				kept := obs[:0]
				for _, o := range obs {
					if o.key != addrString(addr) {
						kept = append(kept, o)
					}
				}
				s.observers[path] = kept
			}
		}
		s.mu.Unlock()
		return
	}
	if m.code == 0 {
		if m.typ == typeCON { // CoAP ping
			send(buildMsg(typeRST, 0, m.mid, nil, nil, nil))
		}
		return
	}
	if m.code > 31 {
		return // a response, not a request: drop
	}
	// OSCORE (RFC 8613 subset): unprotect to an inner request,
	// process it, protect every non-empty response.
	if m.oscore != nil {
		s.processOSCORE(m, data, addr, send, multicast)
		return
	}
	if s.opts.RequireOSCORE && s.opts.OSCORE != nil && !fromOSCORE {
		e := &exchange{s: s, addr: addr, send: send, req: m, multicast: multicast}
		e.respond(CodeUnauthorized, nil, []byte("OSCORE required"), false)
		return
	}
	if m.path == "" {
		m.path = "/"
	}
	e := &exchange{s: s, addr: addr, send: send, req: m, multicast: multicast}
	// Resource discovery (RFC 6690): answered locally.
	if m.code == CodeGET && m.path == "/.well-known/core" {
		payload := discoveryPayload(s.opts.DiscoveryResources, m.query)
		e.respond(CodeContent, []option{{optContentFormat, encodeUint(40)}}, payload, false)
		return
	}
	if m.code < CodeGET || m.code > CodeDELETE {
		e.respond(CodeMethodNotAllowed, nil, nil, false)
		return
	}
	if m.proxyURI != "" || m.proxyScheme != "" {
		if !s.opts.AllowProxy {
			e.respond(CodeProxyingNotSupported, nil, []byte("proxying not supported"), false)
			return
		}
		// Forwarding subset: extract target path/query from
		// Proxy-Uri; the handler sees proxy metadata and decides.
		if m.proxyURI != "" {
			if u, err := url.Parse(m.proxyURI); err == nil && u.Path != "" {
				m.path = u.Path
				if u.RawQuery != "" {
					m.query = u.RawQuery
				}
			}
		}
	}

	// Observe registration / deregistration.
	if m.observe != nil && m.code == CodeGET {
		s.mu.Lock()
		if s.observers == nil {
			s.observers = map[string][]*observer{}
		}
		switch *m.observe {
		case 0:
			s.observers[m.path] = append(s.observers[m.path], &observer{
				addr: addr, token: m.token, send: send,
				con: s.opts.ObserveCON && m.typ == typeCON,
				key: addrString(addr),
			})
		case 1:
			kept := s.observers[m.path][:0]
			for _, o := range s.observers[m.path] {
				if addrString(o.addr) != addrString(addr) || !etagEqual(o.token, m.token) {
					kept = append(kept, o)
				}
			}
			s.observers[m.path] = kept
		}
		s.mu.Unlock()
	}

	body := m.payload
	var block1Resp *option
	if m.block1 != nil {
		assembled, done := s.handleBlock1(e, m)
		if !done {
			return // 2.31 Continue or an error was already sent
		}
		body = assembled
		b := blockOption{num: m.block1.num, more: false, szx: min(m.block1.szx, s.serverSZX())}
		block1Resp = &option{optBlock1, b.encode()}
	} else if m.size1 != nil && int64(*m.size1) > int64(s.maxPayload()) {
		e.respond(CodeRequestTooLarge, []option{{optSize1, encodeUint(uint32(s.maxPayload()))}}, nil, false)
		return
	}

	// Preconditions on mutating methods are checked before the handler runs.
	if m.code != CodeGET && (len(m.ifMatch) > 0 || m.ifNoneMatch) {
		etag, exists, perr := s.currentETag(m.path)
		if perr != nil {
			e.respond(CodeError, nil, []byte(perr.Error()), false)
			return
		}
		failed := false
		for _, want := range m.ifMatch {
			if len(want) == 0 { // "*": resource must exist
				if !exists {
					failed = true
				}
			}
		}
		if len(m.ifMatch) > 0 && !etagInList(etag, m.ifMatch) {
			// Satisfied only by an explicit match, or by "*" alone.
			onlyStar := true
			for _, want := range m.ifMatch {
				if len(want) > 0 {
					onlyStar = false
				}
			}
			if !onlyStar || !exists {
				failed = true
			}
		}
		if m.ifNoneMatch && exists { // create-only
			failed = true
		}
		if failed {
			var opts []option
			if block1Resp != nil {
				opts = append(opts, *block1Resp)
			}
			e.respond(CodePreconditionFailed, opts, nil, false)
			return
		}
	}

	if s.opts.Separate {
		e.sendEmptyACK()
	}
	ctx := context.WithValue(context.Background(), separateCtxKey{}, e.sendEmptyACK)
	metadata := map[string]string{}
	if m.proxyURI != "" {
		metadata["proxy_uri"] = m.proxyURI
	}
	if m.proxyScheme != "" {
		metadata["proxy_scheme"] = m.proxyScheme
	}
	if m.query != "" {
		metadata["query"] = m.query
	}
	if m.contentFormat != nil {
		metadata["content_format"] = strconv.Itoa(*m.contentFormat)
	}
	if len(m.etags) > 0 {
		parts := make([]string, len(m.etags))
		for i, et := range m.etags {
			parts[i] = hex.EncodeToString(et)
		}
		metadata["etag"] = strings.Join(parts, ",")
	}
	if len(m.ifMatch) > 0 {
		parts := make([]string, len(m.ifMatch))
		for i, et := range m.ifMatch {
			if len(et) == 0 {
				parts[i] = "*"
			} else {
				parts[i] = hex.EncodeToString(et)
			}
		}
		metadata["if_match"] = strings.Join(parts, ",")
	}
	if m.ifNoneMatch {
		metadata["if_none_match"] = "*"
	}
	reply, herr := s.handler.Handle(ctx, &kernel.Interaction{
		Protocol: "coap", Kind: kernel.KindDatagram, Operation: opName(m.code),
		Target: m.path, Body: body, Metadata: metadata,
	})
	separate := reply != nil && reply.Metadata["coap.separate"] == "true"

	code := CodeContent
	var payload []byte
	if herr != nil {
		code = CodeError
		var ke *kernel.Error
		if errors.As(herr, &ke) {
			switch ke.Status {
			case 400:
				code = CodeBadRequest
			case 404:
				code = CodeNotFound
			case 405:
				code = CodeMethodNotAllowed
			case 412:
				code = CodePreconditionFailed
			case 413:
				code = CodeRequestTooLarge
			}
		}
		payload = []byte(herr.Error())
	} else if reply != nil {
		payload = reply.Body
		switch {
		case reply.Status == 201:
			code = CodeCreated
		case reply.Status == 204:
			code = CodeChanged
		case reply.Status == 304:
			code = CodeValid
		case reply.Status == 400:
			code = CodeBadRequest
		case reply.Status == 404:
			code = CodeNotFound
		case reply.Status == 412:
			code = CodePreconditionFailed
		case reply.Status == 413:
			code = CodeRequestTooLarge
		case m.code == CodePUT || m.code == CodePOST:
			if len(payload) == 0 {
				code = CodeChanged
			}
		case m.code == CodeDELETE:
			code = CodeDeleted
		}
	}

	success := herr == nil && code >= 64 && code < 96
	var etag []byte
	if success {
		switch m.code {
		case CodeGET, CodePOST:
			etag = replyETag(reply, payload)
		case CodePUT:
			etag = replyETag(reply, body)
		}
	}

	// Validation / preconditions on GET use the fresh representation.
	if success && m.code == CodeGET {
		if len(m.ifMatch) > 0 {
			onlyStar := true
			for _, want := range m.ifMatch {
				if len(want) > 0 {
					onlyStar = false
				}
			}
			if !onlyStar && !etagInList(etag, m.ifMatch) {
				e.respond(CodePreconditionFailed, nil, nil, separate)
				return
			}
		}
		if (len(m.etags) > 0 && etagInList(etag, m.etags)) || m.ifNoneMatch {
			// Client copy is current (or, for If-None-Match "*", the
			// resource exists): 2.03 Valid, no payload.
			var opts []option
			if etag != nil {
				opts = append(opts, option{optETag, etag})
			}
			s.cacheETag(m.path, etag)
			e.respond(CodeValid, opts, nil, separate)
			return
		}
	}

	var opts []option
	if etag != nil && code != CodeDeleted {
		opts = append(opts, option{optETag, etag})
	}
	if m.observe != nil && m.code == CodeGET {
		opts = append(opts, option{optObserve, encodeUint(0)})
	}
	if reply != nil {
		if cf := reply.Metadata["content_format"]; cf != "" {
			if n, cerr := strconv.Atoi(cf); cerr == nil && n >= 0 && n <= 65535 {
				opts = append(opts, option{optContentFormat, encodeUint(uint32(n))})
			}
		}
	}
	if block1Resp != nil {
		opts = append(opts, *block1Resp)
	}

	// Block2 splitting of the response payload.
	if success && (m.block2 != nil || len(payload) > s.blockSize()) {
		szx := s.serverSZX()
		num := 0
		if m.block2 != nil {
			szx = min(m.block2.szx, szx)
			num = m.block2.num
		}
		size := 16 << szx
		offset := num * size
		if offset > len(payload) || (offset == len(payload) && num > 0) {
			e.respond(CodeBadOption, nil, nil, separate)
			return
		}
		end := min(offset+size, len(payload))
		b := blockOption{num: num, more: end < len(payload), szx: szx}
		opts = append(opts,
			option{optBlock2, b.encode()},
			option{optSize2, encodeUint(uint32(len(payload)))},
		)
		payload = payload[offset:end]
	}

	if success {
		if m.code == CodeDELETE {
			s.mu.Lock()
			delete(s.etags, m.path)
			s.mu.Unlock()
		} else {
			s.cacheETag(m.path, etag)
		}
	}
	e.respond(code, opts, payload, separate)
	if (m.code == CodePUT || m.code == CodePOST) && herr == nil {
		s.notify(m.path, body, etag)
	}
}

// handleBlock1 reassembles a Block1 request body. It returns done=false
// when it has already answered (2.31 Continue or an error).
func (s *server) handleBlock1(e *exchange, m *message) (body []byte, done bool) {
	b := m.block1
	szx := min(b.szx, s.serverSZX())
	continueOpt := option{optBlock1, blockOption{num: b.num, more: b.more, szx: szx}.encode()}
	if m.size1 != nil && int64(*m.size1) > int64(s.maxPayload()) {
		e.respond(CodeRequestTooLarge, []option{{optSize1, encodeUint(uint32(s.maxPayload()))}}, nil, false)
		return nil, false
	}
	if len(m.payload) > b.size() {
		e.respond(CodeRequestTooLarge, nil, nil, false)
		return nil, false
	}
	if b.more && len(m.payload) != b.size() {
		e.respond(CodeRequestIncomplete, nil, nil, false)
		return nil, false
	}
	key := addrString(e.addr) + "|" + strconv.Itoa(m.code) + "|" + m.path
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	s.mu.Lock()
	if s.block1 == nil {
		s.block1 = map[string]*block1State{}
	}
	for k, st := range s.block1 { // prune abandoned transfers
		if now.Sub(st.updated) > 5*time.Minute {
			delete(s.block1, k)
		}
	}
	st := s.block1[key]
	offset := b.num * b.size()
	switch {
	case b.num == 0:
		st = &block1State{}
		s.block1[key] = st
	case st == nil || offset > len(st.buf):
		s.mu.Unlock()
		e.respond(CodeRequestIncomplete, nil, nil, false)
		return nil, false
	case offset < len(st.buf):
		st.buf = st.buf[:offset] // retransmission / smaller block size
	}
	st.buf = append(st.buf, m.payload...)
	st.updated = now
	if len(st.buf) > s.maxPayload() {
		delete(s.block1, key)
		s.mu.Unlock()
		e.respond(CodeRequestTooLarge, []option{{optSize1, encodeUint(uint32(s.maxPayload()))}}, nil, false)
		return nil, false
	}
	if b.more {
		s.mu.Unlock()
		e.respond(CodeContinue, []option{continueOpt}, nil, false)
		return nil, false
	}
	body = st.buf
	delete(s.block1, key)
	s.mu.Unlock()
	return body, true
}

func (s *server) notify(path string, payload, etag []byte) {
	type note struct {
		addr  *net.UDPAddr
		token []byte
		seq   int
		con   bool
		send  func([]byte)
	}
	s.mu.Lock()
	notes := make([]note, 0, len(s.observers[path]))
	for _, o := range s.observers[path] {
		o.seq++
		notes = append(notes, note{o.addr, o.token, o.seq, o.con, o.send})
	}
	s.mu.Unlock()
	for _, n := range notes {
		opts := []option{{optObserve, encodeUint(uint32(n.seq))}}
		if etag != nil {
			opts = append(opts, option{optETag, etag})
		}
		typ := typeNON
		if n.con {
			typ = typeCON
		}
		mid := s.nextMID()
		msg := buildMsg(typ, CodeContent, mid, n.token, opts, payload)
		send := n.send
		if send == nil {
			if s.conn == nil {
				continue
			}
			addr := n.addr
			send = func(b []byte) { s.conn.WriteToUDP(b, addr) }
		}
		if n.con {
			s.mu.Lock()
			if s.pending == nil {
				s.pending = map[uint16]string{}
			}
			s.pending[mid] = addrString(n.addr)
			s.mu.Unlock()
			send(msg)
			if s.conn != nil {
				// UDP path: retransmit with backoff until ACK/RST.
				go s.retransmitNotification(mid, msg, send)
			}
		} else {
			send(msg)
		}
	}
}

// retransmitNotification resends a CON notification up to 4 times
// with doubling timeout (2s initial) until it leaves pending.
func (s *server) retransmitNotification(mid uint16, msg []byte, send func([]byte)) {
	timeout := 2 * time.Second
	for i := 0; i < 4; i++ {
		time.Sleep(timeout)
		s.mu.Lock()
		_, pending := s.pending[mid]
		s.mu.Unlock()
		if !pending {
			return
		}
		send(msg)
		timeout *= 2
	}
	s.mu.Lock()
	delete(s.pending, mid)
	s.mu.Unlock()
}

// ---- Client helpers ----

// transport exchanges one request datagram for the final response message.
// Implementations absorb empty ACKs (separate responses) and ACK separate
// CON responses.
type transport interface {
	roundTrip(req []byte) (*message, error)
}

// packetConn abstracts UDP and DTLS client connections.
type packetConn interface {
	Write([]byte) (int, error)
	Read([]byte) (int, error)
	SetReadDeadline(time.Time) error
	Close() error
}

type udpTransport struct {
	conn          packetConn
	ackTimeout    time.Duration // initial CON retransmission timeout
	maxRetransmit int
}

// ClientOptions tunes CON retransmission for Get/PutWithOptions.
type ClientOptions struct {
	// AckTimeout is the initial retransmission timeout, doubling
	// per retry. Zero means 2s (RFC 7252 ACK_TIMEOUT).
	AckTimeout time.Duration
	// MaxRetransmit caps resends. Zero means 4 (RFC 7252
	// MAX_RETRANSMIT); negative means no retransmission.
	MaxRetransmit int
}

func (o ClientOptions) ackTimeout() time.Duration {
	if o.AckTimeout > 0 {
		return o.AckTimeout
	}
	return 2 * time.Second
}

func (o ClientOptions) maxRetransmit() int {
	if o.MaxRetransmit == 0 {
		return 4
	}
	if o.MaxRetransmit < 0 {
		return 0
	}
	return o.MaxRetransmit
}

// roundTrip sends req, retransmitting CON requests with exponential
// backoff until an ACK (empty or piggybacked), RST, or matching
// response arrives. Empty ACK stops retransmission and waits for
// the separate response.
func (t *udpTransport) roundTrip(req []byte) (*message, error) {
	want, err := parse(req)
	if err != nil {
		return nil, err
	}
	ackTimeout := t.ackTimeout
	if ackTimeout <= 0 {
		ackTimeout = 2 * time.Second
	}
	maxRetransmit := t.maxRetransmit
	if want.typ != typeCON {
		maxRetransmit = 0
	}
	timeout := ackTimeout
	buf := make([]byte, 65535)
	for attempt := 0; ; attempt++ {
		if _, err := t.conn.Write(req); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(timeout)
		if attempt > maxRetransmit {
			deadline = time.Now().Add(30 * time.Second)
		}
		for {
			t.conn.SetReadDeadline(deadline)
			n, err := t.conn.Read(buf)
			if err != nil {
				if isTimeoutErr(err) && attempt <= maxRetransmit {
					break // retransmit
				}
				return nil, err
			}
			m, err := parse(buf[:n])
			if err != nil {
				continue
			}
			if m.typ == typeRST && m.mid == want.mid {
				return nil, errors.New("coap: reset by peer")
			}
			if m.code == 0 {
				if m.mid == want.mid {
					// Empty ACK: separate response coming; stop
					// retransmitting and wait for it.
					deadline = time.Now().Add(30 * time.Second)
					attempt = maxRetransmit + 1
				}
				continue
			}
			if len(want.token) > 0 && !etagEqual(m.token, want.token) {
				continue
			}
			if m.typ == typeCON { // separate response: ACK it
				t.conn.Write(buildMsg(typeACK, 0, m.mid, nil, nil, nil))
			}
			return m, nil
		}
		if attempt >= maxRetransmit {
			return nil, errors.New("coap: no response after retransmissions")
		}
		timeout *= 2
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func dialTransport(addr string) (*udpTransport, func(), error) {
	return dialTransportOpts(addr, ClientOptions{})
}

func dialTransportOpts(addr string, o ClientOptions) (*udpTransport, func(), error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, nil, err
	}
	t := &udpTransport{conn: conn, ackTimeout: o.ackTimeout(), maxRetransmit: o.maxRetransmit()}
	return t, func() { conn.Close() }, nil
}

func randomTokenMID() ([]byte, uint16) {
	token := make([]byte, 4)
	rand.Read(token)
	var midb [2]byte
	rand.Read(midb[:])
	return token, binary.BigEndian.Uint16(midb[:])
}

func doRequest(addr string, code int, path string, payload []byte) (int, []byte, error) {
	return doRequestOpts(addr, code, path, payload, ClientOptions{})
}

func doRequestOpts(addr string, code int, path string, payload []byte, o ClientOptions) (int, []byte, error) {
	t, closeFn, err := dialTransportOpts(addr, o)
	if err != nil {
		return 0, nil, err
	}
	defer closeFn()
	token, mid := randomTokenMID()
	m, err := t.roundTrip(buildRequest(code, mid, token, path, payload))
	if err != nil {
		return 0, nil, err
	}
	return m.code, m.payload, nil
}

func Get(addr, path string) (int, []byte, error) { return doRequest(addr, CodeGET, path, nil) }
func Put(addr, path string, payload []byte) (int, []byte, error) {
	return doRequest(addr, CodePUT, path, payload)
}

// GetWithOptions is Get with CON retransmission tuning.
func GetWithOptions(addr, path string, o ClientOptions) (int, []byte, error) {
	return doRequestOpts(addr, CodeGET, path, nil, o)
}

// PutWithOptions is Put with CON retransmission tuning.
func PutWithOptions(addr, path string, payload []byte, o ClientOptions) (int, []byte, error) {
	return doRequestOpts(addr, CodePUT, path, payload, o)
}

// getBlockwise fetches a resource with Block2 follow-ups at the given SZX.
func getBlockwise(t transport, path string, szx int) (int, []byte, error) {
	token, mid := randomTokenMID()
	var body []byte
	var etag []byte
	for num := 0; ; num++ {
		b := blockOption{num: num, szx: szx}
		m, err := t.roundTrip(buildRequestOpts(typeCON, CodeGET, mid, token, path, nil,
			[]option{{optBlock2, b.encode()}}))
		if err != nil {
			return 0, nil, err
		}
		mid++
		if m.code < 64 || m.code >= 96 {
			return m.code, m.payload, nil
		}
		if len(m.etags) > 0 {
			if etag != nil && !etagEqual(etag, m.etags[0]) {
				return m.code, nil, errors.New("coap: ETag changed during block-wise transfer")
			}
			etag = m.etags[0]
		}
		body = append(body, m.payload...)
		if m.block2 == nil || !m.block2.more {
			return m.code, body, nil
		}
		szx = m.block2.szx
		// Next NUM must address the byte after what we hold, in units of
		// the (possibly renegotiated) block size.
		num = len(body)/(16<<szx) - 1
	}
}

// putBlockwise uploads a body with Block1 at the given SZX, adapting if the
// server negotiates a smaller block size in its 2.31 Continue responses.
func putBlockwise(t transport, path string, payload []byte, szx int) (int, []byte, error) {
	token, mid := randomTokenMID()
	if len(payload) == 0 {
		m, err := t.roundTrip(buildRequest(CodePUT, mid, token, path, nil))
		if err != nil {
			return 0, nil, err
		}
		return m.code, m.payload, nil
	}
	sent := 0
	for {
		size := 16 << szx
		end := min(sent+size, len(payload))
		more := end < len(payload)
		b := blockOption{num: sent / size, more: more, szx: szx}
		opts := []option{{optBlock1, b.encode()}}
		if sent == 0 {
			opts = append(opts, option{optSize1, encodeUint(uint32(len(payload)))})
		}
		m, err := t.roundTrip(buildRequestOpts(typeCON, CodePUT, mid, token, path, payload[sent:end], opts))
		if err != nil {
			return 0, nil, err
		}
		mid++
		if !more {
			return m.code, m.payload, nil
		}
		if m.code != CodeContinue {
			return m.code, m.payload, fmt.Errorf("coap: expected 2.31 Continue, got code %d", m.code)
		}
		sent = end
		if m.block1 != nil && m.block1.szx < szx {
			szx = m.block1.szx // sent is a multiple of the smaller size
		}
	}
}

func blockSZX(blockSize int) (int, error) {
	if blockSize == 0 {
		return 6, nil
	}
	szx, ok := szxFromSize(blockSize)
	if !ok {
		return 0, fmt.Errorf("coap: block size %d is not a power of two in [16,1024]", blockSize)
	}
	return szx, nil
}

// GetBlockwise GETs path using Block2 transfers of blockSize bytes
// (power of two in [16,1024]; 0 means 1024), reassembling the body.
func GetBlockwise(addr, path string, blockSize int) (int, []byte, error) {
	szx, err := blockSZX(blockSize)
	if err != nil {
		return 0, nil, err
	}
	t, closeFn, err := dialTransport(addr)
	if err != nil {
		return 0, nil, err
	}
	defer closeFn()
	return getBlockwise(t, path, szx)
}

// PutBlockwise PUTs payload using Block1 transfers of blockSize bytes
// (power of two in [16,1024]; 0 means 1024).
func PutBlockwise(addr, path string, payload []byte, blockSize int) (int, []byte, error) {
	szx, err := blockSZX(blockSize)
	if err != nil {
		return 0, nil, err
	}
	t, closeFn, err := dialTransport(addr)
	if err != nil {
		return 0, nil, err
	}
	defer closeFn()
	return putBlockwise(t, path, payload, szx)
}
