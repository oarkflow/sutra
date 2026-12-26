// Package amqp implements a subset of AMQP 0-9-1: the frame codec, the
// connection handshake (protocol header, connection.start/tune/open,
// PLAIN auth), and an in-memory broker (see broker.go).
//
// Supported wire surface (AMQP 0-9-1 class/method ids):
//   - connection (10): start/start-ok, tune/tune-ok, open/open-ok,
//     close/close-ok (both directions). PLAIN credentials are verified
//     only when Options.CheckAuth is set; otherwise any start-ok is
//     accepted, as before. The vhost in connection.open selects an
//     isolated exchange/queue namespace (auto-created in this subset,
//     unlike RabbitMQ where vhosts must pre-exist). Negotiated
//     heartbeats are sent and enforced: a peer silent for 2x the
//     negotiated interval is disconnected. TLS via Options.TLSConfig
//     or ServeTLS.
//   - channel (20): open/open-ok, flow/flow-ok, close/close-ok.
//   - exchange (40): declare/declare-ok (direct, fanout, topic, and
//     headers routing with x-match all/any; x-alternate-exchange),
//     delete/delete-ok.
//     Exchange-to-exchange bind/unbind is NOT implemented (540).
//   - queue (50): declare/declare-ok (x-dead-letter-exchange,
//     x-dead-letter-routing-key, x-message-ttl, x-max-length,
//     x-max-length-bytes, x-overflow arguments honored),
//     bind/bind-ok, unbind/unbind-ok, purge/purge-ok, delete/delete-ok.
//   - basic (60): qos/qos-ok (prefetch-count, per-consumer or global;
//     prefetch-size is not enforced),
//     consume/consume-ok, cancel/cancel-ok, publish (content header +
//     body frames, mandatory returns via basic.return), deliver,
//     get/get-ok/get-empty, ack, nack, reject, recover/recover-ok,
//     recover-async. Nack/reject without requeue and message expiry
//     (queue x-message-ttl or per-message expiration) dead-letter to
//     the queue's DLX when configured.
//   - tx (90): select/commit/rollback; publishes and ack/nack/reject
//     are buffered and applied in order on commit, discarded on
//     rollback. Confirm mode and tx mode are mutually exclusive.
//   - confirm (85): select/select-ok publisher confirms; each publish
//     gets a sequence number from 1 and a basic.ack (or basic.nack on
//     a store failure) after routing/persistence.
//
// Content properties subset: content-type, content-encoding, headers
// (field table), delivery-mode, priority, correlation-id, reply-to,
// expiration, message-id, timestamp, type, user-id, app-id, cluster-id
// are all decoded, preserved through routing, and re-encoded on
// delivery. Field tables support the t/b/B/U/u/I/i/L/l/f/d/D/s/S/A/T/
// F/V/x types.
//
// Persistence: Options.Store persists durable exchanges/queues/
// bindings and persistent (delivery-mode 2) messages in durable
// queues, including delivered-but-unacked messages (recovered as
// ready with redelivered set). NewFileStore is a whole-state JSON
// snapshot; NewWALStore is an append-only write-ahead log of
// granular diff records with CRC-framed torn-tail tolerance, replay
// on startup, and compaction to a single snapshot record. The
// default is an in-memory store. Consumer/channel state never
// persists.
//
// Alternate exchanges: exchange.declare argument
// x-alternate-exchange reroutes unroutable messages to that exchange
// (cycles cut). Queue length limits: x-max-length and
// x-max-length-bytes over ready messages with x-overflow drop-head
// (default; dropped heads dead-letter when a DLX is set),
// reject-publish (refused; confirm nack / mandatory return), and
// reject-publish-dlx.
//
// Clustering subset (cluster.go): in-process node join, queue
// mirroring to peers, and failover promotion of a mirror. No network
// replication protocol or consensus.
//
// Honest limits: single-process broker subset, not a RabbitMQ
// replacement. No exchange auto-delete, x-expires and other x-
// arguments beyond DLX/TTL/alternate/max-length are ignored,
// basic.consume no-local is ignored, no SASL mechanism other than
// PLAIN, dead-letter cycle detection is a simple death-count cap,
// x-death headers are reduced to x-first-death-queue/reason, WAL
// fsyncs per mutation (no group commit), and cluster mirroring is
// whole-queue state copy without split-brain protection beyond
// demotion on promotion. Message bodies are capped at 64 MiB
// assembled; single frames at MaxFrameSize.
package amqp

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this protocol.
const Definition = `
// tier: B; oracle: RabbitMQ, raw-wire tests
protocol amqp {
  version "0-9-1"
  bearer tcp:5672
  security none | sasl_plain | tls
  framing frame_type_u8_channel_u16be_size_u32be_payload_end_0xce
  message connection_start { class 10; method 10 }
  message connection_open { class 10; method 40; vhost shortstr }
  message channel_open { class 20; method 10 }
  message exchange_declare { class 40; method 10; type direct|fanout|topic|headers }
  message queue_declare { class 50; method 10 }
  message queue_bind { class 50; method 20 }
  message basic_publish { class 60; method 40; content_header; body_frames }
  message basic_consume { class 60; method 20 }
  message basic_deliver { class 60; method 60 }
  message basic_ack { class 60; method 80 }
  message basic_nack { class 60; method 120 }
  map connection.open -> session.open
  map basic.publish -> messaging.publish
  map basic.consume -> messaging.consume
  compliance { max_frame: 131072 }
}
`

// ProtocolHeader is the 8-byte AMQP 0-9-1 greeting.
var ProtocolHeader = []byte{'A', 'M', 'Q', 'P', 0, 0, 9, 1}

// Frame types.
const (
	FrameMethod    = 1
	FrameHeader    = 2
	FrameBody      = 3
	FrameHeartbeat = 8
)

// FrameEnd is the mandatory frame-end octet.
const FrameEnd = 0xCE

// MaxFrameSize bounds one frame payload.
const MaxFrameSize = 1 << 20

// MaxMessageSize bounds one assembled content body.
const MaxMessageSize = 64 << 20

// Class ids.
const (
	ClassConnection = 10
	ClassChannel    = 20
	ClassExchange   = 40
	ClassQueue      = 50
	ClassBasic      = 60
	ClassConfirm    = 85
	ClassTx         = 90
)

// Connection class method ids.
const (
	MethodStart    = 10
	MethodStartOK  = 11
	MethodSecure   = 20
	MethodSecureOK = 21
	MethodTune     = 30
	MethodTuneOK   = 31
	MethodOpen     = 40
	MethodOpenOK   = 41
	MethodClose    = 50
	MethodCloseOK  = 51
)

// Channel class method ids.
const (
	MethodChannelOpen    = 10
	MethodChannelOpenOK  = 11
	MethodChannelFlow    = 20
	MethodChannelFlowOK  = 21
	MethodChannelClose   = 40
	MethodChannelCloseOK = 41
)

// Exchange class method ids.
const (
	MethodExchangeDeclare   = 10
	MethodExchangeDeclareOK = 11
	MethodExchangeDelete    = 20
	MethodExchangeDeleteOK  = 21
	MethodExchangeBind      = 30
	MethodExchangeBindOK    = 31
	MethodExchangeUnbind    = 40
	MethodExchangeUnbindOK  = 41
)

// Queue class method ids.
const (
	MethodQueueDeclare   = 10
	MethodQueueDeclareOK = 11
	MethodQueueBind      = 20
	MethodQueueBindOK    = 21
	MethodQueuePurge     = 30
	MethodQueuePurgeOK   = 31
	MethodQueueDelete    = 40
	MethodQueueDeleteOK  = 41
	MethodQueueUnbind    = 50
	MethodQueueUnbindOK  = 51
)

// Basic class method ids.
const (
	MethodBasicQos          = 10
	MethodBasicQosOK        = 11
	MethodBasicConsume      = 20
	MethodBasicConsumeOK    = 21
	MethodBasicCancel       = 30
	MethodBasicCancelOK     = 31
	MethodBasicPublish      = 40
	MethodBasicReturn       = 50
	MethodBasicDeliver      = 60
	MethodBasicGet          = 70
	MethodBasicGetOK        = 71
	MethodBasicGetEmpty     = 72
	MethodBasicAck          = 80
	MethodBasicReject       = 90
	MethodBasicRecoverAsync = 100
	MethodBasicRecover      = 110
	MethodBasicRecoverOK    = 111
	MethodBasicNack         = 120
)

// Confirm class method ids.
const (
	MethodConfirmSelect   = 10
	MethodConfirmSelectOK = 11
)

// Tx class method ids.
const (
	MethodTxSelect     = 10
	MethodTxSelectOK   = 11
	MethodTxCommit     = 20
	MethodTxCommitOK   = 21
	MethodTxRollback   = 30
	MethodTxRollbackOK = 31
)

// AMQP reply codes used by this subset.
const (
	ReplySuccess            = 200
	ReplyNoRoute            = 312
	ReplyAccessRefused      = 403
	ReplyNotFound           = 404
	ReplyResourceLocked     = 405
	ReplyPreconditionFailed = 406
	ReplyFrameError         = 501
	ReplyCommandInvalid     = 503
	ReplyChannelError       = 504
	ReplyNotAllowed         = 530
	ReplyNotImplemented     = 540
)

// Frame is one AMQP frame.
type Frame struct {
	Type    uint8
	Channel uint16
	Payload []byte
}

// EncodeFrame serializes one frame including the 0xCE end octet.
func EncodeFrame(f Frame) []byte {
	out := make([]byte, 7, 8+len(f.Payload))
	out[0] = f.Type
	binary.BigEndian.PutUint16(out[1:3], f.Channel)
	binary.BigEndian.PutUint32(out[3:7], uint32(len(f.Payload)))
	out = append(out, f.Payload...)
	return append(out, FrameEnd)
}

// DecodeFrame parses exactly one frame from b.
func DecodeFrame(b []byte) (Frame, error) {
	var f Frame
	if len(b) < 8 {
		return f, fmt.Errorf("%w: short amqp frame", kernel.ErrMalformed)
	}
	size := int(binary.BigEndian.Uint32(b[3:7]))
	if size < 0 || size > MaxFrameSize {
		return f, fmt.Errorf("%w: bad amqp frame size %d", kernel.ErrMalformed, size)
	}
	if len(b) != 7+size+1 {
		return f, fmt.Errorf("%w: amqp frame size %d, buffer %d", kernel.ErrMalformed, size, len(b))
	}
	if b[7+size] != FrameEnd {
		return f, fmt.Errorf("%w: amqp frame missing 0xCE end octet", kernel.ErrMalformed)
	}
	f.Type = b[0]
	f.Channel = binary.BigEndian.Uint16(b[1:3])
	f.Payload = append([]byte(nil), b[7:7+size]...)
	return f, nil
}

// ReadFrame reads one frame from a stream.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	size := int(binary.BigEndian.Uint32(hdr[3:7]))
	if size < 0 || size > MaxFrameSize {
		return Frame{}, fmt.Errorf("%w: bad amqp frame size %d", kernel.ErrMalformed, size)
	}
	rest := make([]byte, size+1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return Frame{}, err
	}
	if rest[size] != FrameEnd {
		return Frame{}, fmt.Errorf("%w: amqp frame missing 0xCE end octet", kernel.ErrMalformed)
	}
	return Frame{Type: hdr[0], Channel: binary.BigEndian.Uint16(hdr[1:3]),
		Payload: rest[:size]}, nil
}

// WriteFrame encodes and writes one frame.
func WriteFrame(w io.Writer, f Frame) error {
	_, err := w.Write(EncodeFrame(f))
	return err
}

// EncodeMethodFrame builds a method frame: class-id, method-id, args.
func EncodeMethodFrame(channel, classID, methodID uint16, args []byte) []byte {
	payload := make([]byte, 4, 4+len(args))
	binary.BigEndian.PutUint16(payload[0:2], classID)
	binary.BigEndian.PutUint16(payload[2:4], methodID)
	payload = append(payload, args...)
	return EncodeFrame(Frame{Type: FrameMethod, Channel: channel, Payload: payload})
}

// ParseMethod splits a method frame payload into class, method, args.
func ParseMethod(f Frame) (classID, methodID uint16, args []byte, err error) {
	if f.Type != FrameMethod || len(f.Payload) < 4 {
		return 0, 0, nil, fmt.Errorf("%w: not an amqp method frame", kernel.ErrMalformed)
	}
	return binary.BigEndian.Uint16(f.Payload[0:2]),
		binary.BigEndian.Uint16(f.Payload[2:4]), f.Payload[4:], nil
}

// --- AMQP field helpers ---------------------------------------------------

func appendShortStr(b []byte, s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	return append(append(b, byte(len(s))), s...)
}

func appendLongStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func appendBits(b []byte, bits ...bool) []byte {
	for i := 0; i < len(bits); i += 8 {
		var octet byte
		for j := 0; j < 8 && i+j < len(bits); j++ {
			if bits[i+j] {
				octet |= 1 << uint(j)
			}
		}
		b = append(b, octet)
	}
	if len(bits) == 0 {
		return append(b, 0)
	}
	return b
}

// argReader decodes method arguments; the first error sticks.
type argReader struct {
	b   []byte
	off int
	err error
}

func (r *argReader) fail(what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: truncated amqp %s", kernel.ErrMalformed, what)
	}
}

func (r *argReader) u8() uint8 {
	if r.err != nil || len(r.b)-r.off < 1 {
		r.fail("octet")
		return 0
	}
	v := r.b[r.off]
	r.off++
	return v
}

func (r *argReader) u16() uint16 {
	if r.err != nil || len(r.b)-r.off < 2 {
		r.fail("short")
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.off:])
	r.off += 2
	return v
}

func (r *argReader) u32() uint32 {
	if r.err != nil || len(r.b)-r.off < 4 {
		r.fail("long")
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

func (r *argReader) u64() uint64 {
	if r.err != nil || len(r.b)-r.off < 8 {
		r.fail("longlong")
		return 0
	}
	v := binary.BigEndian.Uint64(r.b[r.off:])
	r.off += 8
	return v
}

func (r *argReader) shortStr() string {
	n := int(r.u8())
	if r.err != nil || len(r.b)-r.off < n {
		r.fail("shortstr")
		return ""
	}
	s := string(r.b[r.off : r.off+n])
	r.off += n
	return s
}

func (r *argReader) longStr() string {
	n := int(r.u32())
	if r.err != nil || n < 0 || len(r.b)-r.off < n {
		r.fail("longstr")
		return ""
	}
	s := string(r.b[r.off : r.off+n])
	r.off += n
	return s
}

// bits reads n consecutive bit fields, packed LSB-first per octet.
func (r *argReader) bits(n int) []bool {
	out := make([]bool, n)
	for i := 0; i < n; i += 8 {
		octet := r.u8()
		for j := 0; j < 8 && i+j < n; j++ {
			out[i+j] = octet&(1<<uint(j)) != 0
		}
	}
	return out
}

func (r *argReader) table() map[string]any {
	m, rest, err := DecodeFieldTable(r.b[r.off:])
	if err != nil {
		if r.err == nil {
			r.err = err
		}
		return nil
	}
	r.off = len(r.b) - len(rest)
	return m
}

func readShortStr(b []byte) (string, []byte, error) {
	if len(b) < 1 || len(b)-1 < int(b[0]) {
		return "", nil, fmt.Errorf("%w: truncated amqp shortstr", kernel.ErrMalformed)
	}
	return string(b[1 : 1+b[0]]), b[1+b[0]:], nil
}

// --- Field tables ---------------------------------------------------------

// EncodeFieldTable encodes a field table with its long length prefix.
// Values map to wire types as: bool t, int8 b, uint8 B, int16 U,
// uint16 u, int32 I, uint32 i, int64/int L, uint64 l, float32 f,
// float64 d, string S, []byte x, []any A, map[string]any F, nil V,
// time.Time T. Unsupported value types encode as void (V).
func EncodeFieldTable(m map[string]any) []byte {
	var body []byte
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		body = appendShortStr(body, k)
		body = appendFieldValue(body, m[k])
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	return append(out, body...)
}

func appendFieldValue(b []byte, v any) []byte {
	switch v := v.(type) {
	case nil:
		return append(b, 'V')
	case bool:
		if v {
			return append(b, 't', 1)
		}
		return append(b, 't', 0)
	case int8:
		return append(b, 'b', byte(v))
	case uint8:
		return append(b, 'B', v)
	case int16:
		return binary.BigEndian.AppendUint16(append(b, 'U'), uint16(v))
	case uint16:
		return binary.BigEndian.AppendUint16(append(b, 'u'), v)
	case int32:
		return binary.BigEndian.AppendUint32(append(b, 'I'), uint32(v))
	case uint32:
		return binary.BigEndian.AppendUint32(append(b, 'i'), v)
	case int64:
		return binary.BigEndian.AppendUint64(append(b, 'L'), uint64(v))
	case int:
		return binary.BigEndian.AppendUint64(append(b, 'L'), uint64(v))
	case uint64:
		return binary.BigEndian.AppendUint64(append(b, 'l'), v)
	case float32:
		return binary.BigEndian.AppendUint32(append(b, 'f'), math.Float32bits(v))
	case float64:
		return binary.BigEndian.AppendUint64(append(b, 'd'), math.Float64bits(v))
	case string:
		return appendLongStr(append(b, 'S'), v)
	case []byte:
		b = binary.BigEndian.AppendUint32(append(b, 'x'), uint32(len(v)))
		return append(b, v...)
	case []any:
		var body []byte
		for _, e := range v {
			body = appendFieldValue(body, e)
		}
		b = binary.BigEndian.AppendUint32(append(b, 'A'), uint32(len(body)))
		return append(b, body...)
	case map[string]any:
		return append(append(b, 'F'), EncodeFieldTable(v)...)
	case time.Time:
		return binary.BigEndian.AppendUint64(append(b, 'T'), uint64(v.Unix()))
	default:
		return append(b, 'V')
	}
}

// DecodeFieldTable decodes a length-prefixed field table from the front
// of b, returning the table and the remaining bytes. Decoded Go types
// mirror EncodeFieldTable (s and S both decode to string, D decimal to
// float64, T timestamp to time.Time).
func DecodeFieldTable(b []byte) (map[string]any, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("%w: truncated amqp field table", kernel.ErrMalformed)
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || len(b)-4 < n {
		return nil, nil, fmt.Errorf("%w: truncated amqp field table", kernel.ErrMalformed)
	}
	body, rest := b[4:4+n], b[4+n:]
	m := make(map[string]any)
	for len(body) > 0 {
		name, r, err := readShortStr(body)
		if err != nil {
			return nil, nil, err
		}
		v, r2, err := decodeFieldValue(r)
		if err != nil {
			return nil, nil, err
		}
		m[name] = v
		body = r2
	}
	return m, rest, nil
}

func decodeFieldValue(b []byte) (any, []byte, error) {
	if len(b) < 1 {
		return nil, nil, fmt.Errorf("%w: truncated amqp field value", kernel.ErrMalformed)
	}
	typ, rest := b[0], b[1:]
	need := func(n int) error {
		if len(rest) < n {
			return fmt.Errorf("%w: truncated amqp field value %c", kernel.ErrMalformed, typ)
		}
		return nil
	}
	switch typ {
	case 'V':
		return nil, rest, nil
	case 't':
		if err := need(1); err != nil {
			return nil, nil, err
		}
		return rest[0] != 0, rest[1:], nil
	case 'b':
		if err := need(1); err != nil {
			return nil, nil, err
		}
		return int8(rest[0]), rest[1:], nil
	case 'B':
		if err := need(1); err != nil {
			return nil, nil, err
		}
		return rest[0], rest[1:], nil
	case 'U':
		if err := need(2); err != nil {
			return nil, nil, err
		}
		return int16(binary.BigEndian.Uint16(rest)), rest[2:], nil
	case 'u':
		if err := need(2); err != nil {
			return nil, nil, err
		}
		return binary.BigEndian.Uint16(rest), rest[2:], nil
	case 'I':
		if err := need(4); err != nil {
			return nil, nil, err
		}
		return int32(binary.BigEndian.Uint32(rest)), rest[4:], nil
	case 'i':
		if err := need(4); err != nil {
			return nil, nil, err
		}
		return binary.BigEndian.Uint32(rest), rest[4:], nil
	case 'L':
		if err := need(8); err != nil {
			return nil, nil, err
		}
		return int64(binary.BigEndian.Uint64(rest)), rest[8:], nil
	case 'l':
		if err := need(8); err != nil {
			return nil, nil, err
		}
		return binary.BigEndian.Uint64(rest), rest[8:], nil
	case 'f':
		if err := need(4); err != nil {
			return nil, nil, err
		}
		return math.Float32frombits(binary.BigEndian.Uint32(rest)), rest[4:], nil
	case 'd':
		if err := need(8); err != nil {
			return nil, nil, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(rest)), rest[8:], nil
	case 'D': // decimal: scale octet + int32
		if err := need(5); err != nil {
			return nil, nil, err
		}
		v := float64(int32(binary.BigEndian.Uint32(rest[1:5])))
		for i := 0; i < int(rest[0]); i++ {
			v /= 10
		}
		return v, rest[5:], nil
	case 's':
		return readShortStr(rest)
	case 'S', 'x':
		if err := need(4); err != nil {
			return nil, nil, err
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		if n < 0 || len(rest)-4 < n {
			return nil, nil, fmt.Errorf("%w: truncated amqp longstr field", kernel.ErrMalformed)
		}
		if typ == 'x' {
			return append([]byte(nil), rest[4:4+n]...), rest[4+n:], nil
		}
		return string(rest[4 : 4+n]), rest[4+n:], nil
	case 'A':
		if err := need(4); err != nil {
			return nil, nil, err
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		if n < 0 || len(rest)-4 < n {
			return nil, nil, fmt.Errorf("%w: truncated amqp array field", kernel.ErrMalformed)
		}
		body, tail := rest[4:4+n], rest[4+n:]
		var arr []any
		for len(body) > 0 {
			v, r, err := decodeFieldValue(body)
			if err != nil {
				return nil, nil, err
			}
			arr = append(arr, v)
			body = r
		}
		return arr, tail, nil
	case 'F':
		return DecodeFieldTable(rest)
	case 'T':
		if err := need(8); err != nil {
			return nil, nil, err
		}
		return time.Unix(int64(binary.BigEndian.Uint64(rest)), 0).UTC(), rest[8:], nil
	default:
		return nil, nil, fmt.Errorf("%w: unknown amqp field type %c", kernel.ErrMalformed, typ)
	}
}

// --- Content properties ---------------------------------------------------

// ContentProperties is the basic-class content property set. On encode,
// a field is emitted when it is non-zero, or when it was present on a
// decoded header (so an explicitly empty content-type round-trips).
type ContentProperties struct {
	ContentType     string
	ContentEncoding string
	Headers         map[string]any
	DeliveryMode    uint8 // 1 = non-persistent, 2 = persistent
	Priority        uint8
	CorrelationID   string
	ReplyTo         string
	Expiration      string
	MessageID       string
	Timestamp       uint64
	Type            string
	UserID          string
	AppID           string
	ClusterID       string

	present uint16 // property flag bits seen on decode
}

const (
	propContentType     = 0x8000
	propContentEncoding = 0x4000
	propHeaders         = 0x2000
	propDeliveryMode    = 0x1000
	propPriority        = 0x0800
	propCorrelationID   = 0x0400
	propReplyTo         = 0x0200
	propExpiration      = 0x0100
	propMessageID       = 0x0080
	propTimestamp       = 0x0040
	propType            = 0x0020
	propUserID          = 0x0010
	propAppID           = 0x0008
	propClusterID       = 0x0004
)

func (p ContentProperties) flags() uint16 {
	f := p.present
	if p.ContentType != "" {
		f |= propContentType
	}
	if p.ContentEncoding != "" {
		f |= propContentEncoding
	}
	if p.Headers != nil {
		f |= propHeaders
	}
	if p.DeliveryMode != 0 {
		f |= propDeliveryMode
	}
	if p.Priority != 0 {
		f |= propPriority
	}
	if p.CorrelationID != "" {
		f |= propCorrelationID
	}
	if p.ReplyTo != "" {
		f |= propReplyTo
	}
	if p.Expiration != "" {
		f |= propExpiration
	}
	if p.MessageID != "" {
		f |= propMessageID
	}
	if p.Timestamp != 0 {
		f |= propTimestamp
	}
	if p.Type != "" {
		f |= propType
	}
	if p.UserID != "" {
		f |= propUserID
	}
	if p.AppID != "" {
		f |= propAppID
	}
	if p.ClusterID != "" {
		f |= propClusterID
	}
	return f
}

// EncodeContentHeader builds a content-header frame payload for classID
// (60 for basic) with the given properties and total body size.
func EncodeContentHeader(classID uint16, props ContentProperties, bodySize uint64) []byte {
	flags := props.flags()
	out := binary.BigEndian.AppendUint16(nil, classID)
	out = binary.BigEndian.AppendUint16(out, 0) // weight, always 0
	out = binary.BigEndian.AppendUint64(out, bodySize)
	out = binary.BigEndian.AppendUint16(out, flags)
	if flags&propContentType != 0 {
		out = appendShortStr(out, props.ContentType)
	}
	if flags&propContentEncoding != 0 {
		out = appendShortStr(out, props.ContentEncoding)
	}
	if flags&propHeaders != 0 {
		out = append(out, EncodeFieldTable(props.Headers)...)
	}
	if flags&propDeliveryMode != 0 {
		out = append(out, props.DeliveryMode)
	}
	if flags&propPriority != 0 {
		out = append(out, props.Priority)
	}
	if flags&propCorrelationID != 0 {
		out = appendShortStr(out, props.CorrelationID)
	}
	if flags&propReplyTo != 0 {
		out = appendShortStr(out, props.ReplyTo)
	}
	if flags&propExpiration != 0 {
		out = appendShortStr(out, props.Expiration)
	}
	if flags&propMessageID != 0 {
		out = appendShortStr(out, props.MessageID)
	}
	if flags&propTimestamp != 0 {
		out = binary.BigEndian.AppendUint64(out, props.Timestamp)
	}
	if flags&propType != 0 {
		out = appendShortStr(out, props.Type)
	}
	if flags&propUserID != 0 {
		out = appendShortStr(out, props.UserID)
	}
	if flags&propAppID != 0 {
		out = appendShortStr(out, props.AppID)
	}
	if flags&propClusterID != 0 {
		out = appendShortStr(out, props.ClusterID)
	}
	return out
}

// DecodeContentHeader parses a content-header frame payload, returning
// the class id, properties, and total body size.
func DecodeContentHeader(payload []byte) (classID uint16, props ContentProperties, bodySize uint64, err error) {
	if len(payload) < 14 {
		return 0, props, 0, fmt.Errorf("%w: short amqp content header", kernel.ErrMalformed)
	}
	classID = binary.BigEndian.Uint16(payload[0:2])
	bodySize = binary.BigEndian.Uint64(payload[4:12])
	r := &argReader{b: payload[12:]}
	flags := r.u16()
	// Consume any continuation flag words; only the first word's bits
	// name properties in 0-9-1, the rest carry none in this subset.
	for word := flags; word&0x0001 != 0; {
		word = r.u16()
		if r.err != nil {
			return 0, props, 0, r.err
		}
	}
	props.present = flags &^ 0x0001
	if flags&propContentType != 0 {
		props.ContentType = r.shortStr()
	}
	if flags&propContentEncoding != 0 {
		props.ContentEncoding = r.shortStr()
	}
	if flags&propHeaders != 0 {
		props.Headers = r.table()
	}
	if flags&propDeliveryMode != 0 {
		props.DeliveryMode = r.u8()
	}
	if flags&propPriority != 0 {
		props.Priority = r.u8()
	}
	if flags&propCorrelationID != 0 {
		props.CorrelationID = r.shortStr()
	}
	if flags&propReplyTo != 0 {
		props.ReplyTo = r.shortStr()
	}
	if flags&propExpiration != 0 {
		props.Expiration = r.shortStr()
	}
	if flags&propMessageID != 0 {
		props.MessageID = r.shortStr()
	}
	if flags&propTimestamp != 0 {
		props.Timestamp = r.u64()
	}
	if flags&propType != 0 {
		props.Type = r.shortStr()
	}
	if flags&propUserID != 0 {
		props.UserID = r.shortStr()
	}
	if flags&propAppID != 0 {
		props.AppID = r.shortStr()
	}
	if flags&propClusterID != 0 {
		props.ClusterID = r.shortStr()
	}
	if r.err != nil {
		return 0, props, 0, r.err
	}
	return classID, props, bodySize, nil
}

// EncodeConnectionStart builds connection.start args: version 0.9,
// server-properties table, mechanisms, locales.
func EncodeConnectionStart() []byte {
	table := EncodeFieldTable(map[string]any{
		"product":      "sutra",
		"version":      "0.3",
		"capabilities": map[string]any{"basic.nack": true, "publisher_confirms": true, "connection.blocked": false},
	})
	args := []byte{0, 9}
	args = append(args, table...)
	args = appendLongStr(args, "PLAIN")
	args = appendLongStr(args, "en_US")
	return args
}

// EncodeConnectionTune builds connection.tune args.
func EncodeConnectionTune(channelMax uint16, frameMax uint32, heartbeat uint16) []byte {
	args := binary.BigEndian.AppendUint16(nil, channelMax)
	args = binary.BigEndian.AppendUint32(args, frameMax)
	return binary.BigEndian.AppendUint16(args, heartbeat)
}
