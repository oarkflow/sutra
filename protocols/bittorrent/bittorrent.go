// Package bittorrent implements BitTorrent wire codecs: the peer-wire
// handshake and messages (BEP 3), bencode, HTTP tracker announce
// (BEP 3/23), DHT KRPC ping/find_node/get_peers (BEP 5), the
// extension protocol with ut_metadata (BEP 10/9), and the uTP packet
// header (BEP 29). Each is a codec subset — see the per-file comments.
//
// Not implemented: piece management/choking, UDP tracker, DHT routing
// table/announce_peer, uTP congestion control, encryption. Reserved
// handshake bytes are carried verbatim except the BEP 10 bit helper.
package bittorrent

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: B; oracle: BEP 3 peer wire protocol specification
protocol bittorrent {
  version "BEP3"
  bearer tcp
  security none
  framing length_prefixed
  map handshake -> peer.session
  map message -> peer.message
  map piece -> blob.read
}
`

// DefaultPstr is the standard protocol string.
const DefaultPstr = "BitTorrent protocol"

// DefaultMaxMessage bounds a single peer message frame (piece messages
// are typically 16 KiB of block data plus overhead).
const DefaultMaxMessage = 4 << 20

// Options configures codec limits. Zero values use defaults.
type Options struct {
	MaxMessage int // maximum frame length including the 4-byte prefix payload
}

func (o Options) maxMessage() int {
	if o.MaxMessage > 0 {
		return o.MaxMessage
	}
	return DefaultMaxMessage
}

// Handshake is the peer handshake: <pstrlen><pstr><reserved 8>
// <info_hash 20><peer_id 20>.
type Handshake struct {
	Pstr     string
	Reserved [8]byte
	InfoHash [20]byte
	PeerID   [20]byte
}

// EncodeHandshake serializes h. An empty Pstr uses DefaultPstr.
func EncodeHandshake(h *Handshake) ([]byte, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: nil handshake", kernel.ErrMalformed)
	}
	pstr := h.Pstr
	if pstr == "" {
		pstr = DefaultPstr
	}
	if len(pstr) > 255 {
		return nil, fmt.Errorf("%w: pstr too long", kernel.ErrTooLarge)
	}
	out := make([]byte, 0, 1+len(pstr)+48)
	out = append(out, byte(len(pstr)))
	out = append(out, pstr...)
	out = append(out, h.Reserved[:]...)
	out = append(out, h.InfoHash[:]...)
	out = append(out, h.PeerID[:]...)
	return out, nil
}

// DecodeHandshake parses a complete handshake from b. Trailing bytes
// (a pipelined first message) are rejected; use ReadHandshake on a stream.
func DecodeHandshake(b []byte) (*Handshake, error) {
	h, n, err := decodeHandshakePrefix(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, fmt.Errorf("%w: %d trailing bytes after handshake", kernel.ErrMalformed, len(b)-n)
	}
	return h, nil
}

func decodeHandshakePrefix(b []byte) (*Handshake, int, error) {
	if len(b) < 1 {
		return nil, 0, fmt.Errorf("%w: empty handshake", kernel.ErrMalformed)
	}
	pstrlen := int(b[0])
	if pstrlen == 0 {
		return nil, 0, fmt.Errorf("%w: zero pstrlen", kernel.ErrMalformed)
	}
	total := 1 + pstrlen + 48
	if len(b) < total {
		return nil, 0, fmt.Errorf("%w: handshake truncated: %d of %d bytes", kernel.ErrMalformed, len(b), total)
	}
	h := &Handshake{Pstr: string(b[1 : 1+pstrlen])}
	off := 1 + pstrlen
	copy(h.Reserved[:], b[off:off+8])
	copy(h.InfoHash[:], b[off+8:off+28])
	copy(h.PeerID[:], b[off+28:off+48])
	return h, total, nil
}

// ReadHandshake reads exactly one handshake from r without over-reading
// into the following message stream.
func ReadHandshake(r io.Reader) (*Handshake, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	pstrlen := int(first[0])
	if pstrlen == 0 {
		return nil, fmt.Errorf("%w: zero pstrlen", kernel.ErrMalformed)
	}
	rest := make([]byte, pstrlen+48)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return DecodeHandshake(append(first[:], rest...))
}

// WriteHandshake writes h to w.
func WriteHandshake(w io.Writer, h *Handshake) error {
	b, err := EncodeHandshake(h)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Message IDs (BEP 3).
const (
	MsgChoke         byte = 0
	MsgUnchoke       byte = 1
	MsgInterested    byte = 2
	MsgNotInterested byte = 3
	MsgHave          byte = 4
	MsgBitfield      byte = 5
	MsgRequest       byte = 6
	MsgPiece         byte = 7
	MsgCancel        byte = 8
	MsgPort          byte = 9
)

// Message is one peer-wire message. KeepAlive is the zero-length frame.
// Index/Begin/Length apply to have/request/cancel/piece; Piece holds the
// block data of a piece message; Bitfield holds a bitfield payload;
// Port applies to MsgPort. Payload is the raw payload after the ID byte,
// populated on decode for forward compatibility.
type Message struct {
	KeepAlive bool
	ID        byte
	Index     uint32
	Begin     uint32
	Length    uint32
	Port      uint16
	Bitfield  []byte
	Piece     []byte
	Payload   []byte
}

// EncodeMessage serializes m as a full frame: <u32be length><id><payload>,
// where length counts id+payload (0 for keep-alive).
func EncodeMessage(m *Message) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil message", kernel.ErrMalformed)
	}
	if m.KeepAlive {
		return []byte{0, 0, 0, 0}, nil
	}
	var payload []byte
	switch m.ID {
	case MsgChoke, MsgUnchoke, MsgInterested, MsgNotInterested:
		// no payload
	case MsgHave:
		payload = binary.BigEndian.AppendUint32(nil, m.Index)
	case MsgBitfield:
		payload = m.Bitfield
	case MsgRequest, MsgCancel:
		payload = binary.BigEndian.AppendUint32(nil, m.Index)
		payload = binary.BigEndian.AppendUint32(payload, m.Begin)
		payload = binary.BigEndian.AppendUint32(payload, m.Length)
	case MsgPiece:
		payload = binary.BigEndian.AppendUint32(nil, m.Index)
		payload = binary.BigEndian.AppendUint32(payload, m.Begin)
		payload = append(payload, m.Piece...)
	case MsgPort:
		payload = binary.BigEndian.AppendUint16(nil, m.Port)
	case MsgExtended:
		// Payload is <ext id><extended payload>; see metadata.go.
		if len(m.Payload) < 1 {
			return nil, fmt.Errorf("%w: extended message without ext id", kernel.ErrMalformed)
		}
		payload = m.Payload
	default:
		return nil, fmt.Errorf("%w: unknown message id %d", kernel.ErrMalformed, m.ID)
	}
	out := make([]byte, 0, 5+len(payload))
	out = binary.BigEndian.AppendUint32(out, uint32(1+len(payload)))
	out = append(out, m.ID)
	out = append(out, payload...)
	return out, nil
}

// DecodeMessage parses one complete frame as produced by EncodeMessage.
func DecodeMessage(frame []byte) (*Message, error) {
	return decodeMessage(frame, Options{})
}

func decodeMessage(frame []byte, opts Options) (*Message, error) {
	if len(frame) < 4 {
		return nil, fmt.Errorf("%w: frame shorter than length prefix", kernel.ErrMalformed)
	}
	length := binary.BigEndian.Uint32(frame)
	if int64(length) > int64(opts.maxMessage()) {
		return nil, fmt.Errorf("%w: message length %d", kernel.ErrTooLarge, length)
	}
	if int(length) != len(frame)-4 {
		return nil, fmt.Errorf("%w: length prefix %d, frame payload %d", kernel.ErrMalformed, length, len(frame)-4)
	}
	if length == 0 {
		return &Message{KeepAlive: true}, nil
	}
	m := &Message{ID: frame[4], Payload: append([]byte(nil), frame[5:]...)}
	p := m.Payload
	switch m.ID {
	case MsgChoke, MsgUnchoke, MsgInterested, MsgNotInterested:
		if len(p) != 0 {
			return nil, fmt.Errorf("%w: message %d with %d payload bytes", kernel.ErrMalformed, m.ID, len(p))
		}
	case MsgHave:
		if len(p) != 4 {
			return nil, fmt.Errorf("%w: have payload %d bytes", kernel.ErrMalformed, len(p))
		}
		m.Index = binary.BigEndian.Uint32(p)
	case MsgBitfield:
		m.Bitfield = append([]byte(nil), p...)
	case MsgRequest, MsgCancel:
		if len(p) != 12 {
			return nil, fmt.Errorf("%w: request/cancel payload %d bytes", kernel.ErrMalformed, len(p))
		}
		m.Index = binary.BigEndian.Uint32(p)
		m.Begin = binary.BigEndian.Uint32(p[4:])
		m.Length = binary.BigEndian.Uint32(p[8:])
	case MsgPiece:
		if len(p) < 8 {
			return nil, fmt.Errorf("%w: piece payload %d bytes", kernel.ErrMalformed, len(p))
		}
		m.Index = binary.BigEndian.Uint32(p)
		m.Begin = binary.BigEndian.Uint32(p[4:])
		m.Piece = append([]byte(nil), p[8:]...)
		m.Length = uint32(len(m.Piece))
	case MsgPort:
		if len(p) != 2 {
			return nil, fmt.Errorf("%w: port payload %d bytes", kernel.ErrMalformed, len(p))
		}
		m.Port = binary.BigEndian.Uint16(p)
	case MsgExtended:
		if len(p) < 1 {
			return nil, fmt.Errorf("%w: extended message without ext id", kernel.ErrMalformed)
		}
		// Payload already holds <ext id><extended payload>.
	default:
		return nil, fmt.Errorf("%w: unknown message id %d", kernel.ErrMalformed, m.ID)
	}
	return m, nil
}

// ReadMessage reads one frame from r.
func ReadMessage(r io.Reader) (*Message, error) {
	return ReadMessageWithOptions(r, Options{})
}

// ReadMessageWithOptions reads one frame from r with custom limits.
func ReadMessageWithOptions(r io.Reader, opts Options) (*Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if int64(length) > int64(opts.maxMessage()) {
		return nil, fmt.Errorf("%w: message length %d", kernel.ErrTooLarge, length)
	}
	frame := make([]byte, 4+length)
	copy(frame, hdr[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, err
	}
	return decodeMessage(frame, opts)
}

// WriteMessage writes m as one frame to w.
func WriteMessage(w io.Writer, m *Message) error {
	b, err := EncodeMessage(m)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
