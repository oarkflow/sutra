package libp2p

// AutoNAT subset (/libp2p/autonat/1.0.0): the dial-back
// request/response protobuf and a server handler that asks a
// caller-supplied dial function to dial the requester's addresses
// and reports reachability. Peer ids and multiaddrs are carried
// opaquely (this package has no multiaddr codec).
//
// Honest limits: no AutoNAT v2, no address filtering/rate
// limiting policy beyond the Refuse hook, no confidence scoring —
// one dial-back result per request.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"github.com/oarkflow/sutra/kernel"
)

// AutoNATProtocolID is the autonat v1 protocol id.
const AutoNATProtocolID = "/libp2p/autonat/1.0.0"

// AutoNAT message types.
const (
	AutoNATDial         = 0
	AutoNATDialResponse = 1
)

// AutoNAT dial response statuses.
const (
	AutoNATStatusOK          = 0
	AutoNATStatusDialError   = 1
	AutoNATStatusDialRefused = 2
)

// AutoNATPeer is the PeerInfo in a dial request.
type AutoNATPeer struct {
	ID    string
	Addrs [][]byte // multiaddr bytes, opaque
}

// AutoNATMessage is the autonat protobuf message.
type AutoNATMessage struct {
	Type       int // AutoNATDial or AutoNATDialResponse
	Peer       *AutoNATPeer
	Status     int
	StatusText string
	Addr       []byte // address that was successfully dialed
}

func appendProtoVarintField(out []byte, field int, v uint64) []byte {
	out = appendProtoVarint(out, uint64(field)<<3|0)
	return appendProtoVarint(out, v)
}

// EncodeAutoNATMessage marshals the autonat message protobuf:
// {1: type, 2: dial{1: peer{1: id, 2: addrs}}, 3:
// dialResponse{1: status, 2: statusText, 3: addr}}.
func EncodeAutoNATMessage(m *AutoNATMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil autonat message", kernel.ErrMalformed)
	}
	var out []byte
	out = appendProtoVarintField(out, 1, uint64(m.Type))
	switch m.Type {
	case AutoNATDial:
		if m.Peer == nil || m.Peer.ID == "" {
			return nil, fmt.Errorf("%w: autonat dial without peer id", kernel.ErrMalformed)
		}
		var peer []byte
		peer = appendProtoString(peer, 1, m.Peer.ID)
		for _, addr := range m.Peer.Addrs {
			peer = appendProtoBytes(peer, 2, addr)
		}
		var dial []byte
		dial = appendProtoBytes(dial, 1, peer)
		out = appendProtoBytes(out, 2, dial)
	case AutoNATDialResponse:
		var resp []byte
		resp = appendProtoVarintField(resp, 1, uint64(m.Status))
		if m.StatusText != "" {
			resp = appendProtoString(resp, 2, m.StatusText)
		}
		if len(m.Addr) > 0 {
			resp = appendProtoBytes(resp, 3, m.Addr)
		}
		out = appendProtoBytes(out, 3, resp)
	default:
		return nil, fmt.Errorf("%w: autonat message type %d", kernel.ErrMalformed, m.Type)
	}
	return out, nil
}

// DecodeAutoNATMessage parses the autonat message protobuf.
func DecodeAutoNATMessage(b []byte) (*AutoNATMessage, error) {
	m := &AutoNATMessage{}
	err := scanProtoFields(b, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			m.Type = int(varint)
		case 2: // dial
			return scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
				if field != 1 {
					return nil
				}
				peer := &AutoNATPeer{}
				err := scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
					switch field {
					case 1:
						peer.ID = string(data)
					case 2:
						peer.Addrs = append(peer.Addrs, append([]byte(nil), data...))
					}
					return nil
				})
				m.Peer = peer
				return err
			})
		case 3: // dialResponse
			return scanProtoFields(data, func(field, wireType int, varint uint64, data []byte) error {
				switch field {
				case 1:
					m.Status = int(varint)
				case 2:
					m.StatusText = string(data)
				case 3:
					m.Addr = append([]byte(nil), data...)
				}
				return nil
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// --- delimited framing (shared by autonat/relay/kad) -------------------

// MaxDelimitedMessage bounds one length-delimited protobuf message.
const MaxDelimitedMessage = 1 << 20

// WriteDelimitedMessage writes a uvarint length-prefixed message,
// as libp2p protobuf streams are framed.
func WriteDelimitedMessage(w io.Writer, payload []byte) error {
	if len(payload) > MaxDelimitedMessage {
		return fmt.Errorf("%w: delimited message %d bytes", kernel.ErrTooLarge, len(payload))
	}
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(payload)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadDelimitedMessage reads one uvarint length-prefixed message.
func ReadDelimitedMessage(r io.Reader) ([]byte, error) {
	length, err := readUvarint(r)
	if err != nil {
		return nil, err
	}
	if length > MaxDelimitedMessage {
		return nil, fmt.Errorf("%w: delimited message %d bytes", kernel.ErrTooLarge, length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// --- dial-back server / client -----------------------------------------

// AutoNATServer answers dial-back requests. Dial attempts to
// reach the peer at one of its addresses and returns the address
// that worked; Refuse, when set and returning true, refuses the
// request without dialing (rate limiting / policy).
type AutoNATServer struct {
	Dial   func(peerID string, addrs [][]byte) (dialedAddr []byte, err error)
	Refuse func(peerID string) bool
}

// HandleMessage processes one encoded dial request and returns
// the encoded dial response.
func (s *AutoNATServer) HandleMessage(reqBytes []byte) ([]byte, error) {
	req, err := DecodeAutoNATMessage(reqBytes)
	if err != nil {
		return nil, err
	}
	if req.Type != AutoNATDial || req.Peer == nil {
		return nil, fmt.Errorf("%w: expected autonat dial request", kernel.ErrMalformed)
	}
	resp := &AutoNATMessage{Type: AutoNATDialResponse}
	switch {
	case s.Refuse != nil && s.Refuse(req.Peer.ID):
		resp.Status = AutoNATStatusDialRefused
		resp.StatusText = "dial refused by policy"
	case s.Dial == nil:
		resp.Status = AutoNATStatusDialRefused
		resp.StatusText = "no dial function configured"
	default:
		addr, err := s.Dial(req.Peer.ID, req.Peer.Addrs)
		if err != nil {
			resp.Status = AutoNATStatusDialError
			resp.StatusText = err.Error()
		} else {
			resp.Status = AutoNATStatusOK
			resp.Addr = addr
		}
	}
	return EncodeAutoNATMessage(resp)
}

// ServeConn serves one autonat stream: read a delimited dial
// request, write the delimited response.
func (s *AutoNATServer) ServeConn(conn net.Conn) error {
	req, err := ReadDelimitedMessage(conn)
	if err != nil {
		return err
	}
	resp, err := s.HandleMessage(req)
	if err != nil {
		return err
	}
	return WriteDelimitedMessage(conn, resp)
}

// RequestDialBack sends a dial-back request over conn (already
// negotiated to AutoNATProtocolID) and returns the response.
// Status OK means the server could dial one of addrs.
func RequestDialBack(conn net.Conn, peerID string, addrs [][]byte) (*AutoNATMessage, error) {
	req, err := EncodeAutoNATMessage(&AutoNATMessage{
		Type: AutoNATDial, Peer: &AutoNATPeer{ID: peerID, Addrs: addrs},
	})
	if err != nil {
		return nil, err
	}
	if err := WriteDelimitedMessage(conn, req); err != nil {
		return nil, err
	}
	respBytes, err := ReadDelimitedMessage(conn)
	if err != nil {
		return nil, err
	}
	resp, err := DecodeAutoNATMessage(respBytes)
	if err != nil {
		return nil, err
	}
	if resp.Type != AutoNATDialResponse {
		return nil, fmt.Errorf("%w: expected autonat dial response, got type %d", kernel.ErrMalformed, resp.Type)
	}
	return resp, nil
}
