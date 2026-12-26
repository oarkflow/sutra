// Package opcua is an OPC UA binary transport + service codec subset:
// the 8-byte chunk header, HEL/ACK, ERR, OpenSecureChannel (OPN),
// CreateSession / ActivateSession (anonymous and username tokens) /
// Read / Write / CloseSession, Browse / TranslateBrowsePathsToNodeIds
// over an in-memory address space, and subscriptions with monitored
// items / Publish data-change notifications / DeleteSubscriptions /
// DeleteMonitoredItems / SetPublishingMode (subscriptions.go), plus
// an in-memory SecureChannelServer handling that flow over chunks.
// Basic256Sha256 chunk signing/encryption and P-SHA256 key
// derivation are in security.go; the server-side Basic256Sha256
// OpenSecureChannel (asymmetric OPN, symmetric MSG/CLO) is in
// securechannel.go, X.509 trust-list validation in trustlist.go,
// event monitored items / EventFilter in events.go, Publish
// long-poll queueing in publish.go, and HistoryRead over an
// in-memory historian in history.go.
//
// Not implemented: X.509/issued user tokens, call services,
// chunk reassembly of multi-chunk messages (single final chunk
// only), discovery endpoints in CreateSession response (empty
// array), arrays with dimensions. Subset only, no compliance
// claim; see each file's comment for its exact limits.
package opcua

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: C; oracle: opc-ua-spec
protocol opcua {
  version "1.04"
  bearer tcp
  security none
  framing chunk_header
  map hello -> session.open
  map message -> device.read
}`

// Message types (3 ASCII bytes on the wire).
const (
	MsgHello       = "HEL"
	MsgAcknowledge = "ACK"
	MsgError       = "ERR"
	MsgOpenSecure  = "OPN"
	MsgCloseSecure = "CLO"
	MsgMessage     = "MSG"
)

// Final flags.
const (
	FinalFinal   = 'F' // final chunk
	FinalChunk   = 'C' // intermediate chunk
	FinalAborted = 'A' // aborted chunk
)

// MaxChunkSize bounds DecodeChunk input to avoid absurd allocations.
const MaxChunkSize = 16 << 20

// Chunk is one OPC UA transport chunk.
type Chunk struct {
	Type  string // e.g. "HEL"
	Final byte   // 'F', 'C' or 'A'
	Body  []byte
}

// EncodeChunk serialises a chunk: type(3) final(1) size u32le (incl. header) body.
func EncodeChunk(c Chunk) ([]byte, error) {
	if len(c.Type) != 3 {
		return nil, fmt.Errorf("opcua: message type %q must be 3 bytes: %w", c.Type, kernel.ErrMalformed)
	}
	for i := 0; i < 3; i++ {
		if c.Type[i] < 'A' || c.Type[i] > 'Z' {
			return nil, fmt.Errorf("opcua: message type %q must be uppercase ASCII: %w", c.Type, kernel.ErrMalformed)
		}
	}
	if c.Final != FinalFinal && c.Final != FinalChunk && c.Final != FinalAborted {
		return nil, fmt.Errorf("opcua: invalid final flag %q: %w", c.Final, kernel.ErrMalformed)
	}
	out := make([]byte, 8, 8+len(c.Body))
	copy(out, c.Type)
	out[3] = c.Final
	binary.LittleEndian.PutUint32(out[4:8], uint32(8+len(c.Body)))
	return append(out, c.Body...), nil
}

// DecodeChunk parses exactly one chunk; trailing bytes are an error.
func DecodeChunk(b []byte) (Chunk, error) {
	if len(b) < 8 {
		return Chunk{}, fmt.Errorf("opcua: chunk too short (%d bytes): %w", len(b), kernel.ErrMalformed)
	}
	size := binary.LittleEndian.Uint32(b[4:8])
	if size < 8 || size > MaxChunkSize {
		return Chunk{}, fmt.Errorf("opcua: invalid chunk size %d: %w", size, kernel.ErrMalformed)
	}
	if int(size) != len(b) {
		return Chunk{}, fmt.Errorf("opcua: chunk size %d != buffer %d: %w", size, len(b), kernel.ErrMalformed)
	}
	c := Chunk{Type: string(b[0:3]), Final: b[3], Body: append([]byte(nil), b[8:]...)}
	if _, err := EncodeChunk(c); err != nil { // reuse type/final validation
		return Chunk{}, err
	}
	return c, nil
}

// Hello is the HEL/ACK body: five u32le fields (20 bytes). For HEL the
// endpoint URL (length-prefixed string) follows in the full spec; this
// subset carries it optionally as EndpointURL.
type Hello struct {
	ProtocolVersion   uint32
	ReceiveBufferSize uint32
	SendBufferSize    uint32
	MaxMessageSize    uint32
	MaxChunkCount     uint32
	EndpointURL       string // HEL only; empty for ACK
}

func encodeHelloBody(h Hello, withURL bool) []byte {
	body := make([]byte, 20)
	binary.LittleEndian.PutUint32(body[0:4], h.ProtocolVersion)
	binary.LittleEndian.PutUint32(body[4:8], h.ReceiveBufferSize)
	binary.LittleEndian.PutUint32(body[8:12], h.SendBufferSize)
	binary.LittleEndian.PutUint32(body[12:16], h.MaxMessageSize)
	binary.LittleEndian.PutUint32(body[16:20], h.MaxChunkCount)
	if withURL {
		body = binary.LittleEndian.AppendUint32(body, uint32(len(h.EndpointURL)))
		body = append(body, h.EndpointURL...)
	}
	return body
}

func decodeHelloBody(body []byte, withURL bool) (Hello, error) {
	if len(body) < 20 {
		return Hello{}, fmt.Errorf("opcua: hello body too short (%d): %w", len(body), kernel.ErrMalformed)
	}
	h := Hello{
		ProtocolVersion:   binary.LittleEndian.Uint32(body[0:4]),
		ReceiveBufferSize: binary.LittleEndian.Uint32(body[4:8]),
		SendBufferSize:    binary.LittleEndian.Uint32(body[8:12]),
		MaxMessageSize:    binary.LittleEndian.Uint32(body[12:16]),
		MaxChunkCount:     binary.LittleEndian.Uint32(body[16:20]),
	}
	rest := body[20:]
	if withURL {
		if len(rest) < 4 {
			return Hello{}, fmt.Errorf("opcua: missing endpoint url length: %w", kernel.ErrMalformed)
		}
		n := binary.LittleEndian.Uint32(rest[:4])
		if int(n) != len(rest)-4 {
			return Hello{}, fmt.Errorf("opcua: endpoint url length %d != remaining %d: %w", n, len(rest)-4, kernel.ErrMalformed)
		}
		h.EndpointURL = string(rest[4:])
	} else if len(rest) != 0 {
		return Hello{}, fmt.Errorf("opcua: trailing bytes in ack body: %w", kernel.ErrMalformed)
	}
	return h, nil
}

// EncodeHello builds a complete HEL chunk (final).
func EncodeHello(h Hello) ([]byte, error) {
	return EncodeChunk(Chunk{Type: MsgHello, Final: FinalFinal, Body: encodeHelloBody(h, true)})
}

// DecodeHello parses a complete HEL chunk.
func DecodeHello(b []byte) (Hello, error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return Hello{}, err
	}
	if c.Type != MsgHello {
		return Hello{}, fmt.Errorf("opcua: expected HEL, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	return decodeHelloBody(c.Body, true)
}

// EncodeAck builds a complete ACK chunk (final).
func EncodeAck(h Hello) ([]byte, error) {
	return EncodeChunk(Chunk{Type: MsgAcknowledge, Final: FinalFinal, Body: encodeHelloBody(h, false)})
}

// DecodeAck parses a complete ACK chunk.
func DecodeAck(b []byte) (Hello, error) {
	c, err := DecodeChunk(b)
	if err != nil {
		return Hello{}, err
	}
	if c.Type != MsgAcknowledge {
		return Hello{}, fmt.Errorf("opcua: expected ACK, got %q: %w", c.Type, kernel.ErrMalformed)
	}
	return decodeHelloBody(c.Body, false)
}
