package libp2p

// Identify push (/ipfs/id/push/1.0.0) and ping (/ipfs/ping/1.0.0)
// handlers/codecs, plus stream-handler adapters for identify.
// Handlers take an already multistream-negotiated stream (net.Conn
// or yamux stream wrapped by the caller); protocol selection itself
// is Select/Negotiate in libp2p.go.

import (
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// PingProtocolID is the libp2p ping protocol id.
const PingProtocolID = "/ipfs/ping/1.0.0"

// PingPayloadSize is the fixed ping payload size (32 bytes echoed).
const PingPayloadSize = 32

// EncodePing validates a ping payload (exactly 32 bytes, echoed
// verbatim by the responder).
func EncodePing(payload []byte) ([]byte, error) {
	if len(payload) != PingPayloadSize {
		return nil, fmt.Errorf("%w: ping payload %d bytes, want %d", kernel.ErrMalformed, len(payload), PingPayloadSize)
	}
	return append([]byte(nil), payload...), nil
}

// DecodePing reads one 32-byte ping payload from r.
func DecodePing(r io.Reader) ([]byte, error) {
	buf := make([]byte, PingPayloadSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// HandlePing serves one ping stream: echo every 32-byte payload
// until EOF. It returns nil on clean EOF at a payload boundary.
func HandlePing(rw io.ReadWriter) error {
	for {
		payload, err := DecodePing(rw)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if _, err := rw.Write(payload); err != nil {
			return err
		}
	}
}

// PingStream sends one ping on an open ping stream and verifies the
// echo, returning the round-trip time. payload may be nil for a
// random payload.
func PingStream(rw io.ReadWriter, payload []byte) (time.Duration, error) {
	if payload == nil {
		payload = make([]byte, PingPayloadSize)
		if _, err := rand.Read(payload); err != nil {
			return 0, err
		}
	}
	enc, err := EncodePing(payload)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := rw.Write(enc); err != nil {
		return 0, err
	}
	echo, err := DecodePing(rw)
	if err != nil {
		return 0, err
	}
	for i := range enc {
		if echo[i] != enc[i] {
			return 0, fmt.Errorf("%w: ping echo mismatch at byte %d", kernel.ErrMalformed, i)
		}
	}
	return time.Since(start), nil
}

// PingHandler adapts HandlePing to a stream handler.
func PingHandler() func(net.Conn) error {
	return func(conn net.Conn) error {
		defer conn.Close()
		return HandlePing(conn)
	}
}

// --- identify / identify push ----------------------------------------

// SendIdentifyPush writes one identify message on an
// /ipfs/id/push/1.0.0 stream (same delimited protobuf as identify;
// the pusher sends unsolicited updates, the receiver just reads).
func SendIdentifyPush(w io.Writer, id *Identify) error {
	return WriteIdentify(w, id)
}

// HandleIdentifyPush reads one pushed identify message and passes it
// to fn (e.g. to update a peer store). Exactly one message is read;
// call again for further pushes on the same stream.
func HandleIdentifyPush(r io.Reader, fn func(*Identify) error) error {
	id, err := ReadIdentify(r)
	if err != nil {
		return err
	}
	if fn != nil {
		return fn(id)
	}
	return nil
}

// IdentifyPushHandler adapts HandleIdentifyPush to a stream handler
// that keeps reading pushes until EOF.
func IdentifyPushHandler(fn func(*Identify) error) func(net.Conn) error {
	return func(conn net.Conn) error {
		defer conn.Close()
		for {
			err := HandleIdentifyPush(conn, fn)
			if err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
		}
	}
}

// IdentifyHandler serves /ipfs/id/1.0.0: write our identify message,
// then close (the requester reads one delimited message).
func IdentifyHandler(ours *Identify) func(net.Conn) error {
	return func(conn net.Conn) error {
		defer conn.Close()
		return WriteIdentify(conn, ours)
	}
}

// RequestIdentify reads the peer's identify message from an
// /ipfs/id/1.0.0 stream.
func RequestIdentify(r io.Reader) (*Identify, error) {
	return ReadIdentify(r)
}
