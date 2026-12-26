// Package libp2p implements libp2p wire subsets: multistream-select
// 1.0.0 negotiation, the Noise XX secure transport with real
// cryptography (X25519 via crypto/ecdh, in-package ChaCha20-Poly1305,
// handshake state machine and encrypted transport — noise_crypto.go,
// chacha.go), yamux framing plus a full session with stream flow
// control/ping/goaway/reset (yamux_session.go), and identify /
// identify-push / ping codecs and handlers (identify.go,
// ping_identify.go).
//
// Not implemented: TLS secure channel, peer IDs, multiaddr parsing,
// mplex, signed peer record verification, libp2p identity-signature
// verification (a caller hook on the Noise handshake). After
// Select/Negotiate succeeds the connection belongs to the chosen
// protocol's own codec.
package libp2p

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: B; oracle: multistream-select specification (libp2p/specs)
protocol libp2p {
  version "multistream/1.0.0"
  bearer tcp | quic | websocket
  security noise | tls
  framing varint_length_prefixed_lines
  map negotiate -> peer.session
  map select -> peer.session
}
`

// Header is the multistream-select protocol header line.
const Header = "/multistream/1.0.0"

// NA is the rejection line.
const NA = "na"

// DefaultMaxMessage bounds one negotiation line (protocol IDs are short).
const DefaultMaxMessage = 1024

// DefaultMaxProposals bounds how many proposals Negotiate will reject
// with "na" before giving up, so a peer cannot loop it forever.
const DefaultMaxProposals = 16

// Options configures negotiation limits. Zero values use defaults.
type Options struct {
	MaxMessage   int
	MaxProposals int
}

func (o Options) maxMessage() int {
	if o.MaxMessage > 0 {
		return o.MaxMessage
	}
	return DefaultMaxMessage
}

func (o Options) maxProposals() int {
	if o.MaxProposals > 0 {
		return o.MaxProposals
	}
	return DefaultMaxProposals
}

// EncodeMessage frames one negotiation line: <uvarint length><line>\n,
// where length includes the trailing newline.
func EncodeMessage(line string) ([]byte, error) {
	if strings.ContainsAny(line, "\r\n") || line == "" {
		return nil, fmt.Errorf("%w: invalid negotiation line %q", kernel.ErrMalformed, line)
	}
	body := line + "\n"
	out := binary.AppendUvarint(nil, uint64(len(body)))
	return append(out, body...), nil
}

// WriteMessage writes one framed negotiation line to w.
func WriteMessage(w io.Writer, line string) error {
	b, err := EncodeMessage(line)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadMessage reads one framed negotiation line from r and returns it
// without the trailing newline. It reads byte-exactly (no buffered
// over-read), so the stream can be handed to the negotiated protocol.
func ReadMessage(r io.Reader) (string, error) {
	return readMessage(r, Options{})
}

func readMessage(r io.Reader, opts Options) (string, error) {
	length, err := readUvarint(r)
	if err != nil {
		return "", err
	}
	if length == 0 || length > uint64(opts.maxMessage()) {
		return "", fmt.Errorf("%w: negotiation message length %d", kernel.ErrTooLarge, length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if buf[len(buf)-1] != '\n' {
		return "", fmt.Errorf("%w: negotiation line missing newline", kernel.ErrMalformed)
	}
	line := strings.TrimSuffix(string(buf[:len(buf)-1]), "\r")
	if line == "" || strings.ContainsAny(line, "\r\n") {
		return "", fmt.Errorf("%w: invalid negotiation line %q", kernel.ErrMalformed, line)
	}
	return line, nil
}

// readUvarint reads a varint one byte at a time so no bytes belonging
// to the next protocol are consumed.
func readUvarint(r io.Reader) (uint64, error) {
	var v uint64
	var shift uint
	var one [1]byte
	for i := 0; i < binary.MaxVarintLen64; i++ {
		if _, err := io.ReadFull(r, one[:]); err != nil {
			return 0, err
		}
		b := one[0]
		if shift == 63 && b > 1 {
			return 0, fmt.Errorf("%w: varint overflow", kernel.ErrMalformed)
		}
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
		shift += 7
	}
	return 0, fmt.Errorf("%w: varint too long", kernel.ErrMalformed)
}

func validProtocolID(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, " \r\n")
}

// Select is the dialer side: it proposes proto and returns nil only if
// the peer echoes proto back. A "na" reply yields an error wrapping
// kernel.ErrUnknownOperation. Callers should set a deadline on conn.
func Select(conn net.Conn, proto string) error {
	return SelectWithOptions(conn, proto, Options{})
}

// SelectWithOptions is Select with custom limits.
func SelectWithOptions(conn net.Conn, proto string, opts Options) error {
	if !validProtocolID(proto) {
		return fmt.Errorf("%w: invalid protocol id %q", kernel.ErrMalformed, proto)
	}
	if err := WriteMessage(conn, Header); err != nil {
		return err
	}
	peerHeader, err := readMessage(conn, opts)
	if err != nil {
		return err
	}
	if peerHeader != Header {
		return fmt.Errorf("%w: peer header %q, want %q", kernel.ErrMalformed, peerHeader, Header)
	}
	if err := WriteMessage(conn, proto); err != nil {
		return err
	}
	resp, err := readMessage(conn, opts)
	if err != nil {
		return err
	}
	switch resp {
	case proto:
		return nil
	case NA:
		return fmt.Errorf("%w: peer does not support %s", kernel.ErrUnknownOperation, proto)
	default:
		return fmt.Errorf("%w: unexpected negotiation reply %q", kernel.ErrMalformed, resp)
	}
}

// Negotiate is the listener side: it answers the header, then accepts
// the first proposed protocol that is in protocols, replying "na" to
// unsupported proposals (up to Options.MaxProposals). It returns the
// selected protocol ID. Callers should set a deadline on conn.
func Negotiate(conn net.Conn, protocols ...string) (string, error) {
	return NegotiateWithOptions(conn, Options{}, protocols...)
}

// NegotiateWithOptions is Negotiate with custom limits.
func NegotiateWithOptions(conn net.Conn, opts Options, protocols ...string) (string, error) {
	supported := make(map[string]bool, len(protocols))
	for _, p := range protocols {
		if !validProtocolID(p) {
			return "", fmt.Errorf("%w: invalid protocol id %q", kernel.ErrMalformed, p)
		}
		supported[p] = true
	}
	peerHeader, err := readMessage(conn, opts)
	if err != nil {
		return "", err
	}
	if peerHeader != Header {
		return "", fmt.Errorf("%w: peer header %q, want %q", kernel.ErrMalformed, peerHeader, Header)
	}
	if err := WriteMessage(conn, Header); err != nil {
		return "", err
	}
	for i := 0; i < opts.maxProposals(); i++ {
		proposal, err := readMessage(conn, opts)
		if err != nil {
			return "", err
		}
		if !validProtocolID(proposal) {
			return "", fmt.Errorf("%w: invalid protocol id %q", kernel.ErrMalformed, proposal)
		}
		if supported[proposal] {
			if err := WriteMessage(conn, proposal); err != nil {
				return "", err
			}
			return proposal, nil
		}
		if err := WriteMessage(conn, NA); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("%w: too many unsupported proposals", kernel.ErrUnknownOperation)
}
