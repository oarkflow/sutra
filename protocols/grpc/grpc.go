// Package grpc implements gRPC message framing (length-prefixed, size
// limits, gzip compressed-flag encode/decode), status-trailer metadata,
// grpc-timeout deadline parsing/formatting, a service Registry (with
// file descriptors), an HTTP/2 transport over the standard library
// (ServeH2: h2c and TLS, POST /service/method mapped to the kernel
// handler or a StreamHandler, grpc-status trailers, CallH2 unary and
// ClientStream streaming client helpers), incremental server-,
// client- and bidirectional streaming, grpc.health.v1 Check/Watch,
// grpc.reflection.v1 list_services / file_by_filename /
// file_containing_symbol served from the Registry, and channelz-lite
// per-method stats — all with hand-encoded protobuf where needed.
//
// Limits, honestly: messages are opaque bytes (no protobuf codec or
// schema validation; reflection descriptor bytes are caller-supplied
// serialized FileDescriptorProtos, not generated), only the gzip
// message encoding is supported (no snappy/zstd), reflection
// extension queries get an UNIMPLEMENTED error_response, stats are
// in-process counters (no channelz wire service), and there is no
// load balancing or retry.
package grpc

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol grpc {
  version "1" tier "B" oracle "grpcurl"
  bearer http2
  security tls
  framing length_prefixed(u8 compressed_flag + u32be)
  codec protobuf(schema: imported)
  map method -> rpc.call(service, method, message)
  errors { canonical -> grpc_status_table, trailers: true }
  compliance { unknown_fields: preserve }
}`

const MaxMessageBytes = 16 << 20

// Status codes (grpc-status).
const (
	OK                 = 0
	Canceled           = 1
	Unknown            = 2
	InvalidArgument    = 3
	DeadlineExceeded   = 4
	NotFound           = 5
	AlreadyExists      = 6
	PermissionDenied   = 7
	ResourceExhausted  = 8
	FailedPrecondition = 9
	Aborted            = 10
	OutOfRange         = 11
	Unimplemented      = 12
	Internal           = 13
	Unavailable        = 14
	DataLoss           = 15
	Unauthenticated    = 16
)

var statusNames = []string{"OK", "CANCELED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"}

func StatusName(code int) string {
	if code < 0 || code >= len(statusNames) {
		return "UNKNOWN"
	}
	return statusNames[code]
}

// EncodeFrame wraps one message: 1 compressed-flag byte + u32be length.
func EncodeFrame(msg []byte, compressed bool) []byte {
	out := make([]byte, 5+len(msg))
	if compressed {
		out[0] = 1
	}
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

// DecodeFrame reads one frame. Malformed/oversized input errors.
func DecodeFrame(r io.Reader) ([]byte, bool, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false, err
	}
	if hdr[0] > 1 {
		return nil, false, kernel.ErrMalformed
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > MaxMessageBytes {
		return nil, false, kernel.ErrTooLarge
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, false, err
	}
	return msg, hdr[0] == 1, nil
}

// EncodeStatusTrailer builds grpc-status / grpc-message trailer metadata.
// The message is percent-encoded per the gRPC HTTP/2 spec.
func EncodeStatusTrailer(code int, message string) map[string]string {
	m := map[string]string{"grpc-status": strconv.Itoa(code)}
	if message != "" {
		m["grpc-message"] = percentEncode(message)
	}
	return m
}

func ParseStatusTrailer(md map[string]string) (int, string, error) {
	s, ok := md["grpc-status"]
	if !ok {
		return 0, "", fmt.Errorf("grpc: missing grpc-status trailer")
	}
	code, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || code < 0 || code > 16 {
		return 0, "", kernel.ErrMalformed
	}
	msg := ""
	if v := md["grpc-message"]; v != "" {
		dec, err := url.PathUnescape(v)
		if err != nil {
			return 0, "", kernel.ErrMalformed
		}
		msg = dec
	}
	return code, msg, nil
}

func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E || c == '%' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// MapCanonicalError maps a kernel error to a gRPC status code.
func MapCanonicalError(err error) int {
	if err == nil {
		return OK
	}
	var ke *kernel.Error
	if ok := errorAs(err, &ke); ok {
		switch ke.Code {
		case "not_found":
			return NotFound
		case "unauthorized":
			return Unauthenticated
		case "malformed", "unknown_operation":
			return InvalidArgument
		case "too_large":
			return ResourceExhausted
		}
	}
	return Internal
}

func errorAs(err error, target **kernel.Error) bool {
	for err != nil {
		if ke, ok := err.(*kernel.Error); ok {
			*target = ke
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
