package libp2p

// Identify protocol (/ipfs/id/1.0.0) codec subset: the Identify
// protobuf message, marshalled manually (no protobuf dependency),
// plus varint length-delimited stream framing as used on libp2p
// streams. Multiaddr/public-key bytes are carried opaquely — no
// multiaddr parsing or signed-record verification.

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// Identify protocol ids.
const (
	IdentifyProtocolID     = "/ipfs/id/1.0.0"
	IdentifyPushProtocolID = "/ipfs/id/push/1.0.0"
)

// MaxIdentifyMessage bounds one delimited identify message.
const MaxIdentifyMessage = 64 << 10

// --- minimal protobuf wire helpers (shared with noise.go) -----------

func appendProtoVarint(out []byte, v uint64) []byte {
	return binary.AppendUvarint(out, v)
}

func appendProtoBytes(out []byte, field int, data []byte) []byte {
	out = appendProtoVarint(out, uint64(field)<<3|2)
	out = appendProtoVarint(out, uint64(len(data)))
	return append(out, data...)
}

func appendProtoString(out []byte, field int, s string) []byte {
	return appendProtoBytes(out, field, []byte(s))
}

// scanProtoFields walks protobuf wire fields, calling fn for each.
// Length-delimited fields pass data; varint fields pass varint.
// 32/64-bit wire types are skipped over (data holds the raw bytes).
func scanProtoFields(b []byte, fn func(field, wireType int, varint uint64, data []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return fmt.Errorf("%w: bad protobuf tag varint", kernel.ErrMalformed)
		}
		b = b[n:]
		field, wireType := int(tag>>3), int(tag&7)
		if field == 0 {
			return fmt.Errorf("%w: protobuf field 0", kernel.ErrMalformed)
		}
		switch wireType {
		case 0: // varint
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return fmt.Errorf("%w: bad protobuf varint value", kernel.ErrMalformed)
			}
			b = b[n:]
			if err := fn(field, wireType, v, nil); err != nil {
				return err
			}
		case 2: // length-delimited
			length, n := binary.Uvarint(b)
			if n <= 0 || length > uint64(len(b)-n) {
				return fmt.Errorf("%w: truncated protobuf length-delimited field %d", kernel.ErrMalformed, field)
			}
			b = b[n:]
			data := b[:length]
			b = b[length:]
			if err := fn(field, wireType, 0, data); err != nil {
				return err
			}
		case 5: // 32-bit
			if len(b) < 4 {
				return fmt.Errorf("%w: truncated protobuf 32-bit field", kernel.ErrMalformed)
			}
			data := b[:4]
			b = b[4:]
			if err := fn(field, wireType, 0, data); err != nil {
				return err
			}
		case 1: // 64-bit
			if len(b) < 8 {
				return fmt.Errorf("%w: truncated protobuf 64-bit field", kernel.ErrMalformed)
			}
			data := b[:8]
			b = b[8:]
			if err := fn(field, wireType, 0, data); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unsupported protobuf wire type %d", kernel.ErrMalformed, wireType)
		}
	}
	return nil
}

// --- Identify message -------------------------------------------------

// Identify is the identify protobuf:
//
//	message Identify {
//	  string protocol_version = 1;
//	  string agent_version = 2;
//	  bytes public_key = 3;
//	  repeated bytes listen_addrs = 4;  // multiaddr bytes, opaque
//	  bytes observed_addr = 5;          // multiaddr bytes, opaque
//	  repeated string protocols = 6;
//	  bytes signed_peer_record = 7;     // opaque, unverified
//	}
//
// Unknown fields are preserved verbatim in Unknown (raw tag+value
// encodings) and re-emitted on encode.
type Identify struct {
	ProtocolVersion  string
	AgentVersion     string
	PublicKey        []byte
	ListenAddrs      [][]byte
	ObservedAddr     []byte
	Protocols        []string
	SignedPeerRecord []byte
	Unknown          [][]byte
}

// EncodeIdentify marshals the identify message (no stream framing).
func EncodeIdentify(id *Identify) ([]byte, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: nil identify message", kernel.ErrMalformed)
	}
	var out []byte
	if id.ProtocolVersion != "" {
		out = appendProtoString(out, 1, id.ProtocolVersion)
	}
	if id.AgentVersion != "" {
		out = appendProtoString(out, 2, id.AgentVersion)
	}
	if len(id.PublicKey) > 0 {
		out = appendProtoBytes(out, 3, id.PublicKey)
	}
	for _, addr := range id.ListenAddrs {
		out = appendProtoBytes(out, 4, addr)
	}
	if len(id.ObservedAddr) > 0 {
		out = appendProtoBytes(out, 5, id.ObservedAddr)
	}
	for _, proto := range id.Protocols {
		out = appendProtoString(out, 6, proto)
	}
	if len(id.SignedPeerRecord) > 0 {
		out = appendProtoBytes(out, 7, id.SignedPeerRecord)
	}
	for _, raw := range id.Unknown {
		out = append(out, raw...)
	}
	return out, nil
}

// DecodeIdentify parses an identify message body.
func DecodeIdentify(b []byte) (*Identify, error) {
	id := &Identify{}
	// Track raw spans for unknown fields by re-scanning with offsets:
	// scanProtoFields does not report offsets, so unknown fields are
	// re-encoded canonically from their parsed form.
	err := scanProtoFields(b, func(field, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			id.ProtocolVersion = string(data)
		case 2:
			id.AgentVersion = string(data)
		case 3:
			id.PublicKey = append([]byte(nil), data...)
		case 4:
			id.ListenAddrs = append(id.ListenAddrs, append([]byte(nil), data...))
		case 5:
			id.ObservedAddr = append([]byte(nil), data...)
		case 6:
			id.Protocols = append(id.Protocols, string(data))
		case 7:
			id.SignedPeerRecord = append([]byte(nil), data...)
		default:
			var raw []byte
			raw = appendProtoVarint(raw, uint64(field)<<3|uint64(wireType))
			switch wireType {
			case 0:
				raw = appendProtoVarint(raw, varint)
			case 2:
				raw = appendProtoVarint(raw, uint64(len(data)))
				raw = append(raw, data...)
			default: // 1/5 fixed width
				raw = append(raw, data...)
			}
			id.Unknown = append(id.Unknown, raw)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return id, nil
}

// EncodeIdentifyDelimited frames the message with a uvarint length
// prefix, as sent on a libp2p stream.
func EncodeIdentifyDelimited(id *Identify) ([]byte, error) {
	body, err := EncodeIdentify(id)
	if err != nil {
		return nil, err
	}
	out := binary.AppendUvarint(nil, uint64(len(body)))
	return append(out, body...), nil
}

// ReadIdentify reads one varint-delimited identify message from r,
// byte-exactly (no buffered over-read).
func ReadIdentify(r io.Reader) (*Identify, error) {
	length, err := readUvarint(r)
	if err != nil {
		return nil, err
	}
	if length > MaxIdentifyMessage {
		return nil, fmt.Errorf("%w: identify message %d bytes", kernel.ErrTooLarge, length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return DecodeIdentify(buf)
}

// WriteIdentify writes one delimited identify message to w.
func WriteIdentify(w io.Writer, id *Identify) error {
	b, err := EncodeIdentifyDelimited(id)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
