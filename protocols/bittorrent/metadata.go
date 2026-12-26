package bittorrent

// Extension protocol (BEP 10) framing subset plus the ut_metadata
// extension (BEP 9): extended handshake dict and request/data/reject
// messages. Piece assembly, SHA-1 verification, magnet URIs, PEX and
// the DHT announce flow are in pex.go/magnet.go.

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// MsgExtended is the BEP 10 extended message id (20).
const MsgExtended byte = 20

// MetadataPieceSize is the BEP 9 metadata piece size (16 KiB).
const MetadataPieceSize = 16 << 10

// HasExtensionBit reports whether a handshake reserved field signals
// BEP 10 support (reserved[5] & 0x10).
func HasExtensionBit(reserved [8]byte) bool { return reserved[5]&0x10 != 0 }

// SetExtensionBit sets the BEP 10 bit in a handshake reserved field.
func SetExtensionBit(reserved *[8]byte) { reserved[5] |= 0x10 }

// EncodeExtendedMessage frames one extended message:
// <u32be length><20><ext id><payload>.
func EncodeExtendedMessage(extID byte, payload []byte) ([]byte, error) {
	if len(payload)+2 > DefaultMaxMessage {
		return nil, fmt.Errorf("%w: extended message %d bytes", kernel.ErrTooLarge, len(payload))
	}
	out := make([]byte, 0, 6+len(payload))
	out = binary.BigEndian.AppendUint32(out, uint32(2+len(payload)))
	out = append(out, MsgExtended, extID)
	return append(out, payload...), nil
}

// DecodeExtendedMessage parses a frame produced by
// EncodeExtendedMessage, returning the extension id and payload.
// extID 0 is the extended handshake.
func DecodeExtendedMessage(frame []byte) (extID byte, payload []byte, err error) {
	if len(frame) < 6 {
		return 0, nil, fmt.Errorf("%w: extended frame too short", kernel.ErrMalformed)
	}
	length := binary.BigEndian.Uint32(frame)
	if int(length) != len(frame)-4 || length < 2 {
		return 0, nil, fmt.Errorf("%w: extended frame length %d, payload %d", kernel.ErrMalformed, length, len(frame)-4)
	}
	if frame[4] != MsgExtended {
		return 0, nil, fmt.Errorf("%w: message id %d is not extended (20)", kernel.ErrMalformed, frame[4])
	}
	return frame[5], append([]byte(nil), frame[6:]...), nil
}

// ExtendedHandshake is the BEP 10 handshake dict subset this package
// interprets: the "m" extension-id map and "metadata_size".
// Extensions carries the full m map; other keys are preserved in Raw.
type ExtendedHandshake struct {
	Extensions   map[string]int64 // e.g. "ut_metadata" -> peer's ext id
	MetadataSize int64            // -1 when absent
	Raw          map[string]any
}

// MetadataExtID returns the peer's ut_metadata extension id.
func (h *ExtendedHandshake) MetadataExtID() (byte, bool) {
	id, ok := h.Extensions["ut_metadata"]
	if !ok || id <= 0 || id > 255 {
		return 0, false
	}
	return byte(id), true
}

// EncodeExtendedHandshake builds the ext-id-0 handshake frame
// advertising ut_metadata with the given local extension id.
func EncodeExtendedHandshake(localMetadataExtID byte, metadataSize int64) ([]byte, error) {
	if localMetadataExtID == 0 {
		return nil, fmt.Errorf("%w: ut_metadata ext id must be non-zero", kernel.ErrMalformed)
	}
	d := map[string]any{
		"m": map[string]any{"ut_metadata": int64(localMetadataExtID)},
	}
	if metadataSize >= 0 {
		d["metadata_size"] = metadataSize
	}
	payload, err := EncodeBencode(d)
	if err != nil {
		return nil, err
	}
	return EncodeExtendedMessage(0, payload)
}

// DecodeExtendedHandshake parses an extended-handshake payload (the
// bytes after the ext id 0 byte).
func DecodeExtendedHandshake(payload []byte) (*ExtendedHandshake, error) {
	v, err := DecodeBencode(payload)
	if err != nil {
		return nil, err
	}
	d, ok := bDict(v)
	if !ok {
		return nil, fmt.Errorf("%w: extended handshake is not a dict", kernel.ErrMalformed)
	}
	h := &ExtendedHandshake{Extensions: map[string]int64{}, MetadataSize: -1, Raw: d}
	if m, ok := bDict(d["m"]); ok {
		for name, idv := range m {
			if id, ok := idv.(int64); ok {
				h.Extensions[name] = id
			}
		}
	}
	if n, ok := bInt(d, "metadata_size"); ok {
		h.MetadataSize = n
	}
	return h, nil
}

// Metadata message types (BEP 9 "msg_type").
const (
	MetadataRequest int64 = 0
	MetadataData    int64 = 1
	MetadataReject  int64 = 2
)

// MetadataMessage is one ut_metadata message. Data is set only for
// MetadataData (the raw metadata piece bytes following the bencoded
// dict); TotalSize only for MetadataData (-1 otherwise).
type MetadataMessage struct {
	Type      int64
	Piece     int64
	TotalSize int64
	Data      []byte
}

// EncodeMetadataMessage frames m using the peer's ut_metadata ext id
// (from their extended handshake).
func EncodeMetadataMessage(peerExtID byte, m *MetadataMessage) ([]byte, error) {
	if m == nil || m.Piece < 0 {
		return nil, fmt.Errorf("%w: bad metadata message", kernel.ErrMalformed)
	}
	d := map[string]any{"msg_type": m.Type, "piece": m.Piece}
	switch m.Type {
	case MetadataRequest, MetadataReject:
		if len(m.Data) > 0 {
			return nil, fmt.Errorf("%w: metadata request/reject carries data", kernel.ErrMalformed)
		}
	case MetadataData:
		if m.TotalSize < 0 {
			return nil, fmt.Errorf("%w: metadata data without total_size", kernel.ErrMalformed)
		}
		if len(m.Data) > MetadataPieceSize {
			return nil, fmt.Errorf("%w: metadata piece %d bytes exceeds 16 KiB", kernel.ErrTooLarge, len(m.Data))
		}
		d["total_size"] = m.TotalSize
	default:
		return nil, fmt.Errorf("%w: metadata msg_type %d", kernel.ErrMalformed, m.Type)
	}
	payload, err := EncodeBencode(d)
	if err != nil {
		return nil, err
	}
	payload = append(payload, m.Data...)
	return EncodeExtendedMessage(peerExtID, payload)
}

// DecodeMetadataMessage parses a ut_metadata payload (bytes after the
// ext id byte): a bencoded dict, followed for data messages by the
// raw piece bytes.
func DecodeMetadataMessage(payload []byte) (*MetadataMessage, error) {
	v, n, err := decodeBencodePrefix(payload)
	if err != nil {
		return nil, err
	}
	d, ok := bDict(v)
	if !ok {
		return nil, fmt.Errorf("%w: metadata message is not a dict", kernel.ErrMalformed)
	}
	typ, ok1 := bInt(d, "msg_type")
	piece, ok2 := bInt(d, "piece")
	if !ok1 || !ok2 || piece < 0 {
		return nil, fmt.Errorf("%w: metadata message missing msg_type/piece", kernel.ErrMalformed)
	}
	m := &MetadataMessage{Type: typ, Piece: piece, TotalSize: -1}
	rest := payload[n:]
	switch typ {
	case MetadataRequest, MetadataReject:
		if len(rest) > 0 {
			return nil, fmt.Errorf("%w: metadata request/reject with %d trailing bytes", kernel.ErrMalformed, len(rest))
		}
	case MetadataData:
		total, ok := bInt(d, "total_size")
		if !ok || total < 0 {
			return nil, fmt.Errorf("%w: metadata data missing total_size", kernel.ErrMalformed)
		}
		m.TotalSize = total
		m.Data = append([]byte(nil), rest...)
	default:
		return nil, fmt.Errorf("%w: metadata msg_type %d", kernel.ErrMalformed, typ)
	}
	return m, nil
}

// MetadataPieceCount returns how many 16 KiB pieces a metadata blob
// of totalSize bytes spans.
func MetadataPieceCount(totalSize int64) int64 {
	if totalSize <= 0 {
		return 0
	}
	return (totalSize + MetadataPieceSize - 1) / MetadataPieceSize
}
