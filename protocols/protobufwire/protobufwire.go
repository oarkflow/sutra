// Package protobufwire implements the Protocol Buffers wire format at
// the field level: varint/tag/length-delimited/fixed32/fixed64 fields
// without a schema.
//
// Honest subset: generic field encode/decode for wire types 0, 1, 2, 5
// here, plus schema-driven messages (maps, oneof) from Go
// descriptors in schema.go and the proto3 JSON mapping (Any,
// wrappers) in json.go/map_oneof_any.go. Groups (wire types 3/4,
// deprecated) are rejected. No .proto parsing or codegen.
package protobufwire

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `
// tier: B; oracle: protobuf encoding documentation, protoc
protocol protobufwire {
  version "proto3 wire"
  bearer bytes
  security none
  framing tag_length_value
  map field -> codec.decode
  map message -> rpc.call
}
`

// Wire types.
const (
	WireVarint  = 0
	WireFixed64 = 1
	WireBytes   = 2
	WireFixed32 = 5
)

// MaxFieldNumber is the largest legal protobuf field number (2^29-1).
const MaxFieldNumber = 1<<29 - 1

// Field is one wire field. Which value member applies depends on
// WireType: Varint (0), Fixed64 (1), Bytes (2), Fixed32 (5).
type Field struct {
	Number   uint64
	WireType int
	Varint   uint64
	Fixed64  uint64
	Fixed32  uint32
	Bytes    []byte
}

// AppendVarint appends v as a base-128 varint.
func AppendVarint(dst []byte, v uint64) []byte {
	return binary.AppendUvarint(dst, v)
}

// DecodeVarint reads one varint from b, returning value and bytes
// consumed. Overlong (>10 byte) and overflowing encodings are errors.
func DecodeVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, fmt.Errorf("%w: truncated varint", kernel.ErrMalformed)
	}
	if n < 0 {
		return 0, 0, fmt.Errorf("%w: varint overflow", kernel.ErrMalformed)
	}
	return v, n, nil
}

// ZigzagEncode maps int64 to uint64 for sint32/sint64 fields.
func ZigzagEncode(v int64) uint64 { return uint64(v<<1) ^ uint64(v>>63) }

// ZigzagDecode inverts ZigzagEncode.
func ZigzagDecode(v uint64) int64 { return int64(v>>1) ^ -int64(v&1) }

func validateNumber(n uint64) error {
	if n == 0 || n > MaxFieldNumber {
		return fmt.Errorf("%w: field number %d", kernel.ErrMalformed, n)
	}
	if n >= 19000 && n <= 19999 {
		return fmt.Errorf("%w: field number %d is reserved", kernel.ErrMalformed, n)
	}
	return nil
}

// EncodeField serializes one field: tag varint + value.
func EncodeField(f Field) ([]byte, error) {
	return AppendField(nil, f)
}

// AppendField appends one field to dst.
func AppendField(dst []byte, f Field) ([]byte, error) {
	if err := validateNumber(f.Number); err != nil {
		return nil, err
	}
	switch f.WireType {
	case WireVarint, WireFixed64, WireBytes, WireFixed32:
	default:
		return nil, fmt.Errorf("%w: unsupported wire type %d", kernel.ErrMalformed, f.WireType)
	}
	dst = binary.AppendUvarint(dst, f.Number<<3|uint64(f.WireType))
	switch f.WireType {
	case WireVarint:
		dst = binary.AppendUvarint(dst, f.Varint)
	case WireFixed64:
		dst = binary.LittleEndian.AppendUint64(dst, f.Fixed64)
	case WireBytes:
		dst = binary.AppendUvarint(dst, uint64(len(f.Bytes)))
		dst = append(dst, f.Bytes...)
	case WireFixed32:
		dst = binary.LittleEndian.AppendUint32(dst, f.Fixed32)
	}
	return dst, nil
}

// Encode serializes a field slice in order (order is preserved;
// protobuf readers accept any order).
func Encode(fields []Field) ([]byte, error) {
	var out []byte
	for _, f := range fields {
		var err error
		out, err = AppendField(out, f)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Decode parses a whole message into fields in wire order.
func Decode(b []byte) ([]Field, error) {
	var fields []Field
	for len(b) > 0 {
		tag, n, err := DecodeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		f := Field{Number: tag >> 3, WireType: int(tag & 7)}
		if err := validateNumber(f.Number); err != nil {
			return nil, err
		}
		switch f.WireType {
		case WireVarint:
			v, n, err := DecodeVarint(b)
			if err != nil {
				return nil, err
			}
			f.Varint, b = v, b[n:]
		case WireFixed64:
			if len(b) < 8 {
				return nil, fmt.Errorf("%w: truncated fixed64 field %d", kernel.ErrMalformed, f.Number)
			}
			f.Fixed64, b = binary.LittleEndian.Uint64(b), b[8:]
		case WireBytes:
			length, n, err := DecodeVarint(b)
			if err != nil {
				return nil, err
			}
			b = b[n:]
			if length > uint64(len(b)) {
				return nil, fmt.Errorf("%w: field %d length %d exceeds %d remaining", kernel.ErrMalformed, f.Number, length, len(b))
			}
			f.Bytes = append([]byte(nil), b[:length]...)
			b = b[length:]
		case WireFixed32:
			if len(b) < 4 {
				return nil, fmt.Errorf("%w: truncated fixed32 field %d", kernel.ErrMalformed, f.Number)
			}
			f.Fixed32, b = binary.LittleEndian.Uint32(b), b[4:]
		default:
			return nil, fmt.Errorf("%w: unsupported wire type %d (groups not supported)", kernel.ErrMalformed, f.WireType)
		}
		fields = append(fields, f)
	}
	return fields, nil
}

// DecodeMap parses a message grouped by field number, preserving
// per-number wire order (repeated fields).
func DecodeMap(b []byte) (map[uint64][]Field, error) {
	fields, err := Decode(b)
	if err != nil {
		return nil, err
	}
	out := make(map[uint64][]Field)
	for _, f := range fields {
		out[f.Number] = append(out[f.Number], f)
	}
	return out, nil
}

// Convenience constructors.
func VarintField(number, v uint64) Field {
	return Field{Number: number, WireType: WireVarint, Varint: v}
}
func Int64Field(number uint64, v int64) Field {
	// int32/int64 negative values sign-extend to 10-byte varints.
	return VarintField(number, uint64(v))
}
func Sint64Field(number uint64, v int64) Field {
	return VarintField(number, ZigzagEncode(v))
}
func BoolField(number uint64, v bool) Field {
	if v {
		return VarintField(number, 1)
	}
	return VarintField(number, 0)
}
func StringField(number uint64, s string) Field {
	return Field{Number: number, WireType: WireBytes, Bytes: []byte(s)}
}
func BytesField(number uint64, b []byte) Field {
	return Field{Number: number, WireType: WireBytes, Bytes: b}
}
func Fixed32Field(number uint64, v uint32) Field {
	return Field{Number: number, WireType: WireFixed32, Fixed32: v}
}
func Fixed64Field(number uint64, v uint64) Field {
	return Field{Number: number, WireType: WireFixed64, Fixed64: v}
}
func FloatField(number uint64, v float32) Field {
	return Fixed32Field(number, math.Float32bits(v))
}
func DoubleField(number uint64, v float64) Field {
	return Fixed64Field(number, math.Float64bits(v))
}

// AsFloat32 interprets a fixed32 field as float.
func (f Field) AsFloat32() float32 { return math.Float32frombits(f.Fixed32) }

// AsFloat64 interprets a fixed64 field as double.
func (f Field) AsFloat64() float64 { return math.Float64frombits(f.Fixed64) }

// AsString interprets a length-delimited field as string.
func (f Field) AsString() string { return string(f.Bytes) }
