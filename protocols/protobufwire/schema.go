package protobufwire

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"unicode/utf8"

	"github.com/oarkflow/sutra/kernel"
)

// Schema-driven encode/decode from a small descriptor model (no
// .proto parsing or codegen — descriptors are built in Go).
//
// Value model (Message.Values, keyed by field name):
//   int32/int64/sint*/sfixed*/enum → int64 (int/int32 accepted)
//   uint32/uint64/fixed*          → uint64 (uint/int accepted if ≥ 0)
//   bool → bool; string → string; bytes → []byte
//   float → float32; double → float64
//   message → *Message; repeated → []any of the element type
//     (typed slices like []int64 / []string / []*Message also accepted)
//
// Proto3 implicit-presence semantics (singular scalar zero values
// are omitted on encode; a non-nil empty nested message is
// emitted), map fields and oneof (explicit presence: a set oneof
// member encodes even when zero) are supported; no groups, no
// extensions, no proto2 required/optional labels. The
// proto3 JSON mapping subset is in json.go. Repeated numeric fields
// encode packed iff Packed is set;
// decoding accepts both packed and unpacked either way. Unknown
// fields are preserved verbatim in Message.Unknown and re-emitted
// after the known fields (order relative to known fields is not
// preserved; content is). A known field arriving with the wrong wire
// type is an error, not silently treated as unknown. Singular field
// seen twice: last wins (nested messages are not merged).

// FieldType is a protobuf scalar/message type.
type FieldType int

const (
	TypeInt32 FieldType = iota
	TypeInt64
	TypeUint32
	TypeUint64
	TypeSint32
	TypeSint64
	TypeBool
	TypeEnum
	TypeFixed32
	TypeFixed64
	TypeSfixed32
	TypeSfixed64
	TypeFloat
	TypeDouble
	TypeString
	TypeBytes
	TypeMessage
)

func (t FieldType) wireType() int {
	switch t {
	case TypeFixed64, TypeSfixed64, TypeDouble:
		return WireFixed64
	case TypeString, TypeBytes, TypeMessage:
		return WireBytes
	case TypeFixed32, TypeSfixed32, TypeFloat:
		return WireFixed32
	default:
		return WireVarint
	}
}

func (t FieldType) packable() bool {
	return t != TypeString && t != TypeBytes && t != TypeMessage
}

// FieldDescriptor describes one field.
type FieldDescriptor struct {
	Name     string
	Number   uint64
	Type     FieldType
	Repeated bool
	Packed   bool               // repeated numeric only
	Message  *MessageDescriptor // Type == TypeMessage
	// JSONName overrides the derived camelCase json_name used by the
	// JSON mapping (json.go); empty derives it from Name.
	JSONName string
	// EnumValues maps enum numbers to names for the JSON mapping
	// (Type == TypeEnum). Unknown numbers encode as JSON numbers.
	EnumValues map[int64]string
	// Map marks a map field: wire form is repeated entry messages
	// {1: key, 2: value}; JSON form is an object. Value model:
	// map[any]any with normalized keys (int64/uint64/bool/string);
	// typed maps (map[string]int64, …) are accepted on encode.
	// Map fields must not set Repeated/Packed/Oneof; Type/Message
	// are unused for them.
	Map             bool
	MapKeyType      FieldType // integral, bool, or string only
	MapValueType    FieldType
	MapValueMessage *MessageDescriptor // MapValueType == TypeMessage
	// MapValueEnumValues names enum map values for JSON.
	MapValueEnumValues map[int64]string
	// Oneof names the oneof this field belongs to ("" = none).
	// At most one member may be set; setting one via Set clears
	// the others, decoding keeps the last member seen.
	Oneof string
}

// MessageDescriptor describes one message type.
type MessageDescriptor struct {
	Name   string
	Fields []FieldDescriptor
}

// Validate checks the descriptor tree (duplicate names/numbers,
// reserved numbers, packed misuse, missing nested descriptor).
func (d *MessageDescriptor) Validate() error {
	return d.validate(0)
}

func (d *MessageDescriptor) validate(depth int) error {
	if d == nil {
		return fmt.Errorf("%w: nil message descriptor", kernel.ErrMalformed)
	}
	if depth > 100 {
		return fmt.Errorf("%w: descriptor nesting too deep (cycle?)", kernel.ErrMalformed)
	}
	names := map[string]bool{}
	numbers := map[uint64]bool{}
	jsonNames := map[string]bool{}
	for _, f := range d.Fields {
		if f.Name == "" {
			return fmt.Errorf("%w: %s: field %d has no name", kernel.ErrMalformed, d.Name, f.Number)
		}
		if names[f.Name] {
			return fmt.Errorf("%w: %s: duplicate field name %q", kernel.ErrMalformed, d.Name, f.Name)
		}
		if numbers[f.Number] {
			return fmt.Errorf("%w: %s: duplicate field number %d", kernel.ErrMalformed, d.Name, f.Number)
		}
		if jn := f.jsonName(); jsonNames[jn] {
			return fmt.Errorf("%w: %s: duplicate json_name %q", kernel.ErrMalformed, d.Name, jn)
		} else {
			jsonNames[jn] = true
		}
		if len(f.EnumValues) > 0 && f.Type != TypeEnum {
			return fmt.Errorf("%w: %s.%s: EnumValues on non-enum field", kernel.ErrMalformed, d.Name, f.Name)
		}
		enumNames := map[string]bool{}
		for num, name := range f.EnumValues {
			if name == "" || enumNames[name] {
				return fmt.Errorf("%w: %s.%s: bad/duplicate enum name %q for %d", kernel.ErrMalformed, d.Name, f.Name, name, num)
			}
			enumNames[name] = true
		}
		names[f.Name], numbers[f.Number] = true, true
		if err := validateNumber(f.Number); err != nil {
			return err
		}
		if f.Type < TypeInt32 || f.Type > TypeMessage {
			return fmt.Errorf("%w: %s.%s: unknown type %d", kernel.ErrMalformed, d.Name, f.Name, f.Type)
		}
		if f.Map {
			if f.Repeated || f.Packed || f.Oneof != "" {
				return fmt.Errorf("%w: %s.%s: map field must not be repeated/packed/oneof", kernel.ErrMalformed, d.Name, f.Name)
			}
			switch f.MapKeyType {
			case TypeInt32, TypeInt64, TypeUint32, TypeUint64, TypeSint32, TypeSint64,
				TypeFixed32, TypeFixed64, TypeSfixed32, TypeSfixed64, TypeBool, TypeString:
			default:
				return fmt.Errorf("%w: %s.%s: invalid map key type %d", kernel.ErrMalformed, d.Name, f.Name, f.MapKeyType)
			}
			if f.MapValueType < TypeInt32 || f.MapValueType > TypeMessage {
				return fmt.Errorf("%w: %s.%s: unknown map value type %d", kernel.ErrMalformed, d.Name, f.Name, f.MapValueType)
			}
			if len(f.MapValueEnumValues) > 0 && f.MapValueType != TypeEnum {
				return fmt.Errorf("%w: %s.%s: MapValueEnumValues on non-enum map value", kernel.ErrMalformed, d.Name, f.Name)
			}
			if f.MapValueType == TypeMessage {
				if f.MapValueMessage == nil {
					return fmt.Errorf("%w: %s.%s: map message value without descriptor", kernel.ErrMalformed, d.Name, f.Name)
				}
				if err := f.MapValueMessage.validate(depth + 1); err != nil {
					return err
				}
			}
		}
		if f.Oneof != "" && f.Repeated {
			return fmt.Errorf("%w: %s.%s: oneof member must not be repeated", kernel.ErrMalformed, d.Name, f.Name)
		}
		if f.Packed && (!f.Repeated || !f.Type.packable()) {
			return fmt.Errorf("%w: %s.%s: packed requires repeated numeric", kernel.ErrMalformed, d.Name, f.Name)
		}
		if f.Type == TypeMessage {
			if f.Message == nil {
				return fmt.Errorf("%w: %s.%s: message field without descriptor", kernel.ErrMalformed, d.Name, f.Name)
			}
			if err := f.Message.validate(depth + 1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *MessageDescriptor) fieldByNumber(n uint64) *FieldDescriptor {
	for i := range d.Fields {
		if d.Fields[i].Number == n {
			return &d.Fields[i]
		}
	}
	return nil
}

func (d *MessageDescriptor) fieldByName(name string) *FieldDescriptor {
	for i := range d.Fields {
		if d.Fields[i].Name == name {
			return &d.Fields[i]
		}
	}
	return nil
}

// Message is a schema-typed message value plus preserved unknowns.
type Message struct {
	Descriptor *MessageDescriptor
	Values     map[string]any
	Unknown    []Field
}

// NewMessage creates an empty message for descriptor d.
func NewMessage(d *MessageDescriptor) *Message {
	return &Message{Descriptor: d, Values: map[string]any{}}
}

// Set assigns a field by name (validated against the descriptor).
func (m *Message) Set(name string, v any) error {
	if m.Descriptor == nil {
		return fmt.Errorf("%w: no field %q", kernel.ErrMalformed, name)
	}
	f := m.Descriptor.fieldByName(name)
	if f == nil {
		return fmt.Errorf("%w: no field %q", kernel.ErrMalformed, name)
	}
	if m.Values == nil {
		m.Values = map[string]any{}
	}
	if f.Oneof != "" {
		for _, sib := range m.Descriptor.Fields {
			if sib.Oneof == f.Oneof && sib.Name != name {
				delete(m.Values, sib.Name)
			}
		}
	}
	m.Values[name] = v
	return nil
}

// WhichOneof returns the name of the set member of the named oneof,
// or "" if none is set.
func (m *Message) WhichOneof(oneof string) string {
	if m == nil || m.Descriptor == nil {
		return ""
	}
	for _, f := range m.Descriptor.Fields {
		if f.Oneof == oneof {
			if v, ok := m.Values[f.Name]; ok && v != nil {
				return f.Name
			}
		}
	}
	return ""
}

// Get returns a field value by name.
func (m *Message) Get(name string) (any, bool) {
	v, ok := m.Values[name]
	return v, ok
}

// --- value coercion ---

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint:
		if uint64(x) <= math.MaxInt64 {
			return int64(x), true
		}
	case uint32:
		return int64(x), true
	case uint64:
		if x <= math.MaxInt64 {
			return int64(x), true
		}
	}
	return 0, false
}

func asUint64(v any) (uint64, bool) {
	switch x := v.(type) {
	case uint:
		return uint64(x), true
	case uint8:
		return uint64(x), true
	case uint16:
		return uint64(x), true
	case uint32:
		return uint64(x), true
	case uint64:
		return x, true
	case int:
		if x >= 0 {
			return uint64(x), true
		}
	case int32:
		if x >= 0 {
			return uint64(x), true
		}
	case int64:
		if x >= 0 {
			return uint64(x), true
		}
	}
	return 0, false
}

// repeatedValues normalizes []any or a typed slice (not []byte, which
// is a scalar bytes value) to []any.
func repeatedValues(v any) ([]any, bool) {
	if arr, ok := v.([]any); ok {
		return arr, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice || rv.Type().Elem().Kind() == reflect.Uint8 {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func isZeroScalar(f *FieldDescriptor, v any) bool {
	switch f.Type {
	case TypeBool:
		b, ok := v.(bool)
		return ok && !b
	case TypeString:
		s, ok := v.(string)
		return ok && s == ""
	case TypeBytes:
		b, ok := v.([]byte)
		return ok && len(b) == 0
	case TypeFloat:
		switch x := v.(type) {
		case float32:
			return x == 0
		case float64:
			return x == 0
		}
		return false
	case TypeDouble:
		switch x := v.(type) {
		case float64:
			return x == 0
		case float32:
			return x == 0
		}
		return false
	case TypeMessage:
		return v == nil
	default:
		if i, ok := asInt64(v); ok {
			return i == 0
		}
		if u, ok := asUint64(v); ok {
			return u == 0
		}
		return false
	}
}

// scalarField builds the wire Field for one scalar/message value.
func scalarField(f *FieldDescriptor, v any, depth int) (Field, error) {
	bad := func() (Field, error) {
		return Field{}, fmt.Errorf("%w: field %s: value %T does not fit type %d", kernel.ErrMalformed, f.Name, v, f.Type)
	}
	switch f.Type {
	case TypeInt32, TypeEnum:
		i, ok := asInt64(v)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		return Int64Field(f.Number, i), nil // sign-extended varint
	case TypeInt64:
		i, ok := asInt64(v)
		if !ok {
			return bad()
		}
		return Int64Field(f.Number, i), nil
	case TypeSint32:
		i, ok := asInt64(v)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		return VarintField(f.Number, ZigzagEncode(i)&0xffffffff), nil
	case TypeSint64:
		i, ok := asInt64(v)
		if !ok {
			return bad()
		}
		return Sint64Field(f.Number, i), nil
	case TypeUint32:
		u, ok := asUint64(v)
		if !ok || u > math.MaxUint32 {
			return bad()
		}
		return VarintField(f.Number, u), nil
	case TypeUint64:
		u, ok := asUint64(v)
		if !ok {
			return bad()
		}
		return VarintField(f.Number, u), nil
	case TypeBool:
		b, ok := v.(bool)
		if !ok {
			return bad()
		}
		return BoolField(f.Number, b), nil
	case TypeFixed32:
		u, ok := asUint64(v)
		if !ok || u > math.MaxUint32 {
			return bad()
		}
		return Fixed32Field(f.Number, uint32(u)), nil
	case TypeSfixed32:
		i, ok := asInt64(v)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		return Fixed32Field(f.Number, uint32(int32(i))), nil
	case TypeFixed64:
		u, ok := asUint64(v)
		if !ok {
			return bad()
		}
		return Fixed64Field(f.Number, u), nil
	case TypeSfixed64:
		i, ok := asInt64(v)
		if !ok {
			return bad()
		}
		return Fixed64Field(f.Number, uint64(i)), nil
	case TypeFloat:
		switch x := v.(type) {
		case float32:
			return FloatField(f.Number, x), nil
		case float64:
			return FloatField(f.Number, float32(x)), nil
		}
		return bad()
	case TypeDouble:
		switch x := v.(type) {
		case float64:
			return DoubleField(f.Number, x), nil
		case float32:
			return DoubleField(f.Number, float64(x)), nil
		}
		return bad()
	case TypeString:
		s, ok := v.(string)
		if !ok || !utf8.ValidString(s) {
			return bad()
		}
		return StringField(f.Number, s), nil
	case TypeBytes:
		b, ok := v.([]byte)
		if !ok {
			return bad()
		}
		return BytesField(f.Number, b), nil
	case TypeMessage:
		sub, ok := v.(*Message)
		if !ok || sub == nil {
			return bad()
		}
		raw, err := encodeMessage(sub, depth+1)
		if err != nil {
			return Field{}, err
		}
		return BytesField(f.Number, raw), nil
	}
	return bad()
}

// EncodeMessage serializes m per its descriptor (fields in number
// order, then unknown fields verbatim).
func EncodeMessage(m *Message) ([]byte, error) {
	return encodeMessage(m, 0)
}

func encodeMessage(m *Message, depth int) ([]byte, error) {
	if m == nil || m.Descriptor == nil {
		return nil, fmt.Errorf("%w: nil message/descriptor", kernel.ErrMalformed)
	}
	if depth > 100 {
		return nil, fmt.Errorf("%w: message nesting too deep", kernel.ErrTooLarge)
	}
	if err := m.Descriptor.Validate(); err != nil {
		return nil, err
	}
	if isJSONOnlyWKT(m.Descriptor.Name) && len(m.Values) > 0 {
		// Struct/Value/ListValue have no wire fields in this schema
		// model (map/oneof unsupported); refuse rather than emit an
		// empty message and silently lose the value. JSON only.
		return nil, fmt.Errorf("%w: %s wire encoding unsupported in this subset (JSON only)", kernel.ErrMalformed, m.Descriptor.Name)
	}
	for name := range m.Values {
		if m.Descriptor.fieldByName(name) == nil {
			return nil, fmt.Errorf("%w: %s has no field %q", kernel.ErrMalformed, m.Descriptor.Name, name)
		}
	}
	if err := checkOneofConflicts(m); err != nil {
		return nil, err
	}
	fields := append([]FieldDescriptor(nil), m.Descriptor.Fields...)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Number < fields[j].Number })
	var out []byte
	for i := range fields {
		f := &fields[i]
		v, present := m.Values[f.Name]
		if !present || v == nil {
			continue
		}
		if f.Map {
			entries, err := normalizeMapEntries(f, v)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				raw, err := encodeMapEntry(f, e, depth)
				if err != nil {
					return nil, err
				}
				if out, err = AppendField(out, BytesField(f.Number, raw)); err != nil {
					return nil, err
				}
			}
			continue
		}
		if f.Repeated {
			elems, ok := repeatedValues(v)
			if !ok {
				return nil, fmt.Errorf("%w: field %s: repeated value %T is not a slice", kernel.ErrMalformed, f.Name, v)
			}
			if len(elems) == 0 {
				continue
			}
			if f.Packed {
				var payload []byte
				for _, e := range elems {
					sf, err := scalarField(f, e, depth)
					if err != nil {
						return nil, err
					}
					// Strip the tag: re-encode value only.
					raw, err := AppendField(nil, sf)
					if err != nil {
						return nil, err
					}
					_, n, err := DecodeVarint(raw)
					if err != nil {
						return nil, err
					}
					payload = append(payload, raw[n:]...)
				}
				var err error
				out, err = AppendField(out, BytesField(f.Number, payload))
				if err != nil {
					return nil, err
				}
				continue
			}
			for _, e := range elems {
				sf, err := scalarField(f, e, depth)
				if err != nil {
					return nil, err
				}
				if out, err = AppendField(out, sf); err != nil {
					return nil, err
				}
			}
			continue
		}
		if f.Oneof == "" && isZeroScalar(f, v) {
			continue // proto3 implicit presence (oneof = explicit)
		}
		sf, err := scalarField(f, v, depth)
		if err != nil {
			return nil, err
		}
		if out, err = AppendField(out, sf); err != nil {
			return nil, err
		}
	}
	for _, u := range m.Unknown {
		var err error
		if out, err = AppendField(out, u); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecodeMessage parses b per descriptor d, preserving unknown fields.
func DecodeMessage(d *MessageDescriptor, b []byte) (*Message, error) {
	return decodeMessage(d, b, 0)
}

func decodeMessage(d *MessageDescriptor, b []byte, depth int) (*Message, error) {
	if depth > 100 {
		return nil, fmt.Errorf("%w: message nesting too deep", kernel.ErrTooLarge)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if isJSONOnlyWKT(d.Name) && len(b) > 0 {
		return nil, fmt.Errorf("%w: %s wire decoding unsupported in this subset (JSON only)", kernel.ErrMalformed, d.Name)
	}
	wire, err := Decode(b)
	if err != nil {
		return nil, err
	}
	m := NewMessage(d)
	for _, wf := range wire {
		f := d.fieldByNumber(wf.Number)
		if f == nil {
			m.Unknown = append(m.Unknown, wf)
			continue
		}
		if f.Map {
			if wf.WireType != WireBytes {
				return nil, fmt.Errorf("%w: map field %s (%d): wire type %d, want %d",
					kernel.ErrMalformed, f.Name, f.Number, wf.WireType, WireBytes)
			}
			k, val, err := decodeMapEntry(f, wf.Bytes, depth)
			if err != nil {
				return nil, err
			}
			cur, _ := m.Values[f.Name].(map[any]any)
			if cur == nil {
				cur = map[any]any{}
				m.Values[f.Name] = cur
			}
			cur[k] = val // duplicate key: last wins
			continue
		}
		// Packed repeated numeric arrives length-delimited.
		if f.Repeated && f.Type.packable() && wf.WireType == WireBytes {
			elems, err := decodePacked(f, wf.Bytes)
			if err != nil {
				return nil, err
			}
			m.appendRepeated(f, elems...)
			continue
		}
		if wf.WireType != f.Type.wireType() {
			return nil, fmt.Errorf("%w: field %s (%d): wire type %d, want %d",
				kernel.ErrMalformed, f.Name, f.Number, wf.WireType, f.Type.wireType())
		}
		v, err := scalarValue(f, wf, depth)
		if err != nil {
			return nil, err
		}
		if f.Repeated {
			m.appendRepeated(f, v)
		} else {
			if f.Oneof != "" {
				for _, sib := range d.Fields {
					if sib.Oneof == f.Oneof && sib.Name != f.Name {
						delete(m.Values, sib.Name)
					}
				}
			}
			m.Values[f.Name] = v // last wins
		}
	}
	return m, nil
}

func (m *Message) appendRepeated(f *FieldDescriptor, elems ...any) {
	cur, _ := m.Values[f.Name].([]any)
	m.Values[f.Name] = append(cur, elems...)
}

func decodePacked(f *FieldDescriptor, payload []byte) ([]any, error) {
	var out []any
	rest := payload
	for len(rest) > 0 {
		var wf Field
		wf.Number = f.Number
		switch f.Type.wireType() {
		case WireVarint:
			v, n, err := DecodeVarint(rest)
			if err != nil {
				return nil, err
			}
			wf.WireType, wf.Varint, rest = WireVarint, v, rest[n:]
		case WireFixed32:
			if len(rest) < 4 {
				return nil, fmt.Errorf("%w: packed field %s truncated", kernel.ErrMalformed, f.Name)
			}
			wf.WireType = WireFixed32
			wf.Fixed32 = uint32(rest[0]) | uint32(rest[1])<<8 | uint32(rest[2])<<16 | uint32(rest[3])<<24
			rest = rest[4:]
		case WireFixed64:
			if len(rest) < 8 {
				return nil, fmt.Errorf("%w: packed field %s truncated", kernel.ErrMalformed, f.Name)
			}
			wf.WireType = WireFixed64
			for i := 0; i < 8; i++ {
				wf.Fixed64 |= uint64(rest[i]) << uint(8*i)
			}
			rest = rest[8:]
		}
		v, err := scalarValue(f, wf, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func scalarValue(f *FieldDescriptor, wf Field, depth int) (any, error) {
	switch f.Type {
	case TypeInt32, TypeEnum:
		return int64(int32(wf.Varint)), nil
	case TypeInt64:
		return int64(wf.Varint), nil
	case TypeSint32:
		return int64(int32(ZigzagDecode(wf.Varint & 0xffffffff))), nil
	case TypeSint64:
		return ZigzagDecode(wf.Varint), nil
	case TypeUint32:
		return uint64(uint32(wf.Varint)), nil
	case TypeUint64:
		return wf.Varint, nil
	case TypeBool:
		return wf.Varint != 0, nil
	case TypeFixed32:
		return uint64(wf.Fixed32), nil
	case TypeSfixed32:
		return int64(int32(wf.Fixed32)), nil
	case TypeFixed64:
		return wf.Fixed64, nil
	case TypeSfixed64:
		return int64(wf.Fixed64), nil
	case TypeFloat:
		return wf.AsFloat32(), nil
	case TypeDouble:
		return wf.AsFloat64(), nil
	case TypeString:
		if !utf8.Valid(wf.Bytes) {
			return nil, fmt.Errorf("%w: field %s: invalid UTF-8", kernel.ErrMalformed, f.Name)
		}
		return string(wf.Bytes), nil
	case TypeBytes:
		return append([]byte(nil), wf.Bytes...), nil
	case TypeMessage:
		return decodeMessage(f.Message, wf.Bytes, depth+1)
	}
	return nil, fmt.Errorf("%w: field %s: unknown type %d", kernel.ErrMalformed, f.Name, f.Type)
}
