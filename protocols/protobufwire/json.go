package protobufwire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Proto3 JSON mapping subset (schema-driven, like protojson):
//
//   - Field keys are the camelCase json_name derived from the proto
//     field name (foo_bar -> fooBar) or FieldDescriptor.JSONName;
//     decoding accepts both the json_name and the original name.
//     Duplicate keys, and the same field under both names, error.
//   - int64/sint64/sfixed64/uint64/fixed64 encode as JSON strings;
//     32-bit integers and enums as numbers; decoding accepts both
//     numbers and numeric strings for every numeric type, with
//     range checks. Enums encode by name when EnumValues knows the
//     number, else as a number; decoding accepts name or number.
//   - bytes encode as padded standard base64; decoding also accepts
//     URL-safe and unpadded forms. float/double use JSON numbers,
//     with "NaN" / "Infinity" / "-Infinity" strings for specials.
//   - Singular zero scalars are omitted (implicit presence) unless
//     EmitUnpopulated; a present empty nested message encodes as {}.
//     JSON null leaves a field unset, except a google.protobuf.Value
//     field, where null sets the Value to NullValue.
//   - Well-known types recognized by full descriptor name:
//     google.protobuf.Timestamp and Duration (RFC 3339 / duration
//     strings, 0/3/6/9 fractional digits), Struct / Value /
//     ListValue (bare JSON values). Struct values live in
//     Values["fields"] as map[string]any of plain JSON-like values
//     (nil/bool/float64/string/[]any/map[string]any) or
//     map[string]*Message of Value; Value uses the oneof keys
//     null_value/number_value/string_value/bool_value/struct_value/
//     list_value; ListValue uses Values["values"].
//
// Unknown fields: wire-unknown fields (Message.Unknown) cannot be
// represented in JSON and are dropped by MarshalJSON, exactly as
// protojson drops them; UnmarshalJSON never creates unknown fields
// and rejects unknown JSON keys unless DiscardUnknown is set.
//
// Map fields, oneof, google.protobuf.Any (registry in
// JSONOptions.AnyRegistry) and the wrapper types are supported
// (map_oneof_any.go). Honest subset: no FieldMask, no extensions.
// Struct/Value/ListValue are JSON-only here: wire encode/decode of
// non-empty values refuses instead of losing data (their plain
// value model is not the wire field model; Timestamp/Duration and
// wrappers/Any wire-encode normally).

// Well-known type descriptor names.
const (
	TimestampName = "google.protobuf.Timestamp"
	DurationName  = "google.protobuf.Duration"
	StructName    = "google.protobuf.Struct"
	ValueName     = "google.protobuf.Value"
	ListValueName = "google.protobuf.ListValue"
)

func isJSONOnlyWKT(name string) bool {
	return name == StructName || name == ValueName || name == ListValueName
}

// TimestampDescriptor returns the google.protobuf.Timestamp descriptor.
func TimestampDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: TimestampName, Fields: []FieldDescriptor{
		{Name: "seconds", Number: 1, Type: TypeInt64},
		{Name: "nanos", Number: 2, Type: TypeInt32},
	}}
}

// DurationDescriptor returns the google.protobuf.Duration descriptor.
func DurationDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: DurationName, Fields: []FieldDescriptor{
		{Name: "seconds", Number: 1, Type: TypeInt64},
		{Name: "nanos", Number: 2, Type: TypeInt32},
	}}
}

// StructDescriptor returns the google.protobuf.Struct descriptor
// (JSON-only in this subset; see file header).
func StructDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: StructName}
}

// ValueDescriptor returns the google.protobuf.Value descriptor
// (JSON-only in this subset; see file header).
func ValueDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: ValueName}
}

// ListValueDescriptor returns the google.protobuf.ListValue
// descriptor (JSON-only in this subset; see file header).
func ListValueDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: ListValueName}
}

// JSONOptions mirrors the protojson option subset.
type JSONOptions struct {
	// EmitUnpopulated emits zero-valued singular fields, empty
	// repeated fields, and null for unset message fields.
	EmitUnpopulated bool
	// UseEnumNumbers encodes enums as numbers even when named.
	UseEnumNumbers bool
	// UseProtoFieldNames keys objects by proto field name instead of
	// json_name.
	UseProtoFieldNames bool
	// DiscardUnknown ignores unknown JSON keys on decode instead of
	// erroring.
	DiscardUnknown bool
	// AnyRegistry resolves google.protobuf.Any type URLs for JSON
	// expansion/packing. Nil still resolves this package's
	// well-known types; other types then error.
	AnyRegistry *AnyRegistry
}

// jsonName is the field's effective json_name.
func (f *FieldDescriptor) jsonName() string {
	if f.JSONName != "" {
		return f.JSONName
	}
	var b strings.Builder
	capNext := false
	for i := 0; i < len(f.Name); i++ {
		c := f.Name[i]
		if c == '_' {
			capNext = true
			continue
		}
		if capNext && c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		capNext = false
		b.WriteByte(c)
	}
	return b.String()
}

func jsonErr(format string, args ...any) error {
	return fmt.Errorf("%w: protobuf json: %s", kernel.ErrMalformed, fmt.Sprintf(format, args...))
}

// MarshalJSON encodes m in the proto3 JSON mapping. Wire-unknown
// fields are dropped (see file header).
func MarshalJSON(m *Message) ([]byte, error) {
	return MarshalJSONWithOptions(m, JSONOptions{})
}

// MarshalJSONWithOptions is MarshalJSON with options. Output is
// compact with fields in field-number order.
func MarshalJSONWithOptions(m *Message, opts JSONOptions) ([]byte, error) {
	if m == nil || m.Descriptor == nil {
		return nil, jsonErr("nil message/descriptor")
	}
	if err := m.Descriptor.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := encodeJSONMessage(&buf, m.Descriptor, m, opts, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeJSONMessage(buf *bytes.Buffer, d *MessageDescriptor, m *Message, opts JSONOptions, depth int) error {
	if depth > 100 {
		return jsonErr("message nesting too deep")
	}
	switch d.Name {
	case TimestampName:
		s, err := formatTimestamp(m)
		if err != nil {
			return err
		}
		writeJSONString(buf, s)
		return nil
	case DurationName:
		s, err := formatDuration(m)
		if err != nil {
			return err
		}
		writeJSONString(buf, s)
		return nil
	case StructName:
		return encodeJSONStruct(buf, m, depth)
	case ValueName:
		return encodeJSONValue(buf, m, depth)
	case ListValueName:
		return encodeJSONListValue(buf, m, depth)
	case AnyName:
		return encodeJSONAny(buf, m, opts, depth)
	}
	if isWrapperName(d.Name) {
		v, ok := m.Values["value"]
		if !ok || v == nil {
			v = zeroValueFor(d.Fields[0].Type, nil)
		}
		return encodeJSONScalar(buf, &d.Fields[0], v, opts, depth)
	}
	for name := range m.Values {
		if d.fieldByName(name) == nil {
			return jsonErr("%s has no field %q", d.Name, name)
		}
	}
	if err := checkOneofConflicts(m); err != nil {
		return err
	}
	fields := append([]FieldDescriptor(nil), d.Fields...)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Number < fields[j].Number })
	buf.WriteByte('{')
	first := true
	for i := range fields {
		f := &fields[i]
		v, present := m.Values[f.Name]
		if !present || v == nil {
			if !opts.EmitUnpopulated || f.Oneof != "" {
				continue // oneof members are never emit-unpopulated
			}
			if err := writeJSONFieldHead(buf, f, opts, &first); err != nil {
				return err
			}
			writeJSONZero(buf, f, opts)
			continue
		}
		if f.Map {
			entries, err := normalizeMapEntries(f, v)
			if err != nil {
				return err
			}
			if len(entries) == 0 && !opts.EmitUnpopulated {
				continue
			}
			if err := writeJSONFieldHead(buf, f, opts, &first); err != nil {
				return err
			}
			buf.WriteByte('{')
			vf := mapValueField(f)
			for j, e := range entries {
				if j > 0 {
					buf.WriteByte(',')
				}
				writeJSONString(buf, mapKeyJSON(e.key))
				buf.WriteByte(':')
				if e.val == nil {
					return jsonErr("field %s: nil map value for key %v", f.Name, e.key)
				}
				if err := encodeJSONScalar(buf, vf, e.val, opts, depth); err != nil {
					return err
				}
			}
			buf.WriteByte('}')
			continue
		}
		if f.Repeated {
			elems, ok := repeatedValues(v)
			if !ok {
				return jsonErr("field %s: repeated value %T is not a slice", f.Name, v)
			}
			if len(elems) == 0 && !opts.EmitUnpopulated {
				continue
			}
			if err := writeJSONFieldHead(buf, f, opts, &first); err != nil {
				return err
			}
			buf.WriteByte('[')
			for j, e := range elems {
				if j > 0 {
					buf.WriteByte(',')
				}
				if err := encodeJSONScalar(buf, f, e, opts, depth); err != nil {
					return err
				}
			}
			buf.WriteByte(']')
			continue
		}
		if f.Oneof == "" && isZeroScalar(f, v) && !opts.EmitUnpopulated {
			continue
		}
		if err := writeJSONFieldHead(buf, f, opts, &first); err != nil {
			return err
		}
		if err := encodeJSONScalar(buf, f, v, opts, depth); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func writeJSONFieldHead(buf *bytes.Buffer, f *FieldDescriptor, opts JSONOptions, first *bool) error {
	if !*first {
		buf.WriteByte(',')
	}
	*first = false
	key := f.jsonName()
	if opts.UseProtoFieldNames {
		key = f.Name
	}
	writeJSONString(buf, key)
	buf.WriteByte(':')
	return nil
}

func writeJSONString(buf *bytes.Buffer, s string) {
	b, _ := json.Marshal(s)
	buf.Write(b)
}

func writeJSONZero(buf *bytes.Buffer, f *FieldDescriptor, opts JSONOptions) {
	if f.Map {
		buf.WriteString("{}")
		return
	}
	if f.Repeated {
		buf.WriteString("[]")
		return
	}
	switch f.Type {
	case TypeBool:
		buf.WriteString("false")
	case TypeString, TypeBytes:
		buf.WriteString(`""`)
	case TypeMessage:
		buf.WriteString("null")
	case TypeEnum:
		if name, ok := f.EnumValues[0]; ok && !opts.UseEnumNumbers {
			writeJSONString(buf, name)
		} else {
			buf.WriteString("0")
		}
	case TypeInt64, TypeSint64, TypeSfixed64, TypeUint64, TypeFixed64:
		buf.WriteString(`"0"`)
	default:
		buf.WriteString("0")
	}
}

func encodeJSONScalar(buf *bytes.Buffer, f *FieldDescriptor, v any, opts JSONOptions, depth int) error {
	bad := func() error {
		return jsonErr("field %s: value %T does not fit type %d", f.Name, v, f.Type)
	}
	switch f.Type {
	case TypeBool:
		b, ok := v.(bool)
		if !ok {
			return bad()
		}
		buf.WriteString(strconv.FormatBool(b))
	case TypeString:
		s, ok := v.(string)
		if !ok {
			return bad()
		}
		writeJSONString(buf, s)
	case TypeBytes:
		b, ok := v.([]byte)
		if !ok {
			return bad()
		}
		writeJSONString(buf, base64.StdEncoding.EncodeToString(b))
	case TypeEnum:
		i, ok := asInt64(v)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		if name, ok := f.EnumValues[i]; ok && !opts.UseEnumNumbers {
			writeJSONString(buf, name)
		} else {
			buf.WriteString(strconv.FormatInt(i, 10))
		}
	case TypeInt32, TypeSint32, TypeSfixed32:
		i, ok := asInt64(v)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		buf.WriteString(strconv.FormatInt(i, 10))
	case TypeInt64, TypeSint64, TypeSfixed64:
		i, ok := asInt64(v)
		if !ok {
			return bad()
		}
		writeJSONString(buf, strconv.FormatInt(i, 10))
	case TypeUint32, TypeFixed32:
		u, ok := asUint64(v)
		if !ok || u > math.MaxUint32 {
			return bad()
		}
		buf.WriteString(strconv.FormatUint(u, 10))
	case TypeUint64, TypeFixed64:
		u, ok := asUint64(v)
		if !ok {
			return bad()
		}
		writeJSONString(buf, strconv.FormatUint(u, 10))
	case TypeFloat:
		var x float64
		switch n := v.(type) {
		case float32:
			x = float64(n)
		case float64:
			x = float64(float32(n))
		default:
			return bad()
		}
		writeJSONFloat(buf, x, 32)
	case TypeDouble:
		var x float64
		switch n := v.(type) {
		case float64:
			x = n
		case float32:
			x = float64(n)
		default:
			return bad()
		}
		writeJSONFloat(buf, x, 64)
	case TypeMessage:
		sub, ok := v.(*Message)
		if !ok || sub == nil {
			return bad()
		}
		return encodeJSONMessage(buf, f.Message, sub, opts, depth+1)
	default:
		return bad()
	}
	return nil
}

func writeJSONFloat(buf *bytes.Buffer, x float64, bits int) {
	switch {
	case math.IsNaN(x):
		buf.WriteString(`"NaN"`)
	case math.IsInf(x, 1):
		buf.WriteString(`"Infinity"`)
	case math.IsInf(x, -1):
		buf.WriteString(`"-Infinity"`)
	default:
		buf.WriteString(strconv.FormatFloat(x, 'g', -1, bits))
	}
}

// --- well-known types: encode ---

func wktSecondsNanos(m *Message) (seconds, nanos int64, err error) {
	if v, ok := m.Values["seconds"]; ok && v != nil {
		seconds, ok = asInt64(v)
		if !ok {
			return 0, 0, jsonErr("%s.seconds: %T", m.Descriptor.Name, v)
		}
	}
	if v, ok := m.Values["nanos"]; ok && v != nil {
		nanos, ok = asInt64(v)
		if !ok {
			return 0, 0, jsonErr("%s.nanos: %T", m.Descriptor.Name, v)
		}
	}
	return seconds, nanos, nil
}

func fractionDigits(nanos int64) string {
	if nanos == 0 {
		return ""
	}
	switch {
	case nanos%1_000_000 == 0:
		return fmt.Sprintf(".%03d", nanos/1_000_000)
	case nanos%1_000 == 0:
		return fmt.Sprintf(".%06d", nanos/1_000)
	default:
		return fmt.Sprintf(".%09d", nanos)
	}
}

const (
	timestampMinSeconds = -62135596800 // 0001-01-01T00:00:00Z
	timestampMaxSeconds = 253402300799 // 9999-12-31T23:59:59Z
	durationMaxSeconds  = 315576000000
)

func formatTimestamp(m *Message) (string, error) {
	seconds, nanos, err := wktSecondsNanos(m)
	if err != nil {
		return "", err
	}
	if seconds < timestampMinSeconds || seconds > timestampMaxSeconds ||
		nanos < 0 || nanos > 999_999_999 {
		return "", jsonErr("Timestamp seconds=%d nanos=%d out of range", seconds, nanos)
	}
	t := time.Unix(seconds, 0).UTC()
	return t.Format("2006-01-02T15:04:05") + fractionDigits(nanos) + "Z", nil
}

func formatDuration(m *Message) (string, error) {
	seconds, nanos, err := wktSecondsNanos(m)
	if err != nil {
		return "", err
	}
	if seconds > durationMaxSeconds || seconds < -durationMaxSeconds ||
		nanos > 999_999_999 || nanos < -999_999_999 ||
		(seconds > 0 && nanos < 0) || (seconds < 0 && nanos > 0) ||
		((seconds == durationMaxSeconds || seconds == -durationMaxSeconds) && nanos != 0) {
		return "", jsonErr("Duration seconds=%d nanos=%d out of range", seconds, nanos)
	}
	sign := ""
	if seconds < 0 || nanos < 0 {
		sign = "-"
		seconds, nanos = -seconds, -nanos
	}
	return fmt.Sprintf("%s%d%ss", sign, seconds, fractionDigits(nanos)), nil
}

// encodeJSONPlain encodes a plain JSON-like value (Struct/Value).
func encodeJSONPlain(buf *bytes.Buffer, v any, depth int) error {
	if depth > 100 {
		return jsonErr("Struct/Value nesting too deep")
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(x))
	case string:
		writeJSONString(buf, x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return jsonErr("Struct number_value %v is not valid JSON", x)
		}
		buf.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
	case float32:
		return encodeJSONPlain(buf, float64(x), depth)
	case int:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
	case json.Number:
		if _, err := x.Float64(); err != nil {
			return jsonErr("Struct number %q", string(x))
		}
		buf.WriteString(string(x))
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJSONPlain(buf, e, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			if err := encodeJSONPlain(buf, x[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case *Message:
		if x == nil || x.Descriptor == nil {
			return jsonErr("nil Struct/Value message")
		}
		switch x.Descriptor.Name {
		case StructName:
			return encodeJSONStruct(buf, x, depth+1)
		case ValueName:
			return encodeJSONValue(buf, x, depth+1)
		case ListValueName:
			return encodeJSONListValue(buf, x, depth+1)
		default:
			return jsonErr("message %s inside Struct/Value", x.Descriptor.Name)
		}
	default:
		return jsonErr("unsupported Struct/Value Go type %T", v)
	}
	return nil
}

func encodeJSONStruct(buf *bytes.Buffer, m *Message, depth int) error {
	raw := m.Values["fields"]
	switch fields := raw.(type) {
	case nil:
		buf.WriteString("{}")
		return nil
	case map[string]any:
		return encodeJSONPlain(buf, fields, depth)
	case map[string]*Message:
		plain := make(map[string]any, len(fields))
		for k, v := range fields {
			plain[k] = v
		}
		return encodeJSONPlain(buf, plain, depth)
	default:
		return jsonErr("Struct.fields: %T, want map[string]any or map[string]*Message", raw)
	}
}

func encodeJSONValue(buf *bytes.Buffer, m *Message, depth int) error {
	for _, key := range []string{"null_value", "number_value", "string_value",
		"bool_value", "struct_value", "list_value"} {
		v, ok := m.Values[key]
		if !ok || v == nil {
			continue
		}
		switch key {
		case "null_value":
			buf.WriteString("null")
			return nil
		case "number_value", "string_value", "bool_value":
			return encodeJSONPlain(buf, v, depth)
		case "struct_value", "list_value":
			return encodeJSONPlain(buf, v, depth)
		}
	}
	buf.WriteString("null") // unset Value encodes as null
	return nil
}

func encodeJSONListValue(buf *bytes.Buffer, m *Message, depth int) error {
	raw := m.Values["values"]
	if raw == nil {
		buf.WriteString("[]")
		return nil
	}
	elems, ok := repeatedValues(raw)
	if !ok {
		return jsonErr("ListValue.values: %T, want slice", raw)
	}
	return encodeJSONPlain(buf, elems, depth)
}

// --- decode ---

// jsonObject preserves key order; duplicate keys are rejected while
// parsing.
type jsonObject struct {
	keys []string
	vals map[string]any
}

func parseJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, jsonErr("trailing data after JSON value")
	}
	return v, nil
}

func parseJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 100 {
		return nil, jsonErr("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, jsonErr("invalid JSON: %v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := &jsonObject{vals: map[string]any{}}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, jsonErr("invalid JSON: %v", err)
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, jsonErr("object key is not a string")
				}
				if _, dup := obj.vals[key]; dup {
					return nil, jsonErr("duplicate JSON key %q", key)
				}
				val, err := parseJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj.keys = append(obj.keys, key)
				obj.vals[key] = val
			}
			if _, err := dec.Token(); err != nil { // consume }
				return nil, jsonErr("invalid JSON: %v", err)
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := parseJSONValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil { // consume ]
				return nil, jsonErr("invalid JSON: %v", err)
			}
			return arr, nil
		default:
			return nil, jsonErr("unexpected delimiter %q", string(t))
		}
	case nil, bool, string, json.Number:
		return t, nil
	default:
		return nil, jsonErr("unexpected JSON token %T", tok)
	}
}

// UnmarshalJSON decodes proto3 JSON into a message for descriptor d.
func UnmarshalJSON(d *MessageDescriptor, data []byte) (*Message, error) {
	return UnmarshalJSONWithOptions(d, data, JSONOptions{})
}

// UnmarshalJSONWithOptions is UnmarshalJSON with options.
func UnmarshalJSONWithOptions(d *MessageDescriptor, data []byte, opts JSONOptions) (*Message, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	v, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	return decodeJSONMessage(d, v, opts, 0)
}

func decodeJSONMessage(d *MessageDescriptor, v any, opts JSONOptions, depth int) (*Message, error) {
	if depth > 100 {
		return nil, jsonErr("message nesting too deep")
	}
	m := NewMessage(d)
	if v == nil {
		if d.Name == ValueName {
			m.Values["null_value"] = int64(0)
		}
		return m, nil
	}
	switch d.Name {
	case TimestampName:
		s, ok := v.(string)
		if !ok {
			return nil, jsonErr("Timestamp must be a JSON string")
		}
		seconds, nanos, err := parseTimestamp(s)
		if err != nil {
			return nil, err
		}
		m.Values["seconds"], m.Values["nanos"] = seconds, nanos
		return m, nil
	case DurationName:
		s, ok := v.(string)
		if !ok {
			return nil, jsonErr("Duration must be a JSON string")
		}
		seconds, nanos, err := parseDuration(s)
		if err != nil {
			return nil, err
		}
		m.Values["seconds"], m.Values["nanos"] = seconds, nanos
		return m, nil
	case StructName:
		obj, ok := v.(*jsonObject)
		if !ok {
			return nil, jsonErr("Struct must be a JSON object")
		}
		fields := make(map[string]any, len(obj.keys))
		for _, k := range obj.keys {
			fields[k] = plainJSONValue(obj.vals[k])
		}
		m.Values["fields"] = fields
		return m, nil
	case ValueName:
		setJSONValue(m, v)
		return m, nil
	case ListValueName:
		arr, ok := v.([]any)
		if !ok {
			return nil, jsonErr("ListValue must be a JSON array")
		}
		elems := make([]any, len(arr))
		for i, e := range arr {
			elems[i] = plainJSONValue(e)
		}
		m.Values["values"] = elems
		return m, nil
	case AnyName:
		return decodeJSONAny(v, opts, depth)
	}
	if isWrapperName(d.Name) {
		sv, err := decodeJSONScalar(&d.Fields[0], v, opts, depth)
		if err != nil {
			return nil, err
		}
		m.Values["value"] = sv
		return m, nil
	}
	obj, ok := v.(*jsonObject)
	if !ok {
		return nil, jsonErr("%s must be a JSON object", d.Name)
	}
	seen := map[string]string{} // field name -> key used
	for _, key := range obj.keys {
		var f *FieldDescriptor
		for i := range d.Fields {
			if d.Fields[i].jsonName() == key || d.Fields[i].Name == key {
				f = &d.Fields[i]
				break
			}
		}
		if f == nil {
			if opts.DiscardUnknown {
				continue
			}
			return nil, jsonErr("%s has no field %q", d.Name, key)
		}
		if prev, dup := seen[f.Name]; dup {
			return nil, jsonErr("field %s given as both %q and %q", f.Name, prev, key)
		}
		seen[f.Name] = key
		val := obj.vals[key]
		if val == nil {
			// Null unsets, except a Value field which becomes
			// NullValue (presence preserved).
			if !f.Repeated && f.Type == TypeMessage && f.Message.Name == ValueName {
				sub := NewMessage(f.Message)
				sub.Values["null_value"] = int64(0)
				m.Values[f.Name] = sub
			}
			continue
		}
		if f.Oneof != "" {
			for _, sib := range d.Fields {
				if sib.Oneof == f.Oneof && sib.Name != f.Name {
					if _, dup := seen[sib.Name]; dup {
						return nil, jsonErr("oneof %s has both %s and %s set", f.Oneof, sib.Name, f.Name)
					}
				}
			}
		}
		if f.Map {
			obj2, ok := val.(*jsonObject)
			if !ok {
				return nil, jsonErr("field %s: map value must be a JSON object", f.Name)
			}
			out := map[any]any{}
			vf := mapValueField(f)
			for _, ks := range obj2.keys {
				k, err := parseMapKeyJSON(f, ks)
				if err != nil {
					return nil, err
				}
				if _, dup := out[k]; dup {
					return nil, jsonErr("field %s: duplicate map key %q", f.Name, ks)
				}
				ev := obj2.vals[ks]
				if ev == nil && !(vf.Type == TypeMessage && vf.Message.Name == ValueName) {
					return nil, jsonErr("field %s: null map value for key %q", f.Name, ks)
				}
				sv, err := decodeJSONScalar(vf, ev, opts, depth)
				if err != nil {
					return nil, err
				}
				out[k] = sv
			}
			m.Values[f.Name] = out
			continue
		}
		if f.Repeated {
			arr, ok := val.([]any)
			if !ok {
				return nil, jsonErr("field %s: repeated value must be a JSON array", f.Name)
			}
			elems := make([]any, 0, len(arr))
			for _, e := range arr {
				if e == nil && !(f.Type == TypeMessage && f.Message.Name == ValueName) {
					return nil, jsonErr("field %s: null element in repeated field", f.Name)
				}
				ev, err := decodeJSONScalar(f, e, opts, depth)
				if err != nil {
					return nil, err
				}
				elems = append(elems, ev)
			}
			m.Values[f.Name] = elems
			continue
		}
		sv, err := decodeJSONScalar(f, val, opts, depth)
		if err != nil {
			return nil, err
		}
		m.Values[f.Name] = sv
	}
	return m, nil
}

// plainJSONValue converts parsed JSON to plain Go values for
// Struct/Value/ListValue (numbers become float64).
func plainJSONValue(v any) any {
	switch x := v.(type) {
	case *jsonObject:
		m := make(map[string]any, len(x.keys))
		for _, k := range x.keys {
			m[k] = plainJSONValue(x.vals[k])
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plainJSONValue(e)
		}
		return out
	case json.Number:
		f, _ := x.Float64()
		return f
	default:
		return v
	}
}

func setJSONValue(m *Message, v any) {
	switch x := v.(type) {
	case nil:
		m.Values["null_value"] = int64(0)
	case json.Number:
		f, _ := x.Float64()
		m.Values["number_value"] = f
	case string:
		m.Values["string_value"] = x
	case bool:
		m.Values["bool_value"] = x
	case *jsonObject:
		sub, _ := decodeJSONMessage(StructDescriptor(), x, JSONOptions{}, 0)
		m.Values["struct_value"] = sub
	case []any:
		sub, _ := decodeJSONMessage(ListValueDescriptor(), x, JSONOptions{}, 0)
		m.Values["list_value"] = sub
	}
}

// numericText extracts a numeric literal from a JSON number or a
// numeric string (both accepted for numeric fields).
func numericText(f *FieldDescriptor, v any) (string, error) {
	switch x := v.(type) {
	case json.Number:
		return string(x), nil
	case string:
		return x, nil
	default:
		return "", jsonErr("field %s: %T is not a number", f.Name, v)
	}
}

func decodeJSONInt(f *FieldDescriptor, v any, min, max int64) (int64, error) {
	s, err := numericText(f, v)
	if err != nil {
		return 0, err
	}
	// Accept "1.0"-style integral floats as protojson does for
	// integer fields given as JSON numbers.
	if strings.ContainsAny(s, ".eE") {
		fl, ferr := strconv.ParseFloat(s, 64)
		// float64(MaxInt64) rounds up to 2^63, so bound int64 by
		// strict < 2^63 rather than <= float64(max).
		if ferr != nil || fl != math.Trunc(fl) || fl < float64(min) ||
			fl > float64(max) || fl >= 9223372036854775808.0 {
			return 0, jsonErr("field %s: %q out of range", f.Name, s)
		}
		return int64(fl), nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < min || n > max {
		return 0, jsonErr("field %s: %q out of range", f.Name, s)
	}
	return n, nil
}

func decodeJSONUint(f *FieldDescriptor, v any, max uint64) (uint64, error) {
	s, err := numericText(f, v)
	if err != nil {
		return 0, err
	}
	if strings.ContainsAny(s, ".eE") {
		fl, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || fl != math.Trunc(fl) || fl < 0 ||
			fl > float64(max) || fl >= 18446744073709551616.0 {
			return 0, jsonErr("field %s: %q out of range", f.Name, s)
		}
		return uint64(fl), nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > max {
		return 0, jsonErr("field %s: %q out of range", f.Name, s)
	}
	return n, nil
}

func decodeJSONScalar(f *FieldDescriptor, v any, opts JSONOptions, depth int) (any, error) {
	switch f.Type {
	case TypeBool:
		b, ok := v.(bool)
		if !ok {
			return nil, jsonErr("field %s: %T is not a bool", f.Name, v)
		}
		return b, nil
	case TypeString:
		s, ok := v.(string)
		if !ok {
			return nil, jsonErr("field %s: %T is not a string", f.Name, v)
		}
		return s, nil
	case TypeBytes:
		s, ok := v.(string)
		if !ok {
			return nil, jsonErr("field %s: bytes must be a base64 string", f.Name)
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if b, err := enc.DecodeString(s); err == nil {
				return b, nil
			}
		}
		return nil, jsonErr("field %s: invalid base64 %q", f.Name, s)
	case TypeEnum:
		if s, ok := v.(string); ok {
			for num, name := range f.EnumValues {
				if name == s {
					return num, nil
				}
			}
			// Numeric strings are also accepted for enums.
			if n, err := strconv.ParseInt(s, 10, 32); err == nil {
				return n, nil
			}
			return nil, jsonErr("field %s: unknown enum name %q", f.Name, s)
		}
		return decodeJSONInt(f, v, math.MinInt32, math.MaxInt32)
	case TypeInt32, TypeSint32, TypeSfixed32:
		return decodeJSONInt(f, v, math.MinInt32, math.MaxInt32)
	case TypeInt64, TypeSint64, TypeSfixed64:
		return decodeJSONInt(f, v, math.MinInt64, math.MaxInt64)
	case TypeUint32, TypeFixed32:
		return decodeJSONUint(f, v, math.MaxUint32)
	case TypeUint64, TypeFixed64:
		return decodeJSONUint(f, v, math.MaxUint64)
	case TypeFloat, TypeDouble:
		var x float64
		if s, ok := v.(string); ok {
			switch s {
			case "NaN":
				x = math.NaN()
			case "Infinity":
				x = math.Inf(1)
			case "-Infinity":
				x = math.Inf(-1)
			default:
				fl, err := strconv.ParseFloat(s, 64)
				if err != nil {
					return nil, jsonErr("field %s: %q is not a float", f.Name, s)
				}
				x = fl
			}
		} else {
			s, err := numericText(f, v)
			if err != nil {
				return nil, err
			}
			fl, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil, jsonErr("field %s: %q is not a float", f.Name, s)
			}
			x = fl
		}
		if f.Type == TypeFloat {
			return float32(x), nil
		}
		return x, nil
	case TypeMessage:
		return decodeJSONMessage(f.Message, v, opts, depth+1)
	}
	return nil, jsonErr("field %s: unknown type %d", f.Name, f.Type)
}

// --- well-known types: parse ---

var timestampRE = regexp.MustCompile(
	`^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$`)

func parseTimestamp(s string) (seconds, nanos int64, err error) {
	m := timestampRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, jsonErr("Timestamp %q is not RFC 3339", s)
	}
	layout := "2006-01-02T15:04:05Z07:00"
	if m[7] != "" {
		layout = "2006-01-02T15:04:05.999999999Z07:00"
	}
	t, perr := time.Parse(layout, s)
	if perr != nil {
		return 0, 0, jsonErr("Timestamp %q: %v", s, perr)
	}
	seconds = t.Unix()
	nanos = int64(t.Nanosecond())
	if seconds < timestampMinSeconds || seconds > timestampMaxSeconds {
		return 0, 0, jsonErr("Timestamp %q out of range", s)
	}
	return seconds, nanos, nil
}

var durationRE = regexp.MustCompile(`^(-)?(\d+)(?:\.(\d{1,9}))?s$`)

func parseDuration(s string) (seconds, nanos int64, err error) {
	m := durationRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, jsonErr("Duration %q malformed", s)
	}
	seconds, err = strconv.ParseInt(m[2], 10, 64)
	if err != nil || seconds > durationMaxSeconds {
		return 0, 0, jsonErr("Duration %q out of range", s)
	}
	if m[3] != "" {
		frac := m[3] + strings.Repeat("0", 9-len(m[3]))
		nanos, _ = strconv.ParseInt(frac, 10, 64)
	}
	if seconds == durationMaxSeconds && nanos != 0 {
		return 0, 0, jsonErr("Duration %q out of range", s)
	}
	if m[1] == "-" {
		seconds, nanos = -seconds, -nanos
	}
	return seconds, nanos, nil
}
