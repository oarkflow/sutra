package protobufwire

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Map fields, oneof, google.protobuf.Any, and the wrapper types
// (google.protobuf.*Value), completing the schema/JSON model in
// schema.go and json.go.
//
// Map value model: Values[name] is map[any]any with normalized keys
// (int64 for signed key types, uint64 for unsigned, bool, string);
// typed maps are accepted on encode. Wire entries are emitted in
// sorted key order (protobuf map order is unspecified; sorting
// makes output deterministic). JSON keys are the stringified key
// ("true"/"false" for bool, decimal for integers).
//
// Oneof: members carry FieldDescriptor.Oneof; presence is explicit
// (a set zero member encodes on wire and in JSON). More than one
// member set is an encode error; wire decode keeps the last member
// seen; JSON decode rejects two members in one object.
//
// Any: descriptor google.protobuf.Any {type_url=1, value=2}. JSON
// expansion needs a registry (JSONOptions.AnyRegistry) mapping type
// URLs to descriptors; the well-known types in this package resolve
// without one. Special-JSON types (Timestamp, Duration, Struct,
// Value, ListValue, wrappers, Any itself) use the {"@type":…,
// "value":…} form; other messages inline their fields next to
// "@type", per the proto3 JSON mapping.
//
// Wrappers: DoubleValue/FloatValue/Int64Value/UInt64Value/
// Int32Value/UInt32Value/BoolValue/StringValue/BytesValue are
// ordinary one-field messages on the wire and bare JSON scalars
// (or null when the field is unset) in JSON.
//
// Honest subset: no FieldMask, no extensions, Struct/Value/
// ListValue remain JSON-only on the wire (see json.go), so an Any
// cannot pack them.

func checkOneofConflicts(m *Message) error {
	seen := map[string]string{}
	for _, f := range m.Descriptor.Fields {
		if f.Oneof == "" {
			continue
		}
		if v, ok := m.Values[f.Name]; ok && v != nil {
			if prev, dup := seen[f.Oneof]; dup {
				return fmt.Errorf("%w: oneof %s has both %s and %s set",
					kernel.ErrMalformed, f.Oneof, prev, f.Name)
			}
			seen[f.Oneof] = f.Name
		}
	}
	return nil
}

// --- maps ---

type jsonBuffer = bytes.Buffer

type mapEntryKV struct {
	key any // normalized
	val any
}

func normalizeMapKey(f *FieldDescriptor, k any) (any, error) {
	bad := func() (any, error) {
		return nil, fmt.Errorf("%w: field %s: map key %T (%v) does not fit key type %d",
			kernel.ErrMalformed, f.Name, k, k, f.MapKeyType)
	}
	switch f.MapKeyType {
	case TypeString:
		s, ok := k.(string)
		if !ok {
			return bad()
		}
		return s, nil
	case TypeBool:
		b, ok := k.(bool)
		if !ok {
			return bad()
		}
		return b, nil
	case TypeInt32, TypeSint32, TypeSfixed32:
		i, ok := asInt64(k)
		if !ok || i < math.MinInt32 || i > math.MaxInt32 {
			return bad()
		}
		return i, nil
	case TypeInt64, TypeSint64, TypeSfixed64:
		i, ok := asInt64(k)
		if !ok {
			return bad()
		}
		return i, nil
	case TypeUint32, TypeFixed32:
		u, ok := asUint64(k)
		if !ok || u > math.MaxUint32 {
			return bad()
		}
		return u, nil
	case TypeUint64, TypeFixed64:
		u, ok := asUint64(k)
		if !ok {
			return bad()
		}
		return u, nil
	}
	return bad()
}

func mapKeyLess(a, b any) bool {
	switch x := a.(type) {
	case bool:
		return !x && b.(bool)
	case string:
		return x < b.(string)
	case int64:
		return x < b.(int64)
	case uint64:
		return x < b.(uint64)
	}
	return false
}

// normalizeMapEntries accepts map[any]any, map[string]any, or any
// typed map, returning sorted entries with normalized keys.
func normalizeMapEntries(f *FieldDescriptor, v any) ([]mapEntryKV, error) {
	var raw []mapEntryKV
	switch m := v.(type) {
	case map[any]any:
		for k, val := range m {
			raw = append(raw, mapEntryKV{k, val})
		}
	case map[string]any:
		for k, val := range m {
			raw = append(raw, mapEntryKV{k, val})
		}
	default:
		rv := reflect.ValueOf(v)
		if rv.Kind() != reflect.Map {
			return nil, fmt.Errorf("%w: field %s: map value %T is not a map",
				kernel.ErrMalformed, f.Name, v)
		}
		iter := rv.MapRange()
		for iter.Next() {
			raw = append(raw, mapEntryKV{iter.Key().Interface(), iter.Value().Interface()})
		}
	}
	out := make([]mapEntryKV, 0, len(raw))
	seen := map[any]bool{}
	for _, e := range raw {
		k, err := normalizeMapKey(f, e.key)
		if err != nil {
			return nil, err
		}
		if seen[k] {
			return nil, fmt.Errorf("%w: field %s: duplicate map key %v",
				kernel.ErrMalformed, f.Name, k)
		}
		seen[k] = true
		out = append(out, mapEntryKV{k, e.val})
	}
	sort.Slice(out, func(i, j int) bool { return mapKeyLess(out[i].key, out[j].key) })
	return out, nil
}

func mapKeyField(f *FieldDescriptor) *FieldDescriptor {
	return &FieldDescriptor{Name: "key", Number: 1, Type: f.MapKeyType}
}

func mapValueField(f *FieldDescriptor) *FieldDescriptor {
	return &FieldDescriptor{Name: "value", Number: 2, Type: f.MapValueType,
		Message: f.MapValueMessage, EnumValues: f.MapValueEnumValues}
}

func encodeMapEntry(f *FieldDescriptor, e mapEntryKV, depth int) ([]byte, error) {
	var out []byte
	kf := mapKeyField(f)
	if !isZeroScalar(kf, e.key) {
		sf, err := scalarField(kf, e.key, depth)
		if err != nil {
			return nil, err
		}
		if out, err = AppendField(out, sf); err != nil {
			return nil, err
		}
	}
	vf := mapValueField(f)
	if e.val == nil {
		return nil, fmt.Errorf("%w: field %s: nil map value for key %v",
			kernel.ErrMalformed, f.Name, e.key)
	}
	if !isZeroScalar(vf, e.val) {
		sf, err := scalarField(vf, e.val, depth)
		if err != nil {
			return nil, err
		}
		var err2 error
		if out, err2 = AppendField(out, sf); err2 != nil {
			return nil, err2
		}
	}
	return out, nil
}

func zeroValueFor(t FieldType, msg *MessageDescriptor) any {
	switch t {
	case TypeBool:
		return false
	case TypeString:
		return ""
	case TypeBytes:
		return []byte{}
	case TypeFloat:
		return float32(0)
	case TypeDouble:
		return float64(0)
	case TypeMessage:
		return NewMessage(msg)
	case TypeUint32, TypeUint64, TypeFixed32, TypeFixed64:
		return uint64(0)
	default:
		return int64(0)
	}
}

func decodeMapEntry(f *FieldDescriptor, b []byte, depth int) (any, any, error) {
	kf, vf := mapKeyField(f), mapValueField(f)
	key := zeroValueFor(f.MapKeyType, nil)
	val := zeroValueFor(f.MapValueType, f.MapValueMessage)
	wire, err := Decode(b)
	if err != nil {
		return nil, nil, err
	}
	for _, wf := range wire {
		var target *FieldDescriptor
		switch wf.Number {
		case 1:
			target = kf
		case 2:
			target = vf
		default:
			continue // unknown entry fields ignored
		}
		if wf.WireType != target.Type.wireType() {
			return nil, nil, fmt.Errorf("%w: map field %s entry field %d: wire type %d, want %d",
				kernel.ErrMalformed, f.Name, wf.Number, wf.WireType, target.Type.wireType())
		}
		v, err := scalarValue(target, wf, depth)
		if err != nil {
			return nil, nil, err
		}
		if wf.Number == 1 {
			key = v
		} else {
			val = v
		}
	}
	return key, val, nil
}

// mapKeyJSON / parseMapKeyJSON convert between normalized keys and
// JSON object key strings.
func mapKeyJSON(k any) string {
	switch x := k.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	}
	return fmt.Sprint(k)
}

func parseMapKeyJSON(f *FieldDescriptor, s string) (any, error) {
	bad := func() (any, error) {
		return nil, jsonErr("field %s: map key %q does not fit key type %d", f.Name, s, f.MapKeyType)
	}
	switch f.MapKeyType {
	case TypeString:
		return s, nil
	case TypeBool:
		if s == "true" {
			return true, nil
		}
		if s == "false" {
			return false, nil
		}
		return bad()
	case TypeInt32, TypeSint32, TypeSfixed32:
		n, err := strconv.ParseInt(s, 10, 32)
		if err != nil {
			return bad()
		}
		return n, nil
	case TypeInt64, TypeSint64, TypeSfixed64:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return bad()
		}
		return n, nil
	case TypeUint32, TypeFixed32:
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return bad()
		}
		return n, nil
	case TypeUint64, TypeFixed64:
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return bad()
		}
		return n, nil
	}
	return bad()
}

// --- Any ---

// AnyName is the google.protobuf.Any descriptor name.
const AnyName = "google.protobuf.Any"

// AnyDescriptor returns the google.protobuf.Any descriptor.
func AnyDescriptor() *MessageDescriptor {
	return &MessageDescriptor{Name: AnyName, Fields: []FieldDescriptor{
		{Name: "type_url", Number: 1, Type: TypeString},
		{Name: "value", Number: 2, Type: TypeBytes},
	}}
}

// AnyRegistry maps Any type URLs to message descriptors.
type AnyRegistry struct {
	byURL  map[string]*MessageDescriptor
	byName map[string]*MessageDescriptor
}

// NewAnyRegistry builds a registry from descriptors, registering
// each under type.googleapis.com/<full name>.
func NewAnyRegistry(descs ...*MessageDescriptor) *AnyRegistry {
	r := &AnyRegistry{byURL: map[string]*MessageDescriptor{}, byName: map[string]*MessageDescriptor{}}
	for _, d := range descs {
		r.Register(d)
	}
	return r
}

// Register adds d under its canonical type URL.
func (r *AnyRegistry) Register(d *MessageDescriptor) {
	if d == nil {
		return
	}
	r.byURL["type.googleapis.com/"+d.Name] = d
	r.byName[d.Name] = d
}

// RegisterURL adds d under an explicit type URL.
func (r *AnyRegistry) RegisterURL(url string, d *MessageDescriptor) {
	if d == nil {
		return
	}
	r.byURL[url] = d
	r.byName[d.Name] = d
}

// Lookup resolves a type URL (exact match, else by the full name
// after the last '/'), falling back to this package's well-known
// types. A nil registry still resolves the well-known types.
func (r *AnyRegistry) Lookup(url string) (*MessageDescriptor, bool) {
	if r != nil {
		if d, ok := r.byURL[url]; ok {
			return d, true
		}
	}
	name := url
	if i := strings.LastIndex(url, "/"); i >= 0 {
		name = url[i+1:]
	}
	if r != nil {
		if d, ok := r.byName[name]; ok {
			return d, true
		}
	}
	if d := builtinDescriptor(name); d != nil {
		return d, true
	}
	return nil, false
}

func builtinDescriptor(name string) *MessageDescriptor {
	switch name {
	case TimestampName:
		return TimestampDescriptor()
	case DurationName:
		return DurationDescriptor()
	case StructName:
		return StructDescriptor()
	case ValueName:
		return ValueDescriptor()
	case ListValueName:
		return ListValueDescriptor()
	case AnyName:
		return AnyDescriptor()
	}
	if d, ok := wrapperDescriptors[name]; ok {
		return d()
	}
	return nil
}

// PackAny packs m into a google.protobuf.Any message with the
// canonical type URL type.googleapis.com/<descriptor name>.
func PackAny(m *Message) (*Message, error) {
	if m == nil || m.Descriptor == nil {
		return nil, jsonErr("PackAny: nil message/descriptor")
	}
	return PackAnyWithURL(m, "type.googleapis.com/"+m.Descriptor.Name)
}

// PackAnyWithURL is PackAny with an explicit type URL.
func PackAnyWithURL(m *Message, url string) (*Message, error) {
	raw, err := EncodeMessage(m)
	if err != nil {
		return nil, err
	}
	anyMsg := NewMessage(AnyDescriptor())
	anyMsg.Values["type_url"] = url
	anyMsg.Values["value"] = raw
	return anyMsg, nil
}

// AnyTypeURL returns an Any message's type_url ("" if unset).
func AnyTypeURL(m *Message) string {
	if m == nil {
		return ""
	}
	s, _ := m.Values["type_url"].(string)
	return s
}

// UnpackAny decodes an Any message's value using the registry to
// resolve its type URL.
func UnpackAny(m *Message, registry *AnyRegistry) (*Message, error) {
	if m == nil || m.Descriptor == nil || m.Descriptor.Name != AnyName {
		return nil, jsonErr("UnpackAny: not a google.protobuf.Any message")
	}
	url := AnyTypeURL(m)
	d, ok := registry.Lookup(url)
	if !ok {
		return nil, jsonErr("Any type %q is not in the registry", url)
	}
	raw, _ := m.Values["value"].([]byte)
	return DecodeMessage(d, raw)
}

// --- wrapper types ---

// Wrapper type descriptor names.
const (
	DoubleValueName = "google.protobuf.DoubleValue"
	FloatValueName  = "google.protobuf.FloatValue"
	Int64ValueName  = "google.protobuf.Int64Value"
	UInt64ValueName = "google.protobuf.UInt64Value"
	Int32ValueName  = "google.protobuf.Int32Value"
	UInt32ValueName = "google.protobuf.UInt32Value"
	BoolValueName   = "google.protobuf.BoolValue"
	StringValueName = "google.protobuf.StringValue"
	BytesValueName  = "google.protobuf.BytesValue"
)

func wrapperDescriptor(name string, t FieldType) func() *MessageDescriptor {
	return func() *MessageDescriptor {
		return &MessageDescriptor{Name: name, Fields: []FieldDescriptor{
			{Name: "value", Number: 1, Type: t},
		}}
	}
}

var wrapperDescriptors = map[string]func() *MessageDescriptor{
	DoubleValueName: wrapperDescriptor(DoubleValueName, TypeDouble),
	FloatValueName:  wrapperDescriptor(FloatValueName, TypeFloat),
	Int64ValueName:  wrapperDescriptor(Int64ValueName, TypeInt64),
	UInt64ValueName: wrapperDescriptor(UInt64ValueName, TypeUint64),
	Int32ValueName:  wrapperDescriptor(Int32ValueName, TypeInt32),
	UInt32ValueName: wrapperDescriptor(UInt32ValueName, TypeUint32),
	BoolValueName:   wrapperDescriptor(BoolValueName, TypeBool),
	StringValueName: wrapperDescriptor(StringValueName, TypeString),
	BytesValueName:  wrapperDescriptor(BytesValueName, TypeBytes),
}

// WrapperDescriptor returns the descriptor for a wrapper type name
// (e.g. StringValueName), or nil if name is not a wrapper type.
func WrapperDescriptor(name string) *MessageDescriptor {
	if fn, ok := wrapperDescriptors[name]; ok {
		return fn()
	}
	return nil
}

func isWrapperName(name string) bool {
	_, ok := wrapperDescriptors[name]
	return ok
}

// WrapValue builds a wrapper message holding v (e.g.
// WrapValue(StringValueName, "x")); presence is explicit, so a
// zero v still encodes as a present (empty) message on the wire
// and as the zero scalar in JSON.
func WrapValue(name string, v any) (*Message, error) {
	d := WrapperDescriptor(name)
	if d == nil {
		return nil, jsonErr("%q is not a wrapper type", name)
	}
	m := NewMessage(d)
	m.Values["value"] = v
	return m, nil
}

// isSpecialJSONName reports whether the type's JSON form is not a
// plain object of its fields (so Any uses the "value" form).
func isSpecialJSONName(name string) bool {
	switch name {
	case TimestampName, DurationName, StructName, ValueName, ListValueName, AnyName:
		return true
	}
	return isWrapperName(name)
}

// --- Any JSON ---

func encodeJSONAny(buf *jsonBuffer, m *Message, opts JSONOptions, depth int) error {
	url := AnyTypeURL(m)
	if url == "" {
		// An empty Any encodes as {} in protojson.
		if raw, _ := m.Values["value"].([]byte); len(raw) == 0 {
			buf.WriteString("{}")
			return nil
		}
		return jsonErr("Any with value but no type_url")
	}
	d, ok := opts.AnyRegistry.Lookup(url)
	if !ok {
		return jsonErr("Any type %q is not in the registry", url)
	}
	raw, _ := m.Values["value"].([]byte)
	inner, err := DecodeMessage(d, raw)
	if err != nil {
		// Struct/Value/ListValue are JSON-only here; their Any
		// payload cannot be wire-decoded in this subset.
		return err
	}
	var innerBuf jsonBuffer
	if err := encodeJSONMessage(&innerBuf, d, inner, opts, depth+1); err != nil {
		return err
	}
	buf.WriteString(`{"@type":`)
	writeJSONString(buf, url)
	if isSpecialJSONName(d.Name) {
		buf.WriteString(`,"value":`)
		buf.Write(innerBuf.Bytes())
		buf.WriteByte('}')
		return nil
	}
	innerJSON := innerBuf.Bytes()
	if len(innerJSON) > 2 { // not "{}": splice fields after @type
		buf.WriteByte(',')
		buf.Write(innerJSON[1 : len(innerJSON)-1])
	}
	buf.WriteByte('}')
	return nil
}

func decodeJSONAny(v any, opts JSONOptions, depth int) (*Message, error) {
	obj, ok := v.(*jsonObject)
	if !ok {
		return nil, jsonErr("Any must be a JSON object")
	}
	rawURL, ok := obj.vals["@type"]
	if !ok {
		if len(obj.keys) == 0 {
			return NewMessage(AnyDescriptor()), nil
		}
		return nil, jsonErr("Any object without @type")
	}
	url, ok := rawURL.(string)
	if !ok || url == "" {
		return nil, jsonErr("Any @type must be a non-empty string")
	}
	d, ok := opts.AnyRegistry.Lookup(url)
	if !ok {
		return nil, jsonErr("Any type %q is not in the registry", url)
	}
	var inner *Message
	var err error
	if isSpecialJSONName(d.Name) {
		for _, k := range obj.keys {
			if k != "@type" && k != "value" {
				return nil, jsonErr("Any of %s: unexpected key %q (want value)", d.Name, k)
			}
		}
		val, present := obj.vals["value"]
		if !present {
			inner = NewMessage(d)
		} else {
			inner, err = decodeJSONMessage(d, val, opts, depth+1)
			if err != nil {
				return nil, err
			}
		}
	} else {
		rest := &jsonObject{vals: map[string]any{}}
		for _, k := range obj.keys {
			if k == "@type" {
				continue
			}
			rest.keys = append(rest.keys, k)
			rest.vals[k] = obj.vals[k]
		}
		inner, err = decodeJSONMessage(d, rest, opts, depth+1)
		if err != nil {
			return nil, err
		}
	}
	// Pack: preserve the exact type URL as given.
	raw, err := EncodeMessage(inner)
	if err != nil {
		return nil, err
	}
	anyMsg := NewMessage(AnyDescriptor())
	anyMsg.Values["type_url"] = url
	anyMsg.Values["value"] = raw
	return anyMsg, nil
}
