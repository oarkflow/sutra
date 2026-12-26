package kernel

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/oarkflow/bcl"
)

// Definition schema (real BCL, edition 2, strict):
//
//	bcl { edition 2 strict true }
//	protocol amqp {
//	  version "0-9-1" tier "B" oracle "RabbitMQ clients"
//	  bearer "tcp | tls" security "sasl" framing "frames channel_multiplexed"
//	  reliability "delivery=at_least_once" recipe "stream_session"
//	  compliance { max_frame 131072 unknown_fields "reject" }
//	}
//	map basic_publish { wire "basic.publish" target "queue.publish" args "" }
//	option timeout { type "duration" default = 30 * 2 }
//	message frame {
//	  field type { wire "u8" }
//	  field payload { wire "bytes" constraint "[size]" optional true repeated false }
//	}
//	session main { states ["initial", "active"] transitions [
//	  { from "initial" event "OPEN" to "active" args "" action "" },
//	] }
//	errors { entries [{ name "not_found" wire "404" }] }
//
// Legacy alias forms still parse and share the same namespace (a map and
// a mapping with the same name are duplicates, as are errors and
// error_map main): `mapping` for `map`, `error_map main` for `errors`,
// and a message `fields [{ name "type" wire "u8" }]` list instead of
// nested field blocks (both field forms may appear in one message;
// duplicate field names across forms are an error).
//
// Definitions are parsed and compiled by github.com/oarkflow/bcl
// (CompileBytes, Strict); Sutra then semantically validates the compiled
// blocks. Syntax errors carry BCL diagnostic codes and line:column
// positions. Garbage, unbalanced braces, unknown block types, duplicate
// names, unknown field wire types, undeclared session states, missing
// required planes, and wrong value types are all errors — nothing is
// silently ignored.
//
// Option defaults are plain literals, a top-level `let name = <literal>`
// referenced by name, or an expression BCL evaluates before we see it:
// `default = 30 * 2` and `default (30 * 2)` both arrive as the scalar 60.
// (A bare `default base + 1` is a BCL syntax error, not a Sutra one.)

// ParseError aggregates semantic validation issues in a definition that
// compiled as BCL but violates the Sutra definition schema.
type ParseError struct {
	Issues []string
}

func (e *ParseError) Error() string {
	return "sutra: invalid definition: " + strings.Join(e.Issues, "; ")
}

// wireTypes is the allowlist of message field wire types: every type used
// by the catalog definitions plus documented extensions (enum, uri,
// stream, decimal, uuid, timestamp, digits, bits(n), */rest forms).
var wireTypes = map[string]bool{
	"u8": true, "i8": true, "u16": true, "i16": true, "u32": true, "i32": true,
	"u64": true, "i64": true,
	"u16be": true, "u16le": true, "i16be": true, "i16le": true,
	"u24be": true, "u24le": true, "u31be": true,
	"u32be": true, "u32le": true, "i32be": true, "i32le": true,
	"u64be": true, "u64le": true, "i64be": true, "i64le": true,
	"f32": true, "f64": true, "bool": true,
	"bytes": true, "string": true, "token": true, "varint": true,
	"enum": true, "uri": true, "stream": true, "decimal": true,
	"uuid": true, "timestamp": true, "digits": true, "bits": true,
	"bytes/rest": true, "string/rest": true, "token/rest": true,
}

var bitsRe = regexp.MustCompile(`^bits\(\d+\)$`)

// KnownWireType reports whether wire is an allowed field wire type.
// Exported so definition tooling can validate against the same allowlist.
func KnownWireType(wire string) bool {
	return wireTypes[wire] || bitsRe.MatchString(wire)
}

var blockTypes = map[string]bool{
	"protocol": true, "codec": true, "map": true, "mapping": true,
	"option": true, "message": true, "session": true,
	"errors": true, "error_map": true,
}

// ParseDefinition compiles definition text with github.com/oarkflow/bcl
// (strict) and builds the Definition + typed AST, semantically validating
// the schema. Any syntax or schema violation is an error.
func ParseDefinition(text string) (*Definition, error) {
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("sutra: empty definition")
	}
	n, err := bcl.CompileBytes([]byte(text), &bcl.Options{Strict: true})
	if err != nil {
		return nil, fmt.Errorf("sutra: %w", err)
	}
	return definitionFromNormalized(text, n)
}

// ParseAST compiles definition text and returns only the typed AST.
func ParseAST(text string) (*AST, error) {
	d, err := ParseDefinition(text)
	if err != nil {
		return nil, err
	}
	return d.AST, nil
}

type validator struct{ issues []string }

func (v *validator) addf(format string, args ...any) {
	v.issues = append(v.issues, fmt.Sprintf(format, args...))
}

// strField extracts an optional string field; wrong type is an issue.
func (v *validator) strField(ctx string, body map[string]any, key string) (string, bool) {
	raw, ok := body[key]
	if !ok {
		return "", false
	}
	s, ok := raw.(string)
	if !ok {
		v.addf("%s: field %q must be a string, got %T", ctx, key, raw)
		return "", false
	}
	return s, true
}

func (v *validator) unknownKeys(ctx string, body map[string]any, allowed ...string) {
	ok := map[string]bool{}
	for _, k := range allowed {
		ok[k] = true
	}
	var extra []string
	for k := range body {
		if !ok[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		if k == "$expr" {
			v.addf("%s: unevaluated expression; write expressions with = or parentheses so BCL evaluates them (e.g. default = 30 * 2), or use a plain literal / let reference", ctx)
			continue
		}
		v.addf("%s: unknown field %q", ctx, k)
	}
}

// scalarString renders a scalar BCL value canonically; ok=false for
// maps/lists (and any unevaluated-expression collapse).
func scalarString(raw any) (string, bool) {
	switch t := raw.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case int:
		return strconv.Itoa(t), true
	case int64:
		return strconv.FormatInt(t, 10), true
	case uint64:
		return strconv.FormatUint(t, 10), true
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64), true
	case float32:
		return strconv.FormatFloat(float64(t), 'g', -1, 32), true
	}
	return "", false
}

func definitionFromNormalized(text string, n *bcl.Normalized) (*Definition, error) {
	v := &validator{}
	d := &Definition{Raw: text}
	ast := &AST{Compliance: map[string]string{}}
	d.AST = ast

	seen := map[string]map[string]bool{} // block type -> ids
	dup := func(typ, id string) {
		if seen[typ] == nil {
			seen[typ] = map[string]bool{}
		}
		if seen[typ][id] {
			v.addf("duplicate %s %q", typ, id)
		}
		seen[typ][id] = true
	}
	protocols := 0
	var complianceKnobs []KnobDef

	for _, blk := range n.Blocks {
		typ, _ := blk["type"].(string)
		id, _ := blk["id"].(string)
		body, _ := blk["body"].(map[string]any)
		if body == nil {
			body = map[string]any{}
		}
		if !blockTypes[typ] {
			v.addf("unknown top-level block type %q (%s)", typ, id)
			continue
		}
		if typ == "errors" && id != "" {
			v.addf("errors block takes no name (got %q); use error_map %s for the named form", id, id)
			continue
		}
		if id == "" && typ != "errors" && typ != "error_map" {
			v.addf("%s block missing a name", typ)
			continue
		}
		// Alias forms share one duplicate namespace: map/mapping by name,
		// errors and error_map main (or unnamed error_map) as one block.
		canonTyp, canonID := typ, id
		switch typ {
		case "mapping":
			canonTyp = "map"
		case "error_map":
			if id == "main" || id == "" {
				canonTyp, canonID = "errors", ""
			}
		}
		dup(canonTyp, canonID)
		ctx := typ
		if id != "" {
			ctx = fmt.Sprintf("%s %s", typ, id)
		}

		switch typ {
		case "protocol", "codec":
			protocols++
			if protocols > 1 {
				v.addf("multiple protocol blocks (%s)", id)
				continue
			}
			d.Name = id
			v.unknownKeys(ctx, body, "version", "tier", "oracle", "bearer",
				"security", "framing", "reliability", "recipe", "compliance")
			d.Version, _ = v.strField(ctx, body, "version")
			d.Tier, _ = v.strField(ctx, body, "tier")
			d.Oracle, _ = v.strField(ctx, body, "oracle")
			d.Bearer, _ = v.strField(ctx, body, "bearer")
			d.Security, _ = v.strField(ctx, body, "security")
			d.Framing, _ = v.strField(ctx, body, "framing")
			d.Reliability, _ = v.strField(ctx, body, "reliability")
			d.Recipe, _ = v.strField(ctx, body, "recipe")
			ast.Recipe = d.Recipe
			if raw, ok := body["compliance"]; ok {
				comp, ok := raw.(map[string]any)
				if !ok {
					v.addf("%s: compliance must be a block, got %T", ctx, raw)
					break
				}
				keys := make([]string, 0, len(comp))
				for k := range comp {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				var parts []string
				for _, k := range keys {
					s, ok := scalarString(comp[k])
					if !ok {
						v.addf("%s: compliance %q must be a scalar literal, got %T", ctx, k, comp[k])
						continue
					}
					ast.Compliance[k] = s
					parts = append(parts, k+"="+s)
					complianceKnobs = append(complianceKnobs,
						KnobDef{Name: k, Default: s, Source: "compliance"})
				}
				d.Compliance = strings.Join(parts, ", ")
			}
		case "map", "mapping":
			v.unknownKeys(ctx, body, "wire", "target", "args")
			wire, _ := v.strField(ctx, body, "wire")
			target, _ := v.strField(ctx, body, "target")
			args, _ := v.strField(ctx, body, "args")
			if wire == "" {
				v.addf("%s: missing wire", ctx)
			}
			if target == "" {
				v.addf("%s: missing target", ctx)
			}
			ast.Maps = append(ast.Maps, MapDef{Wire: wire, Target: target, Args: args})
			line := wire + " -> " + target
			if args != "" {
				line += "(" + args + ")"
			}
			d.Maps = append(d.Maps, line)
		case "option":
			v.unknownKeys(ctx, body, "type", "default")
			typName, _ := v.strField(ctx, body, "type")
			raw, ok := body["default"]
			if !ok {
				v.addf("%s: missing default", ctx)
				break
			}
			def, ok := scalarString(raw)
			if !ok {
				v.addf("%s: default must be a scalar (literal, let reference, or evaluated expression such as default = 30 * 2), got %T", ctx, raw)
				break
			}
			ast.Knobs = append(ast.Knobs, KnobDef{
				Name: id, Type: typName, Default: def, Source: "option"})
		case "message":
			v.unknownKeys(ctx, body, "fields", "field")
			md := MessageDef{Name: id}
			fieldSeen := map[string]bool{}
			// addField validates one field from either form: the legacy
			// fields list (name inside the object) or a nested
			// `field <name> { ... }` block (name is the block id).
			addField := func(fctx, name string, fm map[string]any, nested bool) {
				if nested {
					v.unknownKeys(fctx, fm, "wire", "constraint", "optional", "repeated")
				} else {
					v.unknownKeys(fctx, fm, "name", "wire", "constraint", "optional", "repeated")
					name, _ = v.strField(fctx, fm, "name")
				}
				fd := FieldDef{Name: name}
				fd.Type, _ = v.strField(fctx, fm, "wire")
				fd.Constraint, _ = v.strField(fctx, fm, "constraint")
				if fd.Name == "" {
					v.addf("%s: missing name", fctx)
				} else if fieldSeen[fd.Name] {
					v.addf("%s: duplicate field %q", ctx, fd.Name)
				}
				fieldSeen[fd.Name] = true
				if fd.Type == "" {
					v.addf("%s (%s): missing wire type", fctx, fd.Name)
				} else if !KnownWireType(fd.Type) {
					v.addf("%s (%s): unknown wire type %q", fctx, fd.Name, fd.Type)
				}
				for _, key := range []string{"optional", "repeated"} {
					if raw, ok := fm[key]; ok {
						b, ok := raw.(bool)
						if !ok {
							v.addf("%s (%s): %s must be a boolean, got %T", fctx, fd.Name, key, raw)
							continue
						}
						if key == "optional" {
							fd.Optional = b
						} else {
							fd.Repeated = b
						}
					}
				}
				md.Fields = append(md.Fields, fd)
			}
			// Legacy fields list first, then nested field blocks; the
			// compiled body is a map, so interleaving order between the
			// two forms is not preserved (use one form per message).
			if raw, present := body["fields"]; present {
				rawFields, ok := raw.([]any)
				if !ok {
					v.addf("%s: fields must be a list, got %T", ctx, raw)
				}
				for i, rf := range rawFields {
					fctx := fmt.Sprintf("%s field %d", ctx, i)
					fm, ok := rf.(map[string]any)
					if !ok {
						v.addf("%s: must be an object, got %T", fctx, rf)
						continue
					}
					addField(fctx, "", fm, false)
				}
			}
			if raw, present := body["field"]; present {
				// Nested blocks compile to a list of {type, id, body};
				// accept a lone block map too, defensively.
				var blocks []any
				switch t := raw.(type) {
				case []any:
					blocks = t
				case map[string]any:
					blocks = []any{t}
				default:
					v.addf("%s: field blocks must be a list, got %T", ctx, raw)
				}
				for i, rb := range blocks {
					fctx := fmt.Sprintf("%s field %d", ctx, i)
					bm, ok := rb.(map[string]any)
					if !ok {
						v.addf("%s: must be a field block, got %T", fctx, rb)
						continue
					}
					v.unknownKeys(fctx, bm, "type", "id", "body")
					if bt, _ := bm["type"].(string); bt != "field" {
						v.addf("%s: nested block type %q, want \"field\"", fctx, bt)
						continue
					}
					name, _ := bm["id"].(string)
					if name != "" {
						fctx = fmt.Sprintf("%s field %s", ctx, name)
					}
					fm, _ := bm["body"].(map[string]any)
					if fm == nil {
						fm = map[string]any{}
					}
					addField(fctx, name, fm, true)
				}
			}
			if len(md.Fields) == 0 {
				v.addf("%s: must declare fields (nested field blocks or a fields list)", ctx)
				break
			}
			var parts []string
			for _, f := range md.Fields {
				p := f.Name + ": " + f.Type
				if f.Constraint != "" {
					p += " " + f.Constraint
				}
				if f.Optional {
					p = f.Name + ": optional(" + f.Type + ")"
				}
				if f.Repeated {
					p = f.Name + ": repeated(" + f.Type + ")"
				}
				parts = append(parts, p)
			}
			md.Raw = id + " { " + strings.Join(parts, ", ") + " }"
			ast.Messages = append(ast.Messages, md)
			d.Messages = append(d.Messages, md.Raw)
		case "session":
			v.unknownKeys(ctx, body, "states", "transitions")
			rawStates, ok := body["states"].([]any)
			if !ok || len(rawStates) == 0 {
				v.addf("%s: states must be a non-empty list", ctx)
				break
			}
			declared := map[string]bool{}
			for _, rs := range rawStates {
				s, ok := rs.(string)
				if !ok || s == "" {
					v.addf("%s: state must be a non-empty string, got %v", ctx, rs)
					continue
				}
				if declared[s] {
					v.addf("%s: duplicate state %q", ctx, s)
				}
				declared[s] = true
				ast.Session.States = append(ast.Session.States, s)
			}
			d.Sessions = append(d.Sessions, "states ["+strings.Join(ast.Session.States, ", ")+"]")
			rawTr, ok := body["transitions"].([]any)
			if !ok || len(rawTr) == 0 {
				v.addf("%s: transitions must be a non-empty list", ctx)
				break
			}
			for i, rt := range rawTr {
				tctx := fmt.Sprintf("%s transition %d", ctx, i)
				tm, ok := rt.(map[string]any)
				if !ok {
					v.addf("%s: must be an object, got %T", tctx, rt)
					continue
				}
				v.unknownKeys(tctx, tm, "from", "event", "to", "args", "action")
				tr := Transition{}
				tr.From, _ = v.strField(tctx, tm, "from")
				tr.Event, _ = v.strField(tctx, tm, "event")
				tr.To, _ = v.strField(tctx, tm, "to")
				tr.Args, _ = v.strField(tctx, tm, "args")
				tr.Action, _ = v.strField(tctx, tm, "action")
				if tr.From == "" || tr.Event == "" || tr.To == "" {
					v.addf("%s: from, event and to are required", tctx)
				}
				if tr.From != "" && tr.From != "any" && !declared[tr.From] {
					v.addf("%s: undeclared state %q in from", tctx, tr.From)
				}
				if tr.To != "" && !declared[tr.To] {
					v.addf("%s: undeclared state %q in to", tctx, tr.To)
				}
				ast.Session.Transitions = append(ast.Session.Transitions, tr)
				line := tr.From + " -- " + tr.Event
				if tr.Args != "" {
					line += "(" + tr.Args + ")"
				}
				line += " --> " + tr.To
				if tr.Action != "" {
					line += " { " + tr.Action + " }"
				}
				d.Sessions = append(d.Sessions, line)
			}
		case "errors", "error_map":
			v.unknownKeys(ctx, body, "entries")
			rawEntries, ok := body["entries"].([]any)
			if !ok || len(rawEntries) == 0 {
				v.addf("%s: entries must be a non-empty list", ctx)
				break
			}
			for i, re := range rawEntries {
				ectx := fmt.Sprintf("%s entry %d", ctx, i)
				em, ok := re.(map[string]any)
				if !ok {
					v.addf("%s: must be an object, got %T", ectx, re)
					continue
				}
				v.unknownKeys(ectx, em, "name", "wire")
				name, _ := v.strField(ectx, em, "name")
				wire, _ := v.strField(ectx, em, "wire")
				if name == "" || wire == "" {
					v.addf("%s: name and wire are required", ectx)
				}
				for _, prev := range ast.Errors {
					if prev.Name == name && name != "" {
						v.addf("duplicate error %q", name)
					}
				}
				ast.Errors = append(ast.Errors, ErrorDef{Name: name, Wire: wire})
				d.Errors = append(d.Errors, name+": "+wire)
			}
		}
	}

	// Required planes.
	if protocols == 0 {
		v.addf("missing protocol block")
	} else {
		if d.Version == "" {
			v.addf("protocol %s: missing version", d.Name)
		}
		if d.Bearer == "" {
			v.addf("protocol %s: missing bearer", d.Name)
		}
		if d.Framing == "" {
			v.addf("protocol %s: missing framing", d.Name)
		}
	}
	if len(ast.Maps) == 0 {
		v.addf("missing map blocks (semantics plane)")
	}
	ast.Knobs = append(ast.Knobs, complianceKnobs...)

	if len(v.issues) > 0 {
		return nil, &ParseError{Issues: v.issues}
	}
	return d, nil
}

// ValidateFull is Validate plus the typed-grammar planes: at least one
// message block with typed fields, session transitions, an errors block,
// and compliance limits. Catalog definitions must pass ValidateFull.
func (d *Definition) ValidateFull() []string {
	issues := d.Validate()
	if d == nil {
		return issues
	}
	if d.AST == nil {
		return append(issues, "missing typed AST")
	}
	if len(d.AST.Messages) == 0 {
		issues = append(issues, "missing message blocks")
	}
	for _, m := range d.AST.Messages {
		if len(m.Fields) == 0 {
			issues = append(issues, fmt.Sprintf("message %q has no typed fields", m.Name))
		}
	}
	if len(d.AST.Session.Transitions) == 0 {
		issues = append(issues, "missing session transitions")
	}
	if len(d.AST.Errors) == 0 {
		issues = append(issues, "missing errors block")
	}
	if len(d.AST.Compliance) == 0 {
		issues = append(issues, "missing compliance limits")
	}
	return issues
}

// Validate returns missing-plane issues for a Definition (including
// hand-built ones that never went through ParseDefinition).
func (d *Definition) Validate() []string {
	var issues []string
	if d == nil {
		return []string{"definition is nil"}
	}
	if d.Name == "" {
		issues = append(issues, "missing protocol name")
	}
	if d.Version == "" {
		issues = append(issues, "missing version")
	}
	if d.Bearer == "" {
		issues = append(issues, "missing bearer")
	}
	if d.Framing == "" {
		issues = append(issues, "missing framing plane")
	}
	if len(d.Maps) == 0 {
		issues = append(issues, "missing semantics: no map blocks")
	}
	for _, mp := range d.Maps {
		if !strings.Contains(mp, "->") {
			issues = append(issues, fmt.Sprintf("map line %q has no -> target", mp))
		}
	}
	return issues
}

// CheckDefinition parses and validates definition text, returning every
// issue found. BCL syntax errors are returned with their diagnostic code
// and line:column position; semantic issues are listed individually.
func CheckDefinition(text string) []string {
	d, err := ParseDefinition(text)
	if err != nil {
		if pe, ok := err.(*ParseError); ok {
			return pe.Issues
		}
		return []string{err.Error()}
	}
	return d.Validate()
}
