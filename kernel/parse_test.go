package kernel

import (
	"strings"
	"testing"
)

const validDef = `bcl { edition 2 strict true }
let default_timeout = 60
protocol acme {
  version "1.0" tier "B" oracle "acme clients"
  bearer "tcp | tls" security "none" framing "lines"
  reliability "delivery=at_most_once" recipe "line_commands"
  compliance { max_line 8192 unknown_fields "reject" }
}
map command { wire "COMMAND" target "rpc.call" args "verb" }
option timeout { type "duration" default default_timeout }
message command {
  field verb { wire "token" }
  field payload { wire "bytes" constraint "[length]" optional true }
}
session main { states ["connected", "closed"] transitions [
  { from "connected" event "COMMAND" to "connected" args "" action "" },
  { from "any" event "QUIT" to "closed" args "" action "" },
] }
errors { entries [{ name "malformed" wire "501 syntax" }] }
`

func TestParseDefinitionRealBCL(t *testing.T) {
	d, err := ParseDefinition(validDef)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "acme" || d.Version != "1.0" || d.Tier != "B" ||
		d.Bearer != "tcp | tls" || d.Framing != "lines" || d.Recipe != "line_commands" {
		t.Fatalf("parsed %+v", d)
	}
	if len(d.AST.Messages) != 1 || len(d.AST.Messages[0].Fields) != 2 ||
		!d.AST.Messages[0].Fields[1].Optional {
		t.Fatalf("messages %+v", d.AST.Messages)
	}
	// let-bound literal default resolves through BCL.
	found := false
	for _, k := range d.AST.Knobs {
		if k.Name == "timeout" && k.Default == "60" && k.Source == "option" {
			found = true
		}
	}
	if !found {
		t.Fatalf("knobs %+v", d.AST.Knobs)
	}
	if issues := d.ValidateFull(); len(issues) != 0 {
		t.Fatalf("ValidateFull: %v", issues)
	}
}

// Regression tests for the holes in the old hand-rolled parser: garbage,
// unbalanced braces, duplicates, and unknown types were silently accepted.
func TestParseDefinitionRejects(t *testing.T) {
	cases := map[string]struct{ text, want string }{
		"garbage in protocol block": {
			strings.Replace(validDef, `framing "lines"`, `framing "lines" this is not valid !!!`, 1),
			"BCL"},
		"garbage top level": {
			validDef + "\nthis is not valid !!!\n", "BCL"},
		"unbalanced brace": {
			strings.TrimSuffix(strings.TrimSpace(validDef), "}"), "BCL"},
		"duplicate message": {
			validDef + "\nmessage command { field x { wire \"u8\" } }\n",
			"duplicate block message.command"},
		"duplicate option": {
			validDef + "\noption timeout { type \"duration\" default 1 }\n",
			"duplicate block option.timeout"},
		"duplicate map": {
			validDef + "\nmap command { wire \"X\" target \"rpc.x\" args \"\" }\n",
			"duplicate block map.command"},
		"duplicate across map/mapping alias": {
			validDef + "\nmapping command { wire \"X\" target \"rpc.x\" args \"\" }\n",
			`duplicate map "command"`},
		"duplicate across errors/error_map alias": {
			validDef + "\nerror_map main { entries [{ name \"other\" wire \"500\" }] }\n",
			`duplicate errors ""`},
		"named errors block": {
			strings.Replace(validDef, `errors { entries`, `errors main { entries`, 1),
			"errors block takes no name"},
		"duplicate field across forms": {
			strings.Replace(validDef, "}\nsession main",
				"  fields [{ name \"verb\" wire \"u8\" }]\n}\nsession main", 1),
			`duplicate field "verb"`},
		"unknown nested field key": {
			strings.Replace(validDef, `field verb { wire "token" }`,
				`field verb { wire "token" bogus 1 }`, 1),
			`unknown field "bogus"`},
		"duplicate field": {
			strings.Replace(validDef, `field payload`, "field verb { wire \"u8\" }\n  field payload", 1),
			"duplicate block field.verb"},
		"unknown wire type": {
			strings.Replace(validDef, `wire "token"`, `wire "frobnicate"`, 1),
			`unknown wire type "frobnicate"`},
		"undeclared state": {
			strings.Replace(validDef, `to "closed"`, `to "nowhere"`, 1),
			`undeclared state "nowhere"`},
		"unknown block type": {
			validDef + "\nwibble thing { x 1 }\n",
			`unknown top-level block type "wibble"`},
		"unknown protocol field": {
			strings.Replace(validDef, `framing "lines"`, `framing "lines" bogus "x"`, 1),
			`unknown field "bogus"`},
		"wrong value type": {
			strings.Replace(validDef, `version "1.0"`, `version 1`, 1),
			`field "version" must be a string`},
		"missing bearer": {
			strings.Replace(validDef, `bearer "tcp | tls" `, ``, 1),
			"missing bearer"},
		"missing map": {
			strings.Replace(validDef,
				`map command { wire "COMMAND" target "rpc.call" args "verb" }`, ``, 1),
			"missing map"},
		"no protocol block": {
			"bcl { edition 2 strict true }\nmap x { wire \"x\" target \"rpc.x\" args \"\" }\n",
			"missing protocol block"},
		"old dialect": {
			"protocol acme {\n  version \"1\"\n  bearer tcp\n  framing lines\n  map ping -> rpc.ping\n}\n",
			""}, // any error: old BCL-ish dialect is not real BCL schema
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseDefinition(tc.text)
			if err == nil {
				t.Fatalf("accepted invalid definition:\n%s", tc.text)
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q missing %q", err, tc.want)
			}
			if issues := CheckDefinition(tc.text); len(issues) == 0 {
				t.Fatal("CheckDefinition reported no issues")
			}
		})
	}
}

// BCL syntax errors carry diagnostic code and line:column position.
func TestParseDefinitionDiagnosticPosition(t *testing.T) {
	_, err := ParseDefinition("bcl { edition 2 strict true }\nprotocol x { version \"1\" garbage !!! }\n")
	if err == nil {
		t.Fatal("garbage accepted")
	}
	if !strings.Contains(err.Error(), "BCL") || !strings.Contains(err.Error(), ":2:") {
		t.Fatalf("error lacks code/position: %v", err)
	}
}

// Natural BCL forms (map, errors, nested field blocks, expression
// defaults) and the legacy alias forms (mapping, error_map main, fields
// list) parse to the same AST.
func TestParseNaturalAndAliasForms(t *testing.T) {
	aliasDef := `bcl { edition 2 strict true }
protocol acme {
  version "1.0" tier "B" oracle "acme clients"
  bearer "tcp | tls" security "none" framing "lines"
  reliability "delivery=at_most_once" recipe "line_commands"
  compliance { max_line 8192 unknown_fields "reject" }
}
mapping command { wire "COMMAND" target "rpc.call" args "verb" }
option timeout { type "duration" default 60 }
message command { fields [
  { name "verb" wire "token" },
  { name "payload" wire "bytes" constraint "[length]" optional true },
] }
session main { states ["connected", "closed"] transitions [
  { from "connected" event "COMMAND" to "connected" args "" action "" },
  { from "any" event "QUIT" to "closed" args "" action "" },
] }
error_map main { entries [{ name "malformed" wire "501 syntax" }] }
`
	natural, err := ParseDefinition(validDef)
	if err != nil {
		t.Fatalf("natural form: %v", err)
	}
	alias, err := ParseDefinition(aliasDef)
	if err != nil {
		t.Fatalf("alias form: %v", err)
	}
	if len(natural.Maps) != 1 || natural.Maps[0] != alias.Maps[0] ||
		len(natural.Errors) != 1 || natural.Errors[0] != alias.Errors[0] ||
		len(natural.Messages) != 1 || natural.Messages[0] != alias.Messages[0] {
		t.Fatalf("natural %+v/%+v/%+v vs alias %+v/%+v/%+v",
			natural.Maps, natural.Errors, natural.Messages,
			alias.Maps, alias.Errors, alias.Messages)
	}
	f := natural.AST.Messages[0].Fields
	if len(f) != 2 || f[0].Name != "verb" || f[0].Type != "token" ||
		f[1].Name != "payload" || !f[1].Optional || f[1].Constraint != "[length]" {
		t.Fatalf("nested fields %+v", f)
	}
	if len(natural.AST.Errors) != 1 || natural.AST.Errors[0].Wire != "501 syntax" {
		t.Fatalf("errors %+v", natural.AST.Errors)
	}

	// Both field forms in one message merge (list first, then nested).
	mixed := strings.Replace(validDef, "}\nsession main",
		"  fields [{ name \"extra\" wire \"u8\" }]\n}\nsession main", 1)
	d, err := ParseDefinition(mixed)
	if err != nil {
		t.Fatalf("mixed field forms: %v", err)
	}
	if got := d.AST.Messages[0].Fields; len(got) != 3 || got[0].Name != "extra" ||
		got[1].Name != "verb" || got[2].Name != "payload" {
		t.Fatalf("mixed fields %+v", got)
	}
}

// Expression option defaults evaluate in BCL and arrive as scalars.
func TestParseExpressionDefaults(t *testing.T) {
	for _, expr := range []string{"= 30 * 2", "(30 * 2)"} {
		text := strings.Replace(validDef, "default default_timeout",
			"default "+expr, 1)
		d, err := ParseDefinition(text)
		if err != nil {
			t.Fatalf("default %s: %v", expr, err)
		}
		found := false
		for _, k := range d.AST.Knobs {
			if k.Name == "timeout" && k.Default == "60" {
				found = true
			}
		}
		if !found {
			t.Fatalf("default %s: knobs %+v, want timeout=60", expr, d.AST.Knobs)
		}
	}
}

// Every recipe renders the natural form (no alias spellings).
func TestRecipesRenderNaturalForm(t *testing.T) {
	for _, r := range Recipes() {
		text, err := r.Render("acme_proto")
		if err != nil {
			t.Fatalf("%s render: %v", r.Name, err)
		}
		for _, want := range []string{"\nmap ", "\nerrors {", "\n  field "} {
			if !strings.Contains(text, want) {
				t.Errorf("%s render missing %q:\n%s", r.Name, want, text)
			}
		}
		for _, banned := range []string{"\nmapping ", "error_map", "fields ["} {
			if strings.Contains(text, banned) {
				t.Errorf("%s render still uses alias %q:\n%s", r.Name, banned, text)
			}
		}
	}
}
