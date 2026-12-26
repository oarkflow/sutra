package definitions

import (
	"strings"
	"testing"

	"github.com/oarkflow/bcl"
)

// TestDefinitionsAreRealBCL proves every catalog definition is real BCL
// in natural form: each file compiles with github.com/oarkflow/bcl in
// strict mode with zero diagnostics, and the information content of the
// pre-v0.5.0 BCL-style sketches is preserved exactly (counts recorded
// before the conversion: 396 messages, 1248 fields, 446 transitions,
// 448 errors, 200 compliance entries, 128 options, 108 maps across
// 64 files). Natural form means `map <id>` blocks (not `mapping`), a
// single `errors` block (not `error_map main`), and nested
// `field <name> { wire ... }` blocks inside each message (not a
// `fields [{ name ... }]` list); legacy block types fail the default
// case below.
func TestDefinitionsAreRealBCL(t *testing.T) {
	entries, err := files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 64 {
		t.Fatalf("catalog has %d definition files, want 64", len(entries))
	}
	var messages, fields, transitions, errs, compliance, options, maps int
	for _, e := range entries {
		raw, err := files.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(raw), "bcl { edition 2 strict true }") {
			t.Errorf("%s: missing strict BCL edition header", e.Name())
		}
		n, err := bcl.CompileBytes(raw, &bcl.Options{Strict: true})
		if err != nil {
			t.Errorf("%s: bcl strict compile: %v", e.Name(), err)
			continue
		}
		if len(n.Diagnostics) != 0 {
			t.Errorf("%s: bcl diagnostics: %v", e.Name(), n.Diagnostics)
		}
		var protocols, sessions, errorsBlocks int
		var fMessages, fFields, fTransitions, fErrors, fCompliance, fOptions, fMaps int
		for _, b := range n.Blocks {
			body, _ := b["body"].(map[string]any)
			switch b["type"] {
			case "protocol":
				protocols++
				for _, k := range []string{"version", "tier", "oracle", "bearer", "security", "framing", "reliability"} {
					if s, _ := body[k].(string); s == "" {
						t.Errorf("%s: protocol missing %s", e.Name(), k)
					}
				}
				if c, ok := body["compliance"].(map[string]any); ok {
					fCompliance += len(c)
				}
			case "map":
				fMaps++
				if s, _ := b["id"].(string); s == "" {
					t.Errorf("%s: map block missing id", e.Name())
				}
				if s, _ := body["wire"].(string); s == "" {
					t.Errorf("%s: map %v missing wire", e.Name(), b["id"])
				}
				if s, _ := body["target"].(string); s == "" {
					t.Errorf("%s: map %v missing target", e.Name(), b["id"])
				}
			case "option":
				fOptions++
				if _, ok := body["default"]; !ok {
					t.Errorf("%s: option %v missing default", e.Name(), b["id"])
				}
			case "message":
				fMessages++
				if _, legacy := body["fields"]; legacy {
					t.Errorf("%s: message %v uses legacy fields list, want nested field blocks", e.Name(), b["id"])
				}
				fl, _ := body["field"].([]any)
				if len(fl) == 0 {
					t.Errorf("%s: message %v has no field blocks", e.Name(), b["id"])
				}
				fFields += len(fl)
				for _, f := range fl {
					fm, _ := f.(map[string]any)
					if fm["type"] != "field" {
						t.Errorf("%s: message %v nested block type %v, want field", e.Name(), b["id"], fm["type"])
					}
					if s, _ := fm["id"].(string); s == "" {
						t.Errorf("%s: message %v field missing name (block id)", e.Name(), b["id"])
					}
					fb, _ := fm["body"].(map[string]any)
					if s, _ := fb["wire"].(string); s == "" {
						t.Errorf("%s: message %v field %v missing wire type", e.Name(), b["id"], fm["id"])
					}
				}
			case "session":
				sessions++
				if tr, ok := body["transitions"].([]any); ok {
					fTransitions += len(tr)
				}
				if st, ok := body["states"].([]any); !ok || len(st) == 0 {
					t.Errorf("%s: session missing states", e.Name())
				}
			case "errors":
				errorsBlocks++
				if _, hasID := b["id"]; hasID {
					t.Errorf("%s: errors block has id %v, want bare errors block", e.Name(), b["id"])
				}
				if en, ok := body["entries"].([]any); ok {
					fErrors += len(en)
					for _, en2 := range en {
						em, _ := en2.(map[string]any)
						if s, _ := em["name"].(string); s == "" {
							t.Errorf("%s: error entry missing name", e.Name())
						}
						if s, _ := em["wire"].(string); s == "" {
							t.Errorf("%s: error entry %v missing wire", e.Name(), em["name"])
						}
					}
				}
			default:
				t.Errorf("%s: unexpected block type %v", e.Name(), b["type"])
			}
		}
		if protocols != 1 || sessions != 1 || errorsBlocks != 1 {
			t.Errorf("%s: protocol/session/errors blocks = %d/%d/%d, want 1/1/1",
				e.Name(), protocols, sessions, errorsBlocks)
		}
		// ValidateFull-equivalent per-definition minimums.
		if fMessages < 5 || fFields < 15 || fTransitions < 3 || fErrors < 3 ||
			fCompliance < 2 || fOptions < 1 || fMaps < 1 {
			t.Errorf("%s: below catalog minimums: messages=%d fields=%d transitions=%d errors=%d compliance=%d options=%d maps=%d",
				e.Name(), fMessages, fFields, fTransitions, fErrors, fCompliance, fOptions, fMaps)
		}
		messages += fMessages
		fields += fFields
		transitions += fTransitions
		errs += fErrors
		compliance += fCompliance
		options += fOptions
		maps += fMaps
	}
	// Exact preservation of the pre-conversion catalog.
	want := map[string]int{
		"messages": 396, "fields": 1248, "transitions": 446, "errors": 448,
		"compliance": 200, "options": 128, "maps": 108,
	}
	got := map[string]int{
		"messages": messages, "fields": fields, "transitions": transitions,
		"errors": errs, "compliance": compliance, "options": options, "maps": maps,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("total %s = %d, want %d (pre-conversion count)", k, got[k], w)
		}
	}
}
