package definitions

import "testing"

// messageExceptions documents definitions allowed below the catalog
// minimum of 5 message blocks, with the reason. It is currently empty:
// every definition, including single-purpose ones such as sse and
// wireguard, models at least 5 distinct real messages.
var messageExceptions = map[string]string{}

func TestCatalogParsesAndValidates(t *testing.T) {
	all := All()
	if len(all) < 55 {
		t.Fatalf("catalog has %d definitions, want at least 55", len(all))
	}
	for _, d := range all {
		if issues := d.Validate(); len(issues) != 0 {
			t.Errorf("%s: %v", d.Name, issues)
		}
		if d.Tier == "" || d.Oracle == "" {
			t.Errorf("%s: missing tier/oracle (tier=%q oracle=%q)", d.Name, d.Tier, d.Oracle)
		}
		if d.Security == "" {
			t.Errorf("%s: missing security plane", d.Name)
		}
		if issues := d.ValidateFull(); len(issues) != 0 {
			t.Errorf("%s: ValidateFull: %v", d.Name, issues)
		}
		if d.AST == nil {
			t.Errorf("%s: missing typed AST", d.Name)
			continue
		}
		ast := d.AST
		if len(ast.Maps) == 0 {
			t.Errorf("%s: no map lines", d.Name)
		}
		minMessages := 5
		if reason, ok := messageExceptions[d.Name]; ok {
			if reason == "" {
				t.Errorf("%s: message exception without a documented reason", d.Name)
			}
			minMessages = 1
		}
		if len(ast.Messages) < minMessages {
			t.Errorf("%s: %d message blocks, want at least %d", d.Name, len(ast.Messages), minMessages)
		}
		fields := 0
		seen := map[string]bool{}
		for _, m := range ast.Messages {
			if seen[m.Name] {
				t.Errorf("%s: duplicate message block %q", d.Name, m.Name)
			}
			seen[m.Name] = true
			fields += len(m.Fields)
		}
		if fields < 15 {
			t.Errorf("%s: %d total typed fields, want at least 15", d.Name, fields)
		}
		if len(ast.Session.Transitions) < 3 {
			t.Errorf("%s: %d session transitions, want at least 3", d.Name, len(ast.Session.Transitions))
		}
		states := map[string]bool{"any": true}
		for _, s := range ast.Session.States {
			states[s] = true
		}
		for _, tr := range ast.Session.Transitions {
			if !states[tr.From] || !states[tr.To] {
				t.Errorf("%s: transition %s -- %s --> %s uses undeclared state",
					d.Name, tr.From, tr.Event, tr.To)
			}
		}
		if len(ast.Errors) < 3 {
			t.Errorf("%s: %d error mappings, want at least 3", d.Name, len(ast.Errors))
		}
		if len(ast.Compliance) < 2 {
			t.Errorf("%s: %d compliance entries, want at least 2", d.Name, len(ast.Compliance))
		}
		if len(ast.Knobs) < 1 {
			t.Errorf("%s: %d knobs, want at least 1", d.Name, len(ast.Knobs))
		}
	}
	for name := range messageExceptions {
		if _, ok := Get(name); !ok {
			t.Errorf("message exception for unknown definition %q", name)
		}
	}
	names := Names()
	if len(names) != len(all) {
		t.Fatalf("Names=%d All=%d", len(names), len(all))
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("names not sorted/unique at %q, %q", names[i-1], names[i])
		}
	}
	for _, want := range []string{"http1", "mqtt", "modbus_tcp", "s3", "resp",
		"postgresql", "tls", "ssh", "coap", "agent_tasking"} {
		if _, ok := Get(want); !ok {
			t.Errorf("Get(%q) missing", want)
		}
	}
	if _, ok := Get("no_such_protocol"); ok {
		t.Error("Get unknown succeeded")
	}
}
