// Package definitions embeds the Sutra protocol catalog: one real BCL
// definition per protocol (github.com/oarkflow/bcl, edition 2, strict),
// parsed into kernel.Definition values with a typed AST (messages with
// typed fields, session transitions, error mappings, reliability,
// compliance limits, knobs). Each file names its tier and the oracle
// that a real implementation must interop with. Schema per file:
//
//	bcl { edition 2 strict true }
//	protocol <name> { version tier oracle bearer security framing
//	                  reliability compliance { ... } }
//	map <id> { wire target args }
//	option <id> { type default }
//	message <id> { field <name> { wire constraint optional repeated } ... }
//	session main { states [...] transitions [{ from event to args action }] }
//	errors { entries [{ name wire }] }
package definitions

import (
	"embed"
	"fmt"
	"sort"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

//go:embed *.bcl
var files embed.FS

var (
	once  sync.Once
	all   []*kernel.Definition
	byKey map[string]*kernel.Definition
)

func load() {
	once.Do(func() {
		entries, err := files.ReadDir(".")
		if err != nil {
			panic(fmt.Sprintf("definitions: %v", err))
		}
		byKey = make(map[string]*kernel.Definition)
		for _, e := range entries {
			raw, err := files.ReadFile(e.Name())
			if err != nil {
				panic(fmt.Sprintf("definitions: %v", err))
			}
			d, err := kernel.ParseDefinition(string(raw))
			if err != nil {
				panic(fmt.Sprintf("definitions: %s: %v", e.Name(), err))
			}
			all = append(all, d)
			byKey[d.Name] = d
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	})
}

// All returns every catalog definition, sorted by name.
func All() []*kernel.Definition {
	load()
	return append([]*kernel.Definition(nil), all...)
}

// Get returns one definition by protocol name.
func Get(name string) (*kernel.Definition, bool) {
	load()
	d, ok := byKey[name]
	return d, ok
}

// Names returns all protocol names in the catalog, sorted.
func Names() []string {
	load()
	out := make([]string, len(all))
	for i, d := range all {
		out[i] = d.Name
	}
	return out
}
