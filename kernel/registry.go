package kernel

import (
	"sort"
	"sync"
)

// Registry holds protocol definitions by name. Safe for concurrent use.
type Registry struct {
	mu   sync.RWMutex
	defs map[string]*Definition
}

func NewRegistry() *Registry {
	return &Registry{defs: make(map[string]*Definition)}
}

// Register adds or replaces a definition. Nil definitions and definitions
// without a name are ignored.
func (r *Registry) Register(d *Definition) {
	if d == nil || d.Name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.defs[d.Name] = d
}

func (r *Registry) Get(name string) (*Definition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.defs[name]
	return d, ok
}

// List returns all definitions sorted by name.
func (r *Registry) List() []*Definition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Definition, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
