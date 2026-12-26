package ldap

// In-memory directory backing Modify/Add/Delete/Search, plus server
// Options (StartTLS, SASL PLAIN users). Honest limits: no schema or
// objectClass enforcement, no ACLs (any bound or anonymous client may
// write when a Directory is configured — gate with RequireTLS and/or
// Users), DN normalization is case/space folding only (no RFC 4514
// escaping canonicalization beyond unescaped-comma splitting), attribute
// values are strings. Referrals/controls/paged results/persistent
// search live in ldap_ext.go.

import (
	"crypto/tls"
	"net"
	"sort"
	"strings"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// Options configures ServeWithOptions. The zero value matches Serve.
type Options struct {
	// Directory, if set, is authoritative for Search/Add/Modify/Delete
	// (the kernel handler is not consulted for those operations).
	Directory *Directory
	// TLSConfig enables the StartTLS extended operation.
	TLSConfig *tls.Config
	// RequireTLS rejects operations other than StartTLS/Unbind before
	// TLS is up, with strongAuthRequired (8).
	RequireTLS bool
	// Users, if set, is checked for simple bind (key = bind DN) and
	// SASL PLAIN (key = authcid). The kernel handler, if also set, must
	// additionally accept the bind.
	Users map[string]string
	// Referrals declares naming contexts not held locally; searches
	// into them get SearchResultReference responses (ldap_ext.go).
	Referrals []ReferralRule
}

// ServeWithOptions is Serve with directory/TLS/auth options.
func ServeWithOptions(addr string, h kernel.Handler, opts *Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, opts)
		}
	}()
	return ln, nil
}

// Entry is one directory entry.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

func (e *Entry) clone() Entry {
	attrs := make(map[string][]string, len(e.Attrs))
	for k, v := range e.Attrs {
		attrs[k] = append([]string(nil), v...)
	}
	return Entry{DN: e.DN, Attrs: attrs}
}

// attrKey finds the stored key for name case-insensitively.
func (e *Entry) attrKey(name string) (string, bool) {
	for k := range e.Attrs {
		if strings.EqualFold(k, name) {
			return k, true
		}
	}
	return "", false
}

func (e *Entry) values(name string) []string {
	if k, ok := e.attrKey(name); ok {
		return e.Attrs[k]
	}
	return nil
}

// Directory is a goroutine-safe in-memory LDAP directory.
type Directory struct {
	mu      sync.RWMutex
	entries map[string]*Entry // normalized DN -> entry

	// Change watchers + paging snapshots (ldap_ext.go). Guarded by mu.
	watchers    map[uint64]chan ChangeEvent
	nextWatcher uint64
	changeSeq   int64
	pagers      map[string]*pagedSnapshot
}

// NewDirectory creates a directory seeded with entries.
func NewDirectory(seed ...Entry) *Directory {
	d := &Directory{entries: map[string]*Entry{}}
	for _, e := range seed {
		cp := e.clone()
		d.entries[normalizeDN(e.DN)] = &cp
	}
	return d
}

// normalizeDN folds case and spaces around ',' and '=' for comparison.
func normalizeDN(dn string) string {
	parts := splitDN(dn)
	for i, p := range parts {
		if k, v, ok := strings.Cut(p, "="); ok {
			parts[i] = strings.ToLower(strings.TrimSpace(k)) + "=" +
				strings.ToLower(strings.TrimSpace(v))
		} else {
			parts[i] = strings.ToLower(strings.TrimSpace(p))
		}
	}
	return strings.Join(parts, ",")
}

// splitDN splits on unescaped commas.
func splitDN(dn string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			parts = append(parts, dn[start:i])
			start = i + 1
		}
	}
	return append(parts, dn[start:])
}

// parentDN returns the normalized parent DN, or "" for a root entry.
func parentDN(normalized string) string {
	parts := splitDN(normalized)
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[1:], ",")
}

func isDescendant(normalized, base string) bool {
	return base == "" || normalized == base || strings.HasSuffix(normalized, ","+base)
}

// Get returns a copy of the entry at dn.
func (d *Directory) Get(dn string) (Entry, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, ok := d.entries[normalizeDN(dn)]
	if !ok {
		return Entry{}, false
	}
	return e.clone(), true
}

// Add inserts an entry. Returns an LDAP result code.
func (d *Directory) Add(dn string, attrs map[string][]string) int64 {
	if strings.TrimSpace(dn) == "" {
		return ResultInvalidDNSyntax
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	key := normalizeDN(dn)
	if _, exists := d.entries[key]; exists {
		return ResultEntryAlreadyExists
	}
	if parent := parentDN(key); parent != "" {
		if _, exists := d.entries[parent]; !exists {
			return ResultNoSuchObject
		}
	}
	e := &Entry{DN: dn, Attrs: map[string][]string{}}
	for k, v := range attrs {
		e.Attrs[k] = append([]string(nil), v...)
	}
	d.entries[key] = e
	d.emitLocked(ChangeEvent{Type: ChangeAdd, DN: dn, Entry: e.clone()})
	return ResultSuccess
}

// Delete removes a leaf entry. Returns an LDAP result code.
func (d *Directory) Delete(dn string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := normalizeDN(dn)
	existing, exists := d.entries[key]
	if !exists {
		return ResultNoSuchObject
	}
	for other := range d.entries {
		if other != key && parentDN(other) == key {
			return ResultNotAllowedOnNonLeaf
		}
	}
	pre := existing.clone()
	delete(d.entries, key)
	d.emitLocked(ChangeEvent{Type: ChangeDelete, DN: pre.DN, Entry: pre})
	return ResultSuccess
}

// Modify applies changes atomically (all-or-nothing on error).
// Returns an LDAP result code.
func (d *Directory) Modify(dn string, changes []ModifyChange) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, exists := d.entries[normalizeDN(dn)]
	if !exists {
		return ResultNoSuchObject
	}
	work := e.clone()
	for _, ch := range changes {
		key, present := work.attrKey(ch.Type)
		switch ch.Operation {
		case ModifyAdd:
			if !present {
				key = ch.Type
				work.Attrs[key] = nil
			}
			for _, v := range ch.Values {
				for _, existing := range work.Attrs[key] {
					if strings.EqualFold(existing, v) {
						return ResultAttributeOrValueExists
					}
				}
				work.Attrs[key] = append(work.Attrs[key], v)
			}
		case ModifyDelete:
			if !present {
				return ResultNoSuchAttribute
			}
			if len(ch.Values) == 0 {
				delete(work.Attrs, key)
				continue
			}
			remaining := work.Attrs[key]
			for _, v := range ch.Values {
				idx := -1
				for i, existing := range remaining {
					if strings.EqualFold(existing, v) {
						idx = i
						break
					}
				}
				if idx < 0 {
					return ResultNoSuchAttribute
				}
				remaining = append(remaining[:idx], remaining[idx+1:]...)
			}
			if len(remaining) == 0 {
				delete(work.Attrs, key)
			} else {
				work.Attrs[key] = remaining
			}
		case ModifyReplace:
			if len(ch.Values) == 0 {
				if present {
					delete(work.Attrs, key)
				}
				continue
			}
			if !present {
				key = ch.Type
			}
			work.Attrs[key] = append([]string(nil), ch.Values...)
		default:
			return ResultProtocolError
		}
	}
	*e = work
	d.emitLocked(ChangeEvent{Type: ChangeModify, DN: e.DN, Entry: e.clone()})
	return ResultSuccess
}

// Search returns entries under baseDN per scope (0 base, 1 one level,
// 2 subtree) matching filter (nil matches all), projecting attrs
// (empty or "*" = all attributes, "1.1" = none). Results are sorted by
// DN for determinism. The second return is an LDAP result code.
func (d *Directory) Search(baseDN string, scope int64, filter *Filter, attrs []string, sizeLimit int64) ([]Entry, int64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.searchLocked(baseDN, scope, filter, attrs, sizeLimit)
}

// searchLocked is Search with d.mu already held (read or write).
func (d *Directory) searchLocked(baseDN string, scope int64, filter *Filter, attrs []string, sizeLimit int64) ([]Entry, int64) {
	base := normalizeDN(baseDN)
	if base != "" {
		if _, exists := d.entries[base]; !exists {
			return nil, ResultNoSuchObject
		}
	}
	var keys []string
	for key := range d.entries {
		switch scope {
		case 0:
			if key != base {
				continue
			}
		case 1:
			if parentDN(key) != base {
				continue
			}
		default: // subtree
			if !isDescendant(key, base) {
				continue
			}
		}
		if matchFilter(filter, d.entries[key]) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out []Entry
	for _, key := range keys {
		if sizeLimit > 0 && int64(len(out)) >= sizeLimit {
			return out, ResultSizeLimitExceeded
		}
		out = append(out, project(d.entries[key], attrs))
	}
	return out, ResultSuccess
}

func project(e *Entry, attrs []string) Entry {
	if len(attrs) == 0 {
		return e.clone()
	}
	out := Entry{DN: e.DN, Attrs: map[string][]string{}}
	for _, a := range attrs {
		if a == "*" {
			return e.clone()
		}
		if a == "1.1" {
			continue
		}
		if k, ok := e.attrKey(a); ok {
			out.Attrs[k] = append([]string(nil), e.Attrs[k]...)
		}
	}
	return out
}

// matchFilter evaluates a search filter against an entry. Unsupported
// raw filters match nothing (rather than everything).
func matchFilter(f *Filter, e *Entry) bool {
	if f == nil {
		return true
	}
	switch f.Tag {
	case FilterPresent:
		return len(e.values(f.Attribute)) > 0
	case FilterEquality, FilterApprox, FilterExtensible:
		// Extensible match is evaluated as equality on the named
		// attribute (matching rules are not interpreted; dnAttrs
		// is ignored). With no attribute it matches nothing.
		for _, v := range e.values(f.Attribute) {
			if strings.EqualFold(v, f.Value) {
				return true
			}
		}
		return false
	case FilterGreaterOrEqual:
		for _, v := range e.values(f.Attribute) {
			if strings.ToLower(v) >= strings.ToLower(f.Value) {
				return true
			}
		}
		return false
	case FilterLessOrEqual:
		for _, v := range e.values(f.Attribute) {
			if strings.ToLower(v) <= strings.ToLower(f.Value) {
				return true
			}
		}
		return false
	case FilterSubstrings:
		for _, v := range e.values(f.Attribute) {
			if matchSubstrings(strings.ToLower(v), f) {
				return true
			}
		}
		return false
	case FilterAnd:
		for _, c := range f.Children {
			if !matchFilter(c, e) {
				return false
			}
		}
		return true
	case FilterOr:
		for _, c := range f.Children {
			if matchFilter(c, e) {
				return true
			}
		}
		return len(f.Children) == 0
	case FilterNot:
		return len(f.Children) == 1 && !matchFilter(f.Children[0], e)
	}
	return false
}

func matchSubstrings(value string, f *Filter) bool {
	pos := 0
	if f.Initial != "" {
		initial := strings.ToLower(f.Initial)
		if !strings.HasPrefix(value, initial) {
			return false
		}
		pos = len(initial)
	}
	for _, any := range f.Any {
		any = strings.ToLower(any)
		idx := strings.Index(value[pos:], any)
		if idx < 0 {
			return false
		}
		pos += idx + len(any)
	}
	if f.Final != "" {
		final := strings.ToLower(f.Final)
		return strings.HasSuffix(value, final) && len(value)-len(final) >= pos
	}
	return true
}
