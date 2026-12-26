package nats

import (
	"fmt"
	"sort"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Headers is a NATS message header set (HPUB/HMSG), keyed by header name
// with one or more values per key, like http.Header.
type Headers map[string][]string

// Get returns the first value for key (case-insensitive), or "".
func (h Headers) Get(key string) string {
	for k, vs := range h {
		if strings.EqualFold(k, key) && len(vs) > 0 {
			return vs[0]
		}
	}
	return ""
}

// Set replaces the values for key.
func (h Headers) Set(key, value string) { h[key] = []string{value} }

// Add appends a value for key.
func (h Headers) Add(key, value string) { h[key] = append(h[key], value) }

// Encode builds the NATS/1.0 header block carried by HPUB/HMSG:
//
//	NATS/1.0\r\nKey: Value\r\n...\r\n\r\n
//
// Keys are sorted for deterministic output. Keys/values containing CR or
// LF, and empty keys, are rejected rather than emitted.
func (h Headers) Encode() ([]byte, error) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("NATS/1.0\r\n")
	for _, k := range keys {
		if k == "" || strings.ContainsAny(k, "\r\n:") {
			return nil, fmt.Errorf("%w: nats header key %q", kernel.ErrMalformed, k)
		}
		for _, v := range h[k] {
			if strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("%w: nats header value for %q", kernel.ErrMalformed, k)
			}
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	return []byte(b.String()), nil
}

// ParseHeaders parses a NATS/1.0 header block (the first hdr_len bytes
// of an HPUB/HMSG body). The status line may carry a status code and
// description ("NATS/1.0 404 No Messages"), exposed as the "Status"
// header. The block must end with a blank line; malformed lines error.
func ParseHeaders(block []byte) (Headers, error) {
	s := string(block)
	// Header blocks are CRLF-terminated; tolerate bare LF from peers.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if !strings.HasSuffix(s, "\n\n") {
		return nil, fmt.Errorf("%w: nats headers not terminated by blank line", kernel.ErrMalformed)
	}
	lines := strings.Split(s, "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "NATS/1.0") {
		return nil, fmt.Errorf("%w: nats headers missing NATS/1.0 line", kernel.ErrMalformed)
	}
	h := Headers{}
	if rest := strings.TrimSpace(strings.TrimPrefix(lines[0], "NATS/1.0")); rest != "" {
		h["Status"] = []string{rest}
	}
	terminated := false
	for _, line := range lines[1:] {
		if line == "" {
			terminated = true
			break
		}
		key, value, ok := strings.Cut(line, ":")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return nil, fmt.Errorf("%w: nats header line %q", kernel.ErrMalformed, line)
		}
		h[key] = append(h[key], strings.TrimSpace(value))
	}
	if !terminated {
		return nil, fmt.Errorf("%w: nats headers not terminated by blank line", kernel.ErrMalformed)
	}
	return h, nil
}
