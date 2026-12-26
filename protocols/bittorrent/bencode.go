package bittorrent

// Bencode (BEP 3) codec, shared by the tracker, DHT (BEP 5) and
// metadata-extension (BEP 9/10) codecs in this package.
//
// Go representation: int64, string (binary-safe), []any,
// map[string]any. Encoding also accepts int/int32/uint32/uint64,
// []byte (as a string), []string and map[string]string for caller
// convenience. Dict keys are emitted sorted, as bencode requires.

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/oarkflow/sutra/kernel"
)

// MaxBencodeSize bounds DecodeBencode input.
const MaxBencodeSize = 4 << 20

const maxBencodeDepth = 64

// EncodeBencode serialises v. Unsupported types are an error.
func EncodeBencode(v any) ([]byte, error) {
	var out []byte
	var enc func(v any, depth int) error
	enc = func(v any, depth int) error {
		if depth > maxBencodeDepth {
			return fmt.Errorf("%w: bencode nesting too deep", kernel.ErrMalformed)
		}
		switch t := v.(type) {
		case int:
			out = append(out, 'i')
			out = strconv.AppendInt(out, int64(t), 10)
			out = append(out, 'e')
		case int32:
			return enc(int64(t), depth)
		case int64:
			out = append(out, 'i')
			out = strconv.AppendInt(out, t, 10)
			out = append(out, 'e')
		case uint32:
			return enc(int64(t), depth)
		case uint64:
			if t > 1<<63-1 {
				return fmt.Errorf("%w: bencode integer overflow", kernel.ErrTooLarge)
			}
			return enc(int64(t), depth)
		case string:
			out = strconv.AppendInt(out, int64(len(t)), 10)
			out = append(out, ':')
			out = append(out, t...)
		case []byte:
			out = strconv.AppendInt(out, int64(len(t)), 10)
			out = append(out, ':')
			out = append(out, t...)
		case []any:
			out = append(out, 'l')
			for _, e := range t {
				if err := enc(e, depth+1); err != nil {
					return err
				}
			}
			out = append(out, 'e')
		case []string:
			out = append(out, 'l')
			for _, e := range t {
				if err := enc(e, depth+1); err != nil {
					return err
				}
			}
			out = append(out, 'e')
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out = append(out, 'd')
			for _, k := range keys {
				if err := enc(k, depth+1); err != nil {
					return err
				}
				if err := enc(t[k], depth+1); err != nil {
					return err
				}
			}
			out = append(out, 'e')
		case map[string]string:
			m := make(map[string]any, len(t))
			for k, val := range t {
				m[k] = val
			}
			return enc(m, depth)
		default:
			return fmt.Errorf("%w: bencode unsupported type %T", kernel.ErrMalformed, v)
		}
		return nil
	}
	if err := enc(v, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeBencode parses exactly one bencoded value; trailing bytes are
// an error. Use decodeBencodePrefix internally where a raw tail
// follows (BEP 9 data messages).
func DecodeBencode(b []byte) (any, error) {
	v, n, err := decodeBencodePrefix(b)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, fmt.Errorf("%w: %d trailing bytes after bencode value", kernel.ErrMalformed, len(b)-n)
	}
	return v, nil
}

func decodeBencodePrefix(b []byte) (any, int, error) {
	if len(b) > MaxBencodeSize {
		return nil, 0, fmt.Errorf("%w: bencode input %d bytes", kernel.ErrTooLarge, len(b))
	}
	var dec func(b []byte, depth int) (any, int, error)
	dec = func(b []byte, depth int) (any, int, error) {
		if depth > maxBencodeDepth {
			return nil, 0, fmt.Errorf("%w: bencode nesting too deep", kernel.ErrMalformed)
		}
		if len(b) == 0 {
			return nil, 0, fmt.Errorf("%w: truncated bencode", kernel.ErrMalformed)
		}
		switch {
		case b[0] == 'i':
			end := -1
			for i := 1; i < len(b); i++ {
				if b[i] == 'e' {
					end = i
					break
				}
			}
			if end < 0 {
				return nil, 0, fmt.Errorf("%w: unterminated bencode integer", kernel.ErrMalformed)
			}
			s := string(b[1:end])
			// Reject i-0e, i03e, ie, i-e per BEP 3 canonical form.
			if s == "" || s == "-0" || (len(s) > 1 && s[0] == '0') ||
				(len(s) > 2 && s[0] == '-' && s[1] == '0') {
				return nil, 0, fmt.Errorf("%w: non-canonical bencode integer %q", kernel.ErrMalformed, s)
			}
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return nil, 0, fmt.Errorf("%w: bencode integer %q", kernel.ErrMalformed, s)
			}
			return n, end + 1, nil
		case b[0] == 'l':
			var list []any
			off := 1
			for {
				if off >= len(b) {
					return nil, 0, fmt.Errorf("%w: unterminated bencode list", kernel.ErrMalformed)
				}
				if b[off] == 'e' {
					if list == nil {
						list = []any{}
					}
					return list, off + 1, nil
				}
				v, n, err := dec(b[off:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				list = append(list, v)
				off += n
			}
		case b[0] == 'd':
			dict := map[string]any{}
			off := 1
			for {
				if off >= len(b) {
					return nil, 0, fmt.Errorf("%w: unterminated bencode dict", kernel.ErrMalformed)
				}
				if b[off] == 'e' {
					return dict, off + 1, nil
				}
				kv, n, err := dec(b[off:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				key, ok := kv.(string)
				if !ok {
					return nil, 0, fmt.Errorf("%w: bencode dict key is not a string", kernel.ErrMalformed)
				}
				if _, dup := dict[key]; dup {
					return nil, 0, fmt.Errorf("%w: duplicate bencode dict key %q", kernel.ErrMalformed, key)
				}
				off += n
				v, n, err := dec(b[off:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				dict[key] = v
				off += n
			}
		case b[0] >= '0' && b[0] <= '9':
			colon := -1
			for i := 0; i < len(b) && i < 20; i++ {
				if b[i] == ':' {
					colon = i
					break
				}
				if b[i] < '0' || b[i] > '9' {
					break
				}
			}
			if colon < 0 {
				return nil, 0, fmt.Errorf("%w: bencode string missing ':'", kernel.ErrMalformed)
			}
			length, err := strconv.Atoi(string(b[:colon]))
			if err != nil || length < 0 {
				return nil, 0, fmt.Errorf("%w: bencode string length", kernel.ErrMalformed)
			}
			if len(b) < colon+1+length {
				return nil, 0, fmt.Errorf("%w: truncated bencode string", kernel.ErrMalformed)
			}
			return string(b[colon+1 : colon+1+length]), colon + 1 + length, nil
		default:
			return nil, 0, fmt.Errorf("%w: invalid bencode byte %q", kernel.ErrMalformed, b[0])
		}
	}
	return dec(b, 0)
}

// Helpers for pulling typed values out of decoded dicts.

func bDict(v any) (map[string]any, bool) {
	d, ok := v.(map[string]any)
	return d, ok
}

func bString(d map[string]any, key string) (string, bool) {
	s, ok := d[key].(string)
	return s, ok
}

func bInt(d map[string]any, key string) (int64, bool) {
	n, ok := d[key].(int64)
	return n, ok
}
