package memcached

// Meta arithmetic (ma) and debug (me). See package comment.

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// metaArith: ma <key> [flags]
// Flags: D<delta> (default 1), M<I|D> increment/decrement mode,
// N<initial> vivify value on miss, J<seconds> vivify TTL,
// T<seconds> update TTL, v return value, c/t/s/f/k/O/q/C as in mg.
func (s *server) metaArith(w *bufio.Writer, fields []string) bool {
	if len(fields) < 2 || !validKey(fields[1]) {
		io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
		return true
	}
	key := fields[1]
	mf, err := parseMetaFlags("ma", fields[2:])
	if err != nil {
		fmt.Fprintf(w, "CLIENT_ERROR %s\r\n", sanitize(err.Error()))
		return true
	}
	delta := uint64(1)
	if mf.delta != nil {
		delta = *mf.delta
	}
	decrement := mf.mode == 'D'

	s.mu.Lock()
	defer s.mu.Unlock()
	it, data, exists := s.lookup(key)
	s.noteArith(!decrement, len(data), exists)
	vivified := false
	if !exists {
		if mf.initial == nil {
			if !mf.q {
				io.WriteString(w, "EN\r\n")
			}
			return true
		}
		var expire time.Time
		if mf.initTTL != nil {
			expire = ttlToTime(*mf.initTTL)
		} else if mf.ttl != nil {
			expire = ttlToTime(*mf.ttl)
		}
		if _, err := s.store(key, 0,
			[]byte(strconv.FormatUint(*mf.initial, 10)), expire); err != nil {
			fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
			return true
		}
		it, data, exists = s.lookup(key)
		vivified = true
	}
	if mf.casCompare != nil && !vivified && it.cas != *mf.casCompare {
		io.WriteString(w, "EX\r\n")
		return true
	}
	cur, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		io.WriteString(w, "CLIENT_ERROR cannot increment or decrement non-numeric value\r\n")
		return true
	}
	if !vivified {
		if decrement {
			if delta > cur {
				cur = 0
			} else {
				cur -= delta
			}
		} else {
			cur += delta
		}
	}
	expire := it.expire
	if mf.ttl != nil && !vivified {
		expire = ttlToTime(*mf.ttl)
	}
	value := []byte(strconv.FormatUint(cur, 10))
	if _, err := s.store(key, it.flags, value, expire); err != nil {
		fmt.Fprintf(w, "SERVER_ERROR %s\r\n", sanitize(err.Error()))
		return true
	}
	if mf.q {
		return true
	}
	it2, _, _ := s.lookup(key)
	extra := ""
	if vivified {
		extra = " W"
	}
	if mf.v {
		fmt.Fprintf(w, "VA %d%s%s\r\n", len(value), mf.responseFlags(key, it2, len(value)), extra)
		w.Write(value)
		io.WriteString(w, "\r\n")
	} else {
		fmt.Fprintf(w, "HD%s%s\r\n", mf.responseFlags(key, it2, len(value)), extra)
	}
	return true
}

// metaDebug: me <key> [flags] -> ME <key> exp=<unix|-1> la=<sec>
// cas=<n> fetch=<yes|no> cls=0 size=<n> [O<opaque>]
// exp is the absolute expiry unix time (-1 = none; a stale item reports
// its past expiry), la seconds since last access, fetch whether the
// item has ever been hit. Miss -> EN. Flags other than O/q are ignored
// (accepted for client compatibility); unknown flags are an error via
// parseMetaFlags only for the shared flag set.
func (s *server) metaDebug(w *bufio.Writer, fields []string) bool {
	if len(fields) < 2 || !validKey(fields[1]) {
		io.WriteString(w, "CLIENT_ERROR bad command line format\r\n")
		return true
	}
	key := fields[1]
	mf, err := parseMetaFlags("me", fields[2:])
	if err != nil {
		fmt.Fprintf(w, "CLIENT_ERROR %s\r\n", sanitize(err.Error()))
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	it, data, exists, _ := s.lookupStale(key)
	if !exists {
		if !mf.q {
			io.WriteString(w, "EN\r\n")
		}
		return true
	}
	exp := int64(-1)
	if !it.expire.IsZero() {
		exp = it.expire.Unix()
	}
	la := int64(0)
	if !it.lastAccess.IsZero() {
		la = int64(time.Since(it.lastAccess) / time.Second)
	}
	fetch := "no"
	if it.hit {
		fetch = "yes"
	}
	opaque := ""
	if mf.opaque != "" {
		opaque = " O" + mf.opaque
	}
	fmt.Fprintf(w, "ME %s exp=%d la=%d cas=%d fetch=%s cls=0 size=%d%s\r\n",
		key, exp, la, it.cas, fetch, len(data), opaque)
	return true
}
