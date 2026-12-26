package resp

// Streams subset: XADD (MAXLEN/MINID trimming, * and explicit IDs),
// XLEN, XRANGE/XREVRANGE (COUNT, (exclusive bounds), XREAD (COUNT,
// BLOCK), XGROUP CREATE (MKSTREAM)/DESTROY/DELCONSUMER, XREADGROUP
// (>, history IDs, COUNT, BLOCK, NOACK), XACK, XPENDING (summary and
// extended with IDLE/consumer), XDEL, XTRIM, XINFO STREAM/GROUPS.
// Limits: no XSETID, no consumer-group lag/entries-read tracking, XINFO
// is a subset, pending delivery counts/times are tracked. XAUTOCLAIM
// (JUSTID/COUNT, deleted-entry reporting) and XCLAIM (IDLE/TIME/
// RETRYCOUNT/FORCE/JUSTID) are implemented. BLOCK 0 waits until the next append to any
// stream; a client disconnect during BLOCK is noticed only on wakeup.

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

type streamID struct{ ms, seq uint64 }

func (id streamID) String() string {
	return strconv.FormatUint(id.ms, 10) + "-" + strconv.FormatUint(id.seq, 10)
}
func (id streamID) less(o streamID) bool {
	return id.ms < o.ms || (id.ms == o.ms && id.seq < o.seq)
}

type streamEntry struct {
	id     streamID
	fields []string // field/value pairs
}

type pendingEntry struct {
	id         streamID
	consumer   string
	delivered  time.Time
	deliveries int64
}

type streamGroup struct {
	name      string
	last      streamID
	consumers map[string]bool
	pending   map[string]*pendingEntry // by ID string
}

type streamData struct {
	entries []streamEntry
	last    streamID
	hasLast bool
	groups  map[string]*streamGroup
}

func newStreamData() *streamData {
	return &streamData{groups: map[string]*streamGroup{}}
}

// parseStreamID parses "ms", "ms-seq", "-", "+". Returns id and kind.
func parseStreamID(s string) (streamID, error) {
	switch s {
	case "-":
		return streamID{0, 0}, nil
	case "+":
		return streamID{^uint64(0), ^uint64(0)}, nil
	}
	parts := strings.SplitN(s, "-", 2)
	ms, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return streamID{}, fmt.Errorf("invalid stream ID")
	}
	id := streamID{ms: ms}
	if len(parts) == 2 {
		seq, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return streamID{}, fmt.Errorf("invalid stream ID")
		}
		id.seq = seq
	}
	return id, nil
}

func (s *server) streamEntryOf(cn *conn, w io.Writer, key string, create bool) (*entry, bool) {
	var e *entry
	var wrong bool
	if create {
		e, wrong = s.ensureTyped(cn.db, key, "stream")
	} else {
		e, wrong = s.typedEntry(cn.db, key, "stream")
	}
	if wrong {
		wrongType(w)
		return nil, false
	}
	return e, true
}

func writeStreamEntry(w io.Writer, e streamEntry) {
	arrayHdr(w, 2)
	bulk(w, e.id.String())
	arrayHdr(w, len(e.fields))
	for _, f := range e.fields {
		bulk(w, f)
	}
}

// wakeBlocked wakes XREAD/XREADGROUP BLOCK waiters. Caller holds execMu.
func (s *server) wakeBlocked() {
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
}

func (s *server) executeStream(cn *conn, w io.Writer, cmd string, args []string) {
	switch cmd {
	case "XADD":
		s.cmdXAdd(cn, w, args)
	case "XLEN":
		e, ok := s.streamEntryOf(cn, w, args[1], false)
		if !ok {
			return
		}
		if e == nil {
			intReply(w, 0)
		} else {
			intReply(w, int64(len(e.stream.entries)))
		}
	case "XRANGE", "XREVRANGE":
		s.cmdXRange(cn, w, cmd, args)
	case "XREAD":
		s.cmdXRead(cn, w, args, false)
	case "XREADGROUP":
		s.cmdXRead(cn, w, args, true)
	case "XGROUP":
		s.cmdXGroup(cn, w, args)
	case "XACK":
		e, ok := s.streamEntryOf(cn, w, args[1], false)
		if !ok {
			return
		}
		if e == nil {
			intReply(w, 0)
			return
		}
		g := e.stream.groups[args[2]]
		if g == nil {
			intReply(w, 0)
			return
		}
		n := int64(0)
		for _, idStr := range args[3:] {
			id, err := parseStreamID(idStr)
			if err != nil {
				continue
			}
			if _, exists := g.pending[id.String()]; exists {
				delete(g.pending, id.String())
				n++
			}
		}
		s.bump(cn.db, args[1])
		intReply(w, n)
	case "XPENDING":
		s.cmdXPending(cn, w, args)
	case "XDEL":
		e, ok := s.streamEntryOf(cn, w, args[1], false)
		if !ok {
			return
		}
		if e == nil {
			intReply(w, 0)
			return
		}
		ids := map[string]bool{}
		for _, a := range args[2:] {
			if id, err := parseStreamID(a); err == nil {
				ids[id.String()] = true
			}
		}
		kept := e.stream.entries[:0]
		n := int64(0)
		for _, en := range e.stream.entries {
			if ids[en.id.String()] {
				n++
			} else {
				kept = append(kept, en)
			}
		}
		e.stream.entries = kept
		s.bump(cn.db, args[1])
		intReply(w, n)
	case "XTRIM":
		s.cmdXTrim(cn, w, args)
	case "XINFO":
		s.cmdXInfo(cn, w, args)
	case "XAUTOCLAIM":
		s.cmdXAutoClaim(cn, w, args)
	case "XSETID":
		e, ok := s.streamEntryOf(cn, w, args[1], false)
		if !ok {
			return
		}
		if e == nil {
			errReply(w, "The XSETID subcommand requires the key to exist")
			return
		}
		id, err := parseStreamID(args[2])
		if err != nil {
			errReply(w, "Invalid stream ID specified as stream command argument")
			return
		}
		// ENTRIESADDED/MAXDELETEDID accepted, not tracked (subset).
		e.stream.last, e.stream.hasLast = id, true
		s.bump(cn.db, args[1])
		simple(w, "OK")
	case "XCLAIM":
		s.cmdXClaim(cn, w, args)
	}
}

func (s *server) cmdXAdd(cn *conn, w io.Writer, args []string) {
	key := args[1]
	i := 2
	maxLen := int64(-1)
	var minID *streamID
	for i < len(args) {
		switch strings.ToUpper(args[i]) {
		case "MAXLEN", "MINID":
			kind := strings.ToUpper(args[i])
			i++
			if i < len(args) && (args[i] == "=" || args[i] == "~") {
				i++
			}
			if i >= len(args) {
				syntaxErr(w)
				return
			}
			if kind == "MAXLEN" {
				n, err := strconv.ParseInt(args[i], 10, 64)
				if err != nil || n < 0 {
					errReply(w, "value is not an integer or out of range")
					return
				}
				maxLen = n
			} else {
				id, err := parseStreamID(args[i])
				if err != nil {
					errReply(w, "Invalid stream ID specified as stream command argument")
					return
				}
				minID = &id
			}
			i++
			// optional LIMIT n (ignored: trimming is exact here)
			if i+1 < len(args) && strings.EqualFold(args[i], "LIMIT") {
				i += 2
			}
		case "NOMKSTREAM":
			if s.liveEntry(cn.db, key) == nil {
				nilBulk(w)
				return
			}
			i++
		default:
			goto idArg
		}
	}
idArg:
	if i >= len(args) || (len(args)-i-1)%2 != 0 || len(args)-i-1 == 0 {
		errReply(w, "wrong number of arguments for 'xadd' command")
		return
	}
	e, ok := s.streamEntryOf(cn, w, key, true)
	if !ok {
		return
	}
	sd := e.stream
	var id streamID
	if args[i] == "*" {
		now := uint64(time.Now().UnixMilli())
		if sd.hasLast && now <= sd.last.ms {
			id = streamID{sd.last.ms, sd.last.seq + 1}
		} else {
			id = streamID{now, 0}
		}
	} else if strings.HasSuffix(args[i], "-*") {
		ms, err := strconv.ParseUint(strings.TrimSuffix(args[i], "-*"), 10, 64)
		if err != nil {
			errReply(w, "Invalid stream ID specified as stream command argument")
			return
		}
		id = streamID{ms, 0}
		if sd.hasLast && sd.last.ms == ms {
			id.seq = sd.last.seq + 1
		}
		if sd.hasLast && !sd.last.less(id) {
			errReply(w, "The ID specified in XADD is equal or smaller than the target stream top item")
			return
		}
	} else {
		parsed, err := parseStreamID(args[i])
		if err != nil {
			errReply(w, "Invalid stream ID specified as stream command argument")
			return
		}
		id = parsed
		if id.ms == 0 && id.seq == 0 {
			errReply(w, "The ID specified in XADD must be greater than 0-0")
			return
		}
		if sd.hasLast && !sd.last.less(id) {
			errReply(w, "The ID specified in XADD is equal or smaller than the target stream top item")
			return
		}
	}
	sd.entries = append(sd.entries, streamEntry{id: id, fields: append([]string(nil), args[i+1:]...)})
	sd.last, sd.hasLast = id, true
	if maxLen >= 0 && int64(len(sd.entries)) > maxLen {
		sd.entries = append([]streamEntry(nil), sd.entries[int64(len(sd.entries))-maxLen:]...)
	}
	if minID != nil {
		kept := sd.entries[:0]
		for _, en := range sd.entries {
			if !en.id.less(*minID) {
				kept = append(kept, en)
			}
		}
		sd.entries = kept
	}
	s.bump(cn.db, key)
	s.wakeBlocked()
	bulk(w, id.String())
}

func (s *server) cmdXTrim(cn *conn, w io.Writer, args []string) {
	e, ok := s.streamEntryOf(cn, w, args[1], false)
	if !ok {
		return
	}
	if e == nil {
		intReply(w, 0)
		return
	}
	if len(args) < 4 {
		syntaxErr(w)
		return
	}
	i := 3
	if i < len(args) && (args[i] == "=" || args[i] == "~") {
		i++
	}
	if i >= len(args) {
		syntaxErr(w)
		return
	}
	sd := e.stream
	before := len(sd.entries)
	switch strings.ToUpper(args[2]) {
	case "MAXLEN":
		n, err := strconv.ParseInt(args[i], 10, 64)
		if err != nil || n < 0 {
			intErr(w)
			return
		}
		if int64(len(sd.entries)) > n {
			sd.entries = append([]streamEntry(nil), sd.entries[int64(len(sd.entries))-n:]...)
		}
	case "MINID":
		id, err := parseStreamID(args[i])
		if err != nil {
			errReply(w, "Invalid stream ID specified as stream command argument")
			return
		}
		kept := sd.entries[:0]
		for _, en := range sd.entries {
			if !en.id.less(id) {
				kept = append(kept, en)
			}
		}
		sd.entries = kept
	default:
		syntaxErr(w)
		return
	}
	s.bump(cn.db, args[1])
	intReply(w, int64(before-len(sd.entries)))
}

func parseRangeBound(s string, isStart bool) (id streamID, exclusive bool, err error) {
	if strings.HasPrefix(s, "(") {
		exclusive = true
		s = s[1:]
	}
	id, err = parseStreamID(s)
	if err == nil && isStart && s != "-" && !strings.Contains(s, "-") {
		// "ms" as start means ms-0 (already), as end means ms-maxseq.
	}
	if err == nil && !isStart && s != "+" && !strings.Contains(s, "-") {
		id.seq = ^uint64(0)
	}
	return id, exclusive, err
}

func (s *server) cmdXRange(cn *conn, w io.Writer, cmd string, args []string) {
	e, ok := s.streamEntryOf(cn, w, args[1], false)
	if !ok {
		return
	}
	lo, loEx, err1 := parseRangeBound(args[2], cmd == "XRANGE")
	hi, hiEx, err2 := parseRangeBound(args[3], cmd != "XRANGE")
	if cmd == "XREVRANGE" {
		lo, hi, loEx, hiEx = hi, lo, hiEx, loEx
	}
	if err1 != nil || err2 != nil {
		errReply(w, "Invalid stream ID specified as stream command argument")
		return
	}
	count := int64(-1)
	for i := 4; i < len(args); i++ {
		if strings.EqualFold(args[i], "COUNT") && i+1 < len(args) {
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n < 0 {
				intErr(w)
				return
			}
			count = n
			i++
		} else {
			syntaxErr(w)
			return
		}
	}
	var out []streamEntry
	if e != nil {
		for _, en := range e.stream.entries {
			if en.id.less(lo) || (loEx && en.id == lo) {
				continue
			}
			if hi.less(en.id) || (hiEx && en.id == hi) {
				continue
			}
			out = append(out, en)
		}
	}
	if cmd == "XREVRANGE" {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	if count >= 0 && int64(len(out)) > count {
		out = out[:count]
	}
	arrayHdr(w, len(out))
	for _, en := range out {
		writeStreamEntry(w, en)
	}
}

type readSpec struct {
	keys     []string
	ids      []streamID // resolved start IDs (exclusive)
	rawIDs   []string
	count    int64
	block    int64 // ms; -1 = no BLOCK
	group    string
	consumer string
	noack    bool
}

// cmdXRead handles XREAD and XREADGROUP. Caller holds execMu; BLOCK
// releases it while waiting.
func (s *server) cmdXRead(cn *conn, w io.Writer, args []string, group bool) {
	spec := &readSpec{count: -1, block: -1}
	i := 1
	if group {
		if len(args) < 4 || !strings.EqualFold(args[1], "GROUP") {
			syntaxErr(w)
			return
		}
		spec.group, spec.consumer = args[2], args[3]
		i = 4
	}
	for ; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "COUNT":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n <= 0 {
				intErr(w)
				return
			}
			spec.count = n
			i++
		case "BLOCK":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n < 0 {
				intErr(w)
				return
			}
			spec.block = n
			i++
		case "NOACK":
			spec.noack = true
		case "STREAMS":
			rest := args[i+1:]
			if len(rest) == 0 || len(rest)%2 != 0 {
				errReply(w, "Unbalanced XREAD list of streams: for each stream key an ID or '$' must be specified.")
				return
			}
			spec.keys = rest[:len(rest)/2]
			spec.rawIDs = rest[len(rest)/2:]
			i = len(args)
		default:
			syntaxErr(w)
			return
		}
	}
	if len(spec.keys) == 0 {
		syntaxErr(w)
		return
	}
	// Resolve IDs once ($ and > semantics fixed at call time).
	for idx, key := range spec.keys {
		raw := spec.rawIDs[idx]
		e, wrong := s.typedEntry(cn.db, key, "stream")
		if wrong {
			wrongType(w)
			return
		}
		if group {
			if e == nil || e.stream.groups[spec.group] == nil {
				errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s' in XREADGROUP with GROUP option", key, spec.group))
				return
			}
		}
		switch raw {
		case "$":
			if group {
				errReply(w, "The $ ID is meaningless in the context of XREADGROUP")
				return
			}
			var id streamID
			if e != nil && e.stream.hasLast {
				id = e.stream.last
			}
			spec.ids = append(spec.ids, id)
		case ">":
			if !group {
				errReply(w, "The > ID can be specified only when calling XREADGROUP using the GROUP option")
				return
			}
			spec.ids = append(spec.ids, streamID{}) // marker, see rawIDs
		default:
			id, err := parseStreamID(raw)
			if err != nil {
				errReply(w, "Invalid stream ID specified as stream command argument")
				return
			}
			spec.ids = append(spec.ids, id)
		}
	}

	deadline := time.Time{}
	if spec.block > 0 {
		deadline = time.Now().Add(time.Duration(spec.block) * time.Millisecond)
	}
	for {
		if s.tryXRead(cn, w, spec, group) {
			return
		}
		if spec.block < 0 || cn.inExec || cn.inScript > 0 {
			io.WriteString(w, "*-1\r\n")
			return
		}
		ch := s.notifyCh
		s.execMu.Unlock()
		if spec.block == 0 {
			<-ch
		} else {
			remain := time.Until(deadline)
			if remain <= 0 {
				s.execMu.Lock()
				io.WriteString(w, "*-1\r\n")
				return
			}
			timer := time.NewTimer(remain)
			select {
			case <-ch:
				timer.Stop()
			case <-timer.C:
			}
		}
		s.execMu.Lock()
		if spec.block > 0 && !time.Now().Before(deadline) {
			if s.tryXRead(cn, w, spec, group) {
				return
			}
			io.WriteString(w, "*-1\r\n")
			return
		}
	}
}

// tryXRead writes the reply and returns true if any stream had data.
func (s *server) tryXRead(cn *conn, w io.Writer, spec *readSpec, group bool) bool {
	type result struct {
		key     string
		entries []streamEntry
	}
	var results []result
	for idx, key := range spec.keys {
		e, _ := s.typedEntry(cn.db, key, "stream")
		if e == nil {
			continue
		}
		sd := e.stream
		var got []streamEntry
		if group && spec.rawIDs[idx] == ">" {
			g := sd.groups[spec.group]
			if g == nil {
				continue
			}
			g.consumers[spec.consumer] = true
			for _, en := range sd.entries {
				if g.last.less(en.id) {
					got = append(got, en)
					if spec.count > 0 && int64(len(got)) >= spec.count {
						break
					}
				}
			}
			if len(got) > 0 {
				// Only commit delivery when we know we will reply:
				// tryXRead is only re-entered before any reply, and
				// a non-empty got means this call replies.
				for _, en := range got {
					g.last = en.id
					if !spec.noack {
						g.pending[en.id.String()] = &pendingEntry{
							id: en.id, consumer: spec.consumer,
							delivered: time.Now(), deliveries: 1}
					}
				}
				s.bump(cn.db, key)
			}
		} else if group {
			// History: this consumer's pending entries after the ID.
			g := sd.groups[spec.group]
			if g == nil {
				continue
			}
			g.consumers[spec.consumer] = true
			byID := map[string]streamEntry{}
			for _, en := range sd.entries {
				byID[en.id.String()] = en
			}
			var pend []*pendingEntry
			for _, p := range g.pending {
				if p.consumer == spec.consumer && spec.ids[idx].less(p.id) {
					pend = append(pend, p)
				}
			}
			sort.Slice(pend, func(a, b int) bool { return pend[a].id.less(pend[b].id) })
			for _, p := range pend {
				if en, ok := byID[p.id.String()]; ok {
					got = append(got, en)
				} else {
					got = append(got, streamEntry{id: p.id})
				}
				if spec.count > 0 && int64(len(got)) >= spec.count {
					break
				}
			}
			// History reads never block in Redis; signal data even
			// when empty by returning an empty list for the stream.
			results = append(results, result{key, got})
			continue
		} else {
			for _, en := range sd.entries {
				if spec.ids[idx].less(en.id) {
					got = append(got, en)
					if spec.count > 0 && int64(len(got)) >= spec.count {
						break
					}
				}
			}
		}
		if len(got) > 0 {
			results = append(results, result{key, got})
		}
	}
	if len(results) == 0 {
		return false
	}
	arrayHdr(w, len(results))
	for _, r := range results {
		arrayHdr(w, 2)
		bulk(w, r.key)
		arrayHdr(w, len(r.entries))
		for _, en := range r.entries {
			if en.fields == nil && group {
				arrayHdr(w, 2)
				bulk(w, en.id.String())
				io.WriteString(w, "*-1\r\n")
				continue
			}
			writeStreamEntry(w, en)
		}
	}
	return true
}

func (s *server) cmdXGroup(cn *conn, w io.Writer, args []string) {
	sub := strings.ToUpper(args[1])
	switch sub {
	case "CREATE":
		if len(args) < 5 {
			arity(w, "XGROUP CREATE")
			return
		}
		key, group := args[2], args[3]
		mkstream := false
		for _, a := range args[5:] {
			if strings.EqualFold(a, "MKSTREAM") {
				mkstream = true
			} else if strings.EqualFold(a, "ENTRIESREAD") {
				// accepted, ignored (no lag tracking)
			} else if _, err := strconv.ParseInt(a, 10, 64); err != nil {
				syntaxErr(w)
				return
			}
		}
		e, wrong := s.typedEntry(cn.db, key, "stream")
		if wrong {
			wrongType(w)
			return
		}
		if e == nil {
			if !mkstream {
				errReply(w, "The XGROUP subcommand requires the key to exist. Note that for CREATE you may want to use the MKSTREAM option to create an empty stream automatically.")
				return
			}
			e, _ = s.ensureTyped(cn.db, key, "stream")
		}
		if e.stream.groups[group] != nil {
			errCode(w, "BUSYGROUP", "Consumer Group name already exists")
			return
		}
		var last streamID
		if args[4] == "$" {
			if e.stream.hasLast {
				last = e.stream.last
			}
		} else {
			id, err := parseStreamID(args[4])
			if err != nil {
				errReply(w, "Invalid stream ID specified as stream command argument")
				return
			}
			last = id
		}
		e.stream.groups[group] = &streamGroup{
			name: group, last: last,
			consumers: map[string]bool{}, pending: map[string]*pendingEntry{}}
		s.bump(cn.db, key)
		simple(w, "OK")
	case "DESTROY":
		if len(args) != 4 {
			arity(w, "XGROUP DESTROY")
			return
		}
		e, ok := s.streamEntryOf(cn, w, args[2], false)
		if !ok {
			return
		}
		if e != nil {
			if _, exists := e.stream.groups[args[3]]; exists {
				delete(e.stream.groups, args[3])
				s.bump(cn.db, args[2])
				intReply(w, 1)
				return
			}
		}
		intReply(w, 0)
	case "DELCONSUMER":
		if len(args) != 5 {
			arity(w, "XGROUP DELCONSUMER")
			return
		}
		e, ok := s.streamEntryOf(cn, w, args[2], false)
		if !ok {
			return
		}
		n := int64(0)
		if e != nil {
			if g := e.stream.groups[args[3]]; g != nil {
				delete(g.consumers, args[4])
				for id, p := range g.pending {
					if p.consumer == args[4] {
						delete(g.pending, id)
						n++
					}
				}
			}
		}
		intReply(w, n)
	case "CREATECONSUMER":
		if len(args) != 5 {
			arity(w, "XGROUP CREATECONSUMER")
			return
		}
		e, ok := s.streamEntryOf(cn, w, args[2], false)
		if !ok {
			return
		}
		if e == nil || e.stream.groups[args[3]] == nil {
			errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s'", args[2], args[3]))
			return
		}
		g := e.stream.groups[args[3]]
		if g.consumers[args[4]] {
			intReply(w, 0)
			return
		}
		g.consumers[args[4]] = true
		intReply(w, 1)
	case "SETID":
		if len(args) != 5 {
			arity(w, "XGROUP SETID")
			return
		}
		e, ok := s.streamEntryOf(cn, w, args[2], false)
		if !ok {
			return
		}
		if e == nil || e.stream.groups[args[3]] == nil {
			errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s'", args[2], args[3]))
			return
		}
		id, err := parseStreamID(args[4])
		if args[4] == "$" && e.stream.hasLast {
			id, err = e.stream.last, nil
		}
		if err != nil {
			errReply(w, "Invalid stream ID specified as stream command argument")
			return
		}
		e.stream.groups[args[3]].last = id
		s.bump(cn.db, args[2])
		simple(w, "OK")
	default:
		errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try XGROUP HELP.", args[1]))
	}
}

func (s *server) cmdXPending(cn *conn, w io.Writer, args []string) {
	e, ok := s.streamEntryOf(cn, w, args[1], false)
	if !ok {
		return
	}
	if e == nil || e.stream.groups[args[2]] == nil {
		errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s'", args[1], args[2]))
		return
	}
	g := e.stream.groups[args[2]]
	var pend []*pendingEntry
	for _, p := range g.pending {
		pend = append(pend, p)
	}
	sort.Slice(pend, func(a, b int) bool { return pend[a].id.less(pend[b].id) })

	if len(args) == 3 {
		// Summary form.
		arrayHdr(w, 4)
		intReply(w, int64(len(pend)))
		if len(pend) == 0 {
			nilBulk(w)
			nilBulk(w)
		} else {
			bulk(w, pend[0].id.String())
			bulk(w, pend[len(pend)-1].id.String())
		}
		counts := map[string]int64{}
		for _, p := range pend {
			counts[p.consumer]++
		}
		names := make([]string, 0, len(counts))
		for n := range counts {
			names = append(names, n)
		}
		sort.Strings(names)
		arrayHdr(w, len(names))
		for _, n := range names {
			arrayHdr(w, 2)
			bulk(w, n)
			bulk(w, strconv.FormatInt(counts[n], 10))
		}
		return
	}
	// Extended: [IDLE ms] start end count [consumer]
	i := 3
	var idleMin int64 = -1
	if strings.EqualFold(args[i], "IDLE") {
		if i+1 >= len(args) {
			syntaxErr(w)
			return
		}
		n, err := strconv.ParseInt(args[i+1], 10, 64)
		if err != nil || n < 0 {
			intErr(w)
			return
		}
		idleMin = n
		i += 2
	}
	if len(args)-i < 3 {
		syntaxErr(w)
		return
	}
	lo, loEx, err1 := parseRangeBound(args[i], true)
	hi, hiEx, err2 := parseRangeBound(args[i+1], false)
	count, err3 := strconv.ParseInt(args[i+2], 10, 64)
	if err1 != nil || err2 != nil {
		errReply(w, "Invalid stream ID specified as stream command argument")
		return
	}
	if err3 != nil || count < 0 {
		intErr(w)
		return
	}
	consumer := ""
	if len(args)-i > 3 {
		consumer = args[i+3]
	}
	now := time.Now()
	var out []*pendingEntry
	for _, p := range pend {
		if p.id.less(lo) || (loEx && p.id == lo) || hi.less(p.id) || (hiEx && p.id == hi) {
			continue
		}
		if consumer != "" && p.consumer != consumer {
			continue
		}
		if idleMin >= 0 && now.Sub(p.delivered).Milliseconds() < idleMin {
			continue
		}
		out = append(out, p)
		if int64(len(out)) >= count {
			break
		}
	}
	arrayHdr(w, len(out))
	for _, p := range out {
		arrayHdr(w, 4)
		bulk(w, p.id.String())
		bulk(w, p.consumer)
		intReply(w, now.Sub(p.delivered).Milliseconds())
		intReply(w, p.deliveries)
	}
}

func (s *server) cmdXInfo(cn *conn, w io.Writer, args []string) {
	sub := strings.ToUpper(args[1])
	if len(args) < 3 {
		arity(w, "XINFO "+strings.ToLower(sub))
		return
	}
	e, ok := s.streamEntryOf(cn, w, args[2], false)
	if !ok {
		return
	}
	if e == nil {
		errReply(w, "no such key")
		return
	}
	sd := e.stream
	switch sub {
	case "STREAM":
		arrayHdr(w, 12)
		bulk(w, "length")
		intReply(w, int64(len(sd.entries)))
		bulk(w, "groups")
		intReply(w, int64(len(sd.groups)))
		bulk(w, "last-generated-id")
		if sd.hasLast {
			bulk(w, sd.last.String())
		} else {
			bulk(w, "0-0")
		}
		bulk(w, "first-entry")
		if len(sd.entries) > 0 {
			writeStreamEntry(w, sd.entries[0])
		} else {
			io.WriteString(w, "*-1\r\n")
		}
		bulk(w, "last-entry")
		if len(sd.entries) > 0 {
			writeStreamEntry(w, sd.entries[len(sd.entries)-1])
		} else {
			io.WriteString(w, "*-1\r\n")
		}
		bulk(w, "entries-added")
		intReply(w, int64(len(sd.entries)))
	case "GROUPS":
		names := make([]string, 0, len(sd.groups))
		for n := range sd.groups {
			names = append(names, n)
		}
		sort.Strings(names)
		arrayHdr(w, len(names))
		for _, n := range names {
			g := sd.groups[n]
			arrayHdr(w, 8)
			bulk(w, "name")
			bulk(w, g.name)
			bulk(w, "consumers")
			intReply(w, int64(len(g.consumers)))
			bulk(w, "pending")
			intReply(w, int64(len(g.pending)))
			bulk(w, "last-delivered-id")
			bulk(w, g.last.String())
		}
	default:
		errReply(w, fmt.Sprintf("unknown subcommand '%s'. Try XINFO HELP.", args[1]))
	}
}

// cmdXAutoClaim: XAUTOCLAIM key group consumer min-idle-time start
// [COUNT count] [JUSTID]. Scans pending entries from start (COUNT caps
// entries scanned, default 100); entries idle at least min-idle-time are
// claimed by consumer (delivery time/count updated). Pending entries
// whose stream entry was deleted are removed and reported in the third
// reply element (Redis 7 form). Reply cursor is the next unscanned
// pending ID, or 0-0 when the scan wrapped.
func (s *server) cmdXAutoClaim(cn *conn, w io.Writer, args []string) {
	key, group, consumer := args[1], args[2], args[3]
	minIdle, err := strconv.ParseInt(args[4], 10, 64)
	if err != nil || minIdle < 0 {
		errReply(w, "Invalid min-idle-time argument for XAUTOCLAIM")
		return
	}
	start, err := parseStreamID(args[5])
	if args[5] == "-" {
		start, err = streamID{}, nil
	}
	if err != nil {
		errReply(w, "Invalid start ID specified as stream command argument")
		return
	}
	count := int64(100)
	justID := false
	for i := 6; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "COUNT":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n <= 0 {
				errReply(w, "value is not an integer or out of range")
				return
			}
			count = n
			i++
		case "JUSTID":
			justID = true
		default:
			syntaxErr(w)
			return
		}
	}
	e, ok := s.streamEntryOf(cn, w, key, false)
	if !ok {
		return
	}
	if e == nil || e.stream.groups[group] == nil {
		errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s' in XAUTOCLAIM with GROUP option", key, group))
		return
	}
	g := e.stream.groups[group]
	g.consumers[consumer] = true
	byID := map[string]streamEntry{}
	for _, en := range e.stream.entries {
		byID[en.id.String()] = en
	}
	var pend []*pendingEntry
	for _, p := range g.pending {
		if !p.id.less(start) {
			pend = append(pend, p)
		}
	}
	sort.Slice(pend, func(a, b int) bool { return pend[a].id.less(pend[b].id) })
	now := time.Now()
	var claimed []streamEntry
	var deleted []string
	scanned := int64(0)
	next := "0-0"
	for idx, p := range pend {
		if scanned >= count {
			next = pend[idx].id.String()
			break
		}
		scanned++
		en, exists := byID[p.id.String()]
		if !exists {
			delete(g.pending, p.id.String())
			deleted = append(deleted, p.id.String())
			continue
		}
		if now.Sub(p.delivered).Milliseconds() < minIdle {
			continue
		}
		p.consumer = consumer
		p.delivered = now
		p.deliveries++
		claimed = append(claimed, en)
	}
	s.bump(cn.db, key)
	arrayHdr(w, 3)
	bulk(w, next)
	arrayHdr(w, len(claimed))
	for _, en := range claimed {
		if justID {
			bulk(w, en.id.String())
		} else {
			writeStreamEntry(w, en)
		}
	}
	arrayHdr(w, len(deleted))
	for _, id := range deleted {
		bulk(w, id)
	}
}

// cmdXClaim: XCLAIM key group consumer min-idle-time id [id ...]
// [IDLE ms] [TIME unix-ms] [RETRYCOUNT n] [FORCE] [JUSTID]. Claims the
// listed pending entries (FORCE creates pending entries for existing
// stream entries not yet delivered). Reply: claimed entries, or IDs
// with JUSTID; entries that no longer exist are omitted (and their
// pending record dropped).
func (s *server) cmdXClaim(cn *conn, w io.Writer, args []string) {
	key, group, consumer := args[1], args[2], args[3]
	minIdle, err := strconv.ParseInt(args[4], 10, 64)
	if err != nil || minIdle < 0 {
		errReply(w, "Invalid min-idle-time argument for XCLAIM")
		return
	}
	var ids []streamID
	var idleMs, timeMs, retry int64 = -1, -1, -1
	force, justID := false, false
	i := 5
	for ; i < len(args); i++ {
		switch strings.ToUpper(args[i]) {
		case "IDLE", "TIME", "RETRYCOUNT":
			if i+1 >= len(args) {
				syntaxErr(w)
				return
			}
			n, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || n < 0 {
				intErr(w)
				return
			}
			switch strings.ToUpper(args[i]) {
			case "IDLE":
				idleMs = n
			case "TIME":
				timeMs = n
			case "RETRYCOUNT":
				retry = n
			}
			i++
		case "FORCE":
			force = true
		case "JUSTID":
			justID = true
		default:
			id, err := parseStreamID(args[i])
			if err != nil || len(ids) > 0 && (idleMs >= 0 || timeMs >= 0 || retry >= 0 || force || justID) {
				syntaxErr(w)
				return
			}
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		arity(w, "XCLAIM")
		return
	}
	e, ok := s.streamEntryOf(cn, w, key, false)
	if !ok {
		return
	}
	if e == nil || e.stream.groups[group] == nil {
		errCode(w, "NOGROUP", fmt.Sprintf("No such key '%s' or consumer group '%s' in XCLAIM with GROUP option", key, group))
		return
	}
	g := e.stream.groups[group]
	g.consumers[consumer] = true
	byID := map[string]streamEntry{}
	for _, en := range e.stream.entries {
		byID[en.id.String()] = en
	}
	now := time.Now()
	delivered := now
	if idleMs >= 0 {
		delivered = now.Add(-time.Duration(idleMs) * time.Millisecond)
	}
	if timeMs >= 0 {
		delivered = time.UnixMilli(timeMs)
	}
	var claimed []streamEntry
	for _, id := range ids {
		en, exists := byID[id.String()]
		p := g.pending[id.String()]
		if !exists {
			if p != nil {
				delete(g.pending, id.String())
			}
			continue
		}
		if p == nil {
			if !force {
				continue
			}
			p = &pendingEntry{id: id, deliveries: 0}
			g.pending[id.String()] = p
		} else if now.Sub(p.delivered).Milliseconds() < minIdle {
			continue
		}
		p.consumer = consumer
		p.delivered = delivered
		if retry >= 0 {
			p.deliveries = retry
		} else {
			p.deliveries++
		}
		claimed = append(claimed, en)
	}
	s.bump(cn.db, key)
	arrayHdr(w, len(claimed))
	for _, en := range claimed {
		if justID {
			bulk(w, en.id.String())
		} else {
			writeStreamEntry(w, en)
		}
	}
}
