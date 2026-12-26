package imap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// v0.4.0 additions: ESEARCH (RFC 4731 RETURN MIN/MAX/ALL/COUNT),
// MOVE (RFC 6851), UIDPLUS COPYUID (RFC 4315; APPENDUID and UID
// EXPUNGE already existed), LIST-EXTENDED (RFC 5258 selection/return
// options, multiple patterns) and STATUS-in-LIST (RFC 5819).
// BODY[section] extraction lives in sections.go.

// ---- ESEARCH (RFC 4731) ----

// searchReturn is a parsed RETURN (...) option. present distinguishes
// "no RETURN option" (plain * SEARCH response) from RETURN with an
// empty or partial option list (* ESEARCH response).
type searchReturn struct {
	present bool
	min     bool
	max     bool
	all     bool
	count   bool
}

// parseSearchReturn extracts a leading "RETURN (MIN MAX ALL COUNT)"
// from SEARCH criteria. SAVE is not implemented and, like any other
// unknown return option, is an error so the caller replies BAD
// instead of silently ignoring it. Returns the remaining criteria.
func parseSearchReturn(criteria string) (searchReturn, string, error) {
	var sr searchReturn
	rest := strings.TrimSpace(criteria)
	if len(rest) < len("RETURN") || !strings.EqualFold(rest[:len("RETURN")], "RETURN") {
		return sr, criteria, nil
	}
	after := rest[len("RETURN"):]
	if after != "" && after[0] != ' ' && after[0] != '\t' && after[0] != '(' {
		return sr, criteria, nil // e.g. a search key starting RETURN...
	}
	after = strings.TrimSpace(after)
	if !strings.HasPrefix(after, "(") {
		return sr, "", fmt.Errorf("RETURN requires a parenthesized option list")
	}
	end := matchingParen(after, 0)
	if end < 0 {
		return sr, "", fmt.Errorf("unterminated RETURN option list")
	}
	sr.present = true
	for _, opt := range strings.Fields(strings.ToUpper(after[1:end])) {
		switch opt {
		case "MIN":
			sr.min = true
		case "MAX":
			sr.max = true
		case "ALL":
			sr.all = true
		case "COUNT":
			sr.count = true
		default:
			return sr, "", fmt.Errorf("unsupported SEARCH RETURN option %q", opt)
		}
	}
	return sr, strings.TrimSpace(after[end+1:]), nil
}

// esearchLine renders the untagged ESEARCH response. hits are the
// matching sequence numbers (or UIDs for UID SEARCH) in ascending
// order. With no matches, MIN/MAX/ALL are omitted and COUNT (when
// requested) is 0, per RFC 4731.
func esearchLine(tag string, uidMode bool, sr searchReturn, hits []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "* ESEARCH (TAG %q)", tag)
	if uidMode {
		b.WriteString(" UID")
	}
	if len(hits) > 0 {
		if sr.min {
			fmt.Fprintf(&b, " MIN %d", hits[0])
		}
		if sr.max {
			fmt.Fprintf(&b, " MAX %d", hits[len(hits)-1])
		}
		if sr.all {
			b.WriteString(" ALL " + uidSetString(append([]int(nil), hits...)))
		}
	}
	if sr.count {
		fmt.Fprintf(&b, " COUNT %d", len(hits))
	}
	return b.String()
}

// ---- COPYUID / MOVE (RFC 4315 / RFC 6851) ----

// copyLocked copies the messages at seqs from box into dest,
// assigning fresh UIDs, and returns the source and destination UID
// sets in copy order. Caller holds st.mu.
func copyLocked(box, dest *mailboxState, seqs []int) (srcUIDs, destUIDs []int) {
	for _, seq := range seqs {
		src := box.msgs[seq-1]
		cp := src.copy()
		cp.uid = dest.uidNext
		dest.uidNext++
		cp.flags[`\Recent`] = true
		dest.bumpLocked(&cp)
		dest.msgs = append(dest.msgs, &cp)
		srcUIDs = append(srcUIDs, src.uid)
		destUIDs = append(destUIDs, cp.uid)
	}
	return srcUIDs, destUIDs
}

func copyUIDCode(dest *mailboxState, srcUIDs, destUIDs []int) string {
	return fmt.Sprintf("[COPYUID %d %s %s]", dest.uidValidity,
		uidSetString(append([]int(nil), srcUIDs...)),
		uidSetString(append([]int(nil), destUIDs...)))
}

// doCopy implements COPY / UID COPY with the UIDPLUS COPYUID
// response code in the tagged OK. Copying an empty UID set is a
// successful no-op without COPYUID (there is nothing to report).
func (s *session) doCopy(tag, rest string, uidMode bool) {
	spec, rem := splitFirst(rest)
	name, _ := parseMailboxArg(rem)
	if spec == "" || name == "" {
		s.line("%s BAD COPY requires a sequence set and mailbox", tag)
		return
	}
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		s.st.mu.Unlock()
		s.line("%s NO no mailbox selected", tag)
		return
	}
	dest, ok := s.st.boxes[boxKey(name)]
	if !ok {
		s.st.mu.Unlock()
		s.line("%s NO [TRYCREATE] mailbox does not exist", tag)
		return
	}
	seqs := resolveSeqs(box, spec, uidMode)
	if seqs == nil {
		s.st.mu.Unlock()
		s.line("%s BAD invalid sequence set", tag)
		return
	}
	srcUIDs, destUIDs := copyLocked(box, dest, seqs)
	code := ""
	if len(srcUIDs) > 0 {
		code = " " + copyUIDCode(dest, srcUIDs, destUIDs)
	}
	s.st.broadcastLocked()
	s.st.mu.Unlock()
	s.line("%s OK%s COPY completed", tag, code)
}

// doMove implements MOVE / UID MOVE (RFC 6851): copy to the
// destination, then expunge exactly the moved messages from the
// selected mailbox (whether or not they are \Deleted), atomically
// under the store lock. The COPYUID code goes in an untagged OK
// before the EXPUNGE (or, for QRESYNC sessions, VANISHED) responses,
// as RFC 6851 requires; the tagged OK carries no COPYUID.
func (s *session) doMove(tag, rest string, uidMode bool) {
	spec, rem := splitFirst(rest)
	name, _ := parseMailboxArg(rem)
	if spec == "" || name == "" {
		s.line("%s BAD MOVE requires a sequence set and mailbox", tag)
		return
	}
	if s.readOnly {
		s.line("%s NO mailbox is read-only", tag)
		return
	}
	s.st.mu.Lock()
	box := s.selectedBox()
	if box == nil {
		s.st.mu.Unlock()
		s.line("%s NO no mailbox selected", tag)
		return
	}
	dest, ok := s.st.boxes[boxKey(name)]
	if !ok {
		s.st.mu.Unlock()
		s.line("%s NO [TRYCREATE] mailbox does not exist", tag)
		return
	}
	seqs := resolveSeqs(box, spec, uidMode)
	if seqs == nil {
		s.st.mu.Unlock()
		s.line("%s BAD invalid sequence set", tag)
		return
	}
	// Copy first (also correct when dest is the selected mailbox:
	// the copies get fresh UIDs and only the originals, identified
	// by UID below, are expunged).
	srcUIDs, destUIDs := copyLocked(box, dest, seqs)
	code := ""
	if len(srcUIDs) > 0 {
		code = copyUIDCode(dest, srcUIDs, destUIDs)
	}
	moved := map[int]bool{}
	for _, uid := range srcUIDs {
		moved[uid] = true
	}
	var lines []string
	var vanished []int
	kept := box.msgs[:0]
	seq := 0
	for _, m := range box.msgs {
		seq++
		if moved[m.uid] {
			box.highestModSeq++
			box.expunged = append(box.expunged, expungedRec{uid: m.uid, modseq: box.highestModSeq})
			if s.qresync {
				vanished = append(vanished, m.uid)
			} else {
				lines = append(lines, fmt.Sprintf("* %d EXPUNGE", seq))
			}
			seq--
			continue
		}
		kept = append(kept, m)
	}
	if len(vanished) > 0 {
		lines = append(lines, "* VANISHED "+uidSetString(vanished))
	}
	for i := len(kept); i < len(box.msgs); i++ {
		box.msgs[i] = nil
	}
	box.msgs = kept
	s.lastExists, s.lastRecent, _ = counts(box)
	if s.condstore || s.qresync {
		s.lastModSeq = box.highestModSeq
	}
	s.st.broadcastLocked()
	s.st.mu.Unlock()
	if code != "" {
		s.line("* OK %s", code)
	}
	for _, l := range lines {
		s.line("%s", l)
	}
	s.line("%s OK MOVE completed", tag)
}

// ---- LIST-EXTENDED / STATUS-in-LIST (RFC 5258 / RFC 5819) ----

// statusItems renders STATUS data items for box. want is the
// requested item list (upper-case); empty means the RFC 3501
// defaults. Unknown items are ignored here; callers that must
// reject them validate first. Caller holds st.mu (or box is a copy).
func statusItems(box *mailboxState, want []string) []string {
	exists, recent, unseen := counts(box)
	size := 0
	for _, m := range box.msgs {
		size += len(m.body)
	}
	values := map[string]int64{
		"MESSAGES":      int64(exists),
		"RECENT":        int64(recent),
		"UIDNEXT":       int64(box.uidNext),
		"UIDVALIDITY":   int64(box.uidValidity),
		"UNSEEN":        int64(unseen),
		"HIGHESTMODSEQ": int64(box.highestModSeq),
		"SIZE":          int64(size),
	}
	if len(want) == 0 {
		want = []string{"MESSAGES", "RECENT", "UIDNEXT", "UIDVALIDITY", "UNSEEN"}
	}
	var items []string
	for _, key := range want {
		if v, ok := values[key]; ok {
			items = append(items, fmt.Sprintf("%s %d", key, v))
		}
	}
	return items
}

var knownStatusItems = map[string]bool{
	"MESSAGES": true, "RECENT": true, "UIDNEXT": true,
	"UIDVALIDITY": true, "UNSEEN": true, "HIGHESTMODSEQ": true,
	"SIZE": true,
}

// listOptions is a parsed LIST-EXTENDED command: selection options
// before the reference, one or more patterns, and RETURN options.
type listOptions struct {
	subscribedOnly   bool // selection SUBSCRIBED
	recursiveMatch   bool // selection RECURSIVEMATCH
	returnSubscribed bool
	returnChildren   bool
	statusWant       []string // nil: no STATUS return option
}

// doList implements LIST and LSUB, including RFC 5258 extended form:
//
//	LIST (SUBSCRIBED RECURSIVEMATCH) "" "INBOX/%" RETURN (CHILDREN STATUS (MESSAGES UNSEEN))
//	LIST "" ("INBOX" "Archive")
//
// LSUB is LIST restricted to subscribed mailboxes. Subscriptions
// are tracked per mailbox (INBOX starts subscribed; SUBSCRIBE /
// UNSUBSCRIBE change it). REMOTE is accepted as a selection option
// and matches nothing extra (there are no remote mailboxes here);
// unknown selection/return options are BAD, per RFC 5258.
func (s *session) doList(tag, cmd, rest string) {
	opts, ref, patterns, err := parseListArgs(rest)
	if err != nil {
		s.line("%s BAD %s", tag, err)
		return
	}
	if cmd == "LSUB" {
		opts.subscribedOnly = true
	}
	if len(patterns) == 1 && patterns[0] == "" {
		s.line(`* %s (\Noselect) "/" ""`, cmd)
		s.line("%s OK %s completed", tag, cmd)
		return
	}
	type entry struct {
		name       string
		subscribed bool
		exists     bool
		status     []string
	}
	s.st.mu.Lock()
	names := make([]string, 0, len(s.st.boxes))
	for _, box := range s.st.boxes {
		names = append(names, box.name)
	}
	sortBoxNames(names)
	matched := map[string]bool{}
	var entries []entry
	addEntry := func(name string, box *mailboxState) {
		if matched[boxKey(name)] {
			return
		}
		matched[boxKey(name)] = true
		e := entry{name: name, exists: box != nil}
		if box != nil {
			e.subscribed = box.subscribed
			if opts.statusWant != nil {
				e.status = statusItems(box, opts.statusWant)
			}
		}
		entries = append(entries, e)
	}
	for _, pattern := range patterns {
		full := pattern
		if ref != "" {
			full = ref + pattern
		}
		for _, name := range names {
			box := s.st.boxes[boxKey(name)]
			if !matchPattern(full, name) {
				continue
			}
			if opts.subscribedOnly && !box.subscribed {
				// RECURSIVEMATCH: still report ancestors of a
				// subscribed descendant below; the mailbox
				// itself is only reported if subscribed.
				continue
			}
			addEntry(name, box)
		}
		if opts.subscribedOnly && opts.recursiveMatch {
			// Report each ancestor of a subscribed mailbox that
			// matches the pattern's parent scope, so clients can
			// walk down to it. Ancestors that are not mailboxes
			// themselves get \NonExistent.
			for _, name := range names {
				box := s.st.boxes[boxKey(name)]
				if !box.subscribed || !matchPattern(full, name) {
					continue
				}
				for parent := parentBox(name); parent != ""; parent = parentBox(parent) {
					addEntry(parent, s.st.boxes[boxKey(parent)])
				}
			}
		}
	}
	// Children computation needs the full name list.
	hasChildren := map[string]bool{}
	for _, name := range names {
		if p := parentBox(name); p != "" {
			hasChildren[boxKey(p)] = true
		}
	}
	s.st.mu.Unlock()
	sort.SliceStable(entries, func(i, j int) bool {
		return boxNameLess(entries[i].name, entries[j].name)
	})
	for _, e := range entries {
		var attrs []string
		if !e.exists {
			attrs = append(attrs, `\NonExistent`)
		}
		if hasChildren[boxKey(e.name)] {
			attrs = append(attrs, `\HasChildren`)
		} else {
			attrs = append(attrs, `\HasNoChildren`)
		}
		if (opts.returnSubscribed || opts.subscribedOnly) && e.subscribed {
			attrs = append(attrs, `\Subscribed`)
		}
		s.line(`* %s (%s) "/" %s`, cmd, strings.Join(attrs, " "), strconv.Quote(e.name))
		if e.status != nil {
			s.line("* STATUS %s (%s)", strconv.Quote(e.name), strings.Join(e.status, " "))
		}
	}
	s.line("%s OK %s completed", tag, cmd)
}

func parentBox(name string) string {
	if i := strings.LastIndex(name, "/"); i > 0 {
		return name[:i]
	}
	return ""
}

func boxNameLess(a, b string) bool {
	if a == "INBOX" {
		return b != "INBOX"
	}
	if b == "INBOX" {
		return false
	}
	return a < b
}

func sortBoxNames(names []string) {
	sort.Slice(names, func(i, j int) bool { return boxNameLess(names[i], names[j]) })
}

// parseListArgs parses the arguments after LIST/LSUB.
func parseListArgs(rest string) (listOptions, string, []string, error) {
	var opts listOptions
	rest = strings.TrimSpace(rest)
	// Optional selection options: "(SUBSCRIBED RECURSIVEMATCH REMOTE)".
	if strings.HasPrefix(rest, "(") {
		end := matchingParen(rest, 0)
		if end < 0 {
			return opts, "", nil, fmt.Errorf("unterminated LIST selection options")
		}
		for _, opt := range strings.Fields(strings.ToUpper(rest[1:end])) {
			switch opt {
			case "SUBSCRIBED":
				opts.subscribedOnly = true
			case "RECURSIVEMATCH":
				opts.recursiveMatch = true
			case "REMOTE":
				// Accepted; no remote mailboxes in this subset.
			default:
				return opts, "", nil, fmt.Errorf("unsupported LIST selection option %q", opt)
			}
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	ref, rem := parseMailboxArg(rest)
	if ref == "" && !strings.HasPrefix(rest, `""`) {
		return opts, "", nil, fmt.Errorf("LIST requires a reference and pattern")
	}
	rem = strings.TrimSpace(rem)
	// Pattern: a single mailbox name or "(pattern pattern ...)".
	var patterns []string
	if strings.HasPrefix(rem, "(") {
		end := matchingParen(rem, 0)
		if end < 0 {
			return opts, "", nil, fmt.Errorf("unterminated LIST pattern list")
		}
		inner := strings.TrimSpace(rem[1:end])
		for inner != "" {
			var p string
			p, inner = parseMailboxArg(inner)
			if p == "" {
				return opts, "", nil, fmt.Errorf("malformed LIST pattern list")
			}
			patterns = append(patterns, p)
			inner = strings.TrimSpace(inner)
		}
		rem = strings.TrimSpace(rem[end+1:])
	} else {
		var p string
		p, rem = parseMailboxArg(rem)
		patterns = []string{p}
		rem = strings.TrimSpace(rem)
	}
	if len(patterns) == 0 {
		return opts, "", nil, fmt.Errorf("LIST requires a pattern")
	}
	// Optional RETURN (SUBSCRIBED CHILDREN STATUS (items...)).
	if rem != "" {
		if len(rem) < len("RETURN") || !strings.EqualFold(rem[:len("RETURN")], "RETURN") {
			return opts, "", nil, fmt.Errorf("malformed LIST arguments")
		}
		rem = strings.TrimSpace(rem[len("RETURN"):])
		if !strings.HasPrefix(rem, "(") {
			return opts, "", nil, fmt.Errorf("LIST RETURN requires a parenthesized option list")
		}
		end := matchingParen(rem, 0)
		if end < 0 || strings.TrimSpace(rem[end+1:]) != "" {
			return opts, "", nil, fmt.Errorf("malformed LIST RETURN options")
		}
		inner := strings.TrimSpace(rem[1:end])
		for inner != "" {
			word, tail := splitFirst(inner)
			switch strings.ToUpper(word) {
			case "SUBSCRIBED":
				opts.returnSubscribed = true
				inner = tail
			case "CHILDREN":
				opts.returnChildren = true
				inner = tail
			case "STATUS":
				tail = strings.TrimSpace(tail)
				if !strings.HasPrefix(tail, "(") {
					return opts, "", nil, fmt.Errorf("LIST RETURN STATUS requires an item list")
				}
				e2 := matchingParen(tail, 0)
				if e2 < 0 {
					return opts, "", nil, fmt.Errorf("unterminated LIST RETURN STATUS item list")
				}
				opts.statusWant = strings.Fields(strings.ToUpper(tail[1:e2]))
				for _, item := range opts.statusWant {
					if !knownStatusItems[item] {
						return opts, "", nil, fmt.Errorf("unsupported STATUS item %q", item)
					}
				}
				inner = strings.TrimSpace(tail[e2+1:])
			default:
				return opts, "", nil, fmt.Errorf("unsupported LIST RETURN option %q", word)
			}
		}
	}
	return opts, ref, patterns, nil
}
