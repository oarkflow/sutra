package quic

import (
	"errors"
	"fmt"
	"strings"
)

// QPACK Huffman coding (RFC 7541 Appendix B, used by RFC 9204 §4.1.2)
// and the QPACK dynamic table with encoder/decoder streams
// (RFC 9204 §2, §4.2, §4.3, §4.4).
//
// Honest limits: the encoder only references dynamic entries the peer
// has already acknowledged (known-received count), so field sections
// it produces never block the peer; the decoder does support blocked
// streams up to the advertised limit, queueing the header block until
// the encoder-stream inserts arrive. Entries are inserted for
// non-sensitive fields only (no authorization/cookie), one insert per
// field section occurrence, with eviction by capacity. There is no
// duplicate-instruction generation (the decoder accepts it), and
// post-base indexed/literal forms are decoded but never generated.

const (
	qpackTableCapacity  = 4096 // advertised QPACK_MAX_TABLE_CAPACITY
	qpackBlockedStreams = 16   // advertised QPACK_BLOCKED_STREAMS
)

// --- Huffman ---

type huffmanNode struct {
	child [2]int32 // node indices, -1 = none
	sym   int32    // >=0 at leaves
}

var huffmanTree []huffmanNode

func init() {
	huffmanTree = []huffmanNode{{child: [2]int32{-1, -1}, sym: -1}}
	insert := func(sym int, code uint32, length uint8) {
		node := 0
		for i := int(length) - 1; i >= 0; i-- {
			bit := (code >> uint(i)) & 1
			if huffmanTree[node].child[bit] < 0 {
				huffmanTree[node].child[bit] = int32(len(huffmanTree))
				huffmanTree = append(huffmanTree, huffmanNode{child: [2]int32{-1, -1}, sym: -1})
			}
			node = int(huffmanTree[node].child[bit])
		}
		huffmanTree[node].sym = int32(sym)
	}
	for sym := 0; sym < 256; sym++ {
		insert(sym, huffmanCodes[sym], huffmanCodeLens[sym])
	}
	insert(256, 0x3fffffff, 30) // EOS
}

// huffmanDecode decodes an RFC 7541 Huffman-coded string. Padding must
// be all ones and shorter than 8 bits; an EOS symbol in the data is
// an error, as RFC 7541 §5.2 requires.
func huffmanDecode(b []byte) (string, error) {
	var out []byte
	node := 0
	bitsSinceSymbol := 0
	for _, c := range b {
		for i := 7; i >= 0; i-- {
			bit := (c >> uint(i)) & 1
			next := huffmanTree[node].child[bit]
			if next < 0 {
				return "", errors.New("qpack: invalid Huffman code")
			}
			node = int(next)
			bitsSinceSymbol++
			if huffmanTree[node].sym >= 0 {
				if huffmanTree[node].sym == 256 {
					return "", errors.New("qpack: EOS symbol in Huffman string")
				}
				out = append(out, byte(huffmanTree[node].sym))
				node = 0
				bitsSinceSymbol = 0
			}
		}
	}
	if node != 0 {
		// Remaining bits must be a prefix of EOS (all ones) and < 8.
		if bitsSinceSymbol >= 8 {
			return "", errors.New("qpack: Huffman padding too long")
		}
		// Walk the all-ones path from the root for bitsSinceSymbol
		// steps and confirm we land on the same node: that proves the
		// trailing bits were all ones.
		n := 0
		for i := 0; i < bitsSinceSymbol; i++ {
			n = int(huffmanTree[n].child[1])
			if n < 0 {
				return "", errors.New("qpack: invalid Huffman padding")
			}
		}
		if n != node {
			return "", errors.New("qpack: Huffman padding is not all ones")
		}
	}
	return string(out), nil
}

// huffmanEncode encodes s, padding the final byte with ones (the EOS
// prefix). Returns nil if Huffman would not shrink the string, so
// callers can fall back to a raw string.
func huffmanEncode(s string) []byte {
	bits := 0
	for i := 0; i < len(s); i++ {
		bits += int(huffmanCodeLens[s[i]])
	}
	if (bits+7)/8 >= len(s) && len(s) > 0 {
		return nil
	}
	out := make([]byte, 0, (bits+7)/8)
	var acc uint64
	var nbits uint
	for i := 0; i < len(s); i++ {
		acc = acc<<huffmanCodeLens[s[i]] | uint64(huffmanCodes[s[i]])
		nbits += uint(huffmanCodeLens[s[i]])
		for nbits >= 8 {
			nbits -= 8
			out = append(out, byte(acc>>nbits))
		}
		acc &= (1 << nbits) - 1
	}
	if nbits > 0 {
		pad := 8 - nbits
		out = append(out, byte(acc<<pad|((1<<pad)-1)))
	}
	return out
}

// appendQPACKStringMaybeHuffman encodes a string literal with a
// prefixBits-wide length prefix whose top bit is the Huffman flag
// (the length occupies prefixBits-1... no: RFC 9204 string literals
// are H bit + length in the remaining prefix bits; callers pass the
// total prefix width including H, e.g. 8 for a plain string literal
// byte, 6 for insert-with-literal-name where pattern is 01).
func appendQPACKStringPrefixed(b []byte, pattern byte, prefixBits uint, s string) []byte {
	if enc := huffmanEncode(s); enc != nil {
		b = appendPrefixedInt(b, pattern|(1<<(prefixBits-1)), prefixBits-1, uint64(len(enc)))
		return append(b, enc...)
	}
	b = appendPrefixedInt(b, pattern, prefixBits-1, uint64(len(s)))
	return append(b, s...)
}

// parseQPACKStringPrefixed parses a string literal whose first byte
// carries pattern bits above a (prefixBits) field: H is the top bit
// of that field, length is the rest.
func parseQPACKStringPrefixed(b []byte, prefixBits uint) (string, int, error) {
	if len(b) == 0 {
		return "", 0, errors.New("qpack: truncated string")
	}
	huffman := b[0]&(1<<(prefixBits-1)) != 0
	l, n, err := parsePrefixedInt(b, prefixBits-1)
	if err != nil {
		return "", 0, err
	}
	if l > uint64(len(b)-n) {
		return "", 0, errors.New("qpack: truncated string")
	}
	raw := b[n : n+int(l)]
	if huffman {
		s, err := huffmanDecode(raw)
		return s, n + int(l), err
	}
	return string(raw), n + int(l), nil
}

// --- dynamic table ---

type qpackDynTable struct {
	entries   []hpackField // oldest first
	capacity  int
	size      int
	dropped   uint64 // entries evicted; absolute index of entries[0]
	insertCnt uint64 // total inserts ever (== dropped + len(entries))
}

func qpackEntrySize(f hpackField) int { return len(f.name) + len(f.value) + 32 }

func (t *qpackDynTable) setCapacity(capacity int) {
	t.capacity = capacity
	t.evict()
}

func (t *qpackDynTable) evict() {
	for t.size > t.capacity && len(t.entries) > 0 {
		t.size -= qpackEntrySize(t.entries[0])
		t.entries = t.entries[1:]
		t.dropped++
	}
}

// insert adds an entry, evicting oldest entries to fit. An entry
// larger than capacity empties the table and is not inserted
// (RFC 9204 §4.3.1 allows this; insert count still advances? No:
// if it cannot fit, the encoder must not insert it. We report false
// and do not count it. The decoder side uses insertForce because a
// peer insert always counts.)
func (t *qpackDynTable) insert(f hpackField) bool {
	if qpackEntrySize(f) > t.capacity {
		return false
	}
	t.entries = append(t.entries, f)
	t.size += qpackEntrySize(f)
	t.insertCnt++
	t.evict()
	return true
}

func (t *qpackDynTable) insertForce(f hpackField) {
	t.entries = append(t.entries, f)
	t.size += qpackEntrySize(f)
	t.insertCnt++
	t.evict()
}

// at returns the entry with the given absolute index.
func (t *qpackDynTable) at(abs uint64) (hpackField, bool) {
	if abs < t.dropped || abs >= t.insertCnt {
		return hpackField{}, false
	}
	return t.entries[abs-t.dropped], true
}

// findExact returns the newest absolute index with exact name+value.
func (t *qpackDynTable) findExact(f hpackField) (uint64, bool) {
	for i := len(t.entries) - 1; i >= 0; i-- {
		if t.entries[i] == f {
			return t.dropped + uint64(i), true
		}
	}
	return 0, false
}

func (t *qpackDynTable) findName(name string) (uint64, bool) {
	for i := len(t.entries) - 1; i >= 0; i-- {
		if t.entries[i].name == name {
			return t.dropped + uint64(i), true
		}
	}
	return 0, false
}

// --- encoder ---

type qpackEncoder struct {
	table     qpackDynTable
	knownRecv uint64 // inserts the peer has acknowledged
	sentCap   bool   // capacity instruction sent
}

func newQPACKEncoder() *qpackEncoder { return &qpackEncoder{} }

// setPeerCapacity applies the peer's QPACK_MAX_TABLE_CAPACITY setting.
func (e *qpackEncoder) setPeerCapacity(capacity int) {
	if capacity > qpackTableCapacity {
		capacity = qpackTableCapacity
	}
	e.table.setCapacity(capacity)
}

// onInsertCountIncrement processes a decoder-stream Insert Count
// Increment instruction.
func (e *qpackEncoder) onInsertCountIncrement(inc uint64) {
	e.knownRecv += inc
	if e.knownRecv > e.table.insertCnt {
		e.knownRecv = e.table.insertCnt
	}
}

// onSectionAck processes a decoder-stream Section Acknowledgment: the
// peer has the entries referenced by that section. ric is the
// required insert count we recorded for the stream.
func (e *qpackEncoder) onSectionAck(ric uint64) {
	if ric > e.knownRecv {
		e.knownRecv = ric
	}
}

func qpackSensitive(name string) bool {
	switch strings.ToLower(name) {
	case "authorization", "cookie", "set-cookie":
		return true
	}
	return false
}

// encode produces a field section plus any encoder-stream instructions
// that must be sent (on the encoder stream) for future sections.
// Only entries below knownRecv are referenced, so the section never
// blocks at the peer. Returns the section, encoder instructions, and
// the required insert count of the section.
func (e *qpackEncoder) encode(fields []hpackField) (section, instructions []byte, ric uint64) {
	if e.table.capacity == 0 {
		return qpackEncode(fields), nil, 0
	}
	if !e.sentCap {
		e.sentCap = true
		instructions = appendPrefixedInt(instructions, 0x20, 5, uint64(e.table.capacity))
	}
	// First pass: insert new non-sensitive fields so later sections
	// can reference them once acknowledged.
	for _, f := range fields {
		if qpackSensitive(f.name) {
			continue
		}
		if _, ok := e.table.findExact(f); ok {
			continue
		}
		if !e.table.insert(f) {
			continue
		}
		// Insert With Literal Name: 01 H nameLen(5), name, value.
		instructions = appendQPACKStringPrefixed(instructions, 0x40, 6, f.name)
		instructions = appendQPACKStringPrefixed(instructions, 0x00, 8, f.value)
	}
	base := e.table.insertCnt
	var body []byte
	for _, f := range fields {
		if abs, ok := e.table.findExact(f); ok && abs < e.knownRecv {
			// Indexed, dynamic: 1 0 index(6), relative to base.
			body = appendPrefixedInt(body, 0x80, 6, base-1-abs)
			if abs+1 > ric {
				ric = abs + 1
			}
			continue
		}
		// Static exact match.
		exact, nameRef := -1, -1
		for i, ent := range qpackStaticTable {
			if ent.name == f.name {
				if ent.value == f.value {
					exact = i
					break
				}
				if nameRef < 0 {
					nameRef = i
				}
			}
		}
		switch {
		case exact >= 0:
			body = appendPrefixedInt(body, 0xc0, 6, uint64(exact))
		case nameRef >= 0:
			body = appendPrefixedInt(body, 0x50, 4, uint64(nameRef))
			body = appendQPACKStringPrefixed(body, 0x00, 8, f.value)
		default:
			// Literal With Literal Name: 001 N=0 H nameLen(3).
			body = appendQPACKStringPrefixed(body, 0x20, 4, f.name)
			body = appendQPACKStringPrefixed(body, 0x00, 8, f.value)
		}
	}
	// Prefix: Required Insert Count encoded modulo 2*maxEntries+1,
	// then S=0, DeltaBase = base - ric.
	maxEntries := uint64(e.table.capacity / 32)
	encRIC := uint64(0)
	if ric > 0 {
		encRIC = ric%(2*maxEntries+1) + 1
	}
	section = appendPrefixedInt(section, 0x00, 8, encRIC)
	section = appendPrefixedInt(section, 0x00, 7, base-ric)
	section = append(section, body...)
	return section, instructions, ric
}

// --- decoder ---

var errQPACKBlocked = errors.New("qpack: field section blocked on dynamic table inserts")

type qpackDecoder struct {
	table qpackDynTable
}

func newQPACKDecoder() *qpackDecoder {
	d := &qpackDecoder{}
	d.table.setCapacity(qpackTableCapacity)
	return d
}

// processEncoderInstructions consumes complete encoder-stream
// instructions from b, returning bytes consumed. A trailing partial
// instruction is left unconsumed. Returns the number of inserts made
// (for Insert Count Increment).
func (d *qpackDecoder) processEncoderInstructions(b []byte) (consumed int, inserts uint64, err error) {
	off := 0
	for off < len(b) {
		start := off
		c := b[off]
		switch {
		case c&0xe0 == 0x20: // Set Dynamic Table Capacity: 001 cap(5)
			capacity, n, err := parsePrefixedInt(b[off:], 5)
			if err != nil {
				return start, inserts, nil // partial
			}
			off += n
			if capacity > qpackTableCapacity {
				return off, inserts, fmt.Errorf("qpack: peer set capacity %d above advertised %d", capacity, qpackTableCapacity)
			}
			d.table.setCapacity(int(capacity))
		case c&0x80 != 0: // Insert With Name Reference: 1 T index(6)
			idx, n, err := parsePrefixedInt(b[off:], 6)
			if err != nil {
				return start, inserts, nil
			}
			val, m, err := parseQPACKStringPrefixed(b[off+n:], 8)
			if err != nil {
				return start, inserts, nil // may be partial; caller retries with more data
			}
			var name string
			if c&0x40 != 0 {
				if idx >= uint64(len(qpackStaticTable)) {
					return off, inserts, fmt.Errorf("qpack: static index %d out of range", idx)
				}
				name = qpackStaticTable[idx].name
			} else {
				// Relative index into dynamic table.
				if idx >= uint64(len(d.table.entries)) {
					return off, inserts, fmt.Errorf("qpack: dynamic name reference %d out of range", idx)
				}
				name = d.table.entries[len(d.table.entries)-1-int(idx)].name
			}
			off += n + m
			d.table.insertForce(hpackField{name, val})
			inserts++
		case c&0xc0 == 0x40: // Insert With Literal Name: 01 H nameLen(5)
			name, n, err := parseQPACKStringPrefixed(b[off:], 6)
			if err != nil {
				return start, inserts, nil
			}
			val, m, err := parseQPACKStringPrefixed(b[off+n:], 8)
			if err != nil {
				return start, inserts, nil
			}
			off += n + m
			d.table.insertForce(hpackField{name, val})
			inserts++
		case c&0xe0 == 0x00: // Duplicate: 000 index(5)
			idx, n, err := parsePrefixedInt(b[off:], 5)
			if err != nil {
				return start, inserts, nil
			}
			if idx >= uint64(len(d.table.entries)) {
				return off, inserts, fmt.Errorf("qpack: duplicate index %d out of range", idx)
			}
			off += n
			d.table.insertForce(d.table.entries[len(d.table.entries)-1-int(idx)])
			inserts++
		default:
			return off, inserts, fmt.Errorf("qpack: unknown encoder instruction 0x%02x", c)
		}
	}
	return off, inserts, nil
}

// processDecoderInstructions consumes decoder-stream instructions,
// reporting Section Acks (stream IDs) and Insert Count Increments.
func processDecoderInstructions(b []byte) (consumed int, sectionAcks []uint64, increment uint64, err error) {
	off := 0
	for off < len(b) {
		start := off
		c := b[off]
		switch {
		case c&0x80 != 0: // Section Acknowledgment: 1 streamID(7)
			id, n, err := parsePrefixedInt(b[off:], 7)
			if err != nil {
				return start, sectionAcks, increment, nil
			}
			off += n
			sectionAcks = append(sectionAcks, id)
		case c&0xc0 == 0x40: // Stream Cancellation: 01 streamID(6)
			_, n, err := parsePrefixedInt(b[off:], 6)
			if err != nil {
				return start, sectionAcks, increment, nil
			}
			off += n
		case c&0xc0 == 0x00: // Insert Count Increment: 00 increment(6)
			inc, n, err := parsePrefixedInt(b[off:], 6)
			if err != nil {
				return start, sectionAcks, increment, nil
			}
			off += n
			increment += inc
		default:
			return off, sectionAcks, increment, fmt.Errorf("qpack: unknown decoder instruction 0x%02x", c)
		}
	}
	return off, sectionAcks, increment, nil
}

// decode decodes a field section against the dynamic table. If the
// required insert count exceeds the inserts received so far it
// returns errQPACKBlocked and the caller must retry after more
// encoder-stream data arrives.
func (d *qpackDecoder) decode(b []byte) ([]hpackField, uint64, error) {
	encRIC, n, err := parsePrefixedInt(b, 8)
	if err != nil {
		return nil, 0, err
	}
	b = b[n:]
	if len(b) == 0 {
		return nil, 0, errors.New("qpack: missing base")
	}
	sign := b[0]&0x80 != 0
	deltaBase, n, err := parsePrefixedInt(b, 7)
	if err != nil {
		return nil, 0, err
	}
	b = b[n:]
	// Reconstruct required insert count (RFC 9204 §4.5.1.1).
	maxEntries := uint64(d.table.capacity / 32)
	var ric uint64
	if encRIC != 0 {
		fullRange := 2*maxEntries + 1
		if encRIC > fullRange {
			return nil, 0, fmt.Errorf("qpack: encoded required insert count %d out of range", encRIC)
		}
		maxValue := d.table.insertCnt + maxEntries
		maxWrapped := (maxValue / fullRange) * fullRange
		ric = maxWrapped + encRIC - 1
		if ric > maxValue {
			if ric <= fullRange {
				return nil, 0, errors.New("qpack: required insert count underflow")
			}
			ric -= fullRange
		}
		if ric == 0 {
			return nil, 0, errors.New("qpack: required insert count reconstruction failed")
		}
	}
	if ric > d.table.insertCnt {
		return nil, ric, errQPACKBlocked
	}
	var base uint64
	if sign {
		if deltaBase+1 > ric {
			return nil, ric, errors.New("qpack: base underflow")
		}
		base = ric - deltaBase - 1
	} else {
		base = ric + deltaBase
	}
	dynAt := func(rel uint64) (hpackField, error) {
		// Relative index: 0 is the entry at base-1.
		if rel >= base {
			return hpackField{}, fmt.Errorf("qpack: dynamic index %d beyond base %d", rel, base)
		}
		f, ok := d.table.at(base - 1 - rel)
		if !ok {
			return hpackField{}, fmt.Errorf("qpack: dynamic entry %d evicted or missing", base-1-rel)
		}
		return f, nil
	}
	dynPostBase := func(idx uint64) (hpackField, error) {
		f, ok := d.table.at(base + idx)
		if !ok {
			return hpackField{}, fmt.Errorf("qpack: post-base dynamic entry %d missing", base+idx)
		}
		return f, nil
	}
	var fields []hpackField
	for len(b) > 0 {
		c := b[0]
		switch {
		case c&0x80 != 0: // Indexed Field Line: 1 T index(6)
			idx, n, err := parsePrefixedInt(b, 6)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			if c&0x40 != 0 {
				if idx >= uint64(len(qpackStaticTable)) {
					return nil, ric, fmt.Errorf("qpack: static index %d out of range", idx)
				}
				fields = append(fields, qpackStaticTable[idx])
			} else {
				f, err := dynAt(idx)
				if err != nil {
					return nil, ric, err
				}
				fields = append(fields, f)
			}
		case c&0xf0 == 0x10: // Indexed Field Line With Post-Base Index: 0001 index(4)
			idx, n, err := parsePrefixedInt(b, 4)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			f, err := dynPostBase(idx)
			if err != nil {
				return nil, ric, err
			}
			fields = append(fields, f)
		case c&0xc0 == 0x40: // Literal With Name Reference: 01 N T index(4)
			idx, n, err := parsePrefixedInt(b, 4)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			var name string
			if c&0x10 != 0 {
				if idx >= uint64(len(qpackStaticTable)) {
					return nil, ric, fmt.Errorf("qpack: static index %d out of range", idx)
				}
				name = qpackStaticTable[idx].name
			} else {
				f, err := dynAt(idx)
				if err != nil {
					return nil, ric, err
				}
				name = f.name
			}
			val, n, err := parseQPACKStringPrefixed(b, 8)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			fields = append(fields, hpackField{name, val})
		case c&0xf0 == 0x00: // Literal With Post-Base Name Reference: 0000 N index(3)
			idx, n, err := parsePrefixedInt(b, 3)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			f, err := dynPostBase(idx)
			if err != nil {
				return nil, ric, err
			}
			val, n, err := parseQPACKStringPrefixed(b, 8)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			fields = append(fields, hpackField{f.name, val})
		case c&0xe0 == 0x20: // Literal With Literal Name: 001 N H nameLen(3)
			name, n, err := parseQPACKStringPrefixed(b, 4)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			val, n, err := parseQPACKStringPrefixed(b, 8)
			if err != nil {
				return nil, ric, err
			}
			b = b[n:]
			fields = append(fields, hpackField{name, val})
		default:
			return nil, ric, fmt.Errorf("qpack: unsupported field line representation 0x%02x", c)
		}
	}
	return fields, ric, nil
}
