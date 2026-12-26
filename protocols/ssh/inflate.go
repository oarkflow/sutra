package ssh

// A resumable DEFLATE decoder (RFC 1951) for zlib packet compression.
//
// Why not compress/flate? SSH peers (OpenSSH) flush the zlib stream
// per packet with Z_PARTIAL_FLUSH: each packet's segment ends a
// deflate block but is not byte-aligned, so segments cannot be
// inflated standalone, and compress/flate's reader cannot pause at a
// packet boundary (a would-block input error is fatal to it). This
// decoder keeps its bit position and dictionary between packets and
// returns exactly one packet's payload per call.
//
// If input runs out mid-block (a peer that did not flush), the block
// is retried from its start when more input arrives; pending input
// is capped. Huffman decoding is the simple bit-by-bit canonical
// walk (puff-style): slower than table-driven inflate, but small and
// auditable, and compression is opt-in.

import (
	"errors"
	"fmt"
)

var errInflateNeedMore = errors.New("ssh: inflate needs more input")

type inflater struct {
	started bool
	in      []byte // compressed bytes not yet consumed into bitBuf
	bitBuf  uint32 // pending bits, LSB-first
	bitCnt  uint   // valid bits in bitBuf
	hist    []byte // dictionary + output of current packet
}

// decompress inflates one packet segment and returns its payload.
func (d *inflater) decompress(chunk []byte) ([]byte, error) {
	if !d.started {
		// Strip and validate the 2-byte zlib header (RFC 1950).
		if len(chunk) < 2 {
			return nil, errors.New("ssh: short zlib stream")
		}
		cmf, flg := chunk[0], chunk[1]
		if cmf&0x0f != 8 || (uint16(cmf)<<8|uint16(flg))%31 != 0 {
			return nil, errors.New("ssh: bad zlib header")
		}
		if flg&0x20 != 0 {
			return nil, errors.New("ssh: zlib preset dictionary not supported")
		}
		chunk = chunk[2:]
		d.started = true
	}
	d.in = append(d.in, chunk...)
	if len(d.in) > maxDecompressedPacket {
		return nil, errors.New("ssh: compressed input backlog too large")
	}
	outStart := len(d.hist)
	for {
		// Snapshot at the block boundary so an incomplete block can
		// be retried when the next packet arrives.
		snapIn := d.in
		snapBitBuf, snapBitCnt := d.bitBuf, d.bitCnt
		snapHist := len(d.hist)
		bfinal, err := d.decodeBlock()
		if err == errInflateNeedMore {
			d.in, d.bitBuf, d.bitCnt = snapIn, snapBitBuf, snapBitCnt
			d.hist = d.hist[:snapHist]
			break
		}
		if err != nil {
			return nil, err
		}
		if len(d.hist)-outStart > maxDecompressedPacket {
			return nil, errors.New("ssh: decompressed packet too large")
		}
		// Drop input bytes fully consumed before this block.
		// (decodeBlock leaves d.in at the first unconsumed byte;
		// snapIn shares the backing array, so nothing to copy.)
		if bfinal {
			// Stream end; a well-behaved peer sends no more
			// compressed packets. Reset for safety.
			d.started = false
			d.in = nil
			d.bitBuf, d.bitCnt = 0, 0
			break
		}
		// If no input bits remain, the next block header belongs to
		// the next packet.
		if d.bitCnt == 0 && len(d.in) == 0 {
			break
		}
	}
	out := append([]byte(nil), d.hist[outStart:]...)
	if len(d.hist) > 32768 {
		d.hist = append([]byte(nil), d.hist[len(d.hist)-32768:]...)
	}
	return out, nil
}

// bits returns the next n bits (n <= 16), LSB-first.
func (d *inflater) bits(n uint) (uint32, error) {
	for d.bitCnt < n {
		if len(d.in) == 0 {
			return 0, errInflateNeedMore
		}
		d.bitBuf |= uint32(d.in[0]) << d.bitCnt
		d.in = d.in[1:]
		d.bitCnt += 8
	}
	v := d.bitBuf & ((1 << n) - 1)
	d.bitBuf >>= n
	d.bitCnt -= n
	return v, nil
}

// decodeBlock decodes one deflate block, appending to d.hist.
func (d *inflater) decodeBlock() (bfinal bool, err error) {
	hdr, err := d.bits(3)
	if err != nil {
		return false, err
	}
	bfinal = hdr&1 != 0
	switch hdr >> 1 {
	case 0: // stored
		// Align to a byte boundary.
		if drop := d.bitCnt % 8; drop != 0 {
			if _, err := d.bits(drop); err != nil {
				return false, err
			}
		}
		// Remaining whole bytes in bitBuf come first.
		var prefix []byte
		for d.bitCnt >= 8 {
			prefix = append(prefix, byte(d.bitBuf))
			d.bitBuf >>= 8
			d.bitCnt -= 8
		}
		avail := append(prefix, d.in...)
		if len(avail) < 4 {
			return false, errInflateNeedMore
		}
		length := int(avail[0]) | int(avail[1])<<8
		nlength := int(avail[2]) | int(avail[3])<<8
		if length != nlength^0xffff {
			return false, errors.New("ssh: bad stored block length")
		}
		if len(avail) < 4+length {
			return false, errInflateNeedMore
		}
		d.hist = append(d.hist, avail[4:4+length]...)
		rest := avail[4+length:]
		d.in = append([]byte(nil), rest...)
		d.bitBuf, d.bitCnt = 0, 0
		return bfinal, nil
	case 1: // fixed Huffman
		lit, dist := fixedTables()
		return bfinal, d.decodeCompressed(lit, dist)
	case 2: // dynamic Huffman
		lit, dist, err := d.dynamicTables()
		if err != nil {
			return false, err
		}
		return bfinal, d.decodeCompressed(lit, dist)
	default:
		return false, errors.New("ssh: bad deflate block type")
	}
}

// huffman is a canonical Huffman code in puff form: counts per code
// length and symbols sorted by code.
type huffman struct {
	counts  [16]int
	symbols []int
}

func buildHuffman(lengths []int) (*huffman, error) {
	h := &huffman{}
	for _, l := range lengths {
		if l < 0 || l > 15 {
			return nil, errors.New("ssh: bad huffman code length")
		}
		h.counts[l]++
	}
	if h.counts[0] == len(lengths) {
		return nil, errors.New("ssh: empty huffman code")
	}
	// Check for over-subscription / incompleteness (puff logic).
	left := 1
	for len := 1; len <= 15; len++ {
		left <<= 1
		left -= h.counts[len]
		if left < 0 {
			return nil, errors.New("ssh: over-subscribed huffman code")
		}
	}
	offsets := [16]int{}
	for len := 1; len < 15; len++ {
		offsets[len+1] = offsets[len] + h.counts[len]
	}
	h.symbols = make([]int, len(lengths)-h.counts[0])
	for sym, l := range lengths {
		if l != 0 {
			h.symbols[offsets[l]] = sym
			offsets[l]++
		}
	}
	return h, nil
}

// decode reads one symbol.
func (d *inflater) decode(h *huffman) (int, error) {
	code, first, index := 0, 0, 0
	for length := 1; length <= 15; length++ {
		bit, err := d.bits(1)
		if err != nil {
			return 0, err
		}
		code |= int(bit)
		count := h.counts[length]
		if code-first < count {
			return h.symbols[index+(code-first)], nil
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	return 0, errors.New("ssh: bad huffman code")
}

var lengthBase = []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23,
	27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
var lengthExtra = []uint{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
	3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
var distBase = []int{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97,
	129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
	8193, 12289, 16385, 24577}
var distExtra = []uint{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
	7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}

func (d *inflater) decodeCompressed(lit, dist *huffman) error {
	for {
		sym, err := d.decode(lit)
		if err != nil {
			return err
		}
		switch {
		case sym < 256:
			d.hist = append(d.hist, byte(sym))
		case sym == 256:
			return nil
		default:
			idx := sym - 257
			if idx >= len(lengthBase) {
				return fmt.Errorf("ssh: bad length symbol %d", sym)
			}
			length := lengthBase[idx]
			if lengthExtra[idx] > 0 {
				extra, err := d.bits(lengthExtra[idx])
				if err != nil {
					return err
				}
				length += int(extra)
			}
			dsym, err := d.decode(dist)
			if err != nil {
				return err
			}
			if dsym >= len(distBase) {
				return fmt.Errorf("ssh: bad distance symbol %d", dsym)
			}
			distance := distBase[dsym]
			if distExtra[dsym] > 0 {
				extra, err := d.bits(distExtra[dsym])
				if err != nil {
					return err
				}
				distance += int(extra)
			}
			if distance > len(d.hist) {
				return errors.New("ssh: distance too far back")
			}
			start := len(d.hist) - distance
			for i := 0; i < length; i++ {
				d.hist = append(d.hist, d.hist[start+i])
			}
		}
		if len(d.hist) > maxDecompressedPacket+32768 {
			return errors.New("ssh: decompressed packet too large")
		}
	}
}

func fixedTables() (lit, dist *huffman) {
	litLengths := make([]int, 288)
	for i := 0; i < 144; i++ {
		litLengths[i] = 8
	}
	for i := 144; i < 256; i++ {
		litLengths[i] = 9
	}
	for i := 256; i < 280; i++ {
		litLengths[i] = 7
	}
	for i := 280; i < 288; i++ {
		litLengths[i] = 8
	}
	distLengths := make([]int, 32)
	for i := range distLengths {
		distLengths[i] = 5
	}
	lit, _ = buildHuffman(litLengths)
	dist, _ = buildHuffman(distLengths)
	return lit, dist
}

var codeLengthOrder = []int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

func (d *inflater) dynamicTables() (lit, dist *huffman, err error) {
	hlit, err := d.bits(5)
	if err != nil {
		return nil, nil, err
	}
	hdist, err := d.bits(5)
	if err != nil {
		return nil, nil, err
	}
	hclen, err := d.bits(4)
	if err != nil {
		return nil, nil, err
	}
	nlit := int(hlit) + 257
	ndist := int(hdist) + 1
	if nlit > 288 || ndist > 32 {
		return nil, nil, errors.New("ssh: bad dynamic huffman counts")
	}
	clLengths := make([]int, 19)
	for i := 0; i < int(hclen)+4; i++ {
		v, err := d.bits(3)
		if err != nil {
			return nil, nil, err
		}
		clLengths[codeLengthOrder[i]] = int(v)
	}
	cl, err := buildHuffman(clLengths)
	if err != nil {
		return nil, nil, err
	}
	lengths := make([]int, nlit+ndist)
	for i := 0; i < len(lengths); {
		sym, err := d.decode(cl)
		if err != nil {
			return nil, nil, err
		}
		switch {
		case sym < 16:
			lengths[i] = sym
			i++
		case sym == 16:
			if i == 0 {
				return nil, nil, errors.New("ssh: repeat with no previous length")
			}
			extra, err := d.bits(2)
			if err != nil {
				return nil, nil, err
			}
			for n := 3 + int(extra); n > 0; n-- {
				if i >= len(lengths) {
					return nil, nil, errors.New("ssh: code length overflow")
				}
				lengths[i] = lengths[i-1]
				i++
			}
		case sym == 17:
			extra, err := d.bits(3)
			if err != nil {
				return nil, nil, err
			}
			i += 3 + int(extra)
		case sym == 18:
			extra, err := d.bits(7)
			if err != nil {
				return nil, nil, err
			}
			i += 11 + int(extra)
		default:
			return nil, nil, fmt.Errorf("ssh: bad code length symbol %d", sym)
		}
		if i > len(lengths) {
			return nil, nil, errors.New("ssh: code length overflow")
		}
	}
	if lengths[256] == 0 {
		return nil, nil, errors.New("ssh: missing end-of-block code")
	}
	lit, err = buildHuffman(lengths[:nlit])
	if err != nil {
		return nil, nil, err
	}
	dist, err = buildHuffman(lengths[nlit:])
	if err != nil {
		return nil, nil, err
	}
	return lit, dist, nil
}
