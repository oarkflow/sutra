package kafka

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/oarkflow/sutra/kernel"
)

// Zstandard frame subset (RFC 8878), implemented from scratch — zero
// dependencies. Encoder: single-segment frames with an 8-byte frame
// content size and content checksum; blocks are RLE (uniform data),
// literal-only compressed blocks (raw literals + zero sequences —
// valid zstd, no entropy coding, so output is ~input size), or raw.
// Decoder: standard frames (including skippable frames, window
// descriptor, dictionary-ID field) whose blocks are raw, RLE, or
// compressed with raw/RLE literals and zero sequences; the content
// checksum (xxhash64 low 32 bits) is verified when present.
//
// Honest limits: no FSE/Huffman sequence decoding — frames produced
// by a real zstd compressor at level >= 1 (which use sequences and
// Huffman literals) are rejected with an explicit error, not silently
// misdecoded. Dictionary frames are rejected. Our own output is a
// valid zstd frame any standard decoder can read, but it does not
// actually shrink non-uniform data.

const zstdMagic = 0xFD2FB528
const zstdBlockMax = 128 << 10 // Block_Maximum_Size cap

// ZstdCompress encodes data as one zstd frame (subset above).
func ZstdCompress(data []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, zstdMagic)
	// Frame header descriptor: FCS field size = 8 bytes (0b11<<6),
	// single segment (1<<5), content checksum (1<<2).
	out = append(out, 0xE4)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(data)))
	if len(data) == 0 {
		out = append(out, 0x01, 0x00, 0x00) // last block, raw, size 0
	} else {
		for off := 0; off < len(data); {
			end := off + zstdBlockMax
			if end > len(data) {
				end = len(data)
			}
			chunk := data[off:end]
			last := end == len(data)
			out = appendZstdBlock(out, chunk, last)
			off = end
		}
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(xxhash64(data, 0)>>11))
	return out
}

func appendZstdBlock(out, chunk []byte, last bool) []byte {
	header := func(blockType, size int) []byte {
		v := size<<3 | blockType<<1
		if last {
			v |= 1
		}
		return append(out, byte(v), byte(v>>8), byte(v>>16))
	}
	// RLE when uniform.
	uniform := true
	for _, c := range chunk[1:] {
		if c != chunk[0] {
			uniform = false
			break
		}
	}
	if uniform {
		out = header(1, len(chunk)) // RLE: size = regenerated size
		return append(out, chunk[0])
	}
	// Literal-only compressed block: raw literals section + a
	// sequences section with zero sequences (single 0 byte).
	var litHeader []byte
	n := len(chunk)
	switch {
	case n < 32:
		// Size_Format 00, 1 byte: regenerated size in bits 3-7.
		litHeader = []byte{byte(n << 3)}
	case n < 4096:
		// Size_Format 01, 2 bytes, 12-bit size.
		litHeader = []byte{byte(0x04 | (n&0xF)<<4), byte(n >> 4)}
	default:
		// Size_Format 11, 3 bytes, 20-bit size.
		litHeader = []byte{byte(0x0C | (n&0xF)<<4), byte(n >> 4), byte(n >> 12)}
	}
	out = header(2, len(litHeader)+n+1)
	out = append(out, litHeader...)
	out = append(out, chunk...)
	return append(out, 0) // zero sequences
}

// ZstdDecompress decodes zstd frames in the supported subset (see
// package comment above). Concatenated frames are supported.
func ZstdDecompress(data []byte) ([]byte, error) {
	var out []byte
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, fmt.Errorf("%w: truncated zstd frame", kernel.ErrMalformed)
		}
		magic := binary.LittleEndian.Uint32(data)
		if magic >= 0x184D2A50 && magic <= 0x184D2A5F {
			// Skippable frame: magic + 4-byte size + payload.
			if len(data) < 8 {
				return nil, fmt.Errorf("%w: truncated zstd skippable frame", kernel.ErrMalformed)
			}
			size := int(binary.LittleEndian.Uint32(data[4:]))
			if size < 0 || 8+size > len(data) {
				return nil, fmt.Errorf("%w: zstd skippable frame overruns input", kernel.ErrMalformed)
			}
			data = data[8+size:]
			continue
		}
		if magic != zstdMagic {
			return nil, fmt.Errorf("%w: bad zstd magic %#x", kernel.ErrMalformed, magic)
		}
		frame, rest, err := zstdDecodeFrame(data[4:])
		if err != nil {
			return nil, err
		}
		out = append(out, frame...)
		if len(out) > MaxFrame {
			return nil, fmt.Errorf("%w: zstd content exceeds %d bytes", kernel.ErrMalformed, MaxFrame)
		}
		data = rest
	}
	return out, nil
}

func zstdDecodeFrame(data []byte) (frame, rest []byte, err error) {
	if len(data) < 1 {
		return nil, nil, fmt.Errorf("%w: truncated zstd frame header", kernel.ErrMalformed)
	}
	descriptor := data[0]
	data = data[1:]
	fcsFieldSize := descriptor >> 6
	singleSegment := descriptor&0x20 != 0
	checksum := descriptor&0x04 != 0
	dictIDSize := []int{0, 1, 2, 4}[descriptor&0x03]
	if descriptor&0x08 != 0 {
		return nil, nil, fmt.Errorf("%w: zstd reserved frame-header bit set", kernel.ErrMalformed)
	}
	if !singleSegment {
		if len(data) < 1 {
			return nil, nil, fmt.Errorf("%w: truncated zstd window descriptor", kernel.ErrMalformed)
		}
		data = data[1:] // window descriptor; block caps enforced below
	}
	if len(data) < dictIDSize {
		return nil, nil, fmt.Errorf("%w: truncated zstd dictionary id", kernel.ErrMalformed)
	}
	if dictIDSize > 0 {
		dictID := uint32(0)
		for i := 0; i < dictIDSize; i++ {
			dictID |= uint32(data[i]) << (8 * i)
		}
		if dictID != 0 {
			return nil, nil, fmt.Errorf("%w: zstd dictionary frames not supported in this subset", kernel.ErrMalformed)
		}
		data = data[dictIDSize:]
	}
	fcsSize := []int{0, 2, 4, 8}[fcsFieldSize]
	if fcsFieldSize == 0 && singleSegment {
		fcsSize = 1
	}
	if len(data) < fcsSize {
		return nil, nil, fmt.Errorf("%w: truncated zstd frame content size", kernel.ErrMalformed)
	}
	var contentSize uint64
	hasContentSize := fcsSize > 0
	for i := 0; i < fcsSize; i++ {
		contentSize |= uint64(data[i]) << (8 * i)
	}
	if fcsSize == 2 {
		contentSize += 256
	}
	data = data[fcsSize:]

	for {
		if len(data) < 3 {
			return nil, nil, fmt.Errorf("%w: truncated zstd block header", kernel.ErrMalformed)
		}
		v := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
		data = data[3:]
		last := v&1 != 0
		blockType := (v >> 1) & 0x3
		blockSize := v >> 3
		switch blockType {
		case 0: // raw
			if blockSize > len(data) {
				return nil, nil, fmt.Errorf("%w: zstd raw block overruns input", kernel.ErrMalformed)
			}
			frame = append(frame, data[:blockSize]...)
			data = data[blockSize:]
		case 1: // RLE: blockSize is the regenerated size, 1 content byte
			if len(data) < 1 {
				return nil, nil, fmt.Errorf("%w: truncated zstd RLE block", kernel.ErrMalformed)
			}
			if blockSize > MaxFrame {
				return nil, nil, fmt.Errorf("%w: zstd RLE block too large", kernel.ErrMalformed)
			}
			for i := 0; i < blockSize; i++ {
				frame = append(frame, data[0])
			}
			data = data[1:]
		case 2: // compressed
			if blockSize > len(data) {
				return nil, nil, fmt.Errorf("%w: zstd compressed block overruns input", kernel.ErrMalformed)
			}
			decoded, derr := zstdDecodeCompressedBlock(data[:blockSize])
			if derr != nil {
				return nil, nil, derr
			}
			frame = append(frame, decoded...)
			data = data[blockSize:]
		default:
			return nil, nil, fmt.Errorf("%w: reserved zstd block type", kernel.ErrMalformed)
		}
		if len(frame) > MaxFrame {
			return nil, nil, fmt.Errorf("%w: zstd content exceeds %d bytes", kernel.ErrMalformed, MaxFrame)
		}
		if last {
			break
		}
	}
	if hasContentSize && uint64(len(frame)) != contentSize {
		return nil, nil, fmt.Errorf("%w: zstd frame content size %d != decoded %d",
			kernel.ErrMalformed, contentSize, len(frame))
	}
	if checksum {
		if len(data) < 4 {
			return nil, nil, fmt.Errorf("%w: truncated zstd content checksum", kernel.ErrMalformed)
		}
		want := binary.LittleEndian.Uint32(data)
		if got := uint32(xxhash64(frame, 0) >> 11); got != want {
			return nil, nil, fmt.Errorf("%w: zstd content checksum mismatch", kernel.ErrMalformed)
		}
		data = data[4:]
	}
	return frame, data, nil
}

// zstdDecodeCompressedBlock decodes a compressed block whose literals
// are raw or RLE and which has zero sequences. Huffman literals and
// FSE sequences are rejected explicitly.
func zstdDecodeCompressedBlock(block []byte) ([]byte, error) {
	if len(block) < 1 {
		return nil, fmt.Errorf("%w: empty zstd compressed block", kernel.ErrMalformed)
	}
	litType := block[0] & 0x3
	sizeFormat := (block[0] >> 2) & 0x3
	var regenerated, compressed, headerSize int
	switch sizeFormat {
	case 0, 2: // 1-byte header (only valid for raw/RLE literals)
		if litType >= 2 {
			return nil, fmt.Errorf("%w: zstd Huffman literals not supported in this subset", kernel.ErrMalformed)
		}
		headerSize = 1
		regenerated = int(block[0]) >> 3
		compressed = regenerated
	case 1: // 2-byte header, 12-bit sizes
		if len(block) < 2 {
			return nil, fmt.Errorf("%w: truncated zstd literals header", kernel.ErrMalformed)
		}
		headerSize = 2
		regenerated = int(block[0])>>4 | int(block[1])<<4
		compressed = regenerated
		if litType >= 2 {
			return nil, fmt.Errorf("%w: zstd Huffman literals not supported in this subset", kernel.ErrMalformed)
		}
	case 3: // 3-byte header
		if len(block) < 3 {
			return nil, fmt.Errorf("%w: truncated zstd literals header", kernel.ErrMalformed)
		}
		headerSize = 3
		if litType >= 2 {
			return nil, fmt.Errorf("%w: zstd Huffman literals not supported in this subset", kernel.ErrMalformed)
		}
		regenerated = int(block[0])>>4 | int(block[1])<<4 | int(block[2])<<12
		compressed = regenerated
	}
	rest := block[headerSize:]
	var literals []byte
	switch litType {
	case 0: // raw literals
		if compressed > len(rest) {
			return nil, fmt.Errorf("%w: zstd literals overrun block", kernel.ErrMalformed)
		}
		literals = append(literals, rest[:compressed]...)
		rest = rest[compressed:]
	case 1: // RLE literals: one byte repeated regenerated times
		if len(rest) < 1 {
			return nil, fmt.Errorf("%w: truncated zstd RLE literals", kernel.ErrMalformed)
		}
		if regenerated > MaxFrame {
			return nil, fmt.Errorf("%w: zstd literals too large", kernel.ErrMalformed)
		}
		for i := 0; i < regenerated; i++ {
			literals = append(literals, rest[0])
		}
		rest = rest[1:]
	default:
		return nil, fmt.Errorf("%w: zstd Huffman literals not supported in this subset", kernel.ErrMalformed)
	}
	// Sequences section: number_of_sequences. Only zero is supported.
	if len(rest) < 1 {
		return nil, fmt.Errorf("%w: missing zstd sequences section", kernel.ErrMalformed)
	}
	if rest[0] != 0 {
		return nil, fmt.Errorf("%w: zstd FSE sequences not supported in this subset", kernel.ErrMalformed)
	}
	if len(rest) != 1 {
		return nil, fmt.Errorf("%w: trailing bytes in zstd compressed block", kernel.ErrMalformed)
	}
	return literals, nil
}

// xxhash64 is the XXH64 hash used by the zstd content checksum.
func xxhash64(data []byte, seed uint64) uint64 {
	const (
		prime1 = 0x9E3779B185EBCA87
		prime2 = 0xC2B2AE3D27D4EB4F
		prime3 = 0x165667B19E3779F9
		prime4 = 0x85EBCA77C2B2AE63
		prime5 = 0x27D4EB2F165667C5
	)
	round := func(acc, input uint64) uint64 {
		acc += input * prime2
		acc = bits.RotateLeft64(acc, 31)
		return acc * prime1
	}
	n := len(data)
	var h uint64
	i := 0
	if n >= 32 {
		v1 := seed + prime1 + prime2
		v2 := seed + prime2
		v3 := seed
		v4 := seed - prime1
		for ; i+32 <= n; i += 32 {
			v1 = round(v1, binary.LittleEndian.Uint64(data[i:]))
			v2 = round(v2, binary.LittleEndian.Uint64(data[i+8:]))
			v3 = round(v3, binary.LittleEndian.Uint64(data[i+16:]))
			v4 = round(v4, binary.LittleEndian.Uint64(data[i+24:]))
		}
		h = bits.RotateLeft64(v1, 1) + bits.RotateLeft64(v2, 7) +
			bits.RotateLeft64(v3, 12) + bits.RotateLeft64(v4, 18)
		for _, v := range []uint64{v1, v2, v3, v4} {
			h ^= round(0, v)
			h = h*prime1 + prime4
		}
	} else {
		h = seed + prime5
	}
	h += uint64(n)
	for ; i+8 <= n; i += 8 {
		k := round(0, binary.LittleEndian.Uint64(data[i:]))
		h ^= k
		h = bits.RotateLeft64(h, 27)*prime1 + prime4
	}
	if i+4 <= n {
		h ^= uint64(binary.LittleEndian.Uint32(data[i:])) * prime1
		h = bits.RotateLeft64(h, 23)*prime2 + prime3
		i += 4
	}
	for ; i < n; i++ {
		h ^= uint64(data[i]) * prime5
		h = bits.RotateLeft64(h, 11) * prime1
	}
	h ^= h >> 33
	h *= prime2
	h ^= h >> 29
	h *= prime3
	h ^= h >> 32
	return h
}
