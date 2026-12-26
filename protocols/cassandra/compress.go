package cassandra

import (
	"encoding/binary"
	"fmt"
)

// This file implements the two frame-body compression codecs of the
// Cassandra native protocol from scratch (zero dependencies):
//
//   - LZ4 block format (the raw block, not the .lz4 frame format). On
//     the wire Cassandra prefixes the compressed body with a 4-byte
//     big-endian uncompressed length; that prefix is handled by the
//     frame layer, not by LZ4BlockCompress/LZ4BlockDecompress.
//   - Snappy block format (the raw block, not the framed format). The
//     block itself starts with the uncompressed length as a varint, so
//     no extra wire prefix is used.
//
// Both compressors are simple hash-table match finders: correct and
// reasonably effective on text-like bodies, not tuned to match the
// reference libraries' ratios.

// --- LZ4 block ---

const (
	lz4MinMatch  = 4
	lz4HashBits  = 12
	lz4HashSize  = 1 << lz4HashBits
	lz4MaxOffset = 0xffff
)

func lz4Hash(v uint32) uint32 {
	return (v * 2654435761) >> (32 - lz4HashBits)
}

// LZ4BlockCompress compresses src as one LZ4 block.
func LZ4BlockCompress(src []byte) []byte {
	if len(src) < lz4MinMatch+1 {
		return lz4LiteralOnly(src)
	}
	var table [lz4HashSize]int32
	for i := range table {
		table[i] = -1
	}
	dst := make([]byte, 0, len(src)+len(src)/255+16)
	anchor := 0 // start of pending literals
	i := 0
	// Matches must not start in the last 5 bytes (LZ4 block rule:
	// last sequence is literals only, last match ends >=12 bytes
	// before the end; we keep a conservative margin).
	matchLimit := len(src) - 12
	for i <= matchLimit {
		seq := binary.LittleEndian.Uint32(src[i:])
		h := lz4Hash(seq)
		ref := int(table[h])
		table[h] = int32(i)
		if ref < 0 || i-ref > lz4MaxOffset || binary.LittleEndian.Uint32(src[ref:]) != seq {
			i++
			continue
		}
		// Extend the match backwards is unnecessary (anchor handles
		// literals); extend forwards.
		matchLen := lz4MinMatch
		for i+matchLen < len(src)-5 && src[ref+matchLen] == src[i+matchLen] {
			matchLen++
		}
		dst = lz4EmitSequence(dst, src[anchor:i], i-ref, matchLen)
		i += matchLen
		anchor = i
		// Seed the table near the end of the match.
		if i-2 >= 0 && i-2 <= matchLimit {
			table[lz4Hash(binary.LittleEndian.Uint32(src[i-2:]))] = int32(i - 2)
		}
	}
	// Final literals-only sequence.
	dst = lz4EmitLiterals(dst, src[anchor:])
	return dst
}

func lz4LiteralOnly(src []byte) []byte {
	return lz4EmitLiterals(make([]byte, 0, len(src)+2), src)
}

// lz4EmitLiterals appends a literals-only sequence (token with match
// length nibble 0 and no offset). Only valid as the final sequence.
func lz4EmitLiterals(dst, literals []byte) []byte {
	dst = lz4EmitToken(dst, len(literals), 0)
	return append(dst, literals...)
}

func lz4EmitSequence(dst, literals []byte, offset, matchLen int) []byte {
	dst = lz4EmitToken(dst, len(literals), matchLen-lz4MinMatch)
	dst = append(dst, literals...)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(offset))
	if ml := matchLen - lz4MinMatch; ml >= 15 {
		rem := ml - 15
		for rem >= 255 {
			dst = append(dst, 255)
			rem -= 255
		}
		dst = append(dst, byte(rem))
	}
	return dst
}

func lz4EmitToken(dst []byte, litLen, matchCode int) []byte {
	litNibble := litLen
	if litNibble > 15 {
		litNibble = 15
	}
	matchNibble := matchCode
	if matchNibble > 15 {
		matchNibble = 15
	}
	dst = append(dst, byte(litNibble<<4|matchNibble))
	if litLen >= 15 {
		rem := litLen - 15
		for rem >= 255 {
			dst = append(dst, 255)
			rem -= 255
		}
		dst = append(dst, byte(rem))
	}
	return dst
}

// LZ4BlockDecompress decompresses one LZ4 block. When expected >= 0 the
// output must be exactly expected bytes (the wire prefix supplies it).
func LZ4BlockDecompress(src []byte, expected int) ([]byte, error) {
	capHint := expected
	if capHint < 0 {
		capHint = len(src) * 3
	}
	dst := make([]byte, 0, capHint)
	i := 0
	for i < len(src) {
		token := src[i]
		i++
		litLen := int(token >> 4)
		if litLen == 15 {
			for {
				if i >= len(src) {
					return nil, fmt.Errorf("lz4: truncated literal length")
				}
				b := src[i]
				i++
				litLen += int(b)
				if b != 255 {
					break
				}
			}
		}
		if i+litLen > len(src) {
			return nil, fmt.Errorf("lz4: literals overrun input")
		}
		dst = append(dst, src[i:i+litLen]...)
		i += litLen
		if i >= len(src) {
			break // final literals-only sequence
		}
		if i+2 > len(src) {
			return nil, fmt.Errorf("lz4: truncated offset")
		}
		offset := int(binary.LittleEndian.Uint16(src[i:]))
		i += 2
		if offset == 0 || offset > len(dst) {
			return nil, fmt.Errorf("lz4: invalid offset %d", offset)
		}
		matchLen := int(token&0x0f) + lz4MinMatch
		if token&0x0f == 15 {
			for {
				if i >= len(src) {
					return nil, fmt.Errorf("lz4: truncated match length")
				}
				b := src[i]
				i++
				matchLen += int(b)
				if b != 255 {
					break
				}
			}
		}
		start := len(dst) - offset
		for j := 0; j < matchLen; j++ {
			dst = append(dst, dst[start+j])
		}
		if expected >= 0 && len(dst) > expected {
			return nil, fmt.Errorf("lz4: output exceeds expected length")
		}
	}
	if expected >= 0 && len(dst) != expected {
		return nil, fmt.Errorf("lz4: output length %d, expected %d", len(dst), expected)
	}
	return dst, nil
}

// --- Snappy block ---

const (
	snappyHashBits = 12
	snappyHashSize = 1 << snappyHashBits
	snappyMinMatch = 4
)

func snappyHash(v uint32) uint32 {
	return (v * 0x1e35a7bd) >> (32 - snappyHashBits)
}

// SnappyBlockCompress compresses src as one Snappy block (varint
// uncompressed length followed by literal/copy elements).
func SnappyBlockCompress(src []byte) []byte {
	dst := binary.AppendUvarint(nil, uint64(len(src)))
	if len(src) < snappyMinMatch+1 {
		return snappyEmitLiteral(dst, src)
	}
	var table [snappyHashSize]int32
	for i := range table {
		table[i] = -1
	}
	anchor := 0
	i := 0
	for i+snappyMinMatch <= len(src) {
		seq := binary.LittleEndian.Uint32(src[i:])
		h := snappyHash(seq)
		ref := int(table[h])
		table[h] = int32(i)
		if ref < 0 || i-ref > 0xffff || binary.LittleEndian.Uint32(src[ref:]) != seq {
			i++
			continue
		}
		matchLen := snappyMinMatch
		for i+matchLen < len(src) && src[ref+matchLen] == src[i+matchLen] {
			matchLen++
		}
		dst = snappyEmitLiteral(dst, src[anchor:i])
		dst = snappyEmitCopy(dst, i-ref, matchLen)
		i += matchLen
		anchor = i
	}
	dst = snappyEmitLiteral(dst, src[anchor:])
	return dst
}

func snappyEmitLiteral(dst, lit []byte) []byte {
	if len(lit) == 0 {
		return dst
	}
	n := len(lit) - 1
	switch {
	case n < 60:
		dst = append(dst, byte(n<<2))
	case n < 1<<8:
		dst = append(dst, 60<<2, byte(n))
	case n < 1<<16:
		dst = append(dst, 61<<2, byte(n), byte(n>>8))
	case n < 1<<24:
		dst = append(dst, 62<<2, byte(n), byte(n>>8), byte(n>>16))
	default:
		dst = append(dst, 63<<2, byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
	}
	return append(dst, lit...)
}

// snappyEmitCopy emits copy elements for a match, splitting lengths
// above the 64-byte copy-with-2-byte-offset limit.
func snappyEmitCopy(dst []byte, offset, length int) []byte {
	for length > 0 {
		chunk := length
		if chunk > 64 {
			chunk = 64
		}
		// A trailing 1..3 byte remainder cannot be a copy; fold it
		// into this chunk when possible (chunk <= 64 keeps validity
		// because copy length 61..64 is encodable, remainder handled
		// by making this chunk smaller instead).
		if rem := length - chunk; rem > 0 && rem < snappyMinMatch {
			chunk -= snappyMinMatch - rem
		}
		if offset < 2048 && chunk >= 4 && chunk <= 11 {
			// Copy with 1-byte offset: tag bits: len-4 in bits 2..4,
			// offset high 3 bits in bits 5..7.
			dst = append(dst, byte(1|((chunk-4)<<2)|((offset>>8)<<5)), byte(offset))
		} else {
			// Copy with 2-byte offset: length-1 in bits 2..7.
			dst = append(dst, byte(2|((chunk-1)<<2)), byte(offset), byte(offset>>8))
		}
		length -= chunk
	}
	return dst
}

// SnappyBlockDecompress decompresses one Snappy block.
func SnappyBlockDecompress(src []byte) ([]byte, error) {
	expected, n := binary.Uvarint(src)
	if n <= 0 {
		return nil, fmt.Errorf("snappy: bad length varint")
	}
	if expected > 256<<20 {
		return nil, fmt.Errorf("snappy: uncompressed length too large")
	}
	src = src[n:]
	dst := make([]byte, 0, expected)
	for len(src) > 0 {
		tag := src[0]
		src = src[1:]
		switch tag & 0x03 {
		case 0: // literal
			litLen := int(tag >> 2)
			if litLen >= 60 {
				nbytes := litLen - 59
				if len(src) < nbytes {
					return nil, fmt.Errorf("snappy: truncated literal length")
				}
				litLen = 0
				for j := 0; j < nbytes; j++ {
					litLen |= int(src[j]) << (8 * j)
				}
				src = src[nbytes:]
			}
			litLen++
			if len(src) < litLen {
				return nil, fmt.Errorf("snappy: literals overrun input")
			}
			dst = append(dst, src[:litLen]...)
			src = src[litLen:]
		case 1: // copy, 1-byte offset
			if len(src) < 1 {
				return nil, fmt.Errorf("snappy: truncated copy")
			}
			length := int((tag>>2)&0x7) + 4
			offset := int(tag&0xe0)<<3 | int(src[0])
			src = src[1:]
			if err := snappyCopy(&dst, offset, length); err != nil {
				return nil, err
			}
		case 2: // copy, 2-byte offset
			if len(src) < 2 {
				return nil, fmt.Errorf("snappy: truncated copy")
			}
			length := int(tag>>2) + 1
			offset := int(binary.LittleEndian.Uint16(src))
			src = src[2:]
			if err := snappyCopy(&dst, offset, length); err != nil {
				return nil, err
			}
		case 3: // copy, 4-byte offset
			if len(src) < 4 {
				return nil, fmt.Errorf("snappy: truncated copy")
			}
			length := int(tag>>2) + 1
			offset := int(binary.LittleEndian.Uint32(src))
			src = src[4:]
			if err := snappyCopy(&dst, offset, length); err != nil {
				return nil, err
			}
		}
		if uint64(len(dst)) > expected {
			return nil, fmt.Errorf("snappy: output exceeds expected length")
		}
	}
	if uint64(len(dst)) != expected {
		return nil, fmt.Errorf("snappy: output length %d, expected %d", len(dst), expected)
	}
	return dst, nil
}

func snappyCopy(dst *[]byte, offset, length int) error {
	if offset <= 0 || offset > len(*dst) {
		return fmt.Errorf("snappy: invalid offset %d", offset)
	}
	start := len(*dst) - offset
	for j := 0; j < length; j++ {
		*dst = append(*dst, (*dst)[start+j])
	}
	return nil
}

// compressBody compresses a frame body with the negotiated algorithm
// ("lz4" or "snappy"), applying the wire prefix rules.
func compressBody(algo string, body []byte) []byte {
	switch algo {
	case "lz4":
		out := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		return append(out, LZ4BlockCompress(body)...)
	case "snappy":
		return SnappyBlockCompress(body)
	}
	return body
}

func decompressBody(algo string, body []byte) ([]byte, error) {
	switch algo {
	case "lz4":
		if len(body) < 4 {
			return nil, fmt.Errorf("lz4: missing uncompressed length prefix")
		}
		expected := int(binary.BigEndian.Uint32(body))
		if expected > 256<<20 {
			return nil, fmt.Errorf("lz4: uncompressed length too large")
		}
		return LZ4BlockDecompress(body[4:], expected)
	case "snappy":
		return SnappyBlockDecompress(body)
	}
	return nil, fmt.Errorf("compression not negotiated")
}
