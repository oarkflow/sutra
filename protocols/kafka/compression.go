package kafka

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// Record-batch compression codecs (attributes bits 0-2). Gzip is
// stdlib; snappy (block codec + xerial framing, as Kafka's Java
// client emits) and lz4 (block codec + LZ4 frame format) are
// implemented from scratch here — zero dependencies. Zstd (4) is the
// frame subset in zstd.go (raw/RLE/literal-only blocks; FSE/Huffman
// frames from a real compressor are rejected explicitly).
const (
	CompressionNone   = 0
	CompressionGzip   = 1
	CompressionSnappy = 2
	CompressionLZ4    = 3
	CompressionZstd   = 4
)

func compressRecords(codec int16, raw []byte) ([]byte, error) {
	switch codec {
	case CompressionNone:
		return raw, nil
	case CompressionGzip:
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(raw); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case CompressionSnappy:
		return snappyXerialEncode(raw), nil
	case CompressionLZ4:
		return lz4FrameEncode(raw), nil
	case CompressionZstd:
		return ZstdCompress(raw), nil
	}
	return nil, fmt.Errorf("%w: unsupported kafka compression codec %d", kernel.ErrMalformed, codec)
}

func decompressRecords(codec int16, data []byte) ([]byte, error) {
	switch codec {
	case CompressionNone:
		return data, nil
	case CompressionGzip:
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%w: bad gzip records: %v", kernel.ErrMalformed, err)
		}
		out, err := io.ReadAll(io.LimitReader(r, MaxFrame))
		if err != nil {
			return nil, fmt.Errorf("%w: bad gzip records: %v", kernel.ErrMalformed, err)
		}
		return out, nil
	case CompressionSnappy:
		return snappyXerialDecode(data)
	case CompressionLZ4:
		return lz4FrameDecode(data)
	case CompressionZstd:
		return ZstdDecompress(data)
	}
	return nil, fmt.Errorf("%w: unsupported kafka compression codec %d", kernel.ErrMalformed, codec)
}

// --- Snappy block codec -----------------------------------------------------
//
// Format: varint uncompressed length, then elements. Tag byte low 2
// bits: 00 literal (len-1 in bits 2-7, or 59+extra bytes), 01 copy
// 1-byte offset, 10 copy 2-byte offset, 11 copy 4-byte offset.

func snappyBlockEncode(src []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(len(src)))
	// Hash table of 4-byte sequences -> last position, for matches.
	const tableSize = 4096
	var table [tableSize]int32
	for i := range table {
		table[i] = -1
	}
	hash4 := func(p int) uint32 {
		v := binary.LittleEndian.Uint32(src[p:])
		return (v * 0x1e35a7bd) >> 20 & (tableSize - 1)
	}
	emitLiteral := func(lit []byte) {
		for len(lit) > 0 {
			n := len(lit)
			if n > 65536 {
				n = 65536
			}
			switch {
			case n <= 60:
				out = append(out, byte(n-1)<<2)
			case n <= 256:
				out = append(out, 60<<2, byte(n-1))
			default:
				out = append(out, 61<<2, byte(n-1), byte((n-1)>>8))
			}
			out = append(out, lit[:n]...)
			lit = lit[n:]
		}
	}
	emitCopy := func(offset, length int) {
		for length > 0 {
			n := length
			if n > 64 {
				n = 64
			}
			if offset < 2048 && n >= 4 && n <= 11 {
				out = append(out, byte(1|((n-4)<<2)|((offset>>8)<<5)), byte(offset))
			} else {
				out = append(out, byte(2|((n-1)<<2)), byte(offset), byte(offset>>8))
			}
			length -= n
		}
	}
	anchor := 0
	i := 0
	for i+4 <= len(src) {
		h := hash4(i)
		cand := int(table[h])
		table[h] = int32(i)
		if cand >= 0 && i-cand < 65536 && bytes.Equal(src[cand:cand+4], src[i:i+4]) {
			length := 4
			for i+length < len(src) && src[cand+length] == src[i+length] {
				length++
			}
			emitLiteral(src[anchor:i])
			emitCopy(i-cand, length)
			i += length
			anchor = i
			continue
		}
		i++
	}
	emitLiteral(src[anchor:])
	return out
}

func snappyBlockDecode(src []byte) ([]byte, error) {
	total, n := binary.Uvarint(src)
	if n <= 0 || total > MaxFrame {
		return nil, fmt.Errorf("%w: bad snappy length", kernel.ErrMalformed)
	}
	src = src[n:]
	out := make([]byte, 0, total)
	for len(src) > 0 {
		tag := src[0]
		src = src[1:]
		switch tag & 0x03 {
		case 0: // literal
			length := int(tag>>2) + 1
			if length > 60 {
				extra := length - 60
				if len(src) < extra {
					return nil, fmt.Errorf("%w: truncated snappy literal length", kernel.ErrMalformed)
				}
				length = 1
				for j := 0; j < extra; j++ {
					length += int(src[j]) << (8 * j)
				}
				src = src[extra:]
			}
			if len(src) < length {
				return nil, fmt.Errorf("%w: truncated snappy literal", kernel.ErrMalformed)
			}
			out = append(out, src[:length]...)
			src = src[length:]
		case 1, 2, 3: // copy
			var length, offset int
			switch tag & 0x03 {
			case 1:
				if len(src) < 1 {
					return nil, fmt.Errorf("%w: truncated snappy copy", kernel.ErrMalformed)
				}
				length = int(tag>>2)&0x7 + 4
				offset = int(tag&0xe0)<<3 | int(src[0])
				src = src[1:]
			case 2:
				if len(src) < 2 {
					return nil, fmt.Errorf("%w: truncated snappy copy", kernel.ErrMalformed)
				}
				length = int(tag>>2) + 1
				offset = int(binary.LittleEndian.Uint16(src))
				src = src[2:]
			case 3:
				if len(src) < 4 {
					return nil, fmt.Errorf("%w: truncated snappy copy", kernel.ErrMalformed)
				}
				length = int(tag>>2) + 1
				offset = int(binary.LittleEndian.Uint32(src))
				src = src[4:]
			}
			if offset <= 0 || offset > len(out) {
				return nil, fmt.Errorf("%w: bad snappy copy offset %d", kernel.ErrMalformed, offset)
			}
			for j := 0; j < length; j++ {
				out = append(out, out[len(out)-offset])
			}
		}
		if uint64(len(out)) > total {
			return nil, fmt.Errorf("%w: snappy output exceeds declared length", kernel.ErrMalformed)
		}
	}
	if uint64(len(out)) != total {
		return nil, fmt.Errorf("%w: snappy length mismatch %d != %d", kernel.ErrMalformed, len(out), total)
	}
	return out, nil
}

// Xerial framing (Kafka's snappy wire format): 16-byte header
// (magic, version 1, compatible 1), then chunks of
// int32be compressed-length + snappy block.
var xerialMagic = []byte{0x82, 'S', 'N', 'A', 'P', 'P', 'Y', 0, 0, 0, 0, 1, 0, 0, 0, 1}

func snappyXerialEncode(raw []byte) []byte {
	out := append([]byte(nil), xerialMagic...)
	for len(raw) > 0 {
		chunk := raw
		if len(chunk) > 32768 {
			chunk = chunk[:32768]
		}
		raw = raw[len(chunk):]
		block := snappyBlockEncode(chunk)
		out = binary.BigEndian.AppendUint32(out, uint32(len(block)))
		out = append(out, block...)
	}
	return out
}

func snappyXerialDecode(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, xerialMagic) {
		// Some producers emit a raw snappy block; accept it too.
		return snappyBlockDecode(data)
	}
	rest := data[len(xerialMagic):]
	var out []byte
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, fmt.Errorf("%w: truncated xerial chunk", kernel.ErrMalformed)
		}
		n := int(int32(binary.BigEndian.Uint32(rest)))
		rest = rest[4:]
		if n < 0 || len(rest) < n {
			return nil, fmt.Errorf("%w: truncated xerial chunk", kernel.ErrMalformed)
		}
		chunk, err := snappyBlockDecode(rest[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		rest = rest[n:]
		if len(out) > MaxFrame {
			return nil, fmt.Errorf("%w: snappy output too large", kernel.ErrMalformed)
		}
	}
	return out, nil
}

// --- LZ4 block codec --------------------------------------------------------
//
// Sequence: token (literal-len high nibble, match-len-4 low nibble,
// 15 = extended length bytes), literals, offset uint16le, [match-len
// extension]. Last sequence is literals only.

func lz4BlockEncode(src []byte) []byte {
	var out []byte
	emitLen := func(n int) {
		for n >= 255 {
			out = append(out, 255)
			n -= 255
		}
		out = append(out, byte(n))
	}
	emitSequence := func(lit []byte, offset, matchLen int) {
		litLen := len(lit)
		tokenPos := len(out)
		out = append(out, 0)
		if litLen >= 15 {
			out[tokenPos] = 15 << 4
			emitLen(litLen - 15)
		} else {
			out[tokenPos] = byte(litLen) << 4
		}
		out = append(out, lit...)
		if offset == 0 {
			return // final literals-only sequence
		}
		out = binary.LittleEndian.AppendUint16(out, uint16(offset))
		ml := matchLen - 4
		if ml >= 15 {
			out[tokenPos] |= 15
			emitLen(ml - 15)
		} else {
			out[tokenPos] |= byte(ml)
		}
	}
	const tableSize = 4096
	var table [tableSize]int32
	for i := range table {
		table[i] = -1
	}
	hash4 := func(p int) uint32 {
		v := binary.LittleEndian.Uint32(src[p:])
		return (v * 2654435761) >> 20 & (tableSize - 1)
	}
	anchor := 0
	i := 0
	// Matches must not start in the last 12 bytes nor end in the
	// last 5 (LZ4 block rules); keep the tail literal.
	for i+12 < len(src) {
		h := hash4(i)
		cand := int(table[h])
		table[h] = int32(i)
		if cand >= 0 && i-cand < 65536 && bytes.Equal(src[cand:cand+4], src[i:i+4]) {
			length := 4
			for i+length < len(src)-5 && src[cand+length] == src[i+length] {
				length++
			}
			emitSequence(src[anchor:i], i-cand, length)
			i += length
			anchor = i
			continue
		}
		i++
	}
	emitSequence(src[anchor:], 0, 0)
	return out
}

// lz4BlockDecode decodes one block; prefix is the previous output
// window for linked (non-independent) frame blocks.
func lz4BlockDecode(src, prefix []byte) ([]byte, error) {
	out := append([]byte(nil), prefix...)
	start := len(out)
	readLen := func(n int) (int, error) {
		if n < 15 {
			return n, nil
		}
		for {
			if len(src) == 0 {
				return 0, fmt.Errorf("%w: truncated lz4 length", kernel.ErrMalformed)
			}
			b := src[0]
			src = src[1:]
			n += int(b)
			if b != 255 {
				return n, nil
			}
			if n > MaxFrame {
				return 0, fmt.Errorf("%w: lz4 length too large", kernel.ErrMalformed)
			}
		}
	}
	for len(src) > 0 {
		token := src[0]
		src = src[1:]
		litLen, err := readLen(int(token >> 4))
		if err != nil {
			return nil, err
		}
		if len(src) < litLen {
			return nil, fmt.Errorf("%w: truncated lz4 literals", kernel.ErrMalformed)
		}
		out = append(out, src[:litLen]...)
		src = src[litLen:]
		if len(src) == 0 {
			break // final literals-only sequence
		}
		if len(src) < 2 {
			return nil, fmt.Errorf("%w: truncated lz4 offset", kernel.ErrMalformed)
		}
		offset := int(binary.LittleEndian.Uint16(src))
		src = src[2:]
		if offset == 0 || offset > len(out) {
			return nil, fmt.Errorf("%w: bad lz4 offset %d", kernel.ErrMalformed, offset)
		}
		matchLen, err := readLen(int(token & 0x0f))
		if err != nil {
			return nil, err
		}
		matchLen += 4
		for j := 0; j < matchLen; j++ {
			out = append(out, out[len(out)-offset])
		}
		if len(out)-start > MaxFrame {
			return nil, fmt.Errorf("%w: lz4 output too large", kernel.ErrMalformed)
		}
	}
	return out[start:], nil
}

// --- LZ4 frame format -------------------------------------------------------

func lz4FrameEncode(raw []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, 0x184D2204)
	flg := byte(0x60) // version 01, block independence
	bd := byte(0x70)  // max block size 64KB
	out = append(out, flg, bd)
	out = append(out, byte((xxhash32([]byte{flg, bd}, 0)>>8)&0xff))
	for len(raw) > 0 {
		chunk := raw
		if len(chunk) > 65536 {
			chunk = chunk[:65536]
		}
		raw = raw[len(chunk):]
		block := lz4BlockEncode(chunk)
		if len(block) >= len(chunk) {
			out = binary.LittleEndian.AppendUint32(out, uint32(len(chunk))|0x80000000)
			out = append(out, chunk...)
		} else {
			out = binary.LittleEndian.AppendUint32(out, uint32(len(block)))
			out = append(out, block...)
		}
	}
	out = binary.LittleEndian.AppendUint32(out, 0) // EndMark
	return out
}

func lz4FrameDecode(data []byte) ([]byte, error) {
	if len(data) < 7 || binary.LittleEndian.Uint32(data) != 0x184D2204 {
		return nil, fmt.Errorf("%w: bad lz4 frame magic", kernel.ErrMalformed)
	}
	flg := data[4]
	// Header: FLG, BD, [content size 8], [dict id 4], HC.
	hdrLen := 2
	if flg&0x08 != 0 {
		hdrLen += 8
	}
	if flg&0x01 != 0 {
		hdrLen += 4
	}
	if len(data) < 4+hdrLen+1 {
		return nil, fmt.Errorf("%w: truncated lz4 frame header", kernel.ErrMalformed)
	}
	hc := data[4+hdrLen]
	if byte((xxhash32(data[4:4+hdrLen], 0)>>8)&0xff) != hc {
		return nil, fmt.Errorf("%w: lz4 frame header checksum mismatch", kernel.ErrMalformed)
	}
	rest := data[4+hdrLen+1:]
	blockChecksum := flg&0x10 != 0
	contentChecksum := flg&0x04 != 0
	independent := flg&0x20 != 0
	var out []byte
	for {
		if len(rest) < 4 {
			return nil, fmt.Errorf("%w: truncated lz4 frame block", kernel.ErrMalformed)
		}
		size := binary.LittleEndian.Uint32(rest)
		rest = rest[4:]
		if size == 0 {
			break // EndMark
		}
		uncompressed := size&0x80000000 != 0
		size &^= 0x80000000
		if uint64(len(rest)) < uint64(size) {
			return nil, fmt.Errorf("%w: truncated lz4 frame block", kernel.ErrMalformed)
		}
		block := rest[:size]
		rest = rest[size:]
		if blockChecksum {
			if len(rest) < 4 {
				return nil, fmt.Errorf("%w: truncated lz4 block checksum", kernel.ErrMalformed)
			}
			if binary.LittleEndian.Uint32(rest) != xxhash32(block, 0) {
				return nil, fmt.Errorf("%w: lz4 block checksum mismatch", kernel.ErrMalformed)
			}
			rest = rest[4:]
		}
		if uncompressed {
			out = append(out, block...)
		} else {
			var prefix []byte
			if !independent && len(out) > 0 {
				prefix = out
				if len(prefix) > 65536 {
					prefix = prefix[len(prefix)-65536:]
				}
			}
			decoded, err := lz4BlockDecode(block, prefix)
			if err != nil {
				return nil, err
			}
			out = append(out, decoded...)
		}
		if len(out) > MaxFrame {
			return nil, fmt.Errorf("%w: lz4 output too large", kernel.ErrMalformed)
		}
	}
	if contentChecksum {
		if len(rest) < 4 || binary.LittleEndian.Uint32(rest) != xxhash32(out, 0) {
			return nil, fmt.Errorf("%w: lz4 content checksum mismatch", kernel.ErrMalformed)
		}
	}
	return out, nil
}

// xxhash32 is the XXH32 hash (needed for LZ4 frame checksums),
// implemented from the algorithm specification.
func xxhash32(data []byte, seed uint32) uint32 {
	const (
		p1 = 2654435761
		p2 = 2246822519
		p3 = 3266489917
		p4 = 668265263
		p5 = 374761393
	)
	rotl := func(x uint32, r uint) uint32 { return x<<r | x>>(32-r) }
	n := len(data)
	var h uint32
	i := 0
	if n >= 16 {
		v1 := seed + p1 + p2
		v2 := seed + p2
		v3 := seed
		v4 := seed - p1
		for ; i+16 <= n; i += 16 {
			v1 = rotl(v1+binary.LittleEndian.Uint32(data[i:])*p2, 13) * p1
			v2 = rotl(v2+binary.LittleEndian.Uint32(data[i+4:])*p2, 13) * p1
			v3 = rotl(v3+binary.LittleEndian.Uint32(data[i+8:])*p2, 13) * p1
			v4 = rotl(v4+binary.LittleEndian.Uint32(data[i+12:])*p2, 13) * p1
		}
		h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)
	} else {
		h = seed + p5
	}
	h += uint32(n)
	for ; i+4 <= n; i += 4 {
		h = rotl(h+binary.LittleEndian.Uint32(data[i:])*p3, 17) * p4
	}
	for ; i < n; i++ {
		h = rotl(h+uint32(data[i])*p5, 11) * p1
	}
	h ^= h >> 15
	h *= p2
	h ^= h >> 13
	h *= p3
	h ^= h >> 16
	return h
}
