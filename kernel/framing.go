package kernel

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

// ReadLengthPrefixed reads one u32be length-prefixed frame. A declared
// length above max is rejected with ErrTooLarge before allocating.
// max <= 0 means a 16 MiB default ceiling.
func ReadLengthPrefixed(r io.Reader, max int) ([]byte, error) {
	if max <= 0 {
		max = 16 << 20
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if uint64(n) > uint64(max) {
		return nil, fmt.Errorf("%w: frame of %d bytes exceeds limit %d", ErrTooLarge, n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteLengthPrefixed writes one u32be length-prefixed frame.
func WriteLengthPrefixed(w io.Writer, b []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// ReadLine reads one \n-terminated line (a trailing \r is stripped).
// Lines longer than max bytes are rejected with ErrTooLarge; the reader
// is left positioned after the consumed bytes. max <= 0 means 64 KiB.
func ReadLine(r *bufio.Reader, max int) (string, error) {
	if max <= 0 {
		max = 64 << 10
	}
	var sb strings.Builder
	for {
		chunk, err := r.ReadSlice('\n')
		sb.Write(chunk)
		if sb.Len() > max {
			return "", fmt.Errorf("%w: line exceeds limit %d", ErrTooLarge, max)
		}
		switch err {
		case nil:
			return strings.TrimRight(sb.String(), "\r\n"), nil
		case bufio.ErrBufferFull:
			continue
		default:
			if sb.Len() > 0 && err == io.EOF {
				return strings.TrimRight(sb.String(), "\r\n"), nil
			}
			return "", err
		}
	}
}
