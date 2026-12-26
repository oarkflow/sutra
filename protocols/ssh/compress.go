package ssh

// zlib compression (RFC 4253 §6.2): "zlib" (immediate, from NEWKEYS)
// and "zlib@openssh.com" (delayed, from userauth success). One zlib
// stream per direction, re-initialized at each NEWKEYS (OpenSSH
// behavior); each packet payload is compressed and sync-flushed so
// the peer can inflate it immediately.

import (
	"bytes"
	"compress/zlib"
)

// maxDecompressedPacket bounds one inflated payload (zip-bomb guard).
const maxDecompressedPacket = 16 << 20

type compressor struct {
	buf bytes.Buffer
	w   *zlib.Writer
}

func newCompressor() *compressor {
	c := &compressor{}
	c.w = zlib.NewWriter(&c.buf)
	return c
}

// compress returns the compressed form of one packet payload. The
// returned slice is a copy; the internal buffer is reused.
func (c *compressor) compress(payload []byte) []byte {
	c.buf.Reset()
	c.w.Write(payload)
	c.w.Flush() // sync flush: peer can inflate this packet now
	return append([]byte(nil), c.buf.Bytes()...)
}

// decompressor is the resumable inflate decoder in inflate.go.
type decompressor = inflater

func newDecompressor() *decompressor { return &inflater{} }
