package smb2

import (
	"encoding/binary"
	"math/bits"
)

// MD4 (RFC 1320), implemented in-package because Go's standard library
// does not ship it (golang.org/x/crypto/md4 would break zero deps).
// MD4 is cryptographically broken; it exists here only because the NT
// hash is defined as MD4(UTF-16LE(password)) (MS-NLMP). Do not use it
// for anything else. Verified against the RFC 1320 test suite in tests.

const md4BlockSize = 64

type md4Digest struct {
	s   [4]uint32
	buf [md4BlockSize]byte
	n   int // bytes buffered
	len uint64
}

func md4New() *md4Digest {
	return &md4Digest{s: [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}}
}

func md4Sum(data []byte) [16]byte {
	d := md4New()
	d.write(data)
	return d.sum()
}

func (d *md4Digest) write(p []byte) {
	d.len += uint64(len(p))
	for len(p) > 0 {
		n := copy(d.buf[d.n:], p)
		d.n += n
		p = p[n:]
		if d.n == md4BlockSize {
			md4Block(&d.s, d.buf[:])
			d.n = 0
		}
	}
}

func (d *md4Digest) sum() [16]byte {
	bitLen := d.len * 8
	// Padding: 0x80, zeros to 56 mod 64, then 64-bit LE bit length.
	pad := []byte{0x80}
	for (d.len+uint64(len(pad)))%64 != 56 {
		pad = append(pad, 0)
	}
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], bitLen)
	// write() would corrupt d.len bookkeeping; feed padding manually.
	for _, b := range append(pad, lenBuf[:]...) {
		d.buf[d.n] = b
		d.n++
		if d.n == md4BlockSize {
			md4Block(&d.s, d.buf[:])
			d.n = 0
		}
	}
	var out [16]byte
	for i, v := range d.s {
		binary.LittleEndian.PutUint32(out[4*i:], v)
	}
	return out
}

func md4Block(s *[4]uint32, block []byte) {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	a, b, c, dd := s[0], s[1], s[2], s[3]
	f := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	g := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	// Round 1.
	shifts1 := [4]uint{3, 7, 11, 19}
	for i := 0; i < 16; i++ {
		switch i % 4 {
		case 0:
			a = bits.RotateLeft32(a+f(b, c, dd)+x[i], int(shifts1[i%4]))
		case 1:
			dd = bits.RotateLeft32(dd+f(a, b, c)+x[i], int(shifts1[i%4]))
		case 2:
			c = bits.RotateLeft32(c+f(dd, a, b)+x[i], int(shifts1[i%4]))
		case 3:
			b = bits.RotateLeft32(b+f(c, dd, a)+x[i], int(shifts1[i%4]))
		}
	}
	// Round 2.
	order2 := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
	shifts2 := [4]uint{3, 5, 9, 13}
	for i, k := range order2 {
		switch i % 4 {
		case 0:
			a = bits.RotateLeft32(a+g(b, c, dd)+x[k]+0x5a827999, int(shifts2[i%4]))
		case 1:
			dd = bits.RotateLeft32(dd+g(a, b, c)+x[k]+0x5a827999, int(shifts2[i%4]))
		case 2:
			c = bits.RotateLeft32(c+g(dd, a, b)+x[k]+0x5a827999, int(shifts2[i%4]))
		case 3:
			b = bits.RotateLeft32(b+g(c, dd, a)+x[k]+0x5a827999, int(shifts2[i%4]))
		}
	}
	// Round 3.
	order3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
	shifts3 := [4]uint{3, 9, 11, 15}
	for i, k := range order3 {
		switch i % 4 {
		case 0:
			a = bits.RotateLeft32(a+h(b, c, dd)+x[k]+0x6ed9eba1, int(shifts3[i%4]))
		case 1:
			dd = bits.RotateLeft32(dd+h(a, b, c)+x[k]+0x6ed9eba1, int(shifts3[i%4]))
		case 2:
			c = bits.RotateLeft32(c+h(dd, a, b)+x[k]+0x6ed9eba1, int(shifts3[i%4]))
		case 3:
			b = bits.RotateLeft32(b+h(c, dd, a)+x[k]+0x6ed9eba1, int(shifts3[i%4]))
		}
	}
	s[0] += a
	s[1] += b
	s[2] += c
	s[3] += dd
}
