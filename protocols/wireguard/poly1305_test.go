package wireguard

import (
	"math/big"
	"testing"
)

// poly1305Reference is the straightforward math/big definition, kept
// in tests only as an independent oracle for the constant-time limb
// implementation.
func poly1305Reference(msg []byte, key [32]byte) [16]byte {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	rBytes := make([]byte, 16)
	copy(rBytes, key[:16])
	rBytes[3] &= 15
	rBytes[7] &= 15
	rBytes[11] &= 15
	rBytes[15] &= 15
	rBytes[4] &= 252
	rBytes[8] &= 252
	rBytes[12] &= 252
	le := func(b []byte) *big.Int {
		rev := make([]byte, len(b))
		for i, c := range b {
			rev[len(b)-1-i] = c
		}
		return new(big.Int).SetBytes(rev)
	}
	r := le(rBytes)
	s := le(key[16:])
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := i + 16
		if end > len(msg) {
			end = len(msg)
		}
		block := make([]byte, end-i+1)
		copy(block, msg[i:end])
		block[end-i] = 1
		acc.Add(acc, le(block))
		acc.Mul(acc, r)
		acc.Mod(acc, p)
	}
	acc.Add(acc, s)
	var tag [16]byte
	accBytes := acc.Bytes()
	for i := 0; i < 16 && i < len(accBytes); i++ {
		tag[i] = accBytes[len(accBytes)-1-i]
	}
	return tag
}

// xorshift64 deterministic PRNG for reproducible differential cases.
type xorshift64 uint64

func (x *xorshift64) next() uint64 {
	*x ^= *x << 13
	*x ^= *x >> 7
	*x ^= *x << 17
	return uint64(*x)
}
func (x *xorshift64) fill(b []byte) {
	for i := range b {
		b[i] = byte(x.next())
	}
}

func TestPoly1305Differential(t *testing.T) {
	rng := xorshift64(0x243f6a8885a308d3)
	lengths := []int{0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 100, 127, 128, 255, 256, 300, 1024}
	for _, n := range lengths {
		for trial := 0; trial < 8; trial++ {
			var key [32]byte
			rng.fill(key[:])
			msg := make([]byte, n)
			rng.fill(msg)
			if got, want := Poly1305(msg, key), poly1305Reference(msg, key); got != want {
				t.Fatalf("len=%d trial=%d: got %x want %x", n, trial, got, want)
			}
		}
	}
	// Edge keys: all-zero r (tag = s), all-ones (maximal clamp).
	for _, fill := range []byte{0x00, 0xff} {
		var key [32]byte
		for i := range key {
			key[i] = fill
		}
		for _, n := range lengths {
			msg := make([]byte, n)
			rng.fill(msg)
			if got, want := Poly1305(msg, key), poly1305Reference(msg, key); got != want {
				t.Fatalf("fill=%#x len=%d: got %x want %x", fill, n, got, want)
			}
		}
	}
}

func BenchmarkPoly1305_64B(b *testing.B) { benchPoly1305(b, 64) }
func BenchmarkPoly1305_1K(b *testing.B)  { benchPoly1305(b, 1024) }
func BenchmarkPoly1305_16K(b *testing.B) { benchPoly1305(b, 16384) }
func BenchmarkChaCha20Poly1305Seal1K(b *testing.B) {
	var key [32]byte
	var nonce [12]byte
	msg := make([]byte, 1024)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = ChaCha20Poly1305Seal(key, nonce, msg, nil)
	}
}

func benchPoly1305(b *testing.B, n int) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	msg := make([]byte, n)
	for i := range msg {
		msg[i] = byte(i)
	}
	b.SetBytes(int64(n))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Poly1305(msg, key)
	}
}
