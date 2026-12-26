package rtp

// Key-derivation-rate rekeying (RFC 3711 §4.3.1): with a non-zero
// kdr, session keys are re-derived from the master key/salt every
// kdr packets. The derivation input r = packet_index DIV kdr is
// XORed into the PRF IV as part of key_id = label || r (r is 48
// bits); kdr = 0 means r = 0 forever (derive once), which is the
// historical behavior of NewSRTPContext.
//
// A context created with NewSRTPContextWithKDR applies rekeying
// transparently in Protect/Unprotect (index = ROC||SEQ),
// ProtectWithMKI/UnprotectWithMKI, and the SRTCP paths (index =
// SRTCP index), so sender and receiver stay in sync as long as both
// use the same kdr and agree on ROC/index — the receiver derives
// the epoch from the packet's own index, so out-of-order packets
// across an epoch boundary still verify. Derived epoch contexts
// are cached (bounded: epochs far behind the newest are evicted).
//
// Honest limits: kdr is taken as given (any positive value; RFC
// 3711 deployments typically use powers of two), and master key
// lifetime limits (§9.2) remain the caller's responsibility.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"sync"
)

// deriveKeyR is deriveKey with derivation input r (RFC 3711
// §4.3.1): IV = (masterSalt XOR (label || r)) || 0^16 where the
// 7-octet key_id label||r lands at IV bytes 7..13.
func deriveKeyR(masterKey, masterSalt []byte, label byte, n int, r uint64) []byte {
	iv := make([]byte, 16)
	copy(iv, masterSalt)
	iv[7] ^= label
	for i := 0; i < 6; i++ {
		iv[8+i] ^= byte(r >> (40 - 8*i))
	}
	block, _ := aes.NewCipher(masterKey)
	out := make([]byte, n)
	cipher.NewCTR(block, iv).XORKeyStream(out, out)
	return out
}

// derivationR computes r = index DIV kdr (0 when kdr is 0).
func derivationR(kdr, index uint64) uint64 {
	if kdr == 0 {
		return 0
	}
	return index / kdr
}

// DeriveSessionKeysAtIndex is DeriveSessionKeys for the epoch
// containing packet index under key-derivation rate kdr.
func DeriveSessionKeysAtIndex(masterKey, masterSalt []byte, kdr, index uint64) (encKey, authKey, salt []byte, err error) {
	if len(masterSalt) != 14 {
		return nil, nil, nil, malformed("master salt must be 14 bytes, got %d", len(masterSalt))
	}
	if _, err := aes.NewCipher(masterKey); err != nil {
		return nil, nil, nil, malformed("bad master key length %d", len(masterKey))
	}
	r := derivationR(kdr, index)
	return deriveKeyR(masterKey, masterSalt, labelSRTPEncryption, len(masterKey), r),
		deriveKeyR(masterKey, masterSalt, labelSRTPAuth, 20, r),
		deriveKeyR(masterKey, masterSalt, labelSRTPSalt, 14, r), nil
}

// DeriveSRTCPSessionKeysAtIndex is DeriveSRTCPSessionKeys for the
// epoch containing SRTCP index under kdr.
func DeriveSRTCPSessionKeysAtIndex(masterKey, masterSalt []byte, kdr, index uint64) (encKey, authKey, salt []byte, err error) {
	if len(masterSalt) != 14 {
		return nil, nil, nil, malformed("master salt must be 14 bytes, got %d", len(masterSalt))
	}
	if _, err := aes.NewCipher(masterKey); err != nil {
		return nil, nil, nil, malformed("bad master key length %d", len(masterKey))
	}
	r := derivationR(kdr, index)
	return deriveKeyR(masterKey, masterSalt, labelSRTCPEnc, len(masterKey), r),
		deriveKeyR(masterKey, masterSalt, labelSRTCPAuth, 20, r),
		deriveKeyR(masterKey, masterSalt, labelSRTCPSalt, 14, r), nil
}

// kdrCache caches derived epoch contexts for one master key.
type kdrCache struct {
	mu     sync.Mutex
	epochs map[uint64]*SRTPContext
	newest uint64
}

// NewSRTPContextWithKDR is NewSRTPContext with key-derivation-rate
// rekeying: session keys (SRTP and SRTCP) are re-derived every kdr
// packets. kdr = 0 disables rekeying (identical to NewSRTPContext).
func NewSRTPContextWithKDR(masterKey, masterSalt []byte, authTagLen int, kdr uint64) (*SRTPContext, error) {
	c, err := NewSRTPContext(masterKey, masterSalt, authTagLen)
	if err != nil {
		return nil, err
	}
	c.masterKey = append([]byte(nil), masterKey...)
	c.masterSalt = append([]byte(nil), masterSalt...)
	c.kdr = kdr
	if kdr > 0 {
		c.cache = &kdrCache{epochs: map[uint64]*SRTPContext{}}
	}
	return c, nil
}

// KDR returns the context's key-derivation rate (0 = no rekeying).
func (c *SRTPContext) KDR() uint64 { return c.kdr }

// epochContext returns the context holding the session keys for the
// epoch containing index (the receiver itself when kdr is 0). The
// returned context has kdr 0 so its Protect/Unprotect do not
// recurse.
func (c *SRTPContext) epochContext(index uint64) *SRTPContext {
	if c.kdr == 0 || c.cache == nil {
		return c
	}
	epoch := index / c.kdr
	if epoch == 0 {
		return c // base keys are the epoch-0 derivation
	}
	c.cache.mu.Lock()
	defer c.cache.mu.Unlock()
	if ctx, ok := c.cache.epochs[epoch]; ok {
		return ctx
	}
	enc, auth, salt, err := DeriveSessionKeysAtIndex(
		c.masterKey, c.masterSalt, c.kdr, index)
	if err != nil {
		return c // master key was validated at construction
	}
	cEnc, cAuth, cSalt, err := DeriveSRTCPSessionKeysAtIndex(
		c.masterKey, c.masterSalt, c.kdr, index)
	if err != nil {
		return c
	}
	ctx := &SRTPContext{encKey: enc, authKey: auth, salt: salt,
		srtcpEncKey: cEnc, srtcpAuthKey: cAuth, srtcpSalt: cSalt,
		tagLen: c.tagLen}
	c.cache.epochs[epoch] = ctx
	if epoch > c.cache.newest {
		c.cache.newest = epoch
	}
	// Bound the cache: keep the newest few epochs (out-of-order
	// packets near a boundary need the previous epoch; anything
	// older can be re-derived on demand).
	for e := range c.cache.epochs {
		if e+8 < c.cache.newest {
			delete(c.cache.epochs, e)
		}
	}
	return ctx
}

// packetIndex is the extended SRTP index ROC||SEQ of a packet.
func packetIndex(packet []byte, roc uint32) uint64 {
	seq := binary.BigEndian.Uint16(packet[2:])
	return uint64(roc)<<16 | uint64(seq)
}
