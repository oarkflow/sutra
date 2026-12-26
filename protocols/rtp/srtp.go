package rtp

// SRTP (RFC 3711) subset: AES-CM payload encryption + HMAC-SHA1
// authentication tag (the AES128_CM_HMAC_SHA1_80 profile shape; 32-bit tag
// also selectable), session-key derivation per §4.3.1. MKI key selection,
// a 64-packet replay window, ROC estimation (Appendix A) and SRTCP live
// in srtp_ext.go; key-derivation-rate rekeying (kdr) in srtp_kdr.go.
// Honest limits: the base Protect/Unprotect still take an
// explicit ROC, no
// header-extension encryption (RFC 6904), AES-F8 not implemented, and
// SRTCP compound packets are protected as one unit (no per-member
// re-keying or index sharing rules beyond the caller-supplied index).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
)

// Key-derivation labels (RFC 3711 §4.3.2).
const (
	labelSRTPEncryption = 0x00
	labelSRTPAuth       = 0x01
	labelSRTPSalt       = 0x02
	labelSRTCPEnc       = 0x03
	labelSRTCPAuth      = 0x04
	labelSRTCPSalt      = 0x05
)

// DeriveSessionKeys derives the SRTP session encryption key (same length as
// masterKey), the 20-byte authentication key, and the 14-byte session salt
// from a master key (16/24/32 bytes) and 14-byte master salt, with
// key-derivation rate 0. Verified against RFC 3711 Appendix B.3 in tests.
func DeriveSessionKeys(masterKey, masterSalt []byte) (encKey, authKey, salt []byte, err error) {
	if len(masterSalt) != 14 {
		return nil, nil, nil, malformed("master salt must be 14 bytes, got %d", len(masterSalt))
	}
	if _, err := aes.NewCipher(masterKey); err != nil {
		return nil, nil, nil, malformed("bad master key length %d", len(masterKey))
	}
	encKey = deriveKey(masterKey, masterSalt, labelSRTPEncryption, len(masterKey))
	authKey = deriveKey(masterKey, masterSalt, labelSRTPAuth, 20)
	salt = deriveKey(masterKey, masterSalt, labelSRTPSalt, 14)
	return encKey, authKey, salt, nil
}

// deriveKey is the AES-CM PRF of RFC 3711 §4.3.1 with index DIV kdr = 0:
// IV = (masterSalt XOR (label || 0^48)) || 0^16, keystream over zeroes.
func deriveKey(masterKey, masterSalt []byte, label byte, n int) []byte {
	iv := make([]byte, 16)
	copy(iv, masterSalt)
	iv[7] ^= label // label is the first octet of the 7-octet key_id
	block, _ := aes.NewCipher(masterKey)
	out := make([]byte, n)
	cipher.NewCTR(block, iv).XORKeyStream(out, out)
	return out
}

// SRTPContext holds derived session keys for one SRTP stream direction.
// A context is stateless apart from keys: ROC is supplied per packet, so
// one context may protect/unprotect concurrently, but replay protection is
// the caller's job.
type SRTPContext struct {
	encKey  []byte
	authKey []byte
	salt    []byte
	// SRTCP session keys (labels 0x03/0x04/0x05), derived alongside.
	srtcpEncKey  []byte
	srtcpAuthKey []byte
	srtcpSalt    []byte
	tagLen       int
	// Key-derivation-rate rekeying (srtp_kdr.go); kdr = 0 disables.
	masterKey  []byte
	masterSalt []byte
	kdr        uint64
	cache      *kdrCache
}

// NewSRTPContext derives session keys from master key/salt. authTagLen is
// the HMAC-SHA1 tag length in bytes (10 = HMAC_SHA1_80, 4 = HMAC_SHA1_32);
// 0 selects 10.
func NewSRTPContext(masterKey, masterSalt []byte, authTagLen int) (*SRTPContext, error) {
	if authTagLen == 0 {
		authTagLen = 10
	}
	if authTagLen < 4 || authTagLen > 20 {
		return nil, malformed("auth tag length %d out of range 4..20", authTagLen)
	}
	enc, auth, salt, err := DeriveSessionKeys(masterKey, masterSalt)
	if err != nil {
		return nil, err
	}
	cEnc, cAuth, cSalt, err := DeriveSRTCPSessionKeys(masterKey, masterSalt)
	if err != nil {
		return nil, err
	}
	return &SRTPContext{encKey: enc, authKey: auth, salt: salt,
		srtcpEncKey: cEnc, srtcpAuthKey: cAuth, srtcpSalt: cSalt,
		tagLen: authTagLen}, nil
}

// AuthTagLen returns the authentication tag length in bytes.
func (c *SRTPContext) AuthTagLen() int { return c.tagLen }

// headerLen returns the RTP header length (fixed + CSRC + extension).
func headerLen(b []byte) (int, error) {
	if len(b) < 12 {
		return 0, malformed("packet too short (%d < 12)", len(b))
	}
	off := 12 + 4*int(b[0]&0x0f)
	if b[0]&0x10 != 0 { // extension
		if len(b) < off+4 {
			return 0, malformed("truncated extension header")
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(b[off+2:]))
	}
	if off > len(b) {
		return 0, malformed("header length %d exceeds packet %d", off, len(b))
	}
	return off, nil
}

// iv builds the AES-CM initial counter block (RFC 3711 §4.1.1):
// IV = (salt<<16) XOR (SSRC<<64) XOR (packetIndex<<16), packetIndex =
// ROC||SEQ. The low 16 bits are the per-block segment counter.
func (c *SRTPContext) iv(ssrc, roc uint32, seq uint16) []byte {
	iv := make([]byte, 16)
	copy(iv, c.salt)
	binary.BigEndian.PutUint32(iv[4:], binary.BigEndian.Uint32(iv[4:])^ssrc)
	idx := uint64(roc)<<16 | uint64(seq)
	for i := 0; i < 6; i++ {
		iv[8+i] ^= byte(idx >> (40 - 8*i))
	}
	return iv
}

func (c *SRTPContext) cryptPayload(pkt []byte, off int, roc uint32) {
	ssrc := binary.BigEndian.Uint32(pkt[8:])
	seq := binary.BigEndian.Uint16(pkt[2:])
	block, _ := aes.NewCipher(c.encKey)
	cipher.NewCTR(block, c.iv(ssrc, roc, seq)).XORKeyStream(pkt[off:], pkt[off:])
}

func (c *SRTPContext) authTag(authenticated []byte, roc uint32) []byte {
	mac := hmac.New(sha1.New, c.authKey)
	mac.Write(authenticated)
	var r [4]byte
	binary.BigEndian.PutUint32(r[:], roc)
	mac.Write(r[:])
	return mac.Sum(nil)[:c.tagLen]
}

// Protect encrypts the payload (including any padding) of one encoded RTP
// packet and appends the authentication tag. roc is the rollover counter
// for this packet's sequence number. The input is not modified.
func (c *SRTPContext) Protect(packet []byte, roc uint32) ([]byte, error) {
	if len(packet) >= 12 {
		if ec := c.epochContext(packetIndex(packet, roc)); ec != c {
			return ec.Protect(packet, roc)
		}
	}
	off, err := headerLen(packet)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), packet...)
	c.cryptPayload(out, off, roc)
	return append(out, c.authTag(out, roc)...), nil
}

// Unprotect verifies the authentication tag, decrypts the payload, and
// strips the tag. A tag mismatch is an error and no plaintext is returned.
func (c *SRTPContext) Unprotect(packet []byte, roc uint32) ([]byte, error) {
	if len(packet) >= 12 {
		if ec := c.epochContext(packetIndex(packet, roc)); ec != c {
			return ec.Unprotect(packet, roc)
		}
	}
	if len(packet) < 12+c.tagLen {
		return nil, malformed("SRTP packet too short (%d)", len(packet))
	}
	body, tag := packet[:len(packet)-c.tagLen], packet[len(packet)-c.tagLen:]
	if subtle.ConstantTimeCompare(tag, c.authTag(body, roc)) != 1 {
		return nil, malformed("SRTP authentication tag mismatch")
	}
	off, err := headerLen(body)
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), body...)
	c.cryptPayload(out, off, roc)
	return out, nil
}

// --- RTCP BYE (PT=203) and SDES (PT=202), RFC 3550 §6.5/§6.6 ---

// Bye is an RTCP BYE packet: leaving sources plus optional reason text.
type Bye struct {
	Sources []uint32 // 1..31
	Reason  string   // optional, max 255 bytes
}

// EncodeBye encodes an RTCP BYE.
func EncodeBye(b *Bye) ([]byte, error) {
	if b == nil || len(b.Sources) == 0 || len(b.Sources) > 31 {
		return nil, malformed("BYE needs 1..31 sources")
	}
	if len(b.Reason) > 255 {
		return nil, malformed("BYE reason too long (%d > 255)", len(b.Reason))
	}
	total := 4 + 4*len(b.Sources)
	if b.Reason != "" {
		total += 1 + len(b.Reason)
		total = (total + 3) &^ 3
	}
	out := rtcpHeader(len(b.Sources), RTCPBye, total)
	var tmp [4]byte
	for _, s := range b.Sources {
		binary.BigEndian.PutUint32(tmp[:], s)
		out = append(out, tmp[:]...)
	}
	if b.Reason != "" {
		out = append(out, byte(len(b.Reason)))
		out = append(out, b.Reason...)
		for len(out) < total {
			out = append(out, 0)
		}
	}
	return out, nil
}

// DecodeBye parses one RTCP BYE packet.
func DecodeBye(b []byte) (*Bye, error) {
	h, total, err := DecodeRTCPHeader(b)
	if err != nil {
		return nil, err
	}
	if h.PacketType != RTCPBye {
		return nil, malformed("packet type %d is not BYE", h.PacketType)
	}
	if total < 4+4*h.Count {
		return nil, malformed("BYE length %d too small for count %d", total, h.Count)
	}
	bye := &Bye{}
	for i := 0; i < h.Count; i++ {
		bye.Sources = append(bye.Sources, binary.BigEndian.Uint32(b[4+4*i:]))
	}
	rest := b[4+4*h.Count : total]
	if len(rest) > 0 {
		l := int(rest[0])
		if 1+l > len(rest) {
			return nil, malformed("BYE reason length %d exceeds packet", l)
		}
		bye.Reason = string(rest[1 : 1+l])
	}
	return bye, nil
}

// SDES item types (RFC 3550 §6.5).
const (
	SDESCNAME = 1
	SDESNAME  = 2
	SDESEMAIL = 3
	SDESPHONE = 4
	SDESLOC   = 5
	SDESTOOL  = 6
	SDESNOTE  = 7
	SDESPRIV  = 8 // text is prefix-length byte + prefix + value, kept opaque
)

// SDESItem is one type/length/text item in an SDES chunk.
type SDESItem struct {
	Type uint8
	Text string // max 255 bytes
}

// SDESChunk is the SDES items for one source.
type SDESChunk struct {
	SSRC  uint32
	Items []SDESItem
}

// SourceDesc is an RTCP SDES packet (PT=202).
type SourceDesc struct {
	Chunks []SDESChunk // 1..31
}

// EncodeSourceDesc encodes an RTCP SDES. Each chunk is END-terminated and
// padded to a 32-bit boundary.
func EncodeSourceDesc(sd *SourceDesc) ([]byte, error) {
	if sd == nil || len(sd.Chunks) == 0 || len(sd.Chunks) > 31 {
		return nil, malformed("SDES needs 1..31 chunks")
	}
	var body []byte
	var tmp [4]byte
	for _, ch := range sd.Chunks {
		start := len(body)
		binary.BigEndian.PutUint32(tmp[:], ch.SSRC)
		body = append(body, tmp[:]...)
		for _, it := range ch.Items {
			if it.Type == 0 {
				return nil, malformed("SDES item type 0 is END, not data")
			}
			if len(it.Text) > 255 {
				return nil, malformed("SDES item text too long (%d > 255)", len(it.Text))
			}
			body = append(body, it.Type, byte(len(it.Text)))
			body = append(body, it.Text...)
		}
		body = append(body, 0) // END
		for (len(body)-start)%4 != 0 {
			body = append(body, 0)
		}
	}
	return append(rtcpHeader(len(sd.Chunks), RTCPSourceDesc, 4+len(body)), body...), nil
}

// DecodeSourceDesc parses one RTCP SDES packet.
func DecodeSourceDesc(b []byte) (*SourceDesc, error) {
	h, total, err := DecodeRTCPHeader(b)
	if err != nil {
		return nil, err
	}
	if h.PacketType != RTCPSourceDesc {
		return nil, malformed("packet type %d is not SDES", h.PacketType)
	}
	sd := &SourceDesc{}
	off := 4
	for i := 0; i < h.Count; i++ {
		if off+4 > total {
			return nil, malformed("SDES chunk %d truncated", i)
		}
		ch := SDESChunk{SSRC: binary.BigEndian.Uint32(b[off:])}
		off += 4
		for {
			if off >= total {
				return nil, malformed("SDES chunk %d missing END item", i)
			}
			typ := b[off]
			off++
			if typ == 0 { // END: skip padding to 32-bit boundary
				for (off-4)%4 != 0 {
					off++
				}
				break
			}
			if off >= total {
				return nil, malformed("SDES item truncated")
			}
			l := int(b[off])
			off++
			if off+l > total {
				return nil, malformed("SDES item length %d exceeds packet", l)
			}
			ch.Items = append(ch.Items, SDESItem{Type: typ, Text: string(b[off : off+l])})
			off += l
		}
		sd.Chunks = append(sd.Chunks, ch)
	}
	return sd, nil
}

// SplitRTCP splits a compound RTCP packet into its member packets (each a
// subslice of b). Padding on the final packet is not interpreted.
func SplitRTCP(b []byte) ([][]byte, error) {
	var out [][]byte
	for len(b) > 0 {
		_, total, err := DecodeRTCPHeader(b)
		if err != nil {
			return nil, err
		}
		out = append(out, b[:total])
		b = b[total:]
	}
	if len(out) == 0 {
		return nil, malformed("empty compound RTCP packet")
	}
	return out, nil
}
