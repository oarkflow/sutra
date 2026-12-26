package coap

// OSCORE subset (RFC 8613) + AES-CCM (RFC 3610) implemented
// in-package (zero dependencies; Go's stdlib has no CCM).
//
// Supported: one pairwise security context derived from a Master
// Secret / Master Salt / Sender ID / Recipient ID / optional ID
// Context via HKDF-SHA-256 (RFC 5869, implemented here), AEAD
// AES-CCM-16-64-128 (COSE alg 10: 16-byte key, 13-byte nonce,
// 8-byte tag), protect/unprotect of requests and responses,
// encryption of the inner options (Uri-Path, Uri-Query,
// Content-Format, ETag, If-Match, If-None-Match and any other
// option not in the unprotected set below), and a 64-message
// sliding replay window on request Partial IVs.
//
// Unprotected (outer, class U subset): Observe, Block1, Block2,
// No-Response, OSCORE itself. Those stay visible and are merged
// back into the inner message on unprotect.
//
// Honest limits: no group OSCORE, no EDHOC, no other AEAD
// algorithms, Sender/Recipient IDs at most 7 bytes (nonce layout
// subset), class-E (outer-authenticated) options are not produced
// (the external AAD options field is empty), Observe notifications
// are not OSCORE-protected, responses are bound to the request
// Partial IV (no separate response replay window), and interop
// with libcoap/californium is unverified in this VM (no oracle).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
)

// ---- HKDF-SHA-256 (RFC 5869) ----

func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// ---- minimal CBOR encoder (uint, bstr, tstr, null, array) ----

func cborHead(major byte, v uint64) []byte {
	mt := major << 5
	switch {
	case v < 24:
		return []byte{mt | byte(v)}
	case v < 256:
		return []byte{mt | 24, byte(v)}
	case v < 65536:
		return []byte{mt | 25, byte(v >> 8), byte(v)}
	default:
		b := make([]byte, 5)
		b[0] = mt | 26
		binary.BigEndian.PutUint32(b[1:], uint32(v))
		return b
	}
}
func cborUint(v uint64) []byte { return cborHead(0, v) }
func cborBstr(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborTstr(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }
func cborArray(n int) []byte   { return cborHead(4, uint64(n)) }
func cborNull() []byte         { return []byte{0xf6} }
func cborConcat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// ---- AES-CCM (RFC 3610) ----

// aesCCMSeal encrypts plaintext with AES-CCM; nonce 7-13 bytes,
// tagLen even 4-16. Returns ciphertext||tag.
func aesCCMSeal(key, nonce, plaintext, aad []byte, tagLen int) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) < 7 || len(nonce) > 13 || tagLen < 4 || tagLen > 16 || tagLen%2 != 0 {
		return nil, errors.New("coap: bad CCM nonce/tag length")
	}
	l := 15 - len(nonce)
	if l < 8 && uint64(len(plaintext)) >= uint64(1)<<(8*uint(l)) {
		return nil, errors.New("coap: CCM plaintext too long for nonce")
	}
	tag := ccmTag(block, nonce, plaintext, aad, tagLen, l)
	ct := ccmCrypt(block, nonce, plaintext, l)
	return append(ct, tag...), nil
}

func aesCCMOpen(key, nonce, ciphertext, aad []byte, tagLen int) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) < 7 || len(nonce) > 13 || tagLen < 4 || tagLen > 16 || tagLen%2 != 0 ||
		len(ciphertext) < tagLen {
		return nil, errors.New("coap: bad CCM input")
	}
	l := 15 - len(nonce)
	ct, tag := ciphertext[:len(ciphertext)-tagLen], ciphertext[len(ciphertext)-tagLen:]
	pt := ccmCrypt(block, nonce, ct, l)
	want := ccmTag(block, nonce, pt, aad, tagLen, l)
	if subtle.ConstantTimeCompare(tag, want) != 1 {
		return nil, errors.New("coap: OSCORE AEAD verification failed")
	}
	return pt, nil
}

func ccmCounterBlock(nonce []byte, counter uint64, l int) []byte {
	b := make([]byte, 16)
	b[0] = byte(l - 1)
	copy(b[1:], nonce)
	for i := 0; i < l; i++ {
		b[15-i] = byte(counter >> (8 * uint(i)))
	}
	return b
}

func ccmCrypt(block cipher.Block, nonce, in []byte, l int) []byte {
	out := make([]byte, len(in))
	var ks [16]byte
	for i := 0; i < len(in); i += 16 {
		block.Encrypt(ks[:], ccmCounterBlock(nonce, uint64(i/16)+1, l))
		for j := 0; j < 16 && i+j < len(in); j++ {
			out[i+j] = in[i+j] ^ ks[j]
		}
	}
	return out
}

func ccmTag(block cipher.Block, nonce, plaintext, aad []byte, tagLen, l int) []byte {
	b0 := make([]byte, 16)
	flags := byte((tagLen-2)/2) << 3
	flags |= byte(l - 1)
	if len(aad) > 0 {
		flags |= 1 << 6
	}
	b0[0] = flags
	copy(b0[1:], nonce)
	for i := 0; i < l; i++ {
		b0[15-i] = byte(uint64(len(plaintext)) >> (8 * uint(i)))
	}
	var x [16]byte
	macBlock := func(b []byte) {
		for i := 0; i < 16; i++ {
			x[i] ^= b[i]
		}
		block.Encrypt(x[:], x[:])
	}
	macBlock(b0)
	if len(aad) > 0 {
		var enc []byte
		switch {
		case len(aad) < 65280:
			enc = []byte{byte(len(aad) >> 8), byte(len(aad))}
		case uint64(len(aad)) < 1<<32:
			enc = make([]byte, 6)
			enc[0] = 0xff
			enc[1] = 0xfe
			binary.BigEndian.PutUint32(enc[2:], uint32(len(aad)))
		default:
			enc = make([]byte, 10)
			enc[0] = 0xff
			enc[1] = 0xff
			binary.BigEndian.PutUint64(enc[2:], uint64(len(aad)))
		}
		data := append(enc, aad...)
		for len(data)%16 != 0 {
			data = append(data, 0)
		}
		for i := 0; i < len(data); i += 16 {
			macBlock(data[i : i+16])
		}
	}
	for i := 0; i < len(plaintext); i += 16 {
		var b [16]byte
		copy(b[:], plaintext[i:min(i+16, len(plaintext))])
		macBlock(b[:])
	}
	// Tag is CBC-MAC truncated and masked with S0.
	var s0 [16]byte
	block.Encrypt(s0[:], ccmCounterBlock(nonce, 0, l))
	tag := make([]byte, tagLen)
	for i := 0; i < tagLen; i++ {
		tag[i] = x[i] ^ s0[i]
	}
	return tag
}

// ---- OSCORE security context (RFC 8613 §3.2) ----

const oscoreAlg = 10 // AES-CCM-16-64-128

// OSCOREContext is one pairwise OSCORE security context. The peer
// holds the mirror context (Sender/Recipient IDs swapped, same
// Master Secret/Salt/ID Context). Safe for concurrent use.
type OSCOREContext struct {
	senderID, recipientID, idContext []byte
	senderKey, recipientKey          []byte
	commonIV                         []byte

	mu         sync.Mutex
	senderSeq  uint64
	replayInit bool
	replayHigh uint64
	replayBits uint64 // bit i set = seq (replayHigh-i) already seen
}

// NewOSCOREContext derives Sender/Recipient Keys and the Common IV
// from the master secret/salt (RFC 8613 §3.2.1 HKDF info structure).
func NewOSCOREContext(masterSecret, masterSalt, senderID, recipientID, idContext []byte) (*OSCOREContext, error) {
	if len(masterSecret) == 0 {
		return nil, errors.New("coap: OSCORE master secret required")
	}
	if len(senderID) > 7 || len(recipientID) > 7 {
		return nil, errors.New("coap: OSCORE sender/recipient ID over 7 bytes (subset limit)")
	}
	if bytes.Equal(senderID, recipientID) {
		return nil, errors.New("coap: OSCORE sender and recipient IDs must differ")
	}
	derive := func(id []byte, typ string, length int) []byte {
		var ctx []byte
		if idContext == nil {
			ctx = cborNull()
		} else {
			ctx = cborBstr(idContext)
		}
		info := cborConcat(cborArray(5), cborBstr(id), ctx,
			cborUint(oscoreAlg), cborTstr(typ), cborUint(uint64(length)))
		return hkdfSHA256(masterSecret, masterSalt, info, length)
	}
	return &OSCOREContext{
		senderID:     append([]byte(nil), senderID...),
		recipientID:  append([]byte(nil), recipientID...),
		idContext:    append([]byte(nil), idContext...),
		senderKey:    derive(senderID, "Key", 16),
		recipientKey: derive(recipientID, "Key", 16),
		commonIV:     derive([]byte{}, "IV", 13),
	}, nil
}

// nonce builds the AEAD nonce: Common IV XOR (ID-length byte ||
// Sender ID || Partial IV right-aligned in the last 5 bytes)
// (RFC 8613 §5.2).
func (c *OSCOREContext) nonce(senderID []byte, piv uint64) []byte {
	n := append([]byte(nil), c.commonIV...)
	n[0] ^= byte(len(senderID))
	for i, b := range senderID {
		n[1+i] ^= b
	}
	for i := 0; i < 5; i++ {
		n[12-i] ^= byte(piv >> (8 * uint(i)))
	}
	return n
}

// aad builds the COSE Encrypt0 AAD with the RFC 8613 external AAD
// [version, alg, request_kid, request_piv, options(empty subset)].
func (c *OSCOREContext) aad(requestKID []byte, requestPIV uint64) []byte {
	ext := cborConcat(cborArray(5), cborUint(1), cborUint(oscoreAlg),
		cborBstr(requestKID), cborBstr(pivBytes(requestPIV)), cborBstr(nil))
	return cborConcat(cborArray(3), cborTstr("Encrypt0"), cborBstr(nil), cborBstr(ext))
}

func pivBytes(seq uint64) []byte {
	if seq == 0 {
		return []byte{0}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], seq)
	i := 0
	for tmp[i] == 0 {
		i++
	}
	return append([]byte(nil), tmp[i:]...)
}

// unprotectedOption reports whether an option stays in the outer
// message in this subset (class U).
func unprotectedOption(num int) bool {
	switch num {
	case optObserve, optBlock1, optBlock2, optNoResponse, optOSCORE:
		return true
	}
	return false
}

// plaintext encodes code || inner options || 0xFF || payload.
func oscorePlaintext(code int, opts []option, payload []byte) []byte {
	out := []byte{byte(code)}
	sorted := append([]option(nil), opts...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].num < sorted[j].num })
	prev := 0
	for _, o := range sorted {
		var enc []byte
		enc, prev = encodeOption(o.num, o.val, prev)
		out = append(out, enc...)
	}
	if len(payload) > 0 {
		out = append(out, 0xFF)
		out = append(out, payload...)
	}
	return out
}

func splitOptions(opts []option) (inner, outer []option) {
	for _, o := range opts {
		if unprotectedOption(o.num) {
			outer = append(outer, o)
		} else {
			inner = append(inner, o)
		}
	}
	return inner, outer
}

// oscoreOptionValue encodes the OSCORE option for a request:
// flag byte (h=ID-context present, k=kid present, n=PIV length),
// Partial IV, [ID context], [kid] (RFC 8613 §6.1).
func (c *OSCOREContext) oscoreOptionValue(piv uint64) []byte {
	pivB := pivBytes(piv)
	flags := byte(len(pivB)) | 1<<3 // k=1: kid follows
	if c.idContext != nil {
		flags |= 1 << 4 // h=1
	}
	out := []byte{flags}
	out = append(out, pivB...)
	if c.idContext != nil {
		out = append(out, byte(len(c.idContext)))
		out = append(out, c.idContext...)
	}
	out = append(out, c.senderID...)
	return out
}

type oscoreOptionFields struct {
	piv       uint64
	kid       []byte
	idContext []byte
	hasCtx    bool
}

func parseOSCOREOption(val []byte) (oscoreOptionFields, error) {
	var f oscoreOptionFields
	if len(val) == 0 {
		return f, nil // response form: empty
	}
	flags := val[0]
	if flags&0xE0 != 0 {
		return f, errors.New("coap: OSCORE option reserved bits set")
	}
	n := int(flags & 0x07)
	if n > 5 || len(val) < 1+n {
		return f, errors.New("coap: OSCORE option bad Partial IV length")
	}
	for _, b := range val[1 : 1+n] {
		f.piv = f.piv<<8 | uint64(b)
	}
	pos := 1 + n
	if flags&(1<<4) != 0 {
		if pos >= len(val) || pos+1+int(val[pos]) > len(val) {
			return f, errors.New("coap: OSCORE option bad ID context")
		}
		f.hasCtx = true
		f.idContext = append([]byte(nil), val[pos+1:pos+1+int(val[pos])]...)
		pos += 1 + int(val[pos])
	}
	if flags&(1<<3) != 0 {
		f.kid = append([]byte(nil), val[pos:]...)
	} else if pos != len(val) {
		return f, errors.New("coap: OSCORE option trailing bytes")
	}
	return f, nil
}

// ProtectRequestDatagram protects one request (outer code POST,
// OSCORE option with fresh Partial IV). Returns the datagram and
// the Partial IV, which the caller needs to unprotect the response.
func (c *OSCOREContext) ProtectRequestDatagram(typ int, mid uint16, token []byte, code int, path, query string, payload []byte) ([]byte, uint64, error) {
	var opts []option
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg != "" {
			opts = append(opts, option{optURIPath, []byte(seg)})
		}
	}
	if query != "" {
		for _, q := range strings.Split(query, "&") {
			opts = append(opts, option{optURIQuery, []byte(q)})
		}
	}
	return c.protectRequest(typ, mid, token, code, opts, payload)
}

func (c *OSCOREContext) protectRequest(typ int, mid uint16, token []byte, code int, opts []option, payload []byte) ([]byte, uint64, error) {
	c.mu.Lock()
	seq := c.senderSeq
	if seq >= 1<<40 {
		c.mu.Unlock()
		return nil, 0, errors.New("coap: OSCORE sender sequence exhausted; rekey")
	}
	c.senderSeq++
	c.mu.Unlock()
	inner, outer := splitOptions(opts)
	pt := oscorePlaintext(code, inner, payload)
	ct, err := aesCCMSeal(c.senderKey, c.nonce(c.senderID, seq), pt, c.aad(c.senderID, seq), 8)
	if err != nil {
		return nil, 0, err
	}
	outer = append(outer, option{optOSCORE, c.oscoreOptionValue(seq)})
	return buildMsg(typ, CodePOST, mid, token, outer, ct), seq, nil
}

// checkReplay reports whether seq is inside the replay window and
// unseen; markReplay records it after successful verification.
func (c *OSCOREContext) checkReplay(seq uint64) bool {
	if !c.replayInit {
		return true
	}
	if seq > c.replayHigh {
		return true
	}
	diff := c.replayHigh - seq
	if diff >= 64 {
		return false // too old
	}
	return c.replayBits&(1<<diff) == 0
}

func (c *OSCOREContext) markReplay(seq uint64) {
	if !c.replayInit || seq > c.replayHigh {
		if c.replayInit {
			shift := seq - c.replayHigh
			if shift >= 64 {
				c.replayBits = 0
			} else {
				c.replayBits <<= shift
			}
		}
		c.replayInit = true
		c.replayHigh = seq
		c.replayBits |= 1
		return
	}
	c.replayBits |= 1 << (c.replayHigh - seq)
}

// UnprotectRequestDatagram verifies and decrypts an OSCORE request,
// returning the reconstructed inner request datagram (same type,
// MID and token; outer unprotected options merged in) and its
// Partial IV. Replayed or too-old Partial IVs are rejected.
func (c *OSCOREContext) UnprotectRequestDatagram(data []byte) ([]byte, uint64, error) {
	m, err := parse(data)
	if err != nil {
		return nil, 0, err
	}
	vals := m.optionValues(optOSCORE)
	if len(vals) != 1 {
		return nil, 0, errors.New("coap: missing OSCORE option")
	}
	f, err := parseOSCOREOption(vals[0])
	if err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(f.kid, c.recipientID) {
		return nil, 0, fmt.Errorf("coap: OSCORE kid %q is not the expected recipient", f.kid)
	}
	if f.hasCtx && !bytes.Equal(f.idContext, c.idContext) {
		return nil, 0, errors.New("coap: OSCORE ID context mismatch")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.checkReplay(f.piv) {
		return nil, 0, fmt.Errorf("coap: OSCORE replayed/too-old Partial IV %d", f.piv)
	}
	pt, err := aesCCMOpen(c.recipientKey, c.nonce(c.recipientID, f.piv), m.payload,
		c.aad(c.recipientID, f.piv), 8)
	if err != nil {
		return nil, 0, err
	}
	if len(pt) == 0 {
		return nil, 0, errors.New("coap: OSCORE empty plaintext")
	}
	innerOpts, payload, err := parseOptions(pt[1:])
	if err != nil {
		return nil, 0, err
	}
	for _, o := range innerOpts {
		if o.num == optOSCORE {
			return nil, 0, errors.New("coap: nested OSCORE option in plaintext")
		}
	}
	opts := append([]option(nil), innerOpts...)
	for _, o := range m.options {
		if o.num != optOSCORE {
			opts = append(opts, o) // unprotected outer options
		}
	}
	c.markReplay(f.piv)
	return buildMsg(m.typ, int(pt[0]), m.mid, m.token, opts, payload), f.piv, nil
}

// ProtectResponseDatagram protects an inner response datagram for
// the request with the given Partial IV (outer code 2.04, empty
// OSCORE option, RFC 8613 §5.3).
func (c *OSCOREContext) ProtectResponseDatagram(inner []byte, requestPIV uint64) ([]byte, error) {
	m, err := parse(inner)
	if err != nil {
		return nil, err
	}
	innerOpts, outer := splitOptions(m.options)
	pt := oscorePlaintext(m.code, innerOpts, m.payload)
	ct, err := aesCCMSeal(c.senderKey, c.nonce(c.senderID, requestPIV), pt,
		c.aad(c.recipientID, requestPIV), 8)
	if err != nil {
		return nil, err
	}
	outer = append(outer, option{optOSCORE, []byte{}})
	return buildMsg(m.typ, CodeChanged, m.mid, m.token, outer, ct), nil
}

// UnprotectResponseDatagram decrypts an OSCORE response bound to
// requestPIV (the Partial IV of the request it answers).
func (c *OSCOREContext) UnprotectResponseDatagram(data []byte, requestPIV uint64) ([]byte, error) {
	m, err := parse(data)
	if err != nil {
		return nil, err
	}
	if len(m.optionValues(optOSCORE)) != 1 {
		return nil, errors.New("coap: missing OSCORE option in response")
	}
	pt, err := aesCCMOpen(c.recipientKey, c.nonce(c.recipientID, requestPIV), m.payload,
		c.aad(c.senderID, requestPIV), 8)
	if err != nil {
		return nil, err
	}
	if len(pt) == 0 {
		return nil, errors.New("coap: OSCORE empty plaintext")
	}
	innerOpts, payload, err := parseOptions(pt[1:])
	if err != nil {
		return nil, err
	}
	opts := append([]option(nil), innerOpts...)
	for _, o := range m.options {
		if o.num != optOSCORE {
			opts = append(opts, o)
		}
	}
	return buildMsg(m.typ, int(pt[0]), m.mid, m.token, opts, payload), nil
}

// processOSCORE is the server hook: unprotect, process inner,
// protect responses. Empty ACKs pass through unprotected.
func (s *server) processOSCORE(m *message, data []byte, addr *net.UDPAddr, send func([]byte), multicast bool) {
	ctx := s.opts.OSCORE
	if ctx == nil {
		e := &exchange{s: s, addr: addr, send: send, req: m, multicast: multicast}
		e.respond(CodeUnauthorized, nil, []byte("OSCORE not configured"), false)
		return
	}
	inner, piv, err := ctx.UnprotectRequestDatagram(data)
	if err != nil {
		e := &exchange{s: s, addr: addr, send: send, req: m, multicast: multicast}
		e.respond(CodeUnauthorized, nil, []byte(err.Error()), false)
		return
	}
	s.processSendInner(inner, addr, func(resp []byte) {
		rm, perr := parse(resp)
		if perr != nil || rm.code == 0 {
			send(resp) // empty ACK / unparseable: pass through
			return
		}
		protected, perr := ctx.ProtectResponseDatagram(resp, piv)
		if perr != nil {
			send(resp)
			return
		}
		send(protected)
	}, multicast, true)
}

// GetOSCORE performs an OSCORE-protected GET over UDP.
func GetOSCORE(addr, path string, ctx *OSCOREContext) (int, []byte, error) {
	return doOSCORE(addr, CodeGET, path, nil, ctx)
}

// PutOSCORE performs an OSCORE-protected PUT over UDP.
func PutOSCORE(addr, path string, payload []byte, ctx *OSCOREContext) (int, []byte, error) {
	return doOSCORE(addr, CodePUT, path, payload, ctx)
}

func doOSCORE(addr string, code int, path string, payload []byte, ctx *OSCOREContext) (int, []byte, error) {
	if ctx == nil {
		return 0, nil, errors.New("coap: nil OSCORE context")
	}
	t, closeFn, err := dialTransport(addr)
	if err != nil {
		return 0, nil, err
	}
	defer closeFn()
	token, mid := randomTokenMID()
	req, piv, err := ctx.ProtectRequestDatagram(typeCON, mid, token, code, path, "", payload)
	if err != nil {
		return 0, nil, err
	}
	m, err := t.roundTrip(req)
	if err != nil {
		return 0, nil, err
	}
	// Re-encode the received message to unprotect it (roundTrip
	// returns the parsed form).
	raw := buildMsg(m.typ, m.code, m.mid, m.token, m.options, m.payload)
	inner, err := ctx.UnprotectResponseDatagram(raw, piv)
	if err != nil {
		return 0, nil, err
	}
	im, err := parse(inner)
	if err != nil {
		return 0, nil, err
	}
	return im.code, im.payload, nil
}
