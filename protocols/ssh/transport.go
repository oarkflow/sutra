package ssh

// Transport layer (RFC 4253): binary packet protocol, version exchange,
// key exchange (curve25519-sha256 RFC 8731, ecdh-sha2-nistp256/384/521
// RFC 5656, diffie-hellman-group14-sha256 RFC 8268), ciphers
// (chacha20-poly1305@openssh.com, aes128/256-gcm@openssh.com RFC 5647,
// aes128/256-ctr with hmac-sha2-256/512), zlib compression (immediate
// and delayed), strict-kex and ext-info extensions, and client- or
// server-initiated rekey.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"strings"
	"time"
)

// SSH message numbers (RFC 4253/4252/4254, RFC 8308).
const (
	msgDisconnect           = 1
	msgIgnore               = 2
	msgUnimplemented        = 3
	msgDebug                = 4
	msgServiceRequest       = 5
	msgServiceAccept        = 6
	msgExtInfo              = 7
	msgKexInit              = 20
	msgNewKeys              = 21
	msgKexDHInit            = 30 // KEX_ECDH_INIT / KEXDH_INIT
	msgKexDHReply           = 31
	msgUserauthRequest      = 50
	msgUserauthFailure      = 51
	msgUserauthSuccess      = 52
	msgUserauthBanner       = 53
	msgUserauthPKOK         = 60 // also keyboard-interactive INFO_REQUEST
	msgUserauthInfoResponse = 61
	msgGlobalRequest        = 80
	msgRequestSuccess       = 81
	msgRequestFailure       = 82
	msgChannelOpen          = 90
	msgChannelOpenConf      = 91
	msgChannelOpenFail      = 92
	msgChannelWindow        = 93
	msgChannelData          = 94
	msgChannelExtData       = 95
	msgChannelEOF           = 96
	msgChannelClose         = 97
	msgChannelRequest       = 98
	msgChannelSuccess       = 99
	msgChannelFailure       = 100
)

const maxPacketLen = 1 << 20

// --- wire encoding helpers -------------------------------------------------

func putUint32(b *bytes.Buffer, v uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	b.Write(tmp[:])
}

func putUint64(b *bytes.Buffer, v uint64) {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	b.Write(tmp[:])
}

func putString(b *bytes.Buffer, s []byte) {
	putUint32(b, uint32(len(s)))
	b.Write(s)
}

func putNameList(b *bytes.Buffer, s string) { putString(b, []byte(s)) }

// putMpint encodes a non-negative big integer in SSH mpint format.
func putMpint(b *bytes.Buffer, v []byte) {
	v = bytes.TrimLeft(v, "\x00")
	if len(v) > 0 && v[0]&0x80 != 0 {
		putUint32(b, uint32(len(v)+1))
		b.WriteByte(0)
		b.Write(v)
		return
	}
	putString(b, v)
}

type parser struct {
	buf []byte
	err error
}

func (p *parser) byte() byte {
	if p.err != nil || len(p.buf) < 1 {
		p.err = io.ErrUnexpectedEOF
		return 0
	}
	v := p.buf[0]
	p.buf = p.buf[1:]
	return v
}

func (p *parser) boolean() bool { return p.byte() != 0 }

func (p *parser) uint32() uint32 {
	if p.err != nil || len(p.buf) < 4 {
		p.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.BigEndian.Uint32(p.buf)
	p.buf = p.buf[4:]
	return v
}

func (p *parser) uint64() uint64 {
	if p.err != nil || len(p.buf) < 8 {
		p.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.BigEndian.Uint64(p.buf)
	p.buf = p.buf[8:]
	return v
}

func (p *parser) str() []byte {
	n := p.uint32()
	if p.err != nil || uint64(n) > uint64(len(p.buf)) {
		p.err = io.ErrUnexpectedEOF
		return nil
	}
	v := p.buf[:n]
	p.buf = p.buf[n:]
	return v
}

// mpint parses an SSH mpint as a non-negative big integer.
func (p *parser) mpint() *big.Int {
	b := p.str()
	if p.err != nil {
		return nil
	}
	if len(b) > 0 && b[0]&0x80 != 0 {
		p.err = errors.New("ssh: negative mpint")
		return nil
	}
	return new(big.Int).SetBytes(b)
}

func nameListHas(list, name string) bool {
	for _, n := range strings.Split(list, ",") {
		if n == name {
			return true
		}
	}
	return false
}

// chooseAlg implements RFC 4253 §7.1 negotiation: the first algorithm
// on the client's list that is also on ours.
func chooseAlg(clientList string, ours []string) string {
	for _, name := range strings.Split(clientList, ",") {
		for _, o := range ours {
			if name == o {
				return name
			}
		}
	}
	return ""
}

// --- packet cipher ---------------------------------------------------------

// packetCipher is the per-direction packet protection state. A nil
// *packetCipher means plaintext (before the first NEWKEYS).
type packetCipher struct {
	kind      string // "gcm", "ctr", "chacha"
	blockSize int
	aead      cipher.AEAD   // gcm
	nonce     []byte        // gcm
	stream    cipher.Stream // ctr
	macKey    []byte        // ctr
	etm       bool          // encrypt-then-mac
	macHash   func() hash.Hash
	chachaKey []byte // chacha, 64 bytes
}

type cipherParams struct {
	kind      string
	keyLen    int
	ivLen     int
	blockSize int
}

var cipherTable = map[string]cipherParams{
	"chacha20-poly1305@openssh.com": {"chacha", 64, 0, 8},
	"aes256-gcm@openssh.com":        {"gcm", 32, 12, 16},
	"aes128-gcm@openssh.com":        {"gcm", 16, 12, 16},
	"aes256-ctr":                    {"ctr", 32, 16, 16},
	"aes128-ctr":                    {"ctr", 16, 16, 16},
}

var ourCiphers = []string{
	"chacha20-poly1305@openssh.com",
	"aes256-gcm@openssh.com",
	"aes128-gcm@openssh.com",
	"aes256-ctr",
	"aes128-ctr",
}

var macTable = map[string]struct {
	keyLen int
	hash   func() hash.Hash
}{
	"hmac-sha2-256":                 {32, sha256.New},
	"hmac-sha2-512":                 {64, sha512.New},
	"hmac-sha2-256-etm@openssh.com": {32, sha256.New},
	"hmac-sha2-512-etm@openssh.com": {64, sha512.New},
}

var ourMACs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"}

var ourKexAlgorithms = []string{
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"ecdh-sha2-nistp256",
	"ecdh-sha2-nistp384",
	"ecdh-sha2-nistp521",
	"diffie-hellman-group14-sha256",
}

func newPacketCipher(cipherName, macName string, iv, key, macKey []byte) (*packetCipher, error) {
	params, ok := cipherTable[cipherName]
	if !ok {
		return nil, fmt.Errorf("ssh: unknown cipher %q", cipherName)
	}
	pc := &packetCipher{kind: params.kind, blockSize: params.blockSize}
	switch params.kind {
	case "gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		pc.aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		pc.nonce = append([]byte(nil), iv...)
	case "ctr":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		pc.stream = cipher.NewCTR(block, iv)
		mac, ok := macTable[macName]
		if !ok {
			return nil, fmt.Errorf("ssh: unknown mac %q", macName)
		}
		pc.macKey = append([]byte(nil), macKey...)
		pc.macHash = mac.hash
		pc.etm = strings.HasSuffix(macName, "-etm@openssh.com")
	case "chacha":
		pc.chachaKey = append([]byte(nil), key...)
	}
	return pc, nil
}

// mac computes HMAC over sequence-number || plaintext packet
// (RFC 4253 §6.4: the MAC covers the unencrypted packet).
func (pc *packetCipher) mac(seq uint32, plain []byte) []byte {
	m := hmac.New(pc.macHash, pc.macKey)
	var sb [4]byte
	binary.BigEndian.PutUint32(sb[:], seq)
	m.Write(sb[:])
	m.Write(plain)
	return m.Sum(nil)
}

// --- packet layer ----------------------------------------------------------

// writePacket sends one payload, blocking while a rekey is in progress
// (strict-kex forbids non-kex packets between KEXINIT and NEWKEYS; the
// same gating is harmless without strict-kex).
func (c *conn) writePacket(payload []byte) error {
	return c.writePacketMode(payload, false)
}

// writeKexPacket sends a key-exchange packet, bypassing the rekey gate.
func (c *conn) writeKexPacket(payload []byte) error {
	return c.writePacketMode(payload, true)
}

func (c *conn) writePacketMode(payload []byte, kex bool) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	for c.rekeying && !kex {
		c.sendCond.Wait()
	}
	return c.writePacketLocked(payload)
}

// writePacketLocked sends one payload. Caller holds sendMu (and has
// passed the rekey gate). Compression, if active, applies to every
// packet including key-exchange packets during a rekey.
func (c *conn) writePacketLocked(payload []byte) error {
	if c.sendComp != nil {
		payload = c.sendComp.compress(payload)
	}
	block := 8
	overhead := 4 // length field counts toward block alignment
	if c.sendCipher != nil {
		block = c.sendCipher.blockSize
		if c.sendCipher.kind == "gcm" || c.sendCipher.kind == "chacha" || c.sendCipher.etm {
			// AEAD ciphers: the length field is not counted; the
			// packet_length portion itself is block-aligned
			// (RFC 5647, PROTOCOL.chacha20poly1305).
			overhead = 0
		}
	}
	padding := block - (overhead+1+len(payload))%block
	if padding < 4 {
		padding += block
	}
	pktLen := 1 + len(payload) + padding
	plain := make([]byte, 0, 4+pktLen)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(pktLen))
	plain = append(plain, hdr[:]...)
	plain = append(plain, byte(padding))
	plain = append(plain, payload...)
	pad := make([]byte, padding)
	if _, err := rand.Read(pad); err != nil {
		return err
	}
	plain = append(plain, pad...)

	var out []byte
	switch {
	case c.sendCipher == nil:
		out = plain
	case c.sendCipher.kind == "gcm":
		out = append(out, hdr[:]...)
		out = c.sendCipher.aead.Seal(out, c.sendCipher.nonce, plain[4:], hdr[:])
		incNonce(c.sendCipher.nonce)
	case c.sendCipher.kind == "ctr" && c.sendCipher.etm:
		// EtM: length in clear, encrypt body only, MAC over
		// seq || length || ciphertext.
		ct := make([]byte, len(plain)-4)
		c.sendCipher.stream.XORKeyStream(ct, plain[4:])
		out = append(append([]byte(nil), hdr[:]...), ct...)
		out = append(out, c.sendCipher.mac(c.sendSeq, out)...)
	case c.sendCipher.kind == "ctr":
		mac := c.sendCipher.mac(c.sendSeq, plain)
		out = make([]byte, len(plain))
		c.sendCipher.stream.XORKeyStream(out, plain)
		out = append(out, mac...)
	case c.sendCipher.kind == "chacha":
		out = chachaPolySeal(c.sendCipher.chachaKey, c.sendSeq, plain)
	}
	c.nc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
	if _, err := c.nc.Write(out); err != nil {
		return err
	}
	c.sendSeq++
	c.bytesTotal.Add(int64(len(out)))
	c.maybeSignalRekey()
	return nil
}

// incNonce increments the 64-bit invocation counter (last 8 bytes) of a
// 12-byte GCM nonce (RFC 5647 §6.1).
func incNonce(n []byte) {
	for i := len(n) - 1; i >= len(n)-8; i-- {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

// readPacket reads one payload. Only the reader goroutine (or the
// handshake, before the reader starts) calls it, so the receive cipher
// and compression state need no lock; state changes are applied by the
// reader between packets via the inbound ack mechanism (see ssh.go).
func (c *conn) readPacket() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return nil, err
	}
	seq := c.recvSeq
	var pktLen uint32
	var body []byte
	switch {
	case c.recvCipher == nil:
		pktLen = binary.BigEndian.Uint32(hdr[:])
		if err := checkPktLen(pktLen); err != nil {
			return nil, err
		}
		body = make([]byte, pktLen)
		if _, err := io.ReadFull(c.br, body); err != nil {
			return nil, err
		}
		c.bytesTotal.Add(int64(4 + pktLen))
	case c.recvCipher.kind == "gcm":
		pktLen = binary.BigEndian.Uint32(hdr[:])
		if err := checkPktLen(pktLen); err != nil {
			return nil, err
		}
		sealed := make([]byte, int(pktLen)+c.recvCipher.aead.Overhead())
		if _, err := io.ReadFull(c.br, sealed); err != nil {
			return nil, err
		}
		var err error
		body, err = c.recvCipher.aead.Open(nil, c.recvCipher.nonce, sealed, hdr[:])
		incNonce(c.recvCipher.nonce)
		if err != nil {
			return nil, fmt.Errorf("ssh: decrypt: %w", err)
		}
		c.bytesTotal.Add(int64(4 + len(sealed)))
	case c.recvCipher.kind == "ctr" && c.recvCipher.etm:
		pktLen = binary.BigEndian.Uint32(hdr[:])
		if err := checkPktLen(pktLen); err != nil {
			return nil, err
		}
		ct := make([]byte, pktLen)
		if _, err := io.ReadFull(c.br, ct); err != nil {
			return nil, err
		}
		macLen := c.recvCipher.macHash().Size()
		gotMAC := make([]byte, macLen)
		if _, err := io.ReadFull(c.br, gotMAC); err != nil {
			return nil, err
		}
		macInput := append(append([]byte(nil), hdr[:]...), ct...)
		if !hmac.Equal(gotMAC, c.recvCipher.mac(seq, macInput)) {
			return nil, errors.New("ssh: EtM MAC verification failed")
		}
		body = make([]byte, pktLen)
		c.recvCipher.stream.XORKeyStream(body, ct)
		c.bytesTotal.Add(int64(4+pktLen) + int64(macLen))
	case c.recvCipher.kind == "ctr":
		plainHdr := make([]byte, 4)
		c.recvCipher.stream.XORKeyStream(plainHdr, hdr[:])
		pktLen = binary.BigEndian.Uint32(plainHdr)
		if err := checkPktLen(pktLen); err != nil {
			return nil, err
		}
		ct := make([]byte, pktLen)
		if _, err := io.ReadFull(c.br, ct); err != nil {
			return nil, err
		}
		body = make([]byte, pktLen)
		c.recvCipher.stream.XORKeyStream(body, ct)
		macLen := c.recvCipher.macHash().Size()
		gotMAC := make([]byte, macLen)
		if _, err := io.ReadFull(c.br, gotMAC); err != nil {
			return nil, err
		}
		plain := append(append([]byte(nil), plainHdr...), body...)
		if !hmac.Equal(gotMAC, c.recvCipher.mac(seq, plain)) {
			return nil, errors.New("ssh: MAC verification failed")
		}
		c.bytesTotal.Add(int64(4+pktLen) + int64(macLen))
	case c.recvCipher.kind == "chacha":
		pktLen = chachaPolyLength(c.recvCipher.chachaKey, seq, hdr[:])
		if err := checkPktLen(pktLen); err != nil {
			return nil, err
		}
		rest := make([]byte, int(pktLen)+16)
		if _, err := io.ReadFull(c.br, rest); err != nil {
			return nil, err
		}
		ct := append(append([]byte(nil), hdr[:]...), rest[:pktLen]...)
		var ok bool
		body, ok = chachaPolyOpen(c.recvCipher.chachaKey, seq, ct, rest[pktLen:])
		if !ok {
			return nil, errors.New("ssh: chacha20-poly1305 tag verification failed")
		}
		c.bytesTotal.Add(int64(4 + len(rest)))
	}
	if len(body) == 0 {
		return nil, errors.New("ssh: empty packet body")
	}
	padLen := int(body[0])
	if padLen < 4 || 1+padLen > len(body) {
		return nil, errors.New("ssh: bad padding")
	}
	payload := body[1 : len(body)-padLen]
	c.recvSeq++
	c.maybeSignalRekey()
	if c.recvComp != nil {
		var err error
		payload, err = c.recvComp.decompress(payload)
		if err != nil {
			return nil, fmt.Errorf("ssh: decompress: %w", err)
		}
	}
	return payload, nil
}

func checkPktLen(pktLen uint32) error {
	if pktLen < 5 || pktLen > maxPacketLen {
		return fmt.Errorf("ssh: bad packet length %d", pktLen)
	}
	return nil
}

// --- key exchange ----------------------------------------------------------

func (c *conn) compressionAlgorithms() []string {
	if len(c.srv.CompressionAlgorithms) > 0 {
		return c.srv.CompressionAlgorithms
	}
	return []string{"zlib@openssh.com", "zlib", "none"}
}

func (c *conn) buildKexInit() []byte {
	var b bytes.Buffer
	b.WriteByte(msgKexInit)
	cookie := make([]byte, 16)
	rand.Read(cookie)
	b.Write(cookie)
	putNameList(&b, strings.Join(ourKexAlgorithms, ",")+
		",ext-info-s,kex-strict-s-v00@openssh.com")
	putNameList(&b, strings.Join(hostKeyAlgos(c.signer, c.hostCert), ","))
	ciphers := strings.Join(ourCiphers, ",")
	putNameList(&b, ciphers)
	putNameList(&b, ciphers)
	macs := strings.Join(ourMACs, ",")
	putNameList(&b, macs)
	putNameList(&b, macs)
	comp := strings.Join(c.compressionAlgorithms(), ",")
	putNameList(&b, comp)
	putNameList(&b, comp)
	putNameList(&b, "")
	putNameList(&b, "")
	b.WriteByte(0) // first_kex_packet_follows
	putUint32(&b, 0)
	return b.Bytes()
}

// handshake performs version exchange and the initial key exchange.
func (c *conn) handshake() error {
	if _, err := io.WriteString(c.nc, serverVersion+"\r\n"); err != nil {
		return err
	}
	// Client version: tolerate preamble lines not starting with SSH-
	// (RFC 4253 §4.2), bounded in count and length by the reader deadline.
	var clientVersion string
	for i := 0; i < 50; i++ {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return err
		}
		if len(line) > 512 {
			return errors.New("ssh: version line too long")
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			clientVersion = line
			break
		}
	}
	if !strings.HasPrefix(clientVersion, "SSH-2.0-") &&
		!strings.HasPrefix(clientVersion, "SSH-1.99-") {
		return fmt.Errorf("ssh: unsupported client version %q", clientVersion)
	}
	c.clientVersion = clientVersion
	return c.keyExchange(nil, nil)
}

// inbound is one packet from the reader goroutine plus its ack. The
// ack must be called exactly once; an optional apply function runs in
// the reader goroutine before the next packet is read, which is how
// receive-cipher/compression state changes stay race-free and ordered
// (e.g. swapping keys after NEWKEYS, enabling delayed compression
// after auth success).
type inbound struct {
	pkt []byte
	err error
	ack func(apply func())
}

// nextInbound returns the next packet: directly during the handshake
// (reader not started yet), otherwise from the reader goroutine.
func (c *conn) nextInbound() inbound {
	if c.pktCh == nil {
		pkt, err := c.readPacket()
		return inbound{pkt: pkt, err: err, ack: func(apply func()) {
			if apply != nil {
				apply()
			}
		}}
	}
	select {
	case in := <-c.pktCh:
		return in
	case <-c.done:
		return inbound{err: errors.New("ssh: connection closed"),
			ack: func(func()) {}}
	}
}

// readKexPacket reads packets until one of the wanted message types
// arrives during key exchange. IGNORE/DEBUG/UNIMPLEMENTED are dropped
// (unless strict-kex forbids them in the initial exchange); other
// non-kex packets received during a rekey before the client's KEXINIT
// (in flight when we initiated) are queued for the serve loop. After
// the client's KEXINIT, strict-kex forbids non-kex packets outright.
func (c *conn) readKexPacket(initial, seenClientKexInit bool, want ...byte) ([]byte, func(func()), error) {
	for {
		in := c.nextInbound()
		if in.err != nil {
			in.ack(nil)
			return nil, nil, in.err
		}
		if len(in.pkt) > 0 {
			for _, w := range want {
				if in.pkt[0] == w {
					return in.pkt, in.ack, nil
				}
			}
			switch in.pkt[0] {
			case msgIgnore, msgDebug, msgUnimplemented:
				if initial && c.strictKex {
					in.ack(nil)
					return nil, nil, errors.New("ssh: non-kex packet during strict initial key exchange")
				}
				in.ack(nil)
				continue
			}
		}
		if initial || (c.strictKex && seenClientKexInit) {
			in.ack(nil)
			return nil, nil, fmt.Errorf("ssh: unexpected packet %v during key exchange", in.pkt)
		}
		// In-flight non-kex packet during rekey: queue it.
		c.queued = append(c.queued, in.pkt)
		in.ack(nil)
	}
}

// initiateRekey starts a server-initiated rekey. Called by the serve
// goroutine only.
func (c *conn) initiateRekey() error {
	// Gate non-kex writes before our KEXINIT goes out.
	c.sendMu.Lock()
	c.rekeying = true
	c.sendMu.Unlock()
	ourInit := c.buildKexInit()
	if err := c.writeKexPacket(ourInit); err != nil {
		c.sendMu.Lock()
		c.rekeying = false
		c.sendCond.Broadcast()
		c.sendMu.Unlock()
		return err
	}
	return c.keyExchange(nil, ourInit)
}

// keyExchange runs one (re)key exchange. clientKexInit is the client's
// KEXINIT if already read (client-initiated rekey); ourKexInitPreSent
// is our KEXINIT if already sent (server-initiated rekey). The session
// ID is set by the first exchange and kept thereafter.
func (c *conn) keyExchange(clientKexInit, ourKexInitPreSent []byte) error {
	initial := c.sessionID == nil
	// Gate non-kex writes for the whole exchange. Setting the flag under
	// sendMu guarantees no channel packet slips in after this point: a
	// writer either completed before the flag was set or waits.
	c.sendMu.Lock()
	c.rekeying = true
	c.sendMu.Unlock()
	defer func() {
		c.sendMu.Lock()
		c.rekeying = false
		c.sendCond.Broadcast()
		c.sendMu.Unlock()
	}()

	ourKexInit := ourKexInitPreSent
	if ourKexInit == nil {
		ourKexInit = c.buildKexInit()
		if err := c.writeKexPacket(ourKexInit); err != nil {
			return err
		}
	}
	if clientKexInit == nil {
		pkt, ack, err := c.readKexPacket(initial, false, msgKexInit)
		if err != nil {
			return err
		}
		ack(nil)
		clientKexInit = pkt
	}
	if len(clientKexInit) == 0 || clientKexInit[0] != msgKexInit {
		return errors.New("ssh: expected KEXINIT")
	}
	p := &parser{buf: clientKexInit[1:]}
	if len(p.buf) < 16 {
		return errors.New("ssh: short KEXINIT")
	}
	p.buf = p.buf[16:] // cookie
	lists := make([]string, 10)
	for i := range lists {
		lists[i] = string(p.str())
	}
	guessFollows := p.boolean()
	if p.err != nil {
		return p.err
	}
	// Pseudo-algorithms are negotiated in the initial exchange only
	// (clients do not repeat them in rekey KEXINITs) and then apply
	// to every subsequent rekey.
	if initial {
		c.strictKex = nameListHas(lists[0], "kex-strict-c-v00@openssh.com")
		c.extInfo = nameListHas(lists[0], "ext-info-c")
	}

	kexAlg := chooseAlg(lists[0], ourKexAlgorithms)
	hostAlg := chooseAlg(lists[1], hostKeyAlgos(c.signer, c.hostCert))
	cipherC2S := chooseAlg(lists[2], ourCiphers)
	cipherS2C := chooseAlg(lists[3], ourCiphers)
	macC2S := chooseAlg(lists[4], ourMACs)
	macS2C := chooseAlg(lists[5], ourMACs)
	compC2S := chooseAlg(lists[6], c.compressionAlgorithms())
	compS2C := chooseAlg(lists[7], c.compressionAlgorithms())
	switch {
	case kexAlg == "":
		c.disconnect("no common kex algorithm")
		return errors.New("ssh: no common kex")
	case hostAlg == "":
		c.disconnect("no common host key algorithm")
		return errors.New("ssh: no common host key")
	case cipherC2S == "" || cipherS2C == "":
		c.disconnect("no common cipher")
		return errors.New("ssh: no common cipher")
	case (cipherTable[cipherC2S].kind == "ctr" && macC2S == "") ||
		(cipherTable[cipherS2C].kind == "ctr" && macS2C == ""):
		c.disconnect("no common MAC")
		return errors.New("ssh: no common mac")
	case compC2S == "" || compS2C == "":
		c.disconnect("no common compression")
		return errors.New("ssh: no common compression")
	}
	// If the client guessed and guessed wrong (its first kex or host key
	// choice is not the negotiated one), one guessed packet follows and
	// must be skipped (RFC 4253 §7.1).
	if guessFollows {
		firstKex := ""
		for _, name := range strings.Split(lists[0], ",") {
			if name != "ext-info-c" && !strings.HasPrefix(name, "kex-strict-") {
				firstKex = name
				break
			}
		}
		firstHost := strings.Split(lists[1], ",")[0]
		if firstKex != kexAlg || firstHost != hostAlg {
			in := c.nextInbound()
			in.ack(nil)
			if in.err != nil {
				return in.err
			}
		}
	}

	initPkt, ack, err := c.readKexPacket(initial, true, msgKexDHInit)
	if err != nil {
		return err
	}
	ack(nil)

	shared, qc, qs, hashAlg, err := runKex(kexAlg, initPkt[1:])
	if err != nil {
		return err
	}

	// Host key blob K_S and signature algorithm.
	var ks []byte
	sigAlg := hostAlg
	if IsCertAlgo(hostAlg) {
		ks = c.hostCert.Blob()
		sigAlg = plainAlgo(hostAlg)
		if sigAlg == "ssh-rsa" {
			// RSA certificate negotiated under its plain name: sign
			// with the strongest rsa-sha2 the client advertised.
			// (Under an rsa-sha2-*-cert name, plainAlgo already
			// yields the signature algorithm.)
			switch {
			case nameListHas(lists[1], "rsa-sha2-512"):
				sigAlg = "rsa-sha2-512"
			case nameListHas(lists[1], "rsa-sha2-256"):
				sigAlg = "rsa-sha2-256"
			}
		}
	} else {
		_, blob, err := EncodePublicKeyBlob(c.signer.Public())
		if err != nil {
			return err
		}
		ks = blob
	}

	// Exchange hash H. qc/qs are the client/server ephemeral values,
	// already encoded as they enter H (string for ECDH/curve25519,
	// mpint for DH); shared enters as mpint K.
	h := hashAlg()
	writeStr := func(s []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		h.Write(lb[:])
		h.Write(s)
	}
	for _, s := range [][]byte{
		[]byte(c.clientVersion), []byte(serverVersion),
		clientKexInit, ourKexInit, ks,
	} {
		writeStr(s)
	}
	h.Write(qc)
	h.Write(qs)
	var kb bytes.Buffer
	putMpint(&kb, shared)
	h.Write(kb.Bytes())
	exchangeHash := h.Sum(nil)
	if c.sessionID == nil {
		c.sessionID = exchangeHash
	}

	sigBlob, err := signData(c.signer, sigAlg, exchangeHash)
	if err != nil {
		return err
	}
	var reply bytes.Buffer
	reply.WriteByte(msgKexDHReply)
	putString(&reply, ks)
	// The reply carries f/Q_S as a string for ECDH/curve25519 and as
	// mpint for DH; qs is already in that encoding except that the
	// string form needs its length prefix, which qs includes. For DH
	// qs is the mpint encoding, which is also length-prefixed. So in
	// both cases qs is written as-is.
	reply.Write(qs)
	putString(&reply, sigBlob)
	if err := c.writeKexPacket(reply.Bytes()); err != nil {
		return err
	}

	// Derive keys (RFC 4253 §7.2) with the kex hash; session_id is the
	// first exchange hash even on rekey.
	derive := func(letter byte, n int) []byte {
		var out, prev []byte
		for len(out) < n {
			hh := hashAlg()
			hh.Write(kb.Bytes())
			hh.Write(exchangeHash)
			if prev == nil {
				hh.Write([]byte{letter})
				hh.Write(c.sessionID)
			} else {
				hh.Write(prev)
			}
			prev = hh.Sum(nil)
			out = append(out, prev...)
		}
		return out[:n]
	}
	paramsC2S := cipherTable[cipherC2S]
	paramsS2C := cipherTable[cipherS2C]
	macKeyLen := func(cipherName, macName string) int {
		if cipherTable[cipherName].kind != "ctr" {
			return 0
		}
		return macTable[macName].keyLen
	}
	ivC2S := derive('A', paramsC2S.ivLen)
	ivS2C := derive('B', paramsS2C.ivLen)
	keyC2S := derive('C', paramsC2S.keyLen)
	keyS2C := derive('D', paramsS2C.keyLen)
	macKeyC2S := derive('E', macKeyLen(cipherC2S, macC2S))
	macKeyS2C := derive('F', macKeyLen(cipherS2C, macS2C))

	sendCipher, err := newPacketCipher(cipherS2C, macS2C, ivS2C, keyS2C, macKeyS2C)
	if err != nil {
		return err
	}
	recvCipher, err := newPacketCipher(cipherC2S, macC2S, ivC2S, keyC2S, macKeyC2S)
	if err != nil {
		return err
	}

	// NEWKEYS: ours first, then switch send keys. Under strict-kex the
	// send sequence number resets so the next packet is number 0.
	if err := c.writeKexPacket([]byte{msgNewKeys}); err != nil {
		return err
	}
	c.sendMu.Lock()
	c.sendCipher = sendCipher
	if c.strictKex {
		c.sendSeq = 0
	}
	// Compression streams reset at every NEWKEYS (OpenSSH behavior):
	// immediate compression starts with the first packet after
	// NEWKEYS (ext-info included); delayed compression starts after
	// auth success (see auth.go) and is re-initialized at each
	// subsequent rekey NEWKEYS. If "none" is renegotiated on rekey
	// while a stream is active, the old stream is kept (clients do
	// not do this).
	if compS2C != "none" && (compS2C == "zlib" || c.authed) {
		c.sendComp = newCompressor()
	}
	c.sendMu.Unlock()
	c.compS2C = compS2C
	c.compC2S = compC2S

	// Ext-info goes out encrypted, immediately after our NEWKEYS, before
	// the gate lifts so it precedes any queued channel data.
	if c.extInfo {
		var b bytes.Buffer
		b.WriteByte(msgExtInfo)
		putUint32(&b, 1)
		putString(&b, []byte("server-sig-algs"))
		putString(&b, []byte(strings.Join(c.serverSigAlgs(), ",")))
		if err := c.writeKexPacket(b.Bytes()); err != nil {
			return err
		}
	}

	// Client NEWKEYS, then switch receive keys in the reader goroutine
	// before it reads another packet.
	_, ack, err = c.readKexPacket(initial, true, msgNewKeys)
	if err != nil {
		return err
	}
	strict := c.strictKex
	authed := c.authed
	ack(func() {
		c.recvCipher = recvCipher
		if strict {
			c.recvSeq = 0
		}
		if compC2S != "none" && (compC2S == "zlib" || authed) {
			c.recvComp = newDecompressor()
		}
	})
	c.lastKexBytes.Store(c.bytesTotal.Load())
	c.lastKexTime.Store(time.Now().UnixNano())
	if !initial {
		c.srv.kexCount.Add(1)
	}
	return nil
}

// serverSigAlgs lists signature algorithms accepted for publickey
// auth, for the ext-info server-sig-algs extension (RFC 8308).
func (c *conn) serverSigAlgs() []string {
	var algos []string
	add := func(a string) {
		for _, x := range algos {
			if x == a {
				return
			}
		}
		algos = append(algos, a)
	}
	for _, a := range sigAlgosForKey(c.signer.Public()) {
		add(a)
	}
	switch {
	case c.srv.PublicKeyAuthAny != nil || len(c.srv.TrustedUserCAKeys) > 0:
		for _, a := range []string{
			"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
			"ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa",
			"ssh-ed25519-cert-v01@openssh.com",
			"ecdsa-sha2-nistp256-cert-v01@openssh.com",
			"ecdsa-sha2-nistp384-cert-v01@openssh.com",
			"ecdsa-sha2-nistp521-cert-v01@openssh.com",
			"ssh-rsa-cert-v01@openssh.com",
			"rsa-sha2-512-cert-v01@openssh.com",
			"rsa-sha2-256-cert-v01@openssh.com",
		} {
			add(a)
		}
	case c.srv.PublicKeyAuth != nil:
		add("ssh-ed25519")
	}
	return algos
}

// runKex performs the server side of one ephemeral key exchange given
// the client's KEXDH_INIT payload (after the message byte). It returns
// the shared secret K (big-endian bytes), the client and server
// ephemeral values encoded as they enter the exchange hash (and, for
// the server value, the reply), and the kex hash constructor.
func runKex(kexAlg string, initPayload []byte) (shared, qc, qs []byte, hashAlg func() hash.Hash, err error) {
	p := &parser{buf: initPayload}
	switch kexAlg {
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		qcBytes := p.str()
		if p.err != nil || len(qcBytes) != 32 {
			return nil, nil, nil, nil, errors.New("ssh: bad client ephemeral key")
		}
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		peerPub, err := ecdh.X25519().NewPublicKey(qcBytes)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		shared, err = priv.ECDH(peerPub)
		if err != nil {
			return nil, nil, nil, nil, err // includes low-order point rejection
		}
		var qcb, qsb bytes.Buffer
		putString(&qcb, qcBytes)
		putString(&qsb, priv.PublicKey().Bytes())
		return shared, qcb.Bytes(), qsb.Bytes(), sha256.New, nil

	case "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521":
		var curve ecdh.Curve
		switch kexAlg {
		case "ecdh-sha2-nistp256":
			curve, hashAlg = ecdh.P256(), sha256.New
		case "ecdh-sha2-nistp384":
			curve, hashAlg = ecdh.P384(), sha512.New384
		case "ecdh-sha2-nistp521":
			curve, hashAlg = ecdh.P521(), sha512.New
		}
		qcBytes := p.str()
		if p.err != nil {
			return nil, nil, nil, nil, errors.New("ssh: bad client ephemeral key")
		}
		peerPub, err := curve.NewPublicKey(qcBytes)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("ssh: bad client EC point: %w", err)
		}
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		shared, err = priv.ECDH(peerPub)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		var qcb, qsb bytes.Buffer
		putString(&qcb, qcBytes)
		putString(&qsb, priv.PublicKey().Bytes())
		return shared, qcb.Bytes(), qsb.Bytes(), hashAlg, nil

	case "diffie-hellman-group14-sha256":
		e := p.mpint()
		if p.err != nil || e == nil {
			return nil, nil, nil, nil, errors.New("ssh: bad DH e value")
		}
		prime := group14Prime()
		// RFC 8268: e must satisfy 1 < e < p-1.
		if e.Cmp(big.NewInt(1)) <= 0 ||
			e.Cmp(new(big.Int).Sub(prime, big.NewInt(1))) >= 0 {
			return nil, nil, nil, nil, errors.New("ssh: DH e out of range")
		}
		// Private exponent: 256 bits of entropy is ample for a
		// 2048-bit group (RFC 4419 recommends at least twice the
		// security level); use 320 bits.
		yBytes := make([]byte, 40)
		if _, err := rand.Read(yBytes); err != nil {
			return nil, nil, nil, nil, err
		}
		y := new(big.Int).SetBytes(yBytes)
		f := ctModexp(big.NewInt(2), y, prime, 320)
		k := ctModexp(e, y, prime, 320)
		var eb, fb bytes.Buffer
		putMpint(&eb, e.Bytes())
		putMpint(&fb, f.Bytes())
		return k.Bytes(), eb.Bytes(), fb.Bytes(), sha256.New, nil
	}
	return nil, nil, nil, nil, fmt.Errorf("ssh: unknown kex %q", kexAlg)
}

// group14Prime is the RFC 3526 2048-bit MODP prime (group 14), a safe
// prime p = 2q+1 used with generator 2.
func group14Prime() *big.Int {
	b, err := hex.DecodeString(
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF")
	if err != nil {
		panic(err) // constant
	}
	return new(big.Int).SetBytes(b)
}
