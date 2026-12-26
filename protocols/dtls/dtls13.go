package dtls

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"
)

// DTLS 1.3 subset (RFC 9147), opt-in via Config.MaxVersion =
// VersionDTLS13. See DTLS13.md for the exact subset and limits.
// Validated own-client/own-server only: no DTLS 1.3 oracle was
// available in the development sandbox (OpenSSL 3.0.13).
//
// Epochs: 0 plaintext (ClientHello/ServerHello/HRR in DTLS 1.2
// record format), 2 handshake, 3 application, 4+ after KeyUpdate.
// Epoch 1 (early data) is never used: no 0-RTT.

var helloRetryRequestMagic = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const hsMessageHash byte = 254

type epochKeys13 struct {
	aead  cipher.AEAD
	iv    []byte
	snKey []byte
}

type recordNumber13 struct {
	epoch uint64
	seq   uint64
}

type sentHS13 struct {
	epoch   uint64
	payload []byte // one handshake fragment, inner plaintext content
	seqs    []uint64
	acked   bool
}

type state13 struct {
	suite   uint16
	newHash func() hash.Hash
	hashLen int
	keyLen  int

	writeEpoch uint64
	readEpoch  uint64
	writeKeys  map[uint64]*epochKeys13
	readKeys   map[uint64]*epochKeys13
	writeSeq   map[uint64]uint64
	replays    map[uint64]*replayWindow

	// Current application traffic secrets (for KeyUpdate).
	writeSecret []byte
	readSecret  []byte
	// Exporter master secret (RFC 8446 §7.5).
	exporterSecret []byte

	sentHS  []*sentHS13
	recvHS  []recordNumber13 // encrypted handshake records received, for ACKs
	pending [][]byte         // raw unified records not yet decryptable (future epoch)
	appQ    [][]byte         // decrypted application records buffered during handshake

	localCIDs [][]byte // all CIDs the peer may stamp on records to us
}

func newState13(suite uint16) *state13 {
	s := &state13{
		suite:     suite,
		writeKeys: make(map[uint64]*epochKeys13),
		readKeys:  make(map[uint64]*epochKeys13),
		writeSeq:  make(map[uint64]uint64),
		replays:   make(map[uint64]*replayWindow),
	}
	if suite == CipherTLSAES256GCMSHA384 {
		s.newHash, s.hashLen, s.keyLen = sha512.New384, 48, 32
	} else {
		s.newHash, s.hashLen, s.keyLen = sha256.New, 32, 16
		if suite == CipherTLSChaCha20Poly1305SHA256 {
			s.keyLen = 32
		}
	}
	return s
}

func (s *state13) hashOf(parts ...[]byte) []byte {
	h := s.newHash()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// --- TLS 1.3 key schedule (RFC 8446 §7.1) ---

func hkdfExtract(newHash func() hash.Hash, salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, newHash().Size())
	}
	mac := hmac.New(newHash, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(newHash func() hash.Hash, prk, info []byte, length int) []byte {
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(newHash, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// hkdfExpandLabel is HKDF-Expand-Label with the "tls13 " prefix.
func (s *state13) expandLabel(secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1+len(context))
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], uint16(length))
	info = append(info, tmp[:]...)
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(s.newHash, secret, info, length)
}

// deriveSecret is Derive-Secret(secret, label, transcriptHash).
func (s *state13) deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return s.expandLabel(secret, label, transcriptHash, s.hashLen)
}

func (s *state13) emptyHash() []byte { return s.hashOf() }

// trafficKeys derives the record keys for one epoch/direction from
// a traffic secret: key, IV and the record-number ("sn") key.
func (s *state13) trafficKeys(secret []byte) (*epochKeys13, error) {
	key := s.expandLabel(secret, "key", nil, s.keyLen)
	iv := s.expandLabel(secret, "iv", nil, 12)
	snKey := s.expandLabel(secret, "sn", nil, s.keyLen)
	var aead cipher.AEAD
	var err error
	if s.suite == CipherTLSChaCha20Poly1305SHA256 {
		aead, err = newChaChaPoly1305(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return nil, err
	}
	return &epochKeys13{aead: aead, iv: iv, snKey: snKey}, nil
}

func (s *state13) installWrite(epoch uint64, secret []byte) error {
	keys, err := s.trafficKeys(secret)
	if err != nil {
		return err
	}
	s.writeKeys[epoch] = keys
	if epoch > s.writeEpoch {
		s.writeEpoch = epoch
	}
	return nil
}

func (s *state13) installRead(epoch uint64, secret []byte) error {
	keys, err := s.trafficKeys(secret)
	if err != nil {
		return err
	}
	s.readKeys[epoch] = keys
	if epoch > s.readEpoch {
		s.readEpoch = epoch
	}
	return nil
}

// finishedVerify13 computes a Finished verify_data from a traffic
// secret and the transcript hash up to (not including) Finished.
func (s *state13) finishedVerify13(secret, transcriptHash []byte) []byte {
	finKey := s.expandLabel(secret, "finished", nil, s.hashLen)
	mac := hmac.New(s.newHash, finKey)
	mac.Write(transcriptHash)
	return mac.Sum(nil)
}

// exportKeyingMaterial13 is the RFC 8446 §7.5 exporter. A nil
// context is treated as the empty context (TLS 1.3 has no
// no-context variant).
func (c *Conn) exportKeyingMaterial13(label string, context []byte, length int) ([]byte, error) {
	s := c.v13
	if s == nil || len(s.exporterSecret) == 0 {
		return nil, errors.New("dtls: keying material export before handshake")
	}
	if label == "" {
		return nil, errors.New("dtls: empty exporter label")
	}
	if length <= 0 {
		return nil, errors.New("dtls: non-positive exporter length")
	}
	secret := s.deriveSecret(s.exporterSecret, label, s.hashOf(context))
	return s.expandLabel(secret, "exporter", s.emptyHash(), length), nil
}

// --- Unified-header record layer (RFC 9147 §4) ---

// encode13 builds one unified-header record. Caller holds writeMu.
// It returns the record bytes and the sequence number used.
func (c *Conn) encode13(epoch uint64, innerType byte, payload []byte) ([]byte, uint64, error) {
	s := c.v13
	keys := s.writeKeys[epoch]
	if keys == nil {
		return nil, 0, fmt.Errorf("dtls: no DTLS 1.3 write keys for epoch %d", epoch)
	}
	seq := s.writeSeq[epoch]
	s.writeSeq[epoch]++

	inner := make([]byte, 0, len(payload)+1)
	inner = append(inner, payload...)
	inner = append(inner, innerType)

	var cid []byte
	if c.cidNegotiated && len(c.peerCID) > 0 {
		cid = c.peerCID
	}
	first := byte(0x20) | byte(epoch&0x03) | 0x08 /* S: 16-bit seq */ | 0x04 /* L: length present */
	if cid != nil {
		first |= 0x10
	}
	hdr := []byte{first}
	hdr = append(hdr, cid...)
	seqOff := len(hdr)
	hdr = append(hdr, byte(seq>>8), byte(seq))
	ctLen := len(inner) + keys.aead.Overhead()
	hdr = append(hdr, byte(ctLen>>8), byte(ctLen))

	nonce := append([]byte(nil), keys.iv...)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(seq >> (8 * i))
	}
	ct := keys.aead.Seal(nil, nonce, inner, hdr)
	// Record-number encryption: mask the sequence number with a
	// mask derived from the first 16 ciphertext bytes.
	mask := s.recordNumberMask(keys, ct)
	hdr[seqOff] ^= mask[0]
	hdr[seqOff+1] ^= mask[1]
	return append(hdr, ct...), seq, nil
}

// recordNumberMask derives the sequence-number mask from the
// ciphertext sample (RFC 9147 §4.2.3).
func (s *state13) recordNumberMask(keys *epochKeys13, ciphertext []byte) []byte {
	sample := ciphertext[:16]
	if s.suite == CipherTLSChaCha20Poly1305SHA256 {
		counter := binary.LittleEndian.Uint32(sample[0:4])
		block := chacha20Block(keys.snKey, counter, sample[4:16])
		return block[:]
	}
	block, err := aes.NewCipher(keys.snKey)
	if err != nil {
		return make([]byte, 16)
	}
	mask := make([]byte, 16)
	block.Encrypt(mask, sample)
	return mask
}

// splitUnified13 splits a datagram remainder into individual
// unified-header records. cidLens are the possible local CID
// lengths (for records with the C bit set). A record without the L
// bit consumes the rest of the datagram.
func (c *Conn) splitUnified13(data []byte) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		if data[0]&0xe0 != 0x20 {
			break
		}
		off := 1
		if data[0]&0x10 != 0 {
			// CID length is not on the wire; match a known local CID.
			matched := -1
			for _, cid := range c.v13.localCIDs {
				// Longest match wins: one CID may be a prefix of another.
				if len(cid) > matched && len(data) >= 1+len(cid) && bytes.Equal(data[1:1+len(cid)], cid) {
					matched = len(cid)
				}
			}
			if matched < 0 {
				// Unknown CID: cannot split further; hand the
				// remainder to decrypt13 which will reject it.
				out = append(out, append([]byte(nil), data...))
				return out
			}
			off += matched
		}
		seqLen := 1
		if data[0]&0x08 != 0 {
			seqLen = 2
		}
		off += seqLen
		if data[0]&0x04 != 0 {
			if len(data) < off+2 {
				break
			}
			length := int(binary.BigEndian.Uint16(data[off : off+2]))
			off += 2
			if len(data) < off+length {
				break // truncated tail
			}
			out = append(out, append([]byte(nil), data[:off+length]...))
			data = data[off+length:]
		} else {
			out = append(out, append([]byte(nil), data...))
			break
		}
	}
	return out
}

var errFutureEpoch13 = errors.New("dtls: DTLS 1.3 record for a future epoch")

// decrypt13 authenticates one unified-header record and returns
// its inner content type and payload.
func (c *Conn) decrypt13(raw []byte, src net.Addr) (innerType byte, payload []byte, epoch, seq uint64, err error) {
	s := c.v13
	if len(raw) < 1 || raw[0]&0xe0 != 0x20 {
		return 0, nil, 0, 0, errors.New("dtls: not a DTLS 1.3 unified-header record")
	}
	epochLow := uint64(raw[0] & 0x03)
	off := 1
	var cid []byte
	if raw[0]&0x10 != 0 {
		for _, known := range s.localCIDs {
			if len(known) > len(cid) && len(raw) >= 1+len(known) && bytes.Equal(raw[1:1+len(known)], known) {
				cid = known
			}
		}
		if cid == nil {
			return 0, nil, 0, 0, errors.New("dtls: DTLS 1.3 record with unknown connection ID")
		}
		off += len(cid)
	} else if c.cidNegotiated && len(c.localCID) > 0 {
		return 0, nil, 0, 0, errors.New("dtls: DTLS 1.3 record without negotiated connection ID")
	}
	seqLen := 1
	if raw[0]&0x08 != 0 {
		seqLen = 2
	}
	if len(raw) < off+seqLen {
		return 0, nil, 0, 0, errors.New("dtls: short DTLS 1.3 record header")
	}
	seqOff := off
	off += seqLen
	if raw[0]&0x04 != 0 {
		if len(raw) < off+2 {
			return 0, nil, 0, 0, errors.New("dtls: short DTLS 1.3 record header")
		}
		length := int(binary.BigEndian.Uint16(raw[off : off+2]))
		off += 2
		if len(raw) < off+length {
			return 0, nil, 0, 0, errors.New("dtls: truncated DTLS 1.3 record")
		}
		raw = raw[:off+length]
	}
	hdr, ct := raw[:off], raw[off:]
	if len(ct) < 17 { // at least 1 inner byte + 16-byte tag; sample needs 16
		return 0, nil, 0, 0, errors.New("dtls: short DTLS 1.3 ciphertext")
	}

	// Candidate epochs: installed read epochs with matching low
	// bits, highest first (epoch wraps every 4 with KeyUpdate).
	var candidates []uint64
	for e := range s.readKeys {
		if e&0x03 == epochLow {
			candidates = append(candidates, e)
		}
	}
	if len(candidates) == 0 {
		return 0, nil, 0, 0, errFutureEpoch13
	}
	for i := 0; i < len(candidates); i++ {
		for j := i + 1; j < len(candidates); j++ {
			if candidates[j] > candidates[i] {
				candidates[i], candidates[j] = candidates[j], candidates[i]
			}
		}
	}
	var lastErr error
	for _, cand := range candidates {
		keys := s.readKeys[cand]
		mask := s.recordNumberMask(keys, ct)
		var truncated uint64
		for i := 0; i < seqLen; i++ {
			truncated = truncated<<8 | uint64(hdr[seqOff+i]^mask[i])
		}
		fullSeq := reconstructSeq13(truncated, seqLen, s.replays[cand])
		replay := s.replays[cand]
		if replay == nil {
			replay = &replayWindow{}
			s.replays[cand] = replay
		}
		if !replay.check(fullSeq) {
			lastErr = errReplay
			continue
		}
		nonce := append([]byte(nil), keys.iv...)
		for i := 0; i < 8; i++ {
			nonce[11-i] ^= byte(fullSeq >> (8 * i))
		}
		// AAD is the header with the sequence number unmasked:
		// record-number encryption is applied after AEAD sealing
		// (RFC 9147 §4.2.3), so the receiver unmasks first.
		aad := append([]byte(nil), hdr...)
		for i := 0; i < seqLen; i++ {
			aad[seqOff+i] ^= mask[i]
		}
		inner, openErr := keys.aead.Open(nil, nonce, ct, aad)
		if openErr != nil {
			lastErr = openErr
			continue
		}
		replay.mark(fullSeq)
		// Strip zero padding; last non-zero byte is the type.
		i := len(inner) - 1
		for i >= 0 && inner[i] == 0 {
			i--
		}
		if i < 0 {
			return 0, nil, 0, 0, errors.New("dtls: DTLS 1.3 inner plaintext has no content type")
		}
		if src != nil && c.peer != nil && src.String() != c.peer.String() && cid != nil {
			c.updatePeerAddr(src)
		}
		return inner[i], inner[:i], cand, fullSeq, nil
	}
	if lastErr == errReplay {
		return 0, nil, 0, 0, errReplay
	}
	// Authentication failed for every known epoch: it may belong
	// to a future epoch whose KeyUpdate we have not processed
	// (same low bits after wraparound, or epoch not yet installed
	// is handled above). Treat as future if its low bits match
	// readEpoch+1..+3, else as garbage.
	return 0, nil, 0, 0, fmt.Errorf("dtls: DTLS 1.3 record authentication failed: %w", lastErr)
}

// reconstructSeq13 expands a truncated sequence number to the full
// value closest to the highest seen so far (RFC 9147 §4.2.2).
func reconstructSeq13(truncated uint64, seqLen int, replay *replayWindow) uint64 {
	bits := uint(seqLen * 8)
	mod := uint64(1) << bits
	if replay == nil || !replay.seen {
		return truncated
	}
	expected := replay.max + 1
	candidate := (expected &^ (mod - 1)) | truncated
	// Choose the representative within half the modulus of expected.
	if candidate+mod/2 < expected {
		candidate += mod
	} else if candidate > expected+mod/2 && candidate >= mod {
		candidate -= mod
	}
	return candidate
}

// send13 sends one encrypted record at the current write epoch.
func (c *Conn) send13(innerType byte, payload []byte) error {
	if c.v13 == nil || c.v13.writeEpoch < 2 {
		return errors.New("dtls: DTLS 1.3 send before keys derived")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	enc, _, err := c.encode13(c.v13.writeEpoch, innerType, payload)
	if err != nil {
		return err
	}
	_, err = c.pc.WriteTo(enc, c.peer)
	return err
}

// sendDatagrams13 packs encoded records into datagrams of at most
// ~1400 bytes. Caller holds writeMu.
func (c *Conn) sendDatagrams13(records [][]byte) error {
	var datagram []byte
	flush := func() error {
		if len(datagram) == 0 {
			return nil
		}
		_, err := c.pc.WriteTo(datagram, c.peer)
		datagram = nil
		return err
	}
	for _, rec := range records {
		if len(datagram)+len(rec) > 1400 {
			if err := flush(); err != nil {
				return err
			}
		}
		datagram = append(datagram, rec...)
	}
	return flush()
}

// sendHandshake13 fragments and sends handshake messages at epoch,
// recording them for ACK-driven selective retransmission.
func (c *Conn) sendHandshake13(msgs []hsMessage, epoch uint64) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var records [][]byte
	for _, m := range msgs {
		for _, frag := range m.fragments(c.cfg.maxFragment()) {
			enc, seq, err := c.encode13(epoch, contentHandshake, frag)
			if err != nil {
				return err
			}
			c.v13.sentHS = append(c.v13.sentHS, &sentHS13{epoch: epoch, payload: frag, seqs: []uint64{seq}})
			records = append(records, enc)
		}
	}
	if err := c.sendDatagrams13(records); err != nil {
		return err
	}
	c.lastResend = time.Now()
	return nil
}

// retransmit13 resends unacknowledged handshake records (with new
// record sequence numbers, per RFC 9147 §7). It reports whether
// anything was resent.
func (c *Conn) retransmit13() (bool, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var records [][]byte
	for _, sent := range c.v13.sentHS {
		if sent.acked {
			continue
		}
		enc, seq, err := c.encode13(sent.epoch, contentHandshake, sent.payload)
		if err != nil {
			return false, err
		}
		sent.seqs = append(sent.seqs, seq)
		records = append(records, enc)
	}
	if len(records) == 0 && len(c.v13.sentHS) > 0 {
		// Everything was ACKed but the peer flight we are waiting
		// for has not arrived (e.g. the client Finished was lost
		// after its ACK got through). Resend the last handshake
		// record to elicit a retransmission from the peer.
		sent := c.v13.sentHS[len(c.v13.sentHS)-1]
		enc, seq, err := c.encode13(sent.epoch, contentHandshake, sent.payload)
		if err != nil {
			return false, err
		}
		sent.seqs = append(sent.seqs, seq)
		records = append(records, enc)
	}
	if len(records) == 0 {
		return false, nil
	}
	if err := c.sendDatagrams13(records); err != nil {
		return false, err
	}
	c.lastResend = time.Now()
	return true, nil
}

// sendACK13 acknowledges every encrypted handshake record received
// so far, at the given write epoch.
func (c *Conn) sendACK13(epoch uint64) error {
	s := c.v13
	if len(s.recvHS) == 0 || s.writeKeys[epoch] == nil {
		return nil
	}
	body := make([]byte, 2+16*len(s.recvHS))
	binary.BigEndian.PutUint16(body[0:2], uint16(16*len(s.recvHS)))
	off := 2
	for _, rn := range s.recvHS {
		binary.BigEndian.PutUint64(body[off:off+8], rn.epoch)
		binary.BigEndian.PutUint64(body[off+8:off+16], rn.seq)
		off += 16
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	enc, _, err := c.encode13(epoch, contentACK, body)
	if err != nil {
		return err
	}
	_, err = c.pc.WriteTo(enc, c.peer)
	return err
}

// handleACK13 marks sent handshake records acknowledged.
func (c *Conn) handleACK13(payload []byte) {
	if len(payload) < 2 {
		return
	}
	n := int(binary.BigEndian.Uint16(payload[0:2]))
	if len(payload) < 2+n || n%16 != 0 {
		return
	}
	for off := 2; off+16 <= 2+n; off += 16 {
		epoch := binary.BigEndian.Uint64(payload[off : off+8])
		seq := binary.BigEndian.Uint64(payload[off+8 : off+16])
		for _, sent := range c.v13.sentHS {
			if sent.epoch != epoch || sent.acked {
				continue
			}
			for _, sq := range sent.seqs {
				if sq == seq {
					sent.acked = true
				}
			}
		}
	}
}

func (c *Conn) writeAppRecord13(p []byte) error {
	return c.send13(contentApplicationData, p)
}

// --- DTLS 1.3 event machinery ---

type event13 struct {
	kind    byte // inner content type, or 0 for epoch-0 handshake/CCS surfaced via msg
	msg     hsMessage
	isCCS   bool
	payload []byte // application data
	epoch   uint64
}

// readEvent13 reads and processes records until one event is ready
// for the caller. ACKs are applied internally, application data is
// returned as an event, alerts become errors (io.EOF for
// close_notify), and undecryptable future-epoch records are stashed
// in state13.pending for retry after a KeyUpdate. Handshake
// fragments are fed to the reassembler; duplicate=true reports a
// retransmitted flight.
func (c *Conn) readEvent13(deadline time.Time) (ev event13, duplicate bool, err error) {
	for {
		if msg, ok := c.reasm.pop(); ok {
			return event13{kind: contentHandshake, msg: msg}, duplicate, nil
		}
		if duplicate && len(c.v13.appQ) == 0 {
			// Retransmitted flight with nothing new: surface it so
			// the caller can resend its flight / re-ACK instead of
			// blocking on the next record.
			return event13{}, true, nil
		}
		if len(c.v13.appQ) > 0 {
			payload := c.v13.appQ[0]
			c.v13.appQ = c.v13.appQ[1:]
			return event13{kind: contentApplicationData, payload: payload}, duplicate, nil
		}
		// Source of raw records: stashed unified records first,
		// then the shared record queue / socket.
		var rec record
		if len(c.pendingEnc) > 0 {
			rec = c.pendingEnc[0]
			c.pendingEnc = c.pendingEnc[1:]
		} else {
			r, rerr := c.readRecord(deadline)
			if rerr != nil {
				return event13{}, duplicate, rerr
			}
			rec = r
		}
		if rec.typ != contentUnified13 {
			// Epoch-0 plaintext record (ClientHello / ServerHello
			// / HRR / CCS / alert in DTLS 1.2 record format).
			switch rec.typ {
			case contentHandshake:
				dup, ferr := c.reasm.feed(rec.payload)
				if ferr != nil {
					return event13{}, duplicate, ferr
				}
				duplicate = duplicate || dup
			case contentChangeCipherSpec:
				return event13{isCCS: true}, duplicate, nil
			case contentAlert:
				if len(rec.payload) >= 2 && rec.payload[1] == alertCloseNotify {
					return event13{}, duplicate, io.EOF
				}
				if len(rec.payload) >= 2 {
					return event13{}, duplicate, fmt.Errorf("dtls: peer alert %d", rec.payload[1])
				}
			}
			continue
		}
		for _, raw := range c.splitUnified13(rec.raw) {
			innerType, payload, epoch, seq, derr := c.decrypt13(raw, rec.src)
			if derr != nil {
				if errors.Is(derr, errFutureEpoch13) {
					c.v13.pending = append(c.v13.pending, raw)
					continue
				}
				continue // replay or unauthenticated garbage: drop
			}
			switch innerType {
			case contentHandshake:
				if epoch == 2 {
					c.noteRecvHS13(epoch, seq)
				}
				dup, ferr := c.reasm.feed(payload)
				if ferr != nil {
					return event13{}, duplicate, ferr
				}
				duplicate = duplicate || dup
			case contentACK:
				c.handleACK13(payload)
			case contentApplicationData:
				if epoch >= 3 {
					c.v13.appQ = append(c.v13.appQ, payload)
				}
			case contentAlert:
				if len(payload) >= 2 && payload[1] == alertCloseNotify {
					return event13{}, duplicate, io.EOF
				}
				if len(payload) >= 2 && payload[0] == 2 {
					return event13{}, duplicate, fmt.Errorf("dtls: peer fatal alert %d", payload[1])
				}
			}
		}
	}
}

func (c *Conn) noteRecvHS13(epoch, seq uint64) {
	for _, rn := range c.v13.recvHS {
		if rn.epoch == epoch && rn.seq == seq {
			return
		}
	}
	c.v13.recvHS = append(c.v13.recvHS, recordNumber13{epoch, seq})
}

// retryPending13 re-queues stashed future-epoch records after new
// read keys were installed (KeyUpdate).
func (c *Conn) retryPending13() {
	if len(c.v13.pending) == 0 {
		return
	}
	pending := c.v13.pending
	c.v13.pending = nil
	for _, raw := range pending {
		c.pendingEnc = append(c.pendingEnc, record{typ: contentUnified13, raw: raw})
	}
}

// next13 waits for the next handshake message during the DTLS 1.3
// handshake, retransmitting plainFlight (epoch-0 flight, when
// non-nil) or unacknowledged encrypted handshake records on timer
// expiry and on duplicate peer flights. Application data arriving
// early is buffered for Read.
func (c *Conn) next13(timer *flightTimer, plainFlight flight) (hsEvent, error) {
	retransmitAt := time.Now().Add(timer.interval)
	for {
		now := time.Now()
		if now.After(timer.deadline) {
			return hsEvent{}, errors.New("dtls: handshake timeout")
		}
		wait := retransmitAt
		if timer.deadline.Before(wait) {
			wait = timer.deadline
		}
		ev, duplicate, err := c.readEvent13(wait)
		if err != nil {
			if isTimeout(err) {
				if time.Now().After(timer.deadline) {
					return hsEvent{}, errors.New("dtls: handshake timeout")
				}
				if rerr := c.retransmitFlight13(plainFlight); rerr != nil {
					return hsEvent{}, rerr
				}
				timer.interval *= 2
				if timer.interval > retransmitCap {
					timer.interval = retransmitCap
				}
				retransmitAt = time.Now().Add(timer.interval)
				continue
			}
			return hsEvent{}, err
		}
		if duplicate && time.Since(c.lastResend) > duplicateThrottle {
			_ = c.retransmitFlight13(plainFlight)
		}
		if ev.kind == 0 && !ev.isCCS {
			continue // duplicate-only event, handled above
		}
		switch {
		case ev.isCCS:
			return hsEvent{isCCS: true}, nil
		case ev.kind == contentHandshake:
			return hsEvent{msg: ev.msg}, nil
		case ev.kind == contentApplicationData:
			c.recordQueueApp = append(c.recordQueueApp, ev.payload)
		}
	}
}

func (c *Conn) retransmitFlight13(plainFlight flight) error {
	if plainFlight != nil {
		if err := c.sendFlight(plainFlight); err != nil {
			return err
		}
		c.lastResend = time.Now()
		return nil
	}
	_, err := c.retransmit13()
	return err
}

// --- Post-handshake messages: KeyUpdate, connection IDs ---

// KeyUpdate sends a DTLS 1.3 KeyUpdate and rotates our sending
// keys to the next epoch. When requestUpdate is true the peer is
// asked to rotate its sending keys too; its KeyUpdate is processed
// transparently by Read. DTLS 1.3 only. Like Renegotiate, it must
// not run concurrently with Read/Write on the same Conn (the same
// applies to SendNewConnectionID and RequestConnectionID).
func (c *Conn) KeyUpdate(requestUpdate bool) error {
	if c.v13 == nil || !c.handshakeDone {
		return errors.New("dtls: KeyUpdate requires a DTLS 1.3 connection")
	}
	return c.sendKeyUpdate13(requestUpdate)
}

func (c *Conn) sendKeyUpdate13(requestUpdate bool) error {
	s := c.v13
	req := byte(0)
	if requestUpdate {
		req = 1
	}
	msg := hsMessage{typ: hsKeyUpdate, seq: c.sendSeq, body: []byte{req}}
	c.sendSeq++
	// KeyUpdate itself is sent under the current epoch; subsequent
	// records use the next epoch.
	if err := c.sendHandshake13([]hsMessage{msg}, s.writeEpoch); err != nil {
		return err
	}
	// It is not retransmitted by ACK machinery post-handshake;
	// mark acked so retransmit13 only resends handshake flights.
	s.sentHS[len(s.sentHS)-1].acked = true
	s.writeSecret = s.expandLabel(s.writeSecret, "traffic upd", nil, s.hashLen)
	return s.installWrite(s.writeEpoch+1, s.writeSecret)
}

// SendNewConnectionID tells the peer (DTLS 1.3 NewConnectionId,
// usage=immediate) to stamp cid on records sent to us from now on.
// cid must be 1..255 bytes and becomes our local CID. DTLS 1.3 with
// negotiated connection IDs only.
func (c *Conn) SendNewConnectionID(cid []byte) error {
	if c.v13 == nil || !c.handshakeDone {
		return errors.New("dtls: NewConnectionId requires a DTLS 1.3 connection")
	}
	if !c.cidNegotiated {
		return errors.New("dtls: connection IDs were not negotiated")
	}
	if len(cid) == 0 || len(cid) > 255 {
		return errors.New("dtls: connection ID must be 1..255 bytes")
	}
	return c.sendNewConnectionID13([][]byte{cid}, 0)
}

func (c *Conn) sendNewConnectionID13(cids [][]byte, usage byte) error {
	var list []byte
	for _, cid := range cids {
		list = append(list, byte(len(cid)))
		list = append(list, cid...)
		known := false
		for _, k := range c.v13.localCIDs {
			if bytes.Equal(k, cid) {
				known = true
			}
		}
		if !known {
			c.v13.localCIDs = append(c.v13.localCIDs, append([]byte(nil), cid...))
		}
		if usage == 0 {
			c.localCID = append([]byte(nil), cid...)
		}
		if vc, ok := c.pc.(*virtualConn); ok && vc.listener != nil {
			vc.listener.registerCID(cid, vc)
		}
	}
	body := make([]byte, 2+len(list)+1)
	binary.BigEndian.PutUint16(body[0:2], uint16(len(list)))
	copy(body[2:], list)
	body[len(body)-1] = usage
	msg := hsMessage{typ: hsNewConnectionID, seq: c.sendSeq, body: body}
	c.sendSeq++
	if err := c.sendHandshake13([]hsMessage{msg}, c.v13.writeEpoch); err != nil {
		return err
	}
	c.v13.sentHS[len(c.v13.sentHS)-1].acked = true
	return nil
}

// RequestConnectionID asks the peer (DTLS 1.3
// RequestConnectionId) to provide num new connection IDs for
// records we send to it. The peer's NewConnectionId is processed
// transparently by Read and the first new CID becomes the peer CID
// when usage is immediate. DTLS 1.3 with negotiated CIDs only.
func (c *Conn) RequestConnectionID(num uint8) error {
	if c.v13 == nil || !c.handshakeDone {
		return errors.New("dtls: RequestConnectionId requires a DTLS 1.3 connection")
	}
	if !c.cidNegotiated {
		return errors.New("dtls: connection IDs were not negotiated")
	}
	msg := hsMessage{typ: hsRequestConnectionID, seq: c.sendSeq, body: []byte{num}}
	c.sendSeq++
	if err := c.sendHandshake13([]hsMessage{msg}, c.v13.writeEpoch); err != nil {
		return err
	}
	c.v13.sentHS[len(c.v13.sentHS)-1].acked = true
	return nil
}

// handlePostHandshake13 processes one post-handshake handshake
// message (KeyUpdate / NewConnectionId / RequestConnectionId /
// NewSessionTicket). Retransmitted handshake flights are handled
// by the caller via the duplicate path.
func (c *Conn) handlePostHandshake13(msg hsMessage) error {
	s := c.v13
	switch msg.typ {
	case hsKeyUpdate:
		if len(msg.body) != 1 || msg.body[0] > 1 {
			return errors.New("dtls: malformed KeyUpdate")
		}
		s.readSecret = s.expandLabel(s.readSecret, "traffic upd", nil, s.hashLen)
		if err := s.installRead(s.readEpoch+1, s.readSecret); err != nil {
			return err
		}
		c.retryPending13()
		if msg.body[0] == 1 {
			// Peer asked us to update too.
			return c.sendKeyUpdate13(false)
		}
		return nil
	case hsNewConnectionID:
		r := &reader{b: msg.body}
		list := r.vec16()
		usage := r.u8()
		if r.err != nil {
			return errors.New("dtls: malformed NewConnectionId")
		}
		lr := &reader{b: list}
		var cids [][]byte
		for lr.remaining() > 0 {
			cid := lr.vec8()
			if lr.err != nil {
				return errors.New("dtls: malformed NewConnectionId CID list")
			}
			cids = append(cids, cid)
		}
		if len(cids) == 0 {
			return errors.New("dtls: NewConnectionId with no CIDs")
		}
		if usage == 0 {
			c.peerCID = append([]byte(nil), cids[0]...)
			c.sparePeerCIDs = append(c.sparePeerCIDs, cids[1:]...)
		} else {
			c.sparePeerCIDs = append(c.sparePeerCIDs, cids...)
		}
		return nil
	case hsRequestConnectionID:
		if len(msg.body) != 1 {
			return errors.New("dtls: malformed RequestConnectionId")
		}
		num := int(msg.body[0])
		if num == 0 {
			num = 1
		}
		if num > 8 {
			num = 8
		}
		var cids [][]byte
		for i := 0; i < num; i++ {
			cid, err := randomBytes(8)
			if err != nil {
				return err
			}
			cids = append(cids, cid)
		}
		// Spare usage: the peer switches when it chooses; our
		// decrypt path accepts any of localCIDs either way. Use
		// immediate for the first so PeerConnectionID moves.
		return c.sendNewConnectionID13(cids, 0)
	case hsNewSessionTicket:
		// Resumption tickets are not used by this subset; accept
		// and ignore so a peer that sends them still works.
		return nil
	default:
		return fmt.Errorf("dtls: unexpected post-handshake message type %d", msg.typ)
	}
}

// readAppRecord13 is the DTLS 1.3 application-record reader behind
// Read and RecordConn.ReadRecord.
func (c *Conn) readAppRecord13() ([]byte, error) {
	for {
		if c.isClosed() {
			return nil, net.ErrClosed
		}
		c.mu.Lock()
		deadline := c.readDeadline
		c.mu.Unlock()
		ev, duplicate, err := c.readEvent13(deadline)
		if err != nil {
			return nil, err
		}
		if duplicate {
			// Retransmitted handshake flight: resend our
			// unacknowledged flight and re-ACK theirs.
			if time.Since(c.lastResend) > duplicateThrottle {
				_, _ = c.retransmit13()
				_ = c.sendACK13(c.v13.writeEpoch)
			}
			continue
		}
		switch {
		case ev.isCCS:
			continue
		case ev.kind == contentApplicationData:
			return ev.payload, nil
		case ev.kind == contentHandshake:
			if err := c.handlePostHandshake13(ev.msg); err != nil {
				return nil, err
			}
		}
	}
}

// --- DTLS 1.3 handshake helpers ---

type keyShareEntry struct {
	group uint16
	pub   []byte
}

func offersDTLS13(ch *clientHello) bool {
	raw, ok := ch.extensions[extSupportedVersions]
	if !ok || len(raw) < 1 {
		return false
	}
	versions := raw[1:]
	if int(raw[0]) < len(versions) {
		versions = versions[:raw[0]]
	}
	for i := 0; i+1 < len(versions); i += 2 {
		if binary.BigEndian.Uint16(versions[i:i+2]) == VersionDTLS13 {
			return true
		}
	}
	return false
}

func parseKeySharesClient(raw []byte) ([]keyShareEntry, error) {
	r := &reader{b: raw}
	list := r.vec16()
	if r.err != nil {
		return nil, errors.New("dtls: malformed key_share extension")
	}
	lr := &reader{b: list}
	var out []keyShareEntry
	for lr.remaining() > 0 {
		group := lr.u16()
		pub := lr.vec16()
		if lr.err != nil {
			return nil, errors.New("dtls: malformed key_share entry")
		}
		out = append(out, keyShareEntry{group, pub})
	}
	return out, nil
}

func parseKeyShareServer(raw []byte) (keyShareEntry, error) {
	r := &reader{b: raw}
	group := r.u16()
	pub := r.vec16()
	if r.err != nil {
		return keyShareEntry{}, errors.New("dtls: malformed server key_share")
	}
	return keyShareEntry{group, pub}, nil
}

func buildKeyShareClient(shares []keyShareEntry) []byte {
	var list []byte
	for _, sh := range shares {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], sh.group)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(sh.pub)))
		list = append(list, hdr[:]...)
		list = append(list, sh.pub...)
	}
	out := make([]byte, 2+len(list))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(list)))
	copy(out[2:], list)
	return out
}

func buildKeyShareServer(sh keyShareEntry) []byte {
	out := make([]byte, 4+len(sh.pub))
	binary.BigEndian.PutUint16(out[0:2], sh.group)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(sh.pub)))
	copy(out[4:], sh.pub)
	return out
}

// sigAlgForKey13 picks a TLS 1.3 signature scheme: ECDSA, RSA-PSS
// (never PKCS#1 v1.5) or Ed25519.
func sigAlgForKey13(kind string, offered []uint16) (uint16, bool) {
	var prefs []uint16
	switch kind {
	case "ecdsa":
		prefs = []uint16{sigECDSASHA256, sigECDSASHA384, sigECDSASHA512}
	case "rsa":
		prefs = []uint16{sigRSAPSSSHA256, sigRSAPSSSHA384, sigRSAPSSSHA512}
	case "ed25519":
		prefs = []uint16{sigEd25519}
	default:
		return 0, false
	}
	if offered == nil {
		return prefs[0], true
	}
	for _, want := range prefs {
		for _, got := range offered {
			if want == got {
				return want, true
			}
		}
	}
	return 0, false
}

func (cfg *Config) serverCertFor13(serverName string, offeredSigAlgs []uint16) (*tls.Certificate, uint16, error) {
	var candidates []*tls.Certificate
	if cfg.GetCertificate != nil {
		cert, err := cfg.GetCertificate(serverName)
		if err != nil {
			return nil, 0, err
		}
		if cert != nil {
			candidates = append(candidates, cert)
		}
	}
	for i := range cfg.Certificates {
		candidates = append(candidates, &cfg.Certificates[i])
	}
	for _, cert := range candidates {
		leaf, err := leafOf(cert)
		if err != nil {
			continue
		}
		alg, ok := sigAlgForKey13(certKeyKind(leaf), offeredSigAlgs)
		if !ok {
			continue
		}
		if _, ok := cert.PrivateKey.(crypto.Signer); !ok {
			continue
		}
		return cert, alg, nil
	}
	return nil, 0, nil
}

func (cfg *Config) hasServerCert13() bool {
	if cfg.GetCertificate != nil {
		return true
	}
	cert, _, _ := cfg.serverCertFor13("", nil)
	return cert != nil
}

// buildCertificate13 builds a TLS 1.3 Certificate body. ocspStaple,
// when non-empty, goes in the leaf entry's status_request
// extension.
func buildCertificate13(cert *tls.Certificate, ocspStaple []byte) []byte {
	var list []byte
	if cert != nil {
		for i, der := range cert.Certificate {
			var hdr [3]byte
			putUint24(hdr[:], len(der))
			list = append(list, hdr[:]...)
			list = append(list, der...)
			var exts []byte
			if i == 0 && len(ocspStaple) > 0 {
				exts = buildExtensions([][2]any{{extStatusRequest, buildCertificateStatus(ocspStaple)}})
				exts = exts[2:] // buildExtensions adds the vec16 length; entry wants it too
				// exts now is the raw extension list; re-add length below.
				var lh [2]byte
				binary.BigEndian.PutUint16(lh[:], uint16(len(exts)))
				exts = append(lh[:], exts...)
			} else {
				exts = []byte{0, 0}
			}
			list = append(list, exts...)
		}
	}
	out := []byte{0} // certificate_request_context, empty
	var hdr [3]byte
	putUint24(hdr[:], len(list))
	out = append(out, hdr[:]...)
	out = append(out, list...)
	return out
}

func parseCertificate13(body []byte) (raw [][]byte, certs []*x509.Certificate, ocspStaple []byte, err error) {
	r := &reader{b: body}
	_ = r.vec8() // context
	if r.err != nil || r.remaining() < 3 {
		return nil, nil, nil, errors.New("dtls: malformed Certificate (1.3)")
	}
	total := uint24(r.bytes(3))
	list := r.bytes(total)
	if r.err != nil {
		return nil, nil, nil, errors.New("dtls: truncated Certificate (1.3)")
	}
	for len(list) > 0 {
		if len(list) < 3 {
			return nil, nil, nil, errors.New("dtls: truncated certificate entry (1.3)")
		}
		l := uint24(list[0:3])
		list = list[3:]
		if len(list) < l+2 {
			return nil, nil, nil, errors.New("dtls: truncated certificate (1.3)")
		}
		der := append([]byte(nil), list[:l]...)
		list = list[l:]
		extLen := int(binary.BigEndian.Uint16(list[0:2]))
		list = list[2:]
		if len(list) < extLen {
			return nil, nil, nil, errors.New("dtls: truncated certificate entry extensions")
		}
		extBytes := list[:extLen]
		list = list[extLen:]
		if len(extBytes) > 0 && len(raw) == 0 {
			exts, perr := parseExtensions(extBytes)
			if perr != nil {
				return nil, nil, nil, perr
			}
			if status, ok := exts[extStatusRequest]; ok {
				staple, perr := parseCertificateStatus(status)
				if perr != nil {
					return nil, nil, nil, perr
				}
				ocspStaple = staple
			}
		}
		cert, perr := x509.ParseCertificate(der)
		if perr != nil {
			return nil, nil, nil, fmt.Errorf("dtls: unparsable peer certificate: %w", perr)
		}
		raw = append(raw, der)
		certs = append(certs, cert)
	}
	return raw, certs, ocspStaple, nil
}

func buildCertificateRequest13(clientCAs *x509.CertPool) []byte {
	exts := [][2]any{{extSignatureAlgorithms, buildSignatureAlgorithms()}}
	if clientCAs != nil {
		var authorities []byte
		for _, dn := range clientCAs.Subjects() { //nolint:staticcheck // only accessor available
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(dn)))
			authorities = append(authorities, hdr[:]...)
			authorities = append(authorities, dn...)
		}
		if len(authorities) > 0 {
			val := make([]byte, 2+len(authorities))
			binary.BigEndian.PutUint16(val[0:2], uint16(len(authorities)))
			copy(val[2:], authorities)
			exts = append(exts, [2]any{extCertificateAuthorities, val})
		}
	}
	out := []byte{0} // context, empty
	out = append(out, buildExtensions(exts)...)
	return out
}

const extCertificateAuthorities uint16 = 0x002f

func parseCertificateRequest13(body []byte) (*certificateRequest, error) {
	r := &reader{b: body}
	_ = r.vec8() // context
	extBytes := r.vec16()
	if r.err != nil {
		return nil, errors.New("dtls: malformed CertificateRequest (1.3)")
	}
	exts, err := parseExtensions(extBytes)
	if err != nil {
		return nil, err
	}
	cr := &certificateRequest{}
	if raw, ok := exts[extSignatureAlgorithms]; ok {
		algs, err := parseSignatureAlgorithms(raw)
		if err != nil {
			return nil, err
		}
		cr.sigAlgs = algs
	}
	if raw, ok := exts[extCertificateAuthorities]; ok {
		ar := &reader{b: raw}
		list := ar.vec16()
		if ar.err != nil {
			return nil, errors.New("dtls: malformed certificate_authorities")
		}
		lr := &reader{b: list}
		for lr.remaining() > 0 {
			dn := lr.vec16()
			if lr.err != nil {
				return nil, errors.New("dtls: malformed certificate authority")
			}
			cr.authorities = append(cr.authorities, dn)
		}
	}
	return cr, nil
}

func (cfg *Config) clientCertForRequest13(cr *certificateRequest) *tls.Certificate {
	for i := range cfg.Certificates {
		cert := &cfg.Certificates[i]
		leaf, err := leafOf(cert)
		if err != nil {
			continue
		}
		if _, ok := sigAlgForKey13(certKeyKind(leaf), cr.sigAlgs); !ok {
			continue
		}
		if len(cr.authorities) > 0 {
			found := false
			for _, dn := range cr.authorities {
				if bytes.Equal(dn, leaf.RawIssuer) {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		if _, ok := cert.PrivateKey.(crypto.Signer); !ok {
			continue
		}
		return cert
	}
	return nil
}

// certificateVerifyData13 is the signed content of a TLS 1.3
// CertificateVerify (RFC 8446 §4.4.3).
func certificateVerifyData13(server bool, transcriptHash []byte) []byte {
	context := "TLS 1.3, client CertificateVerify"
	if server {
		context = "TLS 1.3, server CertificateVerify"
	}
	out := bytes.Repeat([]byte{0x20}, 64)
	out = append(out, context...)
	out = append(out, 0)
	out = append(out, transcriptHash...)
	return out
}

func buildCertificateVerify13(cert *tls.Certificate, alg uint16, server bool, transcriptHash []byte) ([]byte, error) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("dtls: certificate private key is not a crypto.Signer")
	}
	sig, err := signWithAlg(signer, alg, certificateVerifyData13(server, transcriptHash))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(sig))
	binary.BigEndian.PutUint16(out[0:2], alg)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(sig)))
	copy(out[4:], sig)
	return out, nil
}

func verifyCertificateVerify13(body []byte, leaf *x509.Certificate, server bool, transcriptHash []byte) error {
	r := &reader{b: body}
	alg := r.u16()
	sig := r.vec16()
	if r.err != nil {
		return errors.New("dtls: malformed CertificateVerify (1.3)")
	}
	kind := certKeyKind(leaf)
	if _, ok := sigAlgForKey13(kind, []uint16{alg}); !ok {
		return fmt.Errorf("dtls: CertificateVerify algorithm %#04x does not match %s certificate", alg, kind)
	}
	if err := verifyWithAlg(leaf.PublicKey, alg, certificateVerifyData13(server, transcriptHash), sig); err != nil {
		return fmt.Errorf("dtls: CertificateVerify (1.3): %w", err)
	}
	return nil
}

// messageHash13 builds the synthetic message_hash handshake message
// replacing ClientHello1 in the transcript after HelloRetryRequest.
func (s *state13) messageHash13(ch hsMessage) []byte {
	h := s.hashOf(ch.canonical())
	msg := hsMessage{typ: hsMessageHash, seq: ch.seq, body: h}
	return msg.canonical()
}

// --- ClientHello (1.3-capable, with 1.2 fallback suites) ---

type clientHello13Params struct {
	random       []byte
	suites       []uint16 // 1.3 suites first, then 1.2 fallback suites
	serverName   string
	localCID     []byte
	shares       []keyShareEntry
	cookie       []byte // HelloRetryRequest cookie extension value
	legacyCookie []byte // HelloVerifyRequest cookie (1.2 fallback only)
	seq          uint16
}

// buildClientHello13 builds a ClientHello offering DTLS 1.3 (and,
// unless MinVersion is 1.3, DTLS 1.2 fallback suites/extensions so
// a 1.2-only server can still negotiate 1.2 from it). The legacy
// cookie field is empty; the HRR cookie travels in the cookie
// extension. When a PSK is configured, pre_shared_key is the last
// extension and carries a binder over the truncated ClientHello.
func (c *Conn) buildClientHello13(p clientHello13Params) []byte {
	cfg := c.cfg
	build := func(binder []byte) []byte {
		var b bytes.Buffer
		var tmp [2]byte
		binary.BigEndian.PutUint16(tmp[:], versionDTLS12)
		b.Write(tmp[:])
		b.Write(p.random)
		b.WriteByte(0)                         // legacy session ID, empty
		b.WriteByte(byte(len(p.legacyCookie))) // empty in 1.3; HVR cookie on 1.2 fallback
		b.Write(p.legacyCookie)
		binary.BigEndian.PutUint16(tmp[:], uint16(2*len(p.suites)))
		b.Write(tmp[:])
		for _, s := range p.suites {
			binary.BigEndian.PutUint16(tmp[:], s)
			b.Write(tmp[:])
		}
		b.Write([]byte{1, 0})
		var exts [][2]any
		name := p.serverName
		if name == "" {
			name = cfg.ServerName
		}
		if name != "" && net.ParseIP(name) == nil {
			exts = append(exts, [2]any{extServerName, buildSNI(name)})
		}
		exts = append(exts,
			[2]any{extSupportedGroups, buildSupportedGroups()},
			[2]any{extSignatureAlgorithms, buildSignatureAlgorithms()},
		)
		if len(cfg.NextProtos) > 0 {
			exts = append(exts, [2]any{extALPN, buildALPN(cfg.NextProtos)})
		}
		if cfg.RequestOCSPStapling || cfg.RequireOCSPStapling {
			exts = append(exts, [2]any{extStatusRequest, []byte{1, 0, 0, 0, 0}})
		}
		if p.localCID != nil {
			exts = append(exts, [2]any{extConnectionID, buildConnectionID(p.localCID)})
		}
		versions := []byte{2, 0xfe, 0xfc}
		if cfg.MinVersion != VersionDTLS13 {
			versions = []byte{4, 0xfe, 0xfc,
				0xfe, 0xfd}
		}
		exts = append(exts, [2]any{extSupportedVersions, versions})
		if len(cfg.PSK) > 0 {
			modes := cfg.pskModes13
			if modes == nil {
				modes = []byte{1, 0} // psk_dhe_ke, psk_ke
			}
			exts = append(exts, [2]any{extPSKKeyExchangeModes, append([]byte{byte(len(modes))}, modes...)})
		}
		if len(p.shares) > 0 {
			exts = append(exts, [2]any{extKeyShare, buildKeyShareClient(p.shares)})
		}
		if len(p.cookie) > 0 {
			val := make([]byte, 2+len(p.cookie))
			binary.BigEndian.PutUint16(val[0:2], uint16(len(p.cookie)))
			copy(val[2:], p.cookie)
			exts = append(exts, [2]any{extCookie, val})
		}
		if len(cfg.PSK) > 0 {
			identity := cfg.Identity
			if identity == "" {
				identity = "Client_identity"
			}
			var identities []byte
			var ih [2]byte
			binary.BigEndian.PutUint16(ih[:], uint16(len(identity)))
			identities = append(identities, ih[:]...)
			identities = append(identities, identity...)
			identities = append(identities, 0, 0, 0, 0) // obfuscated_ticket_age
			val := make([]byte, 2+len(identities))
			binary.BigEndian.PutUint16(val[0:2], uint16(len(identities)))
			copy(val[2:], identities)
			if binder != nil {
				binders := append([]byte{byte(len(binder))}, binder...)
				var bh [2]byte
				binary.BigEndian.PutUint16(bh[:], uint16(len(binders)))
				val = append(val, bh[:]...)
				val = append(val, binders...)
			}
			exts = append(exts, [2]any{extPreSharedKey, val})
		}
		b.Write(buildExtensions(exts))
		return b.Bytes()
	}
	if len(cfg.PSK) == 0 {
		return build(nil)
	}
	truncated := build(nil)
	binder := pskBinder13(cfg.PSK, hsMessage{typ: hsClientHello, seq: p.seq, body: truncated}.canonical())
	return build(binder)
}

// pskBinder13 computes the external-PSK binder (SHA-256, matching
// the suites PSK selection is restricted to).
func pskBinder13(psk, truncatedCanonical []byte) []byte {
	s := newState13(CipherTLSAES128GCMSHA256)
	early := hkdfExtract(s.newHash, nil, psk)
	binderKey := s.deriveSecret(early, "ext binder", s.emptyHash())
	return s.finishedVerify13(binderKey, s.hashOf(truncatedCanonical))
}

type pskOffer13 struct {
	identity string
	binder   []byte
}

func parsePreSharedKeyClient(raw []byte) (*pskOffer13, error) {
	r := &reader{b: raw}
	identities := r.vec16()
	binders := r.vec16()
	if r.err != nil {
		return nil, errors.New("dtls: malformed pre_shared_key extension")
	}
	ir := &reader{b: identities}
	identity := ir.vec16()
	_ = ir.bytes(4) // obfuscated_ticket_age
	if ir.err != nil {
		return nil, errors.New("dtls: malformed PSK identity")
	}
	br := &reader{b: binders}
	binder := br.vec8()
	if br.err != nil {
		return nil, errors.New("dtls: malformed PSK binder")
	}
	return &pskOffer13{identity: string(identity), binder: binder}, nil
}

// truncatedClientHello13 reconstructs the binder-truncated
// ClientHello body from a received body: the pre_shared_key
// extension without its binders field, with lengths adjusted.
func truncatedClientHello13(body []byte) ([]byte, error) {
	// Walk to the extensions block.
	off := 2 + 32
	if len(body) < off+1 {
		return nil, errors.New("dtls: short ClientHello")
	}
	off += 1 + int(body[off]) // session ID
	if len(body) < off+1 {
		return nil, errors.New("dtls: short ClientHello")
	}
	off += 1 + int(body[off]) // cookie
	if len(body) < off+2 {
		return nil, errors.New("dtls: short ClientHello")
	}
	off += 2 + int(binary.BigEndian.Uint16(body[off:off+2])) // suites
	if len(body) < off+1 {
		return nil, errors.New("dtls: short ClientHello")
	}
	off += 1 + int(body[off]) // compression methods
	if len(body) < off+2 {
		return nil, errors.New("dtls: ClientHello without extensions")
	}
	extBlockOff := off
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := off + extLen
	if end > len(body) {
		return nil, errors.New("dtls: truncated ClientHello extensions")
	}
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		valOff := off + 4
		if valOff+l > end {
			return nil, errors.New("dtls: truncated ClientHello extension")
		}
		if typ == extPreSharedKey {
			// Value: vec16 identities, vec16 binders.
			if l < 2 {
				return nil, errors.New("dtls: malformed pre_shared_key")
			}
			idLen := int(binary.BigEndian.Uint16(body[valOff : valOff+2]))
			bindersOff := valOff + 2 + idLen
			if bindersOff+2 > valOff+l {
				return nil, errors.New("dtls: malformed pre_shared_key binders")
			}
			bindersFieldLen := 2 + int(binary.BigEndian.Uint16(body[bindersOff:bindersOff+2]))
			if bindersOff+bindersFieldLen != valOff+l {
				return nil, errors.New("dtls: pre_shared_key is not the last extension")
			}
			out := append([]byte(nil), body[:bindersOff]...)
			out = append(out, body[valOff+l:]...)
			// Adjust extension length and extensions-block length.
			binary.BigEndian.PutUint16(out[off+2:off+4], uint16(l-bindersFieldLen))
			binary.BigEndian.PutUint16(out[extBlockOff:extBlockOff+2], uint16(extLen-bindersFieldLen))
			return out, nil
		}
		off = valOff + l
	}
	return nil, errors.New("dtls: ClientHello without pre_shared_key")
}

// --- DTLS 1.3 server handshake ---

// serverHandshake13 runs the DTLS 1.3 handshake. firstMsg/firstCH
// are the already-received first ClientHello.
func (c *Conn) serverHandshake13(firstMsg hsMessage, firstCH *clientHello, secret []byte, deadline time.Time) error {
	cfg := c.cfg
	var serverSeq uint16
	var transcript []byte
	msg, ch := firstMsg, firstCH
	hrrSent := false

	// Phase 1: HelloRetryRequest (cookie and/or group retry).
	for {
		// Auth decision first: it determines suite/group needs.
		var psk []byte
		var pskOffer *pskOffer13
		if raw, ok := ch.extensions[extPreSharedKey]; ok {
			offer, err := parsePreSharedKeyClient(raw)
			if err != nil {
				return err
			}
			pskOffer = offer
			if cfg.GetPSK != nil {
				psk = cfg.GetPSK(offer.identity)
			} else if len(cfg.PSK) > 0 {
				psk = cfg.PSK
			}
		}
		modes := []byte(nil)
		if raw, ok := ch.extensions[extPSKKeyExchangeModes]; ok && len(raw) >= 1 {
			modes = raw[1:]
			if int(raw[0]) < len(modes) {
				modes = modes[:raw[0]]
			}
		}
		pskUsable := pskOffer != nil && len(psk) > 0 && len(modes) > 0
		certUsable := cfg.hasServerCert13()
		if !pskUsable && !certUsable {
			return errors.New("dtls: no usable DTLS 1.3 authentication (PSK or certificate)")
		}
		usePSK := pskUsable
		dheAllowed := !usePSK
		pskKEAllowed := false
		for _, m := range modes {
			if m == 1 {
				dheAllowed = true
			}
			if m == 0 {
				pskKEAllowed = true
			}
		}

		// Suite selection (server preference). PSK auth restricts
		// to SHA-256 suites, matching the binder hash.
		suite := uint16(0)
		for _, want := range cfg.suites13() {
			if !suiteOffered(ch.suites, want) {
				continue
			}
			if usePSK && want == CipherTLSAES256GCMSHA384 {
				continue
			}
			suite = want
			break
		}
		if suite == 0 {
			return errors.New("dtls: no common DTLS 1.3 cipher suite")
		}

		// Key share / group retry.
		var shares []keyShareEntry
		if raw, ok := ch.extensions[extKeyShare]; ok {
			parsed, err := parseKeySharesClient(raw)
			if err != nil {
				return err
			}
			shares = parsed
		}
		var clientShare *keyShareEntry
		for _, pref := range []uint16{groupX25519, groupP256, groupP384} {
			for i := range shares {
				if shares[i].group == pref {
					clientShare = &shares[i]
				}
			}
			if clientShare != nil {
				break
			}
		}
		groupRetry := uint16(0)
		if clientShare == nil && dheAllowed {
			groups, _ := offeredGroups(ch)
			for _, pref := range []uint16{groupX25519, groupP256, groupP384} {
				for _, g := range groups {
					if g == pref {
						groupRetry = pref
					}
				}
				if groupRetry != 0 {
					break
				}
			}
			if groupRetry == 0 && !(usePSK && pskKEAllowed) {
				return errors.New("dtls: no common DTLS 1.3 key-exchange group")
			}
		}
		useDHE := clientShare != nil && dheAllowed
		if usePSK && !useDHE && !pskKEAllowed {
			// Client offered only psk_dhe_ke but no usable share:
			// group retry if possible, else fail.
			if groupRetry == 0 {
				return errors.New("dtls: PSK client requires psk_dhe_ke but offered no usable key share")
			}
		}

		// Cookie.
		needCookie := false
		if !cfg.DisableHelloRetryCookie {
			raw, hasCookie := ch.extensions[extCookie]
			valid := false
			if hasCookie {
				r := &reader{b: raw}
				cookie := r.vec16()
				if r.err == nil {
					want := cookieFor(secret, c.peer, ch.random)
					valid = subtle.ConstantTimeCompare(cookie, want) == 1
				}
			}
			needCookie = !valid
		}

		if needCookie || groupRetry != 0 {
			if hrrSent {
				return errors.New("dtls: client did not satisfy HelloRetryRequest")
			}
			hrrSent = true
			var exts [][2]any
			exts = append(exts, [2]any{extSupportedVersions,
				[]byte{0xfe, 0xfc}})
			if groupRetry != 0 {
				var g [2]byte
				binary.BigEndian.PutUint16(g[:], groupRetry)
				exts = append(exts, [2]any{extKeyShare, g[:]})
			}
			if needCookie {
				cookie := cookieFor(secret, c.peer, ch.random)
				val := make([]byte, 2+len(cookie))
				binary.BigEndian.PutUint16(val[0:2], uint16(len(cookie)))
				copy(val[2:], cookie)
				exts = append(exts, [2]any{extCookie, val})
			}
			serverRandom, err := randomBytes(32)
			if err != nil {
				return err
			}
			_ = serverRandom
			hrr := hsMessage{typ: hsServerHello, seq: serverSeq,
				body: buildServerHello13(helloRetryRequestMagic, ch.sessionID, suite, exts)}
			serverSeq++
			// Transcript: message_hash(CH1) || HRR || CH2 ...
			tmpState := newState13(suite)
			transcript = append(transcript, tmpState.messageHash13(msg)...)
			transcript = append(transcript, hrr.canonical()...)
			hrrFlight := c.handshakeFlight([]hsMessage{hrr}, 0)
			if err := c.sendFlight(hrrFlight); err != nil {
				return err
			}
			c.lastResend = time.Now()
			// Minimal state so next13 can process records; the
			// real state is installed below.
			if c.v13 == nil {
				c.v13 = newState13(suite)
			}
			timer := c.newFlightTimer(deadline)
			for {
				ev, err := c.next13(timer, hrrFlight)
				if err != nil {
					return err
				}
				if ev.isCCS {
					continue
				}
				if ev.msg.typ != hsClientHello {
					return fmt.Errorf("dtls: expected ClientHello after HelloRetryRequest, got type %d", ev.msg.typ)
				}
				parsed, err := parseClientHello(ev.msg.body)
				if err != nil {
					return err
				}
				if !offersDTLS13(parsed) {
					return errors.New("dtls: second ClientHello does not offer DTLS 1.3")
				}
				msg, ch = ev.msg, parsed
				break
			}
			continue
		}

		// Phase 2: ServerHello + encrypted flight.
		return c.serverFinish13(msg, ch, transcript, serverSeq, suite, usePSK, useDHE, psk, pskOffer, clientShare, deadline)
	}
}

func buildServerHello13(random, sessionID []byte, suite uint16, exts [][2]any) []byte {
	var b bytes.Buffer
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], versionDTLS12) // legacy_version
	b.Write(tmp[:])
	b.Write(random)
	b.WriteByte(byte(len(sessionID)))
	b.Write(sessionID)
	binary.BigEndian.PutUint16(tmp[:], suite)
	b.Write(tmp[:])
	b.WriteByte(0) // legacy compression
	b.Write(buildExtensions(exts))
	return b.Bytes()
}

func (c *Conn) serverFinish13(chMsg hsMessage, ch *clientHello, transcript []byte, serverSeq uint16,
	suite uint16, usePSK, useDHE bool, psk []byte, pskOffer *pskOffer13, clientShare *keyShareEntry, deadline time.Time) error {
	cfg := c.cfg
	c.clientRandom = ch.random
	c.suite = suite
	c.version = VersionDTLS13

	// SNI / ALPN / CID negotiation.
	if raw, ok := ch.extensions[extServerName]; ok {
		name, err := parseSNI(raw)
		if err != nil {
			return err
		}
		c.serverName = name
	}
	if raw, ok := ch.extensions[extALPN]; ok && len(cfg.NextProtos) > 0 {
		offered, err := parseALPN(raw)
		if err != nil {
			return err
		}
		for _, want := range cfg.NextProtos {
			for _, got := range offered {
				if want == got && c.negotiatedProtocol == "" {
					c.negotiatedProtocol = want
				}
			}
		}
		if c.negotiatedProtocol == "" {
			return errNoApplicationProtocol
		}
	}
	if raw, ok := ch.extensions[extConnectionID]; ok && cfg.cidEnabled() {
		cid, err := parseConnectionID(raw)
		if err != nil {
			return err
		}
		c.peerCID = cid
		c.localCID = cfg.localCIDFor()
		c.cidNegotiated = true
	}
	if raw, ok := ch.extensions[extStatusRequest]; ok && len(raw) >= 1 && raw[0] == 1 {
		c.ocspRequested = true
	}

	// PSK binder verification.
	if usePSK {
		truncated, err := truncatedClientHello13(chMsg.body)
		if err != nil {
			return err
		}
		want := pskBinder13(psk, hsMessage{typ: hsClientHello, seq: chMsg.seq, body: truncated}.canonical())
		if subtle.ConstantTimeCompare(pskOffer.binder, want) != 1 {
			return fmt.Errorf("%w: PSK binder mismatch", errDecrypt)
		}
	}

	// ECDHE.
	var ecdheSecret []byte
	var serverShare *keyShareEntry
	if useDHE {
		priv, pub, err := generateECDH(clientShare.group)
		if err != nil {
			return err
		}
		secret, err := ecdhShared(priv, clientShare.group, clientShare.pub)
		if err != nil {
			return err
		}
		ecdheSecret = secret
		serverShare = &keyShareEntry{group: clientShare.group, pub: pub}
	}

	serverRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	c.serverRandom = serverRandom

	var shExts [][2]any
	shExts = append(shExts, [2]any{extSupportedVersions,
		[]byte{0xfe, 0xfc}})
	if serverShare != nil {
		shExts = append(shExts, [2]any{extKeyShare, buildKeyShareServer(*serverShare)})
	}
	if usePSK {
		shExts = append(shExts, [2]any{extPreSharedKey, []byte{0, 0}}) // selected_identity 0
	}
	if c.cidNegotiated {
		shExts = append(shExts, [2]any{extConnectionID, buildConnectionID(c.localCID)})
	}
	sh := hsMessage{typ: hsServerHello, seq: serverSeq,
		body: buildServerHello13(serverRandom, ch.sessionID, suite, shExts)}
	serverSeq++
	transcript = append(transcript, chMsg.canonical()...)
	transcript = append(transcript, sh.canonical()...)

	// Key schedule.
	s := newState13(suite)
	c.v13 = s
	if c.cidNegotiated && len(c.localCID) > 0 {
		s.localCIDs = [][]byte{c.localCID}
	}
	zeros := make([]byte, s.hashLen)
	earlySecret := hkdfExtract(s.newHash, nil, zeros)
	if usePSK {
		earlySecret = hkdfExtract(s.newHash, nil, psk)
	}
	derived := s.deriveSecret(earlySecret, "derived", s.emptyHash())
	handshakeSecret := hkdfExtract(s.newHash, derived, zeros)
	if useDHE {
		handshakeSecret = hkdfExtract(s.newHash, derived, ecdheSecret)
	}
	hsHash := s.hashOf(transcript)
	clientHSSecret := s.deriveSecret(handshakeSecret, "c hs traffic", hsHash)
	serverHSSecret := s.deriveSecret(handshakeSecret, "s hs traffic", hsHash)
	if err := s.installWrite(2, serverHSSecret); err != nil {
		return err
	}
	if err := s.installRead(2, clientHSSecret); err != nil {
		return err
	}

	// Encrypted flight: EE, [CertificateRequest], [Certificate,
	// CertificateVerify], Finished.
	var eeExts [][2]any
	if c.serverName != "" {
		eeExts = append(eeExts, [2]any{extServerName, []byte{}})
	}
	if c.negotiatedProtocol != "" {
		eeExts = append(eeExts, [2]any{extALPN, buildALPN([]string{c.negotiatedProtocol})})
	}
	ee := hsMessage{typ: hsEncryptedExtensions, seq: serverSeq, body: buildExtensions(eeExts)}
	serverSeq++
	msgs := []hsMessage{ee}
	transcript = append(transcript, ee.canonical()...)

	if cfg.ClientAuth != tls.NoClientCert {
		cr := hsMessage{typ: hsCertificateRequest, seq: serverSeq,
			body: buildCertificateRequest13(cfg.ClientCAs)}
		serverSeq++
		msgs = append(msgs, cr)
		transcript = append(transcript, cr.canonical()...)
	}
	if !usePSK {
		sigAlgs, _ := offeredSigAlgs(ch)
		cert, alg, err := cfg.serverCertFor13(c.serverName, sigAlgs)
		if err != nil {
			return err
		}
		if cert == nil {
			return errors.New("dtls: no usable server certificate for DTLS 1.3")
		}
		var staple []byte
		if c.ocspRequested {
			staple = cfg.ocspStapleFor()
			if len(staple) == 0 && len(cert.OCSPStaple) > 0 {
				staple = cert.OCSPStaple
			}
		}
		certMsg := hsMessage{typ: hsCertificate, seq: serverSeq, body: buildCertificate13(cert, staple)}
		serverSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
		cvBody, err := buildCertificateVerify13(cert, alg, true, s.hashOf(transcript))
		if err != nil {
			return err
		}
		cv := hsMessage{typ: hsCertificateVerify, seq: serverSeq, body: cvBody}
		serverSeq++
		msgs = append(msgs, cv)
		transcript = append(transcript, cv.canonical()...)
	}
	fin := hsMessage{typ: hsFinished, seq: serverSeq,
		body: s.finishedVerify13(serverHSSecret, s.hashOf(transcript))}
	serverSeq++
	msgs = append(msgs, fin)
	transcriptWithFin := append(append([]byte(nil), transcript...), fin.canonical()...)

	// Application secrets.
	derived2 := s.deriveSecret(handshakeSecret, "derived", s.emptyHash())
	masterSecret := hkdfExtract(s.newHash, derived2, zeros)
	apHash := s.hashOf(transcriptWithFin)
	clientAPSecret := s.deriveSecret(masterSecret, "c ap traffic", apHash)
	serverAPSecret := s.deriveSecret(masterSecret, "s ap traffic", apHash)
	s.exporterSecret = s.deriveSecret(masterSecret, "exp master", apHash)
	c.master = masterSecret

	// Send ServerHello (epoch 0) + CCS, then the encrypted flight.
	plainFlight := c.handshakeFlight([]hsMessage{sh}, 0)
	plainFlight = append(plainFlight, ccsRecord())
	if err := c.sendFlight(plainFlight); err != nil {
		return err
	}
	if err := c.sendHandshake13(msgs, 2); err != nil {
		return err
	}
	if err := s.installWrite(3, serverAPSecret); err != nil {
		return err
	}
	if err := s.installRead(3, clientAPSecret); err != nil {
		return err
	}
	s.writeSecret, s.readSecret = serverAPSecret, clientAPSecret
	c.keysReady = true
	transcript = transcriptWithFin

	// Client flight: [Certificate, CertificateVerify], Finished.
	timer := c.newFlightTimer(deadline)
	var clientLeaf *x509.Certificate
	certMsgSeen, certVerifySeen := false, false
	for {
		ev, err := c.next13(timer, nil)
		if err != nil {
			return fmt.Errorf("%w: %v", errDecrypt, err)
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsCertificate:
			_, certs, _, err := parseCertificate13(ev.msg.body)
			if err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			certMsgSeen = true
			if len(certs) > 0 {
				clientLeaf = certs[0]
			}
			transcript = append(transcript, ev.msg.canonical()...)
			if err := c.verifyClientCertificate(certs); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
		case hsCertificateVerify:
			if clientLeaf == nil {
				return errors.New("dtls: CertificateVerify without client certificate")
			}
			if err := verifyCertificateVerify13(ev.msg.body, clientLeaf, false, s.hashOf(transcript)); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			certVerifySeen = true
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			if cfg.ClientAuth != tls.NoClientCert && !certMsgSeen {
				return fmt.Errorf("%w: client certificate required but no Certificate message", errBadCert)
			}
			if clientLeaf != nil && !certVerifySeen {
				return fmt.Errorf("%w: client certificate without CertificateVerify", errBadCert)
			}
			want := s.finishedVerify13(clientHSSecret, s.hashOf(transcript))
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: client Finished mismatch", errDecrypt)
			}
			c.sendSeq = serverSeq
			c.secureReneg = false
			// ACK the client handshake flight under application keys.
			_ = c.sendACK13(3)
			return nil
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from client (1.3)", ev.msg.typ)
		}
	}
}

// --- DTLS 1.3 client handshake (continuation after ServerHello) ---

// clientFinish13 completes the handshake after a DTLS 1.3
// ServerHello. transcript holds the canonical transcript through
// ServerHello (with message_hash substitution after HRR).
// c.sendSeq is the next client message_seq. plainFlight is the
// ClientHello flight, retransmitted while waiting for the server
// flight.
func (c *Conn) clientFinish13(sh *serverHello, transcript []byte, shares map[uint16]*ecdh.PrivateKey, plainFlight flight, deadline time.Time) error {
	cfg := c.cfg
	suite := sh.suite
	if !isDTLS13Suite(suite) || !suiteOffered(cfg.suites13(), suite) {
		return fmt.Errorf("dtls: server selected unoffered DTLS 1.3 suite %#04x", suite)
	}
	c.suite = suite
	c.version = VersionDTLS13
	c.serverRandom = sh.random

	// CID negotiation.
	if raw, ok := sh.extensions[extConnectionID]; ok {
		cid, err := parseConnectionID(raw)
		if err != nil {
			return err
		}
		if c.localCID == nil {
			return errors.New("dtls: server negotiated connection_id that was not offered")
		}
		c.peerCID = cid
		c.cidNegotiated = true
	} else {
		c.localCID = nil
	}

	// PSK / key share.
	usePSK := false
	if raw, ok := sh.extensions[extPreSharedKey]; ok {
		if len(raw) != 2 || binary.BigEndian.Uint16(raw) != 0 {
			return errors.New("dtls: server selected an unknown PSK identity")
		}
		if len(cfg.PSK) == 0 {
			return errors.New("dtls: server selected PSK we did not offer")
		}
		usePSK = true
	}
	var ecdheSecret []byte
	useDHE := false
	if raw, ok := sh.extensions[extKeyShare]; ok {
		serverShare, err := parseKeyShareServer(raw)
		if err != nil {
			return err
		}
		priv, ok := shares[serverShare.group]
		if !ok {
			return fmt.Errorf("dtls: server key_share for group %d we did not offer", serverShare.group)
		}
		secret, err := ecdhShared(priv, serverShare.group, serverShare.pub)
		if err != nil {
			return err
		}
		ecdheSecret, useDHE = secret, true
	}
	if !usePSK && !useDHE {
		return errors.New("dtls: ServerHello without key_share or pre_shared_key")
	}

	s := newState13(suite)
	c.v13 = s
	if c.cidNegotiated && len(c.localCID) > 0 {
		s.localCIDs = [][]byte{c.localCID}
	}
	zeros := make([]byte, s.hashLen)
	earlySecret := hkdfExtract(s.newHash, nil, zeros)
	if usePSK {
		earlySecret = hkdfExtract(s.newHash, nil, cfg.PSK)
	}
	derived := s.deriveSecret(earlySecret, "derived", s.emptyHash())
	handshakeSecret := hkdfExtract(s.newHash, derived, zeros)
	if useDHE {
		handshakeSecret = hkdfExtract(s.newHash, derived, ecdheSecret)
	}
	hsHash := s.hashOf(transcript)
	clientHSSecret := s.deriveSecret(handshakeSecret, "c hs traffic", hsHash)
	serverHSSecret := s.deriveSecret(handshakeSecret, "s hs traffic", hsHash)
	if err := s.installWrite(2, clientHSSecret); err != nil {
		return err
	}
	if err := s.installRead(2, serverHSSecret); err != nil {
		return err
	}

	// Server flight: EncryptedExtensions, [CertificateRequest],
	// [Certificate, CertificateVerify], Finished.
	timer := c.newFlightTimer(deadline)
	var certReq *certificateRequest
	var serverCerts []*x509.Certificate
	eeSeen, certSeen, cvSeen := false, false, false
	ocspSeen := false
	for {
		ev, err := c.next13(timer, plainFlight)
		if err != nil {
			return fmt.Errorf("%w: %v", errDecrypt, err)
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsEncryptedExtensions:
			if eeSeen {
				return errors.New("dtls: duplicate EncryptedExtensions")
			}
			eeSeen = true
			r := &reader{b: ev.msg.body}
			extBytes := r.vec16()
			if r.err != nil {
				return errors.New("dtls: malformed EncryptedExtensions")
			}
			exts, err := parseExtensions(extBytes)
			if err != nil {
				return err
			}
			if raw, ok := exts[extALPN]; ok {
				protos, err := parseALPN(raw)
				if err != nil {
					return err
				}
				if len(protos) != 1 {
					return errors.New("dtls: server selected more than one ALPN protocol")
				}
				found := false
				for _, p := range cfg.NextProtos {
					if p == protos[0] {
						found = true
					}
				}
				if !found {
					return fmt.Errorf("dtls: server selected unoffered ALPN protocol %q", protos[0])
				}
				c.negotiatedProtocol = protos[0]
			}
			transcript = append(transcript, ev.msg.canonical()...)
		case hsCertificateRequest:
			cr, err := parseCertificateRequest13(ev.msg.body)
			if err != nil {
				return err
			}
			certReq = cr
			transcript = append(transcript, ev.msg.canonical()...)
		case hsCertificate:
			if usePSK {
				return errors.New("dtls: Certificate received with PSK authentication")
			}
			raw, certs, staple, err := parseCertificate13(ev.msg.body)
			if err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			if err := c.verifyServerCertificate(raw, certs); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			serverCerts = certs
			certSeen = true
			if len(staple) > 0 {
				ocspSeen = true
				if err := c.validateStapledOCSP(staple, certs); err != nil {
					return err
				}
			}
		case hsCertificateVerify:
			if !certSeen || len(serverCerts) == 0 {
				return errors.New("dtls: CertificateVerify before Certificate")
			}
			if err := verifyCertificateVerify13(ev.msg.body, serverCerts[0], true, s.hashOf(transcript)); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			cvSeen = true
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			if !eeSeen {
				return errors.New("dtls: Finished before EncryptedExtensions")
			}
			if !usePSK && (!certSeen || !cvSeen) {
				return errors.New("dtls: Finished without Certificate/CertificateVerify")
			}
			if cfg.RequireOCSPStapling && !usePSK && !ocspSeen {
				return errors.New("dtls: required OCSP staple not received")
			}
			want := s.finishedVerify13(serverHSSecret, s.hashOf(transcript))
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: server Finished mismatch", errDecrypt)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			goto serverFinished
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from server (1.3)", ev.msg.typ)
		}
	}
serverFinished:

	// Application secrets (transcript through server Finished).
	derived2 := s.deriveSecret(handshakeSecret, "derived", s.emptyHash())
	masterSecret := hkdfExtract(s.newHash, derived2, zeros)
	apHash := s.hashOf(transcript)
	clientAPSecret := s.deriveSecret(masterSecret, "c ap traffic", apHash)
	serverAPSecret := s.deriveSecret(masterSecret, "s ap traffic", apHash)
	s.exporterSecret = s.deriveSecret(masterSecret, "exp master", apHash)
	c.master = masterSecret

	// ACK the server handshake flight, then send our flight:
	// [Certificate, CertificateVerify], Finished (epoch 2).
	_ = c.sendACK13(2)
	var msgs []hsMessage
	if certReq != nil {
		clientCert := cfg.clientCertForRequest13(certReq)
		certMsg := hsMessage{typ: hsCertificate, seq: c.sendSeq, body: buildCertificate13(clientCert, nil)}
		c.sendSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
		if clientCert != nil {
			leaf, err := leafOf(clientCert)
			if err != nil {
				return err
			}
			alg, ok := sigAlgForKey13(certKeyKind(leaf), certReq.sigAlgs)
			if !ok {
				return errors.New("dtls: no CertificateVerify signature algorithm in common")
			}
			cvBody, err := buildCertificateVerify13(clientCert, alg, false, s.hashOf(transcript))
			if err != nil {
				return err
			}
			cv := hsMessage{typ: hsCertificateVerify, seq: c.sendSeq, body: cvBody}
			c.sendSeq++
			msgs = append(msgs, cv)
			transcript = append(transcript, cv.canonical()...)
		}
	}
	fin := hsMessage{typ: hsFinished, seq: c.sendSeq,
		body: s.finishedVerify13(clientHSSecret, s.hashOf(transcript))}
	c.sendSeq++
	msgs = append(msgs, fin)
	if err := c.sendHandshake13(msgs, 2); err != nil {
		return err
	}
	if err := s.installWrite(3, clientAPSecret); err != nil {
		return err
	}
	if err := s.installRead(3, serverAPSecret); err != nil {
		return err
	}
	s.writeSecret, s.readSecret = clientAPSecret, serverAPSecret
	c.keysReady = true
	c.secureReneg = false
	return nil
}
