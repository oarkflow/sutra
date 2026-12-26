package libp2p

// Noise XX handshake cryptography (Noise_XX_25519_ChaChaPoly_SHA256,
// the libp2p /noise security transport): X25519 via crypto/ecdh,
// SHA-256 transcript hashing, HKDF-style MixKey per the Noise spec
// (HMAC-SHA256 based), ChaCha20-Poly1305 from chacha.go, and the
// post-handshake transport cipher states with per-direction nonce
// counters.
//
// Honest limits: identity signature verification is a caller hook
// (VerifyPayload) because libp2p identity keys may be Ed25519,
// secp256k1, RSA or ECDSA and this package carries them opaquely; the
// prologue is empty (as in libp2p); no PSK modifiers, handshake
// payloads are opaque bytes here (EncodeNoiseHandshakePayload
// builds the libp2p one). Transport rekey is in rekey.go.

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// noiseHKDF is the Noise HKDF (spec §4.3): temp = HMAC(ck, ikm),
// out1 = HMAC(temp, 0x01), out2 = HMAC(temp, out1 || 0x02), ...
func noiseHKDF(ck, ikm []byte, outputs int) [][]byte {
	mac := hmac.New(sha256.New, ck)
	mac.Write(ikm)
	temp := mac.Sum(nil)
	outs := make([][]byte, outputs)
	var prev []byte
	for i := 0; i < outputs; i++ {
		mac = hmac.New(sha256.New, temp)
		mac.Write(prev)
		mac.Write([]byte{byte(i + 1)})
		prev = mac.Sum(nil)
		outs[i] = prev
	}
	return outs
}

type cipherState struct {
	key []byte // nil = no encryption yet
	n   uint64
}

func (c *cipherState) nonce() []byte {
	nonce := make([]byte, ChaChaNonceSize)
	binary.LittleEndian.PutUint64(nonce[4:], c.n)
	return nonce
}

func (c *cipherState) encrypt(ad, plaintext []byte) ([]byte, error) {
	if c.key == nil {
		return append([]byte(nil), plaintext...), nil
	}
	if c.n == ^uint64(0) {
		return nil, fmt.Errorf("%w: noise nonce counter exhausted", kernel.ErrTooLarge)
	}
	out, err := ChaCha20Poly1305Seal(c.key, c.nonce(), plaintext, ad)
	if err == nil {
		c.n++
	}
	return out, err
}

func (c *cipherState) decrypt(ad, ciphertext []byte) ([]byte, error) {
	if c.key == nil {
		return append([]byte(nil), ciphertext...), nil
	}
	if c.n == ^uint64(0) {
		return nil, fmt.Errorf("%w: noise nonce counter exhausted", kernel.ErrTooLarge)
	}
	out, err := ChaCha20Poly1305Open(c.key, c.nonce(), ciphertext, ad)
	if err == nil {
		c.n++
	}
	return out, err
}

type symmetricState struct {
	h  []byte
	ck []byte
	cs cipherState
}

func newSymmetricState() *symmetricState {
	// Protocol name is exactly 32 bytes, so h = name (Noise §5.2).
	h := []byte(NoiseProtocolName)
	return &symmetricState{h: h, ck: append([]byte(nil), h...)}
}

func (s *symmetricState) mixHash(data []byte) {
	sum := sha256.Sum256(append(append([]byte(nil), s.h...), data...))
	s.h = sum[:]
}

func (s *symmetricState) mixKey(ikm []byte) {
	outs := noiseHKDF(s.ck, ikm, 2)
	s.ck = outs[0]
	s.cs = cipherState{key: outs[1]}
}

func (s *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := s.cs.encrypt(s.h, plaintext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return ct, nil
}

func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := s.cs.decrypt(s.h, ciphertext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ciphertext)
	return pt, nil
}

func (s *symmetricState) split() (send, recv *cipherState) {
	outs := noiseHKDF(s.ck, nil, 2)
	return &cipherState{key: outs[0]}, &cipherState{key: outs[1]}
}

// NoiseTransport is the post-handshake encrypted transport: two
// ChaCha20-Poly1305 cipher states with independent nonce counters.
// Encrypt/Decrypt are message-oriented (one call = one Noise
// transport message, empty associated data, as in libp2p). Safe for
// one concurrent Encrypt and one concurrent Decrypt.
type NoiseTransport struct {
	muSend, muRecv sync.Mutex
	send, recv     *cipherState
	remoteStatic   []byte
	handshakeHash  []byte
}

// RemoteStatic returns the peer's Noise static public key (32 bytes).
func (t *NoiseTransport) RemoteStatic() []byte { return append([]byte(nil), t.remoteStatic...) }

// HandshakeHash returns the final handshake hash h (channel binding).
func (t *NoiseTransport) HandshakeHash() []byte { return append([]byte(nil), t.handshakeHash...) }

// Encrypt seals one transport message (plaintext + 16-byte tag).
func (t *NoiseTransport) Encrypt(plaintext []byte) ([]byte, error) {
	t.muSend.Lock()
	defer t.muSend.Unlock()
	return t.send.encrypt(nil, plaintext)
}

// Decrypt opens one transport message; tampering or replay (nonce
// counter mismatch) fails authentication. A rekey control message
// (see rekey.go) rotates the receive key and returns
// ErrNoiseRekeyMessage with no plaintext.
func (t *NoiseTransport) Decrypt(ciphertext []byte) ([]byte, error) {
	t.muRecv.Lock()
	defer t.muRecv.Unlock()
	plaintext, err := t.recv.decrypt(nil, ciphertext)
	if err != nil {
		return nil, err
	}
	if isRekeyMarker(plaintext) {
		if err := t.recv.rekey(); err != nil {
			return nil, err
		}
		return nil, ErrNoiseRekeyMessage
	}
	return plaintext, nil
}

// NoiseHandshake drives one side of the XX pattern:
//
//	-> e
//	<- e, ee, s, es
//	-> s, se
//
// Call WriteMessage / ReadMessage alternately (initiator writes
// first). Payloads are the (encrypted, except message 1) handshake
// payloads — for libp2p, EncodeNoiseHandshakePayload bytes. After
// the third message, Transport returns the encrypted transport.
type NoiseHandshake struct {
	initiator bool
	static    *ecdh.PrivateKey
	ephemeral *ecdh.PrivateKey
	remoteEph *ecdh.PublicKey
	remoteSt  *ecdh.PublicKey
	sym       *symmetricState
	stage     int // next message index 0,1,2; 3 = done
	rand      io.Reader
	transport *NoiseTransport

	// VerifyPayload, if set, is called with the peer's static public
	// key and decrypted handshake payload as soon as both are known
	// (responder: after message 3; initiator: after message 2). A
	// non-nil error aborts the handshake. This is where libp2p
	// identity-signature verification belongs.
	VerifyPayload func(remoteStatic, payload []byte) error
}

// NewNoiseInitiator creates the initiator side. static may be nil to
// generate a fresh X25519 static key; rand may be nil for crypto/rand.
func NewNoiseInitiator(static *ecdh.PrivateKey, randSrc io.Reader) (*NoiseHandshake, error) {
	return newNoiseHandshake(true, static, randSrc)
}

// NewNoiseResponder creates the responder side.
func NewNoiseResponder(static *ecdh.PrivateKey, randSrc io.Reader) (*NoiseHandshake, error) {
	return newNoiseHandshake(false, static, randSrc)
}

func newNoiseHandshake(initiator bool, static *ecdh.PrivateKey, randSrc io.Reader) (*NoiseHandshake, error) {
	if randSrc == nil {
		randSrc = rand.Reader
	}
	if static == nil {
		var err error
		static, err = ecdh.X25519().GenerateKey(randSrc)
		if err != nil {
			return nil, err
		}
	}
	h := &NoiseHandshake{initiator: initiator, static: static, sym: newSymmetricState(), rand: randSrc}
	h.sym.mixHash(nil) // empty prologue
	return h, nil
}

// StaticPublicKey returns this side's Noise static public key.
func (h *NoiseHandshake) StaticPublicKey() []byte { return h.static.PublicKey().Bytes() }

// RemoteStatic returns the peer static key once received (nil before).
func (h *NoiseHandshake) RemoteStatic() []byte {
	if h.remoteSt == nil {
		return nil
	}
	return h.remoteSt.Bytes()
}

// Complete reports whether all three messages have been processed.
func (h *NoiseHandshake) Complete() bool { return h.stage >= 3 }

func (h *NoiseHandshake) dh(priv *ecdh.PrivateKey, pub *ecdh.PublicKey) ([]byte, error) {
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: noise X25519 DH: %v", kernel.ErrMalformed, err)
	}
	return secret, nil
}

func (h *NoiseHandshake) genEphemeral() ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(h.rand)
	if err != nil {
		return nil, err
	}
	h.ephemeral = eph
	pub := eph.PublicKey().Bytes()
	h.sym.mixHash(pub)
	return pub, nil
}

func (h *NoiseHandshake) readEphemeral(b []byte) error {
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return fmt.Errorf("%w: noise ephemeral key: %v", kernel.ErrMalformed, err)
	}
	h.remoteEph = pub
	h.sym.mixHash(b)
	return nil
}

func (h *NoiseHandshake) writeStatic() ([]byte, error) {
	return h.sym.encryptAndHash(h.static.PublicKey().Bytes())
}

func (h *NoiseHandshake) readStatic(b []byte) error {
	pt, err := h.sym.decryptAndHash(b)
	if err != nil {
		return err
	}
	pub, err := ecdh.X25519().NewPublicKey(pt)
	if err != nil {
		return fmt.Errorf("%w: noise static key: %v", kernel.ErrMalformed, err)
	}
	h.remoteSt = pub
	return nil
}

func (h *NoiseHandshake) finish() {
	send, recv := h.sym.split()
	if !h.initiator {
		send, recv = recv, send
	}
	h.transport = &NoiseTransport{
		send: send, recv: recv,
		remoteStatic:  h.RemoteStatic(),
		handshakeHash: append([]byte(nil), h.sym.h...),
	}
}

// Transport returns the encrypted transport once Complete, else nil.
func (h *NoiseHandshake) Transport() *NoiseTransport { return h.transport }

// WriteMessage produces the next handshake message from this side,
// carrying payload (may be empty; message 1 payload is plaintext,
// messages 2/3 payloads are encrypted). The returned bytes are the
// message body; frame them with FrameNoiseMessage on a stream.
func (h *NoiseHandshake) WriteMessage(payload []byte) ([]byte, error) {
	switch {
	case h.stage == 0 && h.initiator:
		eph, err := h.genEphemeral()
		if err != nil {
			return nil, err
		}
		ct, err := h.sym.encryptAndHash(payload) // no key yet: plaintext
		if err != nil {
			return nil, err
		}
		h.stage = 1
		return append(eph, ct...), nil
	case h.stage == 1 && !h.initiator:
		eph, err := h.genEphemeral()
		if err != nil {
			return nil, err
		}
		ee, err := h.dh(h.ephemeral, h.remoteEph)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(ee)
		encStatic, err := h.writeStatic()
		if err != nil {
			return nil, err
		}
		es, err := h.dh(h.static, h.remoteEph)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(es)
		ct, err := h.sym.encryptAndHash(payload)
		if err != nil {
			return nil, err
		}
		h.stage = 2
		out := append(eph, encStatic...)
		return append(out, ct...), nil
	case h.stage == 2 && h.initiator:
		encStatic, err := h.writeStatic()
		if err != nil {
			return nil, err
		}
		se, err := h.dh(h.static, h.remoteEph)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(se)
		ct, err := h.sym.encryptAndHash(payload)
		if err != nil {
			return nil, err
		}
		h.stage = 3
		h.finish()
		return append(encStatic, ct...), nil
	default:
		return nil, fmt.Errorf("%w: noise WriteMessage out of turn at stage %d (initiator=%v)", kernel.ErrMalformed, h.stage, h.initiator)
	}
}

// ReadMessage consumes the peer's next handshake message and returns
// its decrypted payload.
func (h *NoiseHandshake) ReadMessage(msg []byte) ([]byte, error) {
	switch {
	case h.stage == 0 && !h.initiator:
		m, err := ParseNoiseXXMessage(1, msg)
		if err != nil {
			return nil, err
		}
		if err := h.readEphemeral(m.Ephemeral); err != nil {
			return nil, err
		}
		pt, err := h.sym.decryptAndHash(m.Payload)
		if err != nil {
			return nil, err
		}
		h.stage = 1
		return pt, nil
	case h.stage == 1 && h.initiator:
		m, err := ParseNoiseXXMessage(2, msg)
		if err != nil {
			return nil, err
		}
		if err := h.readEphemeral(m.Ephemeral); err != nil {
			return nil, err
		}
		ee, err := h.dh(h.ephemeral, h.remoteEph)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(ee)
		if err := h.readStatic(m.EncryptedStatic); err != nil {
			return nil, err
		}
		es, err := h.dh(h.ephemeral, h.remoteSt)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(es)
		pt, err := h.sym.decryptAndHash(m.EncryptedPayload)
		if err != nil {
			return nil, err
		}
		if h.VerifyPayload != nil {
			if err := h.VerifyPayload(h.RemoteStatic(), pt); err != nil {
				return nil, err
			}
		}
		h.stage = 2
		return pt, nil
	case h.stage == 2 && !h.initiator:
		m, err := ParseNoiseXXMessage(3, msg)
		if err != nil {
			return nil, err
		}
		if err := h.readStatic(m.EncryptedStatic); err != nil {
			return nil, err
		}
		se, err := h.dh(h.ephemeral, h.remoteSt)
		if err != nil {
			return nil, err
		}
		h.sym.mixKey(se)
		pt, err := h.sym.decryptAndHash(m.EncryptedPayload)
		if err != nil {
			return nil, err
		}
		if h.VerifyPayload != nil {
			if err := h.VerifyPayload(h.RemoteStatic(), pt); err != nil {
				return nil, err
			}
		}
		h.stage = 3
		h.finish()
		return pt, nil
	default:
		return nil, fmt.Errorf("%w: noise ReadMessage out of turn at stage %d (initiator=%v)", kernel.ErrMalformed, h.stage, h.initiator)
	}
}

// NoiseConn wraps a net.Conn with the Noise transport: every Write
// is chunked into <=64KiB-16 plaintext messages, each framed with
// the libp2p 2-byte length prefix; Read decrypts framed messages.
// It is a stream adapter, not a full net.Conn (no deadlines of its
// own — set them on the underlying conn).
type NoiseConn struct {
	conn      net.Conn
	transport *NoiseTransport
	readBuf   []byte
}

// HandshakeNoiseConn runs the XX handshake over conn (already
// multistream-negotiated to /noise) and returns the encrypted conn.
// payload is this side's handshake payload (messages 2/3); the
// peer's payload is returned via peerPayload.
func HandshakeNoiseConn(conn net.Conn, initiator bool, static *ecdh.PrivateKey, payload []byte, verify func(remoteStatic, payload []byte) error) (nc *NoiseConn, peerPayload []byte, err error) {
	var hs *NoiseHandshake
	if initiator {
		hs, err = NewNoiseInitiator(static, nil)
	} else {
		hs, err = NewNoiseResponder(static, nil)
	}
	if err != nil {
		return nil, nil, err
	}
	hs.VerifyPayload = verify
	write := func(p []byte) error {
		msg, err := hs.WriteMessage(p)
		if err != nil {
			return err
		}
		return WriteNoiseMessage(conn, msg)
	}
	read := func() ([]byte, error) {
		msg, err := ReadNoiseMessage(conn)
		if err != nil {
			return nil, err
		}
		return hs.ReadMessage(msg)
	}
	if initiator {
		if err := write(nil); err != nil {
			return nil, nil, err
		}
		if peerPayload, err = read(); err != nil {
			return nil, nil, err
		}
		if err := write(payload); err != nil {
			return nil, nil, err
		}
	} else {
		if _, err = read(); err != nil {
			return nil, nil, err
		}
		if err := write(payload); err != nil {
			return nil, nil, err
		}
		if peerPayload, err = read(); err != nil {
			return nil, nil, err
		}
	}
	return &NoiseConn{conn: conn, transport: hs.Transport()}, peerPayload, nil
}

// Transport exposes the underlying NoiseTransport.
func (c *NoiseConn) Transport() *NoiseTransport { return c.transport }

// Write encrypts and frames p, chunking at the Noise message limit.
func (c *NoiseConn) Write(p []byte) (int, error) {
	const maxPlain = MaxNoiseMessage - Poly1305TagSize
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxPlain {
			n = maxPlain
		}
		ct, err := c.transport.Encrypt(p[:n])
		if err != nil {
			return total, err
		}
		if err := WriteNoiseMessage(c.conn, ct); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	if total == 0 { // keep empty writes as one empty message
		ct, err := c.transport.Encrypt(nil)
		if err != nil {
			return 0, err
		}
		if err := WriteNoiseMessage(c.conn, ct); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// Read decrypts framed transport messages into p.
func (c *NoiseConn) Read(p []byte) (int, error) {
	for len(c.readBuf) == 0 {
		msg, err := ReadNoiseMessage(c.conn)
		if err != nil {
			return 0, err
		}
		pt, err := c.transport.Decrypt(msg)
		if err == ErrNoiseRekeyMessage {
			continue // peer rekeyed; receive key already rotated
		}
		if err != nil {
			return 0, err
		}
		c.readBuf = pt
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

// Close closes the underlying connection.
func (c *NoiseConn) Close() error { return c.conn.Close() }
