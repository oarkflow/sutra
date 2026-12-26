package libp2p

// Noise transport rekey subset (Noise Protocol Framework §4.2
// REKEY): a cipher state's key rotates to the first 32 bytes of
// ENCRYPT(k, n=2^64-1, empty AD, 32 zero bytes) and its nonce
// counter resets to 0, bounding the number of messages under one
// key.
//
// libp2p's Noise transport does not negotiate rekey on the wire,
// so the in-band signalling here is this package's documented
// subset: RekeySend emits a control plaintext (NoiseRekeyMarker)
// encrypted under the old send key, then rotates it; the peer's
// Decrypt recognises the marker, rotates its receive key, and
// returns ErrNoiseRekeyMessage instead of plaintext. NoiseConn
// hides this from stream readers. Rekey() rotates both
// directions at once for out-of-band synchronised rekey (both
// sides must call it at the same point in the message stream).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// NoiseRekeyMarker is the control plaintext signalling an in-band
// rekey. Application plaintext equal to the marker cannot be sent
// through Decrypt without being treated as a rekey.
var NoiseRekeyMarker = []byte("\x00sutra-noise-rekey\x00")

// ErrNoiseRekeyMessage is returned by NoiseTransport.Decrypt when
// the message was a rekey control message; the receive key has
// already rotated and the caller should read the next message.
var ErrNoiseRekeyMessage = errors.New("libp2p: noise rekey control message")

// rekey rotates a cipher state per Noise §4.2.
func (c *cipherState) rekey() error {
	if c.key == nil {
		return fmt.Errorf("%w: rekey without a key", kernel.ErrMalformed)
	}
	nonce := make([]byte, ChaChaNonceSize)
	binary.LittleEndian.PutUint64(nonce[4:], ^uint64(0))
	ct, err := ChaCha20Poly1305Seal(c.key, nonce, make([]byte, 32), nil)
	if err != nil {
		return err
	}
	c.key = append([]byte(nil), ct[:32]...)
	c.n = 0
	return nil
}

// MessagesSinceRekey reports send/receive nonce counters (messages
// encrypted/decrypted under the current keys).
func (t *NoiseTransport) MessagesSinceRekey() (sent, received uint64) {
	t.muSend.Lock()
	sent = t.send.n
	t.muSend.Unlock()
	t.muRecv.Lock()
	received = t.recv.n
	t.muRecv.Unlock()
	return sent, received
}

// ShouldRekey reports whether either direction has reached the
// given message threshold under its current key.
func (t *NoiseTransport) ShouldRekey(threshold uint64) bool {
	sent, received := t.MessagesSinceRekey()
	return sent >= threshold || received >= threshold
}

// Rekey rotates both direction keys immediately. Both peers must
// rekey at the same stream point or decryption will fail; prefer
// RekeySend for in-band signalling.
func (t *NoiseTransport) Rekey() error {
	t.muSend.Lock()
	defer t.muSend.Unlock()
	t.muRecv.Lock()
	defer t.muRecv.Unlock()
	if err := t.send.rekey(); err != nil {
		return err
	}
	return t.recv.rekey()
}

// RekeySend encrypts a rekey control message under the current
// send key, then rotates the send key. Send the returned bytes as
// one transport message; subsequent Encrypt calls use the new key.
func (t *NoiseTransport) RekeySend() ([]byte, error) {
	t.muSend.Lock()
	defer t.muSend.Unlock()
	ct, err := t.send.encrypt(nil, NoiseRekeyMarker)
	if err != nil {
		return nil, err
	}
	if err := t.send.rekey(); err != nil {
		return nil, err
	}
	return ct, nil
}

// RekeyReceive decrypts an expected rekey control message and
// rotates the receive key. (Decrypt also handles this, returning
// ErrNoiseRekeyMessage.)
func (t *NoiseTransport) RekeyReceive(ciphertext []byte) error {
	_, err := t.Decrypt(ciphertext)
	if errors.Is(err, ErrNoiseRekeyMessage) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("%w: expected noise rekey control message", kernel.ErrMalformed)
	}
	return err
}

func isRekeyMarker(plaintext []byte) bool {
	return bytes.Equal(plaintext, NoiseRekeyMarker)
}

// Rekey performs an in-band send-direction rekey on the conn: the
// peer's Read transparently rotates its receive key. Not safe to
// call concurrently with Write.
func (c *NoiseConn) Rekey() error {
	ct, err := c.transport.RekeySend()
	if err != nil {
		return err
	}
	return WriteNoiseMessage(c.conn, ct)
}
