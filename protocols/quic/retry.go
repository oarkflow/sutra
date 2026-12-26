package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Retry packets and address-validation tokens (RFC 9000 §8.1, §17.2.5;
// RFC 9001 §5.8), plus the anti-amplification limit (§8.1).
//
// Tokens are stateless: an AES-256-GCM sealed record (key held by the
// server; generated per Server if Options.RetryKey is not supplied)
// binding the client address, an expiry, and for Retry tokens the
// original DCID and the Retry SCID. NEW_TOKEN tokens use the same
// format with a different type byte and no connection IDs, and are
// accepted in a later Initial to skip Retry. Token contents are
// opaque to the client.
//
// Honest limits: address binding uses the IP for UDP (port may change
// behind NAT, as RFC 9000 §8.1.3 discusses) and the full address
// string for other PacketConns (the in-memory Pipe). There is no
// token replay cache: a Retry token is single-connection by
// construction (bound to ODCID+Retry SCID), a NEW_TOKEN token can be
// replayed until expiry from the same address.

const (
	tokenTypeRetry    = 0x01
	tokenTypeNewToken = 0x02

	retryTokenLifetime    = 10 * time.Second
	newTokenLifetime      = 24 * time.Hour
	retryIntegrityKeyHex  = "be0c690b9f66570a1d766b54e368c84e" // RFC 9001 §5.8
	retryIntegrityNonceHx = "461599d35d632bf2239825bb"         // RFC 9001 §5.8
)

type validationToken struct {
	typ       byte
	expiry    time.Time
	addr      string
	origDCID  []byte // retry only
	retrySCID []byte // retry only
}

// tokenAddrKey is the address identity a token binds to.
func tokenAddrKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return "udp:" + ua.IP.String()
	}
	return addr.Network() + ":" + addr.String()
}

func tokenAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("quic: retry key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealToken(key []byte, tok *validationToken) ([]byte, error) {
	aead, err := tokenAEAD(key)
	if err != nil {
		return nil, err
	}
	var plain []byte
	plain = append(plain, tok.typ)
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(tok.expiry.Unix()))
	plain = append(plain, exp[:]...)
	plain = append(plain, byte(len(tok.addr)))
	plain = append(plain, tok.addr...)
	plain = append(plain, byte(len(tok.origDCID)))
	plain = append(plain, tok.origDCID...)
	plain = append(plain, byte(len(tok.retrySCID)))
	plain = append(plain, tok.retrySCID...)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func openToken(key, sealed []byte) (*validationToken, error) {
	aead, err := tokenAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead()+10 {
		return nil, errors.New("quic: token too short")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("quic: token authentication failed: %w", err)
	}
	tok := &validationToken{typ: plain[0]}
	tok.expiry = time.Unix(int64(binary.BigEndian.Uint64(plain[1:9])), 0)
	rest := plain[9:]
	next := func() ([]byte, error) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, errors.New("quic: truncated token")
		}
		v := append([]byte(nil), rest[1:1+rest[0]]...)
		rest = rest[1+rest[0]:]
		return v, nil
	}
	addr, err := next()
	if err != nil {
		return nil, err
	}
	tok.addr = string(addr)
	if tok.origDCID, err = next(); err != nil {
		return nil, err
	}
	if tok.retrySCID, err = next(); err != nil {
		return nil, err
	}
	return tok, nil
}

// validateToken checks type, expiry, and address binding.
func validateToken(key, sealed []byte, wantType byte, addr net.Addr, now time.Time) (*validationToken, error) {
	tok, err := openToken(key, sealed)
	if err != nil {
		return nil, err
	}
	if tok.typ != wantType {
		return nil, errors.New("quic: token type mismatch")
	}
	if now.After(tok.expiry) {
		return nil, errors.New("quic: token expired")
	}
	if tok.addr != tokenAddrKey(addr) {
		return nil, errors.New("quic: token address mismatch")
	}
	return tok, nil
}

// retryIntegrityTag computes the RFC 9001 §5.8 Retry integrity tag
// over the pseudo-packet: ODCID length, ODCID, Retry packet without
// the tag.
func retryIntegrityTag(origDCID, retryPacketWithoutTag []byte) []byte {
	key := mustHexBytes(retryIntegrityKeyHex)
	nonce := mustHexBytes(retryIntegrityNonceHx)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	pseudo := append([]byte{byte(len(origDCID))}, origDCID...)
	pseudo = append(pseudo, retryPacketWithoutTag...)
	// Seal of empty plaintext is just the tag.
	return aead.Seal(nil, nonce, nil, pseudo)
}

func mustHexBytes(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		var v int
		_, _ = fmt.Sscanf(s[2*i:2*i+2], "%02x", &v)
		b[i] = byte(v)
	}
	return b
}

// buildRetryPacket builds a Retry packet: DCID is the client's SCID,
// SCID is the server-chosen retry connection ID.
func buildRetryPacket(clientSCID, retrySCID, token, origDCID []byte) []byte {
	var pkt []byte
	pkt = append(pkt, 0xf0) // long header, fixed bit, type=Retry, unused=0
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], quicVersion1)
	pkt = append(pkt, v[:]...)
	pkt = append(pkt, byte(len(clientSCID)))
	pkt = append(pkt, clientSCID...)
	pkt = append(pkt, byte(len(retrySCID)))
	pkt = append(pkt, retrySCID...)
	pkt = append(pkt, token...)
	return append(pkt, retryIntegrityTag(origDCID, pkt)...)
}

// parseRetryPacket parses and integrity-checks a Retry packet against
// the original DCID the client chose. Returns retry SCID and token.
func parseRetryPacket(data, origDCID []byte) (retrySCID, token []byte, err error) {
	h, err := parseHeader(data, connIDLen)
	if err != nil {
		return nil, nil, err
	}
	if !h.long || h.typ != pktRetry || (h.version != quicVersion1 && h.version != Version2) {
		return nil, nil, errors.New("quic: not a Retry packet")
	}
	if len(data) < h.pnOffset+16 {
		return nil, nil, errors.New("quic: truncated Retry packet")
	}
	body, tag := data[:len(data)-16], data[len(data)-16:]
	want := retryIntegrityTag(origDCID, body)
	if subtle.ConstantTimeCompare(tag, want) != 1 {
		return nil, nil, errors.New("quic: Retry integrity tag mismatch")
	}
	return append([]byte(nil), h.scid...), append([]byte(nil), body[h.pnOffset:]...), nil
}

// antiAmplification tracks the RFC 9000 §8.1 limit: before the peer
// address is validated, an endpoint must not send more than three
// times the bytes it has received from that address.
type antiAmplification struct {
	validated bool
	received  int64
	sent      int64
}

func (a *antiAmplification) onReceived(n int) { a.received += int64(n) }

// canSend reports whether sending n more bytes stays within the limit
// (always true once validated). At least one packet may be sent when
// nothing has been sent yet and something was received, which the 3x
// rule already permits for any real Initial (>=1200 bytes).
func (a *antiAmplification) canSend(n int) bool {
	if a.validated {
		return true
	}
	return a.sent+int64(n) <= 3*a.received
}

func (a *antiAmplification) onSent(n int) { a.sent += int64(n) }
