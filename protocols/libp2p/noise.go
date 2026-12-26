package libp2p

// Noise handshake framing subset for the libp2p Noise transport
// (Noise_XX_25519_ChaChaPoly_SHA256).
//
// What is implemented: the libp2p 2-byte big-endian length-prefixed
// framing of handshake messages, the XX pattern message layout
// (-> e ; <- e, ee, s, es ; -> s, se) split into ephemeral /
// encrypted-static / encrypted-payload fields, and the
// NoiseHandshakePayload protobuf (identity key + signature).
//
// The cryptography itself (X25519, in-package ChaCha20-Poly1305, the
// Noise key schedule and transport) lives in noise_crypto.go /
// chacha.go; identity signature verification remains a caller hook.

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// NoiseProtocolName is the libp2p Noise protocol name. It is exactly
// 32 bytes, so the initial handshake hash h is the name itself.
const NoiseProtocolName = "Noise_XX_25519_ChaChaPoly_SHA256"

// NoiseProtocolID is the multistream-select id for the Noise
// security transport.
const NoiseProtocolID = "/noise"

// NoiseXXPattern documents the message pattern this framing follows.
const NoiseXXPattern = "XX: -> e; <- e, ee, s, es; -> s, se"

// NoiseStaticKeySignaturePrefix is the domain-separation string the
// identity key signs over the Noise static public key:
// sign("noise-libp2p-static-key:" || static_pubkey). Verification is
// the caller's job (see package comment).
const NoiseStaticKeySignaturePrefix = "noise-libp2p-static-key:"

// Sizes in the XX pattern with 25519 + ChaChaPoly (16-byte AEAD tag).
const (
	NoiseEphemeralSize       = 32 // X25519 public key
	NoiseEncryptedStaticSize = 48 // 32-byte static key + 16-byte tag
	NoiseAEADTagSize         = 16
	// MaxNoiseMessage is the largest frame the 2-byte prefix can carry.
	MaxNoiseMessage = 0xFFFF
)

// FrameNoiseMessage prefixes payload with its u16be length, as the
// libp2p Noise transport frames every handshake (and, later,
// transport) message.
func FrameNoiseMessage(payload []byte) ([]byte, error) {
	if len(payload) > MaxNoiseMessage {
		return nil, fmt.Errorf("%w: noise message %d bytes exceeds u16 framing", kernel.ErrTooLarge, len(payload))
	}
	out := make([]byte, 2, 2+len(payload))
	binary.BigEndian.PutUint16(out, uint16(len(payload)))
	return append(out, payload...), nil
}

// WriteNoiseMessage writes one length-prefixed Noise message.
func WriteNoiseMessage(w io.Writer, payload []byte) error {
	b, err := FrameNoiseMessage(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadNoiseMessage reads one length-prefixed Noise message. It reads
// byte-exactly (no buffered over-read) so the stream can be handed
// to the next stage.
func ReadNoiseMessage(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// NoiseXXMessage is one XX handshake message split into its wire
// fields. Which fields are present depends on Stage:
//
//	1 (-> e):            Ephemeral, Payload (plaintext, usually empty)
//	2 (<- e, ee, s, es): Ephemeral, EncryptedStatic, EncryptedPayload
//	3 (-> s, se):        EncryptedStatic, EncryptedPayload
//
// EncryptedPayload includes its 16-byte AEAD tag and may be exactly
// 16 bytes (empty plaintext payload).
type NoiseXXMessage struct {
	Stage            int
	Ephemeral        []byte // stages 1-2, 32 bytes
	EncryptedStatic  []byte // stages 2-3, 48 bytes
	EncryptedPayload []byte // stages 2-3, >=16 bytes
	Payload          []byte // stage 1 plaintext payload (may be empty)
}

// Encode serialises the message body (without the length prefix).
func (m *NoiseXXMessage) Encode() ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil noise message", kernel.ErrMalformed)
	}
	var out []byte
	switch m.Stage {
	case 1:
		if len(m.Ephemeral) != NoiseEphemeralSize {
			return nil, fmt.Errorf("%w: stage 1 ephemeral is %d bytes", kernel.ErrMalformed, len(m.Ephemeral))
		}
		out = append(out, m.Ephemeral...)
		out = append(out, m.Payload...)
	case 2:
		if len(m.Ephemeral) != NoiseEphemeralSize {
			return nil, fmt.Errorf("%w: stage 2 ephemeral is %d bytes", kernel.ErrMalformed, len(m.Ephemeral))
		}
		if err := checkEncrypted(m); err != nil {
			return nil, err
		}
		out = append(out, m.Ephemeral...)
		out = append(out, m.EncryptedStatic...)
		out = append(out, m.EncryptedPayload...)
	case 3:
		if err := checkEncrypted(m); err != nil {
			return nil, err
		}
		out = append(out, m.EncryptedStatic...)
		out = append(out, m.EncryptedPayload...)
	default:
		return nil, fmt.Errorf("%w: noise XX stage %d", kernel.ErrMalformed, m.Stage)
	}
	return out, nil
}

func checkEncrypted(m *NoiseXXMessage) error {
	if len(m.EncryptedStatic) != NoiseEncryptedStaticSize {
		return fmt.Errorf("%w: encrypted static is %d bytes, want %d",
			kernel.ErrMalformed, len(m.EncryptedStatic), NoiseEncryptedStaticSize)
	}
	if len(m.EncryptedPayload) < NoiseAEADTagSize {
		return fmt.Errorf("%w: encrypted payload %d bytes, shorter than AEAD tag",
			kernel.ErrMalformed, len(m.EncryptedPayload))
	}
	return nil
}

// ParseNoiseXXMessage splits a handshake message body for the given
// stage (1, 2 or 3).
func ParseNoiseXXMessage(stage int, body []byte) (*NoiseXXMessage, error) {
	m := &NoiseXXMessage{Stage: stage}
	switch stage {
	case 1:
		if len(body) < NoiseEphemeralSize {
			return nil, fmt.Errorf("%w: stage 1 message %d bytes", kernel.ErrMalformed, len(body))
		}
		m.Ephemeral = append([]byte(nil), body[:NoiseEphemeralSize]...)
		if len(body) > NoiseEphemeralSize {
			m.Payload = append([]byte(nil), body[NoiseEphemeralSize:]...)
		}
	case 2:
		min := NoiseEphemeralSize + NoiseEncryptedStaticSize + NoiseAEADTagSize
		if len(body) < min {
			return nil, fmt.Errorf("%w: stage 2 message %d bytes, minimum %d", kernel.ErrMalformed, len(body), min)
		}
		m.Ephemeral = append([]byte(nil), body[:NoiseEphemeralSize]...)
		rest := body[NoiseEphemeralSize:]
		m.EncryptedStatic = append([]byte(nil), rest[:NoiseEncryptedStaticSize]...)
		m.EncryptedPayload = append([]byte(nil), rest[NoiseEncryptedStaticSize:]...)
	case 3:
		min := NoiseEncryptedStaticSize + NoiseAEADTagSize
		if len(body) < min {
			return nil, fmt.Errorf("%w: stage 3 message %d bytes, minimum %d", kernel.ErrMalformed, len(body), min)
		}
		m.EncryptedStatic = append([]byte(nil), body[:NoiseEncryptedStaticSize]...)
		m.EncryptedPayload = append([]byte(nil), body[NoiseEncryptedStaticSize:]...)
	default:
		return nil, fmt.Errorf("%w: noise XX stage %d", kernel.ErrMalformed, stage)
	}
	return m, nil
}

// NoiseHandshakePayload is the protobuf carried (encrypted) as the
// payload of XX stages 2 and 3 in libp2p:
//
//	message NoiseHandshakePayload {
//	  bytes identity_key = 1; // marshalled libp2p public key
//	  bytes identity_sig = 2; // sign(prefix || static pubkey)
//	  bytes extensions   = 3; // optional, opaque here
//	}
type NoiseHandshakePayload struct {
	IdentityKey []byte
	IdentitySig []byte
	Extensions  []byte
}

// EncodeNoiseHandshakePayload marshals the payload protobuf manually
// (length-delimited fields, no protobuf dependency).
func EncodeNoiseHandshakePayload(p *NoiseHandshakePayload) []byte {
	var out []byte
	out = appendProtoBytes(out, 1, p.IdentityKey)
	out = appendProtoBytes(out, 2, p.IdentitySig)
	if len(p.Extensions) > 0 {
		out = appendProtoBytes(out, 3, p.Extensions)
	}
	return out
}

// DecodeNoiseHandshakePayload parses the payload protobuf. Unknown
// fields are skipped.
func DecodeNoiseHandshakePayload(b []byte) (*NoiseHandshakePayload, error) {
	p := &NoiseHandshakePayload{}
	err := scanProtoFields(b, func(field int, wireType int, varint uint64, data []byte) error {
		switch field {
		case 1:
			p.IdentityKey = append([]byte(nil), data...)
		case 2:
			p.IdentitySig = append([]byte(nil), data...)
		case 3:
			p.Extensions = append([]byte(nil), data...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(p.IdentityKey) == 0 || len(p.IdentitySig) == 0 {
		return nil, fmt.Errorf("%w: noise payload missing identity key/signature", kernel.ErrMalformed)
	}
	return p, nil
}
