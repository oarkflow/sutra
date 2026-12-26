package opcua

// SecurityPolicy Basic256Sha256 subset (OPC UA Part 6):
//
//   - Asymmetric (OPN chunks): RSA PKCS#1 v1.5 signatures with
//     SHA-256, RSA-OAEP encryption with SHA-1/MGF1-SHA1 (that is
//     what Basic256Sha256 specifies), spec padding, encrypted in
//     RSA blocks.
//   - Symmetric (MSG/CLO chunks): HMAC-SHA-256 signatures and
//     AES-256-CBC encryption, spec padding; keys derived with
//     P-SHA256 (TLS PRF) from the secure-channel nonces:
//     signing key 32, encryption key 32, IV 16 per direction.
//   - Username password encryption with the server certificate
//     (RSA-OAEP over length||password||serverNonce).
//
// What IS interoperable: the algorithms, padding, chunk layout and
// key derivation above follow Part 6, so chunks produced here are
// wire-shaped Basic256Sha256 chunks a conforming stack can verify/
// decrypt given the same keys/certs, and vice versa for single
// final chunks.
//
// What is NOT: no multi-chunk reassembly, no sequence-number
// replay policy, and no other security policies. The server-side
// Basic256Sha256 channel using this crypto is in
// securechannel.go; X.509 trust-list validation in trustlist.go.

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// SecurityPolicyBasic256Sha256 is the Basic256Sha256 policy URI.
const SecurityPolicyBasic256Sha256 = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

// Algorithm URIs for Basic256Sha256.
const (
	AlgRSASHA256     = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgRSAOAEP       = "http://www.w3.org/2001/04/xmlenc#rsa-oaep"
	AlgHMACSHA256    = "http://www.w3.org/2000/09/xmldsig#hmac-sha256"
	AlgAES256CBC     = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	AlgPSHA256       = "http://docs.oasis-open.org/ws-sx/ws-secureconversation/200512/dk/p_sha256"
	Basic256NonceLen = 32
)

// PSHA256 is the P-SHA256 pseudo-random function (TLS 1.2 PRF with
// SHA-256): A(1)=HMAC(secret, seed), output HMAC(secret, A(i)||seed)
// concatenated.
func PSHA256(secret, seed []byte, length int) []byte {
	var out []byte
	a := hmacSHA256(secret, seed)
	for len(out) < length {
		out = append(out, hmacSHA256(secret, append(append([]byte(nil), a...), seed...))...)
		a = hmacSHA256(secret, a)
	}
	return out[:length]
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// SymmetricKeys are the derived Basic256Sha256 channel keys for one
// direction.
type SymmetricKeys struct {
	SigningKey    []byte // 32, HMAC-SHA-256
	EncryptionKey []byte // 32, AES-256
	IV            []byte // 16
}

// DeriveBasic256Sha256Keys derives one direction's keys:
// P-SHA256(secret=nonce, seed=otherNonce, 80) split 32/32/16.
// Client keys use the client nonce as secret and server nonce as
// seed; server keys the reverse (Part 6 §6.7.6).
func DeriveBasic256Sha256Keys(secretNonce, seedNonce []byte) (SymmetricKeys, error) {
	if len(secretNonce) == 0 || len(seedNonce) == 0 {
		return SymmetricKeys{}, fmt.Errorf("%w: Basic256Sha256 nonces must be non-empty (spec: %d bytes)", kernel.ErrMalformed, Basic256NonceLen)
	}
	derived := PSHA256(secretNonce, seedNonce, 80)
	return SymmetricKeys{
		SigningKey:    derived[:32],
		EncryptionKey: derived[32:64],
		IV:            derived[64:80],
	}, nil
}

// paddingFor computes OPC UA padding: padLen bytes each holding
// (padLen-1), so that totalLen+padLen is a multiple of blockSize.
// When extraByte is set (asymmetric with >2048-bit keys) one extra
// padding-size byte follows, holding the high byte of (padLen-1);
// the caller accounts it in totalLen.
func paddingBytes(totalLen, blockSize int, extraByte bool) []byte {
	padLen := (blockSize - totalLen%blockSize) % blockSize
	if padLen == 0 {
		padLen = blockSize
	}
	// Ensure at least the padding-size byte itself is present.
	out := make([]byte, padLen)
	for i := range out {
		out[i] = byte(padLen - 1)
	}
	if extraByte {
		out = append(out, byte((padLen-1)>>8))
	}
	return out
}

func stripPadding(b []byte, extraByte bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty padded plaintext", kernel.ErrMalformed)
	}
	padLen := int(b[len(b)-1]) + 1
	extra := 0
	if extraByte {
		if len(b) < 2 {
			return nil, fmt.Errorf("%w: padded plaintext too short", kernel.ErrMalformed)
		}
		padLen += int(b[len(b)-1]) << 8
		extra = 1
		// Recompute: second-to-last byte holds low bits. Actually
		// spec: padding bytes hold low byte of (padLen-1) and the
		// extra byte holds the high byte.
		padLen = int(b[len(b)-2]) + 1 + int(b[len(b)-1])<<8
	}
	if padLen+extra > len(b) {
		return nil, fmt.Errorf("%w: padding length %d exceeds plaintext %d", kernel.ErrMalformed, padLen, len(b))
	}
	return b[:len(b)-padLen-extra], nil
}

// --- symmetric MSG/CLO chunks -----------------------------------------

// ProtectSymmetricChunk builds a signed (mode Sign) or
// signed+encrypted (SignAndEncrypt) MSG chunk:
//
//	chunkHeader || tokenID || [sequenceHeader || body || padding ||
//	HMAC-SHA256 signature]   (bracketed part encrypted if requested)
//
// The signature covers everything before it (including the chunk
// header with its final size).
func ProtectSymmetricChunk(tokenID uint32, seq SequenceHeader, body []byte, keys SymmetricKeys, mode int32) ([]byte, error) {
	return protectSymmetric(MsgMessage, tokenID, seq, body, keys, mode)
}

func protectSymmetric(msgType string, tokenID uint32, seq SequenceHeader, body []byte, keys SymmetricKeys, mode int32) ([]byte, error) {
	if mode != SecurityModeSign && mode != SecurityModeSignAndEncrypt {
		return nil, fmt.Errorf("%w: symmetric protection mode %d", kernel.ErrMalformed, mode)
	}
	if len(keys.SigningKey) != 32 {
		return nil, fmt.Errorf("%w: signing key %d bytes, want 32", kernel.ErrMalformed, len(keys.SigningKey))
	}
	var plain writer
	plain.u32(seq.SequenceNumber)
	plain.u32(seq.RequestID)
	plain.b = append(plain.b, body...)
	// Header (8) + tokenID (4) precede the plaintext; padding makes
	// plaintext+padding+signature a multiple of the AES block when
	// encrypting. For Sign-only there is no padding.
	var padding []byte
	if mode == SecurityModeSignAndEncrypt {
		if len(keys.EncryptionKey) != 32 || len(keys.IV) != aes.BlockSize {
			return nil, fmt.Errorf("%w: encryption key/IV sizes %d/%d", kernel.ErrMalformed, len(keys.EncryptionKey), len(keys.IV))
		}
		padding = paddingBytes(len(plain.b)+32, aes.BlockSize, false)
	}
	totalSize := 8 + 4 + len(plain.b) + len(padding) + 32
	header := make([]byte, 8)
	copy(header, msgType)
	header[3] = FinalFinal
	binary.LittleEndian.PutUint32(header[4:8], uint32(totalSize))
	var tokenBytes [4]byte
	binary.LittleEndian.PutUint32(tokenBytes[:], tokenID)

	signed := make([]byte, 0, totalSize)
	signed = append(signed, header...)
	signed = append(signed, tokenBytes[:]...)
	signed = append(signed, plain.b...)
	signed = append(signed, padding...)
	signature := hmacSHA256(keys.SigningKey, signed)
	plainAndSig := append(append(append([]byte(nil), plain.b...), padding...), signature...)

	out := append(append([]byte(nil), header...), tokenBytes[:]...)
	if mode == SecurityModeSignAndEncrypt {
		block, err := aes.NewCipher(keys.EncryptionKey)
		if err != nil {
			return nil, err
		}
		enc := make([]byte, len(plainAndSig))
		cipher.NewCBCEncrypter(block, keys.IV).CryptBlocks(enc, plainAndSig)
		out = append(out, enc...)
	} else {
		out = append(out, plainAndSig...)
	}
	return out, nil
}

// UnprotectSymmetricChunk verifies (and decrypts) a chunk built by
// ProtectSymmetricChunk or a conforming peer, returning token id,
// sequence header and service body.
func UnprotectSymmetricChunk(raw []byte, keys SymmetricKeys, mode int32) (tokenID uint32, seq SequenceHeader, body []byte, err error) {
	chunk, err := DecodeChunk(raw)
	if err != nil {
		return 0, seq, nil, err
	}
	if chunk.Type != MsgMessage && chunk.Type != MsgCloseSecure {
		return 0, seq, nil, fmt.Errorf("%w: expected MSG/CLO chunk, got %q", kernel.ErrMalformed, chunk.Type)
	}
	if len(chunk.Body) < 4+8+32 {
		return 0, seq, nil, fmt.Errorf("%w: protected chunk too short", kernel.ErrMalformed)
	}
	tokenID = binary.LittleEndian.Uint32(chunk.Body[:4])
	rest := chunk.Body[4:]
	var plainAndSig []byte
	if mode == SecurityModeSignAndEncrypt {
		if len(rest)%aes.BlockSize != 0 {
			return 0, seq, nil, fmt.Errorf("%w: encrypted chunk body %d not block multiple", kernel.ErrMalformed, len(rest))
		}
		block, err := aes.NewCipher(keys.EncryptionKey)
		if err != nil {
			return 0, seq, nil, err
		}
		plainAndSig = make([]byte, len(rest))
		cipher.NewCBCDecrypter(block, keys.IV).CryptBlocks(plainAndSig, rest)
	} else if mode == SecurityModeSign {
		plainAndSig = rest
	} else {
		return 0, seq, nil, fmt.Errorf("%w: symmetric protection mode %d", kernel.ErrMalformed, mode)
	}
	if len(plainAndSig) < 8+32 {
		return 0, seq, nil, fmt.Errorf("%w: protected plaintext too short", kernel.ErrMalformed)
	}
	signature := plainAndSig[len(plainAndSig)-32:]
	signedPart := plainAndSig[:len(plainAndSig)-32]
	// Reconstruct the signed bytes: header || tokenID || plaintext+padding.
	signed := make([]byte, 0, 8+4+len(signedPart))
	signed = append(signed, raw[:8]...)
	signed = append(signed, chunk.Body[:4]...)
	signed = append(signed, signedPart...)
	want := hmacSHA256(keys.SigningKey, signed)
	if subtle.ConstantTimeCompare(signature, want) != 1 {
		return 0, seq, nil, fmt.Errorf("%w: Basic256Sha256 chunk signature verification failed", kernel.ErrMalformed)
	}
	plain := signedPart
	if mode == SecurityModeSignAndEncrypt {
		plain, err = stripPadding(signedPart, false)
		if err != nil {
			return 0, seq, nil, err
		}
	}
	if len(plain) < 8 {
		return 0, seq, nil, fmt.Errorf("%w: protected plaintext missing sequence header", kernel.ErrMalformed)
	}
	seq = SequenceHeader{
		SequenceNumber: binary.LittleEndian.Uint32(plain[0:4]),
		RequestID:      binary.LittleEndian.Uint32(plain[4:8]),
	}
	return tokenID, seq, append([]byte(nil), plain[8:]...), nil
}

// --- asymmetric OPN chunks --------------------------------------------

// ProtectAsymmetricChunk builds a Basic256Sha256 OPN chunk:
//
//	chunkHeader || asymmetricSecurityHeader ||
//	[sequenceHeader || body || padding || RSA-SHA256 signature]
//	(bracketed part RSA-OAEP-SHA1 encrypted in blocks when
//	mode is SignAndEncrypt; plaintext when Sign)
//
// senderCert / receiverThumbprint are carried verbatim (no X.509
// validation in this subset).
func ProtectAsymmetricChunk(header AsymmetricSecurityHeader, seq SequenceHeader, body []byte,
	senderKey *rsa.PrivateKey, receiverPub *rsa.PublicKey, mode int32, randSrc io.Reader) ([]byte, error) {
	if senderKey == nil {
		return nil, fmt.Errorf("%w: nil sender RSA key", kernel.ErrMalformed)
	}
	if mode != SecurityModeSign && mode != SecurityModeSignAndEncrypt {
		return nil, fmt.Errorf("%w: asymmetric protection mode %d", kernel.ErrMalformed, mode)
	}
	if randSrc == nil {
		randSrc = rand.Reader
	}
	var asym writer
	policy := header.SecurityPolicyURI
	if policy == "" {
		policy = SecurityPolicyBasic256Sha256
	}
	asym.str(policy)
	asym.bytes(header.SenderCertificate)
	asym.bytes(header.ReceiverCertificateThumbprint)

	var plain writer
	plain.u32(seq.SequenceNumber)
	plain.u32(seq.RequestID)
	plain.b = append(plain.b, body...)

	sigLen := senderKey.PublicKey.Size()
	var padding []byte
	extraByte := false
	if mode == SecurityModeSignAndEncrypt {
		if receiverPub == nil {
			return nil, fmt.Errorf("%w: nil receiver RSA key", kernel.ErrMalformed)
		}
		// OAEP-SHA1 plaintext block capacity.
		blockPlain := receiverPub.Size() - 2*sha1.Size - 2
		if blockPlain <= 0 {
			return nil, fmt.Errorf("%w: receiver RSA key too small for OAEP-SHA1", kernel.ErrMalformed)
		}
		extraByte = receiverPub.Size() > 256
		extra := 0
		if extraByte {
			extra = 1
		}
		// Padding so plaintext+padding(+extra)+signature fills
		// whole RSA plaintext blocks.
		total := len(plain.b) + sigLen + extra
		padLen := (blockPlain - total%blockPlain) % blockPlain
		if padLen == 0 {
			padLen = blockPlain
		}
		padding = make([]byte, padLen)
		for i := range padding {
			padding[i] = byte(padLen - 1)
		}
		if extraByte {
			padding = append(padding, byte((padLen-1)>>8))
		}
	}
	plainAndPadding := append(append([]byte(nil), plain.b...), padding...)

	// Chunk size depends on encryption expansion.
	encLen := len(plainAndPadding) + sigLen
	if mode == SecurityModeSignAndEncrypt {
		blockPlain := receiverPub.Size() - 2*sha1.Size - 2
		encLen = (len(plainAndPadding) + sigLen) / blockPlain * receiverPub.Size()
	}
	totalSize := 8 + len(asym.b) + encLen
	chunkHeader := make([]byte, 8)
	copy(chunkHeader, MsgOpenSecure)
	chunkHeader[3] = FinalFinal
	binary.LittleEndian.PutUint32(chunkHeader[4:8], uint32(totalSize))

	signed := make([]byte, 0, 8+len(asym.b)+len(plainAndPadding))
	signed = append(signed, chunkHeader...)
	signed = append(signed, asym.b...)
	signed = append(signed, plainAndPadding...)
	digest := sha256.Sum256(signed)
	signature, err := rsa.SignPKCS1v15(randSrc, senderKey, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	plainAndSig := append(plainAndPadding, signature...)

	out := append(append([]byte(nil), chunkHeader...), asym.b...)
	if mode == SecurityModeSign {
		return append(out, plainAndSig...), nil
	}
	blockPlain := receiverPub.Size() - 2*sha1.Size - 2
	for off := 0; off < len(plainAndSig); off += blockPlain {
		block, err := rsa.EncryptOAEP(sha1.New(), randSrc, receiverPub, plainAndSig[off:off+blockPlain], nil)
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
	}
	return out, nil
}

// UnprotectAsymmetricChunk decrypts (SignAndEncrypt) and verifies
// the RSA-SHA256 signature of a Basic256Sha256 OPN chunk, returning
// the asymmetric header, sequence header and service body.
func UnprotectAsymmetricChunk(raw []byte, receiverKey *rsa.PrivateKey, senderPub *rsa.PublicKey, mode int32) (AsymmetricSecurityHeader, SequenceHeader, []byte, error) {
	var header AsymmetricSecurityHeader
	var seq SequenceHeader
	chunk, err := DecodeChunk(raw)
	if err != nil {
		return header, seq, nil, err
	}
	if chunk.Type != MsgOpenSecure {
		return header, seq, nil, fmt.Errorf("%w: expected OPN chunk, got %q", kernel.ErrMalformed, chunk.Type)
	}
	r := &reader{b: chunk.Body}
	header.SecurityPolicyURI = r.str()
	header.SenderCertificate = r.bytes()
	header.ReceiverCertificateThumbprint = r.bytes()
	if r.err != nil {
		return header, seq, nil, r.err
	}
	if header.SecurityPolicyURI != SecurityPolicyBasic256Sha256 {
		return header, seq, nil, fmt.Errorf("%w: security policy %q is not Basic256Sha256", kernel.ErrMalformed, header.SecurityPolicyURI)
	}
	rest := chunk.Body[r.off:]
	var plainAndSig []byte
	extraByte := false
	if mode == SecurityModeSignAndEncrypt {
		if receiverKey == nil {
			return header, seq, nil, fmt.Errorf("%w: nil receiver RSA key", kernel.ErrMalformed)
		}
		keySize := receiverKey.PublicKey.Size()
		if len(rest) == 0 || len(rest)%keySize != 0 {
			return header, seq, nil, fmt.Errorf("%w: encrypted OPN body %d not a multiple of RSA block %d", kernel.ErrMalformed, len(rest), keySize)
		}
		extraByte = keySize > 256
		for off := 0; off < len(rest); off += keySize {
			block, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, receiverKey, rest[off:off+keySize], nil)
			if err != nil {
				return header, seq, nil, fmt.Errorf("opcua: RSA-OAEP decrypt OPN block: %w", err)
			}
			plainAndSig = append(plainAndSig, block...)
		}
	} else if mode == SecurityModeSign {
		plainAndSig = rest
	} else {
		return header, seq, nil, fmt.Errorf("%w: asymmetric protection mode %d", kernel.ErrMalformed, mode)
	}
	if senderPub == nil {
		return header, seq, nil, fmt.Errorf("%w: nil sender RSA key", kernel.ErrMalformed)
	}
	sigLen := senderPub.Size()
	if len(plainAndSig) < 8+sigLen {
		return header, seq, nil, fmt.Errorf("%w: OPN plaintext too short", kernel.ErrMalformed)
	}
	signature := plainAndSig[len(plainAndSig)-sigLen:]
	signedPart := plainAndSig[:len(plainAndSig)-sigLen]
	signed := make([]byte, 0, 8+r.off+len(signedPart))
	signed = append(signed, raw[:8]...)
	signed = append(signed, chunk.Body[:r.off]...)
	signed = append(signed, signedPart...)
	digest := sha256.Sum256(signed)
	if err := rsa.VerifyPKCS1v15(senderPub, crypto.SHA256, digest[:], signature); err != nil {
		return header, seq, nil, fmt.Errorf("opcua: Basic256Sha256 OPN signature verification failed: %w", err)
	}
	plain := signedPart
	if mode == SecurityModeSignAndEncrypt {
		plain, err = stripPadding(signedPart, extraByte)
		if err != nil {
			return header, seq, nil, err
		}
	}
	if len(plain) < 8 {
		return header, seq, nil, fmt.Errorf("%w: OPN plaintext missing sequence header", kernel.ErrMalformed)
	}
	seq = SequenceHeader{
		SequenceNumber: binary.LittleEndian.Uint32(plain[0:4]),
		RequestID:      binary.LittleEndian.Uint32(plain[4:8]),
	}
	return header, seq, append([]byte(nil), plain[8:]...), nil
}

// --- username password encryption --------------------------------------

// EncryptUserPassword encrypts a username-token password for
// Basic256Sha256: RSA-OAEP-SHA1 over
// u32le(len(password)+len(serverNonce)) || password || serverNonce
// with the server's public key.
func EncryptUserPassword(password, serverNonce []byte, serverPub *rsa.PublicKey, randSrc io.Reader) ([]byte, error) {
	if serverPub == nil {
		return nil, fmt.Errorf("%w: nil server RSA key", kernel.ErrMalformed)
	}
	if randSrc == nil {
		randSrc = rand.Reader
	}
	var plain writer
	plain.u32(uint32(len(password) + len(serverNonce)))
	plain.b = append(plain.b, password...)
	plain.b = append(plain.b, serverNonce...)
	return rsa.EncryptOAEP(sha1.New(), randSrc, serverPub, plain.b, nil)
}

// DecryptUserPassword reverses EncryptUserPassword, verifying the
// embedded server nonce.
func DecryptUserPassword(encrypted, serverNonce []byte, serverKey *rsa.PrivateKey) ([]byte, error) {
	if serverKey == nil {
		return nil, fmt.Errorf("%w: nil server RSA key", kernel.ErrMalformed)
	}
	plain, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, serverKey, encrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("opcua: decrypt user password: %w", err)
	}
	if len(plain) < 4 {
		return nil, fmt.Errorf("%w: decrypted password too short", kernel.ErrMalformed)
	}
	n := int(binary.LittleEndian.Uint32(plain[:4]))
	if n < 0 || 4+n != len(plain) || n < len(serverNonce) {
		return nil, fmt.Errorf("%w: decrypted password length %d inconsistent", kernel.ErrMalformed, n)
	}
	payload := plain[4:]
	nonce := payload[len(payload)-len(serverNonce):]
	if subtle.ConstantTimeCompare(nonce, serverNonce) != 1 {
		return nil, fmt.Errorf("%w: user password server nonce mismatch", kernel.ErrMalformed)
	}
	return append([]byte(nil), payload[:len(payload)-len(serverNonce)]...), nil
}
