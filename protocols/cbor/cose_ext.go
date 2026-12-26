package cbor

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
)

// COSE_Encrypt0 (AES-GCM, direct key) and COSE_Sign1 ES256
// (ECDSA P-256 + SHA-256), plus COSE_Key EC2, complementing the
// EdDSA subset in cose.go.
//
// Encrypt0 (RFC 9052 §5.2, tag 16):
//
//	16([protected: bstr, unprotected: map, ciphertext: bstr])
//
// alg (label 1, in protected) is 1/2/3 = A128GCM/A192GCM/A256GCM
// and must match the direct key length; the IV (label 5) is in the
// unprotected header (12 bytes, random unless supplied). The
// additional authenticated data is the Enc_structure
// ["Encrypt0", protected, external_aad] deterministically encoded.
// There are no recipients: the caller supplies the content key
// directly. Partial IV (label 6), crit headers, and detached
// ciphertext (nil) are rejected on decrypt (detached encryption is
// supported on encrypt via Encrypt0Options.Detached).
//
// Sign1 ES256: alg -7 in protected, signature is the raw
// r||s concatenation (64 bytes) over SHA-256 of the Sig_structure,
// as in cose.go. COSE_Key EC2: kty 2, crv 1 (P-256), x label -2,
// y label -3, d label -4 (the Y field on COSEKey).

// Additional COSE constants (RFC 9053).
const (
	COSEAlgES256     = -7
	COSEAlgA128GCM   = 1
	COSEAlgA192GCM   = 2
	COSEAlgA256GCM   = 3
	COSEKeyTypeEC2   = 2
	COSECurveP256    = 1
	COSEHeaderIV     = 5
	COSEHeaderPartIV = 6
	COSEKeyY         = -3 // EC2 y coordinate

	coseTagEncrypt0 = 16
)

func coseAlgForKeyLen(n int) (int64, bool) {
	switch n {
	case 16:
		return COSEAlgA128GCM, true
	case 24:
		return COSEAlgA192GCM, true
	case 32:
		return COSEAlgA256GCM, true
	}
	return 0, false
}

// checkCOSEHeaders validates crit absence and returns the alg.
func checkCOSEHeaders(protected, unprotected map[any]any) (int64, error) {
	for _, header := range []map[any]any{protected, unprotected} {
		if _, ok := headerValue(header, COSEHeaderCrit); ok {
			return 0, malformed("COSE crit header present; no critical extensions understood")
		}
	}
	algVal, ok := headerValue(protected, COSEHeaderAlg)
	if !ok {
		algVal, ok = headerValue(unprotected, COSEHeaderAlg)
	}
	if !ok {
		return 0, malformed("COSE alg header missing")
	}
	alg, ok := coseLabel(algVal)
	if !ok {
		return 0, malformed("COSE alg %v is not an integer", algVal)
	}
	return alg, nil
}

// --- COSE_Encrypt0 ---

// COSEEncrypt0 is a parsed COSE_Encrypt0 message. Ciphertext is
// nil for a detached ciphertext.
type COSEEncrypt0 struct {
	Protected   []byte
	Unprotected map[any]any
	Ciphertext  []byte
}

// Encrypt0Options configures Encrypt0.
type Encrypt0Options struct {
	ExternalAAD    []byte
	KeyID          []byte // label 4; protected if ProtectedKeyID
	ProtectedKeyID bool
	// IV is the 12-byte GCM nonce; nil generates a random one
	// (carried in the unprotected header, label 5).
	IV []byte
	// Unprotected adds extra unprotected entries; labels 1 (alg),
	// 2 (crit), 5 (IV) and 6 (partial IV) are refused here.
	Unprotected map[any]any
	// Detached omits the ciphertext from the message and returns
	// it separately from Encrypt0Detached.
	Detached bool
}

func encStructure(protected, externalAAD []byte) ([]byte, error) {
	if protected == nil {
		protected = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	return EncodeDeterministic([]any{"Encrypt0", protected, externalAAD})
}

func gcmForKey(key []byte) (cipher.AEAD, int64, error) {
	alg, ok := coseAlgForKeyLen(len(key))
	if !ok {
		return nil, 0, malformed("COSE AES-GCM key is %d bytes, want 16/24/32", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	return gcm, alg, err
}

// Encrypt0 encrypts plaintext under the direct key and returns
// tagged COSE_Encrypt0 bytes.
func Encrypt0(plaintext, key []byte, opts *Encrypt0Options) ([]byte, error) {
	msg, _, err := encrypt0(plaintext, key, opts)
	if err != nil {
		return nil, err
	}
	return msg.Bytes()
}

// Encrypt0Detached is Encrypt0 with the ciphertext returned
// separately; the message carries a nil ciphertext. It requires
// opts.Detached to be set (or nil opts, which it treats as
// detached) — the returned message bytes are the detached form.
func Encrypt0Detached(plaintext, key []byte, opts *Encrypt0Options) (msg []byte, ciphertext []byte, err error) {
	var o Encrypt0Options
	if opts != nil {
		o = *opts
	}
	o.Detached = true
	m, ct, err := encrypt0(plaintext, key, &o)
	if err != nil {
		return nil, nil, err
	}
	b, err := m.Bytes()
	return b, ct, err
}

func encrypt0(plaintext, key []byte, opts *Encrypt0Options) (*COSEEncrypt0, []byte, error) {
	gcm, alg, err := gcmForKey(key)
	if err != nil {
		return nil, nil, err
	}
	var o Encrypt0Options
	if opts != nil {
		o = *opts
	}
	iv := o.IV
	if iv == nil {
		iv = make([]byte, gcm.NonceSize())
		if _, err := rand.Read(iv); err != nil {
			return nil, nil, err
		}
	}
	if len(iv) != gcm.NonceSize() {
		return nil, nil, malformed("COSE IV is %d bytes, want %d", len(iv), gcm.NonceSize())
	}
	protectedMap := map[any]any{int64(COSEHeaderAlg): alg}
	unprotected := map[any]any{int64(COSEHeaderIV): iv}
	for k, v := range o.Unprotected {
		if label, ok := coseLabel(k); ok &&
			(label == COSEHeaderAlg || label == COSEHeaderCrit ||
				label == COSEHeaderIV || label == COSEHeaderPartIV) {
			return nil, nil, malformed("COSE unprotected header label %d not allowed here", label)
		}
		unprotected[k] = v
	}
	if o.KeyID != nil {
		if o.ProtectedKeyID {
			protectedMap[int64(COSEHeaderKid)] = o.KeyID
		} else {
			unprotected[int64(COSEHeaderKid)] = o.KeyID
		}
	}
	protected, err := EncodeDeterministic(protectedMap)
	if err != nil {
		return nil, nil, err
	}
	aad, err := encStructure(protected, o.ExternalAAD)
	if err != nil {
		return nil, nil, err
	}
	ct := gcm.Seal(nil, iv, plaintext, aad)
	msg := &COSEEncrypt0{Protected: protected, Unprotected: unprotected}
	if !o.Detached {
		msg.Ciphertext = ct
	}
	return msg, ct, nil
}

// Bytes encodes the message in tagged COSE_Encrypt0 form.
func (m *COSEEncrypt0) Bytes() ([]byte, error) {
	protected := m.Protected
	if protected == nil {
		protected = []byte{}
	}
	unprotected := m.Unprotected
	if unprotected == nil {
		unprotected = map[any]any{}
	}
	var ct any
	if m.Ciphertext != nil {
		ct = m.Ciphertext
	}
	return EncodeDeterministic(Tag{Number: coseTagEncrypt0, Value: []any{
		protected, unprotected, ct,
	}})
}

// ParseEncrypt0 parses tagged or untagged COSE_Encrypt0.
func ParseEncrypt0(data []byte) (*COSEEncrypt0, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if tag, ok := v.(Tag); ok {
		if tag.Number != coseTagEncrypt0 {
			return nil, malformed("COSE tag %d, want %d (Encrypt0)", tag.Number, coseTagEncrypt0)
		}
		v = tag.Value
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 3 {
		return nil, malformed("COSE_Encrypt0 must be an array of 3")
	}
	protected, ok := arr[0].([]byte)
	if !ok {
		return nil, malformed("COSE_Encrypt0 protected header is %T, want bstr", arr[0])
	}
	unprotected, err := coseHeaderMap(arr[1])
	if err != nil {
		return nil, err
	}
	var ct []byte
	switch c := arr[2].(type) {
	case nil:
	case []byte:
		ct = c
	default:
		return nil, malformed("COSE_Encrypt0 ciphertext is %T, want bstr or nil", arr[2])
	}
	return &COSEEncrypt0{Protected: protected, Unprotected: unprotected, Ciphertext: ct}, nil
}

// ProtectedHeader decodes the protected header map.
func (m *COSEEncrypt0) ProtectedHeader() (map[any]any, error) {
	if len(m.Protected) == 0 {
		return map[any]any{}, nil
	}
	v, err := Decode(m.Protected)
	if err != nil {
		return nil, err
	}
	return coseHeaderMap(v)
}

// KeyID returns the kid header (label 4), or nil.
func (m *COSEEncrypt0) KeyID() []byte {
	if ph, err := m.ProtectedHeader(); err == nil {
		if v, ok := headerValue(ph, COSEHeaderKid); ok {
			if kid, ok := v.([]byte); ok {
				return kid
			}
		}
	}
	if v, ok := headerValue(m.Unprotected, COSEHeaderKid); ok {
		if kid, ok := v.([]byte); ok {
			return kid
		}
	}
	return nil
}

// ErrCOSEDecrypt is returned (wrapped) when COSE decryption fails
// cryptographically (wrong key/AAD or tampered ciphertext).
var ErrCOSEDecrypt = fmt.Errorf("cbor: decryption failed")

// Decrypt0 parses and decrypts a COSE_Encrypt0 with an attached
// ciphertext under the direct key.
func Decrypt0(data, key, externalAAD []byte) ([]byte, *COSEEncrypt0, error) {
	m, err := ParseEncrypt0(data)
	if err != nil {
		return nil, nil, err
	}
	if m.Ciphertext == nil {
		return nil, nil, malformed("COSE_Encrypt0 ciphertext is detached; use Decrypt0Detached")
	}
	pt, err := m.Decrypt(key, externalAAD, m.Ciphertext)
	return pt, m, err
}

// Decrypt0Detached is Decrypt0 with the ciphertext supplied out of
// band. An attached ciphertext must equal it.
func Decrypt0Detached(data, key, externalAAD, ciphertext []byte) ([]byte, *COSEEncrypt0, error) {
	m, err := ParseEncrypt0(data)
	if err != nil {
		return nil, nil, err
	}
	if m.Ciphertext != nil && !bytes.Equal(m.Ciphertext, ciphertext) {
		return nil, nil, malformed("COSE_Encrypt0 attached ciphertext differs from detached")
	}
	pt, err := m.Decrypt(key, externalAAD, ciphertext)
	return pt, m, err
}

// Decrypt decrypts ciphertext (m.Ciphertext for attached messages)
// under the direct key, verifying alg/key-length agreement, the IV
// header, and the Enc_structure AAD over the exact protected bytes.
func (m *COSEEncrypt0) Decrypt(key, externalAAD, ciphertext []byte) ([]byte, error) {
	gcm, keyAlg, err := gcmForKey(key)
	if err != nil {
		return nil, err
	}
	protected, err := m.ProtectedHeader()
	if err != nil {
		return nil, err
	}
	alg, err := checkCOSEHeaders(protected, m.Unprotected)
	if err != nil {
		return nil, err
	}
	if alg != keyAlg {
		return nil, malformed("COSE alg %d does not match %d-byte key (want alg %d)",
			alg, len(key), keyAlg)
	}
	if _, ok := headerValue(m.Unprotected, COSEHeaderPartIV); ok {
		return nil, malformed("COSE partial IV header unsupported in this subset")
	}
	if _, ok := headerValue(protected, COSEHeaderPartIV); ok {
		return nil, malformed("COSE partial IV header unsupported in this subset")
	}
	ivVal, ok := headerValue(m.Unprotected, COSEHeaderIV)
	if !ok {
		ivVal, ok = headerValue(protected, COSEHeaderIV)
	}
	iv, ok := ivVal.([]byte)
	if !ok || len(iv) != gcm.NonceSize() {
		return nil, malformed("COSE IV header missing or not %d bytes", gcm.NonceSize())
	}
	aad, err := encStructure(m.Protected, externalAAD)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, iv, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: COSE_Encrypt0 AES-GCM open failed", ErrCOSEDecrypt)
	}
	return pt, nil
}

// --- COSE_Sign1 ES256 ---

func checkP256Key(pub *ecdsa.PublicKey) error {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil ||
		!elliptic.P256().IsOnCurve(pub.X, pub.Y) {
		return malformed("COSE ES256 key is not a valid P-256 public key")
	}
	return nil
}

// Sign1ES256 signs payload with a P-256 private key and returns
// tagged COSE_Sign1 bytes (alg -7). Options mirror Sign1.
func Sign1ES256(payload []byte, priv *ecdsa.PrivateKey, opts *Sign1Options) ([]byte, error) {
	if priv == nil {
		return nil, malformed("COSE ES256 nil private key")
	}
	if err := checkP256Key(&priv.PublicKey); err != nil {
		return nil, err
	}
	var o Sign1Options
	if opts != nil {
		o = *opts
	}
	protectedMap := map[any]any{int64(COSEHeaderAlg): int64(COSEAlgES256)}
	unprotected := map[any]any{}
	for k, v := range o.Unprotected {
		if label, ok := coseLabel(k); ok && (label == COSEHeaderAlg || label == COSEHeaderCrit) {
			return nil, malformed("COSE unprotected header label %d not allowed here", label)
		}
		unprotected[k] = v
	}
	if o.KeyID != nil {
		if o.ProtectedKeyID {
			protectedMap[int64(COSEHeaderKid)] = o.KeyID
		} else {
			unprotected[int64(COSEHeaderKid)] = o.KeyID
		}
	}
	protected, err := EncodeDeterministic(protectedMap)
	if err != nil {
		return nil, err
	}
	tbs, err := sigStructure(protected, o.ExternalAAD, payload)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(tbs)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	msg := &COSESign1{Protected: protected, Unprotected: unprotected, Signature: sig}
	if !o.Detached {
		msg.Payload = payload
	}
	return msg.Bytes()
}

// Verify1ES256 parses and verifies an ES256 COSE_Sign1 with an
// attached payload.
func Verify1ES256(data []byte, pub *ecdsa.PublicKey, externalAAD []byte) (*COSESign1, error) {
	m, err := ParseSign1(data)
	if err != nil {
		return nil, err
	}
	if m.Payload == nil {
		return nil, malformed("COSE_Sign1 payload is detached; use Verify1ES256Detached")
	}
	if err := m.VerifyES256(pub, externalAAD, m.Payload); err != nil {
		return nil, err
	}
	return m, nil
}

// Verify1ES256Detached is Verify1ES256 for a detached payload.
func Verify1ES256Detached(data []byte, pub *ecdsa.PublicKey, externalAAD, payload []byte) (*COSESign1, error) {
	m, err := ParseSign1(data)
	if err != nil {
		return nil, err
	}
	if m.Payload != nil && !bytes.Equal(m.Payload, payload) {
		return nil, malformed("COSE_Sign1 attached payload differs from detached payload")
	}
	if err := m.VerifyES256(pub, externalAAD, payload); err != nil {
		return nil, err
	}
	return m, nil
}

// VerifyES256 checks an ES256 signature over payload.
func (m *COSESign1) VerifyES256(pub *ecdsa.PublicKey, externalAAD, payload []byte) error {
	if err := checkP256Key(pub); err != nil {
		return err
	}
	if len(m.Signature) != 64 {
		return malformed("COSE ES256 signature is %d bytes, want 64", len(m.Signature))
	}
	protected, err := m.ProtectedHeader()
	if err != nil {
		return err
	}
	alg, err := checkCOSEHeaders(protected, m.Unprotected)
	if err != nil {
		return err
	}
	if alg != COSEAlgES256 {
		return malformed("COSE alg %d, want %d (ES256)", alg, COSEAlgES256)
	}
	tbs, err := sigStructure(m.Protected, externalAAD, payload)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(tbs)
	r := new(big.Int).SetBytes(m.Signature[:32])
	s := new(big.Int).SetBytes(m.Signature[32:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return fmt.Errorf("%w: COSE_Sign1 ES256 signature out of range", ErrCOSESignature)
	}
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return fmt.Errorf("%w: COSE_Sign1 ES256 signature verification failed", ErrCOSESignature)
	}
	return nil
}

// --- COSE_Key EC2 ---

// COSEKeyFromECDSA builds an EC2 COSE_Key from a P-256 public key,
// including the private scalar when priv is non-nil.
func COSEKeyFromECDSA(pub *ecdsa.PublicKey, priv *ecdsa.PrivateKey, kid []byte) (*COSEKey, error) {
	if err := checkP256Key(pub); err != nil {
		return nil, err
	}
	alg := int64(COSEAlgES256)
	k := &COSEKey{
		Kty: COSEKeyTypeEC2, Kid: kid, Alg: &alg, Curve: COSECurveP256,
		X: make([]byte, 32), Y: make([]byte, 32),
	}
	pub.X.FillBytes(k.X)
	pub.Y.FillBytes(k.Y)
	if priv != nil {
		if err := checkP256Key(&priv.PublicKey); err != nil {
			return nil, err
		}
		k.D = make([]byte, 32)
		priv.D.FillBytes(k.D)
	}
	return k, nil
}

// ECDSAPublicKey returns the key as an ecdsa P-256 public key,
// checking kty/crv/coordinate lengths and curve membership.
func (k *COSEKey) ECDSAPublicKey() (*ecdsa.PublicKey, error) {
	if k.Kty != COSEKeyTypeEC2 || k.Curve != COSECurveP256 {
		return nil, malformed("COSE_Key kty=%d crv=%d, want EC2/P-256", k.Kty, k.Curve)
	}
	if len(k.X) != 32 || len(k.Y) != 32 {
		return nil, malformed("COSE_Key x/y are %d/%d bytes, want 32/32", len(k.X), len(k.Y))
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(k.X),
		Y:     new(big.Int).SetBytes(k.Y),
	}
	if err := checkP256Key(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ECDSAPrivateKey returns the key as an ecdsa P-256 private key
// from D, verifying D matches the public coordinates when present.
func (k *COSEKey) ECDSAPrivateKey() (*ecdsa.PrivateKey, error) {
	pub, err := k.ECDSAPublicKey()
	if err != nil {
		return nil, err
	}
	if len(k.D) != 32 {
		return nil, malformed("COSE_Key d is %d bytes, want 32", len(k.D))
	}
	d := new(big.Int).SetBytes(k.D)
	n := elliptic.P256().Params().N
	if d.Sign() <= 0 || d.Cmp(n) >= 0 {
		return nil, malformed("COSE_Key d out of range")
	}
	x, y := elliptic.P256().ScalarBaseMult(k.D)
	if x.Cmp(pub.X) != 0 || y.Cmp(pub.Y) != 0 {
		return nil, malformed("COSE_Key d does not match x/y")
	}
	return &ecdsa.PrivateKey{PublicKey: *pub, D: d}, nil
}
