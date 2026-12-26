package cbor

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// COSE subset (RFC 9052): COSE_Sign1 with EdDSA (alg -8, Ed25519)
// here, ES256 and COSE_Encrypt0 (AES-GCM) in cose_ext.go, and
// COSE_Key for OKP (kty 1, crv 6) and EC2 (kty 2, crv 1) keys.
//
// Sign1 produces the tagged form (tag 18):
//
//	18([protected: bstr, unprotected: map, payload: bstr,
//	    signature: bstr])
//
// with protected = deterministic CBOR of {1: -8} (plus kid under
// label 4 when KeyID is set and ProtectedKeyID is true), and the
// signature over the Sig_structure
//
//	["Signature1", protected, external_aad, payload]
//
// encoded deterministically. Verification accepts tagged or untagged
// Sign1, requires alg -8 (in protected, or unprotected if absent
// there), rejects crit headers (label 2) it does not understand —
// i.e. all of them — and verifies against the exact protected bytes
// as received, never a re-encoding.
//
// Honest subset: no RSASSA/HMAC, no COSE_Sign (multi-signer),
// COSE_Encrypt (recipient form)/Mac, or countersignatures;
// COSE_Key covers OKP/Ed25519 and EC2/P-256 labels (unknown labels
// are preserved in Extra on decode and re-emitted on encode).

// COSE algorithm / key constants (RFC 9053 IANA registries).
const (
	COSEAlgEdDSA     = -8
	COSEKeyTypeOKP   = 1
	COSECurveEd25519 = 6

	coseTagSign1 = 18

	// COSE header labels.
	COSEHeaderAlg  = 1
	COSEHeaderCrit = 2
	COSEHeaderKid  = 4

	// COSE_Key labels.
	COSEKeyKty   = 1
	COSEKeyKid   = 2
	COSEKeyAlg   = 3
	COSEKeyOps   = 4
	COSEKeyCurve = -1 // OKP crv
	COSEKeyX     = -2 // OKP public key
	COSEKeyD     = -4 // OKP private key
)

// COSESign1 is a parsed COSE_Sign1 message. Protected is the raw
// protected-header bstr contents (empty means no protected header);
// Payload is nil for a detached payload.
type COSESign1 struct {
	Protected   []byte
	Unprotected map[any]any
	Payload     []byte
	Signature   []byte
}

// Sign1Options configures Sign1.
type Sign1Options struct {
	// ExternalAAD is bound into the Sig_structure (not carried in
	// the message); the verifier must supply the same bytes.
	ExternalAAD []byte
	// KeyID, if set, is placed under header label 4 — in the
	// unprotected header, or protected when ProtectedKeyID is set.
	KeyID          []byte
	ProtectedKeyID bool
	// Unprotected adds extra unprotected header entries (label ->
	// value). Label 1 (alg) and 2 (crit) are refused here: alg
	// belongs in protected, crit is unsupported.
	Unprotected map[any]any
	// Detached omits the payload from the message (payload bstr is
	// nil); the signature still covers it.
	Detached bool
}

// sigStructure builds the to-be-signed bytes.
func sigStructure(protected, externalAAD, payload []byte) ([]byte, error) {
	if protected == nil {
		protected = []byte{}
	}
	if externalAAD == nil {
		externalAAD = []byte{}
	}
	return EncodeDeterministic([]any{"Signature1", protected, externalAAD, payload})
}

// Sign1 signs payload with priv and returns tagged COSE_Sign1 bytes.
func Sign1(payload []byte, priv ed25519.PrivateKey, opts *Sign1Options) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, malformed("COSE Ed25519 private key is %d bytes", len(priv))
	}
	var o Sign1Options
	if opts != nil {
		o = *opts
	}
	protectedMap := map[any]any{int64(COSEHeaderAlg): int64(COSEAlgEdDSA)}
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
	msg := &COSESign1{
		Protected:   protected,
		Unprotected: unprotected,
		Signature:   ed25519.Sign(priv, tbs),
	}
	if !o.Detached {
		msg.Payload = payload
	}
	return msg.Bytes()
}

// Bytes encodes the message in tagged COSE_Sign1 form. The
// protected bytes are emitted verbatim.
func (m *COSESign1) Bytes() ([]byte, error) {
	protected := m.Protected
	if protected == nil {
		protected = []byte{}
	}
	unprotected := m.Unprotected
	if unprotected == nil {
		unprotected = map[any]any{}
	}
	var payload any
	if m.Payload != nil {
		payload = m.Payload
	}
	return EncodeDeterministic(Tag{Number: coseTagSign1, Value: []any{
		protected, unprotected, payload, m.Signature,
	}})
}

// ParseSign1 parses tagged or untagged COSE_Sign1 without verifying.
func ParseSign1(data []byte) (*COSESign1, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if tag, ok := v.(Tag); ok {
		if tag.Number != coseTagSign1 {
			return nil, malformed("COSE tag %d, want %d (Sign1)", tag.Number, coseTagSign1)
		}
		v = tag.Value
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 4 {
		return nil, malformed("COSE_Sign1 must be an array of 4")
	}
	protected, ok := arr[0].([]byte)
	if !ok {
		return nil, malformed("COSE_Sign1 protected header is %T, want bstr", arr[0])
	}
	unprotected, err := coseHeaderMap(arr[1])
	if err != nil {
		return nil, err
	}
	var payload []byte
	switch p := arr[2].(type) {
	case nil: // detached
	case []byte:
		payload = p
	default:
		return nil, malformed("COSE_Sign1 payload is %T, want bstr or nil", arr[2])
	}
	signature, ok := arr[3].([]byte)
	if !ok {
		return nil, malformed("COSE_Sign1 signature is %T, want bstr", arr[3])
	}
	return &COSESign1{
		Protected: protected, Unprotected: unprotected,
		Payload: payload, Signature: signature,
	}, nil
}

// coseHeaderMap normalizes a decoded header map (empty maps decode
// as map[string]any in this package).
func coseHeaderMap(v any) (map[any]any, error) {
	switch m := v.(type) {
	case map[any]any:
		return m, nil
	case map[string]any:
		if len(m) == 0 {
			return map[any]any{}, nil
		}
		out := make(map[any]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out, nil
	default:
		return nil, malformed("COSE header is %T, want map", v)
	}
}

// coseLabel normalizes a header label key to int64 when integral.
func coseLabel(k any) (int64, bool) {
	switch x := k.(type) {
	case int64:
		return x, true
	case uint64:
		if x <= 1<<63-1 {
			return int64(x), true
		}
	case int:
		return int64(x), true
	}
	return 0, false
}

// headerValue looks up an integer label in a header map (keys may
// decode as uint64 for non-negative labels).
func headerValue(m map[any]any, label int64) (any, bool) {
	for k, v := range m {
		if l, ok := coseLabel(k); ok && l == label {
			return v, true
		}
	}
	return nil, false
}

// ProtectedHeader decodes the protected header map (empty map when
// the protected bstr is empty).
func (m *COSESign1) ProtectedHeader() (map[any]any, error) {
	if len(m.Protected) == 0 {
		return map[any]any{}, nil
	}
	v, err := Decode(m.Protected)
	if err != nil {
		return nil, err
	}
	return coseHeaderMap(v)
}

// KeyID returns the kid header (label 4) from protected or
// unprotected headers, or nil.
func (m *COSESign1) KeyID() []byte {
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

// Verify1 parses and verifies a COSE_Sign1 with an attached payload
// against pub. externalAAD must match what the signer used (nil for
// none). The parsed message is returned on success.
func Verify1(data []byte, pub ed25519.PublicKey, externalAAD []byte) (*COSESign1, error) {
	m, err := ParseSign1(data)
	if err != nil {
		return nil, err
	}
	if m.Payload == nil {
		return nil, malformed("COSE_Sign1 payload is detached; use Verify1Detached")
	}
	if err := m.Verify(pub, externalAAD, m.Payload); err != nil {
		return nil, err
	}
	return m, nil
}

// Verify1Detached is Verify1 for a detached payload supplied
// out of band. An attached payload in the message must equal it.
func Verify1Detached(data []byte, pub ed25519.PublicKey, externalAAD, payload []byte) (*COSESign1, error) {
	m, err := ParseSign1(data)
	if err != nil {
		return nil, err
	}
	if m.Payload != nil && !bytes.Equal(m.Payload, payload) {
		return nil, malformed("COSE_Sign1 attached payload differs from detached payload")
	}
	if err := m.Verify(pub, externalAAD, payload); err != nil {
		return nil, err
	}
	return m, nil
}

// Verify checks the signature over payload (which, for attached
// messages, should be m.Payload).
func (m *COSESign1) Verify(pub ed25519.PublicKey, externalAAD, payload []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return malformed("COSE Ed25519 public key is %d bytes", len(pub))
	}
	if len(m.Signature) != ed25519.SignatureSize {
		return malformed("COSE Ed25519 signature is %d bytes, want %d",
			len(m.Signature), ed25519.SignatureSize)
	}
	protected, err := m.ProtectedHeader()
	if err != nil {
		return err
	}
	for _, header := range []map[any]any{protected, m.Unprotected} {
		if _, ok := headerValue(header, COSEHeaderCrit); ok {
			return malformed("COSE crit header present; no critical extensions understood")
		}
	}
	algVal, ok := headerValue(protected, COSEHeaderAlg)
	if !ok {
		algVal, ok = headerValue(m.Unprotected, COSEHeaderAlg)
	}
	if !ok {
		return malformed("COSE alg header missing")
	}
	alg, ok := coseLabel(algVal)
	if !ok || alg != COSEAlgEdDSA {
		return malformed("COSE alg %v, want %d (EdDSA)", algVal, COSEAlgEdDSA)
	}
	tbs, err := sigStructure(m.Protected, externalAAD, payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, tbs, m.Signature) {
		return fmt.Errorf("%w: COSE_Sign1 signature verification failed", ErrCOSESignature)
	}
	return nil
}

// ErrCOSESignature is returned (wrapped) when COSE verification
// fails cryptographically, as opposed to malformed input.
var ErrCOSESignature = fmt.Errorf("cbor: signature invalid")

// --- COSE_Key (OKP subset) ---

// COSEKey is a COSE_Key for an OKP key. Alg/KeyOps are pointers/
// slices so absence is distinguishable. Extra preserves unknown
// labels across decode/encode.
type COSEKey struct {
	Kty    int64 // 1 = OKP
	Kid    []byte
	Alg    *int64
	KeyOps []int64
	Curve  int64 // -1 label; 6 = Ed25519, 1 = P-256
	X      []byte
	Y      []byte // EC2 y coordinate (label -3); nil for OKP
	D      []byte // private key (seed for Ed25519), if present
	Extra  map[any]any
}

// COSEKeyFromEd25519 builds a COSE_Key from an Ed25519 public key,
// including the private seed when priv is non-nil.
func COSEKeyFromEd25519(pub ed25519.PublicKey, priv ed25519.PrivateKey, kid []byte) (*COSEKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, malformed("COSE Ed25519 public key is %d bytes", len(pub))
	}
	alg := int64(COSEAlgEdDSA)
	k := &COSEKey{
		Kty: COSEKeyTypeOKP, Kid: kid, Alg: &alg,
		Curve: COSECurveEd25519, X: append([]byte(nil), pub...),
	}
	if priv != nil {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, malformed("COSE Ed25519 private key is %d bytes", len(priv))
		}
		k.D = append([]byte(nil), priv.Seed()...)
	}
	return k, nil
}

// EncodeCOSEKey encodes k deterministically.
func EncodeCOSEKey(k *COSEKey) ([]byte, error) {
	if k == nil {
		return nil, malformed("nil COSE_Key")
	}
	m := map[any]any{}
	for label, v := range k.Extra {
		m[label] = v
	}
	m[int64(COSEKeyKty)] = k.Kty
	if k.Kid != nil {
		m[int64(COSEKeyKid)] = k.Kid
	}
	if k.Alg != nil {
		m[int64(COSEKeyAlg)] = *k.Alg
	}
	if k.KeyOps != nil {
		ops := make([]any, len(k.KeyOps))
		for i, op := range k.KeyOps {
			ops[i] = op
		}
		m[int64(COSEKeyOps)] = ops
	}
	m[int64(COSEKeyCurve)] = k.Curve
	if k.X != nil {
		m[int64(COSEKeyX)] = k.X
	}
	if k.Y != nil {
		m[int64(COSEKeyY)] = k.Y
	}
	if k.D != nil {
		m[int64(COSEKeyD)] = k.D
	}
	return EncodeDeterministic(m)
}

// DecodeCOSEKey decodes a COSE_Key, preserving unknown labels in
// Extra. It does not require OKP/Ed25519; Ed25519PublicKey checks.
func DecodeCOSEKey(data []byte) (*COSEKey, error) {
	v, err := Decode(data)
	if err != nil {
		return nil, err
	}
	m, err := coseHeaderMap(v)
	if err != nil {
		return nil, err
	}
	k := &COSEKey{Extra: map[any]any{}}
	for key, val := range m {
		label, isLabel := coseLabel(key)
		if !isLabel {
			k.Extra[key] = val
			continue
		}
		switch label {
		case COSEKeyKty:
			n, ok := coseLabel(val)
			if !ok {
				return nil, malformed("COSE_Key kty is %T", val)
			}
			k.Kty = n
		case COSEKeyKid:
			b, ok := val.([]byte)
			if !ok {
				return nil, malformed("COSE_Key kid is %T, want bstr", val)
			}
			k.Kid = b
		case COSEKeyAlg:
			n, ok := coseLabel(val)
			if !ok {
				return nil, malformed("COSE_Key alg is %T", val)
			}
			k.Alg = &n
		case COSEKeyOps:
			arr, ok := val.([]any)
			if !ok {
				return nil, malformed("COSE_Key key_ops is %T, want array", val)
			}
			for _, e := range arr {
				n, ok := coseLabel(e)
				if !ok {
					return nil, malformed("COSE_Key key_ops entry is %T", e)
				}
				k.KeyOps = append(k.KeyOps, n)
			}
		case COSEKeyCurve:
			n, ok := coseLabel(val)
			if !ok {
				return nil, malformed("COSE_Key crv is %T", val)
			}
			k.Curve = n
		case COSEKeyX:
			b, ok := val.([]byte)
			if !ok {
				return nil, malformed("COSE_Key x is %T, want bstr", val)
			}
			k.X = b
		case COSEKeyY:
			b, ok := val.([]byte)
			if !ok {
				return nil, malformed("COSE_Key y is %T, want bstr", val)
			}
			k.Y = b
		case COSEKeyD:
			b, ok := val.([]byte)
			if !ok {
				return nil, malformed("COSE_Key d is %T, want bstr", val)
			}
			k.D = b
		default:
			k.Extra[key] = val
		}
	}
	if len(k.Extra) == 0 {
		k.Extra = nil
	}
	return k, nil
}

// Ed25519PublicKey returns the key as ed25519.PublicKey, checking
// kty/crv/x length.
func (k *COSEKey) Ed25519PublicKey() (ed25519.PublicKey, error) {
	if k.Kty != COSEKeyTypeOKP || k.Curve != COSECurveEd25519 {
		return nil, malformed("COSE_Key kty=%d crv=%d, want OKP/Ed25519", k.Kty, k.Curve)
	}
	if len(k.X) != ed25519.PublicKeySize {
		return nil, malformed("COSE_Key x is %d bytes, want %d", len(k.X), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(append([]byte(nil), k.X...)), nil
}

// Ed25519PrivateKey returns the key as ed25519.PrivateKey from D
// (32-byte seed or 64-byte expanded key).
func (k *COSEKey) Ed25519PrivateKey() (ed25519.PrivateKey, error) {
	if _, err := k.Ed25519PublicKey(); err != nil {
		return nil, err
	}
	switch len(k.D) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(k.D), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(append([]byte(nil), k.D...)), nil
	default:
		return nil, malformed("COSE_Key d is %d bytes, want seed or private key", len(k.D))
	}
}
