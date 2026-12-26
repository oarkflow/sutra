package cbor

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"
)

func TestCOSEEncrypt0VectorStyle(t *testing.T) {
	key := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	iv := []byte{0, 0, 0, 3, 2, 1, 0, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4}
	plaintext := []byte("This is the content.")
	got, err := Encrypt0(plaintext, key, &Encrypt0Options{IV: iv})
	if err != nil {
		t.Fatal(err)
	}
	// Hand-built expectation: protected {1:1} = a10101,
	// Enc_structure ["Encrypt0", h'a10101', h''] as AAD.
	protected := []byte{0xa1, 0x01, 0x01}
	aad, err := EncodeDeterministic([]any{"Encrypt0", protected, []byte{}})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	ct := gcm.Seal(nil, iv, plaintext, aad)
	want, err := EncodeDeterministic(Tag{Number: 16, Value: []any{
		protected, map[any]any{int64(5): iv}, ct,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encrypt0 =\n%x\nwant\n%x", got, want)
	}
	pt, msg, err := Decrypt0(got, key, nil)
	if err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("Decrypt0 %q %v", pt, err)
	}
	if msg.KeyID() != nil {
		t.Fatalf("unexpected kid %x", msg.KeyID())
	}
	// Tamper, wrong key length for alg, wrong AAD.
	tampered := append([]byte(nil), got...)
	tampered[len(tampered)-1] ^= 1
	if _, _, err := Decrypt0(tampered, key, nil); !errors.Is(err, ErrCOSEDecrypt) {
		t.Fatalf("tamper err %v", err)
	}
	if _, _, err := Decrypt0(got, make([]byte, 32), nil); err == nil {
		t.Fatal("A128GCM message accepted with 32-byte key")
	}
	if _, _, err := Decrypt0(got, key, []byte("aad")); !errors.Is(err, ErrCOSEDecrypt) {
		t.Fatalf("wrong AAD err %v", err)
	}
	// A256GCM + kid + external AAD + detached.
	key32 := bytes.Repeat([]byte{0x42}, 32)
	msgBytes, detachedCT, err := Encrypt0Detached(plaintext, key32, &Encrypt0Options{
		ExternalAAD: []byte("ext"), KeyID: []byte("k1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Decrypt0(msgBytes, key32, []byte("ext")); err == nil {
		t.Fatal("detached message decrypted as attached")
	}
	pt, msg, err = Decrypt0Detached(msgBytes, key32, []byte("ext"), detachedCT)
	if err != nil || !bytes.Equal(pt, plaintext) || string(msg.KeyID()) != "k1" {
		t.Fatalf("detached %q kid %q %v", pt, msg.KeyID(), err)
	}
	ph, err := msg.ProtectedHeader()
	if err != nil {
		t.Fatal(err)
	}
	if alg, _ := headerValue(ph, COSEHeaderAlg); alg != uint64(COSEAlgA256GCM) {
		t.Fatalf("protected alg %v", alg)
	}
	if _, err := Encrypt0(plaintext, []byte{1, 2, 3}, nil); err == nil {
		t.Fatal("bad key length accepted")
	}
	if _, err := ParseEncrypt0([]byte{0xd2, 0x80}); err == nil {
		t.Fatal("tag 18 accepted as Encrypt0")
	}
}

func TestCOSESign1ES256AndEC2Key(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := Sign1ES256([]byte("payload"), priv, &Sign1Options{KeyID: []byte("ec1")})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Verify1ES256(signed, &priv.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(msg.KeyID()) != "ec1" || len(msg.Signature) != 64 {
		t.Fatalf("msg kid %q sig %d bytes", msg.KeyID(), len(msg.Signature))
	}
	// Independent check: Sig_structure with protected {1:-7}=a10126.
	tbs, err := EncodeDeterministic([]any{"Signature1",
		[]byte{0xa1, 0x01, 0x26}, []byte{}, []byte("payload")})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbs)
	r := new(big.Int).SetBytes(msg.Signature[:32])
	s := new(big.Int).SetBytes(msg.Signature[32:])
	if !ecdsa.Verify(&priv.PublicKey, digest[:], r, s) {
		t.Fatal("independent ES256 verification failed")
	}
	// Tamper / wrong key / EdDSA message rejected as ES256.
	tampered := append([]byte(nil), signed...)
	tampered[len(tampered)-1] ^= 1
	if _, err := Verify1ES256(tampered, &priv.PublicKey, nil); !errors.Is(err, ErrCOSESignature) {
		t.Fatalf("tamper err %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Verify1ES256(signed, &other.PublicKey, nil); err == nil {
		t.Fatal("wrong key verified")
	}
	// Detached.
	detached, err := Sign1ES256([]byte("d"), priv, &Sign1Options{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1ES256Detached(detached, &priv.PublicKey, nil, []byte("d")); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1ES256Detached(detached, &priv.PublicKey, nil, []byte("x")); err == nil {
		t.Fatal("detached wrong payload verified")
	}

	// COSE_Key EC2 round trip, then sign/verify through the key.
	key, err := COSEKeyFromECDSA(&priv.PublicKey, priv, []byte("ec1"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := EncodeCOSEKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeCOSEKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kty != COSEKeyTypeEC2 || dec.Curve != COSECurveP256 ||
		!bytes.Equal(dec.X, key.X) || !bytes.Equal(dec.Y, key.Y) || !bytes.Equal(dec.D, key.D) {
		t.Fatalf("EC2 key round trip %+v", dec)
	}
	pub2, err := dec.ECDSAPublicKey()
	if err != nil || pub2.X.Cmp(priv.X) != 0 || pub2.Y.Cmp(priv.Y) != 0 {
		t.Fatalf("ECDSA public from key %v", err)
	}
	priv2, err := dec.ECDSAPrivateKey()
	if err != nil || priv2.D.Cmp(priv.D) != 0 {
		t.Fatalf("ECDSA private from key %v", err)
	}
	signed2, err := Sign1ES256([]byte("via key"), priv2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1ES256(signed2, pub2, nil); err != nil {
		t.Fatal(err)
	}
	// Off-curve / mismatched D rejected.
	bad := *dec
	bad.Y = append([]byte(nil), dec.Y...)
	bad.Y[31] ^= 1
	if _, err := bad.ECDSAPublicKey(); err == nil {
		t.Fatal("off-curve EC2 key accepted")
	}
	bad2 := *dec
	bad2.D = bytes.Repeat([]byte{1}, 32)
	if _, err := bad2.ECDSAPrivateKey(); err == nil {
		t.Fatal("mismatched EC2 d accepted")
	}
}
