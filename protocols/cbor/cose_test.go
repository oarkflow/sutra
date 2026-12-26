package cbor

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

// Test vector-style: fixed seed/payload, expected bytes built by
// hand (Sig_structure and COSE_Sign1 framing spelled out), signature
// from crypto/ed25519 directly.
func TestCOSESign1VectorStyle(t *testing.T) {
	seed := bytes.Repeat([]byte{0x01}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	payload := []byte("hello COSE")

	// protected = {1: -8} deterministic: a1 01 27.
	protected := []byte{0xa1, 0x01, 0x27}
	// Sig_structure = ["Signature1", protected, h'', payload]:
	// 84 6a "Signature1" 43 a10127 40 4a "hello COSE"
	tbs := []byte{0x84, 0x6a}
	tbs = append(tbs, "Signature1"...)
	tbs = append(tbs, 0x43, 0xa1, 0x01, 0x27, 0x40, 0x4a)
	tbs = append(tbs, payload...)
	sig := ed25519.Sign(priv, tbs)
	// COSE_Sign1 = 18([protected, {}, payload, sig]):
	// d2 84 43 a10127 a0 4a payload 5840 sig
	want := []byte{0xd2, 0x84, 0x43, 0xa1, 0x01, 0x27, 0xa0, 0x4a}
	want = append(want, payload...)
	want = append(want, 0x58, 0x40)
	want = append(want, sig...)

	got, err := Sign1(payload, priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Sign1 =\n%x\nwant\n%x", got, want)
	}
	m, err := Verify1(got, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(m.Payload) != "hello COSE" || !bytes.Equal(m.Protected, protected) {
		t.Fatalf("parsed %+v", m)
	}
	// Untagged form also verifies.
	if _, err := Verify1(got[1:], pub, nil); err != nil {
		t.Fatalf("untagged verify: %v", err)
	}
}

func TestCOSESign1TamperAndOptions(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x03}, ed25519.SeedSize))

	signed, err := Sign1([]byte("payload"), priv, &Sign1Options{
		ExternalAAD: []byte("aad"), KeyID: []byte("key-1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Verify1(signed, pub, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if string(m.KeyID()) != "key-1" {
		t.Fatalf("kid %q", m.KeyID())
	}
	// Wrong AAD, wrong key: cryptographic failure.
	if _, err := Verify1(signed, pub, []byte("other")); !errors.Is(err, ErrCOSESignature) {
		t.Fatalf("wrong AAD err = %v", err)
	}
	if _, err := Verify1(signed, other.Public().(ed25519.PublicKey), []byte("aad")); !errors.Is(err, ErrCOSESignature) {
		t.Fatalf("wrong key err = %v", err)
	}
	// Tamper payload byte and signature byte in the wire form.
	for _, pos := range []int{len(signed) - 70, len(signed) - 1} {
		tampered := append([]byte(nil), signed...)
		tampered[pos] ^= 0xff
		if _, err := Verify1(tampered, pub, []byte("aad")); err == nil {
			t.Fatalf("tamper at %d accepted", pos)
		}
	}
	// Tamper protected header (alg -8 -> -7): rejected on alg.
	tampered := append([]byte(nil), signed...)
	idx := bytes.Index(tampered, []byte{0xa1, 0x01, 0x27})
	if idx < 0 {
		t.Fatal("protected header not found")
	}
	tampered[idx+2] = 0x26 // -7
	if _, err := Verify1(tampered, pub, []byte("aad")); err == nil {
		t.Fatal("alg tamper accepted")
	}

	// Detached payload.
	detached, err := Sign1([]byte("detached"), priv, &Sign1Options{Detached: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1(detached, pub, nil); err == nil {
		t.Fatal("detached accepted as attached")
	}
	dm, err := Verify1Detached(detached, pub, nil, []byte("detached"))
	if err != nil || dm.Payload != nil {
		t.Fatalf("detached verify %+v %v", dm, err)
	}
	if _, err := Verify1Detached(detached, pub, nil, []byte("wrong")); !errors.Is(err, ErrCOSESignature) {
		t.Fatalf("detached wrong payload err = %v", err)
	}

	// Protected kid + crit rejection + alg-in-unprotected rejection
	// at sign time.
	signed2, err := Sign1([]byte("x"), priv, &Sign1Options{
		KeyID: []byte("k2"), ProtectedKeyID: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Verify1(signed2, pub, nil)
	if err != nil || string(m2.KeyID()) != "k2" {
		t.Fatalf("protected kid %+v %v", m2, err)
	}
	if _, err := Sign1([]byte("x"), priv, &Sign1Options{
		Unprotected: map[any]any{int64(2): []any{int64(99)}},
	}); err == nil {
		t.Fatal("crit in unprotected accepted at sign time")
	}
	// Hand-built message with crit header must not verify.
	prot, _ := EncodeDeterministic(map[any]any{
		int64(1): int64(-8), int64(2): []any{int64(99)},
	})
	tbs, _ := sigStructure(prot, nil, []byte("x"))
	critMsg := &COSESign1{
		Protected: prot, Payload: []byte("x"),
		Signature: ed25519.Sign(priv, tbs),
	}
	critBytes, err := critMsg.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1(critBytes, pub, nil); err == nil {
		t.Fatal("crit header accepted at verify time")
	}
	// Wrong tag / shape.
	if _, err := ParseSign1([]byte{0xd3, 0x80}); err == nil {
		t.Fatal("tag 19 accepted as Sign1")
	}
	if _, err := Sign1([]byte("x"), ed25519.PrivateKey{1, 2}, nil); err == nil {
		t.Fatal("short private key accepted")
	}
}

func TestCOSEKeyRoundTrip(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x04}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	k, err := COSEKeyFromEd25519(pub, priv, []byte("kid-1"))
	if err != nil {
		t.Fatal(err)
	}
	k.KeyOps = []int64{1, 2} // sign, verify
	enc, err := EncodeCOSEKey(k)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic: re-encode of decoded form is identical, and the
	// map head counts 7 entries (kty,kid,alg,ops,crv,x,d).
	if enc[0] != 0xa7 {
		t.Fatalf("COSE_Key head %x, want a7", enc[0])
	}
	back, err := DecodeCOSEKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	if back.Kty != 1 || back.Curve != 6 || string(back.Kid) != "kid-1" ||
		back.Alg == nil || *back.Alg != -8 ||
		len(back.KeyOps) != 2 || !bytes.Equal(back.X, pub) ||
		!bytes.Equal(back.D, priv.Seed()) {
		t.Fatalf("decoded key %+v", back)
	}
	enc2, err := EncodeCOSEKey(back)
	if err != nil || !bytes.Equal(enc, enc2) {
		t.Fatalf("re-encode differs: %x vs %x (%v)", enc2, enc, err)
	}
	bpub, err := back.Ed25519PublicKey()
	if err != nil || !bytes.Equal(bpub, pub) {
		t.Fatalf("public key %v %v", bpub, err)
	}
	bpriv, err := back.Ed25519PrivateKey()
	if err != nil || !bytes.Equal(bpriv, priv) {
		t.Fatalf("private key mismatch %v", err)
	}
	// Sign with decoded private, verify with decoded public.
	signed, err := Sign1([]byte("via key"), bpriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify1(signed, bpub, nil); err != nil {
		t.Fatal(err)
	}

	// Unknown labels preserved.
	withExtra, err := EncodeDeterministic(map[any]any{
		int64(1): int64(1), int64(-1): int64(6),
		int64(-2): []byte(pub), int64(99): "extra",
	})
	if err != nil {
		t.Fatal(err)
	}
	ke, err := DecodeCOSEKey(withExtra)
	if err != nil {
		t.Fatal(err)
	}
	if ke.Extra[uint64(99)] != "extra" {
		t.Fatalf("extra %+v", ke.Extra)
	}
	reenc, err := EncodeCOSEKey(ke)
	if err != nil || !bytes.Equal(reenc, withExtra) {
		t.Fatalf("extra re-encode %x vs %x (%v)", reenc, withExtra, err)
	}
	// Wrong curve refuses Ed25519 conversion.
	ke.Curve = 4 // X25519
	if _, err := ke.Ed25519PublicKey(); err == nil {
		t.Fatal("X25519 key accepted as Ed25519")
	}
}
