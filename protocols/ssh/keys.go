package ssh

// Public-key blobs, signatures, and signers for ssh-ed25519, RSA
// (ssh-rsa / rsa-sha2-256 / rsa-sha2-512, RFC 8332) and ECDSA
// (ecdsa-sha2-nistp256/384/521, RFC 5656). Certificate blobs live in
// cert.go; ParsePublicKeyBlob dispatches to it.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// PublicKey is a parsed SSH public key or OpenSSH certificate blob.
type PublicKey struct {
	// Algo is the algorithm name in the blob, e.g. "ssh-ed25519",
	// "ssh-rsa", "ecdsa-sha2-nistp256", or a "...-cert-v01@openssh.com"
	// certificate type.
	Algo string
	// Blob is the exact wire encoding of the key/certificate.
	Blob []byte
	// Key is the underlying public key: ed25519.PublicKey,
	// *rsa.PublicKey, or *ecdsa.PublicKey. For a certificate this is the
	// certified key.
	Key crypto.PublicKey
	// Cert is non-nil when Blob is an OpenSSH certificate.
	Cert *Certificate
}

// Equal reports whether two public keys have identical blobs.
func (k *PublicKey) Equal(o *PublicKey) bool {
	return k != nil && o != nil && bytes.Equal(k.Blob, o.Blob)
}

// Fingerprint returns the OpenSSH SHA256 fingerprint ("SHA256:...").
func (k *PublicKey) Fingerprint() string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// IsCertAlgo reports whether algo is an OpenSSH certificate type.
func IsCertAlgo(algo string) bool {
	return strings.HasSuffix(algo, "-cert-v01@openssh.com")
}

// plainAlgo maps a (possibly certificate) algorithm to the plain key
// algorithm: "ssh-ed25519-cert-v01@openssh.com" -> "ssh-ed25519".
func plainAlgo(algo string) string {
	return strings.TrimSuffix(algo, "-cert-v01@openssh.com")
}

func ecdsaCurveForAlgo(algo string) (elliptic.Curve, string, error) {
	switch algo {
	case "ecdsa-sha2-nistp256":
		return elliptic.P256(), "nistp256", nil
	case "ecdsa-sha2-nistp384":
		return elliptic.P384(), "nistp384", nil
	case "ecdsa-sha2-nistp521":
		return elliptic.P521(), "nistp521", nil
	}
	return nil, "", fmt.Errorf("ssh: unknown ecdsa algorithm %q", algo)
}

func ecdsaAlgoForCurve(c elliptic.Curve) (string, string, error) {
	switch c {
	case elliptic.P256():
		return "ecdsa-sha2-nistp256", "nistp256", nil
	case elliptic.P384():
		return "ecdsa-sha2-nistp384", "nistp384", nil
	case elliptic.P521():
		return "ecdsa-sha2-nistp521", "nistp521", nil
	}
	return "", "", errors.New("ssh: unsupported ecdsa curve")
}

// EncodePublicKeyBlob encodes a crypto.PublicKey (ed25519, RSA, ECDSA)
// as an SSH public key blob, returning its algorithm name.
func EncodePublicKeyBlob(key crypto.PublicKey) (string, []byte, error) {
	var b bytes.Buffer
	switch k := key.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", nil, errors.New("ssh: bad ed25519 public key length")
		}
		putString(&b, []byte("ssh-ed25519"))
		putString(&b, k)
		return "ssh-ed25519", b.Bytes(), nil
	case *rsa.PublicKey:
		putString(&b, []byte("ssh-rsa"))
		putMpint(&b, big.NewInt(int64(k.E)).Bytes())
		putMpint(&b, k.N.Bytes())
		return "ssh-rsa", b.Bytes(), nil
	case *ecdsa.PublicKey:
		algo, curveName, err := ecdsaAlgoForCurve(k.Curve)
		if err != nil {
			return "", nil, err
		}
		putString(&b, []byte(algo))
		putString(&b, []byte(curveName))
		putString(&b, elliptic.Marshal(k.Curve, k.X, k.Y))
		return algo, b.Bytes(), nil
	}
	return "", nil, fmt.Errorf("ssh: unsupported public key type %T", key)
}

// parsePlainKeyFields parses the key-specific fields after the algorithm
// string of a plain (or certificate) key of the given plain algorithm.
func parsePlainKeyFields(algo string, p *parser) (crypto.PublicKey, error) {
	switch algo {
	case "ssh-ed25519":
		key := p.str()
		if p.err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("ssh: bad ed25519 key blob")
		}
		return ed25519.PublicKey(append([]byte(nil), key...)), nil
	case "ssh-rsa":
		e := p.mpint()
		n := p.mpint()
		if p.err != nil || e == nil || n == nil || !e.IsInt64() ||
			e.Int64() < 3 || e.Int64() > 1<<31-1 || n.Sign() <= 0 {
			return nil, errors.New("ssh: bad rsa key blob")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	default:
		curve, curveName, err := ecdsaCurveForAlgo(algo)
		if err != nil {
			return nil, err
		}
		name := string(p.str())
		point := p.str()
		if p.err != nil || name != curveName {
			return nil, errors.New("ssh: bad ecdsa key blob")
		}
		x, y := elliptic.Unmarshal(curve, point)
		if x == nil {
			return nil, errors.New("ssh: bad ecdsa point")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	}
}

// ParsePublicKeyBlob parses an SSH public key or certificate blob.
func ParsePublicKeyBlob(blob []byte) (*PublicKey, error) {
	p := &parser{buf: blob}
	algo := string(p.str())
	if p.err != nil || algo == "" {
		return nil, errors.New("ssh: bad public key blob")
	}
	if IsCertAlgo(algo) {
		cert, err := ParseCertificate(blob)
		if err != nil {
			return nil, err
		}
		return &PublicKey{Algo: algo, Blob: append([]byte(nil), blob...),
			Key: cert.Key, Cert: cert}, nil
	}
	key, err := parsePlainKeyFields(algo, p)
	if err != nil {
		return nil, err
	}
	if len(p.buf) != 0 {
		return nil, errors.New("ssh: trailing data in public key blob")
	}
	return &PublicKey{Algo: algo, Blob: append([]byte(nil), blob...), Key: key}, nil
}

// ParseAuthorizedKey parses one authorized_keys / .pub line:
// "<algo> <base64-blob> [comment]". Options prefixes are not supported.
func ParseAuthorizedKey(line string) (*PublicKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, errors.New("ssh: bad authorized key line")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, fmt.Errorf("ssh: bad authorized key base64: %w", err)
	}
	pk, err := ParsePublicKeyBlob(blob)
	if err != nil {
		return nil, err
	}
	if pk.Algo != fields[0] {
		return nil, fmt.Errorf("ssh: authorized key algo %q does not match blob %q",
			fields[0], pk.Algo)
	}
	return pk, nil
}

// MarshalAuthorizedKey renders the key as an authorized_keys line.
func (k *PublicKey) MarshalAuthorizedKey() string {
	return k.Algo + " " + base64.StdEncoding.EncodeToString(k.Blob)
}

// publicKeysEqual compares two crypto.PublicKeys by encoded blob.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	_, ab, err1 := EncodePublicKeyBlob(a)
	_, bb, err2 := EncodePublicKeyBlob(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

// hashForSigAlgo returns the hash and crypto.Hash for a signature
// algorithm, or (nil, 0) for ed25519 (which hashes internally).
func hashForSigAlgo(algo string) (func() hash.Hash, crypto.Hash, error) {
	switch algo {
	case "ssh-ed25519":
		return nil, 0, nil
	case "ssh-rsa":
		return sha1.New, crypto.SHA1, nil
	case "rsa-sha2-256":
		return sha256.New, crypto.SHA256, nil
	case "rsa-sha2-512":
		return sha512.New, crypto.SHA512, nil
	case "ecdsa-sha2-nistp256":
		return sha256.New, crypto.SHA256, nil
	case "ecdsa-sha2-nistp384":
		return sha512.New384, crypto.SHA384, nil
	case "ecdsa-sha2-nistp521":
		return sha512.New, crypto.SHA512, nil
	}
	return nil, 0, fmt.Errorf("ssh: unknown signature algorithm %q", algo)
}

// sigAlgosForKey lists acceptable signature algorithms for a key type,
// strongest first.
func sigAlgosForKey(key crypto.PublicKey) []string {
	switch k := key.(type) {
	case ed25519.PublicKey:
		return []string{"ssh-ed25519"}
	case *rsa.PublicKey:
		return []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	case *ecdsa.PublicKey:
		algo, _, err := ecdsaAlgoForCurve(k.Curve)
		if err != nil {
			return nil
		}
		return []string{algo}
	}
	return nil
}

// hostKeyAlgos lists host key algorithms to offer for a signer, with the
// certificate type first when a host certificate is presented.
func hostKeyAlgos(signer crypto.Signer, cert *Certificate) []string {
	var algos []string
	if cert != nil {
		if cert.Type == "ssh-rsa-cert-v01@openssh.com" {
			algos = append(algos,
				"rsa-sha2-512-cert-v01@openssh.com",
				"rsa-sha2-256-cert-v01@openssh.com",
				cert.Type)
		} else {
			algos = append(algos, cert.Type)
		}
	}
	switch signer.Public().(type) {
	case ed25519.PublicKey:
		algos = append(algos, "ssh-ed25519")
	case *rsa.PublicKey:
		algos = append(algos, "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")
	case *ecdsa.PublicKey:
		if algo, _, err := ecdsaAlgoForCurve(signer.Public().(*ecdsa.PublicKey).Curve); err == nil {
			algos = append(algos, algo)
		}
	}
	return algos
}

// signData signs data with signer using signature algorithm algo and
// returns the SSH signature blob (string algo, string signature).
func signData(signer crypto.Signer, algo string, data []byte) ([]byte, error) {
	newHash, hashID, err := hashForSigAlgo(algo)
	if err != nil {
		return nil, err
	}
	var sig []byte
	switch priv := signer.(type) {
	case ed25519.PrivateKey:
		if algo != "ssh-ed25519" {
			return nil, fmt.Errorf("ssh: ed25519 signer cannot sign %q", algo)
		}
		sig = ed25519.Sign(priv, data)
	case *rsa.PrivateKey:
		h := newHash()
		h.Write(data)
		sig, err = rsa.SignPKCS1v15(rand.Reader, priv, hashID, h.Sum(nil))
		if err != nil {
			return nil, err
		}
	case *ecdsa.PrivateKey:
		h := newHash()
		h.Write(data)
		r, s, err := ecdsa.Sign(rand.Reader, priv, h.Sum(nil))
		if err != nil {
			return nil, err
		}
		var inner bytes.Buffer
		putMpint(&inner, r.Bytes())
		putMpint(&inner, s.Bytes())
		sig = inner.Bytes()
	default:
		return nil, fmt.Errorf("ssh: unsupported signer type %T", signer)
	}
	var b bytes.Buffer
	putString(&b, []byte(algo))
	putString(&b, sig)
	return b.Bytes(), nil
}

// verifySignature checks sig (the raw signature bytes from a signature
// blob) over data for key under signature algorithm algo.
func verifySignature(key crypto.PublicKey, algo string, data, sig []byte) bool {
	newHash, hashID, err := hashForSigAlgo(algo)
	if err != nil {
		return false
	}
	switch pub := key.(type) {
	case ed25519.PublicKey:
		return algo == "ssh-ed25519" && ed25519.Verify(pub, data, sig)
	case *rsa.PublicKey:
		if algo != "ssh-rsa" && algo != "rsa-sha2-256" && algo != "rsa-sha2-512" {
			return false
		}
		h := newHash()
		h.Write(data)
		return rsa.VerifyPKCS1v15(pub, hashID, h.Sum(nil), sig) == nil
	case *ecdsa.PublicKey:
		wantAlgo, _, err := ecdsaAlgoForCurve(pub.Curve)
		if err != nil || algo != wantAlgo {
			return false
		}
		p := &parser{buf: sig}
		r := p.mpint()
		s := p.mpint()
		if p.err != nil || r == nil || s == nil || len(p.buf) != 0 {
			return false
		}
		h := newHash()
		h.Write(data)
		return ecdsa.Verify(pub, h.Sum(nil), r, s)
	}
	return false
}

// parseSignatureBlob splits a signature blob into algorithm and signature.
func parseSignatureBlob(blob []byte) (string, []byte, error) {
	p := &parser{buf: blob}
	algo := string(p.str())
	sig := p.str()
	if p.err != nil || len(p.buf) != 0 {
		return "", nil, errors.New("ssh: bad signature blob")
	}
	return algo, sig, nil
}
