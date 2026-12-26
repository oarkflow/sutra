package dtls

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// DHE with the RFC 7919 ffdhe2048 group (the only finite-field
// group supported; it is what the supported_groups extension
// offers). ServerKeyExchange carries dh_p/dh_g/dh_Ys signed like
// the ECDHE params; ClientKeyExchange carries dh_Yc.

// ffdhe2048Prime is the RFC 7919 §2.1 prime (verified against
// OpenSSL's named ffdhe2048 group).
var ffdhe2048Prime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1"+
		"D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9"+
		"7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561"+
		"2433F51F5F066ED0856365553DED1AF3B557135E7F57C935"+
		"984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735"+
		"30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB"+
		"B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19"+
		"0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"+
		"9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73"+
		"3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA"+
		"886B423861285C97FFFFFFFFFFFFFFFF", 16)

var errDHE = errors.New("dtls: DHE failure")

// generateDHE returns a private exponent (256-bit, per RFC 7919
// guidance for ffdhe2048) and the public value g^x mod p padded to
// the prime length.
func generateDHE() (priv *big.Int, pub []byte, err error) {
	xBytes := make([]byte, 32)
	if _, err := rand.Read(xBytes); err != nil {
		return nil, nil, err
	}
	priv = new(big.Int).SetBytes(xBytes)
	priv.SetBit(priv, 255, 1) // fixed length, non-trivial exponent
	pubInt := new(big.Int).Exp(big.NewInt(2), priv, ffdhe2048Prime)
	pub = make([]byte, 256)
	pubInt.FillBytes(pub)
	return priv, pub, nil
}

// dheShared computes Y^x mod p with peer public-value validation
// (2 <= Y <= p-2) and returns the premaster secret: the shared
// value with leading zero bytes removed (RFC 5246 §8.1.2).
func dheShared(priv *big.Int, peerPub []byte) ([]byte, error) {
	y := new(big.Int).SetBytes(peerPub)
	two := big.NewInt(2)
	max := new(big.Int).Sub(ffdhe2048Prime, two)
	if y.Cmp(two) < 0 || y.Cmp(max) > 0 {
		return nil, fmt.Errorf("%w: peer public value out of range", errDHE)
	}
	z := new(big.Int).Exp(y, priv, ffdhe2048Prime)
	return z.Bytes(), nil
}

// buildServerKeyExchangeDHE returns params||signature where params
// is vec16(dh_p)||vec16(dh_g)||vec16(dh_Ys), signed over
// client_random||server_random||params.
func buildServerKeyExchangeDHE(cert *tls.Certificate, pub, clientRandom, serverRandom []byte, offeredSigAlgList []uint16) ([]byte, error) {
	leaf, err := leafOf(cert)
	if err != nil {
		return nil, err
	}
	alg, ok := sigAlgForKey(certKeyKind(leaf), offeredSigAlgList)
	if !ok {
		return nil, errors.New("dtls: no signature algorithm in common with client")
	}
	var params []byte
	for _, v := range [][]byte{ffdhe2048Prime.Bytes(), {2}, pub} {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(v)))
		params = append(params, hdr[:]...)
		params = append(params, v...)
	}
	return signServerKeyExchange(cert, alg, params, clientRandom, serverRandom)
}

// parseServerKeyExchangeDHE verifies the signature and that the
// offered group is exactly ffdhe2048, returning dh_Ys.
func parseServerKeyExchangeDHE(body []byte, leaf *x509.Certificate, clientRandom, serverRandom []byte) ([]byte, error) {
	r := &reader{b: body}
	p := r.vec16()
	g := r.vec16()
	pub := r.vec16()
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed DHE ServerKeyExchange: %w", r.err)
	}
	paramsLen := len(body) - r.remaining()
	if new(big.Int).SetBytes(p).Cmp(ffdhe2048Prime) != 0 || new(big.Int).SetBytes(g).Cmp(big.NewInt(2)) != 0 {
		return nil, errors.New("dtls: server offered a DHE group other than ffdhe2048")
	}
	alg := r.u16()
	sig := r.vec16()
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed DHE ServerKeyExchange signature: %w", r.err)
	}
	if alg != sigRSAPKCS1SHA256 && alg != sigRSAPKCS1SHA384 && alg != sigRSAPKCS1SHA512 &&
		alg != sigRSAPSSSHA256 && alg != sigRSAPSSSHA384 && alg != sigRSAPSSSHA512 {
		return nil, fmt.Errorf("dtls: DHE-RSA with signature algorithm %#04x", alg)
	}
	signed := append(append(append([]byte{}, clientRandom...), serverRandom...), body[:paramsLen]...)
	if err := verifyWithAlg(leaf.PublicKey, alg, signed, sig); err != nil {
		return nil, fmt.Errorf("dtls: DHE ServerKeyExchange signature: %w", err)
	}
	return pub, nil
}
