package matter

// CASE (Certificate-Authenticated Session Establishment) Sigma
// subset (Matter Core Spec §4.13):
//
//	sharedSecret = ECDH(initiatorEph, responderEph)   (P-256)
//	S2K = HKDF(shared, salt=IPK||responderRandom||responderEphPub||
//	      SHA256(Sigma1), info="Sigma2", 16)
//	encrypted2 = AES-128-CCM(S2K, nonce="NCASE_Sigma2N", TBEData2)
//	S3K = HKDF(shared, salt=IPK||SHA256(Sigma1||Sigma2),
//	      info="Sigma3", 16)
//	encrypted3 = AES-128-CCM(S3K, nonce="NCASE_Sigma3N", TBEData3)
//	I2R||R2I||AttestationChallenge = HKDF(shared,
//	      salt=IPK||SHA256(Sigma1||Sigma2||Sigma3),
//	      info="SessionKeys", 48)
//
// TBEData2 = {1: responderNOC, 2: responderICAC?, 3: signature,
// 4: resumptionID}; TBEData3 = {1: initiatorNOC, 2: initiatorICAC?,
// 3: signature}. The signature is ECDSA-P256-SHA256 (raw r||s) by
// the operational key over TBSData = {1: senderNOC, 2: senderICAC?,
// 3: senderEphPub, 4: receiverEphPub}. IPK is the operational
// identity protection key (16 bytes).
//
// Honest limits: no certificate chain validation inside Sigma
// itself (the peer NOC's public key is extracted and the Sigma
// signature verified against it; chain validation is in
// attestation.go and remains the caller's fabric logic), no
// destination-id lookup. Abbreviated resumption using the
// resumption id/shared secret derived here is in session.go.
// Matter certification is external (CSA).

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"github.com/oarkflow/sutra/kernel"
)

var (
	sigma2Nonce = []byte("NCASE_Sigma2N") // 13 bytes
	sigma3Nonce = []byte("NCASE_Sigma3N")
)

// DestinationID computes the Sigma1 destination identifier:
// HMAC-SHA256(IPK, initiatorRandom || rootPublicKey ||
// fabricID_le64 || nodeID_le64).
func DestinationID(ipk, initiatorRandom, rootPublicKey []byte, fabricID, nodeID uint64) ([]byte, error) {
	if len(ipk) != 16 {
		return nil, fmt.Errorf("%w: IPK %d bytes, want 16", kernel.ErrMalformed, len(ipk))
	}
	if len(initiatorRandom) != 32 {
		return nil, fmt.Errorf("%w: initiatorRandom %d bytes, want 32", kernel.ErrMalformed, len(initiatorRandom))
	}
	if len(rootPublicKey) != 65 {
		return nil, fmt.Errorf("%w: root public key %d bytes, want 65", kernel.ErrMalformed, len(rootPublicKey))
	}
	mac := hmac.New(sha256.New, ipk)
	mac.Write(initiatorRandom)
	mac.Write(rootPublicKey)
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], fabricID)
	mac.Write(le[:])
	binary.LittleEndian.PutUint64(le[:], nodeID)
	mac.Write(le[:])
	return mac.Sum(nil), nil
}

// CASESessionKeys are the derived operational session keys.
type CASESessionKeys struct {
	I2RKey               []byte // initiator -> responder, 16
	R2IKey               []byte // responder -> initiator, 16
	AttestationChallenge []byte // 16
	ResumptionID         []byte // from TBEData2, 16
	// ResumptionSharedSecret is the shared secret for abbreviated
	// resumption (session.go), derived by both sides from the
	// Sigma ECDH secret. 32 bytes.
	ResumptionSharedSecret []byte
}

// CASEConfig is one node's CASE identity.
type CASEConfig struct {
	IPK            []byte // operational IPK, 16 bytes
	NOC            []byte // own NOC TLV bytes
	ICAC           []byte // own ICAC TLV bytes, optional
	OperationalKey []byte // own operational private scalar, 32 bytes
	SessionID      uint16 // local session id to advertise
	Rand           io.Reader
}

func (c *CASEConfig) validate() error {
	if len(c.IPK) != 16 {
		return fmt.Errorf("%w: CASE IPK %d bytes, want 16", kernel.ErrMalformed, len(c.IPK))
	}
	if len(c.NOC) == 0 {
		return fmt.Errorf("%w: CASE NOC empty", kernel.ErrMalformed)
	}
	if len(c.OperationalKey) != 32 {
		return fmt.Errorf("%w: CASE operational key %d bytes, want 32", kernel.ErrMalformed, len(c.OperationalKey))
	}
	return nil
}

func tbsData(noc, icac, senderEphPub, receiverEphPub []byte) ([]byte, error) {
	children := []TLV{TLVBytes(1, noc)}
	if icac != nil {
		children = append(children, TLVBytes(2, icac))
	}
	children = append(children, TLVBytes(3, senderEphPub), TLVBytes(4, receiverEphPub))
	return EncodeTLV(TLVStruct(-1, children...))
}

func signTBS(operationalKey, tbs []byte, randSrc io.Reader) ([]byte, error) {
	d := new(big.Int).SetBytes(operationalKey)
	x, y := p256.ScalarBaseMult(operationalKey)
	priv := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256, X: x, Y: y}, D: d}
	digest := sha256.Sum256(tbs)
	r, s, err := ecdsa.Sign(randReader(randSrc), priv, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

func randReader(r io.Reader) io.Reader {
	if r != nil {
		return r
	}
	return cryptoRandReader{}
}

type cryptoRandReader struct{}

func (cryptoRandReader) Read(p []byte) (int, error) { return randomBytesInto(p) }

func verifyTBSSignature(nocTLV, icac, senderEphPub, receiverEphPub, signature []byte) error {
	cert, err := DecodeOperationalCertificate(nocTLV)
	if err != nil {
		return fmt.Errorf("matter: peer NOC: %w", err)
	}
	x, y, err := decodePoint(cert.PublicKey)
	if err != nil {
		return err
	}
	if len(signature) != 64 {
		return fmt.Errorf("%w: CASE signature %d bytes, want 64", kernel.ErrMalformed, len(signature))
	}
	tbs, err := tbsData(nocTLV, icac, senderEphPub, receiverEphPub)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(tbs)
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: p256, X: x, Y: y}, digest[:], r, s) {
		return fmt.Errorf("%w: CASE TBS signature verification failed", kernel.ErrMalformed)
	}
	return nil
}

func sigmaKey(sharedSecret, ipk []byte, saltParts [][]byte, info string) ([]byte, error) {
	salt := append([]byte(nil), ipk...)
	for _, p := range saltParts {
		salt = append(salt, p...)
	}
	return HKDFSHA256(sharedSecret, salt, []byte(info), 16)
}

func deriveSessionKeys(sharedSecret, ipk, transcriptHash []byte) (*CASESessionKeys, error) {
	salt := append(append([]byte(nil), ipk...), transcriptHash...)
	keys, err := HKDFSHA256(sharedSecret, salt, []byte("SessionKeys"), 48)
	if err != nil {
		return nil, err
	}
	return &CASESessionKeys{I2RKey: keys[:16], R2IKey: keys[16:32], AttestationChallenge: keys[32:48]}, nil
}

// deriveResumptionSharedSecret derives the resumption shared
// secret both sides store with the resumption id.
func deriveResumptionSharedSecret(sharedSecret, ipk []byte) ([]byte, error) {
	return HKDFSHA256(sharedSecret, ipk, []byte("Resumption"), 32)
}

func transcriptHash(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// TBEData2 / TBEData3 plaintext structures.
type TBEData2 struct {
	NOC          []byte
	ICAC         []byte
	Signature    []byte
	ResumptionID []byte
}
type TBEData3 struct {
	NOC       []byte
	ICAC      []byte
	Signature []byte
}

func encodeTBEData2(t TBEData2) ([]byte, error) {
	children := []TLV{TLVBytes(1, t.NOC)}
	if t.ICAC != nil {
		children = append(children, TLVBytes(2, t.ICAC))
	}
	children = append(children, TLVBytes(3, t.Signature), TLVBytes(4, t.ResumptionID))
	return EncodeTLV(TLVStruct(-1, children...))
}

func decodeTBEData2(b []byte) (TBEData2, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return TBEData2{}, err
	}
	var out TBEData2
	if c, ok := t.Child(1); ok {
		out.NOC = c.Bytes
	}
	if c, ok := t.Child(2); ok {
		out.ICAC = c.Bytes
	}
	if c, ok := t.Child(3); ok {
		out.Signature = c.Bytes
	}
	if c, ok := t.Child(4); ok {
		out.ResumptionID = c.Bytes
	}
	if len(out.NOC) == 0 || len(out.Signature) != 64 {
		return out, fmt.Errorf("%w: TBEData2 missing NOC/signature", kernel.ErrMalformed)
	}
	return out, nil
}

func encodeTBEData3(t TBEData3) ([]byte, error) {
	children := []TLV{TLVBytes(1, t.NOC)}
	if t.ICAC != nil {
		children = append(children, TLVBytes(2, t.ICAC))
	}
	children = append(children, TLVBytes(3, t.Signature))
	return EncodeTLV(TLVStruct(-1, children...))
}

func decodeTBEData3(b []byte) (TBEData3, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return TBEData3{}, err
	}
	var out TBEData3
	if c, ok := t.Child(1); ok {
		out.NOC = c.Bytes
	}
	if c, ok := t.Child(2); ok {
		out.ICAC = c.Bytes
	}
	if c, ok := t.Child(3); ok {
		out.Signature = c.Bytes
	}
	if len(out.NOC) == 0 || len(out.Signature) != 64 {
		return out, fmt.Errorf("%w: TBEData3 missing NOC/signature", kernel.ErrMalformed)
	}
	return out, nil
}

// CASEInitiator drives the initiator side: Start -> Sigma1,
// ProcessSigma2 -> Sigma3 + session keys.
type CASEInitiator struct {
	cfg        CASEConfig
	ephPriv    []byte
	ephPub     []byte
	random     []byte
	sigma1Wire []byte
	shared     []byte
	keys       *CASESessionKeys
	peerNOC    []byte
}

// NewCASEInitiator validates cfg and returns the initiator.
func NewCASEInitiator(cfg CASEConfig) (*CASEInitiator, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &CASEInitiator{cfg: cfg}, nil
}

// Start builds Sigma1 for the given destination id (see
// DestinationID; needs the initiator random, so use StartWithRandom
// when the caller must compute it — Start generates the random and
// the caller supplies a destination-id function of it).
func (i *CASEInitiator) Start(destinationID func(initiatorRandom []byte) ([]byte, error)) (Sigma1, []byte, error) {
	random, err := randomBytes(i.cfg.Rand, 32)
	if err != nil {
		return Sigma1{}, nil, err
	}
	destID, err := destinationID(random)
	if err != nil {
		return Sigma1{}, nil, err
	}
	ephPriv, ephPub, err := GenerateP256KeyPair(i.cfg.Rand)
	if err != nil {
		return Sigma1{}, nil, err
	}
	i.random, i.ephPriv, i.ephPub = random, ephPriv, ephPub
	sigma1 := Sigma1{
		InitiatorRandom:    random,
		InitiatorSessionID: i.cfg.SessionID,
		DestinationID:      destID,
		InitiatorEphPubKey: ephPub,
	}
	wire, err := EncodeSigma1(sigma1)
	if err != nil {
		return Sigma1{}, nil, err
	}
	i.sigma1Wire = wire
	return sigma1, wire, nil
}

// ProcessSigma2 decrypts/verifies Sigma2 and returns Sigma3 (struct
// + wire bytes) and the session keys.
func (i *CASEInitiator) ProcessSigma2(sigma2Wire []byte) (Sigma3, []byte, *CASESessionKeys, error) {
	if i.ephPriv == nil {
		return Sigma3{}, nil, nil, fmt.Errorf("%w: CASE initiator not started", kernel.ErrMalformed)
	}
	sigma2, err := DecodeSigma2(sigma2Wire)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	shared, err := ECDHP256(i.ephPriv, sigma2.ResponderEphPubKey)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	i.shared = shared
	s2k, err := sigmaKey(shared, i.cfg.IPK,
		[][]byte{sigma2.ResponderRandom, sigma2.ResponderEphPubKey, transcriptHash(i.sigma1Wire)}, "Sigma2")
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	tbe2Plain, err := AESCCMOpen(s2k, sigma2Nonce, sigma2.Encrypted2, nil, 16)
	if err != nil {
		return Sigma3{}, nil, nil, fmt.Errorf("matter: decrypt TBEData2: %w", err)
	}
	tbe2, err := decodeTBEData2(tbe2Plain)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	if err := verifyTBSSignature(tbe2.NOC, tbe2.ICAC, sigma2.ResponderEphPubKey, i.ephPub, tbe2.Signature); err != nil {
		return Sigma3{}, nil, nil, err
	}
	i.peerNOC = tbe2.NOC

	tbs, err := tbsData(i.cfg.NOC, i.cfg.ICAC, i.ephPub, sigma2.ResponderEphPubKey)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	sig, err := signTBS(i.cfg.OperationalKey, tbs, i.cfg.Rand)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	tbe3Plain, err := encodeTBEData3(TBEData3{NOC: i.cfg.NOC, ICAC: i.cfg.ICAC, Signature: sig})
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	s3k, err := sigmaKey(shared, i.cfg.IPK,
		[][]byte{transcriptHash(i.sigma1Wire, sigma2Wire)}, "Sigma3")
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	enc3, err := AESCCMSeal(s3k, sigma3Nonce, tbe3Plain, nil, 16)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	sigma3 := Sigma3{Encrypted3: enc3}
	sigma3Wire, err := EncodeSigma3(sigma3)
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	keys, err := deriveSessionKeys(shared, i.cfg.IPK, transcriptHash(i.sigma1Wire, sigma2Wire, sigma3Wire))
	if err != nil {
		return Sigma3{}, nil, nil, err
	}
	keys.ResumptionID = tbe2.ResumptionID
	if keys.ResumptionSharedSecret, err = deriveResumptionSharedSecret(shared, i.cfg.IPK); err != nil {
		return Sigma3{}, nil, nil, err
	}
	i.keys = keys
	return sigma3, sigma3Wire, keys, nil
}

// PeerNOC returns the responder's NOC after ProcessSigma2.
func (i *CASEInitiator) PeerNOC() []byte { return append([]byte(nil), i.peerNOC...) }

// CASEResponder drives the responder side: ProcessSigma1 -> Sigma2,
// ProcessSigma3 -> session keys.
type CASEResponder struct {
	cfg          CASEConfig
	ephPriv      []byte
	ephPub       []byte
	sigma1Wire   []byte
	sigma2Wire   []byte
	initiatorEph []byte
	shared       []byte
	peerNOC      []byte
	resumptionID []byte
}

// NewCASEResponder validates cfg and returns the responder.
func NewCASEResponder(cfg CASEConfig) (*CASEResponder, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &CASEResponder{cfg: cfg}, nil
}

// ProcessSigma1 consumes Sigma1 wire bytes and returns Sigma2
// (struct + wire). Destination-id matching is the caller's fabric
// lookup; this subset does not check it.
func (r *CASEResponder) ProcessSigma1(sigma1Wire []byte) (Sigma2, []byte, error) {
	sigma1, err := DecodeSigma1(sigma1Wire)
	if err != nil {
		return Sigma2{}, nil, err
	}
	ephPriv, ephPub, err := GenerateP256KeyPair(r.cfg.Rand)
	if err != nil {
		return Sigma2{}, nil, err
	}
	random, err := randomBytes(r.cfg.Rand, 32)
	if err != nil {
		return Sigma2{}, nil, err
	}
	resumptionID, err := randomBytes(r.cfg.Rand, 16)
	if err != nil {
		return Sigma2{}, nil, err
	}
	shared, err := ECDHP256(ephPriv, sigma1.InitiatorEphPubKey)
	if err != nil {
		return Sigma2{}, nil, err
	}
	r.ephPriv, r.ephPub = ephPriv, ephPub
	r.sigma1Wire = append([]byte(nil), sigma1Wire...)
	r.initiatorEph = sigma1.InitiatorEphPubKey
	r.shared = shared
	r.resumptionID = resumptionID

	tbs, err := tbsData(r.cfg.NOC, r.cfg.ICAC, ephPub, sigma1.InitiatorEphPubKey)
	if err != nil {
		return Sigma2{}, nil, err
	}
	sig, err := signTBS(r.cfg.OperationalKey, tbs, r.cfg.Rand)
	if err != nil {
		return Sigma2{}, nil, err
	}
	tbe2Plain, err := encodeTBEData2(TBEData2{
		NOC: r.cfg.NOC, ICAC: r.cfg.ICAC, Signature: sig, ResumptionID: resumptionID,
	})
	if err != nil {
		return Sigma2{}, nil, err
	}
	s2k, err := sigmaKey(shared, r.cfg.IPK,
		[][]byte{random, ephPub, transcriptHash(sigma1Wire)}, "Sigma2")
	if err != nil {
		return Sigma2{}, nil, err
	}
	enc2, err := AESCCMSeal(s2k, sigma2Nonce, tbe2Plain, nil, 16)
	if err != nil {
		return Sigma2{}, nil, err
	}
	sigma2 := Sigma2{
		ResponderRandom:    random,
		ResponderSessionID: r.cfg.SessionID,
		ResponderEphPubKey: ephPub,
		Encrypted2:         enc2,
	}
	wire, err := EncodeSigma2(sigma2)
	if err != nil {
		return Sigma2{}, nil, err
	}
	r.sigma2Wire = wire
	return sigma2, wire, nil
}

// ProcessSigma3 decrypts/verifies Sigma3 and returns session keys.
func (r *CASEResponder) ProcessSigma3(sigma3Wire []byte) (*CASESessionKeys, error) {
	if r.shared == nil {
		return nil, fmt.Errorf("%w: CASE responder has not processed Sigma1", kernel.ErrMalformed)
	}
	sigma3, err := DecodeSigma3(sigma3Wire)
	if err != nil {
		return nil, err
	}
	s3k, err := sigmaKey(r.shared, r.cfg.IPK,
		[][]byte{transcriptHash(r.sigma1Wire, r.sigma2Wire)}, "Sigma3")
	if err != nil {
		return nil, err
	}
	tbe3Plain, err := AESCCMOpen(s3k, sigma3Nonce, sigma3.Encrypted3, nil, 16)
	if err != nil {
		return nil, fmt.Errorf("matter: decrypt TBEData3: %w", err)
	}
	tbe3, err := decodeTBEData3(tbe3Plain)
	if err != nil {
		return nil, err
	}
	if err := verifyTBSSignature(tbe3.NOC, tbe3.ICAC, r.initiatorEph, r.ephPub, tbe3.Signature); err != nil {
		return nil, err
	}
	r.peerNOC = tbe3.NOC
	keys, err := deriveSessionKeys(r.shared, r.cfg.IPK, transcriptHash(r.sigma1Wire, r.sigma2Wire, sigma3Wire))
	if err != nil {
		return nil, err
	}
	keys.ResumptionID = r.resumptionID
	if keys.ResumptionSharedSecret, err = deriveResumptionSharedSecret(r.shared, r.cfg.IPK); err != nil {
		return nil, err
	}
	return keys, nil
}

// PeerNOC returns the initiator's NOC after ProcessSigma3.
func (r *CASEResponder) PeerNOC() []byte { return append([]byte(nil), r.peerNOC...) }
