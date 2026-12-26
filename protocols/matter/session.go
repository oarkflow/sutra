package matter

// Secure session message layer and CASE session resumption subset
// (Matter Core Spec §4.7 message encryption, §4.13 resumption):
//
//   - Encryption: AES-128-CCM with a 16-byte tag over
//     protocolHeader || payload; nonce = securityFlags(1) ||
//     messageCounter(le32) || sourceNodeID(le64) (13 bytes); AAD =
//     the cleartext message header. The sender assigns incrementing
//     message counters; the receiver enforces a 64-message replay
//     window per session.
//   - Resumption: after a full Sigma exchange both sides store
//     {resumptionID, resumptionSharedSecret} (case.go). The
//     initiator resumes with a Sigma1 carrying the resumption id
//     and a resume MIC; the responder answers Sigma2_Resume with
//     its own MIC and a fresh resumption id; new session keys are
//     derived from the shared secret and the resume transcript,
//     and the shared secret rotates.
//
// Honest limits: the resume MIC/key schedule below is this
// package's documented subset construction (HKDF-SHA256 info
// strings "Sigma1_Resume"/"Sigma2_Resume"/"SessionKeys"/
// "Resumption"), not a claim of byte-exact interop with a
// certified stack's Sigma2_Resume; group sessions, privacy
// (encrypted message headers) and MRP retransmission are not
// implemented.

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/oarkflow/sutra/kernel"
)

// MessageCounterWindow is a 64-message sliding replay window over
// 32-bit message counters.
type MessageCounterWindow struct {
	highest uint32
	bitmap  uint64 // bit i set = counter (highest-i) seen
	started bool
}

// CheckAndMark reports whether counter is fresh (not a replay and
// not older than the window), marking it seen when it is.
func (w *MessageCounterWindow) CheckAndMark(counter uint32) bool {
	if !w.started {
		w.started = true
		w.highest = counter
		w.bitmap = 1
		return true
	}
	if counter > w.highest {
		shift := counter - w.highest
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = w.bitmap<<shift | 1
		}
		w.highest = counter
		return true
	}
	diff := w.highest - counter
	if diff >= 64 {
		return false // too old
	}
	bit := uint64(1) << diff
	if w.bitmap&bit != 0 {
		return false // replay
	}
	w.bitmap |= bit
	return true
}

// SecureSession is one direction-keyed encrypted session (CASE or
// PASE). Safe for concurrent Encrypt/Decrypt.
type SecureSession struct {
	mu          sync.Mutex
	sendKey     []byte
	recvKey     []byte
	localNodeID uint64
	sessionID   uint16 // local session id placed in sent headers
	sendCounter uint32
	recvWindow  MessageCounterWindow
}

// NewSecureSession builds a session from CASE keys. The initiator
// sends with I2RKey and receives with R2IKey; the responder the
// reverse.
func NewSecureSession(keys *CASESessionKeys, initiator bool, localNodeID uint64, sessionID uint16) (*SecureSession, error) {
	if keys == nil {
		return nil, fmt.Errorf("%w: nil session keys", kernel.ErrMalformed)
	}
	if initiator {
		return NewSecureSessionFromKeys(keys.I2RKey, keys.R2IKey, localNodeID, sessionID)
	}
	return NewSecureSessionFromKeys(keys.R2IKey, keys.I2RKey, localNodeID, sessionID)
}

// NewSecureSessionFromKeys builds a session from raw 16-byte
// direction keys.
func NewSecureSessionFromKeys(sendKey, recvKey []byte, localNodeID uint64, sessionID uint16) (*SecureSession, error) {
	if len(sendKey) != 16 || len(recvKey) != 16 {
		return nil, fmt.Errorf("%w: session keys must be 16 bytes (got %d/%d)", kernel.ErrMalformed, len(sendKey), len(recvKey))
	}
	return &SecureSession{
		sendKey:     append([]byte(nil), sendKey...),
		recvKey:     append([]byte(nil), recvKey...),
		localNodeID: localNodeID, sessionID: sessionID,
		sendCounter: 1,
	}, nil
}

// DerivePASESessionKeys derives I2R/R2I/attestation-challenge keys
// from the SPAKE2+ shared secret (HKDF-SHA256, info
// "SessionKeys", as for CASE but without IPK/transcript salt).
func DerivePASESessionKeys(sharedSecret []byte) (*CASESessionKeys, error) {
	if len(sharedSecret) == 0 {
		return nil, fmt.Errorf("%w: empty PASE shared secret", kernel.ErrMalformed)
	}
	keys, err := HKDFSHA256(sharedSecret, nil, []byte("SessionKeys"), 48)
	if err != nil {
		return nil, err
	}
	return &CASESessionKeys{I2RKey: keys[:16], R2IKey: keys[16:32], AttestationChallenge: keys[32:48]}, nil
}

func sessionNonce(securityFlags byte, counter uint32, sourceNodeID uint64) []byte {
	nonce := make([]byte, 13)
	nonce[0] = securityFlags
	binary.LittleEndian.PutUint32(nonce[1:5], counter)
	binary.LittleEndian.PutUint64(nonce[5:13], sourceNodeID)
	return nonce
}

// EncryptMessage encrypts msg's protocol header + payload under
// the send key, assigning the next message counter and this
// session's id/source node id. The returned bytes are the full
// wire message (cleartext message header || ciphertext).
func (s *SecureSession) EncryptMessage(msg Message) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msg.SessionID = s.sessionID
	msg.MessageCounter = s.sendCounter
	s.sendCounter++
	if s.localNodeID != 0 {
		msg.HasSource = true
		msg.SourceNodeID = s.localNodeID
	}
	header := messageHeaderBytes(msg)
	plain := append(protocolHeaderBytes(msg), msg.Payload...)
	nonce := sessionNonce(msg.SecurityFlags, msg.MessageCounter, msg.SourceNodeID)
	ct, err := AESCCMSeal(s.sendKey, nonce, plain, header, 16)
	if err != nil {
		return nil, err
	}
	return append(header, ct...), nil
}

// DecryptMessage verifies, replay-checks and decrypts a wire
// message produced by the peer's EncryptMessage.
func (s *SecureSession) DecryptMessage(raw []byte) (Message, error) {
	// Parse the cleartext message header first.
	if len(raw) < 8 {
		return Message{}, fmt.Errorf("%w: session message too short (%d)", kernel.ErrMalformed, len(raw))
	}
	flags := raw[0]
	m := Message{
		Version:        flags >> 4,
		HasSource:      flags&0x04 != 0,
		DestType:       flags & 0x03,
		SessionID:      binary.LittleEndian.Uint16(raw[1:3]),
		SecurityFlags:  raw[3],
		MessageCounter: binary.LittleEndian.Uint32(raw[4:8]),
	}
	if m.DestType > DestNode {
		return Message{}, fmt.Errorf("%w: invalid destination type %d", kernel.ErrMalformed, m.DestType)
	}
	off := 8
	need := func(n int) error {
		if len(raw)-off < n {
			return fmt.Errorf("%w: truncated session message header", kernel.ErrMalformed)
		}
		return nil
	}
	if m.HasSource {
		if err := need(8); err != nil {
			return Message{}, err
		}
		m.SourceNodeID = binary.LittleEndian.Uint64(raw[off:])
		off += 8
	}
	switch m.DestType {
	case DestGroup:
		if err := need(2); err != nil {
			return Message{}, err
		}
		m.DestGroupID = binary.LittleEndian.Uint16(raw[off:])
		off += 2
	case DestNode:
		if err := need(8); err != nil {
			return Message{}, err
		}
		m.DestNodeID = binary.LittleEndian.Uint64(raw[off:])
		off += 8
	}
	header := raw[:off]
	ct := raw[off:]
	if len(ct) < 16 {
		return Message{}, fmt.Errorf("%w: session ciphertext shorter than CCM tag", kernel.ErrMalformed)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	nonce := sessionNonce(m.SecurityFlags, m.MessageCounter, m.SourceNodeID)
	plain, err := AESCCMOpen(s.recvKey, nonce, ct, header, 16)
	if err != nil {
		return Message{}, fmt.Errorf("matter: decrypt session message: %w", err)
	}
	// Replay check only after authentication succeeds, so forged
	// counters cannot poison the window.
	if !s.recvWindow.CheckAndMark(m.MessageCounter) {
		return Message{}, fmt.Errorf("%w: replayed or too-old message counter %d", kernel.ErrMalformed, m.MessageCounter)
	}
	if len(plain) < 6 {
		return Message{}, fmt.Errorf("%w: decrypted protocol header too short", kernel.ErrMalformed)
	}
	m.ExchangeFlags = plain[0]
	m.Opcode = plain[1]
	m.ExchangeID = binary.LittleEndian.Uint16(plain[2:4])
	m.ProtocolID = binary.LittleEndian.Uint16(plain[4:6])
	m.Initiator = m.ExchangeFlags&0x01 != 0
	m.Acknowledgement = m.ExchangeFlags&0x02 != 0
	m.HasVendorID = m.ExchangeFlags&0x10 != 0
	poff := 6
	if m.HasVendorID {
		if len(plain) < poff+2 {
			return Message{}, fmt.Errorf("%w: truncated vendor id", kernel.ErrMalformed)
		}
		m.VendorID = binary.LittleEndian.Uint16(plain[poff:])
		poff += 2
	}
	m.Payload = append([]byte(nil), plain[poff:]...)
	return m, nil
}

// --- CASE resumption ---------------------------------------------------

// ResumptionState is what both sides persist after a Sigma
// exchange to resume later without certificates.
type ResumptionState struct {
	ResumptionID []byte // 16
	SharedSecret []byte // 32
	IPK          []byte // 16
}

// ResumptionStateFromKeys extracts the resumption state from CASE
// session keys.
func ResumptionStateFromKeys(keys *CASESessionKeys, ipk []byte) (*ResumptionState, error) {
	if keys == nil || len(keys.ResumptionID) != 16 || len(keys.ResumptionSharedSecret) != 32 {
		return nil, fmt.Errorf("%w: session keys carry no resumption state", kernel.ErrMalformed)
	}
	if len(ipk) != 16 {
		return nil, fmt.Errorf("%w: IPK %d bytes, want 16", kernel.ErrMalformed, len(ipk))
	}
	return &ResumptionState{
		ResumptionID: append([]byte(nil), keys.ResumptionID...),
		SharedSecret: append([]byte(nil), keys.ResumptionSharedSecret...),
		IPK:          append([]byte(nil), ipk...),
	}, nil
}

// Sigma2Resume is the abbreviated resumption response:
// {1: responderRandom, 2: responderSessionID, 3: newResumptionID,
// 4: responderResumeMIC}.
type Sigma2Resume struct {
	ResponderRandom    []byte // 32
	ResponderSessionID uint16
	NewResumptionID    []byte // 16
	ResponderResumeMIC []byte // 16
}

// EncodeSigma2Resume / DecodeSigma2Resume codec it.
func EncodeSigma2Resume(s Sigma2Resume) ([]byte, error) {
	if err := checkLen("responderRandom", s.ResponderRandom, 32); err != nil {
		return nil, err
	}
	if err := checkLen("newResumptionId", s.NewResumptionID, 16); err != nil {
		return nil, err
	}
	if err := checkLen("responderResumeMIC", s.ResponderResumeMIC, 16); err != nil {
		return nil, err
	}
	return EncodeTLV(TLVStruct(-1,
		TLVBytes(1, s.ResponderRandom),
		TLVUint(2, uint64(s.ResponderSessionID)),
		TLVBytes(3, s.NewResumptionID),
		TLVBytes(4, s.ResponderResumeMIC),
	))
}

func DecodeSigma2Resume(b []byte) (Sigma2Resume, error) {
	t, err := decodeStruct(b)
	if err != nil {
		return Sigma2Resume{}, err
	}
	var s Sigma2Resume
	if s.ResponderRandom, err = reqBytes(t, 1, 32); err != nil {
		return s, err
	}
	sid, err := reqUint(t, 2)
	if err != nil {
		return s, err
	}
	s.ResponderSessionID = uint16(sid)
	if s.NewResumptionID, err = reqBytes(t, 3, 16); err != nil {
		return s, err
	}
	s.ResponderResumeMIC, err = reqBytes(t, 4, 16)
	return s, err
}

// resumeMIC computes an AES-CCM MIC (tag only) over aad under a key
// derived from the shared secret.
func resumeMIC(sharedSecret, salt []byte, info, nonceStr string, aad []byte) ([]byte, error) {
	key, err := HKDFSHA256(sharedSecret, salt, []byte(info), 16)
	if err != nil {
		return nil, err
	}
	// Seal empty plaintext: output is exactly the 16-byte tag.
	return AESCCMSeal(key, []byte(nonceStr), nil, aad, 16)
}

func deriveResumeSessionKeys(state *ResumptionState, sigma1Wire, sigma2Wire, newResumptionID []byte) (*CASESessionKeys, error) {
	transcript := transcriptHash(sigma1Wire, sigma2Wire)
	salt := append(append([]byte(nil), state.IPK...), transcript...)
	keys, err := HKDFSHA256(state.SharedSecret, salt, []byte("SessionKeys"), 48)
	if err != nil {
		return nil, err
	}
	rotated, err := HKDFSHA256(state.SharedSecret, transcript, []byte("Resumption"), 32)
	if err != nil {
		return nil, err
	}
	return &CASESessionKeys{
		I2RKey: keys[:16], R2IKey: keys[16:32], AttestationChallenge: keys[32:48],
		ResumptionID: newResumptionID, ResumptionSharedSecret: rotated,
	}, nil
}

// ResumeInitiator drives the initiator side of abbreviated
// resumption.
type ResumeInitiator struct {
	state      *ResumptionState
	sessionID  uint16
	rand       io.Reader
	sigma1Wire []byte
}

// NewResumeInitiator validates the stored state.
func NewResumeInitiator(state *ResumptionState, sessionID uint16, randSrc io.Reader) (*ResumeInitiator, error) {
	if state == nil || len(state.ResumptionID) != 16 || len(state.SharedSecret) != 32 || len(state.IPK) != 16 {
		return nil, fmt.Errorf("%w: invalid resumption state", kernel.ErrMalformed)
	}
	return &ResumeInitiator{state: state, sessionID: sessionID, rand: randSrc}, nil
}

// Start builds the resume Sigma1 (resumption id + MIC). The
// destination-id function works as in CASEInitiator.Start; the
// ephemeral key is fresh but unused for key derivation in the
// abbreviated exchange (kept for wire-shape compatibility).
func (r *ResumeInitiator) Start(destinationID func(initiatorRandom []byte) ([]byte, error)) (Sigma1, []byte, error) {
	random, err := randomBytes(r.rand, 32)
	if err != nil {
		return Sigma1{}, nil, err
	}
	destID, err := destinationID(random)
	if err != nil {
		return Sigma1{}, nil, err
	}
	_, ephPub, err := GenerateP256KeyPair(r.rand)
	if err != nil {
		return Sigma1{}, nil, err
	}
	sigma1 := Sigma1{
		InitiatorRandom:    random,
		InitiatorSessionID: r.sessionID,
		DestinationID:      destID,
		InitiatorEphPubKey: ephPub,
		ResumptionID:       r.state.ResumptionID,
	}
	withoutMIC, err := EncodeSigma1(sigma1)
	if err != nil {
		return Sigma1{}, nil, err
	}
	mic, err := resumeMIC(r.state.SharedSecret, random, "Sigma1_Resume", "NCASE_Sigma1N", withoutMIC)
	if err != nil {
		return Sigma1{}, nil, err
	}
	sigma1.InitiatorResumeMIC = mic
	wire, err := EncodeSigma1(sigma1)
	if err != nil {
		return Sigma1{}, nil, err
	}
	r.sigma1Wire = wire
	return sigma1, wire, nil
}

// ProcessSigma2Resume verifies the responder MIC and derives the
// new session keys (with rotated resumption state).
func (r *ResumeInitiator) ProcessSigma2Resume(wire []byte) (*CASESessionKeys, error) {
	if r.sigma1Wire == nil {
		return nil, fmt.Errorf("%w: resume initiator not started", kernel.ErrMalformed)
	}
	sigma2, err := DecodeSigma2Resume(wire)
	if err != nil {
		return nil, err
	}
	withoutMIC := sigma2
	withoutMIC.ResponderResumeMIC = make([]byte, 16)
	withoutMICWire, err := EncodeSigma2Resume(withoutMIC)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte(nil), r.sigma1Wire...), withoutMICWire...)
	want, err := resumeMIC(r.state.SharedSecret, sigma2.ResponderRandom, "Sigma2_Resume", "NCASE_Sigma2N", aad)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(want, sigma2.ResponderResumeMIC) != 1 {
		return nil, fmt.Errorf("%w: responder resume MIC verification failed", kernel.ErrMalformed)
	}
	return deriveResumeSessionKeys(r.state, r.sigma1Wire, wire, sigma2.NewResumptionID)
}

// ResumeResponder drives the responder side. Lookup finds the
// stored state by resumption id.
type ResumeResponder struct {
	Lookup    func(resumptionID []byte) (*ResumptionState, error)
	SessionID uint16
	Rand      io.Reader
}

// ProcessSigma1Resume verifies a resume Sigma1 and returns
// Sigma2_Resume wire bytes plus the new session keys.
func (r *ResumeResponder) ProcessSigma1Resume(sigma1Wire []byte) ([]byte, *CASESessionKeys, error) {
	sigma1, err := DecodeSigma1(sigma1Wire)
	if err != nil {
		return nil, nil, err
	}
	if len(sigma1.ResumptionID) != 16 || len(sigma1.InitiatorResumeMIC) != 16 {
		return nil, nil, fmt.Errorf("%w: Sigma1 carries no resumption id/MIC", kernel.ErrMalformed)
	}
	if r.Lookup == nil {
		return nil, nil, fmt.Errorf("%w: resume responder without lookup", kernel.ErrMalformed)
	}
	state, err := r.Lookup(sigma1.ResumptionID)
	if err != nil {
		return nil, nil, err
	}
	if state == nil || !bytes.Equal(state.ResumptionID, sigma1.ResumptionID) {
		return nil, nil, fmt.Errorf("%w: unknown resumption id", kernel.ErrMalformed)
	}
	withoutMIC := sigma1
	withoutMIC.InitiatorResumeMIC = nil
	withoutMICWire, err := EncodeSigma1(withoutMIC)
	if err != nil {
		return nil, nil, err
	}
	want, err := resumeMIC(state.SharedSecret, sigma1.InitiatorRandom, "Sigma1_Resume", "NCASE_Sigma1N", withoutMICWire)
	if err != nil {
		return nil, nil, err
	}
	if subtle.ConstantTimeCompare(want, sigma1.InitiatorResumeMIC) != 1 {
		return nil, nil, fmt.Errorf("%w: initiator resume MIC verification failed", kernel.ErrMalformed)
	}
	responderRandom, err := randomBytes(r.Rand, 32)
	if err != nil {
		return nil, nil, err
	}
	newResumptionID, err := randomBytes(r.Rand, 16)
	if err != nil {
		return nil, nil, err
	}
	sigma2 := Sigma2Resume{
		ResponderRandom:    responderRandom,
		ResponderSessionID: r.SessionID,
		NewResumptionID:    newResumptionID,
		ResponderResumeMIC: make([]byte, 16),
	}
	withoutMICWire2, err := EncodeSigma2Resume(sigma2)
	if err != nil {
		return nil, nil, err
	}
	aad := append(append([]byte(nil), sigma1Wire...), withoutMICWire2...)
	mic, err := resumeMIC(state.SharedSecret, responderRandom, "Sigma2_Resume", "NCASE_Sigma2N", aad)
	if err != nil {
		return nil, nil, err
	}
	sigma2.ResponderResumeMIC = mic
	wire, err := EncodeSigma2Resume(sigma2)
	if err != nil {
		return nil, nil, err
	}
	keys, err := deriveResumeSessionKeys(state, sigma1Wire, wire, newResumptionID)
	if err != nil {
		return nil, nil, err
	}
	return wire, keys, nil
}
