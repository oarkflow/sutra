package ble

// SMP pairing state machine subset (Bluetooth Core Spec Vol 3
// Part H §2.3): Just Works, Passkey Entry and Numeric Comparison
// association models, over both LE legacy pairing (TK + c1/s1
// confirm/random exchange) and LE Secure Connections (P-256 ECDH,
// f4 confirm, f5 MacKey/LTK, f6 DHKey check, g2 numeric value,
// 20-round passkey bit exchange), followed by phase-3 key
// distribution (LTK/EDIV/Rand, IRK/identity address, CSRK) and
// optional bonding-store persistence.
//
// Byte order: config addresses and all key material are display
// order (most significant octet first, as in smpcrypto.go); SMP
// wire values are little-endian and reversed at the boundary.
//
// Honest limits: no OOB association model, no link encryption
// start (HCI LE Start Encryption is the bearer's job — phase 3
// here runs immediately after STK/LTK derivation), no pairing
// timeout/repeated-attempts policy, and the numeric-comparison
// user confirmation is a callback/synchronous step, not a UI.

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/oarkflow/sutra/kernel"
)

// AssociationModel is the SMP association model.
type AssociationModel int

const (
	AssociationJustWorks AssociationModel = iota
	AssociationPasskeyEntry
	AssociationNumericComparison
	AssociationOOB
)

func (m AssociationModel) String() string {
	switch m {
	case AssociationJustWorks:
		return "just-works"
	case AssociationPasskeyEntry:
		return "passkey-entry"
	case AssociationNumericComparison:
		return "numeric-comparison"
	case AssociationOOB:
		return "oob"
	}
	return "unknown"
}

// SelectAssociationModel picks the model from IO capabilities and
// whether MITM protection is required (Part H Table 2.8, LE Secure
// Connections; for legacy pairing Numeric Comparison degrades to
// Just Works — pass secureConnections=false).
func SelectAssociationModel(initiatorIO, responderIO byte, mitm, secureConnections bool) AssociationModel {
	if !mitm {
		return AssociationJustWorks
	}
	// Rows: initiator, columns: responder.
	// IO order: DisplayOnly, DisplayYesNo, KeyboardOnly,
	// NoInputNoOutput, KeyboardDisplay.
	const (
		jw = AssociationJustWorks
		pk = AssociationPasskeyEntry
		nc = AssociationNumericComparison
	)
	table := [5][5]AssociationModel{
		{jw, jw, pk, jw, pk}, // DisplayOnly
		{jw, nc, pk, jw, nc}, // DisplayYesNo
		{pk, pk, pk, jw, pk}, // KeyboardOnly
		{jw, jw, jw, jw, jw}, // NoInputNoOutput
		{pk, nc, pk, jw, nc}, // KeyboardDisplay
	}
	if initiatorIO > IOCapKeyboardDisplay || responderIO > IOCapKeyboardDisplay {
		return AssociationJustWorks
	}
	model := table[initiatorIO][responderIO]
	if model == AssociationNumericComparison && !secureConnections {
		return AssociationJustWorks
	}
	return model
}

// PairingConfig configures one side of a pairing session.
type PairingConfig struct {
	Initiator bool
	// IOCapability, OOBDataFlag, AuthReq as in the Pairing
	// Request/Response. AuthReq MITM/SC/bonding bits drive model
	// selection and phase 3.
	IOCapability byte
	AuthReq      byte
	// AddressType / Address: own identity address, display order.
	AddressType byte
	Address     [6]byte
	// PeerAddressType / PeerAddress: peer identity address if
	// known in advance (used for the bond record; the confirm
	// exchange uses the addresses as configured on both sides —
	// set them consistently).
	PeerAddressType byte
	PeerAddress     [6]byte
	// MaxEncryptionKeySize 7..16 (0 = 16).
	MaxEncryptionKeySize byte
	// Key distribution flags this side wants to send/receive.
	InitiatorKeyDist byte
	ResponderKeyDist byte
	// Passkey for Passkey Entry (0..999999). When nil and this
	// side has a display, a passkey is generated and exposed via
	// DisplayedPasskey; the peer side must be given the same
	// value (RunPairing wires this up when exactly one side has
	// a passkey set).
	Passkey *uint32
	// ConfirmNumeric, when set, is called with the 6-digit value
	// during Numeric Comparison; returning false aborts pairing.
	// When nil, pairing pauses until ConfirmNumericValue is
	// called on the session.
	ConfirmNumeric func(value uint32) bool
	// Own LTK/IRK/CSRK to distribute in phase 3 (generated when
	// nil and distribution is enabled).
	LTK, IRK, CSRK []byte
	EDIV           uint16
	RandValue      []byte // 8-byte legacy Rand
	// Store, when set and bonding was negotiated, persists the
	// resulting bond.
	Store BondingStore
	Rand  io.Reader
}

// PairingResult is the outcome of a completed pairing.
type PairingResult struct {
	Model             AssociationModel
	SecureConnections bool
	Authenticated     bool   // MITM-protected model
	STK               []byte // legacy only
	LTK               []byte // SC: derived; legacy: peer-distributed (== PeerLTK)
	OwnLTK            []byte // legacy: LTK this side distributed
	MacKey            []byte // SC only
	KeySize           byte
	// Peer-distributed keys (phase 3), display order.
	PeerLTK          []byte
	PeerEDIV         uint16
	PeerRand         []byte
	PeerIRK          []byte
	PeerIdentityType byte
	PeerIdentity     [6]byte
	PeerCSRK         []byte
	Bonded           bool
}

type pairingState int

const (
	pairIdle pairingState = iota
	pairWaitPairingResponse
	pairWaitPublicKey
	pairWaitConfirm
	pairWaitRandom
	pairWaitNumericConfirm
	pairWaitDHKeyCheck
	pairWaitKeyDistribution
	pairDone
	pairFailed
)

// PairingSession is one side of an SMP pairing exchange. The
// initiator calls Start; both sides feed received PDUs to Handle
// and send back the returned PDUs, until Done or Failed.
type PairingSession struct {
	cfg   PairingConfig
	state pairingState
	err   error

	ownRequest  []byte // pairing request/response PDU we sent
	peerRequest []byte
	peerIO      byte
	peerAuthReq byte
	model       AssociationModel
	sc          bool
	bonding     bool
	keySize     byte

	tk         []byte
	passkey    uint32
	passkeySet bool
	displayed  *uint32

	ownRandom   []byte
	peerRandom  []byte
	peerConfirm []byte

	// LE Secure Connections
	ecdhPriv     *ecdh.PrivateKey
	ownPubX      []byte
	ownPubY      []byte
	peerPubX     []byte
	peerPubY     []byte
	dhKey        []byte
	macKey       []byte
	ltk          []byte
	numeric      uint32
	numericOK    bool
	passkeyRound int

	result *PairingResult
	// phase-3 expectations
	expectPeerKeys []byte // SMP codes still expected from peer
	sentOwnKeys    bool
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[len(b)-1-i] = v
	}
	return out
}

func (s *PairingSession) randBytes(n int) ([]byte, error) {
	r := s.cfg.Rand
	if r == nil {
		r = rand.Reader
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// NewPairingSession validates cfg and returns a session.
func NewPairingSession(cfg PairingConfig) (*PairingSession, error) {
	if cfg.IOCapability > IOCapKeyboardDisplay {
		return nil, fmt.Errorf("%w: IO capability %d", kernel.ErrMalformed, cfg.IOCapability)
	}
	if cfg.MaxEncryptionKeySize == 0 {
		cfg.MaxEncryptionKeySize = 16
	}
	if cfg.MaxEncryptionKeySize < 7 || cfg.MaxEncryptionKeySize > 16 {
		return nil, fmt.Errorf("%w: max key size %d", kernel.ErrMalformed, cfg.MaxEncryptionKeySize)
	}
	if cfg.Passkey != nil && *cfg.Passkey > 999999 {
		return nil, fmt.Errorf("%w: passkey %d out of range", kernel.ErrMalformed, *cfg.Passkey)
	}
	return &PairingSession{cfg: cfg, state: pairIdle}, nil
}

// Done / Failed / Result / Model accessors.
func (s *PairingSession) Done() bool { return s.state == pairDone }
func (s *PairingSession) Failed() error {
	if s.state == pairFailed {
		return s.err
	}
	return nil
}
func (s *PairingSession) Result() *PairingResult  { return s.result }
func (s *PairingSession) Model() AssociationModel { return s.model }

// DisplayedPasskey returns the generated passkey to show the user
// (passkey entry with a display), once pairing has started.
func (s *PairingSession) DisplayedPasskey() (uint32, bool) {
	if s.displayed == nil {
		return 0, false
	}
	return *s.displayed, true
}

// NumericComparisonValue returns the 6-digit value to compare,
// once computed.
func (s *PairingSession) NumericComparisonValue() (uint32, bool) {
	return s.numeric, s.numericOK
}

func (s *PairingSession) fail(reason byte, err error) ([][]byte, error) {
	s.state = pairFailed
	s.err = err
	failed, encErr := EncodeSMP(&SMPMessage{Code: SMPCodePairingFailed, Reason: reason})
	if encErr != nil {
		return nil, err
	}
	return [][]byte{failed}, err
}

func (s *PairingSession) pairingPDU(code byte) ([]byte, error) {
	return EncodeSMP(&SMPMessage{
		Code: code, IOCapability: s.cfg.IOCapability, OOBDataFlag: 0,
		AuthReq: s.cfg.AuthReq, MaxEncryptionKeySize: s.cfg.MaxEncryptionKeySize,
		InitiatorKeyDist: s.cfg.InitiatorKeyDist, ResponderKeyDist: s.cfg.ResponderKeyDist,
	})
}

// Start begins pairing on the initiator side (Pairing Request).
func (s *PairingSession) Start() ([][]byte, error) {
	if !s.cfg.Initiator {
		return nil, fmt.Errorf("%w: only the initiator starts pairing", kernel.ErrMalformed)
	}
	if s.state != pairIdle {
		return nil, fmt.Errorf("%w: pairing already started", kernel.ErrMalformed)
	}
	pdu, err := s.pairingPDU(SMPCodePairingRequest)
	if err != nil {
		return nil, err
	}
	s.ownRequest = pdu
	s.state = pairWaitPairingResponse
	return [][]byte{pdu}, nil
}

// setupAfterPairingExchange computes model/SC/bonding/key size and
// the TK/passkey once both pairing PDUs are known.
func (s *PairingSession) setupAfterPairingExchange(peer *SMPMessage) error {
	s.peerIO = peer.IOCapability
	s.peerAuthReq = peer.AuthReq
	initIO, respIO := s.cfg.IOCapability, peer.IOCapability
	if !s.cfg.Initiator {
		initIO, respIO = peer.IOCapability, s.cfg.IOCapability
	}
	mitm := s.cfg.AuthReq&AuthMITM != 0 || peer.AuthReq&AuthMITM != 0
	s.sc = s.cfg.AuthReq&AuthSecureConnection != 0 && peer.AuthReq&AuthSecureConnection != 0
	s.model = SelectAssociationModel(initIO, respIO, mitm, s.sc)
	s.bonding = s.cfg.AuthReq&0x03 == AuthBonding && peer.AuthReq&0x03 == AuthBonding
	s.keySize = s.cfg.MaxEncryptionKeySize
	if peer.MaxEncryptionKeySize < s.keySize {
		s.keySize = peer.MaxEncryptionKeySize
	}
	// Passkey resolution.
	if s.model == AssociationPasskeyEntry {
		switch {
		case s.cfg.Passkey != nil:
			s.passkey, s.passkeySet = *s.cfg.Passkey, true
			if s.cfg.IOCapability == IOCapDisplayOnly || s.cfg.IOCapability == IOCapKeyboardDisplay {
				v := s.passkey
				s.displayed = &v
			}
		case s.cfg.IOCapability == IOCapDisplayOnly || s.cfg.IOCapability == IOCapKeyboardDisplay:
			raw, err := s.randBytes(3)
			if err != nil {
				return err
			}
			v := (uint32(raw[0])<<16 | uint32(raw[1])<<8 | uint32(raw[2])) % 1000000
			s.passkey, s.passkeySet = v, true
			s.displayed = &v
		default:
			return fmt.Errorf("%w: passkey entry needs a passkey on the keyboard side", kernel.ErrMalformed)
		}
	}
	if !s.sc {
		if s.model == AssociationPasskeyEntry {
			tk, err := TemporaryKeyFromPasskey(s.passkey)
			if err != nil {
				return err
			}
			s.tk = tk
		} else {
			s.tk = make([]byte, 16) // Just Works TK = 0
		}
	}
	return nil
}

func (s *PairingSession) initiatorAddr() (byte, []byte) {
	if s.cfg.Initiator {
		return s.cfg.AddressType, s.cfg.Address[:]
	}
	return s.cfg.PeerAddressType, s.cfg.PeerAddress[:]
}

func (s *PairingSession) responderAddr() (byte, []byte) {
	if s.cfg.Initiator {
		return s.cfg.PeerAddressType, s.cfg.PeerAddress[:]
	}
	return s.cfg.AddressType, s.cfg.Address[:]
}

func (s *PairingSession) preqPres() (preq, pres []byte) {
	if s.cfg.Initiator {
		return s.ownRequest, s.peerRequest
	}
	return s.peerRequest, s.ownRequest
}

// legacyConfirm computes c1 for the given random (display order).
func (s *PairingSession) legacyConfirm(random []byte) ([]byte, error) {
	preq, pres := s.preqPres()
	iat, ia := s.initiatorAddr()
	rat, ra := s.responderAddr()
	return ConfirmC1(s.tk, random, preq, pres, iat, ia, rat, ra)
}

func (s *PairingSession) encodeValuePDU(code byte, displayValue []byte) ([]byte, error) {
	return EncodeSMP(&SMPMessage{Code: code, Value: reverseBytes(displayValue)})
}

// beginPhase2 starts the confirm/public-key exchange after the
// pairing request/response exchange.
func (s *PairingSession) beginPhase2() ([][]byte, error) {
	if s.sc {
		priv, err := ecdh.P256().GenerateKey(s.randReader())
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.ecdhPriv = priv
		pub := priv.PublicKey().Bytes() // 0x04 || X || Y
		s.ownPubX, s.ownPubY = pub[1:33], pub[33:65]
		// Wire: X and Y little-endian.
		wire := append(reverseBytes(s.ownPubX), reverseBytes(s.ownPubY)...)
		pdu, err := EncodeSMP(&SMPMessage{Code: SMPCodePairingPublicKey, Value: wire})
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.state = pairWaitPublicKey
		return [][]byte{pdu}, nil
	}
	// Legacy: initiator sends Confirm first.
	random, err := s.randBytes(16)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.ownRandom = random
	if s.cfg.Initiator {
		confirm, err := s.legacyConfirm(random)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		pdu, err := s.encodeValuePDU(SMPCodePairingConfirm, confirm)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.state = pairWaitConfirm
		return [][]byte{pdu}, nil
	}
	s.state = pairWaitConfirm
	return nil, nil
}

func (s *PairingSession) randReader() io.Reader {
	if s.cfg.Rand != nil {
		return s.cfg.Rand
	}
	return rand.Reader
}

// Handle consumes one SMP PDU from the peer and returns PDUs to
// send back (possibly none, possibly several in phase 3).
func (s *PairingSession) Handle(pdu []byte) ([][]byte, error) {
	msg, err := DecodeSMP(pdu)
	if err != nil {
		return nil, err
	}
	if msg.Code == SMPCodePairingFailed {
		s.state = pairFailed
		s.err = fmt.Errorf("ble: peer pairing failed, reason %#02x", msg.Reason)
		return nil, s.err
	}
	switch s.state {
	case pairIdle:
		if s.cfg.Initiator || msg.Code != SMPCodePairingRequest {
			return s.fail(FailCommandNotSupport,
				fmt.Errorf("%w: unexpected SMP code %#02x before pairing", kernel.ErrMalformed, msg.Code))
		}
		s.peerRequest = append([]byte(nil), pdu...)
		resp, err := s.pairingPDU(SMPCodePairingResponse)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.ownRequest = resp
		if err := s.setupAfterPairingExchange(msg); err != nil {
			return s.fail(FailUnspecified, err)
		}
		out, err := s.beginPhase2()
		if err != nil {
			return out, err
		}
		return append([][]byte{resp}, out...), nil
	case pairWaitPairingResponse:
		if msg.Code != SMPCodePairingResponse {
			return s.fail(FailCommandNotSupport,
				fmt.Errorf("%w: expected pairing response, got %#02x", kernel.ErrMalformed, msg.Code))
		}
		s.peerRequest = append([]byte(nil), pdu...)
		if err := s.setupAfterPairingExchange(msg); err != nil {
			return s.fail(FailUnspecified, err)
		}
		return s.beginPhase2()
	case pairWaitPublicKey:
		return s.handlePublicKey(msg)
	case pairWaitConfirm:
		return s.handleConfirm(msg)
	case pairWaitRandom:
		return s.handleRandom(msg)
	case pairWaitDHKeyCheck:
		return s.handleDHKeyCheck(msg)
	case pairWaitKeyDistribution:
		return s.handleKeyDistribution(msg)
	case pairWaitNumericConfirm:
		return s.fail(FailNumericComparison,
			fmt.Errorf("%w: PDU received while awaiting numeric confirmation", kernel.ErrMalformed))
	}
	return s.fail(FailCommandNotSupport,
		fmt.Errorf("%w: SMP code %#02x in state %d", kernel.ErrMalformed, msg.Code, s.state))
}

func (s *PairingSession) handlePublicKey(msg *SMPMessage) ([][]byte, error) {
	if msg.Code != SMPCodePairingPublicKey {
		return s.fail(FailCommandNotSupport,
			fmt.Errorf("%w: expected pairing public key, got %#02x", kernel.ErrMalformed, msg.Code))
	}
	s.peerPubX = reverseBytes(msg.Value[:32])
	s.peerPubY = reverseBytes(msg.Value[32:])
	peerPub, err := ecdh.P256().NewPublicKey(append([]byte{0x04}, append(append([]byte(nil), s.peerPubX...), s.peerPubY...)...))
	if err != nil {
		return s.fail(FailInvalidParameters, fmt.Errorf("ble: peer public key: %w", err))
	}
	dh, err := s.ecdhPriv.ECDH(peerPub)
	if err != nil {
		return s.fail(FailInvalidParameters, err)
	}
	s.dhKey = dh
	return s.scNextRound()
}

// scConfirmValue computes the f4 confirm for this round (initiator
// side; the responder only verifies in Just Works/Numeric, and in
// Passkey Entry the responder also confirms each round — see
// scNextRound/handleConfirm).
func (s *PairingSession) scConfirmValue(random []byte, z byte) ([]byte, error) {
	if s.cfg.Initiator {
		return ConfirmF4(s.ownPubX, s.peerPubX, random, z)
	}
	return ConfirmF4(s.peerPubX, s.ownPubX, random, z)
}

func (s *PairingSession) passkeyBit(round int) byte {
	return byte((s.passkey >> round) & 1)
}

// scNextRound advances the SC confirm/random exchange. Just Works
// and Numeric Comparison: initiator Confirm, responder Random,
// initiator Random. Passkey Entry: 20 rounds of
// initiator Confirm, responder Random, initiator Random (each
// confirm commits to that round's passkey bit).
func (s *PairingSession) scNextRound() ([][]byte, error) {
	random, err := s.randBytes(16)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.ownRandom = random
	if s.cfg.Initiator {
		z := byte(0)
		if s.model == AssociationPasskeyEntry {
			z = 0x80 | s.passkeyBit(s.passkeyRound)
		}
		confirm, err := s.scConfirmValue(random, z)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		pdu, err := s.encodeValuePDU(SMPCodePairingConfirm, confirm)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.state = pairWaitRandom // responder sends Random next
		return [][]byte{pdu}, nil
	}
	// Responder waits for the initiator's Confirm.
	s.state = pairWaitConfirm
	return nil, nil
}

func (s *PairingSession) handleConfirm(msg *SMPMessage) ([][]byte, error) {
	if msg.Code != SMPCodePairingConfirm {
		return s.fail(FailCommandNotSupport,
			fmt.Errorf("%w: expected pairing confirm, got %#02x", kernel.ErrMalformed, msg.Code))
	}
	s.peerConfirm = reverseBytes(msg.Value)
	if s.sc {
		// Responder: reply with our Random.
		random, err := s.randBytes(16)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.ownRandom = random
		pdu, err := s.encodeValuePDU(SMPCodePairingRandom, random)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.state = pairWaitRandom
		return [][]byte{pdu}, nil
	}
	// Legacy.
	if s.cfg.Initiator {
		// Responder's confirm received; send our Random.
		pdu, err := s.encodeValuePDU(SMPCodePairingRandom, s.ownRandom)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.state = pairWaitRandom
		return [][]byte{pdu}, nil
	}
	// Responder: send our Confirm, then wait for initiator Random.
	confirm, err := s.legacyConfirm(s.ownRandom)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	pdu, err := s.encodeValuePDU(SMPCodePairingConfirm, confirm)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.state = pairWaitRandom
	return [][]byte{pdu}, nil
}

func (s *PairingSession) handleRandom(msg *SMPMessage) ([][]byte, error) {
	if msg.Code != SMPCodePairingRandom {
		return s.fail(FailCommandNotSupport,
			fmt.Errorf("%w: expected pairing random, got %#02x", kernel.ErrMalformed, msg.Code))
	}
	s.peerRandom = reverseBytes(msg.Value)
	if s.sc {
		return s.scHandleRandom()
	}
	// Legacy: verify peer confirm against peer random.
	want, err := s.legacyConfirm(s.peerRandom)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	if subtle.ConstantTimeCompare(want, s.peerConfirm) != 1 {
		reason := byte(FailConfirmValue)
		if s.model == AssociationPasskeyEntry {
			reason = FailPasskeyEntry
		}
		return s.fail(reason, fmt.Errorf("ble: legacy pairing confirm verification failed"))
	}
	if !s.cfg.Initiator {
		// Responder sends its Random after verifying.
		pdu, err := s.encodeValuePDU(SMPCodePairingRandom, s.ownRandom)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		out, err := s.finishLegacy()
		if err != nil {
			return out, err
		}
		return append([][]byte{pdu}, out...), nil
	}
	return s.finishLegacy()
}

func (s *PairingSession) finishLegacy() ([][]byte, error) {
	srand, mrand := s.peerRandom, s.ownRandom
	if !s.cfg.Initiator {
		srand, mrand = s.ownRandom, s.peerRandom
	}
	stk, err := DeriveSTK(s.tk, srand, mrand)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.result = &PairingResult{
		Model: s.model, Authenticated: s.model != AssociationJustWorks,
		STK: stk, KeySize: s.keySize,
	}
	return s.beginKeyDistribution()
}

func (s *PairingSession) scHandleRandom() ([][]byte, error) {
	if s.cfg.Initiator {
		// Responder Random received: send our Random. (Our
		// confirm was already sent; the responder verifies it.)
		pdu, err := s.encodeValuePDU(SMPCodePairingRandom, s.ownRandom)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		out, err := s.scAfterRandoms()
		if err != nil {
			return out, err
		}
		return append([][]byte{pdu}, out...), nil
	}
	// Responder: initiator Random received; verify its confirm.
	z := byte(0)
	if s.model == AssociationPasskeyEntry {
		z = 0x80 | s.passkeyBit(s.passkeyRound)
	}
	want, err := s.scConfirmValue(s.peerRandom, z)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	if subtle.ConstantTimeCompare(want, s.peerConfirm) != 1 {
		reason := byte(FailConfirmValue)
		if s.model == AssociationPasskeyEntry {
			reason = FailPasskeyEntry
		}
		return s.fail(reason, fmt.Errorf("ble: SC pairing confirm verification failed (round %d)", s.passkeyRound))
	}
	return s.scAfterRandoms()
}

// scAfterRandoms runs after one confirm/random round: next
// passkey round, numeric comparison, or DHKey check.
func (s *PairingSession) scAfterRandoms() ([][]byte, error) {
	if s.model == AssociationPasskeyEntry && s.passkeyRound < 19 {
		s.passkeyRound++
		return s.scNextRound()
	}
	// Derive MacKey/LTK from the final randoms.
	na, nb := s.ownRandom, s.peerRandom
	if !s.cfg.Initiator {
		na, nb = s.peerRandom, s.ownRandom
	}
	iat, ia := s.initiatorAddr()
	rat, ra := s.responderAddr()
	a1 := append([]byte{iat}, ia...)
	a2 := append([]byte{rat}, ra...)
	macKey, ltk, err := DeriveKeysF5(s.dhKey, na, nb, a1, a2)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.macKey, s.ltk = macKey, ltk
	if s.model == AssociationNumericComparison {
		initX, respX := s.ownPubX, s.peerPubX
		if !s.cfg.Initiator {
			initX, respX = s.peerPubX, s.ownPubX
		}
		g2, err := NumericComparisonG2(initX, respX, na, nb)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.numeric, s.numericOK = g2%1000000, true
		if s.cfg.ConfirmNumeric != nil {
			if !s.cfg.ConfirmNumeric(s.numeric) {
				return s.fail(FailNumericComparison,
					fmt.Errorf("ble: numeric comparison rejected by user"))
			}
			return s.scSendDHKeyCheck()
		}
		s.state = pairWaitNumericConfirm
		return nil, nil
	}
	return s.scSendDHKeyCheck()
}

// ConfirmNumericValue completes a paused Numeric Comparison.
// accept=false aborts pairing with Pairing Failed.
func (s *PairingSession) ConfirmNumericValue(accept bool) ([][]byte, error) {
	if s.state != pairWaitNumericConfirm {
		return nil, fmt.Errorf("%w: not awaiting numeric confirmation", kernel.ErrMalformed)
	}
	if !accept {
		return s.fail(FailNumericComparison, fmt.Errorf("ble: numeric comparison rejected by user"))
	}
	return s.scSendDHKeyCheck()
}

func (s *PairingSession) ioCapBytes(initiator bool) []byte {
	if initiator == s.cfg.Initiator {
		return []byte{s.cfg.AuthReq, 0, s.cfg.IOCapability}
	}
	return []byte{s.peerAuthReq, 0, s.peerIO}
}

// dhKeyCheck computes f6 for one side. r is the passkey as a
// 128-bit value for Passkey Entry, zero otherwise.
func (s *PairingSession) dhKeyCheck(senderInitiator bool) ([]byte, error) {
	na, nb := s.ownRandom, s.peerRandom
	if !s.cfg.Initiator {
		na, nb = s.peerRandom, s.ownRandom
	}
	n1, n2 := na, nb
	if !senderInitiator {
		n1, n2 = nb, na
	}
	r := make([]byte, 16)
	if s.model == AssociationPasskeyEntry {
		tk, err := TemporaryKeyFromPasskey(s.passkey)
		if err != nil {
			return nil, err
		}
		r = tk
	}
	iat, ia := s.initiatorAddr()
	rat, ra := s.responderAddr()
	a1 := append([]byte{iat}, ia...)
	a2 := append([]byte{rat}, ra...)
	if !senderInitiator {
		a1, a2 = a2, a1
	}
	return DHKeyCheckF6(s.macKey, n1, n2, r, s.ioCapBytes(senderInitiator), a1, a2)
}

func (s *PairingSession) scSendDHKeyCheck() ([][]byte, error) {
	// Responder sends its DHKey check first; the initiator sends
	// after verifying the responder's.
	if s.cfg.Initiator {
		s.state = pairWaitDHKeyCheck
		return nil, nil
	}
	check, err := s.dhKeyCheck(false)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	pdu, err := s.encodeValuePDU(SMPCodePairingDHKeyCheck, check)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	s.state = pairWaitDHKeyCheck
	return [][]byte{pdu}, nil
}

func (s *PairingSession) handleDHKeyCheck(msg *SMPMessage) ([][]byte, error) {
	if msg.Code != SMPCodePairingDHKeyCheck {
		return s.fail(FailCommandNotSupport,
			fmt.Errorf("%w: expected DHKey check, got %#02x", kernel.ErrMalformed, msg.Code))
	}
	peerCheck := reverseBytes(msg.Value)
	want, err := s.dhKeyCheck(!s.cfg.Initiator)
	if err != nil {
		return s.fail(FailUnspecified, err)
	}
	if subtle.ConstantTimeCompare(want, peerCheck) != 1 {
		return s.fail(FailDHKeyCheck, fmt.Errorf("ble: DHKey check verification failed"))
	}
	s.result = &PairingResult{
		Model: s.model, SecureConnections: true,
		Authenticated: s.model != AssociationJustWorks,
		LTK:           s.ltk, MacKey: s.macKey, KeySize: s.keySize,
	}
	if s.cfg.Initiator {
		check, err := s.dhKeyCheck(true)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		pdu, err := s.encodeValuePDU(SMPCodePairingDHKeyCheck, check)
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		out, err := s.beginKeyDistribution()
		if err != nil {
			return out, err
		}
		return append([][]byte{pdu}, out...), nil
	}
	return s.beginKeyDistribution()
}

// --- phase 3: key distribution -----------------------------------------

func (s *PairingSession) ownDistFlags() byte {
	if s.cfg.Initiator {
		return s.cfg.InitiatorKeyDist
	}
	return s.cfg.ResponderKeyDist
}

func (s *PairingSession) peerDistFlags() byte {
	if s.cfg.Initiator {
		return s.cfg.ResponderKeyDist
	}
	return s.cfg.InitiatorKeyDist
}

// distributionCodes lists the SMP codes a side with these flags
// sends, in spec order. Legacy LTK distribution only applies to
// legacy pairing; SC LTK is derived, never distributed.
func (s *PairingSession) distributionCodes(flags byte) []byte {
	var codes []byte
	if flags&KeyDistEncKey != 0 && !s.sc {
		codes = append(codes, SMPCodeEncryptionInformation, SMPCodeMasterIdentification)
	}
	if flags&KeyDistIDKey != 0 {
		codes = append(codes, SMPCodeIdentityInformation, SMPCodeIdentityAddressInfo)
	}
	if flags&KeyDistSignKey != 0 {
		codes = append(codes, SMPCodeSigningInformation)
	}
	return codes
}

func (s *PairingSession) ownKeyPDUs() ([][]byte, error) {
	flags := s.ownDistFlags()
	var out [][]byte
	gen := func(existing []byte) ([]byte, error) {
		if len(existing) == 16 {
			return existing, nil
		}
		return s.randBytes(16)
	}
	if flags&KeyDistEncKey != 0 && !s.sc {
		ltk, err := gen(s.cfg.LTK)
		if err != nil {
			return nil, err
		}
		s.result.OwnLTK = ltk
		pdu, err := s.encodeValuePDU(SMPCodeEncryptionInformation, ltk)
		if err != nil {
			return nil, err
		}
		out = append(out, pdu)
		randVal := s.cfg.RandValue
		if len(randVal) != 8 {
			var err error
			randVal, err = s.randBytes(8)
			if err != nil {
				return nil, err
			}
		}
		pdu, err = EncodeSMP(&SMPMessage{Code: SMPCodeMasterIdentification, EDIV: s.cfg.EDIV, Rand: reverseBytes(randVal)})
		if err != nil {
			return nil, err
		}
		out = append(out, pdu)
	}
	if flags&KeyDistIDKey != 0 {
		irk, err := gen(s.cfg.IRK)
		if err != nil {
			return nil, err
		}
		pdu, err := s.encodeValuePDU(SMPCodeIdentityInformation, irk)
		if err != nil {
			return nil, err
		}
		out = append(out, pdu)
		pdu, err = EncodeSMP(&SMPMessage{Code: SMPCodeIdentityAddressInfo,
			AddressType: s.cfg.AddressType, Address: reverseBytes(s.cfg.Address[:])})
		if err != nil {
			return nil, err
		}
		out = append(out, pdu)
	}
	if flags&KeyDistSignKey != 0 {
		csrk, err := gen(s.cfg.CSRK)
		if err != nil {
			return nil, err
		}
		pdu, err := s.encodeValuePDU(SMPCodeSigningInformation, csrk)
		if err != nil {
			return nil, err
		}
		out = append(out, pdu)
	}
	return out, nil
}

// beginKeyDistribution: the responder distributes first, then the
// initiator. With no distribution on either side, pairing is done.
func (s *PairingSession) beginKeyDistribution() ([][]byte, error) {
	s.expectPeerKeys = s.distributionCodes(s.peerDistFlags())
	if !s.bonding {
		// No bonding: no key distribution in this subset.
		s.expectPeerKeys = nil
		return s.finishPairing(nil)
	}
	if !s.cfg.Initiator {
		out, err := s.ownKeyPDUs()
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.sentOwnKeys = true
		if len(s.expectPeerKeys) == 0 {
			return s.finishPairing(out)
		}
		s.state = pairWaitKeyDistribution
		return out, nil
	}
	if len(s.expectPeerKeys) == 0 {
		out, err := s.ownKeyPDUs()
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.sentOwnKeys = true
		return s.finishPairing(out)
	}
	s.state = pairWaitKeyDistribution
	return nil, nil
}

func (s *PairingSession) handleKeyDistribution(msg *SMPMessage) ([][]byte, error) {
	if len(s.expectPeerKeys) == 0 || msg.Code != s.expectPeerKeys[0] {
		return s.fail(FailCommandNotSupport,
			fmt.Errorf("%w: unexpected key distribution code %#02x", kernel.ErrMalformed, msg.Code))
	}
	s.expectPeerKeys = s.expectPeerKeys[1:]
	switch msg.Code {
	case SMPCodeEncryptionInformation:
		s.result.PeerLTK = reverseBytes(msg.Value)
		s.result.LTK = s.result.PeerLTK
	case SMPCodeMasterIdentification:
		s.result.PeerEDIV = msg.EDIV
		s.result.PeerRand = reverseBytes(msg.Rand)
	case SMPCodeIdentityInformation:
		s.result.PeerIRK = reverseBytes(msg.Value)
	case SMPCodeIdentityAddressInfo:
		s.result.PeerIdentityType = msg.AddressType
		copy(s.result.PeerIdentity[:], reverseBytes(msg.Address))
	case SMPCodeSigningInformation:
		s.result.PeerCSRK = reverseBytes(msg.Value)
	}
	if len(s.expectPeerKeys) > 0 {
		return nil, nil
	}
	if s.cfg.Initiator && !s.sentOwnKeys {
		out, err := s.ownKeyPDUs()
		if err != nil {
			return s.fail(FailUnspecified, err)
		}
		s.sentOwnKeys = true
		return s.finishPairing(out)
	}
	return s.finishPairing(nil)
}

func (s *PairingSession) finishPairing(out [][]byte) ([][]byte, error) {
	s.result.Bonded = s.bonding
	s.state = pairDone
	if s.bonding && s.cfg.Store != nil {
		addrType, addr := s.cfg.PeerAddressType, s.cfg.PeerAddress
		if s.result.PeerIRK != nil {
			addrType, addr = s.result.PeerIdentityType, s.result.PeerIdentity
		}
		ltk := s.result.LTK
		if s.result.PeerLTK != nil {
			ltk = s.result.PeerLTK
		}
		bond := Bond{
			PeerAddressType: addrType, PeerAddress: addr,
			LTK: ltk, IRK: s.result.PeerIRK, CSRK: s.result.PeerCSRK,
			EDIV: s.result.PeerEDIV, Rand: s.result.PeerRand,
			KeySize: s.keySize, Authenticated: s.result.Authenticated,
			SecureConnections: s.sc,
		}
		if err := s.cfg.Store.Save(bond); err != nil {
			return out, fmt.Errorf("ble: save bond: %w", err)
		}
	}
	return out, nil
}

// RunPairing drives an initiator and responder session against
// each other in-memory until both complete or one fails. When
// exactly one side has a passkey configured (the display side),
// it is copied to the other side, simulating the user typing the
// displayed passkey. Numeric comparison callbacks in the configs
// decide acceptance; without callbacks both sides auto-accept
// only if their displayed values match (checked here).
func RunPairing(initiator, responder *PairingSession) error {
	// Wire displayed passkey to the keyboard side.
	if initiator.cfg.Passkey != nil && responder.cfg.Passkey == nil {
		responder.cfg.Passkey = initiator.cfg.Passkey
	}
	if responder.cfg.Passkey != nil && initiator.cfg.Passkey == nil {
		initiator.cfg.Passkey = responder.cfg.Passkey
	}
	if initiator.cfg.Passkey == nil && responder.cfg.Passkey == nil {
		mitm := initiator.cfg.AuthReq&AuthMITM != 0 || responder.cfg.AuthReq&AuthMITM != 0
		sc := initiator.cfg.AuthReq&AuthSecureConnection != 0 &&
			responder.cfg.AuthReq&AuthSecureConnection != 0
		if SelectAssociationModel(initiator.cfg.IOCapability, responder.cfg.IOCapability, mitm, sc) == AssociationPasskeyEntry {
			raw, err := initiator.randBytes(3)
			if err != nil {
				return err
			}
			v := (uint32(raw[0])<<16 | uint32(raw[1])<<8 | uint32(raw[2])) % 1000000
			initiator.cfg.Passkey = &v
			responder.cfg.Passkey = &v
		}
	}
	msgs, err := initiator.Start()
	if err != nil {
		return err
	}
	// Alternate delivery; each Handle may emit several PDUs.
	queue := msgs
	toResponder := true
	for step := 0; step < 512; step++ {
		if initiator.Done() && responder.Done() {
			return nil
		}
		if len(queue) == 0 {
			// Paused for numeric confirmation?
			progressed := false
			for _, s := range []*PairingSession{initiator, responder} {
				if s.state == pairWaitNumericConfirm {
					iv, _ := initiator.NumericComparisonValue()
					rv, _ := responder.NumericComparisonValue()
					out, err := s.ConfirmNumericValue(iv == rv)
					if err != nil {
						return err
					}
					queue = out
					toResponder = s == initiator
					progressed = true
				}
			}
			if !progressed {
				break
			}
			continue
		}
		var next [][]byte
		for _, msg := range queue {
			var out [][]byte
			var err error
			if toResponder {
				out, err = responder.Handle(msg)
			} else {
				out, err = initiator.Handle(msg)
			}
			if err != nil {
				// Deliver Pairing Failed to the peer so both
				// sides observe the failure, then report.
				for _, failed := range out {
					if toResponder {
						_, _ = initiator.Handle(failed)
					} else {
						_, _ = responder.Handle(failed)
					}
				}
				return err
			}
			next = append(next, out...)
		}
		queue = next
		toResponder = !toResponder
	}
	if initiator.Done() && responder.Done() {
		return nil
	}
	if err := initiator.Failed(); err != nil {
		return err
	}
	if err := responder.Failed(); err != nil {
		return err
	}
	return fmt.Errorf("%w: pairing stalled (initiator done=%v, responder done=%v)",
		kernel.ErrMalformed, initiator.Done(), responder.Done())
}
