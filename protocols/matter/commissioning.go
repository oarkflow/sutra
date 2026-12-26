package matter

// Commissioning flow state machines (Matter Core Spec §5.5,
// §11.18): commissioner and device roles exchanging messages
// in-memory through the real codecs and cryptography of this
// package:
//
//	PBKDFParamRequest/Response -> PASE (SPAKE2+) ->
//	AttestationRequest/Response + CertificateChainRequest (DAC,
//	PAI; chain validated to the PAA root, signature verified
//	against the PASE attestation challenge) ->
//	CSRRequest/Response (PKCS#10 DER CSR, DAC-signed) ->
//	AddTrustedRootCertificate -> AddNOC (chain validated by the
//	device) -> CASE Sigma -> CommissioningComplete over the CASE
//	session.
//
// After PASE, OperationalCredentials commands travel encrypted in
// the PASE SecureSession; CommissioningComplete travels encrypted
// in the CASE SecureSession. Message framing between the two
// state machines is a one-byte step tag plus the command payload
// (plain steps) or a full encrypted session message (encrypted
// steps) — an in-memory subset framing, not the Interaction Model
// invoke envelope a real transport would add.
//
// Honest limits: no discovery, no network commissioning
// (Wi-Fi/Thread credentials), no fail-safe timer, no CD validation,
// single fabric, and the device accepts exactly one commissioning
// attempt per object.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// CommissioningState is the shared flow state of both roles.
type CommissioningState int

const (
	CommissioningIdle CommissioningState = iota
	CommissioningPASEInProgress
	CommissioningPASEEstablished
	CommissioningAttested
	CommissioningCSRReceived
	CommissioningNOCInstalled
	CommissioningCASEEstablished
	CommissioningComplete
	CommissioningFailed
)

func (s CommissioningState) String() string {
	switch s {
	case CommissioningIdle:
		return "idle"
	case CommissioningPASEInProgress:
		return "pase-in-progress"
	case CommissioningPASEEstablished:
		return "pase-established"
	case CommissioningAttested:
		return "attested"
	case CommissioningCSRReceived:
		return "csr-received"
	case CommissioningNOCInstalled:
		return "noc-installed"
	case CommissioningCASEEstablished:
		return "case-established"
	case CommissioningComplete:
		return "complete"
	case CommissioningFailed:
		return "failed"
	}
	return "unknown"
}

// Step tags for the in-memory framing (see package comment above).
const (
	stepPBKDFParamRequest  = 1
	stepPBKDFParamResponse = 2
	stepPake1              = 3
	stepPake2              = 4
	stepPake3              = 5
	stepPASEStatus         = 6
	stepSigma1             = 20
	stepSigma2             = 21
	stepSigma3             = 22
)

// Opcodes used inside encrypted session messages.
const (
	opAttestationRequest    = 10
	opAttestationResponse   = 11
	opCertChainRequest      = 12
	opCertChainResponse     = 13
	opCSRRequest            = 14
	opCSRResponse           = 15
	opAddTrustedRoot        = 16
	opAddTrustedRootResp    = 17
	opAddNOC                = 18
	opNOCResponse           = 19
	opCommissioningComplete = 24
	opCommissioningAck      = 25
)

func tagMessage(tag byte, payload []byte) []byte {
	return append([]byte{tag}, payload...)
}

func splitTag(msg []byte) (byte, []byte, error) {
	if len(msg) == 0 {
		return 0, nil, fmt.Errorf("%w: empty commissioning message", kernel.ErrMalformed)
	}
	return msg[0], msg[1:], nil
}

// CommissionerConfig is the commissioning node's identity and the
// fabric parameters it will install on the device.
type CommissionerConfig struct {
	Passcode uint32
	// PAARoot is the trusted product attestation authority root.
	PAARoot *OperationalCertificate
	// FabricRoot / FabricRootKey issue the device NOC (and the
	// commissioner's own admin NOC when CommissionerNOC is nil).
	FabricRoot    *OperationalCertificate
	FabricRootKey []byte
	// ICAC / ICACKey, when set, are the intermediate CA the NOC is
	// issued under instead of the root directly.
	ICAC    *OperationalCertificate
	ICACKey []byte
	// CommissionerNOC / CommissionerKey: the admin operational
	// identity for CASE. Generated from the fabric root when nil.
	CommissionerNOC []byte
	CommissionerKey []byte

	FabricID      uint64
	DeviceNodeID  uint64
	AdminNodeID   uint64
	IPK           []byte // 16-byte epoch identity protection key
	AdminVendorID uint16
	// CertNotBefore / CertNotAfter in Matter epoch seconds for
	// issued certificates (0 = now / now+10 years).
	CertNotBefore uint64
	CertNotAfter  uint64
	Rand          io.Reader
}

// DeviceConfig is the commissionee's identity.
type DeviceConfig struct {
	Passcode   uint32
	Salt       []byte
	Iterations int
	DAC        *OperationalCertificate
	DACKey     []byte
	PAI        *OperationalCertificate
	Rand       io.Reader
}

func ecdsaKeyFromScalar(priv []byte) (*ecdsa.PrivateKey, error) {
	if len(priv) != 32 {
		return nil, fmt.Errorf("%w: P-256 private key %d bytes, want 32", kernel.ErrMalformed, len(priv))
	}
	d := new(big.Int).SetBytes(priv)
	x, y := p256.ScalarBaseMult(priv)
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: p256, X: x, Y: y}, D: d}, nil
}

func (c *CommissionerConfig) validity() (uint64, uint64) {
	nb, na := c.CertNotBefore, c.CertNotAfter
	now := MatterEpochSeconds(time.Now())
	if nb == 0 {
		nb = now - 3600
	}
	if na == 0 {
		na = now + 10*365*24*3600
	}
	return nb, na
}

func (c *CommissionerConfig) issuer() (dn []DNAttribute, key []byte) {
	if c.ICAC != nil {
		return c.ICAC.Subject, c.ICACKey
	}
	return c.FabricRoot.Subject, c.FabricRootKey
}

// issueNOC creates a NOC for nodeID with the given public key.
func (c *CommissionerConfig) issueNOC(nodeID uint64, pub []byte) ([]byte, error) {
	issuerDN, issuerKey := c.issuer()
	nb, na := c.validity()
	serial, err := randomBytes(c.Rand, 8)
	if err != nil {
		return nil, err
	}
	cert, err := MakeCertificate(
		[]DNAttribute{
			{Type: DNAttrNodeID, Uint: nodeID},
			{Type: DNAttrFabricID, Uint: c.FabricID},
		},
		issuerDN, pub, serial, nb, na, LeafExtensions(), issuerKey, c.Rand)
	if err != nil {
		return nil, err
	}
	return EncodeOperationalCertificate(cert)
}

// Commissioner drives the commissioning flow. Start produces the
// first message; Handle consumes each device reply and returns the
// next message (nil when complete or failed).
type Commissioner struct {
	cfg   CommissionerConfig
	state CommissioningState
	err   error

	pbkdfReqWire  []byte
	prover        *PASEProver
	paseKeys      *CASESessionKeys
	paseSession   *SecureSession
	attestNonce   []byte
	attestResp    *AttestationResponse
	dac, pai      *OperationalCertificate
	csrNonce      []byte
	devicePub     []byte
	adminNOC      []byte
	adminKey      []byte
	caseInitiator *CASEInitiator
	caseKeys      *CASESessionKeys
	caseSession   *SecureSession
}

// NewCommissioner validates cfg.
func NewCommissioner(cfg CommissionerConfig) (*Commissioner, error) {
	if cfg.PAARoot == nil || cfg.FabricRoot == nil {
		return nil, fmt.Errorf("%w: commissioner needs PAA and fabric roots", kernel.ErrMalformed)
	}
	if len(cfg.FabricRootKey) != 32 {
		return nil, fmt.Errorf("%w: fabric root key %d bytes, want 32", kernel.ErrMalformed, len(cfg.FabricRootKey))
	}
	if len(cfg.IPK) != 16 {
		return nil, fmt.Errorf("%w: IPK %d bytes, want 16", kernel.ErrMalformed, len(cfg.IPK))
	}
	if cfg.DeviceNodeID == 0 || cfg.AdminNodeID == 0 || cfg.FabricID == 0 {
		return nil, fmt.Errorf("%w: fabric/device/admin ids must be non-zero", kernel.ErrMalformed)
	}
	return &Commissioner{cfg: cfg, state: CommissioningIdle}, nil
}

// State / Err report the flow state.
func (c *Commissioner) State() CommissioningState { return c.state }
func (c *Commissioner) Err() error                { return c.err }

// CASEKeys returns the established CASE keys after completion.
func (c *Commissioner) CASEKeys() *CASESessionKeys { return c.caseKeys }

// CASESession returns the encrypted CASE session after completion.
func (c *Commissioner) CASESession() *SecureSession { return c.caseSession }

func (c *Commissioner) fail(err error) ([]byte, error) {
	c.state = CommissioningFailed
	c.err = err
	return nil, err
}

func (c *Commissioner) encryptPASE(opcode byte, payload []byte) ([]byte, error) {
	return c.paseSession.EncryptMessage(Message{
		ProtocolID: ProtocolInteraction, Opcode: opcode, Initiator: true, Payload: payload,
	})
}

func (c *Commissioner) decryptPASE(msg []byte) (byte, []byte, error) {
	m, err := c.paseSession.DecryptMessage(msg)
	if err != nil {
		return 0, nil, err
	}
	return m.Opcode, m.Payload, nil
}

// Start begins commissioning with a PBKDFParamRequest.
func (c *Commissioner) Start() ([]byte, error) {
	if c.state != CommissioningIdle {
		return c.fail(fmt.Errorf("%w: commissioner already started", kernel.ErrMalformed))
	}
	random, err := randomBytes(c.cfg.Rand, 32)
	if err != nil {
		return c.fail(err)
	}
	req := PBKDFParamRequest{
		InitiatorRandom: random, InitiatorSessionID: 1, PasscodeID: 0,
		HasPBKDFParameters: true,
	}
	wire, err := EncodePBKDFParamRequest(req)
	if err != nil {
		return c.fail(err)
	}
	c.pbkdfReqWire = wire
	c.state = CommissioningPASEInProgress
	return tagMessage(stepPBKDFParamRequest, wire), nil
}

// Handle consumes one device message.
func (c *Commissioner) Handle(msg []byte) ([]byte, error) {
	if c.state == CommissioningFailed {
		return nil, c.err
	}
	// Encrypted phases have no step tag; dispatch by state.
	switch c.state {
	case CommissioningPASEEstablished, CommissioningAttested, CommissioningCSRReceived:
		return c.handleEncrypted(msg)
	case CommissioningCASEEstablished:
		// Plain Sigma3 acknowledgement -> send
		// CommissioningComplete over the CASE session.
		if len(msg) > 0 && msg[0] == stepSigma3+1 {
			return c.caseSession.EncryptMessage(Message{
				ProtocolID: ProtocolInteraction, Opcode: opCommissioningComplete,
				Initiator: true, Payload: []byte("complete"),
			})
		}
		m, err := c.caseSession.DecryptMessage(msg)
		if err != nil {
			return c.fail(err)
		}
		if m.Opcode != opCommissioningAck {
			return c.fail(fmt.Errorf("%w: expected commissioning ack, got opcode %d", kernel.ErrMalformed, m.Opcode))
		}
		c.state = CommissioningComplete
		return nil, nil
	}
	tag, payload, err := splitTag(msg)
	if err != nil {
		return c.fail(err)
	}
	switch tag {
	case stepPBKDFParamResponse:
		resp, err := DecodePBKDFParamResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		context := PASEContext(c.pbkdfReqWire, payload)
		prover, err := NewPASEProver(c.cfg.Passcode, resp.Salt, int(resp.Iterations), context, c.cfg.Rand)
		if err != nil {
			return c.fail(err)
		}
		c.prover = prover
		pake1, err := prover.Start()
		if err != nil {
			return c.fail(err)
		}
		wire, err := EncodePake1(pake1)
		if err != nil {
			return c.fail(err)
		}
		return tagMessage(stepPake1, wire), nil
	case stepPake2:
		pake2, err := DecodePake2(payload)
		if err != nil {
			return c.fail(err)
		}
		pake3, err := c.prover.ProcessPake2(pake2)
		if err != nil {
			return c.fail(fmt.Errorf("matter: PASE failed (wrong passcode?): %w", err))
		}
		keys, err := DerivePASESessionKeys(c.prover.SharedSecret())
		if err != nil {
			return c.fail(err)
		}
		c.paseKeys = keys
		session, err := NewSecureSession(keys, true, 0, 2)
		if err != nil {
			return c.fail(err)
		}
		c.paseSession = session
		wire, err := EncodePake3(pake3)
		if err != nil {
			return c.fail(err)
		}
		return tagMessage(stepPake3, wire), nil
	case stepPASEStatus:
		report, err := DecodeStatusReport(payload)
		if err != nil {
			return c.fail(err)
		}
		if report.GeneralCode != GeneralSuccess {
			return c.fail(fmt.Errorf("%w: device PASE status %d", kernel.ErrMalformed, report.GeneralCode))
		}
		c.state = CommissioningPASEEstablished
		nonce, err := randomBytes(c.cfg.Rand, 32)
		if err != nil {
			return c.fail(err)
		}
		c.attestNonce = nonce
		req, err := EncodeAttestationRequest(AttestationRequest{Nonce: nonce})
		if err != nil {
			return c.fail(err)
		}
		return c.encryptPASE(opAttestationRequest, req)
	case stepSigma2:
		if c.caseInitiator == nil {
			return c.fail(fmt.Errorf("%w: Sigma2 before Sigma1", kernel.ErrMalformed))
		}
		_, sigma3Wire, keys, err := c.caseInitiator.ProcessSigma2(payload)
		if err != nil {
			return c.fail(err)
		}
		c.caseKeys = keys
		session, err := NewSecureSession(keys, true, c.cfg.AdminNodeID, 4)
		if err != nil {
			return c.fail(err)
		}
		c.caseSession = session
		c.state = CommissioningCASEEstablished
		// Sigma3 is sent plain; the driver then asks for the next
		// message (CommissioningComplete) via Handle(nil)-style
		// step: we return Sigma3 now and queue completion by
		// transitioning on the device's Sigma3 acknowledgement
		// status message.
		return tagMessage(stepSigma3, sigma3Wire), nil
	}
	return c.fail(fmt.Errorf("%w: unexpected commissioning step tag %d in state %s", kernel.ErrMalformed, tag, c.state))
}

func (c *Commissioner) handleEncrypted(msg []byte) ([]byte, error) {
	opcode, payload, err := c.decryptPASE(msg)
	if err != nil {
		return c.fail(err)
	}
	switch opcode {
	case opAttestationResponse:
		resp, err := DecodeAttestationResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		c.attestResp = &resp
		req, err := EncodeCertificateChainRequest(CertificateChainRequest{CertificateType: CertChainDAC})
		if err != nil {
			return c.fail(err)
		}
		return c.encryptPASE(opCertChainRequest, req)
	case opCertChainResponse:
		resp, err := DecodeCertificateChainResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		cert, err := DecodeOperationalCertificate(resp.Certificate)
		if err != nil {
			return c.fail(err)
		}
		if c.dac == nil {
			c.dac = cert
			req, err := EncodeCertificateChainRequest(CertificateChainRequest{CertificateType: CertChainPAI})
			if err != nil {
				return c.fail(err)
			}
			return c.encryptPASE(opCertChainRequest, req)
		}
		c.pai = cert
		if err := c.verifyAttestation(); err != nil {
			return c.fail(err)
		}
		c.state = CommissioningAttested
		nonce, err := randomBytes(c.cfg.Rand, 32)
		if err != nil {
			return c.fail(err)
		}
		c.csrNonce = nonce
		req, err := EncodeCSRRequest(CSRRequest{CSRNonce: nonce})
		if err != nil {
			return c.fail(err)
		}
		return c.encryptPASE(opCSRRequest, req)
	case opCSRResponse:
		resp, err := DecodeCSRResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		if err := VerifyAttestation(c.dac, resp.NOCSRElements, c.paseKeys.AttestationChallenge, resp.AttestationSignature); err != nil {
			return c.fail(fmt.Errorf("matter: CSR attestation: %w", err))
		}
		elements, err := DecodeNOCSRElements(resp.NOCSRElements)
		if err != nil {
			return c.fail(err)
		}
		if !bytes.Equal(elements.CSRNonce, c.csrNonce) {
			return c.fail(fmt.Errorf("%w: CSR nonce mismatch", kernel.ErrMalformed))
		}
		csr, err := x509.ParseCertificateRequest(elements.CSR)
		if err != nil {
			return c.fail(fmt.Errorf("matter: parse CSR: %w", err))
		}
		if err := csr.CheckSignature(); err != nil {
			return c.fail(fmt.Errorf("matter: CSR signature: %w", err))
		}
		pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return c.fail(fmt.Errorf("%w: CSR public key is not ECDSA", kernel.ErrMalformed))
		}
		c.devicePub = encodePoint(pub.X, pub.Y)
		c.state = CommissioningCSRReceived
		rootWire, err := EncodeOperationalCertificate(c.cfg.FabricRoot)
		if err != nil {
			return c.fail(err)
		}
		return c.encryptPASE(opAddTrustedRoot, rootWire)
	case opAddTrustedRootResp:
		resp, err := DecodeNOCResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		if resp.StatusCode != NOCStatusOK {
			return c.fail(fmt.Errorf("%w: AddTrustedRoot status %d", kernel.ErrMalformed, resp.StatusCode))
		}
		nocWire, err := c.cfg.issueNOC(c.cfg.DeviceNodeID, c.devicePub)
		if err != nil {
			return c.fail(err)
		}
		addNOC := AddNOCRequest{
			NOCValue: nocWire, IPKValue: c.cfg.IPK,
			CaseAdminSubject: c.cfg.AdminNodeID, AdminVendorID: c.cfg.AdminVendorID,
		}
		if c.cfg.ICAC != nil {
			icacWire, err := EncodeOperationalCertificate(c.cfg.ICAC)
			if err != nil {
				return c.fail(err)
			}
			addNOC.ICACValue = icacWire
		}
		wire, err := EncodeAddNOCRequest(addNOC)
		if err != nil {
			return c.fail(err)
		}
		return c.encryptPASE(opAddNOC, wire)
	case opNOCResponse:
		resp, err := DecodeNOCResponse(payload)
		if err != nil {
			return c.fail(err)
		}
		if resp.StatusCode != NOCStatusOK {
			return c.fail(fmt.Errorf("%w: AddNOC status %d (%s)", kernel.ErrMalformed, resp.StatusCode, resp.DebugText))
		}
		c.state = CommissioningNOCInstalled
		return c.startCASE()
	}
	return c.fail(fmt.Errorf("%w: unexpected encrypted opcode %d", kernel.ErrMalformed, opcode))
}

func (c *Commissioner) verifyAttestation() error {
	if err := ValidateAttestationChain(c.dac, c.pai, c.cfg.PAARoot, CertValidationOptions{}); err != nil {
		return fmt.Errorf("matter: attestation chain: %w", err)
	}
	elements, err := DecodeAttestationElements(c.attestResp.AttestationElements)
	if err != nil {
		return err
	}
	if !bytes.Equal(elements.Nonce, c.attestNonce) {
		return fmt.Errorf("%w: attestation nonce mismatch", kernel.ErrMalformed)
	}
	return VerifyAttestation(c.dac, c.attestResp.AttestationElements,
		c.paseKeys.AttestationChallenge, c.attestResp.AttestationSignature)
}

func (c *Commissioner) startCASE() ([]byte, error) {
	adminNOC, adminKey := c.cfg.CommissionerNOC, c.cfg.CommissionerKey
	if adminNOC == nil {
		priv, pub, err := GenerateP256KeyPair(c.cfg.Rand)
		if err != nil {
			return c.fail(err)
		}
		adminKey = priv
		adminNOC, err = c.cfg.issueNOC(c.cfg.AdminNodeID, pub)
		if err != nil {
			return c.fail(err)
		}
	}
	c.adminNOC, c.adminKey = adminNOC, adminKey
	var icacWire []byte
	if c.cfg.ICAC != nil {
		var err error
		icacWire, err = EncodeOperationalCertificate(c.cfg.ICAC)
		if err != nil {
			return c.fail(err)
		}
	}
	initiator, err := NewCASEInitiator(CASEConfig{
		IPK: c.cfg.IPK, NOC: adminNOC, ICAC: icacWire,
		OperationalKey: adminKey, SessionID: 3, Rand: c.cfg.Rand,
	})
	if err != nil {
		return c.fail(err)
	}
	c.caseInitiator = initiator
	_, wire, err := initiator.Start(func(initiatorRandom []byte) ([]byte, error) {
		return DestinationID(c.cfg.IPK, initiatorRandom, c.cfg.FabricRoot.PublicKey,
			c.cfg.FabricID, c.cfg.DeviceNodeID)
	})
	if err != nil {
		return c.fail(err)
	}
	return tagMessage(stepSigma1, wire), nil
}

// --- device ------------------------------------------------------------

// CommissioningDevice is the commissionee state machine.
type CommissioningDevice struct {
	cfg   DeviceConfig
	state CommissioningState
	err   error

	pbkdfReqWire []byte
	verifier     *PASEVerifier
	paseKeys     *CASESessionKeys
	paseSession  *SecureSession

	opPriv, opPub []byte
	trustedRoot   *OperationalCertificate
	noc           []byte
	icac          []byte
	ipk           []byte
	fabricID      uint64
	nodeID        uint64

	caseResponder *CASEResponder
	caseKeys      *CASESessionKeys
	caseSession   *SecureSession
}

// NewCommissioningDevice validates cfg.
func NewCommissioningDevice(cfg DeviceConfig) (*CommissioningDevice, error) {
	if cfg.DAC == nil || cfg.PAI == nil || len(cfg.DACKey) != 32 {
		return nil, fmt.Errorf("%w: device needs DAC, PAI and DAC key", kernel.ErrMalformed)
	}
	if len(cfg.Salt) == 0 || cfg.Iterations <= 0 {
		return nil, fmt.Errorf("%w: device needs PBKDF salt and iterations", kernel.ErrMalformed)
	}
	return &CommissioningDevice{cfg: cfg, state: CommissioningIdle}, nil
}

// State / Err / CASEKeys / CASESession / NOC accessors.
func (d *CommissioningDevice) State() CommissioningState { return d.state }
func (d *CommissioningDevice) Err() error                { return d.err }
func (d *CommissioningDevice) CASEKeys() *CASESessionKeys {
	return d.caseKeys
}
func (d *CommissioningDevice) CASESession() *SecureSession { return d.caseSession }
func (d *CommissioningDevice) NOC() []byte {
	return append([]byte(nil), d.noc...)
}

func (d *CommissioningDevice) fail(err error) ([]byte, error) {
	d.state = CommissioningFailed
	d.err = err
	return nil, err
}

func (d *CommissioningDevice) encryptPASE(opcode byte, payload []byte) ([]byte, error) {
	return d.paseSession.EncryptMessage(Message{
		ProtocolID: ProtocolInteraction, Opcode: opcode, Payload: payload,
	})
}

// Handle consumes one commissioner message and returns the reply.
func (d *CommissioningDevice) Handle(msg []byte) ([]byte, error) {
	if d.state == CommissioningFailed {
		return nil, d.err
	}
	switch d.state {
	case CommissioningPASEEstablished, CommissioningAttested, CommissioningCSRReceived:
		return d.handleEncrypted(msg)
	case CommissioningCASEEstablished:
		m, err := d.caseSession.DecryptMessage(msg)
		if err != nil {
			return d.fail(err)
		}
		if m.Opcode != opCommissioningComplete {
			return d.fail(fmt.Errorf("%w: expected CommissioningComplete, got opcode %d", kernel.ErrMalformed, m.Opcode))
		}
		d.state = CommissioningComplete
		return d.caseSession.EncryptMessage(Message{
			ProtocolID: ProtocolInteraction, Opcode: opCommissioningAck, Payload: []byte("ok"),
		})
	}
	tag, payload, err := splitTag(msg)
	if err != nil {
		return d.fail(err)
	}
	switch tag {
	case stepPBKDFParamRequest:
		req, err := DecodePBKDFParamRequest(payload)
		if err != nil {
			return d.fail(err)
		}
		d.pbkdfReqWire = append([]byte(nil), payload...)
		responderRandom, err := randomBytes(d.cfg.Rand, 32)
		if err != nil {
			return d.fail(err)
		}
		resp := PBKDFParamResponse{
			InitiatorRandom: req.InitiatorRandom, ResponderRandom: responderRandom,
			ResponderSessionID: 2, Iterations: uint32(d.cfg.Iterations), Salt: d.cfg.Salt,
		}
		wire, err := EncodePBKDFParamResponse(resp)
		if err != nil {
			return d.fail(err)
		}
		verifier, err := NewPasscodeVerifier(d.cfg.Passcode, d.cfg.Salt, d.cfg.Iterations)
		if err != nil {
			return d.fail(err)
		}
		context := PASEContext(d.pbkdfReqWire, wire)
		paseVerifier, err := NewPASEVerifier(verifier, context, d.cfg.Rand)
		if err != nil {
			return d.fail(err)
		}
		d.verifier = paseVerifier
		d.state = CommissioningPASEInProgress
		return tagMessage(stepPBKDFParamResponse, wire), nil
	case stepPake1:
		pake1, err := DecodePake1(payload)
		if err != nil {
			return d.fail(err)
		}
		pake2, err := d.verifier.ProcessPake1(pake1)
		if err != nil {
			return d.fail(err)
		}
		wire, err := EncodePake2(pake2)
		if err != nil {
			return d.fail(err)
		}
		return tagMessage(stepPake2, wire), nil
	case stepPake3:
		pake3, err := DecodePake3(payload)
		if err != nil {
			return d.fail(err)
		}
		if err := d.verifier.ProcessPake3(pake3); err != nil {
			d.state = CommissioningFailed
			d.err = fmt.Errorf("matter: PASE confirmation failed: %w", err)
			report := EncodeStatusReport(StatusReport{GeneralCode: GeneralFailure, ProtocolID: ProtocolSecureChannel})
			return tagMessage(stepPASEStatus, report), nil
		}
		keys, err := DerivePASESessionKeys(d.verifier.SharedSecret())
		if err != nil {
			return d.fail(err)
		}
		d.paseKeys = keys
		session, err := NewSecureSession(keys, false, 0, 1)
		if err != nil {
			return d.fail(err)
		}
		d.paseSession = session
		d.state = CommissioningPASEEstablished
		report := EncodeStatusReport(StatusReport{GeneralCode: GeneralSuccess, ProtocolID: ProtocolSecureChannel})
		return tagMessage(stepPASEStatus, report), nil
	case stepSigma1:
		if d.state != CommissioningNOCInstalled {
			return d.fail(fmt.Errorf("%w: Sigma1 before NOC installed (state %s)", kernel.ErrMalformed, d.state))
		}
		responder, err := NewCASEResponder(CASEConfig{
			IPK: d.ipk, NOC: d.noc, ICAC: d.icac,
			OperationalKey: d.opPriv, SessionID: 4, Rand: d.cfg.Rand,
		})
		if err != nil {
			return d.fail(err)
		}
		d.caseResponder = responder
		_, wire, err := responder.ProcessSigma1(payload)
		if err != nil {
			return d.fail(err)
		}
		return tagMessage(stepSigma2, wire), nil
	case stepSigma3:
		keys, err := d.caseResponder.ProcessSigma3(payload)
		if err != nil {
			return d.fail(err)
		}
		d.caseKeys = keys
		session, err := NewSecureSession(keys, false, d.nodeID, 3)
		if err != nil {
			return d.fail(err)
		}
		d.caseSession = session
		d.state = CommissioningCASEEstablished
		// Acknowledge Sigma3 so the commissioner sends
		// CommissioningComplete over the CASE session.
		report := EncodeStatusReport(StatusReport{GeneralCode: GeneralSuccess, ProtocolID: ProtocolSecureChannel})
		return tagMessage(stepSigma3+1, report), nil
	}
	return d.fail(fmt.Errorf("%w: unexpected commissioning step tag %d in state %s", kernel.ErrMalformed, tag, d.state))
}

func (d *CommissioningDevice) handleEncrypted(msg []byte) ([]byte, error) {
	m, err := d.paseSession.DecryptMessage(msg)
	if err != nil {
		return d.fail(err)
	}
	switch m.Opcode {
	case opAttestationRequest:
		req, err := DecodeAttestationRequest(m.Payload)
		if err != nil {
			return d.fail(err)
		}
		elements, err := EncodeAttestationElements(AttestationElements{
			Nonce: req.Nonce, Timestamp: MatterEpochSeconds(time.Now()),
		})
		if err != nil {
			return d.fail(err)
		}
		sig, err := SignAttestation(d.cfg.DACKey, elements, d.paseKeys.AttestationChallenge, d.cfg.Rand)
		if err != nil {
			return d.fail(err)
		}
		wire, err := EncodeAttestationResponse(AttestationResponse{
			AttestationElements: elements, AttestationSignature: sig,
		})
		if err != nil {
			return d.fail(err)
		}
		return d.encryptPASE(opAttestationResponse, wire)
	case opCertChainRequest:
		req, err := DecodeCertificateChainRequest(m.Payload)
		if err != nil {
			return d.fail(err)
		}
		var cert *OperationalCertificate
		switch req.CertificateType {
		case CertChainDAC:
			cert = d.cfg.DAC
		case CertChainPAI:
			cert = d.cfg.PAI
		default:
			return d.fail(fmt.Errorf("%w: certificate type %d", kernel.ErrMalformed, req.CertificateType))
		}
		certWire, err := EncodeOperationalCertificate(cert)
		if err != nil {
			return d.fail(err)
		}
		wire, err := EncodeCertificateChainResponse(CertificateChainResponse{Certificate: certWire})
		if err != nil {
			return d.fail(err)
		}
		if req.CertificateType == CertChainPAI {
			d.state = CommissioningAttested
		}
		return d.encryptPASE(opCertChainResponse, wire)
	case opCSRRequest:
		req, err := DecodeCSRRequest(m.Payload)
		if err != nil {
			return d.fail(err)
		}
		priv, pub, err := GenerateP256KeyPair(d.cfg.Rand)
		if err != nil {
			return d.fail(err)
		}
		d.opPriv, d.opPub = priv, pub
		ecdsaKey, err := ecdsaKeyFromScalar(priv)
		if err != nil {
			return d.fail(err)
		}
		csrDER, err := x509.CreateCertificateRequest(randReader(d.cfg.Rand),
			&x509.CertificateRequest{Subject: pkix.Name{CommonName: "Matter Operational"}}, ecdsaKey)
		if err != nil {
			return d.fail(err)
		}
		elements, err := EncodeNOCSRElements(NOCSRElements{CSR: csrDER, CSRNonce: req.CSRNonce})
		if err != nil {
			return d.fail(err)
		}
		sig, err := SignAttestation(d.cfg.DACKey, elements, d.paseKeys.AttestationChallenge, d.cfg.Rand)
		if err != nil {
			return d.fail(err)
		}
		wire, err := EncodeCSRResponse(CSRResponse{NOCSRElements: elements, AttestationSignature: sig})
		if err != nil {
			return d.fail(err)
		}
		d.state = CommissioningCSRReceived
		return d.encryptPASE(opCSRResponse, wire)
	case opAddTrustedRoot:
		root, err := DecodeOperationalCertificate(m.Payload)
		if err != nil {
			return d.fail(err)
		}
		if len(root.Signature) == 64 {
			if err := VerifyCertificateSignature(root, root.PublicKey); err != nil {
				return d.fail(err)
			}
		}
		d.trustedRoot = root
		wire, err := EncodeNOCResponse(NOCResponse{StatusCode: NOCStatusOK})
		if err != nil {
			return d.fail(err)
		}
		return d.encryptPASE(opAddTrustedRootResp, wire)
	case opAddNOC:
		req, err := DecodeAddNOCRequest(m.Payload)
		if err != nil {
			return d.fail(err)
		}
		noc, err := DecodeOperationalCertificate(req.NOCValue)
		if err != nil {
			return d.fail(err)
		}
		var icac *OperationalCertificate
		if len(req.ICACValue) > 0 {
			icac, err = DecodeOperationalCertificate(req.ICACValue)
			if err != nil {
				return d.fail(err)
			}
		}
		if d.trustedRoot == nil {
			return d.fail(fmt.Errorf("%w: AddNOC before AddTrustedRoot", kernel.ErrMalformed))
		}
		if err := ValidateOperationalChain(noc, icac, d.trustedRoot, CertValidationOptions{}); err != nil {
			wire, _ := EncodeNOCResponse(NOCResponse{StatusCode: NOCStatusInvalidNOC, DebugText: err.Error()})
			return d.encryptPASE(opNOCResponse, wire)
		}
		if !bytes.Equal(noc.PublicKey, d.opPub) {
			wire, _ := EncodeNOCResponse(NOCResponse{StatusCode: NOCStatusInvalidPublicKey})
			return d.encryptPASE(opNOCResponse, wire)
		}
		d.noc = req.NOCValue
		d.icac = req.ICACValue
		d.ipk = req.IPKValue
		d.fabricID = noc.FabricID()
		d.nodeID = noc.NodeID()
		d.state = CommissioningNOCInstalled
		wire, err := EncodeNOCResponse(NOCResponse{StatusCode: NOCStatusOK})
		if err != nil {
			return d.fail(err)
		}
		return d.encryptPASE(opNOCResponse, wire)
	}
	return d.fail(fmt.Errorf("%w: unexpected encrypted opcode %d", kernel.ErrMalformed, m.Opcode))
}

// CommissioningResult summarises a completed commissioning.
type CommissioningResult struct {
	FabricID     uint64
	DeviceNodeID uint64
	DeviceNOC    []byte
	CASEKeys     *CASESessionKeys
}

// RunCommissioning drives commissioner and device against each
// other until completion or failure.
func RunCommissioning(c *Commissioner, d *CommissioningDevice) (*CommissioningResult, error) {
	msg, err := c.Start()
	if err != nil {
		return nil, err
	}
	for step := 0; step < 64; step++ {
		if c.State() == CommissioningComplete && d.State() == CommissioningComplete {
			return &CommissioningResult{
				FabricID: c.cfg.FabricID, DeviceNodeID: c.cfg.DeviceNodeID,
				DeviceNOC: d.NOC(), CASEKeys: c.CASEKeys(),
			}, nil
		}
		if msg == nil {
			break
		}
		reply, err := d.Handle(msg)
		if err != nil {
			return nil, fmt.Errorf("matter: device commissioning: %w", err)
		}
		if reply == nil {
			break
		}
		msg, err = c.Handle(reply)
		if err != nil {
			return nil, fmt.Errorf("matter: commissioner commissioning: %w", err)
		}
	}
	if c.State() == CommissioningComplete && d.State() == CommissioningComplete {
		return &CommissioningResult{
			FabricID: c.cfg.FabricID, DeviceNodeID: c.cfg.DeviceNodeID,
			DeviceNOC: d.NOC(), CASEKeys: c.CASEKeys(),
		}, nil
	}
	return nil, fmt.Errorf("%w: commissioning stalled (commissioner %s, device %s)",
		kernel.ErrMalformed, c.State(), d.State())
}
