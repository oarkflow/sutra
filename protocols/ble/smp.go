package ble

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// SMP (Security Manager Protocol, Vol 3 Part H) message codec subset:
// pairing request/response, confirm/random, failed, key distribution
// and LE Secure Connections public-key/DHKey-check/keypress messages.
//
// The c1/s1/f4/f5/f6 cryptography is in smpcrypto.go and the
// pairing state machine in pairing.go. Honest subset: no L2CAP
// framing (SMP rides CID 0x0006; that header is the bearer's job).

// SMP command codes.
const (
	SMPCodePairingRequest        byte = 0x01
	SMPCodePairingResponse       byte = 0x02
	SMPCodePairingConfirm        byte = 0x03
	SMPCodePairingRandom         byte = 0x04
	SMPCodePairingFailed         byte = 0x05
	SMPCodeEncryptionInformation byte = 0x06 // LTK
	SMPCodeMasterIdentification  byte = 0x07 // EDIV + Rand
	SMPCodeIdentityInformation   byte = 0x08 // IRK
	SMPCodeIdentityAddressInfo   byte = 0x09
	SMPCodeSigningInformation    byte = 0x0a // CSRK
	SMPCodeSecurityRequest       byte = 0x0b
	SMPCodePairingPublicKey      byte = 0x0c
	SMPCodePairingDHKeyCheck     byte = 0x0d
	SMPCodePairingKeypressNotify byte = 0x0e
)

// IO capabilities.
const (
	IOCapDisplayOnly     byte = 0x00
	IOCapDisplayYesNo    byte = 0x01
	IOCapKeyboardOnly    byte = 0x02
	IOCapNoInputNoOutput byte = 0x03
	IOCapKeyboardDisplay byte = 0x04
)

// AuthReq bits.
const (
	AuthBonding          byte = 0x01 // bits 0-1: bonding flags (01 = bonding)
	AuthMITM             byte = 0x04
	AuthSecureConnection byte = 0x08
	AuthKeypress         byte = 0x10
	AuthCT2              byte = 0x20
)

// Key distribution bits (initiator/responder).
const (
	KeyDistEncKey  byte = 0x01 // LTK (legacy) / …
	KeyDistIDKey   byte = 0x02 // IRK + identity address
	KeyDistSignKey byte = 0x04 // CSRK
	KeyDistLinkKey byte = 0x08 // BR/EDR link key derivation
)

// Pairing failure reasons.
const (
	FailPasskeyEntry      byte = 0x01
	FailOOBNotAvailable   byte = 0x02
	FailAuthenticationReq byte = 0x03
	FailConfirmValue      byte = 0x04
	FailPairingNotSupport byte = 0x05
	FailEncryptionKeySize byte = 0x06
	FailCommandNotSupport byte = 0x07
	FailUnspecified       byte = 0x08
	FailRepeatedAttempts  byte = 0x09
	FailInvalidParameters byte = 0x0a
	FailDHKeyCheck        byte = 0x0b
	FailNumericComparison byte = 0x0c
	FailBREDRPairing      byte = 0x0d
	FailCrossTransportKey byte = 0x0e
)

// Keypress notification types.
const (
	KeypressEntryStarted   byte = 0x00
	KeypressDigitEntered   byte = 0x01
	KeypressDigitErased    byte = 0x02
	KeypressCleared        byte = 0x03
	KeypressEntryCompleted byte = 0x04
)

// SMPMessage is one SMP PDU. Fields apply per Code: pairing
// request/response use the capability block; Confirm/Random/LTK/IRK/
// CSRK/DHKeyCheck carry 16 bytes in Value; PublicKey carries 64
// (X||Y); MasterIdentification uses EDIV+Rand(8);
// IdentityAddressInfo uses AddressType+Address(6, wire order);
// PairingFailed uses Reason; SecurityRequest uses AuthReq;
// Keypress uses KeypressType.
type SMPMessage struct {
	Code                 byte
	IOCapability         byte
	OOBDataFlag          byte
	AuthReq              byte
	MaxEncryptionKeySize byte
	InitiatorKeyDist     byte
	ResponderKeyDist     byte
	Reason               byte
	KeypressType         byte
	EDIV                 uint16
	Rand                 []byte
	AddressType          byte
	Address              []byte
	Value                []byte
}

// PairingRequest builds a pairing request/response PDU value.
func PairingRequest(ioCap, oob, authReq, maxKeySize, initDist, respDist byte) *SMPMessage {
	return &SMPMessage{Code: SMPCodePairingRequest, IOCapability: ioCap, OOBDataFlag: oob,
		AuthReq: authReq, MaxEncryptionKeySize: maxKeySize,
		InitiatorKeyDist: initDist, ResponderKeyDist: respDist}
}

func smpValueLen(code byte) (int, bool) {
	switch code {
	case SMPCodePairingConfirm, SMPCodePairingRandom, SMPCodeEncryptionInformation,
		SMPCodeIdentityInformation, SMPCodeSigningInformation, SMPCodePairingDHKeyCheck:
		return 16, true
	case SMPCodePairingPublicKey:
		return 64, true
	}
	return 0, false
}

// EncodeSMP serializes one SMP message.
func EncodeSMP(m *SMPMessage) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil SMP message", kernel.ErrMalformed)
	}
	out := []byte{m.Code}
	switch m.Code {
	case SMPCodePairingRequest, SMPCodePairingResponse:
		if m.IOCapability > IOCapKeyboardDisplay {
			return nil, fmt.Errorf("%w: IO capability %d", kernel.ErrMalformed, m.IOCapability)
		}
		if m.OOBDataFlag > 1 {
			return nil, fmt.Errorf("%w: OOB flag %d", kernel.ErrMalformed, m.OOBDataFlag)
		}
		if m.MaxEncryptionKeySize < 7 || m.MaxEncryptionKeySize > 16 {
			return nil, fmt.Errorf("%w: max encryption key size %d, want 7..16", kernel.ErrMalformed, m.MaxEncryptionKeySize)
		}
		out = append(out, m.IOCapability, m.OOBDataFlag, m.AuthReq,
			m.MaxEncryptionKeySize, m.InitiatorKeyDist, m.ResponderKeyDist)
	case SMPCodePairingFailed:
		if m.Reason == 0 || m.Reason > FailCrossTransportKey {
			return nil, fmt.Errorf("%w: pairing failure reason %d", kernel.ErrMalformed, m.Reason)
		}
		out = append(out, m.Reason)
	case SMPCodeSecurityRequest:
		out = append(out, m.AuthReq)
	case SMPCodePairingKeypressNotify:
		if m.KeypressType > KeypressEntryCompleted {
			return nil, fmt.Errorf("%w: keypress type %d", kernel.ErrMalformed, m.KeypressType)
		}
		out = append(out, m.KeypressType)
	case SMPCodeMasterIdentification:
		if len(m.Rand) != 8 {
			return nil, fmt.Errorf("%w: Rand %d bytes, want 8", kernel.ErrMalformed, len(m.Rand))
		}
		out = binary.LittleEndian.AppendUint16(out, m.EDIV)
		out = append(out, m.Rand...)
	case SMPCodeIdentityAddressInfo:
		if m.AddressType > 1 || len(m.Address) != 6 {
			return nil, fmt.Errorf("%w: identity address type %d / %d bytes", kernel.ErrMalformed, m.AddressType, len(m.Address))
		}
		out = append(out, m.AddressType)
		out = append(out, m.Address...)
	default:
		if n, ok := smpValueLen(m.Code); ok {
			if len(m.Value) != n {
				return nil, fmt.Errorf("%w: SMP code %#02x value %d bytes, want %d", kernel.ErrMalformed, m.Code, len(m.Value), n)
			}
			out = append(out, m.Value...)
		} else {
			return nil, fmt.Errorf("%w: unsupported SMP code %#02x", kernel.ErrMalformed, m.Code)
		}
	}
	return out, nil
}

// DecodeSMP parses one complete SMP message; exact lengths enforced.
func DecodeSMP(b []byte) (*SMPMessage, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty SMP message", kernel.ErrMalformed)
	}
	m := &SMPMessage{Code: b[0]}
	rest := b[1:]
	fixed := func(n int) error {
		if len(rest) != n {
			return fmt.Errorf("%w: SMP code %#02x wants %d parameter bytes, got %d", kernel.ErrMalformed, m.Code, n, len(rest))
		}
		return nil
	}
	switch m.Code {
	case SMPCodePairingRequest, SMPCodePairingResponse:
		if err := fixed(6); err != nil {
			return nil, err
		}
		m.IOCapability, m.OOBDataFlag, m.AuthReq = rest[0], rest[1], rest[2]
		m.MaxEncryptionKeySize, m.InitiatorKeyDist, m.ResponderKeyDist = rest[3], rest[4], rest[5]
		// Re-run encode validation for capability ranges.
		if _, err := EncodeSMP(m); err != nil {
			return nil, err
		}
	case SMPCodePairingFailed:
		if err := fixed(1); err != nil {
			return nil, err
		}
		m.Reason = rest[0]
		if _, err := EncodeSMP(m); err != nil {
			return nil, err
		}
	case SMPCodeSecurityRequest:
		if err := fixed(1); err != nil {
			return nil, err
		}
		m.AuthReq = rest[0]
	case SMPCodePairingKeypressNotify:
		if err := fixed(1); err != nil {
			return nil, err
		}
		m.KeypressType = rest[0]
		if _, err := EncodeSMP(m); err != nil {
			return nil, err
		}
	case SMPCodeMasterIdentification:
		if err := fixed(10); err != nil {
			return nil, err
		}
		m.EDIV = binary.LittleEndian.Uint16(rest)
		m.Rand = append([]byte(nil), rest[2:]...)
	case SMPCodeIdentityAddressInfo:
		if err := fixed(7); err != nil {
			return nil, err
		}
		m.AddressType = rest[0]
		m.Address = append([]byte(nil), rest[1:]...)
		if _, err := EncodeSMP(m); err != nil {
			return nil, err
		}
	default:
		if n, ok := smpValueLen(m.Code); ok {
			if err := fixed(n); err != nil {
				return nil, err
			}
			m.Value = append([]byte(nil), rest...)
		} else {
			return nil, fmt.Errorf("%w: unsupported SMP code %#02x", kernel.ErrMalformed, m.Code)
		}
	}
	return m, nil
}
