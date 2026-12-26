// Package matter is a Matter codec subset: message/protocol headers,
// Matter TLV, Secure Channel PASE/CASE message framing structures
// (PBKDFParamRequest/Response, Pake1/2/3, Sigma1/2/3, StatusReport) and
// Interaction Model read/write/subscribe/report message codecs (v2.go).
//
// SPAKE2+ PASE cryptography is in pase.go, CASE Sigma (ECDH, HKDF,
// in-package AES-CCM, encrypted TBEData2/3, session keys) in case.go,
// operational-credential TLV structures and AddNOC/CSR codecs in
// credentials.go, primitives in crypto.go.
//
// Certificate chain/attestation validation is in attestation.go,
// the AES-CCM session encryption layer and CASE resumption in
// session.go, and an in-memory commissioning flow (PASE ->
// attestation -> CSR -> NOC -> CASE) in commissioning.go.
//
// Honest limits: no BLE/Wi-Fi/Thread transport, no data
// model/cluster implementations beyond the credential command
// codecs and the commissioning subset, no CD (certification
// declaration) CMS signature validation. Matter certification is
// external (CSA) and is not claimed or implied by anything in
// this package.
package matter

import (
	"encoding/binary"
	"fmt"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: C; oracle: matter-spec, csa-certification-external
protocol matter {
  version "1.3"
  bearer udp
  security case_pase_external
  framing message_header
  map invoke -> device.write
  map read -> device.read
}`

// Destination types (DSIZ field).
const (
	DestNone  = 0
	DestGroup = 1 // 16-bit group id
	DestNode  = 2 // 64-bit node id
)

// Common protocol ids.
const (
	ProtocolSecureChannel   = 0x0000
	ProtocolInteraction     = 0x0001
	ProtocolBDX             = 0x0002
	ProtocolUserDirectedCom = 0x0003
)

// Message is the decoded header subset; Payload is the opaque remainder.
type Message struct {
	Version         byte // 4 bits, currently 0
	HasSource       bool // S flag
	SessionID       uint16
	SecurityFlags   byte
	MessageCounter  uint32
	SourceNodeID    uint64 // valid if HasSource
	DestType        byte   // DestNone / DestGroup / DestNode
	DestGroupID     uint16 // valid if DestType == DestGroup
	DestNodeID      uint64 // valid if DestType == DestNode
	ExchangeFlags   byte
	Opcode          byte
	ExchangeID      uint16
	ProtocolID      uint16
	HasVendorID     bool // V flag in exchange flags (bit 4)
	VendorID        uint16
	Initiator       bool // I flag in exchange flags (bit 0)
	Acknowledgement bool // A flag in exchange flags (bit 1)
	Payload         []byte
}

// EncodeMessage serialises the headers + payload, all little-endian.
func EncodeMessage(m Message) ([]byte, error) {
	if m.Version > 0x0F {
		return nil, fmt.Errorf("matter: version %d exceeds 4 bits: %w", m.Version, kernel.ErrMalformed)
	}
	if m.DestType > DestNode {
		return nil, fmt.Errorf("matter: invalid destination type %d: %w", m.DestType, kernel.ErrMalformed)
	}
	out := messageHeaderBytes(m)
	out = append(out, protocolHeaderBytes(m)...)
	return append(out, m.Payload...), nil
}

// messageHeaderBytes encodes only the message header (the part
// that stays in cleartext and forms the AES-CCM AAD for encrypted
// sessions, see session.go).
func messageHeaderBytes(m Message) []byte {
	flags := m.Version<<4 | m.DestType
	if m.HasSource {
		flags |= 0x04
	}
	out := []byte{flags}
	out = binary.LittleEndian.AppendUint16(out, m.SessionID)
	out = append(out, m.SecurityFlags)
	out = binary.LittleEndian.AppendUint32(out, m.MessageCounter)
	if m.HasSource {
		out = binary.LittleEndian.AppendUint64(out, m.SourceNodeID)
	}
	switch m.DestType {
	case DestGroup:
		out = binary.LittleEndian.AppendUint16(out, m.DestGroupID)
	case DestNode:
		out = binary.LittleEndian.AppendUint64(out, m.DestNodeID)
	}
	return out
}

// protocolHeaderBytes encodes only the protocol header (encrypted
// together with the payload in a secure session).
func protocolHeaderBytes(m Message) []byte {
	exFlags := m.ExchangeFlags
	if m.Initiator {
		exFlags |= 0x01
	}
	if m.Acknowledgement {
		exFlags |= 0x02
	}
	if m.HasVendorID {
		exFlags |= 0x10
	}
	out := []byte{exFlags, m.Opcode}
	out = binary.LittleEndian.AppendUint16(out, m.ExchangeID)
	out = binary.LittleEndian.AppendUint16(out, m.ProtocolID)
	if m.HasVendorID {
		out = binary.LittleEndian.AppendUint16(out, m.VendorID)
	}
	return out
}

// DecodeMessage parses the headers; Payload is the remaining bytes.
func DecodeMessage(b []byte) (Message, error) {
	// Minimum: 1 flags + 2 session + 1 security + 4 counter + 6 protocol hdr.
	if len(b) < 14 {
		return Message{}, fmt.Errorf("matter: message too short (%d): %w", len(b), kernel.ErrMalformed)
	}
	m := Message{
		Version:        b[0] >> 4,
		HasSource:      b[0]&0x04 != 0,
		DestType:       b[0] & 0x03,
		SessionID:      binary.LittleEndian.Uint16(b[1:3]),
		SecurityFlags:  b[3],
		MessageCounter: binary.LittleEndian.Uint32(b[4:8]),
	}
	if m.DestType > DestNode {
		return Message{}, fmt.Errorf("matter: invalid destination type %d: %w", m.DestType, kernel.ErrMalformed)
	}
	off := 8
	need := func(n int) error {
		if len(b)-off < n {
			return fmt.Errorf("matter: truncated message: %w", kernel.ErrMalformed)
		}
		return nil
	}
	if m.HasSource {
		if err := need(8); err != nil {
			return Message{}, err
		}
		m.SourceNodeID = binary.LittleEndian.Uint64(b[off:])
		off += 8
	}
	switch m.DestType {
	case DestGroup:
		if err := need(2); err != nil {
			return Message{}, err
		}
		m.DestGroupID = binary.LittleEndian.Uint16(b[off:])
		off += 2
	case DestNode:
		if err := need(8); err != nil {
			return Message{}, err
		}
		m.DestNodeID = binary.LittleEndian.Uint64(b[off:])
		off += 8
	}
	if err := need(6); err != nil {
		return Message{}, err
	}
	m.ExchangeFlags = b[off]
	m.Opcode = b[off+1]
	m.ExchangeID = binary.LittleEndian.Uint16(b[off+2:])
	m.ProtocolID = binary.LittleEndian.Uint16(b[off+4:])
	m.Initiator = m.ExchangeFlags&0x01 != 0
	m.Acknowledgement = m.ExchangeFlags&0x02 != 0
	m.HasVendorID = m.ExchangeFlags&0x10 != 0
	off += 6
	if m.HasVendorID {
		if err := need(2); err != nil {
			return Message{}, err
		}
		m.VendorID = binary.LittleEndian.Uint16(b[off:])
		off += 2
	}
	m.Payload = append([]byte(nil), b[off:]...)
	return m, nil
}
