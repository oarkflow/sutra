// Package dicom is a DICOM codec subset: the 6-byte Upper Layer PDU
// header, A-ASSOCIATE-RQ / A-ASSOCIATE-AC bodies (protocol version,
// called/calling AE titles, variable items), Explicit VR Little
// Endian dataset elements, and DIMSE C-ECHO/C-STORE/C-FIND command
// sets (Implicit VR LE, per PS3.7) carried in P-DATA-TF PDVs —
// see dimse.go.
//
// C-MOVE sub-operation driving, storage commitment
// (N-ACTION/N-EVENT-REPORT push model) and an in-memory AE
// registry/association are in v4.go (v0.4.0). Not implemented:
// TCP transport, A-ABORT state machine, association negotiation
// logic beyond accept/reject, undefined-length elements, TLS.
// Subset only, no compliance claim.
package dicom

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// Definition is the BCL sketch for this adapter.
const Definition = `// tier: C; oracle: dicom-ps3.8
protocol dicom {
  version "ps3.8"
  bearer tcp
  security none
  framing pdu_header
  map associate_request -> session.open
  map associate_accept -> session.open
}`

// PDU types.
const (
	PDUAssociateRQ = 0x01
	PDUAssociateAC = 0x02
	PDUAssociateRJ = 0x03
	PDUPDataTF     = 0x04
	PDUReleaseRQ   = 0x05
	PDUReleaseRP   = 0x06
	PDUAbort       = 0x07
)

// Item types within A-ASSOCIATE.
const (
	ItemApplicationContext  = 0x10
	ItemPresentationContext = 0x20 // RQ; 0x21 in AC
	ItemPresentationCtxAC   = 0x21
	ItemAbstractSyntax      = 0x30
	ItemTransferSyntax      = 0x40
	ItemUserInformation     = 0x50
	ItemMaxPDULength        = 0x51
)

// MaxPDUSize bounds DecodePDU/DecodeAssociate input.
const MaxPDUSize = 16 << 20

// EncodePDU frames a body: type(1) reserved(1) length u32be body.
func EncodePDU(pduType byte, body []byte) []byte {
	out := make([]byte, 6, 6+len(body))
	out[0] = pduType
	binary.BigEndian.PutUint32(out[2:6], uint32(len(body)))
	return append(out, body...)
}

// DecodePDU parses exactly one PDU; trailing bytes are an error.
func DecodePDU(b []byte) (pduType byte, body []byte, err error) {
	if len(b) < 6 {
		return 0, nil, fmt.Errorf("dicom: PDU too short (%d): %w", len(b), kernel.ErrMalformed)
	}
	n := binary.BigEndian.Uint32(b[2:6])
	if n > MaxPDUSize {
		return 0, nil, fmt.Errorf("dicom: PDU length %d too large: %w", n, kernel.ErrTooLarge)
	}
	if int(n) != len(b)-6 {
		return 0, nil, fmt.Errorf("dicom: PDU length %d != body %d: %w", n, len(b)-6, kernel.ErrMalformed)
	}
	return b[0], append([]byte(nil), b[6:]...), nil
}

// Item is one variable item: type(1) reserved(1) length u16be data.
type Item struct {
	Type byte
	Data []byte
}

func encodeItem(it Item) []byte {
	out := make([]byte, 4, 4+len(it.Data))
	out[0] = it.Type
	binary.BigEndian.PutUint16(out[2:4], uint16(len(it.Data)))
	return append(out, it.Data...)
}

func decodeItems(b []byte) ([]Item, error) {
	var items []Item
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("dicom: truncated item header: %w", kernel.ErrMalformed)
		}
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if len(b) < 4+n {
			return nil, fmt.Errorf("dicom: truncated item data: %w", kernel.ErrMalformed)
		}
		items = append(items, Item{Type: b[0], Data: append([]byte(nil), b[4:4+n]...)})
		b = b[4+n:]
	}
	return items, nil
}

// ApplicationContextItem builds item 0x10 carrying a UID (e.g.
// "1.2.840.10008.3.1.1.1", the DICOM Application Context Name).
func ApplicationContextItem(uid string) Item {
	return Item{Type: ItemApplicationContext, Data: []byte(uid)}
}

// PresentationContextItem builds item 0x20: context id, 3 reserved bytes,
// abstract-syntax sub-item (0x30), transfer-syntax sub-items (0x40).
func PresentationContextItem(id byte, abstractSyntax string, transferSyntaxes ...string) Item {
	data := []byte{id, 0, 0, 0}
	data = append(data, encodeItem(Item{Type: ItemAbstractSyntax, Data: []byte(abstractSyntax)})...)
	for _, ts := range transferSyntaxes {
		data = append(data, encodeItem(Item{Type: ItemTransferSyntax, Data: []byte(ts)})...)
	}
	return Item{Type: ItemPresentationContext, Data: data}
}

// UserInfoItem builds item 0x50 with a maximum-PDU-length sub-item (0x51).
func UserInfoItem(maxPDULength uint32) Item {
	sub := make([]byte, 4)
	binary.BigEndian.PutUint32(sub, maxPDULength)
	return Item{Type: ItemUserInformation, Data: encodeItem(Item{Type: ItemMaxPDULength, Data: sub})}
}

// Associate is an A-ASSOCIATE-RQ or -AC message.
type Associate struct {
	Type            byte // PDUAssociateRQ or PDUAssociateAC
	ProtocolVersion uint16
	CalledAE        string // max 16 chars, space-padded on wire
	CallingAE       string
	Items           []Item
}

func padAE(s string) ([]byte, error) {
	if len(s) > 16 {
		return nil, fmt.Errorf("dicom: AE title %q exceeds 16 chars: %w", s, kernel.ErrMalformed)
	}
	out := make([]byte, 16)
	for i := range out {
		out[i] = ' '
	}
	copy(out, s)
	return out, nil
}

// EncodeAssociate serialises an A-ASSOCIATE-RQ/AC PDU.
// Body: version u16be, reserved u16, called AE(16), calling AE(16),
// reserved(32), items.
func EncodeAssociate(a Associate) ([]byte, error) {
	if a.Type != PDUAssociateRQ && a.Type != PDUAssociateAC {
		return nil, fmt.Errorf("dicom: associate type must be RQ or AC, got 0x%02x: %w", a.Type, kernel.ErrMalformed)
	}
	called, err := padAE(a.CalledAE)
	if err != nil {
		return nil, err
	}
	calling, err := padAE(a.CallingAE)
	if err != nil {
		return nil, err
	}
	version := a.ProtocolVersion
	if version == 0 {
		version = 1
	}
	body := make([]byte, 0, 68)
	body = binary.BigEndian.AppendUint16(body, version)
	body = append(body, 0, 0)
	body = append(body, called...)
	body = append(body, calling...)
	body = append(body, make([]byte, 32)...)
	for _, it := range a.Items {
		if len(it.Data) > 0xFFFF {
			return nil, fmt.Errorf("dicom: item 0x%02x too large: %w", it.Type, kernel.ErrTooLarge)
		}
		body = append(body, encodeItem(it)...)
	}
	return EncodePDU(a.Type, body), nil
}

// DecodeAssociate parses an A-ASSOCIATE-RQ/AC PDU.
func DecodeAssociate(b []byte) (Associate, error) {
	pduType, body, err := DecodePDU(b)
	if err != nil {
		return Associate{}, err
	}
	if pduType != PDUAssociateRQ && pduType != PDUAssociateAC {
		return Associate{}, fmt.Errorf("dicom: expected associate RQ/AC, got 0x%02x: %w", pduType, kernel.ErrMalformed)
	}
	if len(body) < 68 {
		return Associate{}, fmt.Errorf("dicom: associate body too short (%d): %w", len(body), kernel.ErrMalformed)
	}
	items, err := decodeItems(body[68:])
	if err != nil {
		return Associate{}, err
	}
	return Associate{
		Type:            pduType,
		ProtocolVersion: binary.BigEndian.Uint16(body[0:2]),
		CalledAE:        strings.TrimRight(string(body[4:20]), " "),
		CallingAE:       strings.TrimRight(string(body[20:36]), " "),
		Items:           items,
	}, nil
}
