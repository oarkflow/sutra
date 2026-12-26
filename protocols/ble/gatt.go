package ble

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// GATT discovery over ATT (Bluetooth Core Spec Vol 3, Parts F/G).
// This is the PDU codec plus typed views of the three standard
// discovery procedures; driving the request/response loop (advancing
// the start handle until Attribute Not Found) is the caller's job.

// Well-known GATT declaration UUIDs (16-bit).
const (
	UUIDPrimaryService   uint16 = 0x2800
	UUIDSecondaryService uint16 = 0x2801
	UUIDInclude          uint16 = 0x2802
	UUIDCharacteristic   uint16 = 0x2803
)

// Characteristic property bits (declaration value byte 0).
const (
	PropBroadcast          byte = 0x01
	PropRead               byte = 0x02
	PropWriteWithoutResp   byte = 0x04
	PropWrite              byte = 0x08
	PropNotify             byte = 0x10
	PropIndicate           byte = 0x20
	PropAuthenticatedWrite byte = 0x40
	PropExtendedProperties byte = 0x80
)

// MaxMTU is the largest ATT MTU (512-byte value + 3-byte header + …
// the spec caps the MTU itself at 517).
const MaxMTU = 517

// NegotiatedMTU returns the effective MTU after an exchange: the
// smaller of the two peers' maxima, capped at MaxMTU. Either side
// advertising below DefaultMTU is a protocol error.
func NegotiatedMTU(local, remote uint16) (uint16, error) {
	if local < DefaultMTU || remote < DefaultMTU {
		return 0, fmt.Errorf("%w: MTU %d/%d below minimum %d", kernel.ErrMalformed, local, remote, DefaultMTU)
	}
	m := local
	if remote < m {
		m = remote
	}
	if m > MaxMTU {
		m = MaxMTU
	}
	return m, nil
}

// MaxValuePayload is the largest attribute value that fits one PDU at
// the given MTU (opcode + handle take 3 bytes). It returns 0 for an
// MTU below the minimum.
func MaxValuePayload(mtu uint16) int {
	if mtu < DefaultMTU {
		return 0
	}
	return int(mtu) - 3
}

// ExchangeMTURequest / ExchangeMTUResponse constructors (the exchange
// itself was already in the v0.1 codec; these name it).
func ExchangeMTURequest(mtu uint16) *PDU { return &PDU{Opcode: OpExchangeMTURequest, MTU: mtu} }
func ExchangeMTUResponse(mtu uint16) *PDU {
	return &PDU{Opcode: OpExchangeMTUResponse, MTU: mtu}
}

// DiscoveryEntry is one row of a discovery response. Which fields
// apply depends on the response opcode: Find Information fills
// Handle+UUID; Find By Type Value fills Handle+EndHandle; Read By
// Type fills Handle+Value; Read By Group Type fills
// Handle+EndHandle+Value.
type DiscoveryEntry struct {
	Handle    uint16
	EndHandle uint16
	UUID      []byte // wire order (128-bit little-endian)
	Value     []byte
}

func checkRange(p *PDU) error {
	if p.StartHandle == 0 || p.EndHandle < p.StartHandle {
		return fmt.Errorf("%w: invalid handle range %#04x..%#04x", kernel.ErrMalformed, p.StartHandle, p.EndHandle)
	}
	return nil
}

// UUID16 returns the wire bytes of a 16-bit UUID (little-endian).
func UUID16(u uint16) []byte {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], u)
	return b[:]
}

// ParseUUID converts "2800", "0x2800" or a canonical 128-bit UUID
// string to ATT wire bytes (128-bit reversed to little-endian).
func ParseUUID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) == 4 {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%w: UUID %q", kernel.ErrMalformed, s)
		}
		return []byte{b[1], b[0]}, nil
	}
	plain := strings.ReplaceAll(s, "-", "")
	if len(plain) != 32 {
		return nil, fmt.Errorf("%w: UUID %q", kernel.ErrMalformed, s)
	}
	b, err := hex.DecodeString(plain)
	if err != nil {
		return nil, fmt.Errorf("%w: UUID %q", kernel.ErrMalformed, s)
	}
	out := make([]byte, 16)
	for i := range b {
		out[15-i] = b[i]
	}
	return out, nil
}

// FormatUUID renders wire UUID bytes: 16-bit as "0x2800", 128-bit in
// canonical hyphenated form. Other lengths render as hex.
func FormatUUID(wire []byte) string {
	switch len(wire) {
	case 2:
		return fmt.Sprintf("0x%04x", binary.LittleEndian.Uint16(wire))
	case 16:
		var b [16]byte
		for i := range wire {
			b[15-i] = wire[i]
		}
		h := hex.EncodeToString(b[:])
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	default:
		return hex.EncodeToString(wire)
	}
}

// --- Discovery request constructors ---

// DiscoverPrimaryServicesRequest is Read By Group Type for 0x2800
// over [start, end] (use 0x0001..0xffff for all).
func DiscoverPrimaryServicesRequest(start, end uint16) *PDU {
	return &PDU{Opcode: OpReadByGroupTypeRequest, StartHandle: start, EndHandle: end, UUID: UUID16(UUIDPrimaryService)}
}

// DiscoverCharacteristicsRequest is Read By Type for 0x2803.
func DiscoverCharacteristicsRequest(start, end uint16) *PDU {
	return &PDU{Opcode: OpReadByTypeRequest, StartHandle: start, EndHandle: end, UUID: UUID16(UUIDCharacteristic)}
}

// DiscoverDescriptorsRequest is Find Information over [start, end].
func DiscoverDescriptorsRequest(start, end uint16) *PDU {
	return &PDU{Opcode: OpFindInformationRequest, StartHandle: start, EndHandle: end}
}

// FindByTypeValueRequest finds attributes of a 16-bit type whose
// value equals value (e.g. a primary service with a given UUID).
func FindByTypeValueRequest(start, end uint16, uuid uint16, value []byte) *PDU {
	return &PDU{Opcode: OpFindByTypeValueRequest, StartHandle: start, EndHandle: end, UUID: UUID16(uuid), Value: value}
}

// --- Typed views over discovery responses ---

// PrimaryService is one discovered primary service.
type PrimaryService struct {
	Handle    uint16 // declaration handle
	EndHandle uint16 // last handle of the service
	UUID      []byte // wire order
}

// ParsePrimaryServices reads a Read By Group Type (0x2800) response.
func ParsePrimaryServices(p *PDU) ([]PrimaryService, error) {
	if p == nil || p.Opcode != OpReadByGroupTypeResponse {
		return nil, fmt.Errorf("%w: not a Read By Group Type response", kernel.ErrMalformed)
	}
	out := make([]PrimaryService, 0, len(p.Entries))
	for _, e := range p.Entries {
		if len(e.Value) != 2 && len(e.Value) != 16 {
			return nil, fmt.Errorf("%w: service UUID length %d", kernel.ErrMalformed, len(e.Value))
		}
		out = append(out, PrimaryService{Handle: e.Handle, EndHandle: e.EndHandle, UUID: e.Value})
	}
	return out, nil
}

// Characteristic is one discovered characteristic declaration.
type Characteristic struct {
	Handle      uint16 // declaration handle
	Properties  byte
	ValueHandle uint16
	UUID        []byte // wire order
}

// ParseCharacteristics reads a Read By Type (0x2803) response; each
// value is properties(1) + value handle(2) + UUID(2 or 16).
func ParseCharacteristics(p *PDU) ([]Characteristic, error) {
	if p == nil || p.Opcode != OpReadByTypeResponse {
		return nil, fmt.Errorf("%w: not a Read By Type response", kernel.ErrMalformed)
	}
	out := make([]Characteristic, 0, len(p.Entries))
	for _, e := range p.Entries {
		if len(e.Value) != 5 && len(e.Value) != 19 {
			return nil, fmt.Errorf("%w: characteristic declaration length %d", kernel.ErrMalformed, len(e.Value))
		}
		out = append(out, Characteristic{
			Handle:      e.Handle,
			Properties:  e.Value[0],
			ValueHandle: binary.LittleEndian.Uint16(e.Value[1:]),
			UUID:        e.Value[3:],
		})
	}
	return out, nil
}

// Descriptor is one discovered attribute (typically a descriptor)
// from Find Information.
type Descriptor struct {
	Handle uint16
	UUID   []byte // wire order
}

// ParseDescriptors reads a Find Information response.
func ParseDescriptors(p *PDU) ([]Descriptor, error) {
	if p == nil || p.Opcode != OpFindInformationResponse {
		return nil, fmt.Errorf("%w: not a Find Information response", kernel.ErrMalformed)
	}
	out := make([]Descriptor, 0, len(p.Entries))
	for _, e := range p.Entries {
		out = append(out, Descriptor{Handle: e.Handle, UUID: e.UUID})
	}
	return out, nil
}

// --- Wire encode/decode of discovery responses ---

func encodeDiscoveryResponse(p *PDU) ([]byte, error) {
	if len(p.Entries) == 0 {
		return nil, fmt.Errorf("%w: discovery response with no entries (use Error Response / Attribute Not Found)", kernel.ErrMalformed)
	}
	var out []byte
	switch p.Opcode {
	case OpFindInformationResponse:
		format := p.Format
		if format == 0 { // infer from first entry
			switch len(p.Entries[0].UUID) {
			case 2:
				format = 1
			case 16:
				format = 2
			default:
				return nil, fmt.Errorf("%w: descriptor UUID length %d", kernel.ErrMalformed, len(p.Entries[0].UUID))
			}
		}
		want := map[byte]int{1: 2, 2: 16}[format]
		if want == 0 {
			return nil, fmt.Errorf("%w: Find Information format %d", kernel.ErrMalformed, format)
		}
		out = append(out, format)
		for _, e := range p.Entries {
			if len(e.UUID) != want {
				return nil, fmt.Errorf("%w: mixed UUID lengths in Find Information response", kernel.ErrMalformed)
			}
			out = binary.LittleEndian.AppendUint16(out, e.Handle)
			out = append(out, e.UUID...)
		}
	case OpFindByTypeValueResponse:
		for _, e := range p.Entries {
			out = binary.LittleEndian.AppendUint16(out, e.Handle)
			out = binary.LittleEndian.AppendUint16(out, e.EndHandle)
		}
	case OpReadByTypeResponse, OpReadByGroupTypeResponse:
		// Entry length byte, then fixed-size entries: handle(2) +
		// [end handle(2)] + value. All values must share one length
		// (spec: the server truncates/picks entries that fit).
		vlen := len(p.Entries[0].Value)
		header := 2
		if p.Opcode == OpReadByGroupTypeResponse {
			header = 4
		}
		if header+vlen > 255 {
			return nil, fmt.Errorf("%w: discovery entry %d bytes exceeds length byte", kernel.ErrTooLarge, header+vlen)
		}
		out = append(out, byte(header+vlen))
		for _, e := range p.Entries {
			if len(e.Value) != vlen {
				return nil, fmt.Errorf("%w: mixed value lengths in discovery response", kernel.ErrMalformed)
			}
			out = binary.LittleEndian.AppendUint16(out, e.Handle)
			if header == 4 {
				out = binary.LittleEndian.AppendUint16(out, e.EndHandle)
			}
			out = append(out, e.Value...)
		}
	}
	return out, nil
}

func decodeDiscoveryResponse(p *PDU, rest []byte) error {
	switch p.Opcode {
	case OpFindInformationResponse:
		if len(rest) < 1 {
			return fmt.Errorf("%w: Find Information response missing format", kernel.ErrMalformed)
		}
		p.Format = rest[0]
		var entryLen int
		switch p.Format {
		case 1:
			entryLen = 4
		case 2:
			entryLen = 18
		default:
			return fmt.Errorf("%w: Find Information format %d", kernel.ErrMalformed, p.Format)
		}
		body := rest[1:]
		if len(body) == 0 || len(body)%entryLen != 0 {
			return fmt.Errorf("%w: Find Information body %d bytes, entry %d", kernel.ErrMalformed, len(body), entryLen)
		}
		for len(body) > 0 {
			p.Entries = append(p.Entries, DiscoveryEntry{
				Handle: binary.LittleEndian.Uint16(body),
				UUID:   append([]byte(nil), body[2:entryLen]...),
			})
			body = body[entryLen:]
		}
	case OpFindByTypeValueResponse:
		if len(rest) == 0 || len(rest)%4 != 0 {
			return fmt.Errorf("%w: Find By Type Value body %d bytes", kernel.ErrMalformed, len(rest))
		}
		for len(rest) > 0 {
			p.Entries = append(p.Entries, DiscoveryEntry{
				Handle:    binary.LittleEndian.Uint16(rest),
				EndHandle: binary.LittleEndian.Uint16(rest[2:]),
			})
			rest = rest[4:]
		}
	case OpReadByTypeResponse, OpReadByGroupTypeResponse:
		if len(rest) < 1 {
			return fmt.Errorf("%w: discovery response missing entry length", kernel.ErrMalformed)
		}
		entryLen := int(rest[0])
		header := 2
		if p.Opcode == OpReadByGroupTypeResponse {
			header = 4
		}
		body := rest[1:]
		if entryLen < header || len(body) == 0 || len(body)%entryLen != 0 {
			return fmt.Errorf("%w: discovery entry length %d, body %d bytes", kernel.ErrMalformed, entryLen, len(body))
		}
		for len(body) > 0 {
			e := DiscoveryEntry{Handle: binary.LittleEndian.Uint16(body)}
			off := 2
			if header == 4 {
				e.EndHandle = binary.LittleEndian.Uint16(body[2:])
				off = 4
			}
			e.Value = append([]byte(nil), body[off:entryLen]...)
			p.Entries = append(p.Entries, e)
			body = body[entryLen:]
		}
	}
	return nil
}
