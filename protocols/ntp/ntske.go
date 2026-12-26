package ntp

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/oarkflow/sutra/kernel"
)

// NTS Key Establishment (RFC 8915 §4) record codec. The TLS
// transport, cookie minting, key export and authenticator are in
// nts.go. What is here: the record framing
// (critical bit + 15-bit type + uint16 body length), typed
// constructors/parsers for the defined record types, message
// validation, and client-request / server-response builders.
//
// Autokey (RFC 5906) is a documented placeholder only: it was
// obsoleted by NTS (RFC 8915) and is not implemented; see
// ErrAutokeyNotImplemented.

// ErrAutokeyNotImplemented marks the Autokey placeholder: RFC 5906
// Autokey authentication is not implemented (obsoleted by NTS) and
// no Autokey extension fields are generated or verified.
var ErrAutokeyNotImplemented = fmt.Errorf(
	"%w: ntp: Autokey (RFC 5906) not implemented; use NTS (RFC 8915)",
	kernel.ErrNativeCore)

// NTS-KE record types (RFC 8915 §4.1).
const (
	NTSKEEndOfMessage   = 0
	NTSKENextProtocol   = 1
	NTSKEError          = 2
	NTSKEWarning        = 3
	NTSKEAEADAlgorithm  = 4
	NTSKENewCookie      = 5
	NTSKEServer         = 6
	NTSKEPort           = 7
	ntskeMaxRecordType  = 0x7fff
	ntskeMaxBodyLength  = 0xffff
	ntskeRecordHeadSize = 4
)

// NTS Next Protocol IDs and AEAD algorithm IDs (RFC 8915 §4.1.2,
// §4.1.5; AEAD IDs are the IANA AEAD registry values).
const (
	NTSProtocolNTPv4     = 0
	NTSAEADAESSIVCMAC256 = 15
	NTSAEADAES128GCMSIV  = 30
	NTSDefaultPort       = 123
	NTSKEDefaultPort     = 4460 // NTS-KE TLS port
)

// NTS-KE error codes (RFC 8915 §4.1.3). Warning codes (§4.1.4) are
// unassigned in the RFC; the codec carries them opaquely.
const (
	NTSKEErrorUnrecognizedCritical = 0
	NTSKEErrorBadRequest           = 1
	NTSKEErrorInternalServerError  = 2
)

// NTSKERecord is one NTS-KE record. Body is the raw record body.
type NTSKERecord struct {
	Critical bool
	Type     uint16
	Body     []byte
}

// EncodeNTSKERecords frames records: critical bit, 15-bit type,
// uint16 body length, body.
func EncodeNTSKERecords(records []NTSKERecord) ([]byte, error) {
	var out []byte
	for _, r := range records {
		if r.Type > ntskeMaxRecordType {
			return nil, malformed("NTS-KE record type %d exceeds 15 bits", r.Type)
		}
		if len(r.Body) > ntskeMaxBodyLength {
			return nil, malformed("NTS-KE record type %d body %d bytes exceeds uint16 length",
				r.Type, len(r.Body))
		}
		head := r.Type
		if r.Critical {
			head |= 0x8000
		}
		out = binary.BigEndian.AppendUint16(out, head)
		out = binary.BigEndian.AppendUint16(out, uint16(len(r.Body)))
		out = append(out, r.Body...)
	}
	return out, nil
}

// DecodeNTSKERecords parses a whole NTS-KE message body. It is
// framing-only: use ValidateNTSKEMessage for the semantic rules.
func DecodeNTSKERecords(b []byte) ([]NTSKERecord, error) {
	var records []NTSKERecord
	for len(b) > 0 {
		if len(b) < ntskeRecordHeadSize {
			return nil, malformed("truncated NTS-KE record header (%d bytes)", len(b))
		}
		head := binary.BigEndian.Uint16(b)
		length := int(binary.BigEndian.Uint16(b[2:]))
		if len(b)-ntskeRecordHeadSize < length {
			return nil, malformed("NTS-KE record type %d body truncated: %d of %d",
				head&0x7fff, len(b)-ntskeRecordHeadSize, length)
		}
		records = append(records, NTSKERecord{
			Critical: head&0x8000 != 0,
			Type:     head & 0x7fff,
			Body:     append([]byte(nil), b[4:4+length]...),
		})
		b = b[4+length:]
	}
	return records, nil
}

// uint16ListBody / parseUint16List handle Next Protocol and AEAD
// bodies (sequences of uint16 IDs).
func uint16ListBody(ids []uint16) []byte {
	body := make([]byte, 0, 2*len(ids))
	for _, id := range ids {
		body = binary.BigEndian.AppendUint16(body, id)
	}
	return body
}

func parseUint16List(r NTSKERecord) ([]uint16, error) {
	if len(r.Body)%2 != 0 {
		return nil, malformed("NTS-KE record type %d body %d bytes, want even", r.Type, len(r.Body))
	}
	ids := make([]uint16, 0, len(r.Body)/2)
	for i := 0; i < len(r.Body); i += 2 {
		ids = append(ids, binary.BigEndian.Uint16(r.Body[i:]))
	}
	return ids, nil
}

// NTSKENextProtocolRecord builds a Next Protocol Negotiation record
// (critical in client requests per RFC 8915 §4.1.2).
func NTSKENextProtocolRecord(critical bool, protocolIDs ...uint16) NTSKERecord {
	return NTSKERecord{Critical: critical, Type: NTSKENextProtocol, Body: uint16ListBody(protocolIDs)}
}

// NextProtocolIDs parses a Next Protocol record body.
func (r NTSKERecord) NextProtocolIDs() ([]uint16, error) {
	if r.Type != NTSKENextProtocol {
		return nil, malformed("record type %d is not Next Protocol", r.Type)
	}
	return parseUint16List(r)
}

// NTSKEAEADRecord builds an AEAD Algorithm Negotiation record.
func NTSKEAEADRecord(critical bool, algorithmIDs ...uint16) NTSKERecord {
	return NTSKERecord{Critical: critical, Type: NTSKEAEADAlgorithm, Body: uint16ListBody(algorithmIDs)}
}

// AEADAlgorithmIDs parses an AEAD Algorithm record body.
func (r NTSKERecord) AEADAlgorithmIDs() ([]uint16, error) {
	if r.Type != NTSKEAEADAlgorithm {
		return nil, malformed("record type %d is not AEAD Algorithm", r.Type)
	}
	return parseUint16List(r)
}

// NTSKECookieRecord builds a New Cookie for NTPv4 record (opaque
// cookie bytes minted by the server; critical bit must be clear
// per RFC 8915 §4.1.6 — enforced by ValidateNTSKEMessage).
func NTSKECookieRecord(cookie []byte) NTSKERecord {
	return NTSKERecord{Type: NTSKENewCookie, Body: append([]byte(nil), cookie...)}
}

// NTSKEServerRecord builds an NTPv4 Server Negotiation record
// (ASCII hostname or IP literal).
func NTSKEServerRecord(server string) (NTSKERecord, error) {
	if server == "" || strings.ContainsAny(server, "\x00 \t\r\n") {
		return NTSKERecord{}, malformed("NTS-KE server %q", server)
	}
	for i := 0; i < len(server); i++ {
		if server[i] > 0x7e {
			return NTSKERecord{}, malformed("NTS-KE server %q is not ASCII", server)
		}
	}
	return NTSKERecord{Type: NTSKEServer, Body: []byte(server)}, nil
}

// ServerName parses an NTPv4 Server record body.
func (r NTSKERecord) ServerName() (string, error) {
	if r.Type != NTSKEServer {
		return "", malformed("record type %d is not NTPv4 Server", r.Type)
	}
	if len(r.Body) == 0 {
		return "", malformed("empty NTS-KE server record")
	}
	return string(r.Body), nil
}

// NTSKEPortRecord builds an NTPv4 Port Negotiation record.
func NTSKEPortRecord(port uint16) NTSKERecord {
	return NTSKERecord{Type: NTSKEPort, Body: binary.BigEndian.AppendUint16(nil, port)}
}

// Port parses an NTPv4 Port record body.
func (r NTSKERecord) Port() (uint16, error) {
	if r.Type != NTSKEPort {
		return 0, malformed("record type %d is not NTPv4 Port", r.Type)
	}
	if len(r.Body) != 2 {
		return 0, malformed("NTS-KE port body %d bytes, want 2", len(r.Body))
	}
	return binary.BigEndian.Uint16(r.Body), nil
}

// NTSKEErrorRecord builds an Error record with a uint16 code.
func NTSKEErrorRecord(code uint16) NTSKERecord {
	return NTSKERecord{Critical: true, Type: NTSKEError,
		Body: binary.BigEndian.AppendUint16(nil, code)}
}

// NTSKEWarningRecord builds a Warning record with a uint16 code.
func NTSKEWarningRecord(code uint16) NTSKERecord {
	return NTSKERecord{Critical: true, Type: NTSKEWarning,
		Body: binary.BigEndian.AppendUint16(nil, code)}
}

// Code parses an Error/Warning record body.
func (r NTSKERecord) Code() (uint16, error) {
	if r.Type != NTSKEError && r.Type != NTSKEWarning {
		return 0, malformed("record type %d has no code", r.Type)
	}
	if len(r.Body) != 2 {
		return 0, malformed("NTS-KE error/warning body %d bytes, want 2", len(r.Body))
	}
	return binary.BigEndian.Uint16(r.Body), nil
}

// NTSKEEndOfMessageRecord is the terminating record (critical set,
// empty body, must be last).
func NTSKEEndOfMessageRecord() NTSKERecord {
	return NTSKERecord{Critical: true, Type: NTSKEEndOfMessage}
}

// FindNTSKERecords returns all records of the given type.
func FindNTSKERecords(records []NTSKERecord, typ uint16) []NTSKERecord {
	var out []NTSKERecord
	for _, r := range records {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

// ValidateNTSKEMessage checks the RFC 8915 §4 message rules this
// subset enforces: exactly one End of Message, critical and last;
// per-type body shapes (even-length ID lists, 2-byte port/error/
// warning, non-empty server); cookie records non-critical. Unknown
// record types are allowed here — whether an unknown critical
// record aborts negotiation is the peer's decision (see
// UnrecognizedCritical).
func ValidateNTSKEMessage(records []NTSKERecord) error {
	if len(records) == 0 {
		return malformed("empty NTS-KE message")
	}
	for i, r := range records {
		last := i == len(records)-1
		switch r.Type {
		case NTSKEEndOfMessage:
			if !last {
				return malformed("NTS-KE End of Message is not last")
			}
			if !r.Critical {
				return malformed("NTS-KE End of Message critical bit clear")
			}
			if len(r.Body) != 0 {
				return malformed("NTS-KE End of Message body %d bytes", len(r.Body))
			}
		case NTSKENextProtocol, NTSKEAEADAlgorithm:
			if _, err := parseUint16List(r); err != nil {
				return err
			}
		case NTSKEError, NTSKEWarning:
			if _, err := r.Code(); err != nil {
				return err
			}
		case NTSKENewCookie:
			if r.Critical {
				return malformed("NTS-KE cookie record critical bit set")
			}
			if len(r.Body) == 0 {
				return malformed("empty NTS-KE cookie record")
			}
		case NTSKEServer:
			if _, err := r.ServerName(); err != nil {
				return err
			}
		case NTSKEPort:
			if _, err := r.Port(); err != nil {
				return err
			}
		}
		if last && r.Type != NTSKEEndOfMessage {
			return malformed("NTS-KE message lacks End of Message record")
		}
	}
	return nil
}

// UnrecognizedCritical returns the first critical record whose type
// is not in known, or nil. Per RFC 8915 §4, a peer receiving one
// responds with an Error record (code
// NTSKEErrorUnrecognizedCritical) — or, for a client receiving it
// in a response, aborts.
func UnrecognizedCritical(records []NTSKERecord, known map[uint16]bool) *NTSKERecord {
	for i := range records {
		if records[i].Critical && !known[records[i].Type] {
			return &records[i]
		}
	}
	return nil
}

// KnownNTSKETypes is the set of record types this codec understands,
// for UnrecognizedCritical.
func KnownNTSKETypes() map[uint16]bool {
	return map[uint16]bool{
		NTSKEEndOfMessage: true, NTSKENextProtocol: true,
		NTSKEError: true, NTSKEWarning: true,
		NTSKEAEADAlgorithm: true, NTSKENewCookie: true,
		NTSKEServer: true, NTSKEPort: true,
	}
}

// NTSKEClientRequest builds a client NTS-KE request: critical Next
// Protocol (NTPv4), critical AEAD algorithms in preference order,
// End of Message. Empty aeadIDs defaults to AES-SIV-CMAC-256, the
// mandatory-to-implement algorithm.
func NTSKEClientRequest(aeadIDs []uint16) []NTSKERecord {
	if len(aeadIDs) == 0 {
		aeadIDs = []uint16{NTSAEADAESSIVCMAC256}
	}
	return []NTSKERecord{
		NTSKENextProtocolRecord(true, NTSProtocolNTPv4),
		NTSKEAEADRecord(true, aeadIDs...),
		NTSKEEndOfMessageRecord(),
	}
}

// NTSKEServerResponse builds a server NTS-KE response: Next
// Protocol (NTPv4), the chosen AEAD algorithm, one cookie record
// per cookie, optional server/port redirection (empty server and
// zero port omit those records), End of Message.
func NTSKEServerResponse(aeadID uint16, cookies [][]byte, server string, port uint16) ([]NTSKERecord, error) {
	records := []NTSKERecord{
		NTSKENextProtocolRecord(false, NTSProtocolNTPv4),
		NTSKEAEADRecord(false, aeadID),
	}
	for _, cookie := range cookies {
		if len(cookie) == 0 {
			return nil, malformed("empty NTS cookie")
		}
		records = append(records, NTSKECookieRecord(cookie))
	}
	if server != "" {
		rec, err := NTSKEServerRecord(server)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	if port != 0 {
		records = append(records, NTSKEPortRecord(port))
	}
	return append(records, NTSKEEndOfMessageRecord()), nil
}
