package smb2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"

	"github.com/oarkflow/sutra/kernel"
)

// NTLMSSP subset (MS-NLMP): negotiate (type 1) and authenticate (type 3)
// parsing, and challenge (type 2) construction, as carried in the
// SESSION_SETUP security buffer, raw or SPNEGO-wrapped (spnego.go).
//
// Authentication, stated plainly: verification is real but opt-in.
// When Options.Passwords or Options.NTHashes is configured, the type 3
// NTLMv2 response is verified against the account's NT hash and this
// session's random server challenge (ntlmv2.go); a wrong password
// fails with STATUS_LOGON_FAILURE and a session key is derived for
// signing. When neither is configured, SESSION_SETUP accepts any
// claimed username including anonymous (legacy test mode) and
// Options.AllowedUsers only filters the claimed name, proving nothing.
// Read the "what it proves / does not prove" note in ntlmv2.go before
// relying on either mode: NT hashes are password-equivalents.
// Channel binding (EPA) and MIC verification live in epa.go and are
// enforced when Options.RequireEPA / RequireMIC are set; without
// them relay is not detected. Kerberos is in kerberos.go.

// NTLMSSP message types.
const (
	NTLMNegotiate    = 1
	NTLMChallenge    = 2
	NTLMAuthenticate = 3
)

// NTLMSSP negotiate flags used by this subset (MS-NLMP 2.2.2.5).
const (
	NTLMFlagUnicode    = 0x00000001
	NTLMFlagOEM        = 0x00000002
	NTLMFlagRequestTgt = 0x00000004
	NTLMFlagSign       = 0x00000010
	NTLMFlagSeal       = 0x00000020
	NTLMFlagNTLM       = 0x00000200
	NTLMFlagAlwaysSign = 0x00008000
	NTLMFlagTargetInfo = 0x00800000
	NTLMFlagVersion    = 0x02000000
	NTLMFlag128        = 0x20000000
	NTLMFlagKeyExch    = 0x40000000
	NTLMFlag56         = 0x80000000
)

var ntlmSignature = []byte("NTLMSSP\x00")

// NTLMMessage is a parsed NTLMSSP token. Which fields are set depends on
// Type: Flags always; Domain/User/Workstation and response presence on
// authenticate; TargetName/ServerChallenge on challenge. The claimed
// identity fields are unauthenticated (see package-level note above).
type NTLMMessage struct {
	Type            uint32
	Flags           uint32
	Domain          string
	User            string
	Workstation     string
	TargetName      string
	ServerChallenge [8]byte
	HasLMResponse   bool
	HasNTResponse   bool
	// Authenticate (type 3) raw fields, for NTLMv2 verification.
	LMResponse          []byte
	NTResponse          []byte
	EncryptedSessionKey []byte
	// Challenge (type 2) target-info AV pairs, raw.
	TargetInfo []byte
	// Authenticate MIC (16 bytes at offset 72) if the fixed part
	// has room for Version+MIC before the payload; nil otherwise.
	MIC []byte
	// Raw is the token bytes as parsed (from the signature).
	Raw []byte
}

// FindNTLMSSP returns the offset of an NTLMSSP signature inside b (a raw
// token, or one embedded in a SPNEGO blob), or -1.
func FindNTLMSSP(b []byte) int { return bytes.Index(b, ntlmSignature) }

// ParseNTLMSSP parses a negotiate/challenge/authenticate token. b may
// be a SPNEGO blob containing the token; field offsets are taken
// relative to the signature, per MS-NLMP.
func ParseNTLMSSP(b []byte) (*NTLMMessage, error) {
	off := FindNTLMSSP(b)
	if off < 0 {
		return nil, fmt.Errorf("%w: no NTLMSSP signature", kernel.ErrMalformed)
	}
	b = b[off:]
	if len(b) < 12 {
		return nil, fmt.Errorf("%w: short NTLMSSP token", kernel.ErrMalformed)
	}
	m := &NTLMMessage{Type: binary.LittleEndian.Uint32(b[8:12]),
		Raw: append([]byte(nil), b...)}
	field := func(at int) (string, bool) {
		// Security buffer field: len u16, maxlen u16, offset u32.
		if len(b) < at+8 {
			return "", false
		}
		length := int(binary.LittleEndian.Uint16(b[at:]))
		start := int(binary.LittleEndian.Uint32(b[at+4:]))
		if length == 0 {
			return "", true
		}
		if start < 0 || start+length > len(b) {
			return "", false
		}
		raw := b[start : start+length]
		if m.Flags&NTLMFlagUnicode != 0 || m.Type != NTLMAuthenticate {
			s, err := DecodeUTF16LE(raw)
			if err != nil {
				return "", false
			}
			return s, true
		}
		return string(raw), true
	}
	present := func(at int) bool {
		if len(b) < at+8 {
			return false
		}
		return binary.LittleEndian.Uint16(b[at:]) > 0
	}
	rawField := func(at int) ([]byte, bool) {
		if len(b) < at+8 {
			return nil, false
		}
		length := int(binary.LittleEndian.Uint16(b[at:]))
		start := int(binary.LittleEndian.Uint32(b[at+4:]))
		if length == 0 {
			return nil, true
		}
		if start < 0 || start+length > len(b) {
			return nil, false
		}
		return append([]byte(nil), b[start:start+length]...), true
	}
	switch m.Type {
	case NTLMNegotiate:
		if len(b) < 16 {
			return nil, fmt.Errorf("%w: short NTLMSSP negotiate", kernel.ErrMalformed)
		}
		m.Flags = binary.LittleEndian.Uint32(b[12:16])
		// Domain/workstation fields are optional in type 1; best effort.
		m.Domain, _ = field(16)
		m.Workstation, _ = field(24)
	case NTLMChallenge:
		if len(b) < 48 {
			return nil, fmt.Errorf("%w: short NTLMSSP challenge", kernel.ErrMalformed)
		}
		m.Flags = binary.LittleEndian.Uint32(b[20:24])
		copy(m.ServerChallenge[:], b[24:32])
		name, ok := field(12)
		if !ok {
			return nil, fmt.Errorf("%w: bad NTLMSSP target name field", kernel.ErrMalformed)
		}
		m.TargetName = name
		if len(b) >= 48 {
			m.TargetInfo, _ = rawField(40)
		}
	case NTLMAuthenticate:
		if len(b) < 64 {
			return nil, fmt.Errorf("%w: short NTLMSSP authenticate", kernel.ErrMalformed)
		}
		m.Flags = binary.LittleEndian.Uint32(b[60:64])
		m.HasLMResponse = present(12)
		m.HasNTResponse = present(20)
		var rawOK bool
		if m.LMResponse, rawOK = rawField(12); !rawOK {
			return nil, fmt.Errorf("%w: bad NTLMSSP LM response field", kernel.ErrMalformed)
		}
		if m.NTResponse, rawOK = rawField(20); !rawOK {
			return nil, fmt.Errorf("%w: bad NTLMSSP NT response field", kernel.ErrMalformed)
		}
		if m.EncryptedSessionKey, rawOK = rawField(52); !rawOK {
			return nil, fmt.Errorf("%w: bad NTLMSSP session key field", kernel.ErrMalformed)
		}
		var ok bool
		if m.Domain, ok = field(28); !ok {
			return nil, fmt.Errorf("%w: bad NTLMSSP domain field", kernel.ErrMalformed)
		}
		if m.User, ok = field(36); !ok {
			return nil, fmt.Errorf("%w: bad NTLMSSP user field", kernel.ErrMalformed)
		}
		if m.Workstation, ok = field(44); !ok {
			return nil, fmt.Errorf("%w: bad NTLMSSP workstation field", kernel.ErrMalformed)
		}
		// MIC present iff payload starts at/after 88 (64 fixed +
		// 8 Version + 16 MIC). Older clients put payload at 64.
		if len(b) >= 88 {
			minPayload := len(b)
			for _, at := range []int{12, 20, 28, 36, 44, 52} {
				if binary.LittleEndian.Uint16(b[at:]) > 0 {
					if off := int(binary.LittleEndian.Uint32(b[at+4:])); off < minPayload {
						minPayload = off
					}
				}
			}
			if minPayload >= 88 {
				m.MIC = append([]byte(nil), b[72:88]...)
			}
		}
	default:
		return nil, fmt.Errorf("%w: unknown NTLMSSP message type %d", kernel.ErrMalformed, m.Type)
	}
	return m, nil
}

// BuildNTLMChallenge builds a type 2 challenge token with the given
// server challenge and target name, including a target-info AV-pair
// list (NetBIOS domain/computer names, timestamp, EOL).
func BuildNTLMChallenge(serverChallenge [8]byte, targetName string) []byte {
	if targetName == "" {
		targetName = "SUTRA"
	}
	name := EncodeUTF16LE(targetName)
	// Target info: MsvAvNbDomainName(2), MsvAvNbComputerName(1),
	// MsvAvTimestamp(7), EOL(0).
	var info []byte
	for _, av := range []struct {
		id    uint16
		value string
	}{{2, targetName}, {1, targetName}} {
		v := EncodeUTF16LE(av.value)
		info = binary.LittleEndian.AppendUint16(info, av.id)
		info = binary.LittleEndian.AppendUint16(info, uint16(len(v)))
		info = append(info, v...)
	}
	info = binary.LittleEndian.AppendUint16(info, AVMsvAvTimestamp)
	info = binary.LittleEndian.AppendUint16(info, 8)
	info = binary.LittleEndian.AppendUint64(info, filetime(time.Now()))
	info = binary.LittleEndian.AppendUint16(info, 0)
	info = binary.LittleEndian.AppendUint16(info, 0)

	const fixed = 56 // through the Version field
	b := make([]byte, fixed, fixed+len(name)+len(info))
	copy(b[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(b[8:12], NTLMChallenge)
	putField := func(at, length, offset int) {
		binary.LittleEndian.PutUint16(b[at:], uint16(length))
		binary.LittleEndian.PutUint16(b[at+2:], uint16(length))
		binary.LittleEndian.PutUint32(b[at+4:], uint32(offset))
	}
	putField(12, len(name), fixed)
	flags := uint32(NTLMFlagUnicode | NTLMFlagRequestTgt | NTLMFlagNTLM |
		NTLMFlagAlwaysSign | NTLMFlagTargetInfo | NTLMFlagVersion |
		NTLMFlag128 | NTLMFlag56)
	binary.LittleEndian.PutUint32(b[20:24], flags)
	copy(b[24:32], serverChallenge[:])
	// b[32:40] reserved context, zero.
	putField(40, len(info), fixed+len(name))
	// Version: 10.0, build 0, revision 15 (NTLMSSP_REVISION_W2K3).
	b[48], b[50], b[55] = 10, 0, 15
	b = append(b, name...)
	return append(b, info...)
}

// EncodeUTF16LE encodes s as UTF-16LE without a terminator, as used for
// SMB2 path names and NTLMSSP strings.
func EncodeUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[2*i:], u)
	}
	return b
}

// DecodeUTF16LE decodes UTF-16LE bytes (even length required).
func DecodeUTF16LE(b []byte) (string, error) {
	if len(b)%2 != 0 {
		return "", fmt.Errorf("%w: odd-length utf16le string", kernel.ErrMalformed)
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// SessionSetupRequest is the parsed SESSION_SETUP request body
// (MS-SMB2 2.2.5).
type SessionSetupRequest struct {
	SecurityMode      uint8
	Capabilities      uint32
	SecurityBuffer    []byte // SPNEGO or raw NTLMSSP token
	PreviousSessionID uint64
}

// ParseSessionSetupRequest parses a SESSION_SETUP request body.
func ParseSessionSetupRequest(body []byte) (*SessionSetupRequest, error) {
	if len(body) < 24 {
		return nil, fmt.Errorf("%w: short session setup request", kernel.ErrMalformed)
	}
	if ss := binary.LittleEndian.Uint16(body[0:2]); ss != 25 {
		return nil, fmt.Errorf("%w: bad session setup structure size %d", kernel.ErrMalformed, ss)
	}
	r := &SessionSetupRequest{
		SecurityMode:      body[3],
		Capabilities:      binary.LittleEndian.Uint32(body[4:8]),
		PreviousSessionID: binary.LittleEndian.Uint64(body[16:24]),
	}
	off := int(binary.LittleEndian.Uint16(body[12:14]))
	length := int(binary.LittleEndian.Uint16(body[14:16]))
	// Offsets are from the start of the SMB2 header.
	start := off - HeaderLen
	if length > 0 {
		if start < 0 || start+length > len(body) {
			return nil, fmt.Errorf("%w: session setup security buffer out of range", kernel.ErrMalformed)
		}
		r.SecurityBuffer = append([]byte(nil), body[start:start+length]...)
	}
	return r, nil
}

// Session flags in the SESSION_SETUP response.
const (
	SessionFlagGuest = 0x0001
	SessionFlagNull  = 0x0002
)

// EncodeSessionSetupResponse builds a SESSION_SETUP response body
// (structure size 9) carrying securityBuffer (e.g. an NTLMSSP
// challenge; empty on final success in this subset).
func EncodeSessionSetupResponse(sessionFlags uint16, securityBuffer []byte) []byte {
	b := make([]byte, 8, 8+len(securityBuffer))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], sessionFlags)
	binary.LittleEndian.PutUint16(b[4:6], HeaderLen+8)
	binary.LittleEndian.PutUint16(b[6:8], uint16(len(securityBuffer)))
	return append(b, securityBuffer...)
}
