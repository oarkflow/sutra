package smb2

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// NTLMv2 authentication verification (MS-NLMP §3.3.2) and SMB2/3
// message signing (MS-SMB2 §3.1.4.1, §3.2.4.1.1 / §3.3.5.2.4 subset).
//
// What verification proves, and what it does not — read this before
// trusting a session:
//
//   - A correct NTLMv2 response proves the client knows the account's
//     NT hash (MD4 of the UTF-16LE password) at the time of this
//     server's fresh 8-byte challenge. It does NOT prove knowledge of
//     the password itself: the NT hash is password-equivalent for NTLM
//     ("pass-the-hash"), so anyone who steals the hash authenticates
//     without the password. Storing NT hashes server-side
//     (Options.NTHashes) is therefore storing credential-equivalents.
//   - By itself it does not bind the authentication to this
//     connection or channel: relay detection needs EPA channel
//     binding + MIC verification (epa.go), enforced only when
//     Options.RequireEPA / RequireMIC are configured with the
//     server's bindings hash. The blob timestamp is
//     parsed but not freshness-checked; freshness rests on the server
//     challenge being random per session (it is, via crypto/rand).
//   - NTLMv1 responses are never accepted by the verifier (only the
//     v2 blob shape), and LM responses are ignored entirely.
//   - Signing, when a session key was derived from a verified
//     exchange, proves subsequent messages were produced by a holder
//     of that session key and were not modified. It does not encrypt
//     anything, and in the no-credentials mode there is no session key
//     and signing is flag-only (see Options.RequireSigning).

// NTHash is the NT one-way function: MD4(UTF-16LE(password)).
func NTHash(password string) [16]byte {
	return md4Sum(EncodeUTF16LE(password))
}

// NTOWFv2 derives the NTLMv2 response key:
// HMAC-MD5(NTHash, UTF16LE(UPPER(user) + domain)). Domain is used
// as-is (not upper-cased), per MS-NLMP.
func NTOWFv2(ntHash [16]byte, user, domain string) []byte {
	mac := hmac.New(md5.New, ntHash[:])
	mac.Write(EncodeUTF16LE(strings.ToUpper(user) + domain))
	return mac.Sum(nil)
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(md5.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

// NTLMv2Blob is the parsed "temp" blob of an NTLMv2 NT response
// (MS-NLMP §2.2.2.7 / §3.3.2): NTProofStr is separate, this is the
// remainder of the response.
type NTLMv2Blob struct {
	Timestamp       uint64 // FILETIME as sent by the client (not checked)
	ClientChallenge [8]byte
	TargetInfo      []byte // AV pairs, raw, as echoed by the client
	Raw             []byte // whole blob (HMAC input after the challenge)
}

// AVPair is one target-info attribute-value pair.
type AVPair struct {
	ID    uint16
	Value []byte
}

// AV pair ids (MS-NLMP §2.2.2.1).
const (
	AVMsvAvEOL             = 0
	AVMsvAvNbComputerName  = 1
	AVMsvAvNbDomainName    = 2
	AVMsvAvDnsComputerName = 3
	AVMsvAvDnsDomainName   = 4
	AVMsvAvTimestamp       = 7
	AVMsvAvFlags           = 6
	AVMsvAvTargetName      = 9
	AVMsvAvChannelBindings = 10
)

// ParseAVPairs parses a target-info AV-pair list up to and including
// the MsvAvEOL terminator. Trailing bytes after EOL are an error in
// strict contexts; here they are ignored (the blob adds 4 reserved
// zero bytes after the pairs).
func ParseAVPairs(b []byte) ([]AVPair, error) {
	var out []AVPair
	for {
		if len(b) < 4 {
			return nil, fmt.Errorf("%w: truncated AV pair", kernel.ErrMalformed)
		}
		id := binary.LittleEndian.Uint16(b[0:2])
		n := int(binary.LittleEndian.Uint16(b[2:4]))
		if len(b) < 4+n {
			return nil, fmt.Errorf("%w: AV pair value truncated", kernel.ErrMalformed)
		}
		out = append(out, AVPair{ID: id, Value: append([]byte(nil), b[4:4+n]...)})
		b = b[4+n:]
		if id == AVMsvAvEOL {
			return out, nil
		}
		if len(out) > 64 {
			return nil, fmt.Errorf("%w: too many AV pairs", kernel.ErrMalformed)
		}
	}
}

// EncodeAVPairs serializes AV pairs, appending MsvAvEOL if absent.
func EncodeAVPairs(pairs []AVPair) []byte {
	var b []byte
	hasEOL := false
	for _, p := range pairs {
		b = binary.LittleEndian.AppendUint16(b, p.ID)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(p.Value)))
		b = append(b, p.Value...)
		if p.ID == AVMsvAvEOL {
			hasEOL = true
		}
	}
	if !hasEOL {
		b = append(b, 0, 0, 0, 0)
	}
	return b
}

// ParseNTLMv2Response splits an NT challenge response into NTProofStr
// and the parsed blob. A response that is not v2-shaped (e.g. a
// 24-byte NTLMv1 response) is an error.
func ParseNTLMv2Response(ntResponse []byte) (proof []byte, blob *NTLMv2Blob, err error) {
	// proof(16) + blob header(28) + at least EOL AV pair(4) + reserved(4)
	if len(ntResponse) < 16+28+4 {
		return nil, nil, fmt.Errorf("%w: NT response too short for NTLMv2 (%d bytes)", kernel.ErrMalformed, len(ntResponse))
	}
	proof = ntResponse[:16]
	raw := ntResponse[16:]
	if raw[0] != 1 || raw[1] != 1 { // RespType, HiRespType
		return nil, nil, fmt.Errorf("%w: NT response is not NTLMv2 (resp type %d.%d)", kernel.ErrMalformed, raw[0], raw[1])
	}
	blob = &NTLMv2Blob{Raw: append([]byte(nil), raw...)}
	blob.Timestamp = binary.LittleEndian.Uint64(raw[8:16])
	copy(blob.ClientChallenge[:], raw[16:24])
	// AV pairs start at offset 28; the final 4 bytes are reserved.
	if len(raw) > 32 {
		blob.TargetInfo = append([]byte(nil), raw[28:len(raw)-4]...)
		if _, err := ParseAVPairs(blob.TargetInfo); err != nil {
			return nil, nil, err
		}
	}
	return proof, blob, nil
}

// VerifyNTLMv2 checks an NT challenge response against the account's
// NT hash and this server's challenge. On success it returns the
// SessionBaseKey (HMAC-MD5(NTOWFv2, NTProofStr)). The comparison is
// constant-time. A wrong password/hash, wrong user/domain, or a
// response to a different server challenge all fail identically.
func VerifyNTLMv2(ntHash [16]byte, user, domain string, serverChallenge [8]byte, ntResponse []byte) (sessionBaseKey []byte, err error) {
	proof, blob, err := ParseNTLMv2Response(ntResponse)
	if err != nil {
		return nil, err
	}
	key := NTOWFv2(ntHash, user, domain)
	want := hmacMD5(key, serverChallenge[:], blob.Raw)
	if subtle.ConstantTimeCompare(want, proof) != 1 {
		return nil, fmt.Errorf("%w: NTLMv2 response verification failed", kernel.ErrMalformed)
	}
	return hmacMD5(key, proof), nil
}

// BuildNTLMv2Response is the client side: it builds the NT response
// (NTProofStr || blob) for a challenge, echoing targetInfo AV pairs.
// It exists for tests and tooling; a real client must use a random
// client challenge.
func BuildNTLMv2Response(ntHash [16]byte, user, domain string, serverChallenge, clientChallenge [8]byte, timestamp time.Time, targetInfo []byte) []byte {
	blob := make([]byte, 28)
	blob[0], blob[1] = 1, 1 // RespType, HiRespType
	binary.LittleEndian.PutUint64(blob[8:16], filetime(timestamp))
	copy(blob[16:24], clientChallenge[:])
	blob = append(blob, targetInfo...)
	blob = append(blob, 0, 0, 0, 0) // reserved
	key := NTOWFv2(ntHash, user, domain)
	proof := hmacMD5(key, serverChallenge[:], blob)
	return append(proof, blob...)
}

// ExportedSessionKey derives the session key used for SMB signing from
// a verified exchange: if the client sent an EncryptedRandomSessionKey
// (KEY_EXCH), it is RC4-decrypted with the SessionBaseKey; otherwise
// the SessionBaseKey itself is the exported key (MS-NLMP §3.4.5).
func ExportedSessionKey(sessionBaseKey, encryptedRandomSessionKey []byte) []byte {
	if len(encryptedRandomSessionKey) == 0 {
		return append([]byte(nil), sessionBaseKey...)
	}
	cipher, err := rc4.NewCipher(sessionBaseKey)
	if err != nil {
		return nil
	}
	out := make([]byte, len(encryptedRandomSessionKey))
	cipher.XORKeyStream(out, encryptedRandomSessionKey)
	return out
}
