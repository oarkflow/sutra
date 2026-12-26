package smb2

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"hash"
)

// Extended Protection for Authentication (EPA / channel binding)
// and NTLMSSP MIC verification (MS-NLMP §3.1.5.1.2, RFC 5056).
//
// Channel bindings: the GSS channel-bindings structure is hashed
// with MD5; for SMB over TLS the application data is
// "tls-server-end-point:" || hash(server certificate). The hash
// travels in the NTLMv2 blob as AV pair MsvAvChannelBindings (10)
// and in the Kerberos authenticator as the 0x8003 checksum
// (kerberos.go). A relayed authentication carries the bindings of
// the attacker's channel, so a server that knows its own bindings
// hash and requires a match detects the relay — provided the
// client actually sends bindings and the server requires them
// (Options.RequireEPA + Options.ChannelBindingsHash). Without
// RequireEPA, absence is accepted (legacy clients), which is not
// relay protection; that tradeoff is the caller's explicit choice.
//
// MIC: HMAC-MD5(exported session key, negotiate || challenge ||
// authenticate-with-MIC-zeroed), 16 bytes at offset 72 of the
// authenticate message (after the 8-byte Version). Verifying it
// (Options.RequireMIC) proves the three messages belong to one
// exchange and were not spliced by a relay/MITM downgrading flags.

// ChannelBindings is a GSS-API channel bindings structure
// (RFC 2744 §3.11). Address types: 0 = unspecified; the SMB/TLS
// case leaves addresses empty and sets ApplicationData only.
type ChannelBindings struct {
	InitiatorAddrType uint32
	InitiatorAddr     []byte
	AcceptorAddrType  uint32
	AcceptorAddr      []byte
	ApplicationData   []byte
}

// Encode serializes the bindings structure as hashed by GSS:
// addrtype, length, bytes for initiator and acceptor, then
// application-data length + bytes (all little-endian u32).
func (cb ChannelBindings) Encode() []byte {
	var out []byte
	put := func(v uint32) { out = binary.LittleEndian.AppendUint32(out, v) }
	put(cb.InitiatorAddrType)
	put(uint32(len(cb.InitiatorAddr)))
	out = append(out, cb.InitiatorAddr...)
	put(cb.AcceptorAddrType)
	put(uint32(len(cb.AcceptorAddr)))
	out = append(out, cb.AcceptorAddr...)
	put(uint32(len(cb.ApplicationData)))
	out = append(out, cb.ApplicationData...)
	return out
}

// Hash is the MD5 channel-bindings hash carried in NTLM/Kerberos.
func (cb ChannelBindings) Hash() []byte {
	sum := md5.Sum(cb.Encode())
	return sum[:]
}

// TLSChannelBindingsHash computes the EPA bindings hash for a TLS
// server certificate (DER): application data is
// "tls-server-end-point:" + hash(cert), where the hash algorithm
// follows the certificate signature algorithm (MD5/SHA1 certs use
// SHA-256, per RFC 5929). Unparseable certs fall back to SHA-256
// over the raw bytes (documented; pass a real cert).
func TLSChannelBindingsHash(certDER []byte) []byte {
	var h hash.Hash = sha256.New()
	if cert, err := x509.ParseCertificate(certDER); err == nil {
		switch cert.SignatureAlgorithm {
		case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
			h = sha512.New384()
		case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
			h = sha512.New()
		default:
			h = sha256.New()
		}
	}
	h.Write(certDER)
	appData := append([]byte("tls-server-end-point:"), h.Sum(nil)...)
	return ChannelBindings{ApplicationData: appData}.Hash()
}

// NTLMChannelBindings extracts the MsvAvChannelBindings hash from
// an authenticate token's NTLMv2 blob, if present.
func NTLMChannelBindings(token *NTLMMessage) ([]byte, bool) {
	if token == nil || len(token.NTResponse) == 0 {
		return nil, false
	}
	_, blob, err := ParseNTLMv2Response(token.NTResponse)
	if err != nil || len(blob.TargetInfo) == 0 {
		return nil, false
	}
	pairs, err := ParseAVPairs(blob.TargetInfo)
	if err != nil {
		return nil, false
	}
	for _, p := range pairs {
		if p.ID == AVMsvAvChannelBindings {
			return p.Value, true
		}
	}
	return nil, false
}

// CheckNTLMChannelBinding reports whether the token carries exactly
// the expected bindings hash (constant-time). Absence is false.
func CheckNTLMChannelBinding(token *NTLMMessage, expectedHash []byte) bool {
	got, ok := NTLMChannelBindings(token)
	if !ok || len(got) != len(expectedHash) {
		return false
	}
	return subtle.ConstantTimeCompare(got, expectedHash) == 1
}

// NTLMAVFlags extracts MsvAvFlags from the blob (bit 0x2 = MIC
// present), if present.
func NTLMAVFlags(token *NTLMMessage) (uint32, bool) {
	if token == nil || len(token.NTResponse) == 0 {
		return 0, false
	}
	_, blob, err := ParseNTLMv2Response(token.NTResponse)
	if err != nil || len(blob.TargetInfo) == 0 {
		return 0, false
	}
	pairs, err := ParseAVPairs(blob.TargetInfo)
	if err != nil {
		return 0, false
	}
	for _, p := range pairs {
		if p.ID == AVMsvAvFlags && len(p.Value) == 4 {
			return binary.LittleEndian.Uint32(p.Value), true
		}
	}
	return 0, false
}

// ComputeNTLMMIC computes the authenticate-message MIC:
// HMAC-MD5(exportedSessionKey, negotiate || challenge ||
// authenticate) with the MIC field (bytes 72:88) zeroed.
func ComputeNTLMMIC(exportedSessionKey, negotiate, challenge, authenticate []byte) []byte {
	auth := append([]byte(nil), authenticate...)
	if len(auth) >= 88 {
		for i := 72; i < 88; i++ {
			auth[i] = 0
		}
	}
	mac := hmac.New(md5.New, exportedSessionKey)
	mac.Write(negotiate)
	mac.Write(challenge)
	mac.Write(auth)
	return mac.Sum(nil)
}

// VerifyNTLMMIC checks the MIC embedded in authenticate (offset
// 72) against the three-message exchange. Constant-time.
func VerifyNTLMMIC(exportedSessionKey, negotiate, challenge, authenticate []byte) bool {
	if len(authenticate) < 88 {
		return false
	}
	want := ComputeNTLMMIC(exportedSessionKey, negotiate, challenge, authenticate)
	return subtle.ConstantTimeCompare(want, authenticate[72:88]) == 1
}

// ApplyNTLMMIC writes mic into an authenticate message at offset
// 72. The message must have room (fixed part 64 + Version 8 + MIC
// 16 = 88 before payload); it returns false if it does not.
func ApplyNTLMMIC(authenticate, mic []byte) bool {
	if len(authenticate) < 88 || len(mic) != 16 {
		return false
	}
	copy(authenticate[72:88], mic)
	return true
}
