package nats

// NKey and account-JWT auth subset (v0.4.0).
//
// NKey: the server advertises a random nonce in INFO when NKey or
// JWT auth is configured. CONNECT carries {"nkey": <public key>,
// "sig": base64(ed25519.Sign(private, nonce))}. Public keys use the
// real NKeys encoding (prefix byte + 32-byte ed25519 key + CRC16,
// base32, no padding: user keys start 'U', account keys 'A'); raw
// base64 32-byte keys are also accepted for convenience. Seed
// ("S...") decoding is not implemented: client helpers take an
// ed25519.PrivateKey directly.
//
// JWT: CONNECT may carry {"jwt": <token>, "nkey":..., "sig":...}.
// The token must be an EdDSA JWT signed by a trusted issuer key
// (Options.JWTIssuerKeys, account/operator NKeys). Claims subset:
// iss, sub, name (account name), exp, and
// nats:{type, pub:{allow,deny}, sub:{allow,deny}}. Permissions come
// from Options.Accounts[name-or-sub] when present (server-side
// account mapping), else from the claims. This is not the full
// NATS decentralized auth model: no operator/account/user chain
// validation, revocation, or expiry of the CONNECT session, and a
// JWT without an nkey/sig pair is accepted on the JWT alone
// (real NATS requires the challenge signature too).
//
// Permissions are enforced on PUB/HPUB (publish) and SUB
// (subscribe): a deny match, or a non-empty allow list with no
// match, drops the operation with -ERR 'Permissions Violation'
// and keeps the connection open.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Permissions is a publish/subscribe subject allow/deny subset.
// Patterns use NATS * and > wildcards.
type Permissions struct {
	PublishAllow   []string `json:"publish_allow,omitempty"`
	PublishDeny    []string `json:"publish_deny,omitempty"`
	SubscribeAllow []string `json:"subscribe_allow,omitempty"`
	SubscribeDeny  []string `json:"subscribe_deny,omitempty"`
	// Account names the account this identity maps to (informational
	// in this subset; there is no cross-account isolation).
	Account string `json:"account,omitempty"`
}

func permAllowed(allow, deny []string, subject string) bool {
	for _, p := range deny {
		if SubjectMatch(p, subject) {
			return false
		}
	}
	if len(allow) == 0 {
		return true
	}
	for _, p := range allow {
		if SubjectMatch(p, subject) {
			return true
		}
	}
	return false
}

func (p *Permissions) canPublish(subject string) bool {
	return p == nil || permAllowed(p.PublishAllow, p.PublishDeny, subject)
}

func (p *Permissions) canSubscribe(subject string) bool {
	return p == nil || permAllowed(p.SubscribeAllow, p.SubscribeDeny, subject)
}

// NKey prefix bytes (top 5 bits encode the leading base32 char).
const (
	nkeyPrefixAccount = 0 << 3  // 'A'
	nkeyPrefixUser    = 20 << 3 // 'U'
)

var nkeyBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// crc16XMODEM is the CRC-16/XMODEM used by NKeys.
func crc16XMODEM(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func encodeNKey(prefix byte, pub ed25519.PublicKey) string {
	raw := make([]byte, 0, 35)
	raw = append(raw, prefix)
	raw = append(raw, pub...)
	var crc [2]byte
	binary.LittleEndian.PutUint16(crc[:], crc16XMODEM(raw))
	raw = append(raw, crc[:]...)
	return nkeyBase32.EncodeToString(raw)
}

// EncodeNKeyPublicKey encodes an ed25519 public key as a user NKey
// ("U..."). EncodeNKeyAccountKey is the account form ("A...").
func EncodeNKeyPublicKey(pub ed25519.PublicKey) string {
	return encodeNKey(nkeyPrefixUser, pub)
}

func EncodeNKeyAccountKey(pub ed25519.PublicKey) string {
	return encodeNKey(nkeyPrefixAccount, pub)
}

// DecodeNKeyPublicKey decodes a user or account NKey, verifying the
// prefix and CRC. Raw base64 (std or URL, padded or not) 32-byte
// keys are also accepted.
func DecodeNKeyPublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if raw, err := nkeyBase32.DecodeString(strings.ToUpper(s)); err == nil &&
		len(raw) == 35 && (raw[0] == nkeyPrefixUser || raw[0] == nkeyPrefixAccount) {
		want := binary.LittleEndian.Uint16(raw[33:])
		if crc16XMODEM(raw[:33]) != want {
			return nil, fmt.Errorf("nats: nkey CRC mismatch")
		}
		return ed25519.PublicKey(append([]byte(nil), raw[1:33]...)), nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, fmt.Errorf("nats: invalid nkey public key %q", s)
}

func decodeSig(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(strings.TrimSpace(s)); err == nil &&
			len(raw) == ed25519.SignatureSize {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("nats: invalid signature encoding")
}

func newNonce() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// AccountClaims is the verified subset of an account/user JWT.
type AccountClaims struct {
	Issuer      string      `json:"iss,omitempty"`
	Subject     string      `json:"sub,omitempty"`
	Name        string      `json:"name,omitempty"`
	ExpiresAt   int64       `json:"exp,omitempty"`
	Permissions Permissions `json:"-"`
	// Raw nats claim, for callers that need fields beyond the subset.
	Nats json.RawMessage `json:"nats,omitempty"`
}

type jwtPerms struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

// VerifyAccountJWT parses an EdDSA JWT and verifies its signature
// against any trusted issuer key, plus exp when present.
func VerifyAccountJWT(token string, trusted []ed25519.PublicKey) (*AccountClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("nats: jwt must have 3 parts")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("nats: jwt header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil || header.Alg != "EdDSA" {
		return nil, fmt.Errorf("nats: jwt alg %q not EdDSA", header.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("nats: jwt signature: %w", err)
	}
	signing := parts[0] + "." + parts[1]
	ok := false
	for _, key := range trusted {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, []byte(signing), sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("nats: jwt signature not trusted")
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("nats: jwt payload: %w", err)
	}
	var claims AccountClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return nil, fmt.Errorf("nats: jwt claims: %w", err)
	}
	if claims.ExpiresAt > 0 && time.Now().Unix() > claims.ExpiresAt {
		return nil, fmt.Errorf("nats: jwt expired")
	}
	var natsClaim struct {
		Pub jwtPerms `json:"pub"`
		Sub jwtPerms `json:"sub"`
	}
	if len(claims.Nats) > 0 {
		json.Unmarshal(claims.Nats, &natsClaim) // subset: ignore extras
	}
	claims.Permissions = Permissions{
		PublishAllow:   natsClaim.Pub.Allow,
		PublishDeny:    natsClaim.Pub.Deny,
		SubscribeAllow: natsClaim.Sub.Allow,
		SubscribeDeny:  natsClaim.Sub.Deny,
		Account:        claims.Name,
	}
	if claims.Permissions.Account == "" {
		claims.Permissions.Account = claims.Subject
	}
	return &claims, nil
}

// MintAccountJWT signs claims as an EdDSA JWT (helper for tests and
// small deployments; real deployments mint with nsc).
func MintAccountJWT(priv ed25519.PrivateKey, claims AccountClaims) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	payload := map[string]any{
		"iss": claims.Issuer, "sub": claims.Subject, "name": claims.Name,
		"nats": map[string]any{
			"type": "account",
			"pub":  map[string]any{"allow": claims.Permissions.PublishAllow, "deny": claims.Permissions.PublishDeny},
			"sub":  map[string]any{"allow": claims.Permissions.SubscribeAllow, "deny": claims.Permissions.SubscribeDeny},
		},
	}
	if claims.ExpiresAt > 0 {
		payload["exp"] = claims.ExpiresAt
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signing := header + "." + base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(priv, []byte(signing))
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// authenticateCONNECT validates one CONNECT payload against all
// configured auth methods. It returns the permissions to enforce
// (nil = unrestricted) and whether authentication succeeded. When
// no auth is configured it always succeeds unrestricted.
func (o Options) authenticateCONNECT(nonce string, req connectRequest) (*Permissions, bool) {
	if !o.authRequired() {
		return nil, true
	}
	// JWT (optionally with nkey challenge signature).
	if req.JWT != "" && len(o.JWTIssuerKeys) > 0 {
		trusted := make([]ed25519.PublicKey, 0, len(o.JWTIssuerKeys))
		for _, k := range o.JWTIssuerKeys {
			if pub, err := DecodeNKeyPublicKey(k); err == nil {
				trusted = append(trusted, pub)
			}
		}
		claims, err := VerifyAccountJWT(req.JWT, trusted)
		if err != nil {
			return nil, false
		}
		if req.NKey != "" {
			// Challenge signature must verify, and when the JWT
			// subject is itself an NKey it must be the same key.
			if !verifyNKeySig(req.NKey, req.Sig, nonce) {
				return nil, false
			}
			if _, err := DecodeNKeyPublicKey(claims.Subject); err == nil &&
				!sameNKey(claims.Subject, req.NKey) {
				return nil, false
			}
		}
		// Server-side account mapping wins over claim permissions.
		for _, key := range []string{claims.Name, claims.Subject} {
			if key != "" {
				if perms, ok := o.Accounts[key]; ok {
					p := perms
					if p.Account == "" {
						p.Account = key
					}
					return &p, true
				}
			}
		}
		p := claims.Permissions
		return &p, true
	}
	// NKey challenge-response.
	if req.NKey != "" && len(o.NKeys) > 0 {
		if !verifyNKeySig(req.NKey, req.Sig, nonce) {
			return nil, false
		}
		for key, perms := range o.NKeys {
			if sameNKey(key, req.NKey) {
				p := perms
				return &p, true
			}
		}
		return nil, false
	}
	// Token / user-password (v0.3.0 methods).
	if o.checkAuth(req.AuthToken, req.User, req.Pass) {
		return nil, true
	}
	return nil, false
}

func verifyNKeySig(nkey, sigB64, nonce string) bool {
	pub, err := DecodeNKeyPublicKey(nkey)
	if err != nil {
		return false
	}
	sig, err := decodeSig(sigB64)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, []byte(nonce), sig)
}

func sameNKey(a, b string) bool {
	pa, err1 := DecodeNKeyPublicKey(a)
	pb, err2 := DecodeNKeyPublicKey(b)
	return err1 == nil && err2 == nil && pa.Equal(pb)
}

type connectRequest struct {
	AuthToken string `json:"auth_token"`
	User      string `json:"user"`
	Pass      string `json:"pass"`
	NKey      string `json:"nkey"`
	Sig       string `json:"sig"`
	JWT       string `json:"jwt"`
}
