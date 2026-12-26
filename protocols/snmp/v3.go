package snmp

// SNMPv3 USM subset (RFC 3412 message format, RFC 3414 USM, RFC 3826
// AES, RFC 7860 SHA-2 auth): engine discovery via Report PDUs,
// msgUserName/engineID/boots/time, HMAC-SHA1-96 and HMAC-SHA-224/256/
// 384/512 authentication (truncated to 16/24/32/48 octets per RFC 7860),
// AES-CFB128/192/256 privacy, password-to-key with localization, and a
// VACM subset (vacm.go) enforced in the engine handler path when
// configured, legacy MD5 auth + DES priv (RFC 3414), RFC 3414
// keyChange, and a vacm/usm MIB view (mib.go). MD5/DES are legacy
// and weak; they exist for interop with old agents only. Honest
// limits: AES-192/256 are the
// draft-blumenthal-aes-usm key-extension variant only (not an IETF
// standard; the incompatible Cisco/Reeder extension is not supported),
// time-window check is ±150s on boots/time, Report
// generation for wrong-digest/unknown-user is unauthenticated, traps
// sent at v3 use the sender's engineID as authoritative (no inform
// engine discovery client).

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Security levels.
const (
	LevelNoAuthNoPriv = 0
	LevelAuthNoPriv   = 1
	LevelAuthPriv     = 2
)

// USM statistics OIDs (RFC 3414 §5), used in Report PDUs.
const (
	OIDUsmStatsUnsupportedSecLevels = "1.3.6.1.6.3.15.1.1.1.0"
	OIDUsmStatsNotInTimeWindows     = "1.3.6.1.6.3.15.1.1.2.0"
	OIDUsmStatsUnknownUserNames     = "1.3.6.1.6.3.15.1.1.3.0"
	OIDUsmStatsUnknownEngineIDs     = "1.3.6.1.6.3.15.1.1.4.0"
	OIDUsmStatsWrongDigests         = "1.3.6.1.6.3.15.1.1.5.0"
	OIDUsmStatsDecryptionErrors     = "1.3.6.1.6.3.15.1.1.6.0"
)

// Well-known trap varbind OIDs.
const (
	OIDSysUpTime   = "1.3.6.1.2.1.1.3.0"
	OIDSnmpTrapOID = "1.3.6.1.6.3.1.1.4.1.0"
)

var (
	ErrUnknownUser   = errors.New("snmp: unknown USM user")
	ErrWrongDigest   = errors.New("snmp: USM authentication digest mismatch")
	ErrDecrypt       = errors.New("snmp: USM privacy decryption failed")
	ErrUnknownEngine = errors.New("snmp: unknown authoritative engineID")
)

// AuthProtocol selects the USM authentication protocol. The zero value
// is SHA-1 (RFC 3414 HMAC-SHA-96) for backward compatibility.
type AuthProtocol int

const (
	AuthSHA1   AuthProtocol = iota // HMAC-SHA-96, 12-octet MAC
	AuthSHA224                     // RFC 7860, 16-octet MAC
	AuthSHA256                     // RFC 7860, 24-octet MAC
	AuthSHA384                     // RFC 7860, 32-octet MAC
	AuthSHA512                     // RFC 7860, 48-octet MAC
	AuthMD5                        // RFC 3414 legacy HMAC-MD5-96, 12-octet MAC (weak; interop only)
)

// PrivProtocol selects the USM privacy protocol. The zero value is
// AES-128 (RFC 3826). AES-192/256 use the Blumenthal key extension
// (see ExtendPrivKey); they are not IETF-standardized.
type PrivProtocol int

const (
	PrivAES128 PrivProtocol = iota
	PrivAES192
	PrivAES256
	PrivDES // RFC 3414 legacy DES-CBC, 16-octet key (8 key + 8 pre-IV); weak, interop only
)

func (a AuthProtocol) hashFunc() (func() hash.Hash, bool) {
	switch a {
	case AuthSHA1:
		return sha1.New, true
	case AuthSHA224:
		return sha256.New224, true
	case AuthSHA256:
		return sha256.New, true
	case AuthSHA384:
		return sha512.New384, true
	case AuthSHA512:
		return sha512.New, true
	case AuthMD5:
		return md5.New, true
	}
	return nil, false
}

// AuthParamsLen is the msgAuthenticationParameters length (truncated
// HMAC size) for the protocol, or 0 for an unknown protocol.
func (a AuthProtocol) AuthParamsLen() int {
	switch a {
	case AuthSHA1:
		return 12
	case AuthSHA224:
		return 16
	case AuthSHA256:
		return 24
	case AuthSHA384:
		return 32
	case AuthSHA512:
		return 48
	case AuthMD5:
		return 12
	}
	return 0
}

// KeyLen is the localized auth key length (hash output size).
func (a AuthProtocol) KeyLen() int {
	hf, ok := a.hashFunc()
	if !ok {
		return 0
	}
	return hf().Size()
}

// KeyLen is the AES key length in bytes, or 0 if unknown.
func (p PrivProtocol) KeyLen() int {
	switch p {
	case PrivAES128:
		return 16
	case PrivAES192:
		return 24
	case PrivAES256:
		return 32
	case PrivDES:
		return 16 // DES key (8) + pre-IV (8), RFC 3414 §8.1.1
	}
	return 0
}

// V3User is one USM user. AuthKey/PrivKey are localized keys for
// AuthProtocol (priv keys shorter than the AES key size are extended
// with the Blumenthal algorithm; longer keys are truncated). If a key
// is empty, the corresponding password is localized with the message
// engineID using AuthProtocol's hash (per USM, the privacy key is
// derived with the authentication protocol's hash function).
type V3User struct {
	Name         string
	AuthPassword string
	AuthKey      []byte
	PrivPassword string
	PrivKey      []byte
	// AuthProtocol defaults to AuthSHA1; PrivProtocol to PrivAES128.
	AuthProtocol AuthProtocol
	PrivProtocol PrivProtocol
}

func (u *V3User) authKey(engineID []byte) []byte {
	if len(u.AuthKey) > 0 {
		return u.AuthKey
	}
	if u.AuthPassword != "" {
		k, _ := PasswordToKey(u.AuthProtocol, u.AuthPassword, engineID)
		return k
	}
	return nil
}

func (u *V3User) privKey(engineID []byte) []byte {
	k := u.PrivKey
	if len(k) == 0 && u.PrivPassword != "" {
		k, _ = PasswordToKey(u.AuthProtocol, u.PrivPassword, engineID)
	}
	if len(k) == 0 {
		return nil
	}
	if u.PrivProtocol == PrivDES {
		// RFC 3414: the localized key's first 16 octets are the DES
		// key + pre-IV. No Blumenthal extension for DES.
		if len(k) < 16 {
			return nil
		}
		return append([]byte(nil), k[:16]...)
	}
	out, err := ExtendPrivKey(u.AuthProtocol, k, u.PrivProtocol.KeyLen())
	if err != nil {
		return nil
	}
	return out
}

// PasswordToKu is RFC 3414 §A.2 password-to-key for any supported auth
// protocol: hash the password repeated to 1,048,576 octets.
func PasswordToKu(a AuthProtocol, password string) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	h := hf()
	pw := []byte(password)
	if len(pw) == 0 {
		return h.Sum(nil), nil
	}
	buf := make([]byte, 0, 1048576)
	for len(buf) < 1048576 {
		buf = append(buf, pw...)
	}
	h.Write(buf[:1048576])
	return h.Sum(nil), nil
}

// LocalizeKey localizes Ku for an engine: H(Ku || engineID || Ku).
func LocalizeKey(a AuthProtocol, ku, engineID []byte) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	h := hf()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil), nil
}

// PasswordToKey derives the localized key for password+engineID under
// auth protocol a.
func PasswordToKey(a AuthProtocol, password string, engineID []byte) ([]byte, error) {
	ku, err := PasswordToKu(a, password)
	if err != nil {
		return nil, err
	}
	return LocalizeKey(a, ku, engineID)
}

// ExtendPrivKey stretches a localized privacy key to want bytes with
// the Blumenthal key-extension algorithm (draft-blumenthal-aes-usm
// §3.1.2.1): while too short, append H(current key) using the auth
// protocol's hash, then truncate. A key already long enough is simply
// truncated. This is the variant net-snmp calls AES-192/AES-256; the
// Cisco/Reeder variant (AES-192-C/AES-256-C) produces different keys
// and is NOT supported.
func ExtendPrivKey(a AuthProtocol, kul []byte, want int) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	if want <= 0 || len(kul) == 0 {
		return nil, malformed("bad priv key extension request")
	}
	out := append([]byte(nil), kul...)
	for len(out) < want {
		h := hf()
		h.Write(out)
		out = append(out, h.Sum(nil)...)
	}
	return out[:want], nil
}

// PasswordToKuSHA is RFC 3414 §A.2 password-to-key (SHA-1, 1M octets).
func PasswordToKuSHA(password string) []byte {
	h := sha1.New()
	pw := []byte(password)
	if len(pw) == 0 {
		return h.Sum(nil)
	}
	buf := make([]byte, 0, 1048576)
	for len(buf) < 1048576 {
		buf = append(buf, pw...)
	}
	h.Write(buf[:1048576])
	return h.Sum(nil)
}

// LocalizeKeySHA localizes Ku for an engine: SHA1(Ku || engineID || Ku).
func LocalizeKeySHA(ku, engineID []byte) []byte {
	h := sha1.New()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

// PasswordToKeySHA derives the localized SHA key for password+engineID.
// Verified against RFC 3414 Appendix A.3.2 in tests.
func PasswordToKeySHA(password string, engineID []byte) []byte {
	return LocalizeKeySHA(PasswordToKuSHA(password), engineID)
}

// V3Message is one SNMPv3 message.
type V3Message struct {
	MsgID           int64
	MsgMaxSize      int64 // default 1472 on encode
	Level           int   // LevelNoAuthNoPriv / LevelAuthNoPriv / LevelAuthPriv
	Reportable      bool
	EngineID        []byte // authoritative engineID
	Boots           int64
	EngineTime      int64
	UserName        string
	AuthParams      []byte // truncated HMAC when authenticated (decode output); length per auth protocol
	PrivParams      []byte // 8-byte salt; set on encode for determinism
	ContextEngineID []byte // default EngineID on encode
	ContextName     string
	PDUType         byte
	RequestID       int64
	ErrorStatus     int64
	ErrorIndex      int64
	VarBinds        []VarBind
}

func (m *V3Message) flags() byte {
	var f byte
	if m.Level >= LevelAuthNoPriv {
		f |= 0x01
	}
	if m.Level >= LevelAuthPriv {
		f |= 0x02
	}
	if m.Reportable {
		f |= 0x04
	}
	return f
}

// parseTLVAt parses one BER TLV at pos, returning tag, content, the
// content's offset in b, and the offset just past the TLV.
func parseTLVAt(b []byte, pos int) (byte, []byte, int, int, error) {
	r := &berReader{b: b, pos: pos}
	tag, content, err := r.readTLV()
	if err != nil {
		return 0, nil, 0, 0, err
	}
	return tag, content, r.pos - len(content), r.pos, nil
}

type parsedV3 struct {
	msg          *V3Message
	authOffset   int // offset of authParams content in raw, -1 if none
	encryptedPDU []byte
}

// parseV3Raw parses structure without verifying auth or decrypting.
func parseV3Raw(raw []byte) (*parsedV3, error) {
	tag, content, contentOff, next, err := parseTLVAt(raw, 0)
	if err != nil || tag != TagSequence || next != len(raw) {
		return nil, malformed("v3 message is not a single SEQUENCE")
	}
	m := &V3Message{}
	p := &parsedV3{msg: m, authOffset: -1}
	pos := contentOff
	end := contentOff + len(content)
	nextTLV := func() (byte, []byte, int, error) {
		if pos >= end {
			return 0, nil, 0, malformed("truncated v3 message")
		}
		t, c, off, n, err := parseTLVAt(raw, pos)
		if err != nil {
			return 0, nil, 0, err
		}
		pos = n
		return t, c, off, nil
	}
	// version
	t, c, _, err := nextTLV()
	if err != nil || t != TagInteger {
		return nil, malformed("v3 missing version")
	}
	if v, err := parseInteger(c); err != nil || v != 3 {
		return nil, malformed("version %d is not SNMPv3", v)
	}
	// headerData SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel }
	t, header, headerOff, err := nextTLV()
	if err != nil || t != TagSequence {
		return nil, malformed("v3 missing headerData")
	}
	hr := &berReader{b: header}
	_ = headerOff
	for _, dst := range []*int64{&m.MsgID, &m.MsgMaxSize} {
		t, c, err := hr.readTLV()
		if err != nil || t != TagInteger {
			return nil, malformed("v3 header missing INTEGER")
		}
		if *dst, err = parseInteger(c); err != nil {
			return nil, err
		}
	}
	t, c, err = hr.readTLV()
	if err != nil || t != TagOctetString || len(c) != 1 {
		return nil, malformed("v3 header missing msgFlags")
	}
	flags := c[0]
	m.Reportable = flags&0x04 != 0
	switch {
	case flags&0x03 == 0x03:
		m.Level = LevelAuthPriv
	case flags&0x03 == 0x01:
		m.Level = LevelAuthNoPriv
	case flags&0x03 == 0:
		m.Level = LevelNoAuthNoPriv
	default:
		return nil, malformed("v3 msgFlags %#x: priv without auth", flags)
	}
	t, c, err = hr.readTLV()
	if err != nil || t != TagInteger {
		return nil, malformed("v3 header missing security model")
	}
	if model, err := parseInteger(c); err != nil || model != 3 {
		return nil, malformed("security model %d is not USM (3)", model)
	}
	// msgSecurityParameters OCTET STRING wrapping USM SEQUENCE
	t, secParams, secOff, err := nextTLV()
	if err != nil || t != TagOctetString {
		return nil, malformed("v3 missing security parameters")
	}
	t, usm, usmOff, _, err := parseTLVAt(secParams, 0)
	if err != nil || t != TagSequence {
		return nil, malformed("USM parameters are not a SEQUENCE")
	}
	usmBase := secOff + usmOff // offset of USM content within raw
	ur := &berReader{b: usm}
	readOctet := func() ([]byte, int, error) {
		t, c, err := ur.readTLV()
		if err != nil || t != TagOctetString {
			return nil, 0, malformed("USM missing OCTET STRING field")
		}
		return c, usmBase + ur.pos - len(c), nil
	}
	readInt := func() (int64, error) {
		t, c, err := ur.readTLV()
		if err != nil || t != TagInteger {
			return 0, malformed("USM missing INTEGER field")
		}
		return parseInteger(c)
	}
	if m.EngineID, _, err = readOctet(); err != nil {
		return nil, err
	}
	m.EngineID = append([]byte(nil), m.EngineID...)
	if m.Boots, err = readInt(); err != nil {
		return nil, err
	}
	if m.EngineTime, err = readInt(); err != nil {
		return nil, err
	}
	var user []byte
	if user, _, err = readOctet(); err != nil {
		return nil, err
	}
	m.UserName = string(user)
	var authParams []byte
	if authParams, p.authOffset, err = readOctet(); err != nil {
		return nil, err
	}
	m.AuthParams = append([]byte(nil), authParams...)
	var privParams []byte
	if privParams, _, err = readOctet(); err != nil {
		return nil, err
	}
	m.PrivParams = append([]byte(nil), privParams...)
	// scopedPDU: SEQUENCE (plain) or OCTET STRING (encrypted)
	t, scoped, _, err := nextTLV()
	if err != nil {
		return nil, err
	}
	if t == TagOctetString {
		p.encryptedPDU = append([]byte(nil), scoped...)
		return p, nil
	}
	if t != TagSequence {
		return nil, malformed("scopedPDU tag %#x", t)
	}
	if err := parseScopedPDU(m, scoped); err != nil {
		return nil, err
	}
	return p, nil
}

func parseScopedPDU(m *V3Message, scoped []byte) error {
	r := &berReader{b: scoped}
	t, c, err := r.readTLV()
	if err != nil || t != TagOctetString {
		return malformed("scopedPDU missing contextEngineID")
	}
	m.ContextEngineID = append([]byte(nil), c...)
	t, c, err = r.readTLV()
	if err != nil || t != TagOctetString {
		return malformed("scopedPDU missing contextName")
	}
	m.ContextName = string(c)
	pduTag, pdu, err := r.readTLV()
	if err != nil {
		return err
	}
	switch pduTag {
	case GetRequest, GetNextRequest, GetResponse, SetRequest,
		GetBulkRequest, InformRequest, TrapV2, Report:
		m.PDUType = pduTag
	default:
		return malformed("unsupported PDU tag %#x", pduTag)
	}
	f, err := decodePDU(pdu)
	if err != nil {
		return err
	}
	m.RequestID, m.ErrorStatus, m.ErrorIndex, m.VarBinds =
		f.requestID, f.errorStatus, f.errorIndex, f.varBinds
	return nil
}

func (m *V3Message) scopedPDUBytes() ([]byte, error) {
	ctxID := m.ContextEngineID
	if ctxID == nil {
		ctxID = m.EngineID
	}
	pdu, err := encodePDU(m.PDUType, m.RequestID, m.ErrorStatus, m.ErrorIndex, m.VarBinds)
	if err != nil {
		return nil, err
	}
	body := berTLV(TagOctetString, ctxID)
	body = append(body, berTLV(TagOctetString, []byte(m.ContextName))...)
	body = append(body, pdu...)
	return berTLV(TagSequence, body), nil
}

// EncodeV3 encodes a v3 message, applying auth/priv per m.Level using
// user (required above noAuthNoPriv). If m.PrivParams is empty at
// authPriv, a random 8-byte salt is generated.
func EncodeV3(m *V3Message, user *V3User) ([]byte, error) {
	if m == nil {
		return nil, malformed("nil v3 message")
	}
	if m.Level < LevelNoAuthNoPriv || m.Level > LevelAuthPriv {
		return nil, malformed("security level %d", m.Level)
	}
	if m.Level > LevelNoAuthNoPriv && user == nil {
		return nil, malformed("auth/priv requires a user")
	}
	scoped, err := m.scopedPDUBytes()
	if err != nil {
		return nil, err
	}
	privParams := m.PrivParams
	if m.Level == LevelAuthPriv {
		key := user.privKey(m.EngineID)
		if len(key) != user.PrivProtocol.KeyLen() || len(key) == 0 {
			return nil, malformed("priv key does not localize to %d bytes", user.PrivProtocol.KeyLen())
		}
		if len(privParams) == 0 {
			privParams = make([]byte, 8)
			if _, err := rand.Read(privParams); err != nil {
				return nil, err
			}
		}
		if len(privParams) != 8 {
			return nil, malformed("privParams salt must be 8 bytes")
		}
		if user.PrivProtocol == PrivDES {
			scoped = berTLV(TagOctetString, desCBCEncrypt(key, privParams, scoped))
		} else {
			scoped = berTLV(TagOctetString, aesCFB(key, m.Boots, m.EngineTime, privParams, scoped))
		}
	}
	authParams := []byte{}
	if m.Level >= LevelAuthNoPriv {
		n := user.AuthProtocol.AuthParamsLen()
		if n == 0 {
			return nil, malformed("unknown auth protocol %d", int(user.AuthProtocol))
		}
		authParams = make([]byte, n) // zeroed for HMAC, filled below
	}
	usm := berTLV(TagOctetString, m.EngineID)
	usm = append(usm, berTLV(TagInteger, berIntegerContent(m.Boots))...)
	usm = append(usm, berTLV(TagInteger, berIntegerContent(m.EngineTime))...)
	usm = append(usm, berTLV(TagOctetString, []byte(m.UserName))...)
	usm = append(usm, berTLV(TagOctetString, authParams)...)
	usm = append(usm, berTLV(TagOctetString, privParams)...)
	maxSize := m.MsgMaxSize
	if maxSize == 0 {
		maxSize = 1472
	}
	header := berTLV(TagInteger, berIntegerContent(m.MsgID))
	header = append(header, berTLV(TagInteger, berIntegerContent(maxSize))...)
	header = append(header, berTLV(TagOctetString, []byte{m.flags()})...)
	header = append(header, berTLV(TagInteger, berIntegerContent(3))...)
	body := berTLV(TagInteger, berIntegerContent(3))
	body = append(body, berTLV(TagSequence, header)...)
	body = append(body, berTLV(TagOctetString, berTLV(TagSequence, usm))...)
	body = append(body, scoped...)
	out := berTLV(TagSequence, body)
	if m.Level >= LevelAuthNoPriv {
		key := user.authKey(m.EngineID)
		if len(key) == 0 {
			return nil, malformed("user %q has no auth key/password", user.Name)
		}
		parsed, err := parseV3Raw(out)
		if err != nil {
			return nil, err
		}
		mac, err := authMAC(user.AuthProtocol, key, out)
		if err != nil {
			return nil, err
		}
		copy(out[parsed.authOffset:parsed.authOffset+len(mac)], mac)
	}
	return out, nil
}

func hmacSHA196(key, msg []byte) []byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	return mac.Sum(nil)[:12]
}

// authMAC computes the truncated HMAC for the auth protocol
// (RFC 3414 for SHA-1, RFC 7860 truncation for SHA-2).
func authMAC(a AuthProtocol, key, msg []byte) ([]byte, error) {
	hf, ok := a.hashFunc()
	if !ok {
		return nil, malformed("unknown auth protocol %d", int(a))
	}
	mac := hmac.New(hf, key)
	mac.Write(msg)
	return mac.Sum(nil)[:a.AuthParamsLen()], nil
}

// aesCFB is RFC 3826 AES-CFB128 (128-bit segment size for all key
// sizes): IV = boots || engineTime || salt.
func aesCFB(key []byte, boots, engineTime int64, salt, data []byte) []byte {
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:], uint32(boots))
	binary.BigEndian.PutUint32(iv[4:], uint32(engineTime))
	copy(iv[8:], salt)
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, data)
	return out
}

func aesCFBDecrypt(key []byte, boots, engineTime int64, salt, data []byte) []byte {
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:], uint32(boots))
	binary.BigEndian.PutUint32(iv[4:], uint32(engineTime))
	copy(iv[8:], salt)
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, data)
	return out
}

// desCBCEncrypt is RFC 3414 §8.1.1 DES-CBC privacy: key is
// DESkey(8) || preIV(8); IV = preIV XOR salt (msgPrivacyParameters);
// the scopedPDU is zero-padded to a multiple of 8 octets.
func desCBCEncrypt(key, salt, data []byte) []byte {
	iv := make([]byte, 8)
	for i := range iv {
		iv[i] = key[8+i] ^ salt[i]
	}
	padded := append([]byte(nil), data...)
	for len(padded)%8 != 0 {
		padded = append(padded, 0)
	}
	block, _ := des.NewCipher(key[:8])
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return out
}

func desCBCDecrypt(key, salt, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%8 != 0 {
		return nil, ErrDecrypt
	}
	iv := make([]byte, 8)
	for i := range iv {
		iv[i] = key[8+i] ^ salt[i]
	}
	block, _ := des.NewCipher(key[:8])
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

// DecodeV3 parses and, per the message flags, verifies the truncated
// HMAC (protocol taken from the looked-up user) and decrypts AES-CFB
// (or legacy DES-CBC for PrivDES users).
// lookup resolves msgUserName to a user; it may be nil only for
// noAuthNoPriv messages (e.g. engine discovery). Note the wire carries
// no algorithm identifiers: a peer using a different auth/priv protocol
// than the configured user simply fails digest/decrypt checks.
func DecodeV3(raw []byte, lookup func(string) (*V3User, bool)) (*V3Message, error) {
	p, err := parseV3Raw(raw)
	if err != nil {
		return nil, err
	}
	m := p.msg
	if m.Level == LevelNoAuthNoPriv {
		if p.encryptedPDU != nil {
			return nil, malformed("encrypted scopedPDU at noAuthNoPriv")
		}
		return m, nil
	}
	if lookup == nil {
		return nil, ErrUnknownUser
	}
	user, ok := lookup(m.UserName)
	if !ok || user == nil {
		return nil, ErrUnknownUser
	}
	if err := verifyAuth(raw, p, user); err != nil {
		return nil, err
	}
	if m.Level == LevelAuthPriv {
		if p.encryptedPDU == nil {
			return nil, malformed("authPriv message with plain scopedPDU")
		}
		key := user.privKey(m.EngineID)
		if len(key) == 0 || len(key) != user.PrivProtocol.KeyLen() || len(m.PrivParams) != 8 {
			return nil, ErrDecrypt
		}
		var plain []byte
		if user.PrivProtocol == PrivDES {
			var err error
			if plain, err = desCBCDecrypt(key, m.PrivParams, p.encryptedPDU); err != nil {
				return nil, ErrDecrypt
			}
		} else {
			plain = aesCFBDecrypt(key, m.Boots, m.EngineTime, m.PrivParams, p.encryptedPDU)
		}
		// plain is the scopedPDU SEQUENCE; unwrap it. DES-CBC pads to
		// a multiple of 8, so trailing pad bytes after the SEQUENCE
		// are allowed (and ignored) for DES only.
		tag, content, _, next, err := parseTLVAt(plain, 0)
		if err != nil || tag != TagSequence || next > len(plain) ||
			(user.PrivProtocol != PrivDES && next != len(plain)) {
			return nil, ErrDecrypt
		}
		if err := parseScopedPDU(m, content); err != nil {
			return nil, ErrDecrypt
		}
	}
	return m, nil
}

func verifyAuth(raw []byte, p *parsedV3, user *V3User) error {
	key := user.authKey(p.msg.EngineID)
	n := user.AuthProtocol.AuthParamsLen()
	if len(key) == 0 || n == 0 || len(p.msg.AuthParams) != n || p.authOffset < 0 {
		return ErrWrongDigest
	}
	zeroed := append([]byte(nil), raw...)
	for i := 0; i < n; i++ {
		zeroed[p.authOffset+i] = 0
	}
	want, err := authMAC(user.AuthProtocol, key, zeroed)
	if err != nil || subtle.ConstantTimeCompare(want, p.msg.AuthParams) != 1 {
		return ErrWrongDigest
	}
	return nil
}

// --- Engine (agent side): discovery + request handling ---

// V3Engine is the authoritative engine for SNMPv3 requests.
type V3Engine struct {
	EngineID []byte
	Boots    int64 // default 1 if zero at first use
	Users    map[string]*V3User
	// VACM, if non-nil, is enforced after USM verification and before
	// the handler: Get/GetNext/GetBulk need the read view, Set the
	// write view, Trap/Inform the notify view (security model 3,
	// security name = msgUserName, level = message level, context =
	// contextName). A denied varbind yields errorStatus noAccess (6)
	// with errorIndex pointing at it, and the handler is not called;
	// denied traps are dropped. Nil means no view restriction.
	VACM *VACM
	// MIB, if non-nil, answers Get/GetNext/GetBulk/Set for OIDs it
	// contains (see mib.go; BuildMIB snapshots the vacm + usmUser
	// tables including writable keyChange columns) instead of
	// forwarding those varbinds to the handler. Varbinds outside the
	// MIB still go to the handler. Nil means handler-only (legacy).
	MIB *MIB

	mu      sync.Mutex
	started time.Time
	stats   map[string]int64
	// Clock supplies "now" for engineTime; nil means time.Now.
	Clock func() time.Time
}

// NewV3Engine creates an engine with boots=1.
func NewV3Engine(engineID []byte, users map[string]*V3User) *V3Engine {
	return &V3Engine{EngineID: append([]byte(nil), engineID...), Boots: 1,
		Users: users, started: time.Now(), stats: map[string]int64{}}
}

func (e *V3Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

// EngineTime is seconds since engine start.
func (e *V3Engine) EngineTime() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started.IsZero() {
		e.started = e.now()
	}
	return int64(e.now().Sub(e.started) / time.Second)
}

func (e *V3Engine) boots() int64 {
	if e.Boots == 0 {
		return 1
	}
	return e.Boots
}

func (e *V3Engine) bumpStat(oid string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stats == nil {
		e.stats = map[string]int64{}
	}
	e.stats[oid]++
	return e.stats[oid]
}

// Stat returns a USM statistics counter value.
func (e *V3Engine) Stat(oid string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats[oid]
}

func (e *V3Engine) report(req *V3Message, oid string, level int, user *V3User) []byte {
	resp := &V3Message{
		MsgID: req.MsgID, Level: level, EngineID: e.EngineID,
		Boots: e.boots(), EngineTime: e.EngineTime(), UserName: req.UserName,
		ContextEngineID: e.EngineID, PDUType: Report, RequestID: req.RequestID,
		VarBinds: []VarBind{{OID: oid, Tag: TagCounter32,
			Value: uint64(e.bumpStat(oid))}},
	}
	out, err := EncodeV3(resp, user)
	if err != nil {
		return nil
	}
	return out
}

// processDatagram handles one v3 datagram: discovery Reports, USM
// verification, then Get/Set/Inform via the handler (same contract as
// v2c, Principal = msgUserName). Traps are notified, not answered.
func (e *V3Engine) processDatagram(raw []byte, h kernel.Handler) []byte {
	p, err := parseV3Raw(raw)
	if err != nil {
		return nil
	}
	req := p.msg
	// Engine discovery: unknown/empty authoritative engineID or user.
	if len(req.EngineID) == 0 || !bytes.Equal(req.EngineID, e.EngineID) || req.UserName == "" {
		return e.report(req, OIDUsmStatsUnknownEngineIDs, LevelNoAuthNoPriv, nil)
	}
	user, known := e.Users[req.UserName]
	if !known || user == nil {
		return e.report(req, OIDUsmStatsUnknownUserNames, LevelNoAuthNoPriv, nil)
	}
	// A user configured with auth/priv credentials may not downgrade.
	required := LevelNoAuthNoPriv
	if user.AuthPassword != "" || len(user.AuthKey) > 0 {
		required = LevelAuthNoPriv
	}
	if user.PrivPassword != "" || len(user.PrivKey) > 0 {
		required = LevelAuthPriv
	}
	if req.Level < required {
		return e.report(req, OIDUsmStatsUnsupportedSecLevels, LevelNoAuthNoPriv, nil)
	}
	if req.Level > LevelNoAuthNoPriv {
		if err := verifyAuth(raw, p, user); err != nil {
			return e.report(req, OIDUsmStatsWrongDigests, LevelNoAuthNoPriv, nil)
		}
		// Time synchronization / replay window (±150 s, RFC 3414 §3.2).
		if req.Boots != e.boots() || abs64(req.EngineTime-e.EngineTime()) > 150 {
			return e.report(req, OIDUsmStatsNotInTimeWindows, LevelAuthNoPriv, user)
		}
	}
	msg, err := DecodeV3(raw, func(name string) (*V3User, bool) {
		u, ok := e.Users[name]
		return u, ok
	})
	if err != nil {
		if errors.Is(err, ErrDecrypt) {
			return e.report(req, OIDUsmStatsDecryptionErrors, LevelNoAuthNoPriv, nil)
		}
		return nil
	}
	if msg.PDUType == GetResponse || msg.PDUType == Report {
		return nil
	}
	if e.VACM != nil {
		if denied := e.VACM.deniedIndex(3, msg.UserName, msg.Level, msg.ContextName, msg.PDUType, msg.VarBinds); denied >= 0 {
			if msg.PDUType == TrapV2 {
				return nil // denied notification: drop, never notify handler
			}
			resp := &V3Message{
				MsgID: msg.MsgID, Level: msg.Level, EngineID: e.EngineID,
				Boots: e.boots(), EngineTime: e.EngineTime(), UserName: msg.UserName,
				ContextEngineID: e.EngineID, ContextName: msg.ContextName,
				PDUType: GetResponse, RequestID: msg.RequestID,
				ErrorStatus: 6, ErrorIndex: int64(denied + 1), // noAccess
				VarBinds: msg.VarBinds,
			}
			out, err := EncodeV3(resp, user)
			if err != nil {
				return nil
			}
			return out
		}
	}
	// In-memory MIB (mib.go): Get/GetNext/GetBulk/Set are answered
	// from the MIB when one is installed; the handler still sees
	// traps/informs. GETNEXT results are re-checked against the
	// read view so a walk cannot step out of view.
	if e.MIB != nil {
		switch msg.PDUType {
		case GetRequest, GetNextRequest, GetBulkRequest, SetRequest:
			out, errStatus, errIndex := e.MIB.Answer(msg.PDUType,
				msg.ErrorStatus, msg.ErrorIndex, msg.VarBinds)
			if e.VACM != nil && (msg.PDUType == GetNextRequest || msg.PDUType == GetBulkRequest) {
				for i, vb := range out {
					if vb.Tag != TagEndOfMIBView &&
						!e.VACM.Check(3, msg.UserName, msg.Level, msg.ContextName, vb.OID, VACMAccessRead) {
						out[i] = VarBind{OID: vb.OID, Tag: TagEndOfMIBView}
					}
				}
			}
			resp := &V3Message{
				MsgID: msg.MsgID, Level: msg.Level, EngineID: e.EngineID,
				Boots: e.boots(), EngineTime: e.EngineTime(), UserName: msg.UserName,
				ContextEngineID: e.EngineID, ContextName: msg.ContextName,
				PDUType: GetResponse, RequestID: msg.RequestID,
				ErrorStatus: errStatus, ErrorIndex: errIndex, VarBinds: out,
			}
			enc, err := EncodeV3(resp, user)
			if err != nil {
				return nil
			}
			return enc
		}
	}
	resp := &V3Message{
		MsgID: msg.MsgID, Level: msg.Level, EngineID: e.EngineID,
		Boots: e.boots(), EngineTime: e.EngineTime(), UserName: msg.UserName,
		ContextEngineID: e.EngineID, ContextName: msg.ContextName,
		PDUType: GetResponse, RequestID: msg.RequestID, VarBinds: msg.VarBinds,
	}
	if h != nil {
		op := "control.get"
		switch msg.PDUType {
		case SetRequest:
			op = "control.set"
		case TrapV2:
			op = "control.trap"
		case InformRequest:
			op = "control.inform"
		}
		oids := make([]string, len(msg.VarBinds))
		for i, vb := range msg.VarBinds {
			oids[i] = vb.OID
		}
		reply, err := h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "snmp", Kind: kernel.KindControl, Operation: op,
			Principal: msg.UserName, Args: oids,
			Metadata: map[string]string{"request_id": fmt.Sprint(msg.RequestID),
				"security_level": fmt.Sprint(msg.Level)},
		})
		if err != nil {
			resp.ErrorStatus = 5
		} else if reply != nil && len(reply.Args) > 0 && msg.PDUType != TrapV2 {
			vbs := make([]VarBind, len(msg.VarBinds))
			for i, vb := range msg.VarBinds {
				vbs[i] = VarBind{OID: vb.OID}
				if i < len(reply.Args) {
					vbs[i].Value = reply.Args[i]
				}
			}
			resp.VarBinds = vbs
		}
	}
	if msg.PDUType == TrapV2 {
		return nil
	}
	out, err := EncodeV3(resp, user)
	if err != nil {
		return nil
	}
	return out
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// --- Traps and informs (v2c encode/send; v3 via EncodeV3 with TrapV2) ---

func trapVarBinds(uptimeTicks uint32, trapOID string, extra []VarBind) []VarBind {
	vbs := []VarBind{
		{OID: OIDSysUpTime, Tag: TagTimeTicks, Value: uint64(uptimeTicks)},
		{OID: OIDSnmpTrapOID, Tag: TagOID, Value: trapOID},
	}
	return append(vbs, extra...)
}

// EncodeTrap builds an SNMPv2c Trap PDU message with the mandatory
// sysUpTime.0 and snmpTrapOID.0 varbinds first.
func EncodeTrap(community string, requestID int64, uptimeTicks uint32, trapOID string, extra []VarBind) ([]byte, error) {
	return Encode(&Message{Version: 1, Community: community, PDUType: TrapV2,
		RequestID: requestID, VarBinds: trapVarBinds(uptimeTicks, trapOID, extra)})
}

// EncodeInform builds an SNMPv2c InformRequest (acknowledged trap).
func EncodeInform(community string, requestID int64, uptimeTicks uint32, trapOID string, extra []VarBind) ([]byte, error) {
	return Encode(&Message{Version: 1, Community: community, PDUType: InformRequest,
		RequestID: requestID, VarBinds: trapVarBinds(uptimeTicks, trapOID, extra)})
}

// SendTrap sends one v2c trap datagram to addr (host:port, usually :162).
// Traps are unacknowledged; success means the datagram was written.
func SendTrap(addr, community string, requestID int64, uptimeTicks uint32, trapOID string, extra []VarBind) error {
	pkt, err := EncodeTrap(community, requestID, uptimeTicks, trapOID, extra)
	if err != nil {
		return err
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(pkt)
	return err
}

// SendInform sends one v2c inform and waits up to timeout for the
// GetResponse acknowledgement.
func SendInform(addr, community string, requestID int64, uptimeTicks uint32, trapOID string, extra []VarBind, timeout time.Duration) (*Message, error) {
	pkt, err := EncodeInform(community, requestID, uptimeTicks, trapOID, extra)
	if err != nil {
		return nil, err
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return Decode(buf[:n])
}
