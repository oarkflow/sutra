package smb2

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Kerberos 5 subset (RFC 4120) with the AES256-CTS-HMAC-SHA1-96
// encryption type (etype 18; AES128 etype 17 shares the code),
// implemented from stdlib AES/HMAC-SHA1 primitives per RFC 3961
// (simplified profile: n-fold, DK key derivation, confounder +
// HMAC-SHA1-96 integrity) and RFC 3962 (CBC-CTS, PBKDF2 string-to-key).
// String-to-key and CTS are verified against the RFC 3962 Appendix B
// vectors in tests.
//
// Covered: AS-REQ/TGS-REQ parse + build, AS-REP/TGS-REP build +
// parse + enc-part decrypt, ticket issue/decrypt, AP-REQ build +
// verify (ticket expiry, authenticator decrypt, principal match,
// clock skew, replay cache, GSS channel-bindings checksum for EPA),
// AP-REP build/parse/decrypt (mutual authentication), and SPNEGO /
// GSS initial-context-token wrapping of the AP-REQ. The SMB server
// accepts Kerberos session setup when Options.KerberosServiceKey is
// configured (see smb2.go).
//
// Honest limits: AES etypes only (no DES/RC4/Camellia/AES-SHA2),
// no PA-ENC-TIMESTAMP preauth verification, no authorization data /
// PAC parsing, no referral/realm routing, no KDC server (ticket
// issuance helpers exist for tests/embedding, not a realm), ticket
// flags are carried but only expiry is enforced, and the
// authenticator checksum is checked only for the EPA channel
// bindings form (cksumtype 0x8003).

// Kerberos encryption types supported.
const (
	ETypeAES128CTSHMACSHA196 = 17
	ETypeAES256CTSHMACSHA196 = 18
)

// Checksum types.
const (
	CksumHMACSHA196AES128 = 15
	CksumHMACSHA196AES256 = 16
	CksumGSSChannelBind   = 0x8003
)

// Key usages (RFC 4120 §7.5.1 subset).
const (
	KeyUsageASRepTicket        = 2
	KeyUsageASRepEncPart       = 3
	KeyUsageTGSRepTicket       = 7
	KeyUsageTGSRepEncPart      = 8
	KeyUsageAPReqAuthenticator = 11
	KeyUsageAPRepEncPart       = 12
)

func etypeKeyLen(etype int) int {
	switch etype {
	case ETypeAES128CTSHMACSHA196:
		return 16
	case ETypeAES256CTSHMACSHA196:
		return 32
	}
	return 0
}

// --- RFC 3961 n-fold / DK ---

func rotateRightBits(in []byte, bits int) []byte {
	n := len(in) * 8
	if n == 0 {
		return nil
	}
	bits %= n
	if bits < 0 {
		bits += n
	}
	out := make([]byte, len(in))
	for i := 0; i < n; i++ {
		src := (i - bits + n) % n // bit i of out = bit i-bits of in
		if in[src/8]&(1<<uint(7-src%8)) != 0 {
			out[i/8] |= 1 << uint(7-i%8)
		}
	}
	return out
}

// nfold is RFC 3961 §5.1 n-fold: expand in to nbits by replication
// with 13-bit rotations and one's-complement addition.
func nfold(nbits int, in []byte) []byte {
	n := nbits / 8
	k := len(in)
	if n == 0 || k == 0 {
		return nil
	}
	// lcm of bit lengths.
	gcd := func(a, b int) int {
		for b != 0 {
			a, b = b, a%b
		}
		return a
	}
	lcmBits := nbits * (k * 8) / gcd(nbits, k*8)
	reps := lcmBits / (k * 8)
	expanded := make([]byte, 0, lcmBits/8)
	for i := 0; i < reps; i++ {
		expanded = append(expanded, rotateRightBits(in, 13*i)...)
	}
	// One's-complement add the n-byte blocks.
	out := make([]byte, n)
	carry := 0
	// Add from least significant byte with end-around carry: do
	// repeated passes until no carry (standard implementation).
	blocks := len(expanded) / n
	for pass := 0; pass < 4; pass++ {
		carry = 0
		for i := n - 1; i >= 0; i-- {
			sum := carry + int(out[i])
			if pass == 0 {
				sum = carry
				for b := 0; b < blocks; b++ {
					sum += int(expanded[b*n+i])
				}
			}
			out[i] = byte(sum)
			carry = sum >> 8
		}
		if carry == 0 {
			break
		}
		// End-around: add carry into least significant byte.
		for i := n - 1; i >= 0 && carry != 0; i-- {
			sum := int(out[i]) + carry
			out[i] = byte(sum)
			carry = sum >> 8
		}
		if carry == 0 {
			break
		}
	}
	return out
}

// deriveKey is RFC 3961 DK(base, constant) for AES (random-to-key
// is identity): DR encrypts nfold(constant) repeatedly.
func deriveKey(base, constant []byte) ([]byte, error) {
	block, err := aes.NewCipher(base)
	if err != nil {
		return nil, fmt.Errorf("%w: kerberos key length %d", kernel.ErrMalformed, len(base))
	}
	cur := nfold(128, constant)
	var out []byte
	for len(out) < len(base) {
		next := make([]byte, 16)
		block.Encrypt(next, cur)
		out = append(out, next...)
		cur = next
	}
	return out[:len(base)], nil
}

func usageKey(base []byte, usage uint32, octet byte) ([]byte, error) {
	constant := make([]byte, 5)
	binary.BigEndian.PutUint32(constant, usage)
	constant[4] = octet
	return deriveKey(base, constant)
}

// --- RFC 3962 CBC-CTS ---

// ctsEncrypt is AES CBC with ciphertext stealing (last two blocks
// swapped, partial final block truncated), IV zero. Input shorter
// than one block is zero-padded to one block (RFC 3962 §5).
func ctsEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	data := plaintext
	if len(data) < 16 {
		padded := make([]byte, 16)
		copy(padded, data)
		data = padded
	}
	n := (len(data) + 15) / 16
	padded := make([]byte, n*16)
	copy(padded, data)
	ciphertext := make([]byte, n*16)
	var prev [16]byte
	for i := 0; i < n; i++ {
		var blk [16]byte
		for j := 0; j < 16; j++ {
			blk[j] = padded[i*16+j] ^ prev[j]
		}
		block.Encrypt(ciphertext[i*16:], blk[:])
		copy(prev[:], ciphertext[i*16:])
	}
	if n == 1 {
		return ciphertext, nil
	}
	// Swap last two blocks; truncate the (now last) penultimate
	// block to the partial length.
	out := make([]byte, 0, len(data))
	out = append(out, ciphertext[:(n-2)*16]...)
	out = append(out, ciphertext[(n-1)*16:]...)
	m := len(data) - (n-1)*16
	out = append(out, ciphertext[(n-2)*16:(n-2)*16+m]...)
	return out, nil
}

func ctsDecrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < 16 {
		return nil, fmt.Errorf("%w: kerberos ciphertext too short", kernel.ErrMalformed)
	}
	if len(ciphertext) == 16 {
		out := make([]byte, 16)
		block.Decrypt(out, ciphertext)
		return out, nil
	}
	n := (len(ciphertext) + 15) / 16
	m := len(ciphertext) - (n-1)*16 // partial length 1..16
	// Reconstruct full CBC blocks: C1..C(n-2), then the truncated
	// block is C(n-1) prefix; Cn is the full block before it.
	cn := ciphertext[(n-2)*16 : (n-1)*16]
	cn1Partial := ciphertext[(n-1)*16:]
	// Decrypt Cn to recover Pn padded XOR C(n-1); the unknown tail
	// of C(n-1) is recovered from the padding zeros of Pn.
	var dn [16]byte
	block.Decrypt(dn[:], cn)
	// Pn = dn XOR C(n-1); Pn[m:] are zero padding, so
	// C(n-1)[m:] = dn[m:].
	cn1 := make([]byte, 16)
	copy(cn1, cn1Partial)
	copy(cn1[m:], dn[m:])
	pn := make([]byte, m)
	for i := 0; i < m; i++ {
		pn[i] = dn[i] ^ cn1[i]
	}
	// CBC-decrypt blocks 1..n-1.
	blocks := make([]byte, 0, (n-1)*16)
	blocks = append(blocks, ciphertext[:(n-2)*16]...)
	blocks = append(blocks, cn1...)
	plain := make([]byte, len(blocks))
	var prev [16]byte
	for i := 0; i < n-1; i++ {
		var blk [16]byte
		block.Decrypt(blk[:], blocks[i*16:])
		for j := 0; j < 16; j++ {
			plain[i*16+j] = blk[j] ^ prev[j]
		}
		copy(prev[:], blocks[i*16:])
	}
	return append(plain, pn...), nil
}

// KrbEncrypt encrypts plaintext under base key + usage per the
// RFC 3961 simplified profile: confounder || plaintext, CTS with
// Ke=DK(usage||0xAA), trailing HMAC-SHA1-96 with Ki=DK(usage||0x55)
// over confounder||plaintext.
func KrbEncrypt(baseKey []byte, usage uint32, plaintext []byte) ([]byte, error) {
	confounder := make([]byte, 16)
	if _, err := rand.Read(confounder); err != nil {
		return nil, err
	}
	return krbEncryptConfounder(baseKey, usage, confounder, plaintext)
}

func krbEncryptConfounder(baseKey []byte, usage uint32, confounder, plaintext []byte) ([]byte, error) {
	ke, err := usageKey(baseKey, usage, 0xAA)
	if err != nil {
		return nil, err
	}
	ki, err := usageKey(baseKey, usage, 0x55)
	if err != nil {
		return nil, err
	}
	data := append(append([]byte(nil), confounder...), plaintext...)
	ciphertext, err := ctsEncrypt(ke, data)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha1.New, ki)
	mac.Write(data)
	return append(ciphertext, mac.Sum(nil)[:12]...), nil
}

// KrbDecrypt verifies and decrypts KrbEncrypt output.
func KrbDecrypt(baseKey []byte, usage uint32, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 16+12 {
		return nil, fmt.Errorf("%w: kerberos ciphertext too short", kernel.ErrMalformed)
	}
	ke, err := usageKey(baseKey, usage, 0xAA)
	if err != nil {
		return nil, err
	}
	ki, err := usageKey(baseKey, usage, 0x55)
	if err != nil {
		return nil, err
	}
	body, tag := ciphertext[:len(ciphertext)-12], ciphertext[len(ciphertext)-12:]
	data, err := ctsDecrypt(ke, body)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha1.New, ki)
	mac.Write(data)
	if subtle.ConstantTimeCompare(mac.Sum(nil)[:12], tag) != 1 {
		return nil, fmt.Errorf("%w: kerberos integrity check failed (wrong key/usage or tampered)", kernel.ErrMalformed)
	}
	if len(data) < 16 {
		return nil, fmt.Errorf("%w: kerberos plaintext too short", kernel.ErrMalformed)
	}
	return data[16:], nil
}

// KrbChecksum computes the RFC 3961 checksum (HMAC-SHA1-96 with
// Kc=DK(usage||0x99)) and its checksum type for the key length.
func KrbChecksum(baseKey []byte, usage uint32, data []byte) (cksumType int, sum []byte, err error) {
	kc, err := usageKey(baseKey, usage, 0x99)
	if err != nil {
		return 0, nil, err
	}
	mac := hmac.New(sha1.New, kc)
	mac.Write(data)
	switch len(baseKey) {
	case 16:
		cksumType = CksumHMACSHA196AES128
	case 32:
		cksumType = CksumHMACSHA196AES256
	default:
		return 0, nil, fmt.Errorf("%w: kerberos key length %d", kernel.ErrMalformed, len(baseKey))
	}
	return cksumType, mac.Sum(nil)[:12], nil
}

// KrbStringToKey is RFC 3962 string-to-key: PBKDF2-HMAC-SHA1 then
// DK(tkey, "kerberos"). Salt is realm+principal concatenation as
// supplied by the caller (e.g. "EXAMPLE.COMalice"). iterations 0
// means the RFC default 4096.
func KrbStringToKey(etype int, password, salt string, iterations int) ([]byte, error) {
	keyLen := etypeKeyLen(etype)
	if keyLen == 0 {
		return nil, fmt.Errorf("%w: unsupported kerberos etype %d", kernel.ErrMalformed, etype)
	}
	if iterations == 0 {
		iterations = 4096
	}
	if iterations < 0 {
		return nil, fmt.Errorf("%w: bad iteration count", kernel.ErrMalformed)
	}
	tkey := pbkdf2SHA1([]byte(password), []byte(salt), iterations, keyLen)
	return deriveKey(tkey, []byte("kerberos"))
}

func pbkdf2SHA1(password, salt []byte, iterations, keyLen int) []byte {
	var out []byte
	for block := uint32(1); len(out) < keyLen; block++ {
		mac := hmac.New(sha1.New, password)
		mac.Write(salt)
		var idx [4]byte
		binary.BigEndian.PutUint32(idx[:], block)
		mac.Write(idx[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha1.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// --- DER helpers (on spnego.go's derReader/derTLV) ---

func derField(num int, content []byte) []byte {
	return derTLV(byte(0xa0+num), content)
}

func derIntContent(v int64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var tmp []byte
	for x := v; ; {
		tmp = append([]byte{byte(x)}, tmp...)
		x >>= 8
		if (x == 0 && tmp[0]&0x80 == 0) || (x == -1 && tmp[0]&0x80 != 0) {
			break
		}
	}
	return tmp
}

func derIntField(num int, v int64) []byte {
	return derField(num, derTLV(0x02, derIntContent(v)))
}

func derStringField(num int, s string) []byte {
	return derField(num, derTLV(0x1b, []byte(s))) // GeneralString
}

func derOctetField(num int, b []byte) []byte {
	return derField(num, derTLV(0x04, b))
}

func derTimeField(num int, t time.Time) []byte {
	return derField(num, derTLV(0x18,
		[]byte(t.UTC().Format("20060102150405Z"))))
}

// derBitStringField encodes a 32-bit flags value as a Kerberos
// BIT STRING (unused-bits byte 0, big-endian flags).
func derBitStringField(num int, flags uint32) []byte {
	content := []byte{0, byte(flags >> 24), byte(flags >> 16),
		byte(flags >> 8), byte(flags)}
	return derField(num, derTLV(0x03, content))
}

// parseDERFields splits constructed content into context-tagged
// fields: tag byte (0xa0+n) -> inner content (still DER-wrapped
// value inside, per explicit tagging).
func parseDERFields(content []byte) (map[byte][]byte, error) {
	fields := map[byte][]byte{}
	r := &derReader{b: content}
	for r.pos < len(r.b) {
		tag, c, err := r.read()
		if err != nil {
			return nil, err
		}
		fields[tag] = c
	}
	return fields, nil
}

// unwrapDER expects content to be exactly one TLV of wantTag and
// returns its content.
func unwrapDER(content []byte, wantTag byte) ([]byte, error) {
	r := &derReader{b: content}
	tag, c, err := r.read()
	if err != nil {
		return nil, err
	}
	if tag != wantTag {
		return nil, fmt.Errorf("%w: DER tag %#x want %#x", kernel.ErrMalformed, tag, wantTag)
	}
	return c, nil
}

func fieldInt(fields map[byte][]byte, num int) (int64, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return 0, false
	}
	inner, err := unwrapDER(c, 0x02)
	if err != nil || len(inner) == 0 || len(inner) > 8 {
		return 0, false
	}
	v := int64(int8(inner[0]))
	for _, b := range inner[1:] {
		v = v<<8 | int64(b)
	}
	return v, true
}

func fieldString(fields map[byte][]byte, num int) (string, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return "", false
	}
	inner, err := unwrapDER(c, 0x1b)
	if err != nil {
		// Some encoders use PrintableString/UTF8String for realm.
		for _, tag := range []byte{0x13, 0x0c, 0x16} {
			if inner, err = unwrapDER(c, tag); err == nil {
				return string(inner), true
			}
		}
		return "", false
	}
	return string(inner), true
}

func fieldOctets(fields map[byte][]byte, num int) ([]byte, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return nil, false
	}
	inner, err := unwrapDER(c, 0x04)
	if err != nil {
		return nil, false
	}
	return append([]byte(nil), inner...), true
}

func fieldTime(fields map[byte][]byte, num int) (time.Time, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return time.Time{}, false
	}
	inner, err := unwrapDER(c, 0x18)
	if err != nil {
		return time.Time{}, false
	}
	for _, layout := range []string{"20060102150405Z", "20060102150405.999999Z"} {
		if t, err := time.Parse(layout, string(inner)); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func fieldBitString(fields map[byte][]byte, num int) (uint32, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return 0, false
	}
	inner, err := unwrapDER(c, 0x03)
	if err != nil || len(inner) < 1 {
		return 0, false
	}
	var v uint32
	for _, b := range inner[1:] {
		v = v<<8 | uint32(b)
	}
	// Left-align short bit strings to 32 bits.
	if n := len(inner) - 1; n < 4 {
		v <<= uint(8 * (4 - n))
	}
	return v, true
}

// --- Principals, EncryptedData ---

// KerbPrincipal is a Kerberos principal name + realm.
type KerbPrincipal struct {
	NameType   int // 1 = KRB5_NT_PRINCIPAL, 2 = SRV_INST, 3 = SRV_HST
	Components []string
	Realm      string
}

func (p KerbPrincipal) String() string {
	s := strings.Join(p.Components, "/")
	if p.Realm != "" {
		s += "@" + p.Realm
	}
	return s
}

// ParseKerbPrincipal parses "cifs/host.example@EXAMPLE.COM" form.
func ParseKerbPrincipal(s string) (KerbPrincipal, error) {
	var p KerbPrincipal
	name := s
	if i := strings.LastIndex(s, "@"); i >= 0 {
		name, p.Realm = s[:i], s[i+1:]
	}
	if name == "" {
		return p, fmt.Errorf("%w: empty kerberos principal", kernel.ErrMalformed)
	}
	p.Components = strings.Split(name, "/")
	p.NameType = 1
	if len(p.Components) > 1 {
		p.NameType = 3
	}
	return p, nil
}

func encodePrincipal(p KerbPrincipal) []byte {
	var seq []byte
	for _, c := range p.Components {
		seq = append(seq, derTLV(0x1b, []byte(c))...)
	}
	body := derIntField(0, int64(p.NameType))
	body = append(body, derField(1, derTLV(0x30, seq))...)
	return derTLV(0x30, body)
}

func parsePrincipal(content []byte) (KerbPrincipal, error) {
	// content is the PrincipalName SEQUENCE content.
	fields, err := parseDERFields(content)
	if err != nil {
		return KerbPrincipal{}, err
	}
	var p KerbPrincipal
	if v, ok := fieldInt(fields, 0); ok {
		p.NameType = int(v)
	}
	raw, ok := fields[0xa1]
	if !ok {
		return p, fmt.Errorf("%w: principal missing name-string", kernel.ErrMalformed)
	}
	seq, err := unwrapDER(raw, 0x30)
	if err != nil {
		return p, err
	}
	r := &derReader{b: seq}
	for r.pos < len(r.b) {
		tag, c, err := r.read()
		if err != nil {
			return p, err
		}
		if tag != 0x1b && tag != 0x13 && tag != 0x0c {
			return p, fmt.Errorf("%w: principal component tag %#x", kernel.ErrMalformed, tag)
		}
		p.Components = append(p.Components, string(c))
	}
	return p, nil
}

func fieldPrincipal(fields map[byte][]byte, num int) (KerbPrincipal, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return KerbPrincipal{}, false
	}
	seq, err := unwrapDER(c, 0x30)
	if err != nil {
		return KerbPrincipal{}, false
	}
	p, err := parsePrincipal(seq)
	return p, err == nil
}

// EncryptedData is the Kerberos EncryptedData SEQUENCE.
type EncryptedData struct {
	EType  int
	KVNO   int // -1 if absent
	Cipher []byte
}

func (e EncryptedData) encode() []byte {
	body := derIntField(0, int64(e.EType))
	if e.KVNO >= 0 {
		body = append(body, derIntField(1, int64(e.KVNO))...)
	}
	body = append(body, derOctetField(2, e.Cipher)...)
	return derTLV(0x30, body)
}

func parseEncryptedData(content []byte) (EncryptedData, error) {
	// content is the SEQUENCE content.
	fields, err := parseDERFields(content)
	if err != nil {
		return EncryptedData{}, err
	}
	ed := EncryptedData{KVNO: -1}
	if v, ok := fieldInt(fields, 0); ok {
		ed.EType = int(v)
	}
	if v, ok := fieldInt(fields, 1); ok {
		ed.KVNO = int(v)
	}
	cipher, ok := fieldOctets(fields, 2)
	if !ok {
		return ed, fmt.Errorf("%w: EncryptedData missing cipher", kernel.ErrMalformed)
	}
	ed.Cipher = cipher
	return ed, nil
}

func fieldEncryptedData(fields map[byte][]byte, num int) (EncryptedData, bool) {
	c, ok := fields[byte(0xa0+num)]
	if !ok {
		return EncryptedData{}, false
	}
	seq, err := unwrapDER(c, 0x30)
	if err != nil {
		return EncryptedData{}, false
	}
	ed, err := parseEncryptedData(seq)
	return ed, err == nil
}

func encodeEncryptionKey(etype int, key []byte) []byte {
	body := derIntField(0, int64(etype))
	body = append(body, derOctetField(1, key)...)
	return derTLV(0x30, body)
}

func parseEncryptionKey(content []byte) (etype int, key []byte, err error) {
	fields, err := parseDERFields(content)
	if err != nil {
		return 0, nil, err
	}
	if v, ok := fieldInt(fields, 0); ok {
		etype = int(v)
	}
	key, ok := fieldOctets(fields, 1)
	if !ok {
		return 0, nil, fmt.Errorf("%w: EncryptionKey missing keyvalue", kernel.ErrMalformed)
	}
	return etype, key, nil
}

// --- Tickets ---

// KerbTicket is a parsed Ticket ([APPLICATION 1]).
type KerbTicket struct {
	Realm   string
	SName   KerbPrincipal
	EncPart EncryptedData
	Raw     []byte
}

// EncTicketPart is the decrypted ticket contents.
type EncTicketPart struct {
	Flags           uint32
	SessionKeyEType int
	SessionKey      []byte
	CRealm          string
	CName           KerbPrincipal
	AuthTime        time.Time
	StartTime       time.Time
	EndTime         time.Time
	RenewTill       time.Time
}

func (p *EncTicketPart) encode() []byte {
	body := derBitStringField(0, p.Flags)
	body = append(body, derField(1, encodeEncryptionKey(p.SessionKeyEType, p.SessionKey))...)
	body = append(body, derStringField(2, p.CRealm)...)
	body = append(body, derField(3, encodePrincipal(p.CName))...)
	// transited [4]: tr-type 0, contents empty
	transited := derIntField(0, 0)
	transited = append(transited, derOctetField(1, nil)...)
	body = append(body, derField(4, derTLV(0x30, transited))...)
	body = append(body, derTimeField(5, p.AuthTime)...)
	if !p.StartTime.IsZero() {
		body = append(body, derTimeField(6, p.StartTime)...)
	}
	body = append(body, derTimeField(7, p.EndTime)...)
	if !p.RenewTill.IsZero() {
		body = append(body, derTimeField(8, p.RenewTill)...)
	}
	// [APPLICATION 3] SEQUENCE
	return derTLV(0x63, derTLV(0x30, body))
}

func parseEncTicketPart(plain []byte) (*EncTicketPart, error) {
	r := &derReader{b: plain}
	tag, content, err := r.read()
	if err != nil || tag != 0x63 {
		return nil, fmt.Errorf("%w: EncTicketPart tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	p := &EncTicketPart{}
	p.Flags, _ = fieldBitString(fields, 0)
	if raw, ok := fields[0xa1]; ok {
		keySeq, err := unwrapDER(raw, 0x30)
		if err != nil {
			return nil, err
		}
		if p.SessionKeyEType, p.SessionKey, err = parseEncryptionKey(keySeq); err != nil {
			return nil, err
		}
	}
	p.CRealm, _ = fieldString(fields, 2)
	if cname, ok := fieldPrincipal(fields, 3); ok {
		p.CName = cname
		p.CName.Realm = p.CRealm
	}
	p.AuthTime, _ = fieldTime(fields, 5)
	p.StartTime, _ = fieldTime(fields, 6)
	p.EndTime, _ = fieldTime(fields, 7)
	p.RenewTill, _ = fieldTime(fields, 8)
	return p, nil
}

// IssueTicket encrypts part under the service key (usage 2) and
// returns the Ticket DER. For embedding/tests; not a KDC.
func IssueTicket(serviceKey []byte, etype int, realm string, sname KerbPrincipal, part *EncTicketPart) ([]byte, error) {
	cipher, err := KrbEncrypt(serviceKey, KeyUsageASRepTicket, part.encode())
	if err != nil {
		return nil, err
	}
	body := derIntField(0, 5)
	body = append(body, derStringField(1, realm)...)
	body = append(body, derField(2, encodePrincipal(sname))...)
	ed := EncryptedData{EType: etype, KVNO: -1, Cipher: cipher}
	body = append(body, derField(3, ed.encode())...)
	return derTLV(0x61, derTLV(0x30, body)), nil
}

// ParseTicket parses Ticket DER without decrypting.
func ParseTicket(raw []byte) (*KerbTicket, error) {
	r := &derReader{b: raw}
	tag, content, err := r.read()
	if err != nil || tag != 0x61 {
		return nil, fmt.Errorf("%w: Ticket tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	t := &KerbTicket{Raw: append([]byte(nil), raw...)}
	t.Realm, _ = fieldString(fields, 1)
	if sname, ok := fieldPrincipal(fields, 2); ok {
		t.SName = sname
		t.SName.Realm = t.Realm
	}
	ed, ok := fieldEncryptedData(fields, 3)
	if !ok {
		return nil, fmt.Errorf("%w: Ticket missing enc-part", kernel.ErrMalformed)
	}
	t.EncPart = ed
	return t, nil
}

// DecryptTicket decrypts the ticket enc-part with the service key.
func DecryptTicket(serviceKey []byte, t *KerbTicket) (*EncTicketPart, error) {
	if etypeKeyLen(t.EncPart.EType) == 0 {
		return nil, fmt.Errorf("%w: unsupported ticket etype %d", kernel.ErrMalformed, t.EncPart.EType)
	}
	plain, err := KrbDecrypt(serviceKey, KeyUsageASRepTicket, t.EncPart.Cipher)
	if err != nil {
		return nil, err
	}
	return parseEncTicketPart(plain)
}

// --- KDC requests / replies (AS/TGS) ---

// PAData is one pre-authentication data element.
type PAData struct {
	Type  int
	Value []byte
}

func encodePADataList(list []PAData) []byte {
	var seq []byte
	for _, pa := range list {
		body := derIntField(1, int64(pa.Type))
		body = append(body, derOctetField(2, pa.Value)...)
		seq = append(seq, derTLV(0x30, body)...)
	}
	return derTLV(0x30, seq)
}

func parsePADataList(content []byte) ([]PAData, error) {
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	var out []PAData
	r := &derReader{b: seq}
	for r.pos < len(r.b) {
		tag, c, err := r.read()
		if err != nil || tag != 0x30 {
			return nil, fmt.Errorf("%w: PA-DATA entry tag %#x", kernel.ErrMalformed, tag)
		}
		fields, err := parseDERFields(c)
		if err != nil {
			return nil, err
		}
		var pa PAData
		if v, ok := fieldInt(fields, 1); ok {
			pa.Type = int(v)
		}
		pa.Value, _ = fieldOctets(fields, 2)
		out = append(out, pa)
	}
	return out, nil
}

// KDCReq is a parsed AS-REQ (msg-type 10) or TGS-REQ (12).
type KDCReq struct {
	MsgType int
	PAData  []PAData
	Options uint32
	CName   KerbPrincipal // AS-REQ only
	Realm   string
	SName   KerbPrincipal
	Till    time.Time
	Nonce   int64
	ETypes  []int
	Raw     []byte
}

// ParseKDCReq parses an AS-REQ or TGS-REQ.
func ParseKDCReq(raw []byte) (*KDCReq, error) {
	r := &derReader{b: raw}
	tag, content, err := r.read()
	if err != nil || (tag != 0x6a && tag != 0x6c) {
		return nil, fmt.Errorf("%w: KDC-REQ tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	req := &KDCReq{Raw: append([]byte(nil), raw...)}
	if v, ok := fieldInt(fields, 2); ok {
		req.MsgType = int(v)
	}
	if rawPA, ok := fields[0xa3]; ok {
		if req.PAData, err = parsePADataList(rawPA); err != nil {
			return nil, err
		}
	}
	bodyRaw, ok := fields[0xa4]
	if !ok {
		return nil, fmt.Errorf("%w: KDC-REQ missing req-body", kernel.ErrMalformed)
	}
	bodySeq, err := unwrapDER(bodyRaw, 0x30)
	if err != nil {
		return nil, err
	}
	body, err := parseDERFields(bodySeq)
	if err != nil {
		return nil, err
	}
	req.Options, _ = fieldBitString(body, 0)
	if cname, ok := fieldPrincipal(body, 1); ok {
		req.CName = cname
	}
	req.Realm, _ = fieldString(body, 2)
	req.CName.Realm = req.Realm
	if sname, ok := fieldPrincipal(body, 3); ok {
		req.SName = sname
		req.SName.Realm = req.Realm
	}
	req.Till, _ = fieldTime(body, 5)
	req.Nonce, _ = fieldInt(body, 7)
	if rawET, ok := body[0xa8]; ok {
		etSeq, err := unwrapDER(rawET, 0x30)
		if err != nil {
			return nil, err
		}
		er := &derReader{b: etSeq}
		for er.pos < len(er.b) {
			t, c, err := er.read()
			if err != nil || t != 0x02 {
				return nil, fmt.Errorf("%w: etype entry tag %#x", kernel.ErrMalformed, t)
			}
			v := int64(int8(c[0]))
			for _, b := range c[1:] {
				v = v<<8 | int64(b)
			}
			req.ETypes = append(req.ETypes, int(v))
		}
	}
	return req, nil
}

// BuildKDCReq builds an AS-REQ (msgType 10) or TGS-REQ (12).
func BuildKDCReq(msgType int, req *KDCReq) []byte {
	body := derBitStringField(0, req.Options)
	if msgType == 10 && len(req.CName.Components) > 0 {
		body = append(body, derField(1, encodePrincipal(req.CName))...)
	}
	body = append(body, derStringField(2, req.Realm)...)
	if len(req.SName.Components) > 0 {
		body = append(body, derField(3, encodePrincipal(req.SName))...)
	}
	till := req.Till
	if till.IsZero() {
		till = time.Now().Add(10 * time.Hour)
	}
	body = append(body, derTimeField(5, till)...)
	body = append(body, derIntField(7, req.Nonce)...)
	var etSeq []byte
	for _, et := range req.ETypes {
		etSeq = append(etSeq, derTLV(0x02, derIntContent(int64(et)))...)
	}
	body = append(body, derField(8, derTLV(0x30, etSeq))...)
	outer := derIntField(1, 5)
	outer = append(outer, derIntField(2, int64(msgType))...)
	if len(req.PAData) > 0 {
		outer = append(outer, derField(3, encodePADataList(req.PAData))...)
	}
	outer = append(outer, derField(4, derTLV(0x30, body))...)
	tag := byte(0x6a)
	if msgType == 12 {
		tag = 0x6c
	}
	return derTLV(tag, derTLV(0x30, outer))
}

// EncKDCRepPart is the decrypted AS/TGS reply enc-part.
type EncKDCRepPart struct {
	SessionKeyEType int
	SessionKey      []byte
	Nonce           int64
	Flags           uint32
	AuthTime        time.Time
	EndTime         time.Time
	SRealm          string
	SName           KerbPrincipal
}

func (p *EncKDCRepPart) encode(msgType int) []byte {
	body := derField(0, encodeEncryptionKey(p.SessionKeyEType, p.SessionKey))
	// last-req [1]: SEQUENCE OF {lr-type, lr-value}
	lr := derIntField(0, 0)
	lr = append(lr, derTimeField(1, p.AuthTime)...)
	body = append(body, derField(1, derTLV(0x30, derTLV(0x30, lr)))...)
	body = append(body, derIntField(2, p.Nonce)...)
	body = append(body, derBitStringField(4, p.Flags)...)
	body = append(body, derTimeField(5, p.AuthTime)...)
	body = append(body, derTimeField(7, p.EndTime)...)
	body = append(body, derStringField(9, p.SRealm)...)
	body = append(body, derField(10, encodePrincipal(p.SName))...)
	appTag := byte(0x79) // [APPLICATION 25] EncASRepPart
	if msgType == 13 {
		appTag = 0x7a // [APPLICATION 26] EncTGSRepPart
	}
	return derTLV(appTag, derTLV(0x30, body))
}

func parseEncKDCRepPart(plain []byte) (*EncKDCRepPart, error) {
	r := &derReader{b: plain}
	tag, content, err := r.read()
	if err != nil || (tag != 0x79 && tag != 0x7a) {
		return nil, fmt.Errorf("%w: EncKDCRepPart tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	p := &EncKDCRepPart{}
	if raw, ok := fields[0xa0]; ok {
		keySeq, err := unwrapDER(raw, 0x30)
		if err != nil {
			return nil, err
		}
		if p.SessionKeyEType, p.SessionKey, err = parseEncryptionKey(keySeq); err != nil {
			return nil, err
		}
	}
	p.Nonce, _ = fieldInt(fields, 2)
	p.Flags, _ = fieldBitString(fields, 4)
	p.AuthTime, _ = fieldTime(fields, 5)
	p.EndTime, _ = fieldTime(fields, 7)
	p.SRealm, _ = fieldString(fields, 9)
	if sname, ok := fieldPrincipal(fields, 10); ok {
		p.SName = sname
		p.SName.Realm = p.SRealm
	}
	return p, nil
}

// KDCRep is a parsed AS-REP (11) or TGS-REP (13).
type KDCRep struct {
	MsgType int
	CRealm  string
	CName   KerbPrincipal
	Ticket  *KerbTicket
	EncPart EncryptedData
	Raw     []byte
}

// ParseKDCRep parses an AS-REP or TGS-REP (ticket + enc-part still
// encrypted).
func ParseKDCRep(raw []byte) (*KDCRep, error) {
	r := &derReader{b: raw}
	tag, content, err := r.read()
	if err != nil || (tag != 0x6b && tag != 0x6d) {
		return nil, fmt.Errorf("%w: KDC-REP tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	rep := &KDCRep{Raw: append([]byte(nil), raw...)}
	if v, ok := fieldInt(fields, 1); ok {
		rep.MsgType = int(v)
	}
	rep.CRealm, _ = fieldString(fields, 3)
	if cname, ok := fieldPrincipal(fields, 4); ok {
		rep.CName = cname
		rep.CName.Realm = rep.CRealm
	}
	ticketRaw, ok := fields[0xa5]
	if !ok {
		return nil, fmt.Errorf("%w: KDC-REP missing ticket", kernel.ErrMalformed)
	}
	// Ticket is [APPLICATION 1] inside the explicit [5] wrapper.
	if rep.Ticket, err = ParseTicket(ticketRaw); err != nil {
		return nil, err
	}
	ed, ok := fieldEncryptedData(fields, 6)
	if !ok {
		return nil, fmt.Errorf("%w: KDC-REP missing enc-part", kernel.ErrMalformed)
	}
	rep.EncPart = ed
	return rep, nil
}

// BuildKDCRep builds an AS-REP/TGS-REP: ticket as issued, enc-part
// encrypted under clientKey (usage 3 for AS, 8 for TGS).
func BuildKDCRep(msgType int, clientKey []byte, etype int, cname KerbPrincipal, ticketRaw []byte, part *EncKDCRepPart) ([]byte, error) {
	usage := uint32(KeyUsageASRepEncPart)
	appTag := byte(0x6b)
	if msgType == 13 {
		usage = KeyUsageTGSRepEncPart
		appTag = 0x6d
	}
	cipher, err := KrbEncrypt(clientKey, usage, part.encode(msgType))
	if err != nil {
		return nil, err
	}
	body := derIntField(0, 5)
	body = append(body, derIntField(1, int64(msgType))...)
	body = append(body, derStringField(3, cname.Realm)...)
	body = append(body, derField(4, encodePrincipal(cname))...)
	body = append(body, derField(5, ticketRaw)...)
	ed := EncryptedData{EType: etype, KVNO: -1, Cipher: cipher}
	body = append(body, derField(6, ed.encode())...)
	return derTLV(appTag, derTLV(0x30, body)), nil
}

// DecryptKDCRepPart decrypts the reply enc-part with the client
// long-term (AS) or TGT session (TGS) key.
func DecryptKDCRepPart(key []byte, rep *KDCRep) (*EncKDCRepPart, error) {
	usage := uint32(KeyUsageASRepEncPart)
	if rep.MsgType == 13 {
		usage = KeyUsageTGSRepEncPart
	}
	plain, err := KrbDecrypt(key, usage, rep.EncPart.Cipher)
	if err != nil {
		return nil, err
	}
	return parseEncKDCRepPart(plain)
}

// --- AP-REQ / AP-REP ---

// AP options bits (subset).
const (
	APOptionUseSessionKey  = 0x40000000
	APOptionMutualRequired = 0x20000000
)

// KerbAuthenticator is the decrypted authenticator.
type KerbAuthenticator struct {
	CRealm       string
	CName        KerbPrincipal
	ChecksumType int
	Checksum     []byte
	Cusec        int64
	CTime        time.Time
	SubkeyEType  int
	Subkey       []byte
	SeqNumber    uint32
}

func (a *KerbAuthenticator) encode() []byte {
	body := derIntField(0, 5)
	body = append(body, derStringField(1, a.CRealm)...)
	body = append(body, derField(2, encodePrincipal(a.CName))...)
	if a.ChecksumType != 0 {
		ck := derIntField(0, int64(a.ChecksumType))
		ck = append(ck, derOctetField(1, a.Checksum)...)
		body = append(body, derField(3, derTLV(0x30, ck))...)
	}
	body = append(body, derIntField(4, a.Cusec)...)
	body = append(body, derTimeField(5, a.CTime)...)
	if len(a.Subkey) > 0 {
		body = append(body, derField(6, encodeEncryptionKey(a.SubkeyEType, a.Subkey))...)
	}
	if a.SeqNumber != 0 {
		body = append(body, derIntField(7, int64(a.SeqNumber))...)
	}
	return derTLV(0x62, derTLV(0x30, body)) // [APPLICATION 2]
}

func parseAuthenticator(plain []byte) (*KerbAuthenticator, error) {
	r := &derReader{b: plain}
	tag, content, err := r.read()
	if err != nil || tag != 0x62 {
		return nil, fmt.Errorf("%w: Authenticator tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	a := &KerbAuthenticator{}
	a.CRealm, _ = fieldString(fields, 1)
	if cname, ok := fieldPrincipal(fields, 2); ok {
		a.CName = cname
		a.CName.Realm = a.CRealm
	}
	if raw, ok := fields[0xa3]; ok {
		ckSeq, err := unwrapDER(raw, 0x30)
		if err != nil {
			return nil, err
		}
		ckFields, err := parseDERFields(ckSeq)
		if err != nil {
			return nil, err
		}
		if v, ok := fieldInt(ckFields, 0); ok {
			a.ChecksumType = int(v)
		}
		a.Checksum, _ = fieldOctets(ckFields, 1)
	}
	a.Cusec, _ = fieldInt(fields, 4)
	a.CTime, _ = fieldTime(fields, 5)
	if raw, ok := fields[0xa6]; ok {
		keySeq, err := unwrapDER(raw, 0x30)
		if err != nil {
			return nil, err
		}
		if a.SubkeyEType, a.Subkey, err = parseEncryptionKey(keySeq); err != nil {
			return nil, err
		}
	}
	if v, ok := fieldInt(fields, 7); ok {
		a.SeqNumber = uint32(v)
	}
	return a, nil
}

// GSSChannelBindingChecksum builds the authenticator checksum
// (cksumtype 0x8003) carrying an EPA channel-bindings MD5 hash:
// Lgth(4, =16) || Bnd(16) || Flags(4). Flags bit 0x1 = delegation
// requested (GSS_C_DELEG_FLAG in the low bits as sent by Windows).
func GSSChannelBindingChecksum(bindingsHash []byte, flags uint32) []byte {
	out := make([]byte, 24)
	binary.LittleEndian.PutUint32(out[0:4], 16)
	copy(out[4:20], bindingsHash)
	binary.LittleEndian.PutUint32(out[20:24], flags)
	return out
}

// ParseGSSChannelBindingChecksum extracts the bindings hash from a
// 0x8003 checksum value.
func ParseGSSChannelBindingChecksum(sum []byte) (hash []byte, flags uint32, ok bool) {
	if len(sum) < 24 {
		return nil, 0, false
	}
	return append([]byte(nil), sum[4:20]...),
		binary.LittleEndian.Uint32(sum[20:24]), true
}

// APReq is a parsed AP-REQ.
type APReq struct {
	Options       uint32
	Ticket        *KerbTicket
	Authenticator EncryptedData
	Raw           []byte
}

// ParseAPReq parses AP-REQ DER (authenticator still encrypted).
func ParseAPReq(raw []byte) (*APReq, error) {
	r := &derReader{b: raw}
	tag, content, err := r.read()
	if err != nil || tag != 0x6e {
		return nil, fmt.Errorf("%w: AP-REQ tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	req := &APReq{Raw: append([]byte(nil), raw...)}
	req.Options, _ = fieldBitString(fields, 2)
	ticketRaw, ok := fields[0xa3]
	if !ok {
		return nil, fmt.Errorf("%w: AP-REQ missing ticket", kernel.ErrMalformed)
	}
	if req.Ticket, err = ParseTicket(ticketRaw); err != nil {
		return nil, err
	}
	ed, ok := fieldEncryptedData(fields, 4)
	if !ok {
		return nil, fmt.Errorf("%w: AP-REQ missing authenticator", kernel.ErrMalformed)
	}
	req.Authenticator = ed
	return req, nil
}

// BuildAPReq encrypts the authenticator under the ticket session
// key (usage 11) and assembles the AP-REQ.
func BuildAPReq(sessionKey []byte, etype int, ticketRaw []byte, options uint32, auth *KerbAuthenticator) ([]byte, error) {
	cipher, err := KrbEncrypt(sessionKey, KeyUsageAPReqAuthenticator, auth.encode())
	if err != nil {
		return nil, err
	}
	body := derIntField(0, 5)
	body = append(body, derIntField(1, 14)...)
	body = append(body, derBitStringField(2, options)...)
	body = append(body, derField(3, ticketRaw)...)
	ed := EncryptedData{EType: etype, KVNO: -1, Cipher: cipher}
	body = append(body, derField(4, ed.encode())...)
	return derTLV(0x6e, derTLV(0x30, body)), nil
}

// KerbReplayCache remembers authenticators (principal + ctime +
// cusec) to reject replays within the clock-skew window.
type KerbReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewKerbReplayCache creates an empty replay cache.
func NewKerbReplayCache() *KerbReplayCache {
	return &KerbReplayCache{seen: map[string]time.Time{}}
}

// CheckAndAdd reports whether this authenticator is fresh (and
// records it). Entries older than 10 minutes are pruned.
func (c *KerbReplayCache) CheckAndAdd(principal string, ctime time.Time, cusec int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, t := range c.seen {
		if now.Sub(t) > 10*time.Minute {
			delete(c.seen, k)
		}
	}
	key := fmt.Sprintf("%s|%d|%d", principal, ctime.Unix(), cusec)
	if _, dup := c.seen[key]; dup {
		return false
	}
	c.seen[key] = now
	return true
}

// VerifyAPReqOptions controls AP-REQ verification.
type VerifyAPReqOptions struct {
	// ExpectedPrincipal, if set, must match the ticket sname
	// (components compared case-insensitively for the host part is
	// NOT done here: exact component match, realm ignored if empty).
	ExpectedPrincipal string
	// ChannelBindingsHash, if non-nil, requires the authenticator
	// to carry a 0x8003 checksum with exactly this MD5 hash (EPA).
	ChannelBindingsHash []byte
	// MaxSkew is the authenticator clock-skew allowance (default 5m).
	MaxSkew time.Duration
	// Now supplies the clock; nil = time.Now.
	Now func() time.Time
	// ReplayCache, if set, rejects reused authenticators.
	ReplayCache *KerbReplayCache
}

// APReqResult is a verified AP-REQ.
type APReqResult struct {
	Principal     KerbPrincipal
	SessionKey    []byte
	SessionEType  int
	Subkey        []byte
	Ticket        *EncTicketPart
	Authenticator *KerbAuthenticator
	MutualAuth    bool
}

// VerifyAPReq decrypts the ticket with serviceKey, decrypts and
// validates the authenticator (principal match, skew, optional EPA
// channel binding + replay cache).
func VerifyAPReq(serviceKey []byte, raw []byte, opts VerifyAPReqOptions) (*APReqResult, error) {
	req, err := ParseAPReq(raw)
	if err != nil {
		return nil, err
	}
	part, err := DecryptTicket(serviceKey, req.Ticket)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	if !part.EndTime.IsZero() && now.After(part.EndTime) {
		return nil, fmt.Errorf("%w: kerberos ticket expired at %s", kernel.ErrMalformed, part.EndTime)
	}
	if !part.StartTime.IsZero() && now.Add(5*time.Minute).Before(part.StartTime) {
		return nil, fmt.Errorf("%w: kerberos ticket not yet valid", kernel.ErrMalformed)
	}
	if opts.ExpectedPrincipal != "" {
		want, err := ParseKerbPrincipal(opts.ExpectedPrincipal)
		if err != nil {
			return nil, err
		}
		if strings.Join(want.Components, "/") != strings.Join(req.Ticket.SName.Components, "/") ||
			(want.Realm != "" && want.Realm != req.Ticket.Realm) {
			return nil, fmt.Errorf("%w: kerberos ticket for %s, want %s",
				kernel.ErrMalformed, req.Ticket.SName, opts.ExpectedPrincipal)
		}
	}
	plain, err := KrbDecrypt(part.SessionKey, KeyUsageAPReqAuthenticator,
		req.Authenticator.Cipher)
	if err != nil {
		return nil, err
	}
	auth, err := parseAuthenticator(plain)
	if err != nil {
		return nil, err
	}
	if strings.Join(auth.CName.Components, "/") != strings.Join(part.CName.Components, "/") ||
		auth.CRealm != part.CRealm {
		return nil, fmt.Errorf("%w: authenticator principal %s != ticket principal %s",
			kernel.ErrMalformed, auth.CName, part.CName)
	}
	skew := opts.MaxSkew
	if skew == 0 {
		skew = 5 * time.Minute
	}
	if auth.CTime.IsZero() || auth.CTime.Before(now.Add(-skew)) ||
		auth.CTime.After(now.Add(skew)) {
		return nil, fmt.Errorf("%w: authenticator time %s outside skew window",
			kernel.ErrMalformed, auth.CTime)
	}
	if opts.ChannelBindingsHash != nil {
		if auth.ChecksumType != CksumGSSChannelBind {
			return nil, fmt.Errorf("%w: EPA required but authenticator checksum type %#x",
				kernel.ErrMalformed, auth.ChecksumType)
		}
		hash, _, ok := ParseGSSChannelBindingChecksum(auth.Checksum)
		if !ok || subtle.ConstantTimeCompare(hash, opts.ChannelBindingsHash) != 1 {
			return nil, fmt.Errorf("%w: EPA channel bindings mismatch", kernel.ErrMalformed)
		}
	}
	if opts.ReplayCache != nil &&
		!opts.ReplayCache.CheckAndAdd(part.CName.String(), auth.CTime, auth.Cusec) {
		return nil, fmt.Errorf("%w: kerberos authenticator replay", kernel.ErrMalformed)
	}
	return &APReqResult{
		Principal: part.CName, SessionKey: part.SessionKey,
		SessionEType: part.SessionKeyEType, Subkey: auth.Subkey,
		Ticket: part, Authenticator: auth,
		MutualAuth: req.Options&APOptionMutualRequired != 0,
	}, nil
}

// EncAPRepPart is the decrypted AP-REP enc-part.
type EncAPRepPart struct {
	CTime     time.Time
	Cusec     int64
	Subkey    []byte
	SeqNumber uint32
}

// BuildAPRep builds an AP-REP encrypted under key (session or
// subkey, usage 12), echoing the authenticator ctime/cusec.
func BuildAPRep(key []byte, etype int, part *EncAPRepPart) ([]byte, error) {
	body := derTimeField(0, part.CTime)
	body = append(body, derIntField(1, part.Cusec)...)
	if len(part.Subkey) > 0 {
		body = append(body, derField(2, encodeEncryptionKey(etype, part.Subkey))...)
	}
	if part.SeqNumber != 0 {
		body = append(body, derIntField(3, int64(part.SeqNumber))...)
	}
	encPart := derTLV(0x7b, derTLV(0x30, body)) // [APPLICATION 27]
	cipher, err := KrbEncrypt(key, KeyUsageAPRepEncPart, encPart)
	if err != nil {
		return nil, err
	}
	outer := derIntField(0, 5)
	outer = append(outer, derIntField(1, 15)...)
	ed := EncryptedData{EType: etype, KVNO: -1, Cipher: cipher}
	outer = append(outer, derField(2, ed.encode())...)
	return derTLV(0x6f, derTLV(0x30, outer)), nil
}

// ParseAPRep extracts the enc-part from AP-REP DER.
func ParseAPRep(raw []byte) (EncryptedData, error) {
	r := &derReader{b: raw}
	tag, content, err := r.read()
	if err != nil || tag != 0x6f {
		return EncryptedData{}, fmt.Errorf("%w: AP-REP tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return EncryptedData{}, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return EncryptedData{}, err
	}
	ed, ok := fieldEncryptedData(fields, 2)
	if !ok {
		return EncryptedData{}, fmt.Errorf("%w: AP-REP missing enc-part", kernel.ErrMalformed)
	}
	return ed, nil
}

// DecryptAPRep decrypts an AP-REP with the session/subkey.
func DecryptAPRep(key []byte, raw []byte) (*EncAPRepPart, error) {
	ed, err := ParseAPRep(raw)
	if err != nil {
		return nil, err
	}
	plain, err := KrbDecrypt(key, KeyUsageAPRepEncPart, ed.Cipher)
	if err != nil {
		return nil, err
	}
	r := &derReader{b: plain}
	tag, content, err := r.read()
	if err != nil || tag != 0x7b {
		return nil, fmt.Errorf("%w: EncAPRepPart tag %#x", kernel.ErrMalformed, tag)
	}
	seq, err := unwrapDER(content, 0x30)
	if err != nil {
		return nil, err
	}
	fields, err := parseDERFields(seq)
	if err != nil {
		return nil, err
	}
	p := &EncAPRepPart{}
	p.CTime, _ = fieldTime(fields, 0)
	p.Cusec, _ = fieldInt(fields, 1)
	if rawKey, ok := fields[0xa2]; ok {
		keySeq, err := unwrapDER(rawKey, 0x30)
		if err != nil {
			return nil, err
		}
		if _, p.Subkey, err = parseEncryptionKey(keySeq); err != nil {
			return nil, err
		}
	}
	if v, ok := fieldInt(fields, 3); ok {
		p.SeqNumber = uint32(v)
	}
	return p, nil
}

// --- SPNEGO / GSS wrapping ---

// WrapKerberosToken wraps an AP-REQ (or AP-REP) in a GSS-API
// InitialContextToken ([APPLICATION 0] + Kerberos OID), the form
// carried as a SPNEGO mechToken for the Kerberos mechanism.
func WrapKerberosToken(apMsg []byte) ([]byte, error) {
	oid, err := encodeOID(OIDKerberos5)
	if err != nil {
		return nil, err
	}
	body := derTLV(0x06, oid)
	body = append(body, apMsg...)
	return derTLV(0x60, body), nil
}

// UnwrapKerberosToken extracts an AP-REQ/AP-REP from a GSS initial
// token, a SPNEGO NegTokenInit/NegTokenResp mechToken, or returns
// the input if it already is a bare AP-REQ/AP-REP.
func UnwrapKerberosToken(token []byte) ([]byte, bool) {
	if len(token) == 0 {
		return nil, false
	}
	if token[0] == 0x6e || token[0] == 0x6f {
		return token, true
	}
	if tok, err := ParseSPNEGO(token); err == nil && len(tok.MechToken) > 0 {
		return UnwrapKerberosToken(tok.MechToken)
	}
	if token[0] == 0x60 {
		r := &derReader{b: token}
		_, content, err := r.read()
		if err != nil {
			return nil, false
		}
		inner := &derReader{b: content}
		tag, oidContent, err := inner.read()
		if err != nil || tag != 0x06 {
			return nil, false
		}
		oid, err := decodeOID(oidContent)
		if err != nil || oid != OIDKerberos5 {
			return nil, false
		}
		rest := content[inner.pos:]
		if len(rest) > 0 && (rest[0] == 0x6e || rest[0] == 0x6f) {
			return rest, true
		}
	}
	return nil, false
}

// BuildSPNEGOKerberosInit builds a SPNEGO NegTokenInit offering
// Kerberos (and optionally NTLM fallback) with the AP-REQ as the
// optimistic mechToken.
func BuildSPNEGOKerberosInit(apReq []byte, offerNTLM bool) ([]byte, error) {
	wrapped, err := WrapKerberosToken(apReq)
	if err != nil {
		return nil, err
	}
	mechs := []string{OIDKerberos5}
	if offerNTLM {
		mechs = append(mechs, OIDNTLMSSP)
	}
	return BuildSPNEGONegTokenInit(mechs, wrapped)
}
