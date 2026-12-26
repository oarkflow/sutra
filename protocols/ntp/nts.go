package ntp

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// NTS (RFC 8915) proper: NTS-KE over TLS 1.3 (ALPN "ntske/1"),
// AEAD key export via the TLS exporter, server-minted cookies,
// and the NTP extension fields (Unique Identifier, Cookie, Cookie
// Placeholder, Authenticator) with AES-SIV-CMAC-256 (aessiv.go).
//
// Key export (§5.1): label "EXPORTER-network-time-security",
// context = Next Protocol ID (0) || AEAD Algorithm ID, each two
// octets; the exported material is twice the AEAD key length, the
// first half the client-to-server key, the second the
// server-to-client key.
//
// Cookies are implementation-defined by the RFC; this format is
// nonce(16) || AES-SIV(master, AD=[nonce, "sutra-nts-cookie-v1"],
// plaintext = version||AEAD||C2S key||S2C key). Only a server
// holding the master key can mint or read them, which is what
// lets the NTP server stay stateless. The master key must be
// shared between the NTS-KE server and the NTP server (Options.
// NTSMasterKey) and rotated by restarting with a new key (old
// cookies then fail verification and clients re-run NTS-KE).
//
// Authenticator (§5.6): value = nonce length (uint16) ||
// ciphertext length (uint16) || nonce || ciphertext, padded to a
// multiple of 4. AES-SIV takes no nonce (length 0). The AEAD
// associated data is the NTP header plus every extension field
// before the Authenticator, byte for byte. A request's encrypted
// plaintext is empty; cookie placeholders travel in the clear and
// the server returns that many fresh cookies inside the response
// Authenticator's encrypted plaintext as Cookie extension fields.
//
// Honest subset: only AEAD 15 (AES-SIV-CMAC-256) is negotiated —
// AES-128-GCM-SIV (30) keys can be exported but its authenticator
// is not implemented, so it is not offered/accepted by default.
// No NTS-KE client authentication (TLS client certs pass through
// the supplied tls.Config), no cookie key rotation protocol.

// NTSKEALPN is the NTS-KE ALPN protocol ID.
const NTSKEALPN = "ntske/1"

const ntsExporterLabel = "EXPORTER-network-time-security"

// ntsAEADKeyLen is the AEAD key length for an algorithm ID.
func ntsAEADKeyLen(aead uint16) (int, bool) {
	switch aead {
	case NTSAEADAESSIVCMAC256:
		return 32, true
	case NTSAEADAES128GCMSIV:
		return 16, true
	}
	return 0, false
}

// DeriveNTSKeys exports the C2S/S2C AEAD keys from a completed
// NTS-KE TLS connection state (RFC 8915 §5.1).
func DeriveNTSKeys(state tls.ConnectionState, aead uint16) (c2s, s2c []byte, err error) {
	keyLen, ok := ntsAEADKeyLen(aead)
	if !ok {
		return nil, nil, malformed("NTS AEAD algorithm %d unsupported", aead)
	}
	context := make([]byte, 4)
	binary.BigEndian.PutUint16(context[0:], NTSProtocolNTPv4)
	binary.BigEndian.PutUint16(context[2:], aead)
	material, err := state.ExportKeyingMaterial(ntsExporterLabel, context, 2*keyLen)
	if err != nil {
		return nil, nil, fmt.Errorf("ntp: NTS key export: %w", err)
	}
	return material[:keyLen], material[keyLen:], nil
}

// --- cookies ---

// NTSCookieKeys is the key material carried inside a cookie.
type NTSCookieKeys struct {
	AEAD   uint16
	C2SKey []byte
	S2CKey []byte
}

const ntsCookieVersion = 1

// MintNTSCookie encrypts keys into an opaque cookie under the
// server master key (32/48/64 bytes for AES-SIV).
func MintNTSCookie(masterKey []byte, keys NTSCookieKeys) ([]byte, error) {
	if len(keys.C2SKey) == 0 || len(keys.S2CKey) == 0 {
		return nil, malformed("NTS cookie with empty AEAD key")
	}
	var pt []byte
	pt = append(pt, ntsCookieVersion)
	pt = binary.BigEndian.AppendUint16(pt, keys.AEAD)
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(keys.C2SKey)))
	pt = append(pt, keys.C2SKey...)
	pt = binary.BigEndian.AppendUint16(pt, uint16(len(keys.S2CKey)))
	pt = append(pt, keys.S2CKey...)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct, err := AESSIVEncrypt(masterKey, [][]byte{nonce, []byte("sutra-nts-cookie-v1")}, pt)
	if err != nil {
		return nil, err
	}
	return append(nonce, ct...), nil
}

// ParseNTSCookie decrypts a cookie minted by MintNTSCookie.
func ParseNTSCookie(masterKey, cookie []byte) (NTSCookieKeys, error) {
	if len(cookie) < 16+16 {
		return NTSCookieKeys{}, malformed("NTS cookie %d bytes, too short", len(cookie))
	}
	nonce, ct := cookie[:16], cookie[16:]
	pt, err := AESSIVDecrypt(masterKey, [][]byte{nonce, []byte("sutra-nts-cookie-v1")}, ct)
	if err != nil {
		return NTSCookieKeys{}, err
	}
	if len(pt) < 5 || pt[0] != ntsCookieVersion {
		return NTSCookieKeys{}, malformed("NTS cookie plaintext malformed")
	}
	keys := NTSCookieKeys{AEAD: binary.BigEndian.Uint16(pt[1:])}
	rest := pt[3:]
	readKey := func() ([]byte, error) {
		if len(rest) < 2 {
			return nil, malformed("NTS cookie plaintext truncated")
		}
		n := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		if n == 0 || len(rest) < n {
			return nil, malformed("NTS cookie key length %d", n)
		}
		k := append([]byte(nil), rest[:n]...)
		rest = rest[n:]
		return k, nil
	}
	if keys.C2SKey, err = readKey(); err != nil {
		return NTSCookieKeys{}, err
	}
	if keys.S2CKey, err = readKey(); err != nil {
		return NTSCookieKeys{}, err
	}
	if len(rest) != 0 {
		return NTSCookieKeys{}, malformed("NTS cookie plaintext has %d trailing bytes", len(rest))
	}
	return keys, nil
}

// --- extension fields / authenticator ---

func encodeExtension(e Extension) []byte {
	total := (4 + len(e.Value) + 3) &^ 3
	out := make([]byte, total)
	binary.BigEndian.PutUint16(out[0:], e.Type)
	binary.BigEndian.PutUint16(out[2:], uint16(total))
	copy(out[4:], e.Value)
	return out
}

type rawExtension struct {
	Extension
	offset int // byte offset in the raw packet
}

func parseRawExtensions(raw []byte) (*Packet, []rawExtension, error) {
	if len(raw) < PacketSize {
		return nil, nil, malformed("packet length %d < %d", len(raw), PacketSize)
	}
	pkt, err := Decode(raw[:PacketSize])
	if err != nil {
		return nil, nil, err
	}
	var exts []rawExtension
	rest := raw[PacketSize:]
	off := PacketSize
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, nil, malformed("truncated extension header (%d bytes)", len(rest))
		}
		typ := binary.BigEndian.Uint16(rest)
		length := int(binary.BigEndian.Uint16(rest[2:]))
		if length < 4 || length%4 != 0 || length > len(rest) {
			return nil, nil, malformed("extension %#04x length %d invalid", typ, length)
		}
		exts = append(exts, rawExtension{
			Extension: Extension{Type: typ, Value: append([]byte(nil), rest[4:length]...)},
			offset:    off,
		})
		rest = rest[length:]
		off += length
	}
	return pkt, exts, nil
}

func findRaw(exts []rawExtension, typ uint16) *rawExtension {
	for i := range exts {
		if exts[i].Type == typ {
			return &exts[i]
		}
	}
	return nil
}

// buildAuthenticated encodes pkt + extsBefore + Authenticator,
// where the authenticator encrypts plaintext under key with the
// preceding bytes as associated data.
func buildAuthenticated(pkt *Packet, extsBefore []Extension, key, plaintext []byte) ([]byte, error) {
	ad, err := EncodeWithExtensions(pkt, extsBefore)
	if err != nil {
		return nil, err
	}
	ct, err := AESSIVEncrypt(key, [][]byte{ad}, plaintext)
	if err != nil {
		return nil, err
	}
	value := make([]byte, 4, 4+len(ct))
	binary.BigEndian.PutUint16(value[0:], 0) // nonce length (SIV: none)
	binary.BigEndian.PutUint16(value[2:], uint16(len(ct)))
	value = append(value, ct...)
	return append(ad, encodeExtension(Extension{Type: ExtNTSAuthenticator, Value: value})...), nil
}

// verifyAuthenticated checks the Authenticator extension and
// returns the decrypted plaintext.
func verifyAuthenticated(raw []byte, exts []rawExtension, key []byte) ([]byte, error) {
	auth := findRaw(exts, ExtNTSAuthenticator)
	if auth == nil {
		return nil, malformed("no NTS Authenticator extension")
	}
	// The authenticator must be the last extension.
	if auth.offset+4+len(auth.Value) != len(raw) {
		return nil, malformed("NTS Authenticator is not the last extension field")
	}
	if len(auth.Value) < 4 {
		return nil, malformed("NTS Authenticator value %d bytes", len(auth.Value))
	}
	nonceLen := int(binary.BigEndian.Uint16(auth.Value[0:]))
	ctLen := int(binary.BigEndian.Uint16(auth.Value[2:]))
	if 4+nonceLen+ctLen > len(auth.Value) {
		return nil, malformed("NTS Authenticator nonce/ciphertext lengths %d/%d exceed value %d",
			nonceLen, ctLen, len(auth.Value))
	}
	if nonceLen != 0 {
		return nil, malformed("NTS Authenticator nonce %d bytes: AES-SIV takes no nonce (other AEAD unsupported)", nonceLen)
	}
	ct := auth.Value[4+nonceLen : 4+nonceLen+ctLen]
	return AESSIVDecrypt(key, [][]byte{raw[:auth.offset]}, ct)
}

// BuildNTSRequest builds an authenticated client request: Unique
// Identifier, Cookie, `placeholders` Cookie Placeholders, and the
// Authenticator under c2sKey. A nil uniqueID generates 32 random
// bytes; the ID used is returned for matching the response.
func BuildNTSRequest(pkt *Packet, cookie, c2sKey []byte, placeholders int, uniqueID []byte) ([]byte, []byte, error) {
	if len(cookie) == 0 {
		return nil, nil, malformed("NTS request without cookie")
	}
	if placeholders < 0 || placeholders > 64 {
		return nil, nil, malformed("NTS placeholders %d", placeholders)
	}
	if uniqueID == nil {
		uniqueID = make([]byte, 32)
		if _, err := rand.Read(uniqueID); err != nil {
			return nil, nil, err
		}
	}
	if len(uniqueID) < 16 {
		return nil, nil, malformed("NTS unique identifier %d bytes, want at least 16", len(uniqueID))
	}
	exts := []Extension{
		{Type: ExtNTSUniqueID, Value: uniqueID},
		{Type: ExtNTSCookie, Value: cookie},
	}
	for i := 0; i < placeholders; i++ {
		exts = append(exts, Extension{
			Type:  ExtNTSCookiePlaceholder,
			Value: make([]byte, len(cookie)),
		})
	}
	raw, err := buildAuthenticated(pkt, exts, c2sKey, nil)
	return raw, uniqueID, err
}

// NTSRequest is a verified authenticated client request.
type NTSRequest struct {
	Packet       *Packet
	UniqueID     []byte
	Keys         NTSCookieKeys
	Placeholders int
}

// VerifyNTSRequest verifies an authenticated request against the
// server master key: it decrypts the cookie to recover the AEAD
// keys, then checks the Authenticator under the C2S key. The
// cookie value may carry zero padding (extension fields are padded
// to a multiple of 4); candidate lengths are tried and the SIV
// tag inside the cookie decides which is real.
func VerifyNTSRequest(raw, masterKey []byte) (*NTSRequest, error) {
	pkt, exts, err := parseRawExtensions(raw)
	if err != nil {
		return nil, err
	}
	unique := findRaw(exts, ExtNTSUniqueID)
	if unique == nil || len(unique.Value) < 16 {
		return nil, malformed("NTS request without a valid Unique Identifier extension")
	}
	cookieExt := findRaw(exts, ExtNTSCookie)
	if cookieExt == nil {
		return nil, malformed("NTS request without a Cookie extension")
	}
	// The cookie may carry up to 3 zero padding bytes; try each
	// candidate length — the SIV tag inside the cookie decides.
	var keys NTSCookieKeys
	found := false
	for n := len(cookieExt.Value); n > len(cookieExt.Value)-4 && n > 0; n-- {
		if k, err := ParseNTSCookie(masterKey, cookieExt.Value[:n]); err == nil {
			keys, found = k, true
			break
		}
	}
	if !found {
		return nil, malformed("NTS cookie does not verify under the master key")
	}
	if keys.AEAD != NTSAEADAESSIVCMAC256 {
		return nil, malformed("NTS cookie AEAD %d unsupported (want AES-SIV-CMAC-256)", keys.AEAD)
	}
	plaintext, err := verifyAuthenticated(raw, exts, keys.C2SKey)
	if err != nil {
		return nil, err
	}
	if len(plaintext) != 0 {
		return nil, malformed("NTS request authenticator plaintext %d bytes, want empty", len(plaintext))
	}
	placeholders := 0
	for _, e := range exts {
		if e.Type == ExtNTSCookiePlaceholder {
			placeholders++
		}
	}
	return &NTSRequest{
		Packet: pkt, UniqueID: append([]byte(nil), unique.Value...),
		Keys: keys, Placeholders: placeholders,
	}, nil
}

// BuildNTSResponse builds an authenticated server response echoing
// uniqueID, with newCookies carried inside the Authenticator's
// encrypted plaintext under s2cKey.
func BuildNTSResponse(pkt *Packet, uniqueID, s2cKey []byte, newCookies [][]byte) ([]byte, error) {
	var plaintext []byte
	for _, cookie := range newCookies {
		if len(cookie) == 0 {
			return nil, malformed("empty NTS cookie in response")
		}
		plaintext = append(plaintext, encodeExtension(Extension{Type: ExtNTSCookie, Value: cookie})...)
	}
	return buildAuthenticated(pkt,
		[]Extension{{Type: ExtNTSUniqueID, Value: uniqueID}}, s2cKey, plaintext)
}

// VerifyNTSResponse verifies an authenticated response under
// s2cKey, checks the Unique Identifier echo (when expectedUniqueID
// is non-nil; the echoed value may carry extension padding, so a
// prefix match with zero padding is accepted), and returns the
// packet plus the fresh cookies from the encrypted plaintext.
func VerifyNTSResponse(raw, s2cKey, expectedUniqueID []byte) (*Packet, [][]byte, error) {
	pkt, exts, err := parseRawExtensions(raw)
	if err != nil {
		return nil, nil, err
	}
	unique := findRaw(exts, ExtNTSUniqueID)
	if unique == nil {
		return nil, nil, malformed("NTS response without Unique Identifier extension")
	}
	if expectedUniqueID != nil {
		got := unique.Value
		if len(got) < len(expectedUniqueID) ||
			!bytes.Equal(got[:len(expectedUniqueID)], expectedUniqueID) ||
			len(bytes.TrimRight(got[len(expectedUniqueID):], "\x00")) != 0 {
			return nil, nil, malformed("NTS response Unique Identifier does not echo the request")
		}
	}
	plaintext, err := verifyAuthenticated(raw, exts, s2cKey)
	if err != nil {
		return nil, nil, err
	}
	var cookies [][]byte
	rest := plaintext
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, nil, malformed("NTS response encrypted plaintext truncated")
		}
		typ := binary.BigEndian.Uint16(rest)
		length := int(binary.BigEndian.Uint16(rest[2:]))
		if length < 4 || length%4 != 0 || length > len(rest) {
			return nil, nil, malformed("NTS response encrypted extension %#04x length %d", typ, length)
		}
		if typ == ExtNTSCookie {
			cookies = append(cookies, append([]byte(nil), rest[4:length]...)) // may carry field padding; VerifyNTSRequest copes
		}
		rest = rest[length:]
	}
	return pkt, cookies, nil
}

// --- NTS-KE over TLS ---

// NTSKEResult is the outcome of a client NTS-KE exchange.
type NTSKEResult struct {
	Cookies [][]byte
	AEAD    uint16
	Server  string // NTP server redirection, "" = same host
	Port    uint16 // 0 = default 123
	C2SKey  []byte
	S2CKey  []byte
}

// NTSKEClientOptions configures DialNTSKE.
type NTSKEClientOptions struct {
	// AEADs in preference order; empty defaults to AES-SIV-CMAC-256.
	AEADs []uint16
	// Timeout bounds the whole exchange (default 10s).
	Timeout time.Duration
}

func ntsTLSConfig(base *tls.Config) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.NextProtos = []string{NTSKEALPN}
	if cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	return cfg
}

// readNTSKEMessage reads records until End of Message.
func readNTSKEMessage(r io.Reader) ([]NTSKERecord, error) {
	var records []NTSKERecord
	total := 0
	for {
		var head [4]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			return nil, err
		}
		length := int(binary.BigEndian.Uint16(head[2:]))
		total += 4 + length
		if total > 1<<20 {
			return nil, malformed("NTS-KE message exceeds 1MiB")
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		typ := binary.BigEndian.Uint16(head[:]) & 0x7fff
		records = append(records, NTSKERecord{
			Critical: head[0]&0x80 != 0, Type: typ, Body: body,
		})
		if typ == NTSKEEndOfMessage {
			return records, ValidateNTSKEMessage(records)
		}
		if len(records) > 1024 {
			return nil, malformed("NTS-KE message has too many records")
		}
	}
}

func writeNTSKERecords(w io.Writer, records []NTSKERecord) error {
	b, err := EncodeNTSKERecords(records)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// DialNTSKE runs NTS-KE against addr (host:port, typically 4460):
// TLS 1.3 with ALPN ntske/1, negotiates NTPv4 + an AEAD algorithm,
// collects cookies, and exports the AEAD keys. tlsConfig supplies
// roots/ServerName/etc; ALPN and the TLS 1.3 floor are forced.
func DialNTSKE(addr string, tlsConfig *tls.Config, opts *NTSKEClientOptions) (*NTSKEResult, error) {
	var o NTSKEClientOptions
	if opts != nil {
		o = *opts
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, ntsTLSConfig(tlsConfig))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return ntsKEClientExchange(conn, o.AEADs)
}

func ntsKEClientExchange(conn *tls.Conn, aeads []uint16) (*NTSKEResult, error) {
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != NTSKEALPN {
		return nil, malformed("NTS-KE ALPN %q, want %q", state.NegotiatedProtocol, NTSKEALPN)
	}
	if state.Version < tls.VersionTLS13 {
		return nil, malformed("NTS-KE TLS version %#04x, want 1.3", state.Version)
	}
	if len(aeads) == 0 {
		aeads = []uint16{NTSAEADAESSIVCMAC256}
	}
	if err := writeNTSKERecords(conn, NTSKEClientRequest(aeads)); err != nil {
		return nil, err
	}
	records, err := readNTSKEMessage(conn)
	if err != nil {
		return nil, err
	}
	if bad := UnrecognizedCritical(records, KnownNTSKETypes()); bad != nil {
		return nil, malformed("NTS-KE response has unrecognized critical record type %d", bad.Type)
	}
	result := &NTSKEResult{}
	for _, r := range records {
		switch r.Type {
		case NTSKEError:
			code, _ := r.Code()
			return nil, malformed("NTS-KE server error code %d", code)
		case NTSKENextProtocol:
			ids, err := r.NextProtocolIDs()
			if err != nil {
				return nil, err
			}
			found := false
			for _, id := range ids {
				if id == NTSProtocolNTPv4 {
					found = true
				}
			}
			if !found {
				return nil, malformed("NTS-KE server did not negotiate NTPv4 (offered %v)", ids)
			}
		case NTSKEAEADAlgorithm:
			ids, err := r.AEADAlgorithmIDs()
			if err != nil {
				return nil, err
			}
			if len(ids) != 1 {
				return nil, malformed("NTS-KE server chose %d AEAD algorithms, want 1", len(ids))
			}
			result.AEAD = ids[0]
		case NTSKENewCookie:
			result.Cookies = append(result.Cookies, append([]byte(nil), r.Body...))
		case NTSKEServer:
			name, err := r.ServerName()
			if err != nil {
				return nil, err
			}
			result.Server = name
		case NTSKEPort:
			port, err := r.Port()
			if err != nil {
				return nil, err
			}
			result.Port = port
		}
	}
	offered := false
	for _, id := range aeads {
		if id == result.AEAD {
			offered = true
		}
	}
	if !offered {
		return nil, malformed("NTS-KE server chose AEAD %d, not offered %v", result.AEAD, aeads)
	}
	if len(result.Cookies) == 0 {
		return nil, malformed("NTS-KE server sent no cookies")
	}
	c2s, s2c, err := DeriveNTSKeys(state, result.AEAD)
	if err != nil {
		return nil, err
	}
	result.C2SKey, result.S2CKey = c2s, s2c
	return result, nil
}

// NTSKEServerOptions configures the NTS-KE server.
type NTSKEServerOptions struct {
	// TLSConfig must carry a certificate; ALPN/TLS floor forced.
	TLSConfig *tls.Config
	// MasterKey mints cookies (32/48/64 bytes). Nil generates a
	// random one, exposed as NTSKEServerHandle.MasterKey so the NTP
	// server can share it.
	MasterKey []byte
	// Cookies per response (default 8).
	Cookies int
	// AEADs the server supports, in server preference order among
	// those the client offered (default AES-SIV-CMAC-256 only).
	AEADs []uint16
	// NTPServer/NTPPort redirect clients to another NTP endpoint.
	NTPServer string
	NTPPort   uint16
	// Timeout bounds one exchange (default 10s).
	Timeout time.Duration
}

// NTSKEServerHandle is a running NTS-KE TLS server.
type NTSKEServerHandle struct {
	Listener  net.Listener
	MasterKey []byte
	opts      NTSKEServerOptions
}

// ServeNTSKE starts an NTS-KE server on addr.
func ServeNTSKE(addr string, opts NTSKEServerOptions) (*NTSKEServerHandle, error) {
	if opts.TLSConfig == nil {
		return nil, malformed("NTS-KE server needs a TLS config with a certificate")
	}
	if opts.MasterKey == nil {
		opts.MasterKey = make([]byte, 32)
		if _, err := rand.Read(opts.MasterKey); err != nil {
			return nil, err
		}
	}
	if _, _, err := sivKeys(opts.MasterKey); err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp", addr, ntsTLSConfig(opts.TLSConfig))
	if err != nil {
		return nil, err
	}
	srv := &NTSKEServerHandle{Listener: ln, MasterKey: opts.MasterKey, opts: opts}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = srv.handleConn(conn)
			}()
		}
	}()
	return srv, nil
}

// Close stops the server.
func (s *NTSKEServerHandle) Close() error { return s.Listener.Close() }

// Addr is the listen address.
func (s *NTSKEServerHandle) Addr() net.Addr { return s.Listener.Addr() }

func (s *NTSKEServerHandle) handleConn(conn net.Conn) error {
	timeout := s.opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return malformed("NTS-KE connection is not TLS")
	}
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	state := tlsConn.ConnectionState()
	fail := func(code uint16) error {
		_ = writeNTSKERecords(tlsConn, []NTSKERecord{
			NTSKEErrorRecord(code), NTSKEEndOfMessageRecord(),
		})
		return malformed("NTS-KE request rejected with error code %d", code)
	}
	if state.NegotiatedProtocol != NTSKEALPN || state.Version < tls.VersionTLS13 {
		return fail(NTSKEErrorBadRequest)
	}
	records, err := readNTSKEMessage(tlsConn)
	if err != nil {
		return fail(NTSKEErrorBadRequest)
	}
	if bad := UnrecognizedCritical(records, KnownNTSKETypes()); bad != nil {
		return fail(NTSKEErrorUnrecognizedCritical)
	}
	var offeredAEADs []uint16
	ntpv4 := false
	for _, r := range records {
		switch r.Type {
		case NTSKENextProtocol:
			ids, err := r.NextProtocolIDs()
			if err != nil {
				return fail(NTSKEErrorBadRequest)
			}
			for _, id := range ids {
				if id == NTSProtocolNTPv4 {
					ntpv4 = true
				}
			}
		case NTSKEAEADAlgorithm:
			ids, err := r.AEADAlgorithmIDs()
			if err != nil {
				return fail(NTSKEErrorBadRequest)
			}
			offeredAEADs = ids
		}
	}
	if !ntpv4 || len(offeredAEADs) == 0 {
		return fail(NTSKEErrorBadRequest)
	}
	supported := s.opts.AEADs
	if len(supported) == 0 {
		supported = []uint16{NTSAEADAESSIVCMAC256}
	}
	chosen := uint16(0)
	found := false
	for _, want := range supported {
		for _, offered := range offeredAEADs {
			if want == offered {
				chosen, found = want, true
			}
		}
		if found {
			break
		}
	}
	if !found {
		return fail(NTSKEErrorBadRequest)
	}
	c2s, s2c, err := DeriveNTSKeys(state, chosen)
	if err != nil {
		return fail(NTSKEErrorInternalServerError)
	}
	nCookies := s.opts.Cookies
	if nCookies <= 0 {
		nCookies = 8
	}
	cookies := make([][]byte, 0, nCookies)
	for i := 0; i < nCookies; i++ {
		cookie, err := MintNTSCookie(s.MasterKey, NTSCookieKeys{
			AEAD: chosen, C2SKey: c2s, S2CKey: s2c,
		})
		if err != nil {
			return fail(NTSKEErrorInternalServerError)
		}
		cookies = append(cookies, cookie)
	}
	response, err := NTSKEServerResponse(chosen, cookies, s.opts.NTPServer, s.opts.NTPPort)
	if err != nil {
		return fail(NTSKEErrorInternalServerError)
	}
	return writeNTSKERecords(tlsConn, response)
}
