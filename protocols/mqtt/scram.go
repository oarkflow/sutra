package mqtt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// Enhanced authentication: auth methods "SCRAM-SHA-256" and
// "SCRAM-SHA-256-PLUS" (RFC 5802 SCRAM with SHA-256) carried in
// MQTT 5 AUTH packets. Flow:
//
//	CONNECT  auth-method=SCRAM-SHA-256[-PLUS], auth-data=client-first
//	AUTH     0x18 Continue authentication, auth-data=server-first
//	AUTH     0x18, auth-data=client-final (proof)
//	CONNACK  success, auth-data=server-final (verifier)
//
// The PLUS variant requires channel binding (gs2 "p=<type>") over
// TLS: "tls-unique" (RFC 5929; unavailable under TLS 1.3, where
// crypto/tls exposes no Finished value — such attempts fail) and
// "tls-server-end-point" (hash of the server certificate). The
// plain variant accepts gs2 "n"/"y" only; a "p=" flag there, or a
// missing one under PLUS, fails authentication. Note "y" (client
// supports binding but believes the server does not) is accepted
// for interoperability, so downgrade protection comes from choosing
// PLUS, as in RFC 5802 mechanism naming.
//
// If CONNECT carries no auth-data, the server first sends an empty
// AUTH 0x18 prompt and the client-first arrives in the client's first
// AUTH packet. Credentials come from Options.SCRAMCredentials
// (username -> password; the salted password is derived per attempt).
// Unknown users get a deterministic fake salt so the exchange does not
// reveal whether the account exists; their proof simply fails.
//
// Re-authentication (MQTT 5 §4.12) is client-initiated: after
// CONNECT with a SCRAM method, the client sends AUTH 0x19 with a
// fresh client-first under the same method, the exchange repeats,
// and the server answers AUTH 0x00 with the server-final. Failure
// disconnects with 0x87 (Not authorized). The username must match
// the connected username.

const scramMethod = "SCRAM-SHA-256"
const scramMethodPlus = "SCRAM-SHA-256-PLUS"
const scramIterations = 4096
const reasonContinueAuth = 0x18
const reasonReauthenticate = 0x19

// pendingConnect is a parsed CONNECT waiting for enhanced auth to
// finish before the session is established.
type pendingConnect struct {
	clientID   string
	username   string
	clean      bool
	cp         *props
	w          *will
	authMethod string // enhanced-auth method, "" for plain CONNECT
}

type authState struct {
	pc              *pendingConnect // nil during re-authentication
	reauth          bool
	method          string
	stage           int // 0: await client-first, 1: await client-final
	username        string
	gs2Header       string
	cbType          string // channel-binding type, "" when none
	cbData          []byte // expected channel-binding data
	clientFirstBare string
	serverFirst     string
	combinedNonce   string
	saltedPassword  []byte
	knownUser       bool
}

// failAuth refuses an authentication exchange: CONNACK 0x86 before
// CONNECT completes, DISCONNECT 0x87 during re-authentication
// (MQTT 5 §4.12). Always returns false (close the connection).
func (c *conn) failAuth() bool {
	if c.reauth != nil {
		c.sendDisconnect(reasonNotAuthorized)
		return false
	}
	c.sendConnackError(reasonBadAuth, 4)
	return false
}

// channelBindingData returns this connection's binding data for a
// SCRAM channel-binding type, or false when unavailable (not TLS,
// tls-unique under TLS 1.3, unknown type).
func (c *conn) channelBindingData(cbType string) ([]byte, bool) {
	tc, ok := c.nc.(*tls.Conn)
	if !ok {
		return nil, false
	}
	switch cbType {
	case "tls-unique":
		unique := tc.ConnectionState().TLSUnique
		if len(unique) == 0 {
			return nil, false
		}
		return append([]byte(nil), unique...), true
	case "tls-server-end-point":
		c.broker.mu.Lock()
		cert := c.broker.tlsCerts[tc.NetConn()]
		c.broker.mu.Unlock()
		if cert == nil && c.broker.opts.TLSConfig != nil &&
			len(c.broker.opts.TLSConfig.Certificates) == 1 {
			cert = &c.broker.opts.TLSConfig.Certificates[0]
		}
		if cert == nil {
			return nil, false
		}
		leaf := cert.Leaf
		if leaf == nil && len(cert.Certificate) > 0 {
			var err error
			leaf, err = x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return nil, false
			}
		}
		if leaf == nil {
			return nil, false
		}
		return serverEndPointHash(leaf), true
	}
	return nil, false
}

// serverEndPointHash is the RFC 5929 tls-server-end-point binding:
// the hash of the server certificate, using the certificate
// signature's hash (MD5/SHA-1 upgraded to SHA-256).
func serverEndPointHash(cert *x509.Certificate) []byte {
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h := sha512.Sum384(cert.Raw)
		return h[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h := sha512.Sum512(cert.Raw)
		return h[:]
	default: // SHA-256 family, MD5/SHA-1 (upgraded), Ed25519, unknown
		h := sha256.Sum256(cert.Raw)
		return h[:]
	}
}

func hmacSHA256(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 (RFC 2898) for a 32-byte key.
func pbkdf2SHA256(password, salt []byte, iter int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		u = hmacSHA256(password, u)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func scramAttr(msg string, attr byte) string {
	for _, part := range strings.Split(msg, ",") {
		if len(part) >= 2 && part[0] == attr && part[1] == '=' {
			return part[2:]
		}
	}
	return ""
}

func scramUnescapeUser(s string) string {
	s = strings.ReplaceAll(s, "=2C", ",")
	return strings.ReplaceAll(s, "=3D", "=")
}

func scramEscapeUser(s string) string {
	s = strings.ReplaceAll(s, "=", "=3D")
	return strings.ReplaceAll(s, ",", "=2C")
}

// sendAuth sends an AUTH packet with the in-progress exchange's
// method and data.
func (c *conn) sendAuth(reason byte, data []byte) {
	method := scramMethod
	switch {
	case c.reauth != nil:
		method = c.reauth.method
	case c.auth != nil:
		method = c.auth.method
	case c.authMethodUsed != "":
		method = c.authMethodUsed
	}
	var pw propWriter
	pw.strProp(propAuthMethod, method)
	if data != nil {
		pw.binProp(propAuthData, data)
	}
	c.send(0xF0, append([]byte{reason}, pw.bytes()...))
}

// startSCRAM begins enhanced auth for a parsed CONNECT. Returns false
// when the connection must close (refusal already sent).
func (c *conn) startSCRAM(pc *pendingConnect, authData []byte) bool {
	c.auth = &authState{pc: pc, method: pc.authMethod}
	if len(authData) == 0 {
		c.sendAuth(reasonContinueAuth, nil) // prompt for client-first
		return true
	}
	return c.scramClientFirst(authData)
}

// parseAuthPacket validates an AUTH packet's properties.
func parseAuthPacket(body []byte) (*props, bool) {
	if len(body) < 1 {
		return nil, false
	}
	rd := &reader{b: body, pos: 1}
	p, err := parseProps(rd)
	if err != nil || rd.pos != len(body) ||
		p.checkAllowed(propAuthMethod, propAuthData, propReasonString, propUserProperty) != nil {
		return nil, false
	}
	return p, true
}

// handleAuthPacket processes one AUTH packet during the initial
// enhanced-auth exchange.
func (c *conn) handleAuthPacket(flags byte, body []byte) bool {
	if flags != 0 || c.auth == nil {
		c.sendDisconnect(reasonProtocolError)
		return false
	}
	p, ok := parseAuthPacket(body)
	if !ok || body[0] != reasonContinueAuth || p.authMethod != c.auth.method {
		return c.failAuth()
	}
	if c.auth.stage == 0 {
		return c.scramClientFirst(p.authData)
	}
	return c.scramClientFinal(p.authData)
}

// handleReauthPacket processes AUTH packets on a connected session:
// 0x19 starts re-authentication under the CONNECT auth method,
// 0x18 continues it.
func (c *conn) handleReauthPacket(flags byte, body []byte) bool {
	if flags != 0 || c.version != 5 {
		c.sendDisconnect(reasonProtocolError)
		return false
	}
	p, ok := parseAuthPacket(body)
	if !ok {
		c.sendDisconnect(reasonProtocolError)
		return false
	}
	if c.reauth != nil {
		if body[0] != reasonContinueAuth || p.authMethod != c.reauth.method {
			return c.failAuth()
		}
		if c.reauth.stage == 0 {
			return c.scramClientFirst(p.authData)
		}
		return c.scramClientFinal(p.authData)
	}
	// Starting re-authentication requires the same SCRAM method the
	// client connected with (MQTT 5 §4.12).
	if body[0] != reasonReauthenticate || c.authMethodUsed == "" ||
		p.authMethod != c.authMethodUsed ||
		len(c.broker.opts.SCRAMCredentials) == 0 {
		c.sendDisconnect(reasonProtocolError)
		return false
	}
	c.reauth = &authState{reauth: true, method: p.authMethod}
	if len(p.authData) == 0 {
		c.sendAuth(reasonContinueAuth, nil) // prompt for client-first
		return true
	}
	return c.scramClientFirst(p.authData)
}

func (c *conn) authState() *authState {
	if c.reauth != nil {
		return c.reauth
	}
	return c.auth
}

func (c *conn) scramClientFirst(data []byte) bool {
	a := c.authState()
	msg := string(data)
	// gs2 header: "n,," / "y,," (no channel binding), "p=<type>,,"
	// (channel binding, PLUS only), each optionally with an authzid
	// as the second field ("n,a=<id>,").
	parts := strings.SplitN(msg, ",", 3)
	if len(parts) < 3 {
		return c.failAuth()
	}
	switch {
	case parts[0] == "n" || parts[0] == "y":
		if a.method == scramMethodPlus {
			return c.failAuth() // PLUS requires channel binding
		}
	case strings.HasPrefix(parts[0], "p="):
		if a.method != scramMethodPlus {
			return c.failAuth() // binding only under the PLUS method
		}
		a.cbType = parts[0][2:]
		cbData, ok := c.channelBindingData(a.cbType)
		if !ok {
			return c.failAuth()
		}
		a.cbData = cbData
	default:
		return c.failAuth()
	}
	a.gs2Header = parts[0] + "," + parts[1] + ","
	a.clientFirstBare = parts[2]
	if strings.HasPrefix(a.clientFirstBare, "m=") {
		return c.failAuth() // mandatory extension
	}
	username := scramUnescapeUser(scramAttr(a.clientFirstBare, 'n'))
	clientNonce := scramAttr(a.clientFirstBare, 'r')
	if username == "" || clientNonce == "" {
		return c.failAuth()
	}
	if a.pc != nil && a.pc.username != "" && a.pc.username != username {
		return c.failAuth()
	}
	if a.reauth && c.username != "" && c.username != username {
		return c.failAuth()
	}
	a.username = username

	password, known := c.broker.opts.SCRAMCredentials[username]
	a.knownUser = known
	var salt []byte
	if known {
		salt = make([]byte, 16)
		rand.Read(salt)
		a.saltedPassword = pbkdf2SHA256([]byte(password), salt, scramIterations)
	} else {
		// Fake but stable salt/verifier for unknown users.
		h := sha256.Sum256([]byte("sutra-scram-fake-salt\x00" + username))
		salt = h[:16]
		h2 := sha256.Sum256([]byte("sutra-scram-fake-key\x00" + username))
		a.saltedPassword = h2[:]
	}
	var nonceBytes [18]byte
	rand.Read(nonceBytes[:])
	a.combinedNonce = clientNonce + base64.StdEncoding.EncodeToString(nonceBytes[:])
	a.serverFirst = fmt.Sprintf("r=%s,s=%s,i=%d", a.combinedNonce,
		base64.StdEncoding.EncodeToString(salt), scramIterations)
	a.stage = 1
	c.sendAuth(reasonContinueAuth, []byte(a.serverFirst))
	return true
}

func (c *conn) scramClientFinal(data []byte) bool {
	a := c.authState()
	msg := string(data)
	proofB64 := scramAttr(msg, 'p')
	channelBinding := scramAttr(msg, 'c')
	// c= is base64(gs2-header || channel-binding-data); the data is
	// empty without binding, the TLS binding value under PLUS.
	wantCB := base64.StdEncoding.EncodeToString(
		append([]byte(a.gs2Header), a.cbData...))
	if proofB64 == "" || scramAttr(msg, 'r') != a.combinedNonce ||
		channelBinding != wantCB {
		return c.failAuth()
	}
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || len(proof) != sha256.Size {
		return c.failAuth()
	}
	withoutProof := strings.TrimSuffix(msg, ",p="+proofB64)
	authMessage := a.clientFirstBare + "," + a.serverFirst + "," + withoutProof
	storedKey := sha256.Sum256(hmacSHA256(a.saltedPassword, []byte("Client Key")))
	signature := hmacSHA256(storedKey[:], []byte(authMessage))
	recovered := make([]byte, sha256.Size)
	for i := range recovered {
		recovered[i] = proof[i] ^ signature[i]
	}
	recoveredHash := sha256.Sum256(recovered)
	if !a.knownUser || subtle.ConstantTimeCompare(recoveredHash[:], storedKey[:]) != 1 {
		return c.failAuth()
	}
	serverSignature := hmacSHA256(hmacSHA256(a.saltedPassword, []byte("Server Key")),
		[]byte(authMessage))
	serverFinal := []byte("v=" + base64.StdEncoding.EncodeToString(serverSignature))
	if a.reauth {
		c.reauth = nil
		c.username = a.username
		c.sendAuth(reasonSuccess, serverFinal) // AUTH 0x00
		return true
	}
	c.authFinal = serverFinal
	pc := a.pc
	c.auth = nil
	pc.username = a.username
	return c.finishConnect(pc)
}

// ---- client side (used by DialWithOptions) ----

type scramClient struct {
	username, password string
	clientNonce        string
	gs2Header          string
	cbData             []byte
	clientFirstBare    string
	serverFirst        string
	saltedPassword     []byte
}

// newSCRAMClient builds a client-first message. cbType/cbData carry
// channel binding under SCRAM-SHA-256-PLUS (gs2 "p=<type>,,");
// empty cbType means no binding (gs2 "n,,").
func newSCRAMClient(username, password, cbType string, cbData []byte) (*scramClient, []byte) {
	var nonceBytes [18]byte
	rand.Read(nonceBytes[:])
	gs2 := "n,,"
	if cbType != "" {
		gs2 = "p=" + cbType + ",,"
	}
	sc := &scramClient{
		username: username, password: password,
		clientNonce: base64.StdEncoding.EncodeToString(nonceBytes[:]),
		gs2Header:   gs2, cbData: cbData,
	}
	sc.clientFirstBare = "n=" + scramEscapeUser(username) + ",r=" + sc.clientNonce
	return sc, []byte(gs2 + sc.clientFirstBare)
}

// clientChannelBindingData computes binding data from the client
// side of a TLS connection.
func clientChannelBindingData(nc interface{ ConnectionState() tls.ConnectionState }, cbType string) ([]byte, error) {
	state := nc.ConnectionState()
	switch cbType {
	case "tls-unique":
		if len(state.TLSUnique) == 0 {
			return nil, fmt.Errorf("mqtt: tls-unique channel binding unavailable (TLS 1.3?)")
		}
		return append([]byte(nil), state.TLSUnique...), nil
	case "tls-server-end-point":
		if len(state.PeerCertificates) == 0 {
			return nil, fmt.Errorf("mqtt: no server certificate for tls-server-end-point binding")
		}
		return serverEndPointHash(state.PeerCertificates[0]), nil
	}
	return nil, fmt.Errorf("mqtt: unknown SCRAM channel binding %q", cbType)
}

// clientFinal answers a server-first message; the returned verifier
// checks the server-final in CONNACK.
func (sc *scramClient) clientFinal(serverFirst []byte) (final []byte, verify func([]byte) bool, err error) {
	sc.serverFirst = string(serverFirst)
	combined := scramAttr(sc.serverFirst, 'r')
	salt, err := base64.StdEncoding.DecodeString(scramAttr(sc.serverFirst, 's'))
	if err != nil || !strings.HasPrefix(combined, sc.clientNonce) {
		return nil, nil, fmt.Errorf("mqtt: bad SCRAM server-first")
	}
	iter, err := strconv.Atoi(scramAttr(sc.serverFirst, 'i'))
	if err != nil || iter <= 0 {
		return nil, nil, fmt.Errorf("mqtt: bad SCRAM iteration count")
	}
	sc.saltedPassword = pbkdf2SHA256([]byte(sc.password), salt, iter)
	withoutProof := "c=" + base64.StdEncoding.EncodeToString(
		append([]byte(sc.gs2Header), sc.cbData...)) + ",r=" + combined
	authMessage := sc.clientFirstBare + "," + sc.serverFirst + "," + withoutProof
	clientKey := hmacSHA256(sc.saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	signature := hmacSHA256(storedKey[:], []byte(authMessage))
	proof := make([]byte, sha256.Size)
	for i := range proof {
		proof[i] = clientKey[i] ^ signature[i]
	}
	final = []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof))
	verify = func(serverFinal []byte) bool {
		want := hmacSHA256(hmacSHA256(sc.saltedPassword, []byte("Server Key")),
			[]byte(authMessage))
		got, err := base64.StdEncoding.DecodeString(scramAttr(string(serverFinal), 'v'))
		return err == nil && subtle.ConstantTimeCompare(got, want) == 1
	}
	return final, verify, nil
}
