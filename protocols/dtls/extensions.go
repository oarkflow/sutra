package dtls

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// This file holds the TLS extension codecs negotiated in the hello
// flights (SNI, supported_groups, signature_algorithms, ALPN,
// heartbeat, use_srtp) plus the post-handshake heartbeat and
// keying-material-export APIs.

// HeartbeatMode is the RFC 6520 heartbeat mode an endpoint
// advertises: whether the peer may send HeartbeatRequest messages
// to it. The mode governs the direction towards the advertiser;
// sending is allowed only when the peer advertised
// HeartbeatPeerAllowedToSend and the extension was negotiated.
type HeartbeatMode uint8

const (
	// HeartbeatDisabled does not offer/negotiate heartbeat.
	HeartbeatDisabled HeartbeatMode = iota
	// HeartbeatPeerAllowedToSend (wire value 1): the peer may send
	// heartbeat requests to us, and we answer them.
	HeartbeatPeerAllowedToSend
	// HeartbeatPeerNotAllowedToSend (wire value 2): the peer must
	// not send heartbeat requests to us. We may still send to the
	// peer if it advertised HeartbeatPeerAllowedToSend.
	HeartbeatPeerNotAllowedToSend
)

// DTLS-SRTP protection profiles (RFC 5764 / RFC 7714).
const (
	SRTPProfileAES128CMHMACSHA180 uint16 = 0x0001
	SRTPProfileAES128CMHMACSHA132 uint16 = 0x0002
	SRTPProfileAEADAES128GCM      uint16 = 0x0007
	SRTPProfileAEADAES256GCM      uint16 = 0x0008
)

// --- extension value codecs ---

func buildSNI(name string) []byte {
	// ServerNameList: vec16 of {name_type(0), vec16 host_name}.
	entry := make([]byte, 1+2+len(name))
	entry[0] = 0
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(name)))
	copy(entry[3:], name)
	out := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(entry)))
	copy(out[2:], entry)
	return out
}

func parseSNI(b []byte) (string, error) {
	r := &reader{b: b}
	list := r.vec16()
	if r.err != nil {
		return "", fmt.Errorf("dtls: malformed SNI: %w", r.err)
	}
	lr := &reader{b: list}
	for lr.remaining() > 0 {
		nameType := lr.u8()
		name := lr.vec16()
		if lr.err != nil {
			return "", fmt.Errorf("dtls: malformed SNI entry: %w", lr.err)
		}
		if nameType == 0 {
			return string(name), nil
		}
	}
	return "", nil
}

// Supported groups we can do ECDHE with, in our preference order.
var supportedGroups = []uint16{groupX25519, groupP256, groupP384, groupFFDHE2048}

const (
	groupP256      uint16 = 23
	groupP384      uint16 = 24
	groupX25519    uint16 = 29
	groupFFDHE2048 uint16 = 256 // RFC 7919
)

// buildConnectionID encodes the connection_id extension value:
// ConnectionId { opaque cid<0..255> }.
func buildConnectionID(cid []byte) []byte {
	out := make([]byte, 1+len(cid))
	out[0] = byte(len(cid))
	copy(out[1:], cid)
	return out
}

func parseConnectionID(b []byte) ([]byte, error) {
	r := &reader{b: b}
	cid := r.vec8()
	if r.err != nil || r.remaining() != 0 {
		return nil, errors.New("dtls: malformed connection_id extension")
	}
	return cid, nil
}

func buildSupportedGroups() []byte {
	out := make([]byte, 2+2*len(supportedGroups))
	binary.BigEndian.PutUint16(out[0:2], uint16(2*len(supportedGroups)))
	for i, g := range supportedGroups {
		binary.BigEndian.PutUint16(out[2+2*i:4+2*i], g)
	}
	return out
}

func parseUint16List(b []byte) ([]uint16, error) {
	r := &reader{b: b}
	raw := r.vec16()
	if r.err != nil {
		return nil, r.err
	}
	if len(raw)%2 != 0 {
		return nil, errors.New("dtls: odd uint16 list length")
	}
	out := make([]uint16, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		out = append(out, binary.BigEndian.Uint16(raw[i:i+2]))
	}
	return out, nil
}

func parseSupportedGroups(b []byte) ([]uint16, error) { return parseUint16List(b) }
func parseSignatureAlgorithms(b []byte) ([]uint16, error) {
	return parseUint16List(b)
}

// Signature schemes (hash<<8 | signature) we sign and verify with.
const (
	sigRSAPKCS1SHA256 uint16 = 0x0401
	sigECDSASHA256    uint16 = 0x0403
	sigRSAPKCS1SHA384 uint16 = 0x0501
	sigECDSASHA384    uint16 = 0x0503
	sigRSAPKCS1SHA512 uint16 = 0x0601
	sigECDSASHA512    uint16 = 0x0603
	sigRSAPSSSHA256   uint16 = 0x0804 // verified, not produced
	sigRSAPSSSHA384   uint16 = 0x0805
	sigRSAPSSSHA512   uint16 = 0x0806
	sigEd25519        uint16 = 0x0807 // verified in CertificateVerify only
)

var offeredSigAlgList = []uint16{
	sigECDSASHA256, sigRSAPKCS1SHA256,
	sigECDSASHA384, sigRSAPKCS1SHA384,
	sigECDSASHA512, sigRSAPKCS1SHA512,
	sigRSAPSSSHA256, sigRSAPSSSHA384, sigRSAPSSSHA512, sigEd25519,
}

func buildSignatureAlgorithms() []byte {
	out := make([]byte, 2+2*len(offeredSigAlgList))
	binary.BigEndian.PutUint16(out[0:2], uint16(2*len(offeredSigAlgList)))
	for i, a := range offeredSigAlgList {
		binary.BigEndian.PutUint16(out[2+2*i:4+2*i], a)
	}
	return out
}

func buildALPN(protos []string) []byte {
	var list []byte
	for _, p := range protos {
		if len(p) == 0 || len(p) > 255 {
			continue
		}
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	out := make([]byte, 2+len(list))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(list)))
	copy(out[2:], list)
	return out
}

func parseALPN(b []byte) ([]string, error) {
	r := &reader{b: b}
	list := r.vec16()
	if r.err != nil {
		return nil, fmt.Errorf("dtls: malformed ALPN: %w", r.err)
	}
	lr := &reader{b: list}
	var out []string
	for lr.remaining() > 0 {
		p := lr.vec8()
		if lr.err != nil {
			return nil, fmt.Errorf("dtls: malformed ALPN entry: %w", lr.err)
		}
		if len(p) == 0 {
			return nil, errors.New("dtls: empty ALPN protocol")
		}
		out = append(out, string(p))
	}
	if len(out) == 0 {
		return nil, errors.New("dtls: empty ALPN list")
	}
	return out, nil
}

func buildUseSRTP(profiles []uint16, mki []byte) []byte {
	out := make([]byte, 2+2*len(profiles)+1+len(mki))
	binary.BigEndian.PutUint16(out[0:2], uint16(2*len(profiles)))
	for i, p := range profiles {
		binary.BigEndian.PutUint16(out[2+2*i:4+2*i], p)
	}
	out[2+2*len(profiles)] = byte(len(mki))
	copy(out[3+2*len(profiles):], mki)
	return out
}

func parseUseSRTP(b []byte) (profiles []uint16, mki []byte, err error) {
	r := &reader{b: b}
	raw := r.vec16()
	mki = r.vec8()
	if r.err != nil {
		return nil, nil, fmt.Errorf("dtls: malformed use_srtp: %w", r.err)
	}
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, nil, errors.New("dtls: malformed use_srtp profile list")
	}
	for i := 0; i < len(raw); i += 2 {
		profiles = append(profiles, binary.BigEndian.Uint16(raw[i:i+2]))
	}
	return profiles, mki, nil
}

// negotiateExtensions is the server side: given the ClientHello
// extensions and cfg, decide ALPN / SRTP / heartbeat and return the
// ServerHello extension values to send. It records the outcome on c.
func (c *Conn) negotiateServerExtensions(ch *clientHello) ([][2]any, error) {
	var exts [][2]any
	// SNI: record only; certificate choice happens via GetCertificate.
	if raw, ok := ch.extensions[extServerName]; ok {
		name, err := parseSNI(raw)
		if err != nil {
			return nil, err
		}
		c.serverName = name
	}
	// ALPN: server preference; both sides configured but no overlap
	// is fatal (RFC 7301 §3.2).
	if raw, ok := ch.extensions[extALPN]; ok && len(c.cfg.NextProtos) > 0 {
		offered, err := parseALPN(raw)
		if err != nil {
			return nil, err
		}
		for _, want := range c.cfg.NextProtos {
			for _, got := range offered {
				if want == got {
					c.negotiatedProtocol = want
				}
			}
			if c.negotiatedProtocol != "" {
				break
			}
		}
		if c.negotiatedProtocol == "" {
			return nil, errNoApplicationProtocol
		}
		exts = append(exts, [2]any{extALPN, buildALPN([]string{c.negotiatedProtocol})})
	}
	// use_srtp: server preference among offered profiles.
	if raw, ok := ch.extensions[extUseSRTP]; ok && len(c.cfg.SRTPProtectionProfiles) > 0 {
		offered, _, err := parseUseSRTP(raw)
		if err != nil {
			return nil, err
		}
		for _, want := range c.cfg.SRTPProtectionProfiles {
			for _, got := range offered {
				if want == got {
					c.srtpProfile, c.srtpSelected = want, true
				}
			}
			if c.srtpSelected {
				break
			}
		}
		if c.srtpSelected {
			exts = append(exts, [2]any{extUseSRTP, buildUseSRTP([]uint16{c.srtpProfile}, nil)})
		}
		// No common profile: extension omitted, DTLS proceeds
		// without SRTP (RFC 5764 §4.1.1 permits this).
	}
	// Heartbeat: if the client offered, always answer so one-way
	// heartbeat is possible. Our advertised mode defaults to
	// peer_not_allowed when cfg disables receiving.
	if raw, ok := ch.extensions[extHeartbeat]; ok {
		if len(raw) != 1 || (HeartbeatMode(raw[0]) != HeartbeatPeerAllowedToSend &&
			HeartbeatMode(raw[0]) != HeartbeatPeerNotAllowedToSend) {
			return nil, errors.New("dtls: malformed heartbeat extension")
		}
		c.heartbeatPeerMode = HeartbeatMode(raw[0])
		c.heartbeatMode = c.cfg.Heartbeat
		if c.heartbeatMode == HeartbeatDisabled {
			c.heartbeatMode = HeartbeatPeerNotAllowedToSend
		}
		c.heartbeatOK = true
		exts = append(exts, [2]any{extHeartbeat, []byte{byte(c.heartbeatMode)}})
	}
	// Offers recorded here; whether they are accepted depends on the
	// selected suite and is decided in serverHandshake (EtM only
	// for CBC, OCSP only with a staple + certificate suite, CID
	// only when this endpoint enables it).
	_, c.etmOffered = ch.extensions[extEncryptThenMAC]
	if raw, ok := ch.extensions[extConnectionID]; ok {
		cid, err := parseConnectionID(raw)
		if err != nil {
			return nil, err
		}
		c.cidOffered, c.offeredPeerCID = true, cid
	}
	if raw, ok := ch.extensions[extStatusRequest]; ok {
		// CertificateStatusRequest: status_type(1=ocsp) + lists.
		if len(raw) >= 1 && raw[0] == 1 {
			c.ocspRequested = true
		}
	}
	return exts, nil
}

var errNoApplicationProtocol = errors.New("dtls: no overlapping ALPN protocol")

// applyClientExtensions validates/records the ServerHello extensions
// on the client. offeredTicket reports whether the server signalled
// it will send a NewSessionTicket.
func (c *Conn) applyClientExtensions(sh *serverHello) (offeredTicket bool, err error) {
	if raw, ok := sh.extensions[extALPN]; ok {
		protos, err := parseALPN(raw)
		if err != nil {
			return false, err
		}
		if len(protos) != 1 {
			return false, errors.New("dtls: server selected more than one ALPN protocol")
		}
		found := false
		for _, p := range c.cfg.NextProtos {
			if p == protos[0] {
				found = true
			}
		}
		if !found {
			return false, fmt.Errorf("dtls: server selected unoffered ALPN protocol %q", protos[0])
		}
		c.negotiatedProtocol = protos[0]
	}
	if raw, ok := sh.extensions[extUseSRTP]; ok {
		profiles, _, err := parseUseSRTP(raw)
		if err != nil {
			return false, err
		}
		if len(profiles) != 1 {
			return false, errors.New("dtls: server selected more than one SRTP profile")
		}
		found := false
		for _, p := range c.cfg.SRTPProtectionProfiles {
			if p == profiles[0] {
				found = true
			}
		}
		if !found {
			return false, fmt.Errorf("dtls: server selected unoffered SRTP profile %#04x", profiles[0])
		}
		c.srtpProfile, c.srtpSelected = profiles[0], true
	}
	if raw, ok := sh.extensions[extHeartbeat]; ok {
		if c.cfg.Heartbeat == HeartbeatDisabled {
			return false, errors.New("dtls: server negotiated heartbeat that was not offered")
		}
		if len(raw) != 1 || (HeartbeatMode(raw[0]) != HeartbeatPeerAllowedToSend &&
			HeartbeatMode(raw[0]) != HeartbeatPeerNotAllowedToSend) {
			return false, errors.New("dtls: malformed heartbeat extension")
		}
		c.heartbeatMode = c.cfg.Heartbeat
		c.heartbeatPeerMode = HeartbeatMode(raw[0])
		c.heartbeatOK = true
	}
	if _, ok := sh.extensions[extEncryptThenMAC]; ok {
		if params, known := paramsFor(c.suite); !known || params.kind != cipherCBC {
			return false, errors.New("dtls: server negotiated encrypt_then_mac for a non-CBC suite")
		}
		c.etm = true
	}
	if raw, ok := sh.extensions[extConnectionID]; ok {
		cid, err := parseConnectionID(raw)
		if err != nil {
			return false, err
		}
		if c.localCID == nil {
			return false, errors.New("dtls: server negotiated connection_id that was not offered")
		}
		c.peerCID = cid
		c.cidNegotiated = true
	} else {
		// Not negotiated: forget our offered CID so address-change
		// acceptance and record parsing do not expect it.
		c.localCID = nil
	}
	if _, ok := sh.extensions[extStatusRequest]; ok {
		c.ocspExpected = true
	}
	_, offeredTicket = sh.extensions[extSessionTicket]
	return offeredTicket, nil
}

// --- Heartbeat messages (RFC 6520 §3) ---

const (
	heartbeatRequest  byte = 1
	heartbeatResponse byte = 2
)

// HeartbeatNegotiated reports whether heartbeat was negotiated and
// whether we are allowed to send requests to the peer.
func (c *Conn) HeartbeatNegotiated() (negotiated, canSend bool) {
	return c.heartbeatOK, c.heartbeatOK && c.heartbeatPeerMode == HeartbeatPeerAllowedToSend
}

// SendHeartbeat sends a HeartbeatRequest with the given payload
// (at most 65535 bytes; padding is added per RFC 6520). The peer's
// response is consumed by Read / the handshake loop and recorded;
// retrieve payloads with HeartbeatResponses. It is an error if
// heartbeat was not negotiated or the peer advertised
// peer_not_allowed_to_send.
func (c *Conn) SendHeartbeat(payload []byte) error {
	if !c.heartbeatOK {
		return errors.New("dtls: heartbeat not negotiated")
	}
	if c.heartbeatPeerMode != HeartbeatPeerAllowedToSend {
		return errors.New("dtls: peer advertised peer_not_allowed_to_send for heartbeat")
	}
	if len(payload) > 16000 {
		// payload_length is uint16, but a single record is limited
		// to 2^14 bytes of plaintext; cap well under that.
		return errors.New("dtls: heartbeat payload too large (max 16000 bytes)")
	}
	if !c.keysReady {
		return errors.New("dtls: heartbeat before keys derived")
	}
	return c.sendFlight(flight{{typ: contentHeartbeat, epoch: c.writeEpoch,
		payload: buildHeartbeat(heartbeatRequest, payload)}})
}

func buildHeartbeat(kind byte, payload []byte) []byte {
	padding := 16
	if len(payload)+padding < 32 {
		padding = 32 - len(payload)
	}
	out := make([]byte, 3+len(payload)+padding)
	out[0] = kind
	binary.BigEndian.PutUint16(out[1:3], uint16(len(payload)))
	copy(out[3:], payload)
	// Padding content is arbitrary; randomise so responses cannot be
	// used as a fixed oracle.
	_, _ = rand.Read(out[3+len(payload):])
	return out
}

// handleHeartbeat processes one decrypted heartbeat record. Requests
// are answered when our advertised mode allows the peer to send;
// a request when not allowed (or not negotiated) is a fatal
// illegal_parameter per RFC 6520 §4, surfaced as an error.
func (c *Conn) handleHeartbeat(payload []byte) error {
	if len(payload) < 3 {
		return errors.New("dtls: short heartbeat message")
	}
	kind := payload[0]
	plen := int(binary.BigEndian.Uint16(payload[1:3]))
	if len(payload) < 3+plen {
		return errors.New("dtls: truncated heartbeat payload")
	}
	body := payload[3 : 3+plen]
	switch kind {
	case heartbeatRequest:
		if !c.heartbeatOK || c.heartbeatMode != HeartbeatPeerAllowedToSend {
			c.sendAlert(alertIllegalParameter)
			return errors.New("dtls: heartbeat request received but peer is not allowed to send")
		}
		return c.sendFlight(flight{{typ: contentHeartbeat, epoch: c.writeEpoch,
			payload: buildHeartbeat(heartbeatResponse, body)}})
	case heartbeatResponse:
		c.hbMu.Lock()
		c.hbResponses = append(c.hbResponses, append([]byte(nil), body...))
		c.hbMu.Unlock()
		return nil
	default:
		return fmt.Errorf("dtls: unknown heartbeat message type %d", kind)
	}
}

// HeartbeatResponses returns and clears the payloads of heartbeat
// responses received so far.
func (c *Conn) HeartbeatResponses() [][]byte {
	c.hbMu.Lock()
	defer c.hbMu.Unlock()
	out := c.hbResponses
	c.hbResponses = nil
	return out
}

// --- Keying material export (RFC 5705) ---

// ExportKeyingMaterial derives keying material from the master
// secret per RFC 5705: PRF(master, label, client_random ||
// server_random [|| uint16(len(context)) || context]). A nil context
// means "no context" and differs from an empty non-nil context.
// For DTLS-SRTP (RFC 5764 §4.2) use label "EXTRACTOR-dtls_srtp",
// nil context, and length 2*(keyLen+saltLen) for the negotiated
// profile; the output is client key, server key, client salt,
// server salt.
func (c *Conn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	if c.v13 != nil {
		return c.exportKeyingMaterial13(label, context, length)
	}
	if len(c.master) == 0 || len(c.clientRandom) == 0 || len(c.serverRandom) == 0 {
		return nil, errors.New("dtls: keying material export before handshake")
	}
	if label == "" {
		return nil, errors.New("dtls: empty exporter label")
	}
	if length <= 0 {
		return nil, errors.New("dtls: non-positive exporter length")
	}
	p, _ := paramsFor(c.suite)
	seed := append(append([]byte{}, c.clientRandom...), c.serverRandom...)
	if context != nil {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(context)))
		seed = append(seed, l[:]...)
		seed = append(seed, context...)
	}
	return prf(p.newHash, c.master, label, seed, length), nil
}

// SRTPKeyingMaterial is a convenience wrapper for DTLS-SRTP: it
// exports 2*(keyLen+saltLen) bytes for the negotiated profile and
// splits them into client/server keys and salts. It errors when
// use_srtp was not negotiated or the profile is unknown here.
func (c *Conn) SRTPKeyingMaterial() (clientKey, serverKey, clientSalt, serverSalt []byte, err error) {
	if !c.srtpSelected {
		return nil, nil, nil, nil, errors.New("dtls: use_srtp not negotiated")
	}
	var keyLen, saltLen int
	switch c.srtpProfile {
	case SRTPProfileAES128CMHMACSHA180, SRTPProfileAES128CMHMACSHA132:
		keyLen, saltLen = 16, 14
	case SRTPProfileAEADAES128GCM:
		keyLen, saltLen = 16, 12
	case SRTPProfileAEADAES256GCM:
		keyLen, saltLen = 32, 12
	default:
		return nil, nil, nil, nil, fmt.Errorf("dtls: unknown SRTP profile %#04x", c.srtpProfile)
	}
	km, err := c.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", nil, 2*(keyLen+saltLen))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	off := 0
	clientKey = km[off : off+keyLen]
	off += keyLen
	serverKey = km[off : off+keyLen]
	off += keyLen
	clientSalt = km[off : off+saltLen]
	off += saltLen
	serverSalt = km[off : off+saltLen]
	return clientKey, serverKey, clientSalt, serverSalt, nil
}
