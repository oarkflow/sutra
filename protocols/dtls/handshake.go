package dtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Handshake state machines for DTLS 1.2: full handshake (PSK or
// ECDHE-certificate, optional mTLS) and abbreviated resumption
// handshake (session ticket or session ID).

var (
	errUnknownIdentity = errors.New("dtls: unknown PSK identity")
	errDecrypt         = errors.New("dtls: decryption or Finished verification failed")
	errBadCert         = errors.New("dtls: bad certificate")
)

func alertFor(err error) byte {
	switch {
	case errors.Is(err, errUnknownIdentity):
		return alertUnknownPSKIdentity
	case errors.Is(err, errDecrypt):
		return alertBadRecordMAC
	case errors.Is(err, errNoApplicationProtocol):
		return alertNoApplicationProto
	case errors.Is(err, errBadCert):
		return alertBadCertificate
	}
	return alertHandshakeFailure
}

func validateConfig(cfg *Config) error {
	if cfg.MaxVersion != 0 && cfg.MaxVersion != versionDTLS12 && cfg.MaxVersion != VersionDTLS13 {
		return fmt.Errorf("dtls: MaxVersion %#04x not supported (DTLS 1.2, or DTLS 1.3 subset via VersionDTLS13)", cfg.MaxVersion)
	}
	if cfg.MinVersion != 0 && cfg.MinVersion != versionDTLS12 && cfg.MinVersion != VersionDTLS13 {
		return fmt.Errorf("dtls: MinVersion %#04x not supported", cfg.MinVersion)
	}
	if cfg.MinVersion == VersionDTLS13 && cfg.MaxVersion != VersionDTLS13 {
		return errors.New("dtls: MinVersion=VersionDTLS13 requires MaxVersion=VersionDTLS13")
	}
	if cfg.MinVersion == VersionDTLS13 && len(cfg.suites13()) == 0 {
		return errors.New("dtls: MinVersion=VersionDTLS13 but CipherSuites contains no DTLS 1.3 suite")
	}
	if len(cfg.ConnectionID) > 255 {
		return errors.New("dtls: Config.ConnectionID longer than 255 bytes")
	}
	if len(cfg.OCSPStaple) > 0 {
		if _, err := ParseOCSPResponse(cfg.OCSPStaple, nil, nil); err != nil {
			return fmt.Errorf("dtls: invalid Config.OCSPStaple: %w", err)
		}
	}
	if cfg.Heartbeat > HeartbeatPeerNotAllowedToSend {
		return fmt.Errorf("dtls: invalid Heartbeat mode %d", cfg.Heartbeat)
	}
	for _, p := range cfg.NextProtos {
		if len(p) == 0 || len(p) > 255 {
			return fmt.Errorf("dtls: invalid ALPN protocol %q", p)
		}
	}
	return nil
}

func cookieFor(secret []byte, peer net.Addr, clientRandom []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(peer.String()))
	mac.Write([]byte{0})
	mac.Write(clientRandom)
	return mac.Sum(nil)[:cookieLen]
}

// --- Server ---

// Server performs a DTLS 1.2 handshake on conn, accepting the first
// peer that sends a valid ClientHello with a valid cookie. conn is
// dedicated to this one peer afterwards. On error the caller still
// owns conn.
func Server(conn net.PacketConn, cfg *Config) (*Conn, error) {
	if cfg == nil {
		cfg = &Config{}
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.GetPSK == nil && len(cfg.PSK) == 0 && len(cfg.Certificates) == 0 && cfg.GetCertificate == nil {
		return nil, errors.New("dtls: server requires Config.PSK, Config.GetPSK, or Config.Certificates")
	}
	if len(cfg.serverSuites()) == 0 && !(cfg.MaxVersion == VersionDTLS13 && len(cfg.suites13()) > 0) {
		return nil, errors.New("dtls: no supported cipher suites configured")
	}
	secret := cfg.CookieSecret
	if len(secret) == 0 {
		var err error
		if secret, err = randomBytes(32); err != nil {
			return nil, err
		}
	}
	c := &Conn{pc: conn, cfg: cfg, reasm: newReassembler(0)}
	deadline := time.Now().Add(cfg.handshakeTimeout())
	if err := c.serverHandshake(secret, deadline); err != nil {
		c.sendAlert(alertFor(err))
		_ = conn.SetReadDeadline(time.Time{})
		return nil, err
	}
	c.handshakeDone = true
	if c.cidNegotiated && len(c.localCID) > 0 {
		if vc, ok := conn.(*virtualConn); ok && vc.listener != nil {
			vc.listener.registerCID(c.localCID, vc)
		}
	}
	_ = conn.SetReadDeadline(c.readDeadline)
	return c, nil
}

func (c *Conn) serverHandshake(secret []byte, deadline time.Time) error {
	var serverSeq uint16
	var ch *clientHello
	var transcript []byte

	// Phase 1: ClientHello / HelloVerifyRequest cookie exchange.
	// A ClientHello offering DTLS 1.3 to a 1.3-enabled server
	// branches into the 1.3 handshake (HelloRetryRequest cookie
	// instead of HelloVerifyRequest).
	var hvrFlight flight
	timer := c.newFlightTimer(deadline)
	first := true
	for {
		ev, err := c.next(timer, hvrFlight)
		if err != nil {
			return err
		}
		if first && ev.msg.typ == hsClientHello {
			first = false
			if parsed, perr := parseClientHello(ev.msg.body); perr == nil && offersDTLS13(parsed) {
				if c.cfg.MaxVersion == VersionDTLS13 && len(c.cfg.suites13()) > 0 {
					return c.serverHandshake13(ev.msg, parsed, secret, deadline)
				}
				if c.cfg.MinVersion == VersionDTLS13 {
					return errors.New("dtls: DTLS 1.3 required but not negotiable")
				}
			} else if c.cfg.MinVersion == VersionDTLS13 {
				return errors.New("dtls: DTLS 1.3 required but client did not offer it")
			}
		}
		if ev.isCCS {
			continue
		}
		if ev.msg.typ != hsClientHello {
			return fmt.Errorf("dtls: expected ClientHello, got handshake type %d", ev.msg.typ)
		}
		parsed, err := parseClientHello(ev.msg.body)
		if err != nil {
			return err
		}
		if parsed.version != versionDTLS12 && parsed.version != versionDTLS10 {
			return fmt.Errorf("dtls: unsupported client version %#04x", parsed.version)
		}
		want := cookieFor(secret, c.peer, parsed.random)
		if len(parsed.cookie) == 0 || subtle.ConstantTimeCompare(parsed.cookie, want) != 1 {
			// Stateless cookie challenge. The first ClientHello and
			// HelloVerifyRequest are excluded from the transcript.
			body := make([]byte, 2+1+len(want))
			binary.BigEndian.PutUint16(body[0:2], versionDTLS10)
			body[2] = byte(len(want))
			copy(body[3:], want)
			hvr := hsMessage{typ: hsHelloVerifyRequest, seq: serverSeq, body: body}
			serverSeq++
			hvrFlight = nil
			for _, frag := range hvr.fragments(c.cfg.maxFragment()) {
				hvrFlight = append(hvrFlight, flightRecord{typ: contentHandshake, epoch: 0, version: versionDTLS10, payload: frag})
			}
			if err := c.sendFlight(hvrFlight); err != nil {
				return err
			}
			c.lastResend = time.Now()
			timer = c.newFlightTimer(deadline)
			continue
		}
		ch = parsed
		transcript = append(transcript, ev.msg.canonical()...)
		break
	}
	c.clientRandom = ch.random

	// Extension negotiation (SNI/ALPN/SRTP/heartbeat). ALPN with no
	// overlap is fatal before suite selection.
	negExts, err := c.negotiateServerExtensions(ch)
	if err != nil {
		return err
	}
	_, reneg := ch.extensions[extRenegotiationInfo]
	if !reneg {
		for _, offered := range ch.suites {
			if offered == 0x00ff { // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
				reneg = true
			}
		}
	}
	c.secureReneg = reneg
	c.version = versionDTLS12
	_, emsOffered := ch.extensions[extExtendedMasterSecret]
	_, ticketOffered := ch.extensions[extSessionTicket]
	willTicket := ticketOffered && !c.cfg.DisableSessionResumption && !c.cfg.SessionTicketsDisabled

	// Resumption lookup: ticket first, then session-ID cache. Any
	// failure falls back to a full handshake (RFC 5077 §3.4).
	var resumed *sessionData
	if !c.cfg.DisableSessionResumption {
		if raw, ok := ch.extensions[extSessionTicket]; ok && len(raw) > 0 && !c.cfg.SessionTicketsDisabled {
			if data, err := decryptTicket(c.cfg.ticketKey(), raw); err == nil {
				resumed = data
			}
		}
		if resumed == nil && len(ch.sessionID) > 0 {
			resumed = c.cfg.sessionCache().get(ch.sessionID)
		}
		if resumed != nil {
			if !suiteOffered(ch.suites, resumed.suite) || !suiteOffered(c.cfg.serverSuites(), resumed.suite) {
				resumed = nil
			} else if resumed.ems && !emsOffered {
				resumed = nil // EMS sessions must resume with EMS (RFC 7627)
			} else if resumed.negotiatedProto != "" && c.negotiatedProtocol != resumed.negotiatedProto {
				resumed = nil // ALPN must not change on resumption (RFC 7301)
			} else if resumed.srtpSelected && (!c.srtpSelected || c.srtpProfile != resumed.srtpProfile) {
				resumed = nil
			}
		}
	}

	serverRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	c.serverRandom = serverRandom

	var sessionID []byte
	if resumed != nil {
		c.suite = resumed.suite
		c.master = resumed.master
		c.ems = resumed.ems
		c.didResume = true
		sessionID = resumed.sessionID
	} else {
		c.ems = emsOffered
		suite, err := c.selectServerSuite(ch)
		if err != nil {
			return err
		}
		c.suite = suite
		if !c.cfg.DisableSessionResumption {
			if sessionID, err = randomBytes(32); err != nil {
				return err
			}
		}
	}

	// Connection IDs (RFC 9146): negotiate only when both sides
	// enabled them. Set before any epoch-1 flight is encoded or
	// parsed.
	if c.cidOffered && c.cfg.cidEnabled() {
		c.peerCID = c.offeredPeerCID
		c.localCID = c.cfg.localCIDFor()
		c.cidNegotiated = true
		negExts = append(negExts, [2]any{extConnectionID, buildConnectionID(c.localCID)})
	}
	// Encrypt-then-MAC for CBC suites (RFC 7366).
	if params, ok := paramsFor(c.suite); ok && params.kind == cipherCBC &&
		c.etmOffered && !c.cfg.DisableEncryptThenMAC {
		c.etm = true
		negExts = append(negExts, [2]any{extEncryptThenMAC, []byte{}})
	}
	// OCSP stapling: promise a CertificateStatus only for a full
	// certificate handshake with a staple available.
	if c.ocspRequested && resumed == nil && isCertSuite(c.suite) {
		if staple := c.cfg.ocspStapleFor(); len(staple) > 0 {
			c.ocspStaple = staple
			negExts = append(negExts, [2]any{extStatusRequest, []byte{}})
		}
	}
	shExts := append([][2]any{}, negExts...)
	if willTicket {
		shExts = append(shExts, [2]any{extSessionTicket, []byte{}})
	}
	sh := hsMessage{typ: hsServerHello, seq: serverSeq,
		body: buildServerHelloExt(serverRandom, sessionID, c.suite, reneg, c.ems, shExts)}
	serverSeq++
	transcript = append(transcript, sh.canonical()...)

	if resumed != nil {
		return c.serverAbbreviated(sh, &serverSeq, transcript, sessionID, willTicket, deadline)
	}
	return c.serverFull(ch, sh, &serverSeq, transcript, sessionID, willTicket, deadline)
}

func suiteOffered(list []uint16, suite uint16) bool {
	for _, s := range list {
		if s == suite {
			return true
		}
	}
	return false
}

// selectServerSuite picks by server preference among offered suites
// this server can actually use (PSK present, certificate of the
// right key type, common group and signature algorithm).
func (c *Conn) selectServerSuite(ch *clientHello) (uint16, error) {
	groups, groupsPresent := offeredGroups(ch)
	sigAlgs, _ := offeredSigAlgs(ch)
	_, groupOK := pickGroup(groups, groupsPresent)
	for _, want := range c.cfg.serverSuites() {
		if !suiteOffered(ch.suites, want) {
			continue
		}
		switch {
		case isPSKSuite(want):
			if len(c.cfg.PSK) > 0 || c.cfg.GetPSK != nil {
				return want, nil
			}
		case isECDSASuite(want) || isRSASuite(want):
			if !groupOK || !c.cfg.hasServerCert(want) {
				continue
			}
			if _, ok := sigAlgForKey(certKindForSuite(want), sigAlgs); !ok {
				continue
			}
			return want, nil
		case isDHESuite(want):
			// ffdhe2048 only: require it in supported_groups when
			// the client sent the extension.
			if groupsPresent {
				found := false
				for _, g := range groups {
					if g == groupFFDHE2048 {
						found = true
					}
				}
				if !found {
					continue
				}
			}
			if !c.cfg.hasServerCert(want) {
				continue
			}
			if _, ok := sigAlgForKey("rsa", sigAlgs); !ok {
				continue
			}
			return want, nil
		}
	}
	return 0, errors.New("dtls: no common cipher suite")
}

func offeredGroups(ch *clientHello) ([]uint16, bool) {
	raw, ok := ch.extensions[extSupportedGroups]
	if !ok {
		return nil, false
	}
	groups, err := parseSupportedGroups(raw)
	if err != nil {
		return nil, true // present but unparsable: no group matches
	}
	return groups, true
}

// offeredSigAlgs returns nil when the client sent no
// signature_algorithms extension (defaults then apply).
func offeredSigAlgs(ch *clientHello) ([]uint16, bool) {
	raw, ok := ch.extensions[extSignatureAlgorithms]
	if !ok {
		return nil, false
	}
	algs, err := parseSignatureAlgorithms(raw)
	if err != nil {
		return []uint16{}, true
	}
	return algs, true
}

// issueSession stores the session in the ID cache and, when
// willTicket, builds the NewSessionTicket message (appending it to
// transcript). It returns the ticket bytes issued, if any.
func (c *Conn) issueSession(sessionID []byte, willTicket bool, serverSeq *uint16, transcript *[]byte) ([]byte, *hsMessage, error) {
	data := &sessionData{
		master: c.master, suite: c.suite, ems: c.ems, sessionID: sessionID,
		negotiatedProto: c.negotiatedProtocol, srtpProfile: c.srtpProfile,
		srtpSelected: c.srtpSelected, expiry: time.Now().Add(c.cfg.ticketLifetime()),
	}
	if !c.cfg.DisableSessionResumption && len(sessionID) > 0 {
		c.cfg.sessionCache().put(sessionID, data)
	}
	c.sessionState = &SessionState{
		SessionID: sessionID, master: append([]byte(nil), c.master...),
		suite: c.suite, ems: c.ems, negotiatedProto: c.negotiatedProtocol,
		srtpProfile: c.srtpProfile, srtpSelected: c.srtpSelected,
		peerCertificates: c.peerCertificates, expiry: data.expiry,
	}
	if !willTicket {
		return nil, nil, nil
	}
	ticket, err := encryptTicket(c.cfg.ticketKey(), data)
	if err != nil {
		return nil, nil, err
	}
	c.sessionState.Ticket = ticket
	c.sessionState.TicketLifetime = c.cfg.ticketLifetime()
	nst := hsMessage{typ: hsNewSessionTicket, seq: *serverSeq,
		body: buildNewSessionTicket(c.cfg.ticketLifetime(), ticket)}
	*serverSeq++
	*transcript = append(*transcript, nst.canonical()...)
	return ticket, &nst, nil
}

func (c *Conn) serverAbbreviated(sh hsMessage, serverSeq *uint16, transcript, sessionID []byte, willTicket bool, deadline time.Time) error {
	msgs := []hsMessage{sh}
	// Refresh the session (new ticket, extended cache entry). The
	// NST is part of both Finished transcripts in the abbreviated
	// handshake.
	_, nst, err := c.issueSession(sessionID, willTicket, serverSeq, &transcript)
	if err != nil {
		return err
	}
	if nst != nil {
		msgs = append(msgs, *nst)
	}
	if err := c.setKeys(deriveKeys(c.suite, c.master, c.clientRandom, c.serverRandom)); err != nil {
		return err
	}
	fin := hsMessage{typ: hsFinished, seq: *serverSeq,
		body: finishedVerifyData(c.suite, c.master, false, transcript)}
	*serverSeq++
	flight := c.handshakeFlight(msgs, 0)
	flight = append(flight, ccsRecord())
	flight = append(flight, c.handshakeFlight([]hsMessage{fin}, 1)...)
	c.lastFlight = flight
	if err := c.sendFlight(flight); err != nil {
		return err
	}
	c.lastResend = time.Now()
	transcript = append(transcript, fin.canonical()...)

	timer := c.newFlightTimer(deadline)
	for {
		ev, err := c.next(timer, flight)
		if err != nil {
			return fmt.Errorf("%w: %v", errDecrypt, err)
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsClientHello:
			continue // HVR race retransmission; duplicate handling resends our flight
		case hsFinished:
			want := finishedVerifyData(c.suite, c.master, true, transcript)
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: client Finished mismatch", errDecrypt)
			}
			c.prevClientFinished = append([]byte(nil), ev.msg.body...)
			c.prevServerFinished = append([]byte(nil), fin.body...)
			c.sendSeq = *serverSeq
			return nil
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d in abbreviated handshake", ev.msg.typ)
		}
	}
}

func (c *Conn) serverFull(ch *clientHello, sh hsMessage, serverSeq *uint16, transcript, sessionID []byte, willTicket bool, deadline time.Time) error {
	msgs := []hsMessage{sh}
	var group uint16
	var priv *ecdh.PrivateKey // ECDHE private key, ECDHE suites only
	var dhePriv *big.Int      // DHE private exponent, DHE suites only

	if isCertSuite(c.suite) {
		cert, err := c.cfg.serverCertFor(c.serverName, c.suite)
		if err != nil {
			return err
		}
		if cert == nil {
			return errors.New("dtls: no usable server certificate for selected suite")
		}
		certMsg := hsMessage{typ: hsCertificate, seq: *serverSeq, body: buildCertificateMessage(cert)}
		*serverSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
		if len(c.ocspStaple) > 0 {
			status := hsMessage{typ: hsCertificateStatus, seq: *serverSeq,
				body: buildCertificateStatus(c.ocspStaple)}
			*serverSeq++
			msgs = append(msgs, status)
			transcript = append(transcript, status.canonical()...)
		}
		sigAlgs, _ := offeredSigAlgs(ch)
		var skeBody []byte
		if isDHESuite(c.suite) {
			var pub []byte
			dhePriv, pub, err = generateDHE()
			if err != nil {
				return err
			}
			skeBody, err = buildServerKeyExchangeDHE(cert, pub, ch.random, c.serverRandom, sigAlgs)
		} else {
			groups, groupsPresent := offeredGroups(ch)
			var ok bool
			group, ok = pickGroup(groups, groupsPresent)
			if !ok {
				return errors.New("dtls: no common supported group")
			}
			var pub []byte
			priv, pub, err = generateECDH(group)
			if err != nil {
				return err
			}
			skeBody, err = buildServerKeyExchangeECDHE(cert, group, pub, ch.random, c.serverRandom, sigAlgs)
		}
		if err != nil {
			return err
		}
		ske := hsMessage{typ: hsServerKeyExchange, seq: *serverSeq, body: skeBody}
		*serverSeq++
		msgs = append(msgs, ske)
		transcript = append(transcript, ske.canonical()...)
	} else if c.cfg.Identity != "" {
		hint := []byte(c.cfg.Identity)
		body := make([]byte, 2+len(hint))
		binary.BigEndian.PutUint16(body[0:2], uint16(len(hint)))
		copy(body[2:], hint)
		ske := hsMessage{typ: hsServerKeyExchange, seq: *serverSeq, body: body}
		*serverSeq++
		msgs = append(msgs, ske)
		transcript = append(transcript, ske.canonical()...)
	}
	if c.cfg.ClientAuth != tls.NoClientCert {
		// Also with PSK suites: PSK + client certificate is a valid
		// combination (the certificate authenticates, the PSK keys).
		cr := hsMessage{typ: hsCertificateRequest, seq: *serverSeq,
			body: buildCertificateRequest(c.cfg.ClientCAs)}
		*serverSeq++
		msgs = append(msgs, cr)
		transcript = append(transcript, cr.canonical()...)
	}
	shd := hsMessage{typ: hsServerHelloDone, seq: *serverSeq}
	*serverSeq++
	msgs = append(msgs, shd)
	transcript = append(transcript, shd.canonical()...)
	serverFlight := c.handshakeFlight(msgs, 0)
	if err := c.sendFlight(serverFlight); err != nil {
		return err
	}
	c.lastResend = time.Now()

	// Client flight: [Certificate], ClientKeyExchange,
	// [CertificateVerify], CCS, Finished.
	timer := c.newFlightTimer(deadline)
	var transcriptAtCKE []byte
	var clientLeaf *x509.Certificate
	certMsgSeen, certVerifySeen := false, false
	for {
		ev, err := c.next(timer, serverFlight)
		if err != nil {
			if c.keysReady {
				return fmt.Errorf("%w: %v", errDecrypt, err)
			}
			return err
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsClientHello:
			continue // HVR race retransmission
		case hsCertificate:
			if c.cfg.ClientAuth == tls.NoClientCert {
				return errors.New("dtls: unexpected client Certificate")
			}
			_, certs, err := parseCertificateMessage(ev.msg.body)
			if err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			certMsgSeen = true
			if len(certs) > 0 {
				clientLeaf = certs[0]
			}
			transcript = append(transcript, ev.msg.canonical()...)
			if err := c.verifyClientCertificate(certs); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
		case hsClientKeyExchange:
			transcript = append(transcript, ev.msg.canonical()...)
			transcriptAtCKE = append([]byte(nil), transcript...)
			var premaster []byte
			if isPSKSuite(c.suite) {
				r := &reader{b: ev.msg.body}
				identity := string(r.vec16())
				if r.err != nil {
					return fmt.Errorf("dtls: malformed ClientKeyExchange: %w", r.err)
				}
				var psk []byte
				if c.cfg.GetPSK != nil {
					psk = c.cfg.GetPSK(identity)
				} else {
					psk = c.cfg.PSK
				}
				if len(psk) == 0 {
					return fmt.Errorf("%w: %q", errUnknownIdentity, identity)
				}
				premaster = pskPremaster(psk)
			} else if isDHESuite(c.suite) {
				r := &reader{b: ev.msg.body}
				pub := r.vec16()
				if r.err != nil {
					return fmt.Errorf("dtls: malformed ClientKeyExchange: %w", r.err)
				}
				secret, err := dheShared(dhePriv, pub)
				if err != nil {
					return err
				}
				premaster = secret
			} else {
				r := &reader{b: ev.msg.body}
				point := r.vec8()
				if r.err != nil {
					return fmt.Errorf("dtls: malformed ClientKeyExchange: %w", r.err)
				}
				secret, err := ecdhShared(priv, group, point)
				if err != nil {
					return err
				}
				premaster = secret
			}
			c.master = masterFromPremaster(c.suite, premaster, ch.random, c.serverRandom,
				sessionHash(c.suite, transcriptAtCKE), c.ems)
			if err := c.setKeys(deriveKeys(c.suite, c.master, ch.random, c.serverRandom)); err != nil {
				return err
			}
		case hsCertificateVerify:
			if clientLeaf == nil {
				return errors.New("dtls: CertificateVerify without client certificate")
			}
			if transcriptAtCKE == nil {
				return errors.New("dtls: CertificateVerify before ClientKeyExchange")
			}
			if err := verifyCertificateVerify(ev.msg.body, clientLeaf, transcriptAtCKE); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			certVerifySeen = true
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			if !c.keysReady {
				return errors.New("dtls: Finished before ClientKeyExchange")
			}
			if c.cfg.ClientAuth != tls.NoClientCert && !certMsgSeen {
				return fmt.Errorf("%w: client certificate required but no Certificate message", errBadCert)
			}
			if clientLeaf != nil && !certVerifySeen {
				return fmt.Errorf("%w: client certificate without CertificateVerify", errBadCert)
			}
			want := finishedVerifyData(c.suite, c.master, true, transcript)
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: client Finished mismatch", errDecrypt)
			}
			c.prevClientFinished = append([]byte(nil), ev.msg.body...)
			transcript = append(transcript, ev.msg.canonical()...)
			goto clientFinished
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from client", ev.msg.typ)
		}
	}
clientFinished:

	// Final flight: [NewSessionTicket], CCS, Finished. The ticket
	// message is in the server Finished transcript only (the client
	// Finished was already sent).
	_, nst, err := c.issueSession(sessionID, willTicket, serverSeq, &transcript)
	if err != nil {
		return err
	}
	fin := hsMessage{typ: hsFinished, seq: *serverSeq,
		body: finishedVerifyData(c.suite, c.master, false, transcript)}
	*serverSeq++
	finalFlight := flight{}
	if nst != nil {
		finalFlight = append(finalFlight, c.handshakeFlight([]hsMessage{*nst}, 0)...)
	}
	finalFlight = append(finalFlight, ccsRecord())
	finalFlight = append(finalFlight, c.handshakeFlight([]hsMessage{fin}, 1)...)
	c.lastFlight = finalFlight
	if err := c.sendFlight(finalFlight); err != nil {
		return err
	}
	c.lastResend = time.Now()
	c.prevServerFinished = append([]byte(nil), fin.body...)
	c.sendSeq = *serverSeq
	return nil
}

// --- Client ---

// Client performs a DTLS 1.2 handshake with peer over conn.
func Client(conn net.PacketConn, peer net.Addr, cfg *Config) (*Conn, error) {
	return clientWithServerName(conn, peer, cfg, "")
}

func clientWithServerName(conn net.PacketConn, peer net.Addr, cfg *Config, serverName string) (*Conn, error) {
	if cfg == nil {
		cfg = &Config{}
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if len(cfg.clientSuites()) == 0 && !(cfg.MaxVersion == VersionDTLS13 && len(cfg.suites13()) > 0) {
		return nil, errors.New("dtls: no usable cipher suites (set Config.PSK or Config.CipherSuites)")
	}
	c := &Conn{pc: conn, peer: peer, cfg: cfg, isClient: true, reasm: newReassembler(0), serverName: serverName}
	deadline := time.Now().Add(cfg.handshakeTimeout())
	if err := c.clientHandshake(deadline); err != nil {
		c.sendAlert(alertFor(err))
		_ = conn.SetReadDeadline(time.Time{})
		return nil, err
	}
	c.handshakeDone = true
	_ = conn.SetReadDeadline(c.readDeadline)
	return c, nil
}

// Dial resolves addr as UDP and performs a client handshake.
func Dial(addr string, cfg *Config) (*Conn, error) {
	peer, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return nil, err
	}
	serverName := ""
	if cfg == nil || cfg.ServerName == "" {
		// Verify against the dialled host (SNI is suppressed for IPs
		// in buildClientHelloCfg).
		if host, _, err := net.SplitHostPort(addr); err == nil {
			serverName = host
		}
	}
	c, err := clientWithServerName(conn, peer, cfg, serverName)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *Conn) clientHandshake(deadline time.Time) error {
	clientRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	c.clientRandom = clientRandom
	if c.serverName == "" {
		c.serverName = c.cfg.ServerName
	}
	var sess *SessionState
	if !c.cfg.DisableSessionResumption && c.cfg.ClientSession.valid() {
		sess = c.cfg.ClientSession.clone()
	}
	var clientSeq uint16
	var transcript []byte
	cookie := []byte(nil)
	identity := c.cfg.Identity
	hintSeen := ""
	c.localCID = c.cfg.localCIDFor()
	c.version = versionDTLS12

	// DTLS 1.3 key shares (also used to detect HRR group retry).
	offer13 := c.cfg.MaxVersion == VersionDTLS13 && len(c.cfg.suites13()) > 0
	shares := make(map[uint16]*ecdh.PrivateKey)
	var shareEntries []keyShareEntry
	var hrrCookie []byte
	hrrSeen := false
	var transcript13 []byte
	if offer13 {
		groups := c.cfg.keyShareGroups
		if groups == nil {
			groups = []uint16{groupX25519, groupP256}
		}
		for _, g := range groups {
			priv, pub, err := generateECDH(g)
			if err != nil {
				return err
			}
			shares[g] = priv
			shareEntries = append(shareEntries, keyShareEntry{g, pub})
		}
	}

	var chMsg hsMessage
	var chFlight flight
	sendCH := func() error {
		var body []byte
		if offer13 {
			suites := append([]uint16(nil), c.cfg.suites13()...)
			if c.cfg.MinVersion != VersionDTLS13 {
				suites = append(suites, c.cfg.clientSuites()...)
			}
			body = c.buildClientHello13(clientHello13Params{
				random: clientRandom, suites: suites, serverName: c.serverName,
				localCID: c.localCID, shares: shareEntries, cookie: hrrCookie, legacyCookie: cookie, seq: clientSeq,
			})
		} else {
			body = buildClientHelloCfg(clientRandom, cookie, c.cfg.clientSuites(), c.cfg, sess, c.serverName, c.localCID, nil)
		}
		chMsg = hsMessage{typ: hsClientHello, seq: clientSeq, body: body}
		clientSeq++
		chFlight = c.handshakeFlight([]hsMessage{chMsg}, 0)
		if err := c.sendFlight(chFlight); err != nil {
			return err
		}
		c.lastResend = time.Now()
		return nil
	}
	if err := sendCH(); err != nil {
		return err
	}

	// Phase 1: optional HelloVerifyRequest, then ServerHello.
	var sh *serverHello
	timer := c.newFlightTimer(deadline)
	for sh == nil {
		ev, err := c.next(timer, chFlight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsHelloVerifyRequest:
			r := &reader{b: ev.msg.body}
			_ = r.u16()
			newCookie := r.vec8()
			if r.err != nil {
				return fmt.Errorf("dtls: malformed HelloVerifyRequest: %w", r.err)
			}
			if bytes.Equal(newCookie, cookie) && len(cookie) > 0 {
				continue // duplicate HVR from a retransmitted ClientHello
			}
			cookie = newCookie
			if err := sendCH(); err != nil {
				return err
			}
			timer = c.newFlightTimer(deadline)
		case hsServerHello:
			parsed, err := parseServerHello(ev.msg.body)
			if err != nil {
				return err
			}
			if parsed.version != versionDTLS12 {
				return fmt.Errorf("dtls: unsupported server version %#04x", parsed.version)
			}
			// DTLS 1.3 ServerHello / HelloRetryRequest?
			if raw, ok := parsed.extensions[extSupportedVersions]; ok && len(raw) == 2 &&
				binary.BigEndian.Uint16(raw) == VersionDTLS13 {
				if !offer13 {
					return errors.New("dtls: server negotiated DTLS 1.3 we did not offer")
				}
				if bytes.Equal(parsed.random, helloRetryRequestMagic) {
					if hrrSeen {
						return errors.New("dtls: second HelloRetryRequest")
					}
					hrrSeen = true
					if raw, ok := parsed.extensions[extCookie]; ok {
						r := &reader{b: raw}
						hrrCookie = r.vec16()
						if r.err != nil {
							return errors.New("dtls: malformed HelloRetryRequest cookie")
						}
					}
					if raw, ok := parsed.extensions[extKeyShare]; ok {
						if len(raw) != 2 {
							return errors.New("dtls: malformed HelloRetryRequest key_share")
						}
						group := binary.BigEndian.Uint16(raw)
						priv, pub, err := generateECDH(group)
						if err != nil {
							return fmt.Errorf("dtls: HelloRetryRequest group %d: %w", group, err)
						}
						shares = map[uint16]*ecdh.PrivateKey{group: priv}
						shareEntries = []keyShareEntry{{group, pub}}
					}
					tmpState := newState13(parsed.suite)
					transcript13 = append(transcript13, tmpState.messageHash13(chMsg)...)
					transcript13 = append(transcript13, ev.msg.canonical()...)
					if err := sendCH(); err != nil {
						return err
					}
					timer = c.newFlightTimer(deadline)
					continue
				}
				// Real DTLS 1.3 ServerHello.
				if hrrSeen {
					transcript13 = append(transcript13, chMsg.canonical()...)
				} else {
					transcript13 = append(transcript13, chMsg.canonical()...)
				}
				transcript13 = append(transcript13, ev.msg.canonical()...)
				c.sendSeq = clientSeq
				// Minimal state so stashed unified records can be
				// split before clientFinish13 installs real keys.
				c.v13 = newState13(parsed.suite)
				if c.localCID != nil {
					c.v13.localCIDs = [][]byte{c.localCID}
				}
				return c.clientFinish13(parsed, transcript13, shares, chFlight, deadline)
			}
			if c.cfg.MinVersion == VersionDTLS13 {
				return errors.New("dtls: DTLS 1.3 required but server negotiated DTLS 1.2")
			}
			if hrrSeen {
				return errors.New("dtls: DTLS 1.2 ServerHello after HelloRetryRequest")
			}
			if !suiteOffered(c.cfg.clientSuites(), parsed.suite) {
				return fmt.Errorf("dtls: server selected unoffered suite %#04x", parsed.suite)
			}
			sh = parsed
			c.suite = parsed.suite
			c.serverRandom = parsed.random
			_, c.ems = parsed.extensions[extExtendedMasterSecret]
			_, c.secureReneg = parsed.extensions[extRenegotiationInfo]
			if _, err := c.applyClientExtensions(parsed); err != nil {
				return err
			}
			transcript = append(transcript, chMsg.canonical()...)
			transcript = append(transcript, ev.msg.canonical()...)
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from server", ev.msg.typ)
		}
	}

	// Phase 2: rest of the server flight. A NewSessionTicket / CCS /
	// Finished here (instead of Certificate..ServerHelloDone) means
	// the server resumed our session.
	var (
		serverCerts []*x509.Certificate
		skeGroup    uint16
		skePub      []byte
		gotCert     bool
		gotSKE      bool
		ocspSeen    bool
		certReq     *certificateRequest
	)
	prepareResume := func() error {
		if sess == nil {
			return errors.New("dtls: server attempted resumption we did not offer")
		}
		if c.suite != sess.suite {
			return errors.New("dtls: resumed suite differs from session suite")
		}
		if c.keysReady {
			return nil
		}
		c.master = append([]byte(nil), sess.master...)
		c.ems = sess.ems
		c.didResume = true
		c.peerCertificates = sess.peerCertificates
		return c.setKeys(deriveKeys(c.suite, c.master, clientRandom, sh.random))
	}

	timer = c.newFlightTimer(deadline)
serverFlight:
	for {
		ev, err := c.next(timer, chFlight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			// CCS before ServerHelloDone only happens on resumption.
			if err := prepareResume(); err != nil {
				return err
			}
			continue
		}
		switch ev.msg.typ {
		case hsHelloVerifyRequest:
			continue
		case hsNewSessionTicket:
			ttl, ticket, err := parseNewSessionTicket(ev.msg.body)
			if err != nil {
				return err
			}
			if err := prepareResume(); err != nil {
				return err
			}
			c.pendingTicket, c.pendingTicketTTL = ticket, ttl
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			// Abbreviated handshake: verify server Finished, answer
			// with CCS + client Finished.
			if err := prepareResume(); err != nil {
				return err
			}
			want := finishedVerifyData(c.suite, c.master, false, transcript)
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: server Finished mismatch", errDecrypt)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			fin := hsMessage{typ: hsFinished, seq: clientSeq,
				body: finishedVerifyData(c.suite, c.master, true, transcript)}
			clientSeq++
			flight := flight{ccsRecord()}
			flight = append(flight, c.handshakeFlight([]hsMessage{fin}, 1)...)
			c.lastFlight = flight
			if err := c.sendFlight(flight); err != nil {
				return err
			}
			c.lastResend = time.Now()
			c.prevClientFinished = append([]byte(nil), fin.body...)
			c.prevServerFinished = append([]byte(nil), ev.msg.body...)
			c.sendSeq = clientSeq
			c.finishClientSession(sh, sess)
			return nil
		case hsCertificate:
			raw, certs, err := parseCertificateMessage(ev.msg.body)
			if err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			if err := c.verifyServerCertificate(raw, certs); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			serverCerts = certs
			gotCert = true
		case hsCertificateStatus:
			transcript = append(transcript, ev.msg.canonical()...)
			der, err := parseCertificateStatus(ev.msg.body)
			if err != nil {
				return err
			}
			if !gotCert {
				return errors.New("dtls: CertificateStatus before Certificate")
			}
			ocspSeen = true
			if err := c.validateStapledOCSP(der, serverCerts); err != nil {
				return err
			}
		case hsServerKeyExchange:
			transcript = append(transcript, ev.msg.canonical()...)
			if isPSKSuite(c.suite) {
				r := &reader{b: ev.msg.body}
				hintSeen = string(r.vec16())
				if r.err != nil {
					return fmt.Errorf("dtls: malformed ServerKeyExchange: %w", r.err)
				}
			} else if isDHESuite(c.suite) {
				if !gotCert || len(serverCerts) == 0 {
					return errors.New("dtls: ServerKeyExchange before Certificate")
				}
				pub, err := parseServerKeyExchangeDHE(ev.msg.body, serverCerts[0], clientRandom, sh.random)
				if err != nil {
					return fmt.Errorf("%w: %v", errBadCert, err)
				}
				skePub, gotSKE = pub, true
			} else {
				if !gotCert || len(serverCerts) == 0 {
					return errors.New("dtls: ServerKeyExchange before Certificate")
				}
				group, pub, err := parseServerKeyExchangeECDHE(ev.msg.body, serverCerts[0], clientRandom, sh.random)
				if err != nil {
					return fmt.Errorf("%w: %v", errBadCert, err)
				}
				skeGroup, skePub, gotSKE = group, pub, true
			}
		case hsCertificateRequest:
			cr, err := parseCertificateRequest(ev.msg.body)
			if err != nil {
				return err
			}
			certReq = cr
			transcript = append(transcript, ev.msg.canonical()...)
		case hsServerHelloDone:
			transcript = append(transcript, ev.msg.canonical()...)
			if c.cfg.RequireOCSPStapling && !ocspSeen {
				return errors.New("dtls: required OCSP staple not received")
			}
			break serverFlight
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from server", ev.msg.typ)
		}
	}

	// Phase 3: client flight.
	var msgs []hsMessage
	var clientCert *tls.Certificate
	if certReq != nil {
		clientCert = c.cfg.clientCertForRequest(certReq)
		certMsg := hsMessage{typ: hsCertificate, seq: clientSeq, body: buildCertificateMessage(clientCert)}
		clientSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
	}
	var premaster []byte
	var ckeBody []byte
	if isPSKSuite(c.suite) {
		if identity == "" {
			if hintSeen != "" {
				identity = hintSeen
			} else {
				identity = "Client_identity"
			}
		}
		ckeBody = make([]byte, 2+len(identity))
		binary.BigEndian.PutUint16(ckeBody[0:2], uint16(len(identity)))
		copy(ckeBody[2:], identity)
		premaster = pskPremaster(c.cfg.PSK)
	} else if isDHESuite(c.suite) {
		if !gotCert || !gotSKE {
			return errors.New("dtls: DHE suite without Certificate/ServerKeyExchange")
		}
		priv, pub, err := generateDHE()
		if err != nil {
			return err
		}
		secret, err := dheShared(priv, skePub)
		if err != nil {
			return err
		}
		premaster = secret
		ckeBody = make([]byte, 2+len(pub))
		binary.BigEndian.PutUint16(ckeBody[0:2], uint16(len(pub)))
		copy(ckeBody[2:], pub)
	} else {
		if !gotCert || !gotSKE {
			return errors.New("dtls: ECDHE suite without Certificate/ServerKeyExchange")
		}
		priv, pub, err := generateECDH(skeGroup)
		if err != nil {
			return err
		}
		secret, err := ecdhShared(priv, skeGroup, skePub)
		if err != nil {
			return err
		}
		premaster = secret
		ckeBody = append([]byte{byte(len(pub))}, pub...)
	}
	cke := hsMessage{typ: hsClientKeyExchange, seq: clientSeq, body: ckeBody}
	clientSeq++
	msgs = append(msgs, cke)
	transcript = append(transcript, cke.canonical()...)
	transcriptAtCKE := append([]byte(nil), transcript...)
	c.master = masterFromPremaster(c.suite, premaster, clientRandom, sh.random,
		sessionHash(c.suite, transcriptAtCKE), c.ems)
	if err := c.setKeys(deriveKeys(c.suite, c.master, clientRandom, sh.random)); err != nil {
		return err
	}
	if clientCert != nil {
		cvBody, err := buildCertificateVerify(clientCert, transcriptAtCKE, certReq.sigAlgs)
		if err != nil {
			return err
		}
		cv := hsMessage{typ: hsCertificateVerify, seq: clientSeq, body: cvBody}
		clientSeq++
		msgs = append(msgs, cv)
		transcript = append(transcript, cv.canonical()...)
	}
	fin := hsMessage{typ: hsFinished, seq: clientSeq,
		body: finishedVerifyData(c.suite, c.master, true, transcript)}
	clientSeq++
	transcript = append(transcript, fin.canonical()...)
	clientFlight := c.handshakeFlight(msgs, 0)
	clientFlight = append(clientFlight, ccsRecord())
	clientFlight = append(clientFlight, c.handshakeFlight([]hsMessage{fin}, 1)...)
	c.lastFlight = clientFlight
	if err := c.sendFlight(clientFlight); err != nil {
		return err
	}
	c.lastResend = time.Now()

	// Phase 4: server [NewSessionTicket], CCS, Finished.
	timer = c.newFlightTimer(deadline)
	for {
		ev, err := c.next(timer, clientFlight)
		if err != nil {
			return fmt.Errorf("%w: %v", errDecrypt, err)
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsNewSessionTicket:
			ttl, ticket, err := parseNewSessionTicket(ev.msg.body)
			if err != nil {
				return err
			}
			c.pendingTicket, c.pendingTicketTTL = ticket, ttl
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			want := finishedVerifyData(c.suite, c.master, false, transcript)
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: server Finished mismatch", errDecrypt)
			}
			c.prevServerFinished = append([]byte(nil), ev.msg.body...)
			c.prevClientFinished = append([]byte(nil), fin.body...)
			c.sendSeq = clientSeq
			c.finishClientSession(sh, sess)
			return nil
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d from server", ev.msg.typ)
		}
	}
}

// finishClientSession records resumption state after a successful
// client handshake.
func (c *Conn) finishClientSession(sh *serverHello, previous *SessionState) {
	if c.cfg.DisableSessionResumption {
		return
	}
	sessionID := sh.sessionID
	if len(sessionID) == 0 && previous != nil {
		sessionID = previous.SessionID
	}
	ticket := c.pendingTicket
	ttl := time.Duration(c.pendingTicketTTL) * time.Second
	if len(ticket) == 0 && previous != nil && c.didResume {
		ticket = previous.Ticket
		ttl = previous.TicketLifetime
	}
	if len(sessionID) == 0 && len(ticket) == 0 {
		return
	}
	expiry := time.Now().Add(c.cfg.ticketLifetime())
	if ttl > 0 {
		expiry = time.Now().Add(ttl)
	}
	c.sessionState = &SessionState{
		SessionID: append([]byte(nil), sessionID...),
		Ticket:    append([]byte(nil), ticket...), TicketLifetime: ttl,
		master: append([]byte(nil), c.master...), suite: c.suite, ems: c.ems,
		negotiatedProto: c.negotiatedProtocol, srtpProfile: c.srtpProfile,
		srtpSelected: c.srtpSelected, peerCertificates: c.peerCertificates,
		expiry: expiry,
	}
}
