package dtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Secure renegotiation (RFC 5746) for DTLS 1.2: a same-suite
// rehandshake under the current epoch that installs fresh keys at
// the next epoch. The negotiated suite and extensions do not
// change; simultaneous renegotiation from both sides is refused.
// DTLS 1.3 has no renegotiation — use KeyUpdate there.
//
// Renegotiate is synchronous and must not run concurrently with
// Read/Write on the same Conn. Application data arriving during
// renegotiation is buffered and returned by subsequent Reads.
// Peer-initiated renegotiation (HelloRequest to a client, or a
// ClientHello to a server) is processed transparently inside Read,
// unless Config.DisableRenegotiation is set, in which case a
// no_renegotiation alert is sent and the connection continues
// under the existing keys.

// Renegotiate performs a DTLS 1.2 secure renegotiation. On a
// client it sends a ClientHello immediately; on a server it sends
// HelloRequest and drives the exchange to completion (the client
// processes it inside its Read). It requires secure renegotiation
// to have been negotiated in the initial handshake.
func (c *Conn) Renegotiate() error {
	if c.v13 != nil {
		return errors.New("dtls: renegotiation does not exist in DTLS 1.3; use KeyUpdate")
	}
	if !c.handshakeDone {
		return errors.New("dtls: Renegotiate before handshake")
	}
	if c.cfg.DisableRenegotiation {
		return errors.New("dtls: renegotiation disabled by Config.DisableRenegotiation")
	}
	if !c.secureReneg {
		return errors.New("dtls: secure renegotiation was not negotiated in the initial handshake")
	}
	if c.renegotiating {
		return errors.New("dtls: renegotiation already in progress")
	}
	deadline := time.Now().Add(c.cfg.handshakeTimeout())
	c.renegotiating = true
	defer func() { c.renegotiating = false }()
	if c.isClient {
		return c.clientRenegotiate(deadline)
	}
	// Server: HelloRequest, then wait for the ClientHello.
	hr := hsMessage{typ: hsHelloRequest, seq: c.sendSeq}
	c.sendSeq++
	flight := c.handshakeFlight([]hsMessage{hr}, c.writeEpoch)
	if err := c.sendFlight(flight); err != nil {
		return err
	}
	c.lastResend = time.Now()
	timer := c.newFlightTimer(deadline)
	for {
		ev, err := c.next(timer, flight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			continue
		}
		if ev.msg.typ != hsClientHello {
			return fmt.Errorf("dtls: expected ClientHello after HelloRequest, got type %d", ev.msg.typ)
		}
		return c.serverRenegotiate(ev.msg, deadline)
	}
}

func (c *Conn) sendNoRenegotiation() {
	_ = c.sendFlight(flight{{typ: contentAlert, epoch: c.writeEpoch,
		payload: []byte{1, alertNoRenegotiation}}})
}

// handleHelloRequest processes a HelloRequest record payload
// received by a client inside Read.
func (c *Conn) handleHelloRequestPayload(payload []byte) error {
	msg, duplicate, err := c.feedRenegTrigger(payload, hsHelloRequest)
	if err != nil || duplicate {
		return err
	}
	_ = msg
	if c.cfg.DisableRenegotiation || !c.secureReneg {
		c.sendNoRenegotiation()
		return nil
	}
	c.renegotiating = true
	defer func() { c.renegotiating = false }()
	return c.clientRenegotiate(time.Now().Add(c.cfg.handshakeTimeout()))
}

// handleRenegClientHello processes a renegotiation ClientHello
// record payload received by a server inside Read.
func (c *Conn) handleRenegClientHelloPayload(payload []byte) error {
	msg, duplicate, err := c.feedRenegTrigger(payload, hsClientHello)
	if err != nil || duplicate {
		return err
	}
	if c.cfg.DisableRenegotiation || !c.secureReneg {
		c.sendNoRenegotiation()
		return nil
	}
	c.renegotiating = true
	defer func() { c.renegotiating = false }()
	return c.serverRenegotiate(msg, time.Now().Add(c.cfg.handshakeTimeout()))
}

// feedRenegTrigger feeds a trigger record payload to the
// reassembler and returns the complete trigger message, reading
// further records if it was fragmented. duplicate reports a
// retransmitted trigger that was already processed.
func (c *Conn) feedRenegTrigger(payload []byte, wantType byte) (hsMessage, bool, error) {
	duplicate, err := c.reasm.feed(payload)
	if err != nil {
		return hsMessage{}, false, err
	}
	if msg, ok := c.reasm.pop(); ok {
		if msg.typ != wantType {
			return hsMessage{}, false, fmt.Errorf("dtls: unexpected handshake type %d during renegotiation trigger", msg.typ)
		}
		return msg, false, nil
	}
	if duplicate {
		return hsMessage{}, true, nil
	}
	// Fragmented trigger: read until it completes.
	timer := c.newFlightTimer(time.Now().Add(c.cfg.handshakeTimeout()))
	for {
		ev, err := c.next(timer, nil)
		if err != nil {
			return hsMessage{}, false, err
		}
		if ev.isCCS {
			continue
		}
		if ev.msg.typ != wantType {
			return hsMessage{}, false, fmt.Errorf("dtls: unexpected handshake type %d during renegotiation trigger", ev.msg.typ)
		}
		return ev.msg, false, nil
	}
}

// handleRenegClientHello is the readAppRecord dispatch name.
func (c *Conn) handleRenegClientHello(payload []byte) error {
	return c.handleRenegClientHelloPayload(payload)
}

func renegInfoValue(b []byte) []byte {
	return append([]byte{byte(len(b))}, b...)
}

func parseRenegInfo(raw []byte) ([]byte, error) {
	r := &reader{b: raw}
	v := r.vec8()
	if r.err != nil || r.remaining() != 0 {
		return nil, errors.New("dtls: malformed renegotiation_info")
	}
	return v, nil
}

// clientRenegotiate runs the client side. Caller sets renegotiating.
func (c *Conn) clientRenegotiate(deadline time.Time) error {
	clientRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	var localCID []byte
	if c.cidNegotiated {
		localCID = c.localCID
	}
	chMsg := hsMessage{typ: hsClientHello, seq: c.sendSeq,
		body: buildClientHelloCfg(clientRandom, nil, []uint16{c.suite}, c.cfg, nil,
			c.serverName, localCID, c.prevClientFinished)}
	c.sendSeq++
	transcript := append([]byte(nil), chMsg.canonical()...)
	chFlight := c.handshakeFlight([]hsMessage{chMsg}, c.writeEpoch)
	if err := c.sendFlight(chFlight); err != nil {
		return err
	}
	c.lastResend = time.Now()

	timer := c.newFlightTimer(deadline)
	var sh *serverHello
	for sh == nil {
		ev, err := c.next(timer, chFlight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			continue
		}
		if ev.msg.typ != hsServerHello {
			return fmt.Errorf("dtls: expected ServerHello in renegotiation, got type %d", ev.msg.typ)
		}
		parsed, err := parseServerHello(ev.msg.body)
		if err != nil {
			return err
		}
		if parsed.suite != c.suite {
			return fmt.Errorf("dtls: renegotiation changed cipher suite to %#04x", parsed.suite)
		}
		raw, ok := parsed.extensions[extRenegotiationInfo]
		if !ok {
			return errors.New("dtls: renegotiation ServerHello without renegotiation_info")
		}
		info, err := parseRenegInfo(raw)
		if err != nil {
			return err
		}
		wantInfo := append(append([]byte(nil), c.prevClientFinished...), c.prevServerFinished...)
		if subtle.ConstantTimeCompare(info, wantInfo) != 1 {
			return errors.New("dtls: renegotiation_info mismatch in ServerHello")
		}
		_, ems := parsed.extensions[extExtendedMasterSecret]
		if ems != c.ems {
			return errors.New("dtls: renegotiation changed extended master secret negotiation")
		}
		c.ocspExpected = false
		if _, err := c.applyClientExtensions(parsed); err != nil {
			return err
		}
		sh = parsed
		transcript = append(transcript, ev.msg.canonical()...)
	}
	serverRandom := sh.random

	// Server flight until ServerHelloDone.
	var serverCerts []*x509.Certificate
	var skeGroup uint16
	var skePub []byte
	gotCert, gotSKE, ocspSeen := false, false, false
	hintSeen := ""
	var certReq *certificateRequest
serverFlight:
	for {
		ev, err := c.next(timer, chFlight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsCertificate:
			raw, certs, err := parseCertificateMessage(ev.msg.body)
			if err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			if err := c.verifyServerCertificate(raw, certs); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			serverCerts, gotCert = certs, true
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
			switch {
			case isPSKSuite(c.suite):
				r := &reader{b: ev.msg.body}
				hintSeen = string(r.vec16())
				if r.err != nil {
					return fmt.Errorf("dtls: malformed ServerKeyExchange: %w", r.err)
				}
			case isDHESuite(c.suite):
				if !gotCert {
					return errors.New("dtls: ServerKeyExchange before Certificate")
				}
				pub, err := parseServerKeyExchangeDHE(ev.msg.body, serverCerts[0], clientRandom, serverRandom)
				if err != nil {
					return fmt.Errorf("%w: %v", errBadCert, err)
				}
				skePub, gotSKE = pub, true
			default:
				if !gotCert {
					return errors.New("dtls: ServerKeyExchange before Certificate")
				}
				group, pub, err := parseServerKeyExchangeECDHE(ev.msg.body, serverCerts[0], clientRandom, serverRandom)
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
				return errors.New("dtls: required OCSP staple not received in renegotiation")
			}
			break serverFlight
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d in renegotiation", ev.msg.typ)
		}
	}

	// Client flight.
	var msgs []hsMessage
	var clientCert *tls.Certificate
	if certReq != nil {
		clientCert = c.cfg.clientCertForRequest(certReq)
		certMsg := hsMessage{typ: hsCertificate, seq: c.sendSeq, body: buildCertificateMessage(clientCert)}
		c.sendSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
	}
	var premaster, ckeBody []byte
	switch {
	case isPSKSuite(c.suite):
		identity := c.cfg.Identity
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
	case isDHESuite(c.suite):
		if !gotCert || !gotSKE {
			return errors.New("dtls: DHE renegotiation without Certificate/ServerKeyExchange")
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
	default:
		if !gotCert || !gotSKE {
			return errors.New("dtls: ECDHE renegotiation without Certificate/ServerKeyExchange")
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
	cke := hsMessage{typ: hsClientKeyExchange, seq: c.sendSeq, body: ckeBody}
	c.sendSeq++
	msgs = append(msgs, cke)
	transcript = append(transcript, cke.canonical()...)
	transcriptAtCKE := append([]byte(nil), transcript...)
	newMaster := masterFromPremaster(c.suite, premaster, clientRandom, serverRandom,
		sessionHash(c.suite, transcriptAtCKE), c.ems)
	if err := c.setPendingKeys(deriveKeys(c.suite, newMaster, clientRandom, serverRandom)); err != nil {
		return err
	}
	if clientCert != nil {
		cvBody, err := buildCertificateVerify(clientCert, transcriptAtCKE, certReq.sigAlgs)
		if err != nil {
			return err
		}
		cv := hsMessage{typ: hsCertificateVerify, seq: c.sendSeq, body: cvBody}
		c.sendSeq++
		msgs = append(msgs, cv)
		transcript = append(transcript, cv.canonical()...)
	}
	fin := hsMessage{typ: hsFinished, seq: c.sendSeq,
		body: finishedVerifyData(c.suite, newMaster, true, transcript)}
	c.sendSeq++
	transcript = append(transcript, fin.canonical()...)
	clientFlight := c.handshakeFlight(msgs, c.writeEpoch)
	clientFlight = append(clientFlight, ccsRecord())
	clientFlight = append(clientFlight, c.handshakeFlight([]hsMessage{fin}, c.writeEpoch+1)...)
	if err := c.sendFlight(clientFlight); err != nil {
		return err
	}
	c.lastFlight = clientFlight
	c.lastResend = time.Now()
	c.promoteWriteKeys()

	// Server CCS + Finished at the new epoch.
	for {
		ev, err := c.next(timer, clientFlight)
		if err != nil {
			return fmt.Errorf("%w: %v", errDecrypt, err)
		}
		if ev.isCCS {
			continue
		}
		if ev.msg.typ != hsFinished {
			return fmt.Errorf("dtls: unexpected handshake type %d in renegotiation final flight", ev.msg.typ)
		}
		want := finishedVerifyData(c.suite, newMaster, false, transcript)
		if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
			return fmt.Errorf("%w: server Finished mismatch in renegotiation", errDecrypt)
		}
		c.promoteReadKeys()
		c.master = newMaster
		c.clientRandom, c.serverRandom = clientRandom, serverRandom
		c.prevClientFinished = append([]byte(nil), fin.body...)
		c.prevServerFinished = append([]byte(nil), ev.msg.body...)
		c.sessionState = nil // resumption state predates the new master secret
		return nil
	}
}

// serverRenegotiate runs the server side given the renegotiation
// ClientHello. Caller sets renegotiating.
func (c *Conn) serverRenegotiate(chMsg hsMessage, deadline time.Time) error {
	ch, err := parseClientHello(chMsg.body)
	if err != nil {
		return err
	}
	raw, ok := ch.extensions[extRenegotiationInfo]
	if !ok {
		return errors.New("dtls: renegotiation ClientHello without renegotiation_info")
	}
	info, err := parseRenegInfo(raw)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(info, c.prevClientFinished) != 1 {
		return errors.New("dtls: renegotiation_info mismatch in ClientHello")
	}
	if !suiteOffered(ch.suites, c.suite) {
		return errors.New("dtls: renegotiation ClientHello does not offer the current suite")
	}
	_, emsOffered := ch.extensions[extExtendedMasterSecret]
	if emsOffered != c.ems {
		return errors.New("dtls: renegotiation changed extended master secret negotiation")
	}
	if c.cidNegotiated {
		rawCID, ok := ch.extensions[extConnectionID]
		if !ok {
			return errors.New("dtls: renegotiation ClientHello without connection_id")
		}
		cid, err := parseConnectionID(rawCID)
		if err != nil {
			return err
		}
		if !bytes.Equal(cid, c.peerCID) {
			return errors.New("dtls: renegotiation changed the client connection ID")
		}
	}
	if raw, ok := ch.extensions[extStatusRequest]; ok && len(raw) >= 1 && raw[0] == 1 {
		c.ocspRequested = true
	} else {
		c.ocspRequested = false
	}

	serverRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	transcript := append([]byte(nil), chMsg.canonical()...)

	var exts [][2]any
	wantInfo := append(append([]byte(nil), c.prevClientFinished...), c.prevServerFinished...)
	exts = append(exts, [2]any{extRenegotiationInfo, renegInfoValue(wantInfo)})
	if c.negotiatedProtocol != "" {
		exts = append(exts, [2]any{extALPN, buildALPN([]string{c.negotiatedProtocol})})
	}
	if c.srtpSelected {
		exts = append(exts, [2]any{extUseSRTP, buildUseSRTP([]uint16{c.srtpProfile}, nil)})
	}
	if c.heartbeatOK {
		exts = append(exts, [2]any{extHeartbeat, []byte{byte(c.heartbeatMode)}})
	}
	if c.cidNegotiated {
		exts = append(exts, [2]any{extConnectionID, buildConnectionID(c.localCID)})
	}
	if c.etm {
		exts = append(exts, [2]any{extEncryptThenMAC, []byte{}})
	}
	var staple []byte
	if c.ocspRequested && isCertSuite(c.suite) {
		staple = c.cfg.ocspStapleFor()
		if len(staple) > 0 {
			exts = append(exts, [2]any{extStatusRequest, []byte{}})
		}
	}
	sh := hsMessage{typ: hsServerHello, seq: c.sendSeq,
		body: buildServerHelloExt(serverRandom, nil, c.suite, false, c.ems, exts)}
	c.sendSeq++
	msgs := []hsMessage{sh}
	transcript = append(transcript, sh.canonical()...)

	var group uint16
	var priv *ecdh.PrivateKey
	var dhePriv *big.Int
	if isCertSuite(c.suite) {
		cert, err := c.cfg.serverCertFor(c.serverName, c.suite)
		if err != nil {
			return err
		}
		if cert == nil {
			return errors.New("dtls: no usable server certificate for renegotiation")
		}
		certMsg := hsMessage{typ: hsCertificate, seq: c.sendSeq, body: buildCertificateMessage(cert)}
		c.sendSeq++
		msgs = append(msgs, certMsg)
		transcript = append(transcript, certMsg.canonical()...)
		if len(staple) == 0 && c.ocspRequested && len(cert.OCSPStaple) > 0 {
			// Staple was not promised in ServerHello; do not send
			// an unpromised CertificateStatus.
			staple = nil
		}
		if len(staple) > 0 {
			status := hsMessage{typ: hsCertificateStatus, seq: c.sendSeq, body: buildCertificateStatus(staple)}
			c.sendSeq++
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
			skeBody, err = buildServerKeyExchangeDHE(cert, pub, ch.random, serverRandom, sigAlgs)
		} else {
			groups, groupsPresent := offeredGroups(ch)
			var ok bool
			group, ok = pickGroup(groups, groupsPresent)
			if !ok {
				return errors.New("dtls: no common supported group in renegotiation")
			}
			var pub []byte
			priv, pub, err = generateECDH(group)
			if err != nil {
				return err
			}
			skeBody, err = buildServerKeyExchangeECDHE(cert, group, pub, ch.random, serverRandom, sigAlgs)
		}
		if err != nil {
			return err
		}
		ske := hsMessage{typ: hsServerKeyExchange, seq: c.sendSeq, body: skeBody}
		c.sendSeq++
		msgs = append(msgs, ske)
		transcript = append(transcript, ske.canonical()...)
	} else if c.cfg.Identity != "" {
		hint := []byte(c.cfg.Identity)
		body := make([]byte, 2+len(hint))
		binary.BigEndian.PutUint16(body[0:2], uint16(len(hint)))
		copy(body[2:], hint)
		ske := hsMessage{typ: hsServerKeyExchange, seq: c.sendSeq, body: body}
		c.sendSeq++
		msgs = append(msgs, ske)
		transcript = append(transcript, ske.canonical()...)
	}
	if c.cfg.ClientAuth != tls.NoClientCert {
		cr := hsMessage{typ: hsCertificateRequest, seq: c.sendSeq,
			body: buildCertificateRequest(c.cfg.ClientCAs)}
		c.sendSeq++
		msgs = append(msgs, cr)
		transcript = append(transcript, cr.canonical()...)
	}
	shd := hsMessage{typ: hsServerHelloDone, seq: c.sendSeq}
	c.sendSeq++
	msgs = append(msgs, shd)
	transcript = append(transcript, shd.canonical()...)
	serverFlight := c.handshakeFlight(msgs, c.writeEpoch)
	if err := c.sendFlight(serverFlight); err != nil {
		return err
	}
	c.lastResend = time.Now()

	// Client flight.
	timer := c.newFlightTimer(deadline)
	var transcriptAtCKE []byte
	var clientLeaf *x509.Certificate
	var newMaster []byte
	certMsgSeen, certVerifySeen := false, false
	for {
		ev, err := c.next(timer, serverFlight)
		if err != nil {
			return err
		}
		if ev.isCCS {
			continue
		}
		switch ev.msg.typ {
		case hsCertificate:
			if c.cfg.ClientAuth == tls.NoClientCert {
				return errors.New("dtls: unexpected client Certificate in renegotiation")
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
			switch {
			case isPSKSuite(c.suite):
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
			case isDHESuite(c.suite):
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
			default:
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
			newMaster = masterFromPremaster(c.suite, premaster, ch.random, serverRandom,
				sessionHash(c.suite, transcriptAtCKE), c.ems)
			if err := c.setPendingKeys(deriveKeys(c.suite, newMaster, ch.random, serverRandom)); err != nil {
				return err
			}
		case hsCertificateVerify:
			if clientLeaf == nil || transcriptAtCKE == nil {
				return errors.New("dtls: CertificateVerify out of order in renegotiation")
			}
			if err := verifyCertificateVerify(ev.msg.body, clientLeaf, transcriptAtCKE); err != nil {
				return fmt.Errorf("%w: %v", errBadCert, err)
			}
			certVerifySeen = true
			transcript = append(transcript, ev.msg.canonical()...)
		case hsFinished:
			if newMaster == nil {
				return errors.New("dtls: Finished before ClientKeyExchange in renegotiation")
			}
			if c.cfg.ClientAuth != tls.NoClientCert && !certMsgSeen {
				return fmt.Errorf("%w: client certificate required but no Certificate message", errBadCert)
			}
			if clientLeaf != nil && !certVerifySeen {
				return fmt.Errorf("%w: client certificate without CertificateVerify", errBadCert)
			}
			want := finishedVerifyData(c.suite, newMaster, true, transcript)
			if subtle.ConstantTimeCompare(ev.msg.body, want) != 1 {
				return fmt.Errorf("%w: client Finished mismatch in renegotiation", errDecrypt)
			}
			transcript = append(transcript, ev.msg.canonical()...)
			c.promoteReadKeys()
			fin := hsMessage{typ: hsFinished, seq: c.sendSeq,
				body: finishedVerifyData(c.suite, newMaster, false, transcript)}
			c.sendSeq++
			finalFlight := flight{ccsRecord()}
			finalFlight = append(finalFlight, c.handshakeFlight([]hsMessage{fin}, c.writeEpoch+1)...)
			if err := c.sendFlight(finalFlight); err != nil {
				return err
			}
			c.lastFlight = finalFlight
			c.lastResend = time.Now()
			c.promoteWriteKeys()
			c.master = newMaster
			c.clientRandom, c.serverRandom = ch.random, serverRandom
			c.prevClientFinished = append([]byte(nil), ev.msg.body...)
			c.prevServerFinished = append([]byte(nil), fin.body...)
			c.sessionState = nil
			return nil
		default:
			return fmt.Errorf("dtls: unexpected handshake type %d in renegotiation", ev.msg.typ)
		}
	}
}
