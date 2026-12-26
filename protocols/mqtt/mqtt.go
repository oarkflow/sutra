// Package mqtt is an MQTT 3.1.1 and MQTT 5.0 broker subset: CONNECT/
// CONNACK (v5 properties and reason codes), PUBLISH QoS 0/1/2 with the
// full QoS 2 PUBLISH/PUBREC/PUBREL/PUBCOMP handshake in both directions
// (delivery at min(publish, subscription) QoS), SUBSCRIBE/SUBACK with
// v5 subscription options (No Local, Retain As Published, Retain
// Handling), UNSUBSCRIBE/UNSUBACK, PINGREQ/PINGRESP, DISCONNECT with
// v5 reason codes (including 0x04 Disconnect with Will Message), +/#
// wildcard routing, retained messages, last will (QoS, retain, v5 will
// delay interval, capped by session expiry as the spec requires, and
// will properties), persistent sessions (v3
// clean_session=false; v5 clean_start=false plus session expiry
// interval, with subscriptions and queued QoS 1/2 messages surviving
// reconnect and the session-present flag set), topic aliases in both
// directions, message expiry interval (retained/queued/inflight
// messages are dropped once expired), user properties and other v5
// publish properties passed through to subscribers and to the handler
// Interaction Metadata, username/password authentication via
// Options.CheckAuth, enhanced authentication with auth methods
// "SCRAM-SHA-256" and "SCRAM-SHA-256-PLUS" (AUTH challenge/response,
// Options.SCRAMCredentials; PLUS requires channel binding —
// tls-unique or tls-server-end-point over TLS — and client-initiated
// re-authentication via AUTH 0x19 is supported; other methods are
// refused with CONNACK 0x8C), shared subscriptions
// ($share/<group>/<filter>, exactly one group member per message,
// round-robin preferring online members, no retained delivery),
// subscription identifiers (stored per subscription, delivered in
// PUBLISH properties), keepalive enforcement (disconnect at 1.5x the
// negotiated keepalive), and maximum packet size enforcement
// (Options.MaxPacketSize, advertised to v5 clients).
//
// TLS: set Options.TLSConfig or use ServeTLS (mqtts). Persistence:
// Options.Store snapshots persistent sessions (including inbound
// QoS 2 state and inbound topic aliases), retained messages and
// wills (in-memory by default; NewFileStore for atomic JSON file
// storage), loaded at startup — see store.go for exactly what is
// and is not persisted.
//
// Not included / not claimed: full MQTT 5 compliance,
// server-initiated re-authentication (MQTT 5 re-authentication is
// client-initiated; the server cannot demand it), flow-control beyond Receive
// Maximum accounting. Deliveries larger than a v5 client's declared
// Maximum Packet Size are dropped rather than sent. Offline queues
// are bounded (Options.MaxQueuedMessages, oldest dropped).
package mqtt

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

const Definition = `protocol mqtt {
  version "3.1.1/5.0" tier "B" oracle "mosquitto"
  bearer tcp
  security none
  framing fixed_header { type: bits(4), flags: bits(4), length: varint }
  session { await_connect -- CONNECT --> connected }
  map PUBLISH -> pubsub.publish(topic, payload, qos, retain)
  map SUBSCRIBE -> pubsub.subscribe(topic_filter)
  compliance { topic_wildcards: ["+", "#"], unknown_fields: reject }
}`

const maxPacket = 4 << 20

// MQTT 5 reason codes used by this package.
const (
	reasonSuccess            = 0x00
	reasonDisconnectWithWill = 0x04
	reasonNoSubscription     = 0x11
	reasonMalformed          = 0x81
	reasonProtocolError      = 0x82
	reasonBadAuth            = 0x86
	reasonNotAuthorized      = 0x87
	reasonBadAuthMethod      = 0x8C
	reasonKeepAliveTimeout   = 0x8D
	reasonSessionTakenOver   = 0x8E
	reasonTopicFilterInvalid = 0x8F
	reasonTopicNameInvalid   = 0x90
	reasonPacketIDNotFound   = 0x92
	reasonReceiveMaxExceeded = 0x93
	reasonTopicAliasInvalid  = 0x94
	reasonPacketTooLarge     = 0x95
	reasonSharedSubNotSupp   = 0x9E
)

// Options configures a broker started with ServeWithOptions. The zero
// value matches Serve.
type Options struct {
	// CheckAuth, when non-nil, is called with the CONNECT username and
	// password (empty strings when absent). Returning false refuses the
	// connection (v3 CONNACK return code 4, v5 reason 0x86).
	CheckAuth func(user, pass string) bool
	// MaxPacketSize bounds the remaining length of any inbound packet.
	// Zero means the default of 4 MiB. Advertised to MQTT 5 clients as
	// Maximum Packet Size in CONNACK; oversize packets disconnect the
	// sender (v5 DISCONNECT reason 0x95).
	MaxPacketSize int
	// TopicAliasMaximum is the inbound topic alias limit advertised to
	// MQTT 5 clients. Zero means the default of 16; set
	// DisableTopicAliases to advertise 0 instead.
	TopicAliasMaximum   uint16
	DisableTopicAliases bool
	// ReceiveMaximum bounds in-flight inbound QoS 2 publishes per
	// client and is advertised in CONNACK. Zero means 65535.
	ReceiveMaximum uint16
	// MaxQueuedMessages bounds each offline session queue (oldest
	// dropped). Zero means 1000.
	MaxQueuedMessages int
	// TLSConfig, when non-nil, serves mqtts (TLS) instead of plain TCP.
	TLSConfig *tls.Config
	// Store persists persistent sessions and retained messages across
	// restarts. Nil means a fresh in-memory store (no durability).
	Store Store
	// SCRAMCredentials maps username -> password for enhanced
	// authentication with auth methods "SCRAM-SHA-256" /
	// "SCRAM-SHA-256-PLUS" (channel binding). When empty,
	// enhanced auth is refused (CONNACK 0x8C). Passwords are held in
	// memory as given; the salted key is derived per attempt.
	SCRAMCredentials map[string]string
}

// pendingWill is a delayed will counting down to publication;
// reconnecting with the same client id cancels it.
type pendingWill struct {
	timer     *time.Timer
	w         *will
	username  string
	publishAt time.Time
}

type broker struct {
	mu           sync.Mutex
	clients      map[*conn]bool
	retained     map[string]*msg
	sessions     map[string]*session
	pendingWills map[string]*pendingWill
	// tlsCerts records the certificate presented to each TLS
	// connection (keyed by underlying conn) for SCRAM
	// tls-server-end-point channel binding, which the server
	// cannot otherwise learn from crypto/tls.
	tlsCerts     map[net.Conn]*tls.Certificate
	handler      kernel.Handler
	opts         Options
	nextClientID uint64
	store        Store
	shareRR      map[string]uint64 // shared-subscription round-robin counters
}

func (b *broker) maxPacketSize() int {
	if b.opts.MaxPacketSize > 0 {
		return b.opts.MaxPacketSize
	}
	return maxPacket
}
func (b *broker) aliasMaximum() uint16 {
	if b.opts.DisableTopicAliases {
		return 0
	}
	if b.opts.TopicAliasMaximum > 0 {
		return b.opts.TopicAliasMaximum
	}
	return 16
}
func (b *broker) receiveMaximum() uint16 {
	if b.opts.ReceiveMaximum > 0 {
		return b.opts.ReceiveMaximum
	}
	return 65535
}
func (b *broker) maxQueued() int {
	if b.opts.MaxQueuedMessages > 0 {
		return b.opts.MaxQueuedMessages
	}
	return 1000
}

// msg is one application message in flight through the broker.
type msg struct {
	topic    string
	payload  []byte
	qos      byte
	retain   bool
	expiryAt time.Time // zero: never expires
	// expiryInterval, when set (will messages), is resolved into
	// expiryAt at publication time.
	expiryInterval    uint32
	hasExpiryInterval bool
	user              []userProp
	contentType       string
	hasContent        bool
	responseTopic     string
	hasResponse       bool
	correlation       []byte
	payloadFormat     *byte
	fromID            string
	fromUsername      string
	fromSession       *session
	isWill            bool
}

// remainingExpiry is the whole seconds until expiry, rounded up so a
// freshly published message reports its full interval.
func remainingExpiry(m *msg) uint32 {
	d := time.Until(m.expiryAt)
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - 1) / time.Second)
}

func (m *msg) expired(now time.Time) bool {
	return !m.expiryAt.IsZero() && !now.Before(m.expiryAt)
}

type sub struct {
	filter         string // as subscribed, incl. any $share/group/ prefix
	realFilter     string // filter without the $share/group/ prefix
	sharedGroup    string // "" for ordinary subscriptions
	qos            byte
	noLocal        bool
	rap            bool // retain as published
	retainHandling byte
	subID          uint32 // subscription identifier, 0 = none
}

// outbound is one delivery of a msg to one session.
type outbound struct {
	m          *msg
	qos        byte
	retainFlag bool
	pid        uint16
	state      int // 0 queued, 1 awaiting PUBACK/PUBREC, 2 awaiting PUBCOMP
	subIDs     []uint32
}

type session struct {
	id        string
	subs      map[string]*sub
	queue     []*outbound
	inflight  map[uint16]*outbound
	inbound2  map[uint16]*msg
	aliasesIn map[uint16]string // inbound topic aliases, persisted
	nextPID   uint16
	conn      *conn
	expiry    uint32 // seconds after disconnect; valid unless never/discard
	never     bool   // session never expires (v3 persistent, v5 0xFFFFFFFF)
	discard   bool   // drop session at disconnect (clean / expiry 0)
	expiresAt time.Time
	timer     *time.Timer
}

func (s *session) allocPIDLocked() uint16 {
	for {
		s.nextPID++
		if s.nextPID == 0 {
			s.nextPID = 1
		}
		if _, used := s.inflight[s.nextPID]; !used {
			return s.nextPID
		}
	}
}

type will struct {
	m     *msg
	delay uint32
}

type conn struct {
	nc     net.Conn
	wmu    sync.Mutex
	dmu    sync.Mutex // serializes outbound publish encoding (aliases)
	broker *broker

	id        string
	username  string
	version   int // 4 or 5
	keepalive uint16
	connected bool
	session   *session
	will      *will

	aliasesIn   map[uint16]string
	aliasesOut  map[string]uint16
	nextAlias   uint16
	aliasMaxOut uint16 // client's Topic Alias Maximum
	maxPktOut   uint32 // client's Maximum Packet Size, 0 = unlimited
	receiveMax  uint16 // client's Receive Maximum

	auth           *authState // enhanced auth in progress (not yet connected)
	reauth         *authState // re-authentication in progress (connected)
	authFinal      []byte     // SCRAM server-final for CONNACK auth-data
	authMethodUsed string     // enhanced-auth method from CONNECT, "" if none

	graceful       bool // DISCONNECT received (will suppressed)
	willOnDisc     bool // DISCONNECT reason 0x04
	superseded     bool // session taken over by a newer connection
	disconnectSent bool
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeTLS is ServeWithOptions with Options.TLSConfig set from cfg.
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg})
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	store := opts.Store
	if store == nil {
		store = NewMemoryStore()
	}
	state, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("mqtt: load store: %w", err)
	}
	b := &broker{
		clients:      map[*conn]bool{},
		retained:     map[string]*msg{},
		sessions:     map[string]*session{},
		pendingWills: map[string]*pendingWill{},
		tlsCerts:     map[net.Conn]*tls.Certificate{},
		handler:      h,
		opts:         opts,
		store:        store,
		shareRR:      map[string]uint64{},
	}
	b.loadState(state)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if opts.TLSConfig != nil {
		ln = tls.NewListener(ln, b.tlsConfig(opts.TLSConfig))
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			c := &conn{nc: nc, broker: b, receiveMax: 65535}
			b.mu.Lock()
			b.clients[c] = true
			b.mu.Unlock()
			go c.serve()
		}
	}()
	return ln, nil
}

// tlsConfig wraps the caller's TLS config so the certificate
// presented on each connection is recorded for SCRAM
// tls-server-end-point channel binding. Certificate selection is
// otherwise unchanged: a caller GetCertificate wins; otherwise the
// first configured certificate supporting the ClientHello is used.
func (b *broker) tlsConfig(orig *tls.Config) *tls.Config {
	cfg := orig.Clone()
	origGet := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		var cert *tls.Certificate
		var err error
		if origGet != nil {
			cert, err = origGet(hello)
			if err != nil {
				return nil, err
			}
		}
		if cert == nil {
			for i := range cfg.Certificates {
				if hello.SupportsCertificate(&cfg.Certificates[i]) == nil {
					cert = &cfg.Certificates[i]
					break
				}
			}
			if cert == nil && len(cfg.Certificates) > 0 {
				cert = &cfg.Certificates[0]
			}
		}
		if cert != nil && hello.Conn != nil {
			b.mu.Lock()
			b.tlsCerts[hello.Conn] = cert
			b.mu.Unlock()
		}
		return cert, nil
	}
	return cfg
}

// scheduleWillLocked registers a delayed will for publication at
// publishAt, replacing any pending will for the client. Caller holds
// b.mu (loadState runs before the broker serves, which also counts).
func (b *broker) scheduleWillLocked(id, username string, w *will, publishAt time.Time) {
	if old, ok := b.pendingWills[id]; ok {
		old.timer.Stop()
	}
	pw := &pendingWill{w: w, username: username, publishAt: publishAt}
	delay := time.Until(publishAt)
	if delay < 0 {
		delay = 0
	}
	pw.timer = time.AfterFunc(delay, func() {
		b.mu.Lock()
		if b.pendingWills[id] != pw {
			b.mu.Unlock()
			return // cancelled or replaced
		}
		delete(b.pendingWills, id)
		b.persistLocked() // will no longer pending in the store
		b.mu.Unlock()
		if w.m.hasExpiryInterval {
			w.m.expiryAt = time.Now().Add(time.Duration(w.m.expiryInterval) * time.Second)
		}
		b.publishMsg(w.m)
	})
	b.pendingWills[id] = pw
}

// TopicMatch reports whether an MQTT topic filter (+/#) matches a topic.
// A filter starting with a wildcard does not match topics beginning
// with '$' (MQTT-4.7.2-1).
func TopicMatch(filter, topic string) bool {
	if strings.HasPrefix(topic, "$") && (strings.HasPrefix(filter, "+") || strings.HasPrefix(filter, "#")) {
		return false
	}
	fp := strings.Split(filter, "/")
	tp := strings.Split(topic, "/")
	for i, f := range fp {
		if f == "#" {
			return i == len(fp)-1
		}
		if i >= len(tp) {
			return false
		}
		if f != "+" && f != tp[i] {
			return false
		}
	}
	return len(fp) == len(tp)
}

func validFilter(f string) bool {
	if f == "" || len(f) > 65535 {
		return false
	}
	parts := strings.Split(f, "/")
	for i, p := range parts {
		if strings.Contains(p, "#") && (p != "#" || i != len(parts)-1) {
			return false
		}
		if strings.Contains(p, "+") && p != "+" {
			return false
		}
	}
	return true
}

func validTopicName(t string) bool {
	return t != "" && !strings.ContainsAny(t, "+#")
}

func readPacket(r *bufio.Reader) (byte, []byte, error) {
	return readPacketLimit(r, maxPacket)
}

func readPacketLimit(r *bufio.Reader, limit int) (byte, []byte, error) {
	b0, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	length, mult := 0, 1
	for i := 0; ; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		length += int(b&0x7F) * mult
		if length > limit {
			return 0, nil, kernel.ErrTooLarge
		}
		if b&0x80 == 0 {
			break
		}
		if i == 3 {
			return 0, nil, kernel.ErrMalformed
		}
		mult *= 128
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return b0, body, nil
}

func writePacket(w io.Writer, b0 byte, body []byte) error {
	hdr := []byte{b0}
	hdr = append(hdr, encodeVarint(uint32(len(body)))...)
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func (c *conn) send(b0 byte, body []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.nc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	writePacket(c.nc, b0, body)
	c.nc.SetWriteDeadline(time.Time{})
}

// sendDisconnect sends a server DISCONNECT (MQTT 5 only), best effort.
func (c *conn) sendDisconnect(reason byte) {
	if c.version != 5 || c.disconnectSent {
		return
	}
	c.disconnectSent = true
	var pw propWriter
	body := append([]byte{reason}, pw.bytes()...)
	c.send(0xE0, body)
}

type reader struct {
	b   []byte
	pos int
	err error
}

func (r *reader) u8() byte {
	if r.pos >= len(r.b) {
		r.err = kernel.ErrMalformed
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}
func (r *reader) u16() uint16 {
	if r.pos+2 > len(r.b) {
		r.err = kernel.ErrMalformed
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.pos:])
	r.pos += 2
	return v
}
func (r *reader) str() string {
	n := int(r.u16())
	if r.err != nil || r.pos+n > len(r.b) {
		r.err = kernel.ErrMalformed
		return ""
	}
	s := string(r.b[r.pos : r.pos+n])
	r.pos += n
	return s
}
func (r *reader) bytes() []byte {
	n := int(r.u16())
	if r.err != nil || r.pos+n > len(r.b) {
		r.err = kernel.ErrMalformed
		return nil
	}
	v := append([]byte(nil), r.b[r.pos:r.pos+n]...)
	r.pos += n
	return v
}

func encodeStr(s string) []byte {
	out := make([]byte, 2+len(s))
	binary.BigEndian.PutUint16(out, uint16(len(s)))
	copy(out[2:], s)
	return out
}

var ErrNotConnected = errors.New("mqtt: not connected")

type pendingSend struct {
	c           *conn
	ob          *outbound
	checkExpiry bool
	dup         bool
}

// publishMsg routes one application message to matching sessions,
// updates the retained store, and notifies the handler.
func (b *broker) publishMsg(m *msg) {
	b.mu.Lock()
	retainedChanged := false
	if m.retain {
		retainedChanged = true
		if len(m.payload) == 0 {
			delete(b.retained, m.topic)
		} else {
			b.retained[m.topic] = m
		}
	}
	// One candidate delivery per session (ordinary subscriptions) and
	// per shared-subscription group. A session matching through
	// several subscriptions gets the best QoS and every matching
	// subscription identifier.
	type candidate struct {
		sess       *session
		qos        int
		retainFlag bool
		subIDs     []uint32
	}
	merge := func(c *candidate, sb *sub) {
		q := int(m.qos)
		if int(sb.qos) < q {
			q = int(sb.qos)
		}
		if q > c.qos {
			c.qos = q
			c.retainFlag = sb.rap && m.retain
		}
		if sb.subID != 0 {
			found := false
			for _, id := range c.subIDs {
				if id == sb.subID {
					found = true
				}
			}
			if !found {
				c.subIDs = append(c.subIDs, sb.subID)
			}
		}
	}
	var candidates []*candidate
	shared := map[string]map[*session]*candidate{} // group -> session -> candidate
	for _, sess := range b.sessions {
		var normal *candidate
		for _, sb := range sess.subs {
			if sb.noLocal && m.fromSession == sess {
				continue
			}
			if sb.sharedGroup != "" {
				if !TopicMatch(sb.realFilter, m.topic) {
					continue
				}
				bySession := shared[sb.sharedGroup]
				if bySession == nil {
					bySession = map[*session]*candidate{}
					shared[sb.sharedGroup] = bySession
				}
				c := bySession[sess]
				if c == nil {
					c = &candidate{sess: sess, qos: -1}
					bySession[sess] = c
				}
				merge(c, sb)
				continue
			}
			if !TopicMatch(sb.filter, m.topic) {
				continue
			}
			if normal == nil {
				normal = &candidate{sess: sess, qos: -1}
			}
			merge(normal, sb)
		}
		if normal != nil && normal.qos >= 0 {
			candidates = append(candidates, normal)
		}
	}
	// Shared subscriptions: exactly one member per group receives the
	// message, round-robin, preferring online members; if every member
	// is offline the chosen one queues it (QoS 1/2).
	var groups []string
	for g := range shared {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		var online, all []*candidate
		for _, c := range shared[g] {
			if c.qos < 0 {
				continue
			}
			all = append(all, c)
			if c.sess.conn != nil {
				online = append(online, c)
			}
		}
		pool := online
		if len(pool) == 0 {
			pool = all
		}
		if len(pool) == 0 {
			continue
		}
		sort.Slice(pool, func(i, j int) bool { return pool[i].sess.id < pool[j].sess.id })
		b.shareRR[g]++
		candidates = append(candidates, pool[(b.shareRR[g]-1)%uint64(len(pool))])
	}

	var sends []pendingSend
	queued := false
	for _, c := range candidates {
		sess := c.sess
		ob := &outbound{m: m, qos: byte(c.qos), retainFlag: c.retainFlag, subIDs: c.subIDs}
		if sess.conn != nil && (ob.qos == 0 || len(sess.inflight) < int(sess.conn.receiveMax)) {
			if ob.qos > 0 {
				ob.pid = sess.allocPIDLocked()
				ob.state = 1
				sess.inflight[ob.pid] = ob
			}
			sends = append(sends, pendingSend{c: sess.conn, ob: ob})
		} else if ob.qos > 0 {
			// Offline (or flow-control full): queue QoS 1/2 only.
			if len(sess.queue) >= b.maxQueued() {
				sess.queue = sess.queue[1:]
			}
			sess.queue = append(sess.queue, ob)
			queued = true
		}
		// Offline QoS 0 deliveries are dropped, per spec.
	}
	if retainedChanged || queued {
		b.persistLocked()
	}
	h := b.handler
	b.mu.Unlock()
	for _, ps := range sends {
		ps.c.deliverOutbound(ps.ob, ps.checkExpiry, ps.dup)
	}
	if h != nil {
		md := map[string]string{
			"mqtt.qos":       strconv.Itoa(int(m.qos)),
			"mqtt.retain":    strconv.FormatBool(m.retain),
			"mqtt.client_id": m.fromID,
		}
		if m.fromUsername != "" {
			md["mqtt.username"] = m.fromUsername
		}
		if m.isWill {
			md["mqtt.will"] = "true"
		}
		if !m.expiryAt.IsZero() {
			md["mqtt.message_expiry"] = strconv.FormatInt(int64(remainingExpiry(m)), 10)
		}
		if m.hasContent {
			md["mqtt.content_type"] = m.contentType
		}
		if m.hasResponse {
			md["mqtt.response_topic"] = m.responseTopic
		}
		for _, u := range m.user {
			md[u.key] = u.value
		}
		principal := m.fromUsername
		if principal == "" {
			principal = m.fromID
		}
		h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "mqtt", Kind: kernel.KindPubSub, Operation: "pubsub.publish",
			Target: m.topic, Body: m.payload, Metadata: md, Principal: principal,
		})
	}
}

// deliverOutbound encodes and writes one PUBLISH to this connection,
// applying topic-alias assignment, message expiry (when checkExpiry)
// and the client's Maximum Packet Size.
func (c *conn) deliverOutbound(ob *outbound, checkExpiry, dup bool) {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if checkExpiry && ob.m.expired(time.Now()) {
		c.broker.dropInflight(c.session, ob)
		return
	}
	topic := ob.m.topic
	var pw propWriter
	if c.version == 5 {
		if c.aliasMaxOut > 0 {
			if alias, ok := c.aliasesOut[topic]; ok {
				topic = ""
				pw.u16Prop(propTopicAlias, alias)
			} else if c.nextAlias < c.aliasMaxOut {
				c.nextAlias++
				if c.aliasesOut == nil {
					c.aliasesOut = map[string]uint16{}
				}
				c.aliasesOut[ob.m.topic] = c.nextAlias
				pw.u16Prop(propTopicAlias, c.nextAlias)
			}
		}
		if !ob.m.expiryAt.IsZero() {
			pw.u32Prop(propMessageExpiry, remainingExpiry(ob.m))
		}
		if ob.m.payloadFormat != nil {
			pw.byteProp(propPayloadFormat, *ob.m.payloadFormat)
		}
		if ob.m.hasContent {
			pw.strProp(propContentType, ob.m.contentType)
		}
		if ob.m.hasResponse {
			pw.strProp(propResponseTopic, ob.m.responseTopic)
		}
		if ob.m.correlation != nil {
			pw.binProp(propCorrelationData, ob.m.correlation)
		}
		for _, id := range ob.subIDs {
			pw.varintProp(propSubscriptionID, id)
		}
		pw.userProps(ob.m.user)
	}
	body := encodeStr(topic)
	if ob.qos > 0 {
		body = append(body, byte(ob.pid>>8), byte(ob.pid))
	}
	if c.version == 5 {
		body = append(body, pw.bytes()...)
	}
	body = append(body, ob.m.payload...)
	if c.maxPktOut > 0 && uint32(len(body)+5) > c.maxPktOut {
		// Must not send a packet larger than the client's declared
		// Maximum Packet Size; the delivery is dropped.
		c.broker.dropInflight(c.session, ob)
		return
	}
	b0 := byte(0x30) | ob.qos<<1
	if ob.retainFlag {
		b0 |= 0x1
	}
	if dup && ob.qos > 0 {
		b0 |= 0x8
	}
	c.send(b0, body)
}

func (b *broker) dropInflight(s *session, ob *outbound) {
	if s == nil || ob.pid == 0 {
		return
	}
	b.mu.Lock()
	if s.inflight[ob.pid] == ob {
		delete(s.inflight, ob.pid)
	}
	b.mu.Unlock()
}

// drainQueue sends queued deliveries while the session is online and
// flow control allows.
func (b *broker) drainQueue(s *session) {
	for {
		b.mu.Lock()
		if s.conn == nil || len(s.queue) == 0 ||
			(s.queue[0].qos > 0 && len(s.inflight) >= int(s.conn.receiveMax)) {
			b.mu.Unlock()
			return
		}
		ob := s.queue[0]
		s.queue = s.queue[1:]
		c := s.conn
		if ob.qos > 0 {
			ob.pid = s.allocPIDLocked()
			ob.state = 1
			s.inflight[ob.pid] = ob
		}
		b.mu.Unlock()
		c.deliverOutbound(ob, true, false)
	}
}

// resendSession retransmits unacknowledged inflight deliveries (DUP
// PUBLISH, or PUBREL for QoS 2 awaiting PUBCOMP) then drains the queue.
func (b *broker) resendSession(s *session) {
	b.mu.Lock()
	c := s.conn
	var pids []int
	for pid := range s.inflight {
		pids = append(pids, int(pid))
	}
	sort.Ints(pids)
	type resend struct {
		ob     *outbound
		pubrel bool
	}
	var list []resend
	for _, pid := range pids {
		ob := s.inflight[uint16(pid)]
		list = append(list, resend{ob, ob.state == 2})
	}
	b.mu.Unlock()
	if c == nil {
		return
	}
	for _, r := range list {
		if r.pubrel {
			if r.ob.m.expired(time.Now()) {
				b.dropInflight(s, r.ob)
				continue
			}
			c.sendAck(0x62, r.ob.pid, reasonSuccess)
		} else {
			c.deliverOutbound(r.ob, true, true)
		}
	}
	b.drainQueue(s)
}

// sendAck sends PUBACK/PUBREC/PUBREL/PUBCOMP with a v5 reason code.
func (c *conn) sendAck(b0 byte, pid uint16, reason byte) {
	body := []byte{byte(pid >> 8), byte(pid)}
	if c.version == 5 {
		var pw propWriter
		body = append(body, reason)
		body = append(body, pw.bytes()...)
	}
	c.send(b0, body)
}

func (c *conn) serve() {
	defer c.cleanup()
	r := bufio.NewReader(c.nc)
	for {
		if c.connected && c.keepalive > 0 {
			// Disconnect if no packet arrives within 1.5x keepalive.
			d := time.Duration(float64(c.keepalive) * 1.5 * float64(time.Second))
			c.nc.SetReadDeadline(time.Now().Add(d))
		} else {
			c.nc.SetReadDeadline(time.Time{})
		}
		b0, body, err := readPacketLimit(r, c.broker.maxPacketSize())
		if err != nil {
			if c.connected && c.version == 5 {
				var nerr net.Error
				switch {
				case errors.As(err, &nerr) && nerr.Timeout():
					c.sendDisconnect(reasonKeepAliveTimeout)
				case errors.Is(err, kernel.ErrTooLarge):
					c.sendDisconnect(reasonPacketTooLarge)
				case errors.Is(err, kernel.ErrMalformed):
					c.sendDisconnect(reasonMalformed)
				}
			}
			return
		}
		if !c.dispatch(b0, body) {
			return
		}
	}
}

func (c *conn) cleanup() {
	b := c.broker
	b.mu.Lock()
	delete(b.clients, c)
	if tc, ok := c.nc.(*tls.Conn); ok {
		delete(b.tlsCerts, tc.NetConn())
	}
	if c.session != nil && c.session.conn == c {
		s := c.session
		s.conn = nil
		if s.discard {
			if b.sessions[s.id] == s {
				delete(b.sessions, s.id)
			}
		} else if !s.never && s.expiry > 0 {
			s.expiresAt = time.Now().Add(time.Duration(s.expiry) * time.Second)
			if s.timer != nil {
				s.timer.Stop()
			}
			exp := s.expiresAt
			s.timer = time.AfterFunc(time.Duration(s.expiry)*time.Second, func() {
				b.mu.Lock()
				if cur, ok := b.sessions[s.id]; ok && cur == s && s.conn == nil && !s.expiresAt.After(exp) {
					delete(b.sessions, s.id)
					b.persistLocked()
				}
				b.mu.Unlock()
			})
		}
	}
	publishWill := c.will != nil && !c.superseded && (!c.graceful || c.willOnDisc)
	var willMsg *msg
	var willDelay uint32
	if publishWill {
		willMsg = c.will.m
		willDelay = c.will.delay
		if c.session != nil {
			// Publish at will-delay or session end, whichever first.
			if c.session.discard {
				willDelay = 0
			} else if !c.session.never && c.session.expiry > 0 && c.session.expiry < willDelay {
				willDelay = c.session.expiry
			}
		}
	}
	// Schedule a delayed will under the same lock CONNECT uses to
	// cancel it, so a fast reconnect cannot slip between the cleanup
	// decision and the timer being registered. Registering before
	// the snapshot persists it with its publication deadline.
	if willMsg != nil && willDelay > 0 {
		b.scheduleWillLocked(c.id, c.username, c.will,
			time.Now().Add(time.Duration(willDelay)*time.Second))
	}
	if c.session != nil || willMsg != nil {
		b.persistLocked()
	}
	b.mu.Unlock()
	c.nc.Close()
	if willMsg != nil && willDelay == 0 {
		if willMsg.hasExpiryInterval {
			willMsg.expiryAt = time.Now().Add(time.Duration(willMsg.expiryInterval) * time.Second)
		}
		b.publishMsg(willMsg)
	}
}

// dispatch handles one packet; false means close the connection.
func (c *conn) dispatch(b0 byte, body []byte) bool {
	ptype := b0 >> 4
	flags := b0 & 0x0F
	if ptype == 1 { // CONNECT
		if c.connected || c.auth != nil || flags != 0 {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		return c.handleConnect(body)
	}
	if ptype == 15 && c.auth != nil { // AUTH: enhanced-auth exchange
		return c.handleAuthPacket(flags, body)
	}
	if ptype == 15 && c.connected { // AUTH: re-authentication (0x19)
		return c.handleReauthPacket(flags, body)
	}
	if !c.connected {
		return false
	}
	switch ptype {
	case 3: // PUBLISH
		return c.handlePublish(flags, body)
	case 4: // PUBACK
		return c.handleAck(body, false)
	case 5: // PUBREC
		return c.handlePubrec(body)
	case 6: // PUBREL
		if flags != 0x2 {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		return c.handlePubrel(body)
	case 7: // PUBCOMP
		return c.handleAck(body, true)
	case 8: // SUBSCRIBE
		if flags != 0x2 {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		return c.handleSubscribe(body)
	case 10: // UNSUBSCRIBE
		if flags != 0x2 {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		return c.handleUnsubscribe(body)
	case 12: // PINGREQ
		if flags != 0 || len(body) != 0 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		c.send(0xD0, nil)
		return true
	case 14: // DISCONNECT
		return c.handleDisconnect(body)
	case 15: // AUTH handled above; unreachable when connected.
		c.sendDisconnect(reasonProtocolError)
		return false
	default:
		c.sendDisconnect(reasonProtocolError)
		return false
	}
}

// sendConnackError refuses a CONNECT. reason is the v5 reason code,
// rc the v3 return code.
func (c *conn) sendConnackError(reason, rc byte) {
	if c.version == 5 {
		var pw propWriter
		c.send(0x20, append([]byte{0, reason}, pw.bytes()...))
	} else {
		c.send(0x20, []byte{0, rc})
	}
}

func (c *conn) handleConnect(body []byte) bool {
	rd := &reader{b: body}
	proto := rd.str()
	level := rd.u8()
	cflags := rd.u8()
	keepalive := rd.u16()
	if rd.err != nil {
		return false
	}
	if proto != "MQTT" {
		return false // MQTT-3.1.2-1: close without CONNACK
	}
	if level != 4 && level != 5 {
		c.send(0x20, []byte{0, 1}) // unacceptable protocol version
		return false
	}
	c.version = int(level)
	c.keepalive = keepalive
	clean := cflags&0x02 != 0
	willFlag := cflags&0x04 != 0
	willQoS := (cflags >> 3) & 0x3
	willRetain := cflags&0x20 != 0
	hasPassword := cflags&0x40 != 0
	hasUsername := cflags&0x80 != 0
	if cflags&0x01 != 0 || willQoS == 3 || (!willFlag && (willQoS != 0 || willRetain)) ||
		(c.version == 4 && hasPassword && !hasUsername) {
		c.sendConnackError(reasonMalformed, 1)
		return false
	}

	var cp *props
	if c.version == 5 {
		p, err := parseProps(rd)
		if err != nil {
			c.sendConnackError(reasonMalformed, 1)
			return false
		}
		cp = p
		if err := cp.checkAllowed(propSessionExpiry, propAuthMethod, propAuthData,
			propRequestProblem, propRequestResponse, propReceiveMaximum,
			propTopicAliasMax, propMaximumPacket, propUserProperty); err != nil {
			c.sendConnackError(reasonMalformed, 1)
			return false
		}
		if (cp.receiveMaximum != nil && *cp.receiveMaximum == 0) ||
			(cp.maximumPacket != nil && *cp.maximumPacket == 0) ||
			(cp.requestProblem != nil && *cp.requestProblem > 1) ||
			(cp.requestResponse != nil && *cp.requestResponse > 1) {
			c.sendConnackError(reasonMalformed, 1)
			return false
		}
		if cp.receiveMaximum != nil {
			c.receiveMax = *cp.receiveMaximum
		}
		if cp.topicAliasMax != nil {
			c.aliasMaxOut = *cp.topicAliasMax
		}
		if cp.maximumPacket != nil {
			c.maxPktOut = *cp.maximumPacket
		}
	}

	clientID := rd.str()
	var w *will
	if willFlag {
		wm := &msg{qos: willQoS, retain: willRetain, isWill: true}
		var delay uint32
		if c.version == 5 {
			wp, err := parseProps(rd)
			if err != nil || wp.checkAllowed(propWillDelay, propPayloadFormat,
				propMessageExpiry, propContentType, propResponseTopic,
				propCorrelationData, propUserProperty) != nil {
				c.sendConnackError(reasonMalformed, 1)
				return false
			}
			if wp.willDelay != nil {
				delay = *wp.willDelay
			}
			wm.user = wp.user
			wm.contentType, wm.hasContent = wp.contentType, wp.hasContentType
			wm.responseTopic, wm.hasResponse = wp.responseTopic, wp.hasResponse
			wm.correlation = wp.correlation
			wm.payloadFormat = wp.payloadFormat
			if wp.messageExpiry != nil {
				wm.expiryInterval = *wp.messageExpiry
				wm.hasExpiryInterval = true
			}
		}
		wm.topic = rd.str()
		wm.payload = rd.bytes()
		if rd.err != nil || !validTopicName(wm.topic) {
			c.sendConnackError(reasonMalformed, 1)
			return false
		}
		w = &will{m: wm, delay: delay}
	}
	username, password := "", ""
	if hasUsername {
		username = rd.str()
	}
	if hasPassword {
		password = string(rd.bytes())
	}
	if rd.err != nil || rd.pos != len(body) {
		c.sendConnackError(reasonMalformed, 1)
		return false
	}

	// Enhanced authentication: SCRAM-SHA-256 via AUTH packets when
	// credentials are configured; any other method is refused.
	if cp != nil && cp.authMethod != "" {
		if (cp.authMethod != scramMethod && cp.authMethod != scramMethodPlus) ||
			len(c.broker.opts.SCRAMCredentials) == 0 {
			c.sendConnackError(reasonBadAuthMethod, 5)
			return false
		}
		if cp.authMethod == scramMethodPlus {
			if _, isTLS := c.nc.(*tls.Conn); !isTLS {
				// Channel binding needs a TLS channel to bind to.
				c.sendConnackError(reasonBadAuthMethod, 5)
				return false
			}
		}
		pc := &pendingConnect{clientID: clientID, username: username, clean: clean, cp: cp, w: w,
			authMethod: cp.authMethod}
		return c.startSCRAM(pc, cp.authData)
	}
	if check := c.broker.opts.CheckAuth; check != nil && !check(username, password) {
		c.sendConnackError(reasonBadAuth, 4)
		return false
	}
	return c.finishConnect(&pendingConnect{
		clientID: clientID, username: username, clean: clean, cp: cp, w: w,
	})
}

// finishConnect establishes the session and sends CONNACK. It runs
// directly after CONNECT, or after enhanced auth succeeds.
func (c *conn) finishConnect(pc *pendingConnect) bool {
	clientID, username, clean, cp, w := pc.clientID, pc.username, pc.clean, pc.cp, pc.w
	assigned := false
	if clientID == "" {
		if c.version == 4 && !clean {
			c.sendConnackError(reasonMalformed, 2) // identifier rejected
			return false
		}
		c.broker.mu.Lock()
		c.broker.nextClientID++
		clientID = fmt.Sprintf("sutra-%d", c.broker.nextClientID)
		c.broker.mu.Unlock()
		assigned = true
	}
	c.id = clientID
	c.username = username
	if w != nil {
		w.m.fromID = clientID
		w.m.fromUsername = username
	}
	c.will = w

	// Session resolution.
	b := c.broker
	b.mu.Lock()
	cancelledWill := false
	if pw, ok := b.pendingWills[clientID]; ok {
		pw.timer.Stop() // reconnect before will delay cancels the will
		delete(b.pendingWills, clientID)
		cancelledWill = true
	}
	existing := b.sessions[clientID]
	if existing != nil && existing.conn == nil && !existing.never && !existing.discard &&
		!existing.expiresAt.IsZero() && time.Now().After(existing.expiresAt) {
		delete(b.sessions, clientID)
		existing = nil
	}
	sessionPresent := false
	var sess *session
	var takeover *conn
	if clean || existing == nil {
		if existing != nil && existing.conn != nil {
			takeover = existing.conn
		}
		sess = &session{
			id: clientID, subs: map[string]*sub{},
			inflight: map[uint16]*outbound{}, inbound2: map[uint16]*msg{},
			aliasesIn: map[uint16]string{},
		}
		b.sessions[clientID] = sess
	} else {
		sess = existing
		sessionPresent = true
		if sess.conn != nil && sess.conn != c {
			takeover = sess.conn
		}
		if sess.timer != nil {
			sess.timer.Stop()
			sess.timer = nil
		}
		sess.expiresAt = time.Time{}
	}
	// Expiry semantics for this connection.
	if c.version == 4 {
		if clean {
			sess.discard, sess.never, sess.expiry = true, false, 0
		} else {
			sess.discard, sess.never, sess.expiry = false, true, 0
		}
	} else {
		var exp uint32
		if cp != nil && cp.sessionExpiry != nil {
			exp = *cp.sessionExpiry
		}
		switch {
		case exp == 0:
			sess.discard, sess.never, sess.expiry = true, false, 0
		case exp == 0xFFFFFFFF:
			sess.discard, sess.never, sess.expiry = false, true, exp
		default:
			sess.discard, sess.never, sess.expiry = false, false, exp
		}
	}
	if takeover != nil {
		takeover.superseded = true
		takeover.graceful = true // server DISCONNECT: will suppressed
	}
	if sess.aliasesIn == nil {
		sess.aliasesIn = map[uint16]string{}
	}
	sess.conn = c
	c.session = sess
	c.aliasesIn = sess.aliasesIn // restored inbound aliases (persisted)
	c.authMethodUsed = pc.authMethod
	c.connected = true
	if !sess.discard || cancelledWill || w != nil {
		// Persist session state, the cancelled pending will, and
		// this connection's will (restart = ungraceful disconnect).
		b.persistLocked()
	}
	b.mu.Unlock()

	if takeover != nil {
		takeover.sendDisconnect(reasonSessionTakenOver)
		takeover.nc.Close()
	}

	// CONNACK.
	if c.version == 5 {
		var pw propWriter
		if sess.never {
			pw.u32Prop(propSessionExpiry, 0xFFFFFFFF)
		} else if sess.expiry > 0 {
			pw.u32Prop(propSessionExpiry, sess.expiry)
		}
		pw.u16Prop(propReceiveMaximum, b.receiveMaximum())
		pw.byteProp(propMaximumQoS, 2)
		pw.byteProp(propRetainAvailable, 1)
		pw.u32Prop(propMaximumPacket, uint32(b.maxPacketSize()))
		pw.u16Prop(propTopicAliasMax, b.aliasMaximum())
		pw.byteProp(propWildcardAvail, 1)
		pw.byteProp(propSubIDAvail, 1)
		pw.byteProp(propSharedSubAvail, 1)
		if assigned {
			pw.strProp(propAssignedClientID, clientID)
		}
		if c.authFinal != nil {
			pw.strProp(propAuthMethod, pc.authMethod)
			pw.binProp(propAuthData, c.authFinal)
			c.authFinal = nil
		}
		sp := byte(0)
		if sessionPresent {
			sp = 1
		}
		c.send(0x20, append([]byte{sp, reasonSuccess}, pw.bytes()...))
	} else {
		sp := byte(0)
		if sessionPresent {
			sp = 1
		}
		c.send(0x20, []byte{sp, 0})
	}
	if sessionPresent {
		b.resendSession(sess)
	}
	return true
}

func (c *conn) handlePublish(flags byte, body []byte) bool {
	qos := (flags >> 1) & 0x3
	retain := flags&0x1 != 0
	if qos == 3 {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	rd := &reader{b: body}
	topic := rd.str()
	var pid uint16
	if qos > 0 {
		pid = rd.u16()
		if pid == 0 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
	}
	m := &msg{qos: qos, retain: retain, fromID: c.id, fromUsername: c.username, fromSession: c.session}
	if c.version == 5 {
		p, err := parseProps(rd)
		if err != nil || p.checkAllowed(propPayloadFormat, propMessageExpiry,
			propContentType, propResponseTopic, propCorrelationData,
			propTopicAlias, propUserProperty) != nil {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		if p.payloadFormat != nil && *p.payloadFormat > 1 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		m.user = p.user
		m.contentType, m.hasContent = p.contentType, p.hasContentType
		m.responseTopic, m.hasResponse = p.responseTopic, p.hasResponse
		m.correlation = p.correlation
		m.payloadFormat = p.payloadFormat
		if p.messageExpiry != nil {
			m.expiryAt = time.Now().Add(time.Duration(*p.messageExpiry) * time.Second)
		}
		if p.topicAlias != nil {
			alias := *p.topicAlias
			if alias == 0 || alias > c.broker.aliasMaximum() {
				c.sendDisconnect(reasonTopicAliasInvalid)
				return false
			}
			if topic == "" {
				known, ok := c.session.aliasesIn[alias]
				if !ok {
					c.sendDisconnect(reasonTopicAliasInvalid)
					return false
				}
				topic = known
			} else {
				c.broker.mu.Lock()
				if c.session.aliasesIn == nil {
					c.session.aliasesIn = map[uint16]string{}
				}
				c.session.aliasesIn[alias] = topic
				c.aliasesIn = c.session.aliasesIn
				if !c.session.discard {
					c.broker.persistLocked()
				}
				c.broker.mu.Unlock()
			}
		}
	}
	if rd.err != nil {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	if !validTopicName(topic) {
		c.sendDisconnect(reasonTopicNameInvalid)
		return false
	}
	if m.hasResponse && !validTopicName(m.responseTopic) {
		c.sendDisconnect(reasonTopicNameInvalid)
		return false
	}
	m.topic = topic
	m.payload = append([]byte(nil), body[rd.pos:]...)

	switch qos {
	case 0:
		c.broker.publishMsg(m)
	case 1:
		c.broker.publishMsg(m)
		c.sendAck(0x40, pid, reasonSuccess)
	case 2:
		b := c.broker
		b.mu.Lock()
		if _, dup := c.session.inbound2[pid]; !dup {
			if len(c.session.inbound2) >= int(b.receiveMaximum()) {
				b.mu.Unlock()
				c.sendDisconnect(reasonReceiveMaxExceeded)
				return false
			}
			c.session.inbound2[pid] = m
			if !c.session.discard {
				b.persistLocked() // inbound QoS 2 survives restart
			}
		}
		b.mu.Unlock()
		c.sendAck(0x50, pid, reasonSuccess) // PUBREC; publish on PUBREL
	}
	return true
}

// parseAck parses PUBACK/PUBREC/PUBREL/PUBCOMP bodies.
func (c *conn) parseAck(body []byte) (uint16, byte, bool) {
	if len(body) < 2 {
		return 0, 0, false
	}
	pid := binary.BigEndian.Uint16(body)
	reason := byte(0)
	if c.version == 5 {
		if len(body) >= 3 {
			reason = body[2]
		}
		if len(body) > 3 {
			rd := &reader{b: body, pos: 3}
			p, err := parseProps(rd)
			if err != nil || rd.pos != len(body) ||
				p.checkAllowed(propReasonString, propUserProperty) != nil {
				return 0, 0, false
			}
		}
	} else if len(body) != 2 {
		return 0, 0, false
	}
	return pid, reason, true
}

// handleAck processes PUBACK (comp=false) and PUBCOMP (comp=true):
// the outbound delivery is complete.
func (c *conn) handleAck(body []byte, comp bool) bool {
	pid, _, ok := c.parseAck(body)
	if !ok {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	b := c.broker
	b.mu.Lock()
	delete(c.session.inflight, pid)
	if !c.session.discard {
		b.persistLocked()
	}
	b.mu.Unlock()
	b.drainQueue(c.session)
	return true
}

// handlePubrec: outbound QoS 2 delivery acknowledged; send PUBREL.
func (c *conn) handlePubrec(body []byte) bool {
	pid, _, ok := c.parseAck(body)
	if !ok {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	b := c.broker
	b.mu.Lock()
	ob, found := c.session.inflight[pid]
	if found {
		ob.state = 2
	}
	b.mu.Unlock()
	if found {
		c.sendAck(0x62, pid, reasonSuccess)
	} else {
		c.sendAck(0x62, pid, reasonPacketIDNotFound)
	}
	return true
}

// handlePubrel: inbound QoS 2 publish completes; publish once, PUBCOMP.
func (c *conn) handlePubrel(body []byte) bool {
	pid, _, ok := c.parseAck(body)
	if !ok {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	b := c.broker
	b.mu.Lock()
	m, found := c.session.inbound2[pid]
	if found {
		delete(c.session.inbound2, pid)
		if !c.session.discard {
			b.persistLocked()
		}
	}
	b.mu.Unlock()
	if found {
		// The publishing connection may be a resumed session; keep
		// No Local / attribution tied to this session.
		m.fromSession = c.session
		m.fromID = c.id
		b.publishMsg(m)
		c.sendAck(0x70, pid, reasonSuccess)
	} else {
		c.sendAck(0x70, pid, reasonPacketIDNotFound)
	}
	return true
}

func (c *conn) handleSubscribe(body []byte) bool {
	rd := &reader{b: body}
	pid := rd.u16()
	var subID uint32
	if c.version == 5 {
		p, err := parseProps(rd)
		if err != nil || p.checkAllowed(propUserProperty, propSubscriptionID) != nil {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		if len(p.subscriptionIDs) > 1 {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		if len(p.subscriptionIDs) == 1 {
			subID = p.subscriptionIDs[0]
			if subID == 0 || subID > 268435455 {
				c.sendDisconnect(reasonProtocolError)
				return false
			}
		}
	}
	type request struct {
		sb      *sub
		granted byte
		isNew   bool
	}
	var reqs []request
	for rd.pos < len(body) {
		filter := rd.str()
		opts := rd.u8()
		if rd.err != nil {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		qos := opts & 0x3
		if qos == 3 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		sb := &sub{filter: filter, qos: qos, subID: subID}
		sb.sharedGroup, sb.realFilter = parseSharedFilter(filter)
		if c.version == 5 {
			if opts&0xC0 != 0 {
				c.sendDisconnect(reasonMalformed)
				return false
			}
			sb.noLocal = opts&0x04 != 0
			sb.rap = opts&0x08 != 0
			sb.retainHandling = (opts >> 4) & 0x3
			if sb.retainHandling == 3 {
				c.sendDisconnect(reasonMalformed)
				return false
			}
		} else if opts&0xFC != 0 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		if sb.sharedGroup != "" && sb.noLocal {
			// MQTT-3.8.3-4: No Local on a shared subscription is a
			// protocol error.
			c.sendDisconnect(reasonProtocolError)
			return false
		}
		granted := qos
		switch {
		case sb.sharedGroup != "" &&
			(strings.ContainsAny(sb.sharedGroup, "+#") || !validFilter(sb.realFilter)):
			granted = reasonTopicFilterInvalid
			if c.version == 4 {
				granted = 0x80
			}
		case strings.HasPrefix(filter, "$share") && sb.sharedGroup == "":
			granted = reasonTopicFilterInvalid
			if c.version == 4 {
				granted = 0x80
			}
		case sb.sharedGroup == "" && !validFilter(filter):
			granted = reasonTopicFilterInvalid
			if c.version == 4 {
				granted = 0x80
			}
		}
		reqs = append(reqs, request{sb: sb, granted: granted})
	}
	if rd.err != nil || len(reqs) == 0 || pid == 0 {
		c.sendDisconnect(reasonMalformed)
		return false
	}

	b := c.broker
	b.mu.Lock()
	granted := make([]byte, len(reqs))
	for i, rq := range reqs {
		granted[i] = rq.granted
		if rq.granted > 2 {
			continue
		}
		_, existed := c.session.subs[rq.sb.filter]
		reqs[i].isNew = !existed
		c.session.subs[rq.sb.filter] = rq.sb
	}
	// Retained deliveries: once per topic at the best granted QoS.
	type retainedDelivery struct {
		m      *msg
		qos    byte
		subIDs []uint32
	}
	best := map[string]retainedDelivery{}
	now := time.Now()
	for topic, m := range b.retained {
		if m.expired(now) {
			delete(b.retained, topic)
			continue
		}
		for _, rq := range reqs {
			// Retained messages are not delivered to shared
			// subscriptions (MQTT 5 §3.8.4).
			if rq.granted > 2 || rq.sb.sharedGroup != "" || !TopicMatch(rq.sb.filter, topic) {
				continue
			}
			if rq.sb.retainHandling == 2 || (rq.sb.retainHandling == 1 && !rq.isNew) {
				continue
			}
			q := m.qos
			if rq.granted < q {
				q = rq.granted
			}
			cur, ok := best[topic]
			if !ok || q > cur.qos {
				cur = retainedDelivery{m: m, qos: q, subIDs: cur.subIDs}
			}
			if rq.sb.subID != 0 {
				found := false
				for _, id := range cur.subIDs {
					if id == rq.sb.subID {
						found = true
					}
				}
				if !found {
					cur.subIDs = append(cur.subIDs, rq.sb.subID)
				}
			}
			best[topic] = cur
		}
	}
	var topics []string
	for t := range best {
		topics = append(topics, t)
	}
	sort.Strings(topics)
	var sends []pendingSend
	for _, t := range topics {
		rdv := best[t]
		ob := &outbound{m: rdv.m, qos: rdv.qos, retainFlag: true, subIDs: rdv.subIDs}
		if ob.qos > 0 {
			ob.pid = c.session.allocPIDLocked()
			ob.state = 1
			c.session.inflight[ob.pid] = ob
		}
		sends = append(sends, pendingSend{c: c, ob: ob, checkExpiry: true})
	}
	if !c.session.discard {
		b.persistLocked()
	}
	b.mu.Unlock()

	if c.version == 5 {
		var pw propWriter
		body := []byte{byte(pid >> 8), byte(pid)}
		body = append(body, pw.bytes()...)
		body = append(body, granted...)
		c.send(0x90, body)
	} else {
		c.send(0x90, append([]byte{byte(pid >> 8), byte(pid)}, granted...))
	}
	for _, ps := range sends {
		ps.c.deliverOutbound(ps.ob, ps.checkExpiry, false)
	}
	return true
}

func (c *conn) handleUnsubscribe(body []byte) bool {
	rd := &reader{b: body}
	pid := rd.u16()
	if c.version == 5 {
		p, err := parseProps(rd)
		if err != nil || p.checkAllowed(propUserProperty) != nil {
			c.sendDisconnect(reasonProtocolError)
			return false
		}
	}
	var filters []string
	for rd.pos < len(body) {
		filters = append(filters, rd.str())
	}
	if rd.err != nil || len(filters) == 0 || pid == 0 {
		c.sendDisconnect(reasonMalformed)
		return false
	}
	b := c.broker
	reasons := make([]byte, len(filters))
	b.mu.Lock()
	for i, f := range filters {
		if _, ok := c.session.subs[f]; ok {
			delete(c.session.subs, f)
			reasons[i] = reasonSuccess
		} else {
			reasons[i] = reasonNoSubscription
		}
	}
	if !c.session.discard {
		b.persistLocked()
	}
	b.mu.Unlock()
	if c.version == 5 {
		var pw propWriter
		out := []byte{byte(pid >> 8), byte(pid)}
		out = append(out, pw.bytes()...)
		out = append(out, reasons...)
		c.send(0xB0, out)
	} else {
		c.send(0xB0, []byte{byte(pid >> 8), byte(pid)})
	}
	return true
}

func (c *conn) handleDisconnect(body []byte) bool {
	if c.version == 4 {
		if len(body) != 0 {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		c.graceful = true
		return false
	}
	reason := byte(0)
	if len(body) >= 1 {
		reason = body[0]
	}
	if len(body) > 1 {
		rd := &reader{b: body, pos: 1}
		p, err := parseProps(rd)
		if err != nil || rd.pos != len(body) || p.checkAllowed(
			propSessionExpiry, propReasonString, propUserProperty,
			propServerReference) != nil {
			c.sendDisconnect(reasonMalformed)
			return false
		}
		if p.sessionExpiry != nil && c.session != nil {
			exp := *p.sessionExpiry
			c.broker.mu.Lock()
			switch {
			case exp == 0:
				c.session.discard, c.session.never, c.session.expiry = true, false, 0
			case exp == 0xFFFFFFFF:
				c.session.discard, c.session.never, c.session.expiry = false, true, exp
			default:
				c.session.discard, c.session.never, c.session.expiry = false, false, exp
			}
			c.broker.mu.Unlock()
		}
	}
	c.graceful = true
	if reason == reasonDisconnectWithWill {
		c.willOnDisc = true
	}
	return false
}
