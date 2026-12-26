// Package nats is a core NATS subset: INFO/CONNECT, PING/PONG, PUB/HPUB,
// SUB (including queue groups), UNSUB and MSG/HMSG routing with * and >
// wildcards. Queue-group members share deliveries round-robin: exactly
// one member of each queue group receives a given message, while plain
// subscribers each get a copy. HPUB headers (NATS/1.0 block) are parsed,
// forwarded as HMSG, and passed to the handler as Metadata with
// lower-cased keys (multi-values joined with ", "). Options.MaxPayload
// is enforced with -ERR 'Maximum Payload Violation' and connection
// close; Options.AuthToken requires a matching CONNECT auth_token, else
// -ERR 'Authorization Violation' and close.
//
// v0.3.0 adds TLS, user/password auth, UNSUB max-messages, a
// JetStream subset over $JS.API subjects (jetstream.go), and a
// route/gossip subset (route.go). v0.4.0 adds NKey challenge-response
// and account-JWT auth with publish/subscribe permissions (auth.go),
// JetStream file persistence + push consumers with flow control
// (Options.JetStreamDir, jetstream.go), and route loop detection
// (route IDs, visited-path + message-id dedup, route.go). Limits:
// no slow-consumer accounting, no JetStream replication/retention
// policies, no leaf nodes.
package nats

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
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

const Definition = `protocol nats {
  version "core" tier "A" oracle "nats-cli"
  bearer tcp
  security none
  framing lines_plus_bulk
  map PUB -> pubsub.publish(subject)
  map SUB -> pubsub.subscribe(subject)
  compliance { subject_wildcards: ["*", ">"], max_payload: 1mb }
}`

// DefaultMaxPayload is the payload cap used when Options.MaxPayload
// is <= 0 (1 MiB, the core NATS default).
const DefaultMaxPayload = 1 << 20

// Options configures ServeWithOptions.
type Options struct {
	// MaxPayload caps one PUB payload / HPUB total (headers+payload).
	// Violations get -ERR 'Maximum Payload Violation' and the
	// connection is closed. Values <= 0 mean DefaultMaxPayload.
	MaxPayload int
	// AuthToken, when set, requires CONNECT to carry a matching
	// auth_token; anything else gets -ERR 'Authorization Violation'
	// and the connection is closed.
	AuthToken string
	// Username/Password, when Username is set, require matching
	// CONNECT user/pass fields.
	Username string
	Password string
	// Users maps additional usernames to passwords.
	Users map[string]string
	// TLSConfig, when set, wraps the listener in TLS. ServeTLS is
	// the explicit form.
	TLSConfig *tls.Config
	// JetStream enables the $JS.API subset. It is on by default;
	// set DisableJetStream to turn it off.
	DisableJetStream bool
	// RouteListen, when set, starts a route listener on that
	// address; Routes lists peer route addresses to dial (gossip
	// subset, see route.go).
	RouteListen string
	Routes      []string
	// ServerName identifies this server in INFO/route gossip.
	ServerName string
	// JetStreamDir, when set, persists JetStream streams, messages,
	// consumers and ack state to <dir>/jetstream.json (atomic
	// rewrite + fsync on every mutation), restored on startup.
	// Empty means in-memory only.
	JetStreamDir string
	// NKeys maps authorized user NKey public keys ("U..." or raw
	// base64 ed25519) to the permissions enforced for that key.
	NKeys map[string]Permissions
	// JWTIssuerKeys are trusted account/operator public keys that
	// may sign account JWTs presented in CONNECT.
	JWTIssuerKeys []string
	// Accounts maps an account name (JWT name or sub) to the
	// permissions enforced for JWTs of that account, overriding
	// permissions carried in the JWT claims.
	Accounts map[string]Permissions
}

func (o Options) authRequired() bool {
	return o.AuthToken != "" || o.Username != "" || len(o.Users) > 0 ||
		len(o.NKeys) > 0 || len(o.JWTIssuerKeys) > 0
}

func (o Options) maxPayload() int {
	if o.MaxPayload <= 0 {
		return DefaultMaxPayload
	}
	return o.MaxPayload
}

func (o Options) checkAuth(token, user, pass string) bool {
	if o.AuthToken != "" &&
		subtle.ConstantTimeCompare([]byte(token), []byte(o.AuthToken)) == 1 {
		return true
	}
	if o.Username != "" && user == o.Username &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(o.Password)) == 1 {
		return true
	}
	if want, ok := o.Users[user]; ok && user != "" &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1 {
		return true
	}
	return false
}

type server struct {
	mu      sync.Mutex
	clients map[*conn]bool
	handler kernel.Handler
	opts    Options
	nextID  uint64
	// queueRR is the round-robin cursor per queue group + subject.
	queueRR map[string]uint64
	js      *jetStream
	routes  map[*routePeer]bool
	routeLn net.Listener
	// Route loop detection (route.go).
	routeID       string
	routeSeq      uint64
	seenRouteMsgs map[string]bool
	seenRouteOrd  []string
}

type sub struct {
	subject, queue, sid string
	max                 int // UNSUB max-messages; 0 = unlimited
	delivered           int
}

type conn struct {
	nc   net.Conn
	wmu  sync.Mutex
	subs []sub
	srv  *server
	id   uint64 // connection order, for stable queue round-robin
	// perms is nil for unrestricted; set from NKey/JWT auth.
	perms *Permissions
	nonce string // INFO challenge nonce for NKey/JWT auth
}

func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeTLS is Serve over TLS.
func ServeTLS(addr string, h kernel.Handler, cfg *tls.Config) (net.Listener, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nats: ServeTLS requires a TLS config")
	}
	return ServeWithOptions(addr, h, Options{TLSConfig: cfg})
}

// ServeWithOptions is Serve with payload-limit and auth-token options.
func ServeWithOptions(addr string, h kernel.Handler, o Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if o.TLSConfig != nil {
		ln = tls.NewListener(ln, o.TLSConfig)
	}
	for key := range o.NKeys {
		if _, err := DecodeNKeyPublicKey(key); err != nil {
			ln.Close()
			return nil, err
		}
	}
	for _, key := range o.JWTIssuerKeys {
		if _, err := DecodeNKeyPublicKey(key); err != nil {
			ln.Close()
			return nil, err
		}
	}
	s := &server{clients: map[*conn]bool{}, handler: h, opts: o, queueRR: map[string]uint64{},
		routes: map[*routePeer]bool{}, routeID: newRouteID(),
		seenRouteMsgs: map[string]bool{}}
	if !o.DisableJetStream {
		js, err := newJetStream(s, o.JetStreamDir)
		if err != nil {
			ln.Close()
			return nil, err
		}
		s.js = js
	}
	if err := s.startRoutes(); err != nil {
		ln.Close()
		return nil, err
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.nextID++
			c := &conn{nc: nc, srv: s, id: s.nextID}
			s.clients[c] = true
			s.mu.Unlock()
			go c.serve()
		}
	}()
	if s.routeLn != nil {
		return &routeClosingListener{Listener: ln, route: s.routeLn}, nil
	}
	return ln, nil
}

// routeClosingListener also closes the route listener.
type routeClosingListener struct {
	net.Listener
	route net.Listener
}

func (l *routeClosingListener) Close() error {
	l.route.Close()
	return l.Listener.Close()
}

// SubjectMatch implements NATS * (one token) and > (tail) wildcards.
func SubjectMatch(pattern, subject string) bool {
	pp := strings.Split(pattern, ".")
	sp := strings.Split(subject, ".")
	for i, p := range pp {
		if p == ">" {
			return i == len(pp)-1 && len(sp) > i
		}
		if i >= len(sp) {
			return false
		}
		if p != "*" && p != sp[i] {
			return false
		}
	}
	return len(pp) == len(sp)
}

func (c *conn) write(s string) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	io.WriteString(c.nc, s)
}

func (c *conn) serve() {
	defer func() {
		c.srv.mu.Lock()
		delete(c.srv.clients, c)
		subs := append([]sub(nil), c.subs...)
		c.srv.mu.Unlock()
		for _, s := range subs {
			c.srv.propagateSub(s.subject, s.queue, false)
		}
		c.nc.Close()
	}()
	r := bufio.NewReader(c.nc)
	maxPayload := c.srv.opts.maxPayload()
	if len(c.srv.opts.NKeys) > 0 || len(c.srv.opts.JWTIssuerKeys) > 0 {
		c.nonce = newNonce()
	}
	info := map[string]any{
		"server_id": c.srv.serverName(), "version": "0.4",
		"max_payload": maxPayload, "headers": true,
		"auth_required": c.srv.opts.authRequired(),
		"jetstream":     c.srv.js != nil,
		"tls_required":  c.srv.opts.TLSConfig != nil,
	}
	if c.nonce != "" {
		info["nonce"] = c.nonce
	}
	rawInfo, _ := json.Marshal(info)
	c.write(fmt.Sprintf("INFO %s\r\n", rawInfo))
	authed := !c.srv.opts.authRequired()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		op := strings.ToUpper(fields[0])
		if !authed && op != "CONNECT" {
			c.write("-ERR 'Authorization Violation'\r\n")
			return
		}
		switch op {
		case "CONNECT":
			if c.srv.opts.authRequired() {
				var req connectRequest
				rest := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
				perms, ok := (*Permissions)(nil), false
				if err := json.Unmarshal([]byte(rest), &req); err == nil {
					perms, ok = c.srv.opts.authenticateCONNECT(c.nonce, req)
				}
				if !ok {
					c.write("-ERR 'Authorization Violation'\r\n")
					return
				}
				c.perms = perms
			}
			authed = true
		case "PING":
			c.write("PONG\r\n")
		case "PONG":
		case "PUB":
			// PUB subject [reply] size
			if len(fields) < 3 || len(fields) > 4 {
				c.write("-ERR 'invalid PUB'\r\n")
				return
			}
			size, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil || size < 0 {
				c.write("-ERR 'invalid size'\r\n")
				return
			}
			if size > maxPayload {
				c.write("-ERR 'Maximum Payload Violation'\r\n")
				return
			}
			subject := fields[1]
			reply := ""
			if len(fields) == 4 {
				reply = fields[2]
			}
			payload := make([]byte, size+2)
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			if !c.perms.canPublish(subject) {
				c.write("-ERR 'Permissions Violation for Publish to " + subject + "'\r\n")
				continue
			}
			c.srv.publishFrom(c, subject, reply, nil, payload[:size])
		case "HPUB":
			// HPUB subject [reply] hdr_len total_len
			if len(fields) < 4 || len(fields) > 5 {
				c.write("-ERR 'invalid HPUB'\r\n")
				return
			}
			hdrLen, err1 := strconv.Atoi(fields[len(fields)-2])
			totalLen, err2 := strconv.Atoi(fields[len(fields)-1])
			if err1 != nil || err2 != nil || hdrLen < 0 || totalLen < hdrLen {
				c.write("-ERR 'invalid size'\r\n")
				return
			}
			if totalLen > maxPayload {
				c.write("-ERR 'Maximum Payload Violation'\r\n")
				return
			}
			subject := fields[1]
			reply := ""
			if len(fields) == 5 {
				reply = fields[2]
			}
			buf := make([]byte, totalLen+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			headers, err := ParseHeaders(buf[:hdrLen])
			if err != nil {
				c.write("-ERR 'invalid headers'\r\n")
				return
			}
			if !c.perms.canPublish(subject) {
				c.write("-ERR 'Permissions Violation for Publish to " + subject + "'\r\n")
				continue
			}
			c.srv.publishFrom(c, subject, reply, headers, buf[hdrLen:totalLen])
		case "SUB":
			// SUB subject [queue] sid
			if len(fields) < 3 || len(fields) > 4 {
				c.write("-ERR 'invalid SUB'\r\n")
				return
			}
			if !c.perms.canSubscribe(fields[1]) {
				c.write("-ERR 'Permissions Violation for Subscription to " + fields[1] + "'\r\n")
				continue
			}
			sb := sub{subject: fields[1], sid: fields[len(fields)-1]}
			if len(fields) == 4 {
				sb.queue = fields[2]
			}
			c.srv.mu.Lock()
			c.subs = append(c.subs, sb)
			c.srv.mu.Unlock()
			c.srv.propagateSub(sb.subject, sb.queue, true)
		case "UNSUB":
			if len(fields) >= 2 {
				maxMsgs := 0
				if len(fields) >= 3 {
					maxMsgs, _ = strconv.Atoi(fields[2])
				}
				var removed []sub
				c.srv.mu.Lock()
				kept := c.subs[:0]
				for _, s := range c.subs {
					switch {
					case s.sid != fields[1]:
						kept = append(kept, s)
					case maxMsgs > 0 && s.delivered < maxMsgs:
						// UNSUB sid max: auto-unsubscribe after
						// max total deliveries (already-delivered
						// count included).
						s.max = maxMsgs
						kept = append(kept, s)
					default:
						removed = append(removed, s)
					}
				}
				c.subs = kept
				c.srv.mu.Unlock()
				for _, s := range removed {
					c.srv.propagateSub(s.subject, s.queue, false)
				}
			}
		default:
			c.write("-ERR 'unknown protocol operation'\r\n")
			return
		}
	}
}

// publish routes one message: every plain subscriber gets a copy, and
// exactly one member of each matching queue group (round-robin) gets a
// copy. Headers, when present, are forwarded as HMSG and exposed to the
// handler as lower-cased Metadata.
// publishFrom is the client-publish entry point: JetStream API
// subjects and stream capture are handled here.
func (s *server) publishFrom(from *conn, subject, reply string, headers Headers, payload []byte) {
	if s.js != nil && s.js.handleAPI(from, subject, reply, payload) {
		return
	}
	s.publish(subject, reply, headers, payload)
	if s.js != nil {
		s.js.capture(subject, reply, headers, payload)
	}
}

func (s *server) publish(subject, reply string, headers Headers, payload []byte) {
	s.publishInternal(subject, reply, headers, payload, true)
}

func (s *server) publishInternal(subject, reply string, headers Headers, payload []byte, forward bool) {
	s.publishInternalRoute(subject, reply, headers, payload, forward, nil, "", nil)
}

// publishInternalRoute additionally carries route-loop state:
// exclude is the ingress peer (nil for local publishes), msgID/path
// identify the routed message and the route IDs it has visited.
func (s *server) publishInternalRoute(subject, reply string, headers Headers, payload []byte, forward bool, exclude *routePeer, msgID string, path []string) {
	s.mu.Lock()
	type target struct {
		c   *conn
		sid string
	}
	var targets []target
	queues := map[string][]target{}
	var queueNames []string
	for c := range s.clients {
		for i := range c.subs {
			sb := &c.subs[i]
			if !SubjectMatch(sb.subject, subject) {
				continue
			}
			if sb.max > 0 && sb.delivered >= sb.max {
				continue
			}
			t := target{c, sb.sid}
			if sb.queue == "" {
				targets = append(targets, t)
			} else {
				if _, ok := queues[sb.queue]; !ok {
					queueNames = append(queueNames, sb.queue)
				}
				queues[sb.queue] = append(queues[sb.queue], t)
			}
		}
	}
	// Stable member order (connection order, then sid) makes the
	// round-robin cursor meaningful despite map iteration order.
	byConn := func(ts []target) {
		sort.Slice(ts, func(i, j int) bool {
			if ts[i].c.id != ts[j].c.id {
				return ts[i].c.id < ts[j].c.id
			}
			return ts[i].sid < ts[j].sid
		})
	}
	byConn(targets)
	sort.Strings(queueNames)
	for _, q := range queueNames {
		members := queues[q]
		byConn(members)
		key := q + "\x00" + subject
		idx := s.queueRR[key] % uint64(len(members))
		s.queueRR[key]++
		targets = append(targets, members[idx])
	}
	// Count deliveries and drop subscriptions that hit their
	// UNSUB max-messages limit.
	var expired []sub
	chosen := map[target]int{}
	for _, t := range targets {
		chosen[t]++
	}
	for c := range s.clients {
		kept := c.subs[:0]
		for _, sb := range c.subs {
			sb.delivered += chosen[target{c, sb.sid}]
			if sb.max > 0 && sb.delivered >= sb.max {
				expired = append(expired, sb)
				continue
			}
			kept = append(kept, sb)
		}
		c.subs = kept
	}
	h := s.handler
	s.mu.Unlock()
	for _, sb := range expired {
		s.propagateSub(sb.subject, sb.queue, false)
	}
	if forward {
		s.forwardToRoutes(subject, reply, headers, payload, exclude, msgID, path)
	}

	var hdrBlock []byte
	if len(headers) > 0 {
		hdrBlock, _ = headers.Encode() // already validated on parse
	}
	for _, t := range targets {
		switch {
		case hdrBlock != nil && reply != "":
			t.c.write(fmt.Sprintf("HMSG %s %s %s %d %d\r\n%s%s\r\n",
				subject, t.sid, reply, len(hdrBlock), len(hdrBlock)+len(payload), hdrBlock, payload))
		case hdrBlock != nil:
			t.c.write(fmt.Sprintf("HMSG %s %s %d %d\r\n%s%s\r\n",
				subject, t.sid, len(hdrBlock), len(hdrBlock)+len(payload), hdrBlock, payload))
		case reply != "":
			t.c.write(fmt.Sprintf("MSG %s %s %s %d\r\n%s\r\n", subject, t.sid, reply, len(payload), payload))
		default:
			t.c.write(fmt.Sprintf("MSG %s %s %d\r\n%s\r\n", subject, t.sid, len(payload), payload))
		}
	}
	if h != nil {
		md := map[string]string{}
		for k, vs := range headers {
			md[strings.ToLower(k)] = strings.Join(vs, ", ")
		}
		if reply != "" {
			md["reply"] = reply
		}
		h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "nats", Kind: kernel.KindPubSub, Operation: "pubsub.publish",
			Target: subject, Metadata: md, Body: payload,
		})
	}
}

// ---- Client helpers ----

type Message struct {
	Subject string
	Reply   string
	Headers Headers // nil for plain MSG deliveries
	Payload []byte
}

type Client struct {
	nc   net.Conn
	r    *bufio.Reader
	msgs chan Message
	wmu  sync.Mutex
	sid  int
}

// DialOptions configures DialWithOptions.
type DialOptions struct {
	// AuthToken is sent as CONNECT auth_token.
	AuthToken string
	// Username/Password are sent as CONNECT user/pass.
	Username string
	Password string
	// TLSConfig, when set, dials over TLS.
	TLSConfig *tls.Config
	// NKeyPrivateKey signs the INFO nonce; the derived user NKey
	// public key is sent as CONNECT nkey.
	NKeyPrivateKey ed25519.PrivateKey
	// JWT is sent as CONNECT jwt (account JWT subset).
	JWT string
}

// DialTLS dials a TLS server.
func DialTLS(addr string, cfg *tls.Config) (*Client, error) {
	return DialWithOptions(addr, DialOptions{TLSConfig: cfg})
}

func Dial(addr string) (*Client, error) {
	return DialWithOptions(addr, DialOptions{})
}

// DialWithToken dials a server that requires Options.AuthToken.
func DialWithToken(addr, token string) (*Client, error) {
	return DialWithOptions(addr, DialOptions{AuthToken: token})
}

// DialWithOptions connects, sends CONNECT (with auth_token when set) and
// PING, and waits for PONG so an authorization failure is reported here
// instead of surfacing as a dead connection later.
func DialWithOptions(addr string, o DialOptions) (*Client, error) {
	var nc net.Conn
	var err error
	if o.TLSConfig != nil {
		nc, err = tls.Dial("tcp", addr, o.TLSConfig)
	} else {
		nc, err = net.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(nc)
	info, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(info, "INFO") {
		nc.Close()
		return nil, fmt.Errorf("nats: expected INFO, got %q %v", info, err)
	}
	connect := map[string]any{"verbose": false}
	if o.AuthToken != "" {
		connect["auth_token"] = o.AuthToken
	}
	if o.Username != "" {
		connect["user"] = o.Username
		connect["pass"] = o.Password
	}
	if o.JWT != "" {
		connect["jwt"] = o.JWT
	}
	if len(o.NKeyPrivateKey) == ed25519.PrivateKeySize {
		var infoFields struct {
			Nonce string `json:"nonce"`
		}
		json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(info, "INFO"))), &infoFields)
		pub := o.NKeyPrivateKey.Public().(ed25519.PublicKey)
		connect["nkey"] = EncodeNKeyPublicKey(pub)
		sig := ed25519.Sign(o.NKeyPrivateKey, []byte(infoFields.Nonce))
		connect["sig"] = base64.StdEncoding.EncodeToString(sig)
	}
	raw, _ := json.Marshal(connect)
	if _, err := fmt.Fprintf(nc, "CONNECT %s\r\nPING\r\n", raw); err != nil {
		nc.Close()
		return nil, err
	}
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("nats: waiting for PONG: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "-ERR") {
			nc.Close()
			return nil, fmt.Errorf("nats: %s", strings.TrimSpace(strings.TrimPrefix(line, "-ERR")))
		}
		if line == "PONG" {
			break
		}
	}
	nc.SetReadDeadline(time.Time{})
	cl := &Client{nc: nc, r: r, msgs: make(chan Message, 64)}
	go cl.readLoop()
	return cl, nil
}

func (cl *Client) readLoop() {
	for {
		line, err := cl.r.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(strings.TrimRight(line, "\r\n"))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "PING":
			cl.writeString("PONG\r\n")
		case "MSG":
			// MSG subject sid [reply] size
			if len(fields) < 4 {
				return
			}
			size, err := strconv.Atoi(fields[len(fields)-1])
			if err != nil || size < 0 {
				return
			}
			payload := make([]byte, size+2)
			if _, err := io.ReadFull(cl.r, payload); err != nil {
				return
			}
			m := Message{Subject: fields[1], Payload: payload[:size]}
			if len(fields) == 5 {
				m.Reply = fields[3]
			}
			cl.msgs <- m
		case "HMSG":
			// HMSG subject sid [reply] hdr_len total_len
			if len(fields) < 5 {
				return
			}
			hdrLen, err1 := strconv.Atoi(fields[len(fields)-2])
			totalLen, err2 := strconv.Atoi(fields[len(fields)-1])
			if err1 != nil || err2 != nil || hdrLen < 0 || totalLen < hdrLen {
				return
			}
			buf := make([]byte, totalLen+2)
			if _, err := io.ReadFull(cl.r, buf); err != nil {
				return
			}
			headers, err := ParseHeaders(buf[:hdrLen])
			if err != nil {
				return
			}
			m := Message{Subject: fields[1], Headers: headers, Payload: buf[hdrLen:totalLen]}
			if len(fields) == 6 {
				m.Reply = fields[3]
			}
			cl.msgs <- m
		}
	}
}

func (cl *Client) writeString(s string) error {
	cl.wmu.Lock()
	defer cl.wmu.Unlock()
	_, err := io.WriteString(cl.nc, s)
	return err
}

func (cl *Client) Publish(subject string, payload []byte) error {
	return cl.writeString(fmt.Sprintf("PUB %s %d\r\n%s\r\n", subject, len(payload), payload))
}

// PublishWithHeaders publishes via HPUB with a NATS/1.0 header block.
func (cl *Client) PublishWithHeaders(subject string, headers Headers, payload []byte) error {
	block, err := headers.Encode()
	if err != nil {
		return err
	}
	return cl.writeString(fmt.Sprintf("HPUB %s %d %d\r\n%s%s\r\n",
		subject, len(block), len(block)+len(payload), block, payload))
}

func (cl *Client) Subscribe(subject string) (<-chan Message, error) {
	return cl.subscribe(subject, "")
}

// SubscribeQueue joins a queue group: each message on the subject goes
// to exactly one member of the group, round-robin.
func (cl *Client) SubscribeQueue(subject, queue string) (<-chan Message, error) {
	return cl.subscribe(subject, queue)
}

func (cl *Client) subscribe(subject, queue string) (<-chan Message, error) {
	cl.wmu.Lock()
	cl.sid++
	sid := cl.sid
	cl.wmu.Unlock()
	if queue != "" {
		return cl.msgs, cl.writeString(fmt.Sprintf("SUB %s %s %d\r\n", subject, queue, sid))
	}
	return cl.msgs, cl.writeString(fmt.Sprintf("SUB %s %d\r\n", subject, sid))
}

func (cl *Client) Close() error { return cl.nc.Close() }

// PublishRequest publishes with a reply subject (request/reply and
// JetStream PubAck/API calls).
func (cl *Client) PublishRequest(subject, reply string, payload []byte) error {
	return cl.writeString(fmt.Sprintf("PUB %s %s %d\r\n%s\r\n", subject, reply, len(payload), payload))
}

// Unsubscribe removes subscription sid; maxMsgs > 0 instead arms
// auto-unsubscribe after maxMsgs total deliveries.
func (cl *Client) Unsubscribe(sid string, maxMsgs int) error {
	if maxMsgs > 0 {
		return cl.writeString(fmt.Sprintf("UNSUB %s %d\r\n", sid, maxMsgs))
	}
	return cl.writeString(fmt.Sprintf("UNSUB %s\r\n", sid))
}

// SubscribeSID is Subscribe but also returns the subscription id.
func (cl *Client) SubscribeSID(subject string) (<-chan Message, string, error) {
	cl.wmu.Lock()
	sid := cl.sid + 1
	cl.wmu.Unlock()
	ch, err := cl.subscribe(subject, "")
	return ch, strconv.Itoa(sid), err
}
