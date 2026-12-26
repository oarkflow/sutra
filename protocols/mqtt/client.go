package mqtt

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// Message is one application message delivered to a Client.
type Message struct {
	Topic   string
	Payload []byte
	QoS     byte
	Retain  bool
	// MQTT 5 delivery properties (zero when absent / v3).
	UserProperties  map[string]string
	MessageExpiry   uint32 // remaining seconds, valid if HasExpiry
	HasExpiry       bool
	ContentType     string
	ResponseTopic   string
	CorrelationData []byte
	// SubscriptionIDs are the subscription identifiers of the
	// subscription(s) this delivery matched (v5).
	SubscriptionIDs []uint32
}

// DialOptions configures DialWithOptions. The zero value is an MQTT
// 3.1.1 clean-session client with a 60s keepalive.
type DialOptions struct {
	ClientID string
	// Version is 4 (MQTT 3.1.1, default) or 5 (MQTT 5.0).
	Version  int
	Username string
	Password string
	// PersistentSession requests clean_session=false (v3) /
	// clean_start=false (v5) so subscriptions and queued QoS 1/2
	// messages survive reconnect. For v5, SessionExpiry defaults to
	// 3600 when PersistentSession is set and SessionExpiry is 0
	// (a v5 session with expiry 0 ends at disconnect).
	PersistentSession bool
	// SessionExpiry is the v5 Session Expiry Interval in seconds
	// (0xFFFFFFFF = never expires).
	SessionExpiry uint32
	// KeepAlive in seconds; 0 means the default 60 unless
	// DisableKeepAlive is set (keepalive 0 on the wire).
	KeepAlive        uint16
	DisableKeepAlive bool
	// TopicAliasMaximum (v5) advertises how many outbound topic
	// aliases the server may use toward this client.
	TopicAliasMaximum uint16
	// MaxPacketSize (v5) declares the largest packet this client
	// accepts from the server.
	MaxPacketSize uint32
	// UserProperties are sent in the v5 CONNECT properties.
	UserProperties map[string]string
	// AuthMethod/AuthData (v5) request enhanced authentication. With
	// AuthMethod "SCRAM-SHA-256" (or "SCRAM-SHA-256-PLUS") and no
	// AuthData, the client runs the SCRAM exchange itself using
	// Username/Password and verifies the server-final verifier in
	// CONNACK. With AuthData set, it is sent as-is (interop testing;
	// an AUTH challenge then fails the dial).
	AuthMethod string
	AuthData   []byte
	// SCRAMChannelBinding selects channel binding for SCRAM over
	// TLS: "tls-server-end-point" or "tls-unique" (the latter is
	// unavailable under TLS 1.3). Setting it upgrades the wire auth
	// method to "SCRAM-SHA-256-PLUS"; naming the PLUS method
	// directly defaults the binding to "tls-server-end-point".
	SCRAMChannelBinding string
	// TLSConfig, when non-nil, dials mqtts (TLS).
	TLSConfig *tls.Config

	WillTopic         string
	WillPayload       []byte
	WillQoS           byte
	WillRetain        bool
	WillDelay         uint32 // v5 will delay interval, seconds
	WillMessageExpiry uint32 // v5, seconds; 0 = absent
}

// PublishOptions configures PublishWithOptions.
type PublishOptions struct {
	QoS    byte
	Retain bool
	// MessageExpiry (v5) in seconds; 0 = absent (never expires).
	MessageExpiry   uint32
	UserProperties  map[string]string
	ContentType     string
	ResponseTopic   string
	CorrelationData []byte
	// UseTopicAlias (v5) registers a topic alias on first publish to
	// a topic and sends an empty topic name with the alias after.
	UseTopicAlias bool
}

// SubscribeOptions configures SubscribeWithOptions.
type SubscribeOptions struct {
	QoS               byte
	NoLocal           bool // v5
	RetainAsPublished bool // v5
	RetainHandling    byte // v5: 0 send, 1 send if new, 2 never
	// SubscriptionID (v5, 1..268435455) is delivered back in the
	// SubscriptionIDs of matching messages.
	SubscriptionID uint32
}

type ackResult struct {
	ptype   byte
	reasons []byte
}

type Client struct {
	nc      net.Conn
	r       *bufio.Reader
	msgs    chan Message
	done    chan struct{}
	version int

	wmu sync.Mutex
	mu  sync.Mutex
	pid uint16

	waiters map[uint16]chan ackResult
	pingCh  chan struct{}

	aliasesIn  map[uint16]string
	aliasesOut map[string]uint16
	nextAlias  uint16
	aliasMax   uint16 // server's Topic Alias Maximum from CONNACK

	// SessionPresent is the CONNACK session-present flag.
	SessionPresent bool
	// ConnackReason is the v5 CONNACK reason code (0 on success).
	ConnackReason byte
	// ServerMaximumPacketSize / ServerTopicAliasMaximum are the v5
	// CONNACK properties of those names (0 when absent / v3).
	ServerMaximumPacketSize uint32
	ServerTopicAliasMaximum uint16
	AssignedClientID        string

	discMu     sync.Mutex
	discReason byte
	discSeen   bool

	// SCRAM state for Reauthenticate (empty unless enhanced auth
	// was used at CONNECT).
	username   string
	password   string
	authMethod string
	cbType     string
	authCh     chan authPacket
	reauthMu   sync.Mutex
}

type authPacket struct {
	reason byte
	method string
	data   []byte
}

func Dial(addr, clientID string) (*Client, error) {
	return DialWithOptions(addr, DialOptions{ClientID: clientID})
}

func DialWill(addr, clientID, willTopic string, willPayload []byte) (*Client, error) {
	return DialWithOptions(addr, DialOptions{
		ClientID: clientID, WillTopic: willTopic, WillPayload: willPayload,
	})
}

func DialWithOptions(addr string, o DialOptions) (*Client, error) {
	version := o.Version
	if version == 0 {
		version = 4
	}
	if version != 4 && version != 5 {
		return nil, fmt.Errorf("mqtt: unsupported version %d", version)
	}
	if version == 4 && (o.SessionExpiry > 0 || o.TopicAliasMaximum > 0 ||
		o.MaxPacketSize > 0 || len(o.UserProperties) > 0 || o.AuthMethod != "" ||
		o.SCRAMChannelBinding != "" ||
		o.WillDelay > 0 || o.WillMessageExpiry > 0) {
		return nil, fmt.Errorf("mqtt: MQTT 5 options set with Version 4")
	}
	// Resolve the SCRAM wire method and channel-binding type.
	authMethod := o.AuthMethod
	cbType := o.SCRAMChannelBinding
	if cbType != "" && cbType != "tls-unique" && cbType != "tls-server-end-point" {
		return nil, fmt.Errorf("mqtt: unknown SCRAM channel binding %q", cbType)
	}
	if cbType != "" {
		if authMethod != scramMethod && authMethod != scramMethodPlus {
			return nil, fmt.Errorf("mqtt: SCRAMChannelBinding requires SCRAM auth method")
		}
		if o.TLSConfig == nil {
			return nil, fmt.Errorf("mqtt: SCRAM channel binding requires TLS")
		}
		authMethod = scramMethodPlus
	}
	if authMethod == scramMethodPlus {
		if o.TLSConfig == nil {
			return nil, fmt.Errorf("mqtt: SCRAM-SHA-256-PLUS requires TLS")
		}
		if cbType == "" {
			cbType = "tls-server-end-point"
		}
	}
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
	keepalive := o.KeepAlive
	if keepalive == 0 && !o.DisableKeepAlive {
		keepalive = 60
	}
	var scram *scramClient
	var scramVerify func([]byte) bool
	flags := byte(0)
	if !o.PersistentSession {
		flags |= 0x02 // clean session / clean start
	}
	if o.WillTopic != "" {
		flags |= 0x04 | (o.WillQoS&0x3)<<3
		if o.WillRetain {
			flags |= 0x20
		}
	}
	if o.Password != "" {
		flags |= 0x40
	}
	if o.Username != "" {
		flags |= 0x80
	}
	var body []byte
	body = append(body, encodeStr("MQTT")...)
	body = append(body, byte(version), flags, byte(keepalive>>8), byte(keepalive))
	if version == 5 {
		var pw propWriter
		expiry := o.SessionExpiry
		if o.PersistentSession && expiry == 0 {
			expiry = 3600
		}
		if expiry > 0 {
			pw.u32Prop(propSessionExpiry, expiry)
		}
		if o.TopicAliasMaximum > 0 {
			pw.u16Prop(propTopicAliasMax, o.TopicAliasMaximum)
		}
		if o.MaxPacketSize > 0 {
			pw.u32Prop(propMaximumPacket, o.MaxPacketSize)
		}
		if authMethod != "" {
			pw.strProp(propAuthMethod, authMethod)
			if o.AuthData != nil {
				pw.binProp(propAuthData, o.AuthData)
			} else if authMethod == scramMethod || authMethod == scramMethodPlus {
				var cbData []byte
				if cbType != "" {
					tc, ok := nc.(*tls.Conn)
					if !ok {
						nc.Close()
						return nil, fmt.Errorf("mqtt: SCRAM channel binding requires TLS")
					}
					var err error
					cbData, err = clientChannelBindingData(tc, cbType)
					if err != nil {
						nc.Close()
						return nil, err
					}
				}
				var clientFirst []byte
				scram, clientFirst = newSCRAMClient(o.Username, o.Password, cbType, cbData)
				pw.binProp(propAuthData, clientFirst)
			}
		}
		for _, k := range sortedKeys(o.UserProperties) {
			pw.userProp(k, o.UserProperties[k])
		}
		body = append(body, pw.bytes()...)
	}
	body = append(body, encodeStr(o.ClientID)...)
	if o.WillTopic != "" {
		if version == 5 {
			var pw propWriter
			if o.WillDelay > 0 {
				pw.u32Prop(propWillDelay, o.WillDelay)
			}
			if o.WillMessageExpiry > 0 {
				pw.u32Prop(propMessageExpiry, o.WillMessageExpiry)
			}
			body = append(body, pw.bytes()...)
		}
		body = append(body, encodeStr(o.WillTopic)...)
		body = append(body, encodeStr(string(o.WillPayload))...)
	}
	if o.Username != "" {
		body = append(body, encodeStr(o.Username)...)
	}
	if o.Password != "" {
		body = append(body, encodeStr(o.Password)...)
	}
	if err := writePacket(nc, 0x10, body); err != nil {
		nc.Close()
		return nil, err
	}
	r := bufio.NewReader(nc)
	nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b0 byte
	var resp []byte
	for {
		var err error
		b0, resp, err = readPacket(r)
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("mqtt: CONNACK failed: %w", err)
		}
		if b0>>4 != 15 { // not AUTH: this is the CONNACK (or an error)
			break
		}
		// AUTH challenge during SCRAM enhanced authentication.
		if scram == nil || len(resp) < 1 || resp[0] != reasonContinueAuth {
			nc.Close()
			return nil, fmt.Errorf("mqtt: unexpected AUTH packet")
		}
		rd := &reader{b: resp, pos: 1}
		p, perr := parseProps(rd)
		if perr != nil || p.authMethod != authMethod {
			nc.Close()
			return nil, fmt.Errorf("mqtt: bad AUTH challenge")
		}
		final, verify, ferr := scram.clientFinal(p.authData)
		if ferr != nil {
			nc.Close()
			return nil, ferr
		}
		scramVerify = verify
		var pw propWriter
		pw.strProp(propAuthMethod, authMethod)
		pw.binProp(propAuthData, final)
		if err := writePacket(nc, 0xF0, append([]byte{reasonContinueAuth}, pw.bytes()...)); err != nil {
			nc.Close()
			return nil, err
		}
	}
	nc.SetReadDeadline(time.Time{})
	if b0 != 0x20 || len(resp) < 2 {
		nc.Close()
		return nil, fmt.Errorf("mqtt: CONNACK failed %x", resp)
	}
	cl := &Client{
		nc: nc, r: r, msgs: make(chan Message, 256), done: make(chan struct{}),
		version: version, waiters: map[uint16]chan ackResult{},
		aliasesIn: map[uint16]string{}, aliasesOut: map[string]uint16{},
		SessionPresent: resp[0]&0x1 != 0,
		authCh:         make(chan authPacket, 4),
	}
	if scram != nil {
		cl.username, cl.password = o.Username, o.Password
		cl.authMethod, cl.cbType = authMethod, cbType
	}
	if version == 5 {
		cl.ConnackReason = resp[1]
		if resp[1] != 0 {
			nc.Close()
			return nil, fmt.Errorf("mqtt: CONNACK refused, reason 0x%02x", resp[1])
		}
		if len(resp) > 2 {
			rd := &reader{b: resp, pos: 2}
			if p, perr := parseProps(rd); perr == nil {
				if p.maximumPacket != nil {
					cl.ServerMaximumPacketSize = *p.maximumPacket
				}
				if p.topicAliasMax != nil {
					cl.ServerTopicAliasMaximum = *p.topicAliasMax
					cl.aliasMax = *p.topicAliasMax
				}
				cl.AssignedClientID = p.assignedID
				if scramVerify != nil && !scramVerify(p.authData) {
					nc.Close()
					return nil, fmt.Errorf("mqtt: SCRAM server-final verification failed")
				}
			}
		}
	} else if resp[1] != 0 {
		nc.Close()
		return nil, fmt.Errorf("mqtt: CONNACK refused, return code %d", resp[1])
	}
	go cl.readLoop()
	return cl, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (cl *Client) write(b0 byte, body []byte) error {
	cl.wmu.Lock()
	defer cl.wmu.Unlock()
	return writePacket(cl.nc, b0, body)
}

func (cl *Client) nextPID() uint16 {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	cl.pid++
	if cl.pid == 0 {
		cl.pid = 1
	}
	return cl.pid
}

func (cl *Client) registerWaiter(pid uint16) chan ackResult {
	ch := make(chan ackResult, 1)
	cl.mu.Lock()
	cl.waiters[pid] = ch
	cl.mu.Unlock()
	return ch
}

func (cl *Client) dropWaiter(pid uint16) {
	cl.mu.Lock()
	delete(cl.waiters, pid)
	cl.mu.Unlock()
}

func (cl *Client) notifyWaiter(pid uint16, res ackResult) {
	cl.mu.Lock()
	ch := cl.waiters[pid]
	delete(cl.waiters, pid)
	cl.mu.Unlock()
	if ch != nil {
		ch <- res
	}
}

func waitAck(ch chan ackResult, what string) (ackResult, error) {
	select {
	case res := <-ch:
		return res, nil
	case <-time.After(10 * time.Second):
		return ackResult{}, fmt.Errorf("mqtt: timeout waiting for %s", what)
	}
}

// Done is closed when the client's read loop exits (disconnect,
// server DISCONNECT, or network error).
func (cl *Client) Done() <-chan struct{} { return cl.done }

// DisconnectReason returns the reason code of a server DISCONNECT
// packet, if one was received.
func (cl *Client) DisconnectReason() (byte, bool) {
	cl.discMu.Lock()
	defer cl.discMu.Unlock()
	return cl.discReason, cl.discSeen
}

func (cl *Client) readLoop() {
	defer close(cl.done)
	for {
		b0, body, err := readPacket(cl.r)
		if err != nil {
			return
		}
		ptype := b0 >> 4
		switch ptype {
		case 3: // PUBLISH
			cl.handleIncomingPublish(b0, body)
		case 4, 7: // PUBACK, PUBCOMP
			if len(body) >= 2 {
				cl.notifyWaiter(uint16(body[0])<<8|uint16(body[1]), ackResult{ptype: ptype})
			}
		case 5: // PUBREC -> PUBREL (outbound QoS 2)
			if len(body) >= 2 {
				pid := uint16(body[0])<<8 | uint16(body[1])
				ack := []byte{body[0], body[1]}
				if cl.version == 5 {
					var pw propWriter
					ack = append(ack, 0)
					ack = append(ack, pw.bytes()...)
				}
				cl.write(0x62, ack)
				_ = pid
			}
		case 6: // PUBREL -> PUBCOMP (inbound QoS 2; message already delivered)
			if len(body) >= 2 {
				ack := []byte{body[0], body[1]}
				if cl.version == 5 {
					var pw propWriter
					ack = append(ack, 0)
					ack = append(ack, pw.bytes()...)
				}
				cl.write(0x70, ack)
			}
		case 9, 11: // SUBACK, UNSUBACK
			if len(body) >= 2 {
				pid := uint16(body[0])<<8 | uint16(body[1])
				rest := body[2:]
				if cl.version == 5 && len(rest) > 0 {
					rd := &reader{b: rest}
					if _, err := parseProps(rd); err == nil {
						rest = rest[rd.pos:]
					}
				}
				cl.notifyWaiter(pid, ackResult{ptype: ptype, reasons: append([]byte(nil), rest...)})
			}
		case 13: // PINGRESP
			cl.mu.Lock()
			ch := cl.pingCh
			cl.pingCh = nil
			cl.mu.Unlock()
			if ch != nil {
				close(ch)
			}
		case 15: // AUTH (re-authentication exchange)
			if p, ok := parseAuthPacket(body); ok {
				select {
				case cl.authCh <- authPacket{reason: body[0], method: p.authMethod, data: p.authData}:
				default: // nobody re-authenticating; drop
				}
			}
		case 14: // DISCONNECT from server
			cl.discMu.Lock()
			cl.discSeen = true
			if len(body) >= 1 {
				cl.discReason = body[0]
			}
			cl.discMu.Unlock()
			return
		}
	}
}

func (cl *Client) handleIncomingPublish(b0 byte, body []byte) {
	rd := &reader{b: body}
	topic := rd.str()
	qos := (b0 >> 1) & 0x3
	retain := b0&0x1 != 0
	var pid uint16
	if qos > 0 {
		pid = rd.u16()
	}
	m := Message{QoS: qos, Retain: retain}
	if cl.version == 5 {
		p, err := parseProps(rd)
		if err != nil {
			return
		}
		m.UserProperties = p.userMap()
		if p.messageExpiry != nil {
			m.MessageExpiry, m.HasExpiry = *p.messageExpiry, true
		}
		m.ContentType = p.contentType
		m.ResponseTopic = p.responseTopic
		m.CorrelationData = p.correlation
		m.SubscriptionIDs = p.subscriptionIDs
		if p.topicAlias != nil {
			alias := *p.topicAlias
			if topic == "" {
				topic = cl.aliasesIn[alias]
			} else {
				cl.aliasesIn[alias] = topic
			}
		}
	}
	if rd.err != nil {
		return
	}
	m.Topic = topic
	m.Payload = append([]byte(nil), body[rd.pos:]...)
	// Acknowledge before queueing so a full msgs buffer cannot stall
	// the handshake. QoS 2 messages are delivered on PUBLISH (the
	// PUBREL that follows only draws a PUBCOMP).
	if qos == 1 {
		cl.sendClientAck(0x40, pid)
	} else if qos == 2 {
		cl.sendClientAck(0x50, pid)
	}
	cl.msgs <- m
}

func (cl *Client) sendClientAck(b0 byte, pid uint16) {
	body := []byte{byte(pid >> 8), byte(pid)}
	if cl.version == 5 {
		var pw propWriter
		body = append(body, 0)
		body = append(body, pw.bytes()...)
	}
	cl.write(b0, body)
}

// Publish sends one message. QoS 1 waits for PUBACK and QoS 2 waits
// for the full PUBREC/PUBREL/PUBCOMP handshake to complete.
func (cl *Client) Publish(topic string, payload []byte, qos byte, retain bool) error {
	return cl.PublishWithOptions(topic, payload, PublishOptions{QoS: qos, Retain: retain})
}

func (cl *Client) PublishWithOptions(topic string, payload []byte, o PublishOptions) error {
	if o.QoS > 2 {
		return fmt.Errorf("mqtt: invalid QoS %d", o.QoS)
	}
	if cl.version == 4 && (o.UseTopicAlias || o.MessageExpiry > 0 ||
		len(o.UserProperties) > 0 || o.ContentType != "" ||
		o.ResponseTopic != "" || o.CorrelationData != nil) {
		return fmt.Errorf("mqtt: MQTT 5 publish options on a 3.1.1 client")
	}
	pid := cl.nextPID()
	wireTopic := topic
	var pw propWriter
	if cl.version == 5 {
		if o.UseTopicAlias {
			cl.mu.Lock()
			if alias, ok := cl.aliasesOut[topic]; ok {
				wireTopic = ""
				pw.u16Prop(propTopicAlias, alias)
				cl.mu.Unlock()
			} else {
				if cl.aliasMax == 0 || cl.nextAlias >= cl.aliasMax {
					cl.mu.Unlock()
					return fmt.Errorf("mqtt: no topic alias available (server maximum %d)", cl.aliasMax)
				}
				cl.nextAlias++
				cl.aliasesOut[topic] = cl.nextAlias
				pw.u16Prop(propTopicAlias, cl.nextAlias)
				cl.mu.Unlock()
			}
		}
		if o.MessageExpiry > 0 {
			pw.u32Prop(propMessageExpiry, o.MessageExpiry)
		}
		if o.ContentType != "" {
			pw.strProp(propContentType, o.ContentType)
		}
		if o.ResponseTopic != "" {
			pw.strProp(propResponseTopic, o.ResponseTopic)
		}
		if o.CorrelationData != nil {
			pw.binProp(propCorrelationData, o.CorrelationData)
		}
		for _, k := range sortedKeys(o.UserProperties) {
			pw.userProp(k, o.UserProperties[k])
		}
	}
	body := encodeStr(wireTopic)
	if o.QoS > 0 {
		body = append(body, byte(pid>>8), byte(pid))
	}
	if cl.version == 5 {
		body = append(body, pw.bytes()...)
	}
	body = append(body, payload...)
	b0 := byte(0x30) | o.QoS<<1
	if o.Retain {
		b0 |= 1
	}
	var waiter chan ackResult
	if o.QoS > 0 {
		waiter = cl.registerWaiter(pid)
		defer cl.dropWaiter(pid)
	}
	if err := cl.write(b0, body); err != nil {
		return err
	}
	if waiter != nil {
		what := "PUBACK"
		if o.QoS == 2 {
			what = "PUBCOMP"
		}
		_, err := waitAck(waiter, what)
		return err
	}
	return nil
}

// Subscribe subscribes at QoS 1 (as before) and waits for SUBACK.
func (cl *Client) Subscribe(filter string) (<-chan Message, error) {
	return cl.SubscribeWithOptions(filter, SubscribeOptions{QoS: 1})
}

// SubscribeQoS subscribes at the given QoS and waits for SUBACK.
func (cl *Client) SubscribeQoS(filter string, qos byte) (<-chan Message, error) {
	return cl.SubscribeWithOptions(filter, SubscribeOptions{QoS: qos})
}

func (cl *Client) SubscribeWithOptions(filter string, o SubscribeOptions) (<-chan Message, error) {
	if cl.version == 4 && (o.NoLocal || o.RetainAsPublished || o.RetainHandling > 0 || o.SubscriptionID != 0) {
		return nil, fmt.Errorf("mqtt: MQTT 5 subscribe options on a 3.1.1 client")
	}
	pid := cl.nextPID()
	body := []byte{byte(pid >> 8), byte(pid)}
	if cl.version == 5 {
		var pw propWriter
		if o.SubscriptionID != 0 {
			pw.varintProp(propSubscriptionID, o.SubscriptionID)
		}
		body = append(body, pw.bytes()...)
	}
	body = append(body, encodeStr(filter)...)
	opts := o.QoS & 0x3
	if cl.version == 5 {
		if o.NoLocal {
			opts |= 0x04
		}
		if o.RetainAsPublished {
			opts |= 0x08
		}
		opts |= (o.RetainHandling & 0x3) << 4
	}
	body = append(body, opts)
	waiter := cl.registerWaiter(pid)
	defer cl.dropWaiter(pid)
	if err := cl.write(0x82, body); err != nil {
		return nil, err
	}
	res, err := waitAck(waiter, "SUBACK")
	if err != nil {
		return nil, err
	}
	if len(res.reasons) > 0 && res.reasons[0] > 2 {
		return nil, fmt.Errorf("mqtt: subscribe refused, reason 0x%02x", res.reasons[0])
	}
	return cl.msgs, nil
}

// Unsubscribe removes a subscription and waits for UNSUBACK.
func (cl *Client) Unsubscribe(filter string) error {
	pid := cl.nextPID()
	body := []byte{byte(pid >> 8), byte(pid)}
	if cl.version == 5 {
		var pw propWriter
		body = append(body, pw.bytes()...)
	}
	body = append(body, encodeStr(filter)...)
	waiter := cl.registerWaiter(pid)
	defer cl.dropWaiter(pid)
	if err := cl.write(0xA2, body); err != nil {
		return err
	}
	_, err := waitAck(waiter, "UNSUBACK")
	return err
}

// Ping sends PINGREQ and waits for PINGRESP.
func (cl *Client) Ping() error {
	ch := make(chan struct{})
	cl.mu.Lock()
	cl.pingCh = ch
	cl.mu.Unlock()
	if err := cl.write(0xC0, nil); err != nil {
		return err
	}
	select {
	case <-ch:
		return nil
	case <-time.After(10 * time.Second):
		return fmt.Errorf("mqtt: timeout waiting for PINGRESP")
	}
}

// Messages returns the delivery channel (also returned by Subscribe).
func (cl *Client) Messages() <-chan Message { return cl.msgs }

// Close disconnects gracefully (v5 DISCONNECT reason 0).
func (cl *Client) Close() error { return cl.Disconnect(0) }

// Disconnect sends DISCONNECT with the given v5 reason code (ignored
// for v3; reason 0x04 asks the server to publish the will) and closes.
func (cl *Client) Disconnect(reason byte) error {
	if cl.version == 5 {
		var pw propWriter
		cl.write(0xE0, append([]byte{reason}, pw.bytes()...))
	} else {
		cl.write(0xE0, nil)
	}
	return cl.nc.Close()
}

// Kill closes ungracefully (triggers will).
func (cl *Client) Kill() error { return cl.nc.Close() }

// Reauthenticate re-runs the SCRAM exchange on the connected session
// (MQTT 5 AUTH 0x19, §4.12) with the credentials from CONNECT. It
// requires that the client connected with enhanced authentication.
// On failure the server disconnects (0x87) and Reauthenticate
// returns an error.
func (cl *Client) Reauthenticate() error {
	return cl.ReauthenticateWithPassword(cl.password)
}

// ReauthenticateWithPassword is Reauthenticate with a (possibly
// rotated) password; the username stays the connected username.
func (cl *Client) ReauthenticateWithPassword(password string) error {
	cl.reauthMu.Lock()
	defer cl.reauthMu.Unlock()
	if cl.version != 5 || cl.authMethod == "" {
		return fmt.Errorf("mqtt: re-authentication requires MQTT 5 enhanced auth at CONNECT")
	}
	var cbData []byte
	if cl.cbType != "" {
		tc, ok := cl.nc.(*tls.Conn)
		if !ok {
			return fmt.Errorf("mqtt: SCRAM channel binding requires TLS")
		}
		var err error
		cbData, err = clientChannelBindingData(tc, cl.cbType)
		if err != nil {
			return err
		}
	}
	scram, clientFirst := newSCRAMClient(cl.username, password, cl.cbType, cbData)
	sendAuth := func(reason byte, data []byte) error {
		var pw propWriter
		pw.strProp(propAuthMethod, cl.authMethod)
		if data != nil {
			pw.binProp(propAuthData, data)
		}
		return cl.write(0xF0, append([]byte{reason}, pw.bytes()...))
	}
	recvAuth := func() (authPacket, error) {
		select {
		case pkt := <-cl.authCh:
			return pkt, nil
		case <-cl.done:
			if reason, seen := cl.DisconnectReason(); seen {
				return authPacket{}, fmt.Errorf("mqtt: re-authentication refused, DISCONNECT 0x%02x", reason)
			}
			return authPacket{}, fmt.Errorf("mqtt: connection closed during re-authentication")
		case <-time.After(10 * time.Second):
			return authPacket{}, fmt.Errorf("mqtt: timeout during re-authentication")
		}
	}
	if err := sendAuth(reasonReauthenticate, clientFirst); err != nil {
		return err
	}
	pkt, err := recvAuth()
	if err != nil {
		return err
	}
	if pkt.reason == reasonContinueAuth && len(pkt.data) == 0 {
		// Server prompt: client-first goes in a continuation AUTH.
		if err := sendAuth(reasonContinueAuth, clientFirst); err != nil {
			return err
		}
		pkt, err = recvAuth()
		if err != nil {
			return err
		}
	}
	if pkt.reason != reasonContinueAuth || pkt.method != cl.authMethod {
		return fmt.Errorf("mqtt: unexpected AUTH 0x%02x during re-authentication", pkt.reason)
	}
	final, verify, err := scram.clientFinal(pkt.data)
	if err != nil {
		return err
	}
	if err := sendAuth(reasonContinueAuth, final); err != nil {
		return err
	}
	pkt, err = recvAuth()
	if err != nil {
		return err
	}
	if pkt.reason != reasonSuccess || pkt.method != cl.authMethod {
		return fmt.Errorf("mqtt: unexpected AUTH 0x%02x completing re-authentication", pkt.reason)
	}
	if !verify(pkt.data) {
		return fmt.Errorf("mqtt: SCRAM server-final verification failed on re-authentication")
	}
	cl.password = password
	return nil
}
