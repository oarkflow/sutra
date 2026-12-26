package amqp

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Options configures the broker server.
type Options struct {
	ChannelMax uint16 // default 2047
	FrameMax   uint32 // default 131072
	Heartbeat  uint16 // seconds, default 60

	// CheckAuth, when non-nil, verifies PLAIN credentials from
	// connection.start-ok. Returning false rejects the connection with
	// connection.close 403 ACCESS_REFUSED. When nil, any credentials
	// (or none) are accepted, matching the original handshake subset.
	CheckAuth func(username, password string) bool

	// Broker, when non-nil, is the shared broker state.
	// When nil each Serve call creates a fresh broker. Share one
	// Broker across listeners to route between them.
	Broker *Broker

	// TLSConfig, when non-nil, wraps the listener in TLS (AMQPS).
	// ServeTLS is the explicit form and requires it.
	TLSConfig *tls.Config

	// Store is the persistence hook for durable queues/exchanges and
	// persistent messages. When nil, an in-memory store is used
	// (nothing survives restart). Use NewWALStore (append log +
	// replay + compaction) or NewFileStore (snapshot) for durability
	// across broker restarts. When Broker is also set, the store is
	// attached to it (loading any saved state) on first Serve.
	Store Store
}

func (o Options) withDefaults() Options {
	if o.ChannelMax == 0 {
		o.ChannelMax = 2047
	}
	if o.FrameMax == 0 {
		o.FrameMax = 131072
	}
	if o.Heartbeat == 0 {
		o.Heartbeat = 60
	}
	if o.Broker == nil {
		o.Broker = NewBroker()
	}
	if o.Store != nil {
		o.Broker.attachStore(o.Store)
	} else if o.Broker.store == nil {
		o.Broker.attachStore(NewMemoryStore())
	}
	return o
}

// Broker is the AMQP broker state: exchanges, queues, bindings,
// consumers, and unacked deliveries. It is safe for concurrent use.
// The root Broker is the "/" vhost; other vhosts are child brokers
// with isolated exchanges/queues sharing the root's locks and store.
type Broker struct {
	mu         *sync.Mutex
	dispatchMu *sync.Mutex // serializes collect+write of deliveries
	exchanges  map[string]*exchangeState
	queues     map[string]*queueState
	queueOrder []*queueState // declaration order, for deterministic dispatch
	nextID     uint64

	root     *Broker            // self for the root ("/") broker
	vhost    string             // this broker's vhost name
	children map[string]*Broker // root only: non-"/" vhosts
	store    Store              // root only
	storeErr error              // last snapshot/WAL save error, if any

	// WAL diffing / unacked recovery (root only).
	lastSnapshot *StoredState
	channels     map[*channelState]*Broker // live channels -> their vhost broker

	// Clustering subset (root only; see cluster.go).
	nodeName       string
	cluster        *clusterState
	lastOverflow   bool            // a reject-publish queue rejected during routeLocked
	mirroredQueues map[string]bool // vhost\x00queue this node is mirror-primary for
	loading        bool            // replaying stored state: overflow limits bypassed
}

type exchangeState struct {
	name       string
	typ        string // direct | fanout | topic | headers
	durable    bool
	autoDelete bool
	internal   bool
	alternate  string // x-alternate-exchange: unroutable messages reroute here
	bindings   []binding
}

type binding struct {
	queue *queueState
	key   string
	args  map[string]any
}

type queueState struct {
	name           string
	msgs           []*message
	consumers      []*consumer
	rr             int
	durable        bool
	exclusiveOwner *connState
	autoDelete     bool
	hadConsumer    bool
	args           map[string]any // declare arguments (DLX/TTL honored)
	dlx            string         // x-dead-letter-exchange
	dlxRoutingKey  string         // x-dead-letter-routing-key ("" = original)
	hasDLXKey      bool
	msgTTLms       int64  // x-message-ttl, 0 = none
	maxLength      int64  // x-max-length (ready messages), 0 = none
	maxLengthBytes int64  // x-max-length-bytes (ready bodies), 0 = none
	overflow       string // x-overflow: drop-head (default) | reject-publish | reject-publish-dlx
	mirrored       bool   // cluster mirror copy: not served until promoted
}

type message struct {
	id          uint64 // stable identity for WAL diffing (persistent msgs)
	body        []byte
	props       ContentProperties
	exchange    string
	routingKey  string
	redelivered bool
	expiresAt   time.Time // zero = never expires
	deaths      int       // dead-letter count (cycle cap)
}

type consumer struct {
	tag   string
	queue *queueState
	ch    *channelState
	noAck bool
}

type unacked struct {
	msg      *message
	queue    *queueState
	consumer *consumer
}

// NewBroker creates a broker with the default exchange ("") and the
// predefined amq.direct / amq.fanout / amq.topic / amq.headers
// exchanges in the "/" vhost.
func NewBroker() *Broker {
	b := &Broker{
		mu: &sync.Mutex{}, dispatchMu: &sync.Mutex{},
		exchanges: make(map[string]*exchangeState),
		queues:    make(map[string]*queueState),
		vhost:     "/", children: make(map[string]*Broker),
		channels: make(map[*channelState]*Broker),
	}
	b.root = b
	b.initExchanges()
	return b
}

func (b *Broker) initExchanges() {
	b.exchanges[""] = &exchangeState{name: "", typ: "direct"}
	b.exchanges["amq.direct"] = &exchangeState{name: "amq.direct", typ: "direct", durable: true}
	b.exchanges["amq.fanout"] = &exchangeState{name: "amq.fanout", typ: "fanout", durable: true}
	b.exchanges["amq.topic"] = &exchangeState{name: "amq.topic", typ: "topic", durable: true}
	b.exchanges["amq.headers"] = &exchangeState{name: "amq.headers", typ: "headers", durable: true}
}

// vhostBroker returns (creating if needed) the isolated broker for a
// vhost. "" and "/" are the root broker.
func (b *Broker) vhostBroker(vhost string) *Broker {
	if vhost == "" || vhost == "/" {
		return b.root
	}
	root := b.root
	root.mu.Lock()
	defer root.mu.Unlock()
	if child, ok := root.children[vhost]; ok {
		return child
	}
	child := &Broker{
		mu: root.mu, dispatchMu: root.dispatchMu,
		exchanges: make(map[string]*exchangeState),
		queues:    make(map[string]*queueState),
		root:      root, vhost: vhost,
	}
	child.initExchanges()
	root.children[vhost] = child
	return child
}

// QueueDepthInVhost is QueueDepth for a named vhost.
func (b *Broker) QueueDepthInVhost(vhost, name string) (int, bool) {
	child := b.vhostBroker(vhost)
	child.mu.Lock()
	defer child.mu.Unlock()
	q, ok := child.queues[name]
	if !ok {
		return 0, false
	}
	return len(q.msgs), true
}

// QueueDepth reports the number of ready (not unacked) messages in a
// queue, and whether the queue exists.
func (b *Broker) QueueDepth(name string) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	q, ok := b.queues[name]
	if !ok {
		return 0, false
	}
	return len(q.msgs), true
}

// Serve binds addr and serves the AMQP 0-9-1 broker subset in a
// goroutine. The handler (if non-nil) is an observer: it receives
// "session.open" (target = vhost), "messaging.publish", and
// "messaging.consume" interactions, but broker semantics are
// authoritative and handler replies/errors do not affect routing.
// Caller closes the listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with explicit tune/auth/broker options.
// ServeTLS is ServeWithOptions over TLS; opts.TLSConfig is required.
func ServeTLS(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.TLSConfig == nil {
		return nil, fmt.Errorf("amqp: ServeTLS requires Options.TLSConfig")
	}
	return ServeWithOptions(addr, h, opts)
}

func ServeWithOptions(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	opts = opts.withDefaults()
	if opts.TLSConfig != nil {
		ln = tls.NewListener(ln, opts.TLSConfig)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, h, opts)
		}
	}()
	return ln, nil
}

// --- connection / channel state -------------------------------------------

type connState struct {
	c      net.Conn
	broker *Broker
	h      kernel.Handler
	opts   Options

	wmu      sync.Mutex
	frameMax atomic.Uint32

	// Owned by the connection goroutine only.
	channels   map[uint16]*channelState
	opened     bool
	awaitClose bool // we sent connection.close; waiting for close-ok
	user       string
	vhost      string
	channelMax uint16
	heartbeat  uint16 // negotiated seconds, 0 = disabled
	hbStop     chan struct{}
	hbOnce     sync.Once
}

type channelState struct {
	id   uint16
	conn *connState

	// Guarded by broker.mu.
	consumers  map[string]*consumer
	unacked    map[uint64]*unacked
	nextTag    uint64
	prefetch   uint16
	qosGlobal  bool
	flowActive bool

	// Owned by the connection goroutine only.
	pending   *pendingPublish
	closing   bool // channel.close sent, awaiting channel.close-ok
	lastQueue string

	confirmMode    bool
	nextConfirmSeq uint64 // next publisher-confirm sequence, from 1
	txMode         bool
	txOps          []txOp
}

// txOp is one buffered transaction operation: a publish, or an
// ack/nack/reject (kind "ack" | "nack"), applied in order on commit.
type txOp struct {
	kind      string
	msg       *message // publish
	mandatory bool     // publish
	tag       uint64   // ack/nack
	multiple  bool     // ack/nack
	requeue   bool     // nack
}

type pendingPublish struct {
	exchange   string
	routingKey string
	mandatory  bool
	props      *ContentProperties
	bodySize   uint64
	body       []byte
}

func serveConn(c net.Conn, h kernel.Handler, opts Options) {
	cs := &connState{
		c: c, broker: opts.Broker, h: h, opts: opts,
		channels:   make(map[uint16]*channelState),
		channelMax: opts.ChannelMax,
	}
	cs.frameMax.Store(opts.FrameMax)
	defer func() {
		cs.hbOnce.Do(func() {
			if cs.hbStop != nil {
				close(cs.hbStop)
			}
		})
		cs.cleanupAllChannels()
		c.Close()
	}()
	greeting := make([]byte, 8)
	if _, err := io.ReadFull(c, greeting); err != nil {
		return
	}
	if string(greeting) != string(ProtocolHeader) {
		// Per spec, reply with our protocol header and close.
		_, _ = c.Write(ProtocolHeader)
		return
	}
	if err := cs.write(EncodeMethodFrame(0, ClassConnection, MethodStart,
		EncodeConnectionStart())); err != nil {
		return
	}
	for {
		if cs.heartbeat > 0 && !cs.awaitClose {
			// Heartbeat enforcement: silence for 2x the negotiated
			// interval (any frame, heartbeat included, resets it)
			// drops the connection.
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Duration(cs.heartbeat) * time.Second))
		}
		f, err := ReadFrame(c)
		if err != nil {
			return
		}
		if f.Type == FrameHeartbeat {
			_ = cs.write(EncodeFrame(Frame{Type: FrameHeartbeat, Channel: 0}))
			continue
		}
		if cs.awaitClose {
			// Only connection.close-ok (or EOF) ends the wait.
			if classID, methodID, _, err := ParseMethod(f); err == nil &&
				classID == ClassConnection && methodID == MethodCloseOK {
				return
			}
			continue
		}
		switch f.Type {
		case FrameMethod:
			if !cs.handleMethod(f) {
				return
			}
		case FrameHeader:
			cs.handleContentHeader(f)
		case FrameBody:
			cs.handleContentBody(f)
		default:
			return // unknown frame type: frame error, drop connection
		}
	}
}

func (cs *connState) write(b []byte) error {
	cs.wmu.Lock()
	defer cs.wmu.Unlock()
	_ = cs.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := cs.c.Write(b)
	_ = cs.c.SetWriteDeadline(time.Time{})
	return err
}

func (cs *connState) writeMethod(channel, classID, methodID uint16, args []byte) error {
	return cs.write(EncodeMethodFrame(channel, classID, methodID, args))
}

func (cs *connState) notify(op, target string, body []byte, meta map[string]string) {
	if cs.h == nil {
		return
	}
	kind := kernel.KindPubSub
	if op == "session.open" {
		kind = kernel.KindSession
	}
	_, _ = cs.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "amqp", Kind: kind, Operation: op, Target: target,
		Principal: cs.user, Body: body, Metadata: meta})
}

// connectionError sends connection.close and waits for close-ok.
func (cs *connState) connectionError(code uint16, text string, classID, methodID uint16) {
	args := binary.BigEndian.AppendUint16(nil, code)
	args = appendShortStr(args, text)
	args = binary.BigEndian.AppendUint16(args, classID)
	args = binary.BigEndian.AppendUint16(args, methodID)
	_ = cs.writeMethod(0, ClassConnection, MethodClose, args)
	cs.awaitClose = true
	// Bound the wait for close-ok so a silent peer cannot pin us.
	_ = cs.c.SetReadDeadline(time.Now().Add(10 * time.Second))
}

// channelError cleans up the channel (requeue unacked, drop consumers)
// and sends channel.close; the client answers channel.close-ok.
func (cs *connState) channelError(ch *channelState, code uint16, text string, classID, methodID uint16) {
	cs.broker.teardownChannel(ch)
	ch.closing = true
	ch.pending = nil
	args := binary.BigEndian.AppendUint16(nil, code)
	args = appendShortStr(args, text)
	args = binary.BigEndian.AppendUint16(args, classID)
	args = binary.BigEndian.AppendUint16(args, methodID)
	_ = cs.writeMethod(ch.id, ClassChannel, MethodChannelClose, args)
	cs.broker.pump()
}

// cleanupAllChannels requeues unacked deliveries and removes consumers
// for every channel on this connection. Idempotent.
func (cs *connState) cleanupAllChannels() {
	for _, ch := range cs.channels {
		cs.broker.teardownChannel(ch)
	}
	cs.channels = make(map[uint16]*channelState)
	// Exclusive queues die with their owning connection.
	cs.broker.mu.Lock()
	var exclusive []*queueState
	for _, q := range cs.broker.queueOrder {
		if q.exclusiveOwner == cs {
			exclusive = append(exclusive, q)
		}
	}
	for _, q := range exclusive {
		cs.broker.deleteQueueLocked(q)
	}
	cs.broker.persistLocked()
	cs.broker.mu.Unlock()
	cs.broker.pump()
}

// teardownChannel removes a channel's consumers and requeues its
// unacked messages (redelivered) at the front of their queues.
func (b *Broker) teardownChannel(ch *channelState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.root.channels, ch)
	for _, cons := range ch.consumers {
		b.removeConsumerLocked(cons)
	}
	ch.consumers = make(map[string]*consumer)
	// Requeue in delivery-tag order, preserving per-queue order.
	tags := make([]uint64, 0, len(ch.unacked))
	for tag := range ch.unacked {
		tags = append(tags, tag)
	}
	sortUint64s(tags)
	byQueue := make(map[*queueState][]*message)
	var order []*queueState
	for _, tag := range tags {
		u := ch.unacked[tag]
		u.msg.redelivered = true
		if _, seen := byQueue[u.queue]; !seen {
			order = append(order, u.queue)
		}
		byQueue[u.queue] = append(byQueue[u.queue], u.msg)
	}
	for _, q := range order {
		if b.queues[q.name] == q {
			q.msgs = append(byQueue[q], q.msgs...)
		}
	}
	ch.unacked = make(map[uint64]*unacked)
	ch.txOps = nil // channel teardown rolls back any open transaction
	b.persistLocked()
}

func sortUint64s(v []uint64) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// removeConsumerLocked detaches a consumer from its queue, applying
// queue auto-delete. Caller holds b.mu.
func (b *Broker) removeConsumerLocked(cons *consumer) {
	q := cons.queue
	for i, c := range q.consumers {
		if c == cons {
			q.consumers = append(q.consumers[:i], q.consumers[i+1:]...)
			break
		}
	}
	if q.autoDelete && q.hadConsumer && len(q.consumers) == 0 {
		b.deleteQueueLocked(q)
	}
}

func (b *Broker) deleteQueueLocked(q *queueState) {
	delete(b.queues, q.name)
	for i, x := range b.queueOrder {
		if x == q {
			b.queueOrder = append(b.queueOrder[:i], b.queueOrder[i+1:]...)
			break
		}
	}
	for _, ex := range b.exchanges {
		kept := ex.bindings[:0]
		for _, bind := range ex.bindings {
			if bind.queue != q {
				kept = append(kept, bind)
			}
		}
		ex.bindings = kept
	}
	q.msgs = nil
	q.consumers = nil
}

// --- method dispatch --------------------------------------------------------

// handleMethod returns false when the connection should close.
func (cs *connState) handleMethod(f Frame) bool {
	classID, methodID, args, err := ParseMethod(f)
	if err != nil {
		return false
	}
	if classID == ClassConnection {
		return cs.handleConnection(f.Channel, methodID, args)
	}
	if f.Channel == 0 {
		cs.connectionError(ReplyCommandInvalid, "method on channel 0", classID, methodID)
		return true
	}
	if !cs.opened {
		cs.connectionError(ReplyCommandInvalid, "connection not open", classID, methodID)
		return true
	}
	ch, exists := cs.channels[f.Channel]
	if classID == ClassChannel && methodID == MethodChannelOpen {
		if exists && !ch.closing {
			cs.channelError(ch, ReplyCommandInvalid, "channel already open", classID, methodID)
			return true
		}
		if cs.channelMax != 0 && f.Channel > cs.channelMax {
			cs.connectionError(ReplyChannelError, "channel number exceeds channel-max", classID, methodID)
			return true
		}
		ch = &channelState{
			id: f.Channel, conn: cs,
			consumers: make(map[string]*consumer),
			unacked:   make(map[uint64]*unacked),
			nextTag:   1, flowActive: true,
		}
		cs.channels[f.Channel] = ch
		cs.broker.root.mu.Lock()
		if cs.broker.root.channels == nil {
			cs.broker.root.channels = make(map[*channelState]*Broker)
		}
		cs.broker.root.channels[ch] = cs.broker
		cs.broker.root.mu.Unlock()
		// open-ok args: reserved longstr.
		_ = cs.writeMethod(f.Channel, ClassChannel, MethodChannelOpenOK, appendLongStr(nil, ""))
		return true
	}
	if !exists {
		if classID == ClassChannel && methodID == MethodChannelClose {
			_ = cs.writeMethod(f.Channel, ClassChannel, MethodChannelCloseOK, nil)
			return true
		}
		cs.connectionError(ReplyChannelError, "channel not open", classID, methodID)
		return true
	}
	if ch.closing {
		if classID == ClassChannel && methodID == MethodChannelCloseOK {
			delete(cs.channels, f.Channel)
		}
		// Anything else on a closing channel is ignored; content
		// frames for an in-flight publish land here too.
		return true
	}
	switch classID {
	case ClassConfirm:
		cs.handleConfirm(ch, methodID, args)
	case ClassTx:
		cs.handleTx(ch, methodID, args)
	case ClassChannel:
		cs.handleChannel(ch, methodID, args)
	case ClassExchange:
		cs.handleExchange(ch, methodID, args)
	case ClassQueue:
		cs.handleQueue(ch, methodID, args)
	case ClassBasic:
		cs.handleBasic(ch, methodID, args)
	default:
		cs.channelError(ch, ReplyNotImplemented,
			fmt.Sprintf("class %d not implemented in this subset", classID), classID, methodID)
	}
	return true
}

func (cs *connState) handleConnection(channel, methodID uint16, args []byte) bool {
	if channel != 0 {
		cs.connectionError(ReplyCommandInvalid, "connection method on non-zero channel",
			ClassConnection, methodID)
		return true
	}
	switch methodID {
	case MethodStartOK:
		if cs.opts.CheckAuth != nil && !cs.verifyPlain(args) {
			cs.connectionError(ReplyAccessRefused, "ACCESS_REFUSED - login was refused",
				ClassConnection, MethodStartOK)
			return true
		}
		// Record the username even without verification, when parseable.
		if user, _, ok := parsePlain(args); ok {
			cs.user = user
		}
		_ = cs.writeMethod(0, ClassConnection, MethodTune,
			EncodeConnectionTune(cs.opts.ChannelMax, cs.opts.FrameMax, cs.opts.Heartbeat))
	case MethodTuneOK:
		r := &argReader{b: args}
		clientChannelMax := r.u16()
		clientFrameMax := r.u32()
		clientHeartbeat := r.u16()
		if r.err == nil {
			if clientChannelMax != 0 && (cs.channelMax == 0 || clientChannelMax < cs.channelMax) {
				cs.channelMax = clientChannelMax
			}
			cs.frameMax.Store(negotiateFrameMax(cs.opts.FrameMax, clientFrameMax))
			cs.heartbeat = negotiateHeartbeat(cs.opts.Heartbeat, clientHeartbeat)
			cs.startHeartbeatSender()
		}
	case MethodOpen:
		vhost, _, err := readShortStr(args)
		if err != nil {
			return false
		}
		cs.vhost = vhost
		cs.broker = cs.broker.vhostBroker(vhost)
		cs.opened = true
		cs.notify("session.open", vhost, nil, nil)
		// open-ok args: reserved shortstr (empty).
		_ = cs.writeMethod(0, ClassConnection, MethodOpenOK, []byte{0})
	case MethodClose:
		_ = cs.writeMethod(0, ClassConnection, MethodCloseOK, nil)
		return false
	case MethodCloseOK:
		// Peer answered our connection.close (or sent it unsolicited).
		return false
	default:
		cs.connectionError(ReplyCommandInvalid, "unknown connection method",
			ClassConnection, methodID)
	}
	return true
}

// negotiateHeartbeat applies the AMQP rule: if either side proposes
// 0 the larger wins, otherwise the smaller.
func negotiateHeartbeat(server, client uint16) uint16 {
	switch {
	case server == 0:
		return client
	case client == 0:
		return server
	case client < server:
		return client
	default:
		return server
	}
}

// startHeartbeatSender sends a heartbeat frame every half interval
// (whether or not other traffic flowed; extra heartbeats are legal).
func (cs *connState) startHeartbeatSender() {
	if cs.heartbeat == 0 || cs.hbStop != nil {
		return
	}
	cs.hbStop = make(chan struct{})
	interval := time.Duration(cs.heartbeat) * time.Second / 2
	if interval <= 0 {
		interval = time.Second / 2
	}
	go func(stop chan struct{}) {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := cs.write(EncodeFrame(Frame{Type: FrameHeartbeat, Channel: 0})); err != nil {
					return
				}
			}
		}
	}(cs.hbStop)
}

func negotiateFrameMax(server, client uint32) uint32 {
	switch {
	case server == 0:
		return client
	case client == 0:
		return server
	case client < server:
		return client
	default:
		return server
	}
}

// parsePlain extracts PLAIN credentials from connection.start-ok args:
// client-properties table, mechanism longstr, response longstr, locale.
func parsePlain(args []byte) (user, pass string, ok bool) {
	r := &argReader{b: args}
	_ = r.table()
	mechanism := r.longStr()
	response := r.longStr()
	_ = r.longStr()
	if r.err != nil || mechanism != "PLAIN" {
		return "", "", false
	}
	parts := strings.Split(response, "\x00")
	// PLAIN response is "\0authcid\0passwd" (authzid empty).
	if len(parts) != 3 {
		return "", "", false
	}
	return parts[1], parts[2], true
}

func (cs *connState) verifyPlain(args []byte) bool {
	user, pass, ok := parsePlain(args)
	return ok && cs.opts.CheckAuth(user, pass)
}

func (cs *connState) handleChannel(ch *channelState, methodID uint16, args []byte) {
	switch methodID {
	case MethodChannelFlow:
		r := &argReader{b: args}
		active := r.bits(1)[0]
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed channel.flow", ClassChannel, methodID)
			return
		}
		cs.broker.mu.Lock()
		ch.flowActive = active
		cs.broker.mu.Unlock()
		_ = cs.writeMethod(ch.id, ClassChannel, MethodChannelFlowOK, appendBits(nil, active))
		if active {
			cs.broker.pump()
		}
	case MethodChannelFlowOK:
		// Server-initiated flow is never sent; ignore.
	case MethodChannelClose:
		cs.broker.teardownChannel(ch)
		delete(cs.channels, ch.id)
		_ = cs.writeMethod(ch.id, ClassChannel, MethodChannelCloseOK, nil)
		cs.broker.pump()
	case MethodChannelCloseOK:
		delete(cs.channels, ch.id)
	default:
		cs.channelError(ch, ReplyNotImplemented, "channel method not implemented", ClassChannel, methodID)
	}
}

// --- exchange ---------------------------------------------------------------

func (cs *connState) handleExchange(ch *channelState, methodID uint16, args []byte) {
	b := cs.broker
	switch methodID {
	case MethodExchangeDeclare:
		r := &argReader{b: args}
		_ = r.u16() // reserved
		name := r.shortStr()
		typ := r.shortStr()
		bits := r.bits(5) // passive, durable, auto-delete, internal, nowait
		declareArgs := r.table()
		alternate := argString(declareArgs, "x-alternate-exchange")
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed exchange.declare", ClassExchange, methodID)
			return
		}
		passive, durable, autoDelete, internal, nowait := bits[0], bits[1], bits[2], bits[3], bits[4]
		if typ == "" {
			typ = "direct"
		}
		b.mu.Lock()
		ex, exists := b.exchanges[name]
		var errCode uint16
		var errText string
		switch {
		case name == "":
			errCode, errText = ReplyAccessRefused, "cannot declare the default exchange"
		case typ != "direct" && typ != "fanout" && typ != "topic" && typ != "headers":
			errCode, errText = ReplyPreconditionFailed, "unknown exchange type '"+typ+"'"
		case exists && ex.typ != typ:
			errCode, errText = ReplyPreconditionFailed, "exchange redeclared with different type"
		case exists && !passive && ex.alternate != alternate:
			errCode, errText = ReplyPreconditionFailed, "exchange redeclared with different alternate exchange"
		case passive && !exists:
			errCode, errText = ReplyNotFound, "no exchange '"+name+"'"
		case !exists:
			b.exchanges[name] = &exchangeState{name: name, typ: typ,
				durable: durable, autoDelete: autoDelete, internal: internal,
				alternate: alternate}
		}
		if errCode == 0 {
			b.persistLocked()
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassExchange, methodID)
			return
		}
		if !nowait {
			_ = cs.writeMethod(ch.id, ClassExchange, MethodExchangeDeclareOK, nil)
		}
	case MethodExchangeDelete:
		r := &argReader{b: args}
		_ = r.u16()
		name := r.shortStr()
		bits := r.bits(2) // if-unused, nowait
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed exchange.delete", ClassExchange, methodID)
			return
		}
		b.mu.Lock()
		ex, exists := b.exchanges[name]
		var errCode uint16
		var errText string
		switch {
		case name == "" || strings.HasPrefix(name, "amq."):
			errCode, errText = ReplyAccessRefused, "cannot delete a predefined exchange"
		case !exists:
			errCode, errText = ReplyNotFound, "no exchange '"+name+"'"
		case bits[0] && len(ex.bindings) > 0:
			errCode, errText = ReplyPreconditionFailed, "exchange in use"
		default:
			delete(b.exchanges, name)
		}
		if errCode == 0 {
			b.persistLocked()
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassExchange, methodID)
			return
		}
		if !bits[1] {
			_ = cs.writeMethod(ch.id, ClassExchange, MethodExchangeDeleteOK, nil)
		}
	default:
		// Includes exchange.bind/unbind (exchange-to-exchange routing).
		cs.channelError(ch, ReplyNotImplemented,
			"exchange method not implemented in this subset", ClassExchange, methodID)
	}
}

// --- queue ------------------------------------------------------------------

func (cs *connState) handleQueue(ch *channelState, methodID uint16, args []byte) {
	b := cs.broker
	switch methodID {
	case MethodQueueDeclare:
		r := &argReader{b: args}
		_ = r.u16()
		name := r.shortStr()
		bits := r.bits(5) // passive, durable, exclusive, auto-delete, nowait
		declareArgs := r.table()
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed queue.declare", ClassQueue, methodID)
			return
		}
		passive, durable, exclusive, autoDelete, nowait := bits[0], bits[1], bits[2], bits[3], bits[4]
		b.mu.Lock()
		if name == "" && !passive {
			b.nextID++
			name = fmt.Sprintf("amq.gen-%d", b.nextID)
		}
		q, exists := b.queues[name]
		var errCode uint16
		var errText string
		switch {
		case passive && !exists:
			errCode, errText = ReplyNotFound, "no queue '"+name+"'"
		case exists && q.exclusiveOwner != nil && q.exclusiveOwner != cs:
			errCode, errText = ReplyResourceLocked, "queue '"+name+"' is exclusive to another connection"
		case exists && (q.durable != durable || q.autoDelete != autoDelete ||
			(q.exclusiveOwner != nil) != exclusive ||
			!passive && (q.dlx != argString(declareArgs, "x-dead-letter-exchange") ||
				q.msgTTLms != argInt64(declareArgs, "x-message-ttl") ||
				q.maxLength != argInt64(declareArgs, "x-max-length") ||
				q.maxLengthBytes != argInt64(declareArgs, "x-max-length-bytes") ||
				q.overflow != overflowArg(declareArgs))):
			errCode, errText = ReplyPreconditionFailed, "queue redeclared with different parameters"
		case !exists:
			q = &queueState{name: name, durable: durable, autoDelete: autoDelete, args: declareArgs}
			applyQueueArgs(q, declareArgs)
			if exclusive {
				q.exclusiveOwner = cs
			}
			b.queues[name] = q
			b.queueOrder = append(b.queueOrder, q)
		}
		var msgCount, consumerCount uint32
		if errCode == 0 {
			msgCount = uint32(len(q.msgs))
			consumerCount = uint32(len(q.consumers))
			b.persistLocked()
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassQueue, methodID)
			return
		}
		ch.lastQueue = name
		if !nowait {
			out := appendShortStr(nil, name)
			out = binary.BigEndian.AppendUint32(out, msgCount)
			out = binary.BigEndian.AppendUint32(out, consumerCount)
			_ = cs.writeMethod(ch.id, ClassQueue, MethodQueueDeclareOK, out)
		}
	case MethodQueueBind, MethodQueueUnbind:
		r := &argReader{b: args}
		_ = r.u16()
		queue := r.shortStr()
		exchange := r.shortStr()
		routingKey := r.shortStr()
		var nowait bool
		if methodID == MethodQueueBind {
			nowait = r.bits(1)[0]
		}
		bindArgs := r.table()
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed queue bind/unbind", ClassQueue, methodID)
			return
		}
		if queue == "" {
			queue = ch.lastQueue
		}
		b.mu.Lock()
		q, qok := b.queues[queue]
		ex, eok := b.exchanges[exchange]
		var errCode uint16
		var errText string
		switch {
		case !qok:
			errCode, errText = ReplyNotFound, "no queue '"+queue+"'"
		case !eok:
			errCode, errText = ReplyNotFound, "no exchange '"+exchange+"'"
		case exchange == "" && methodID == MethodQueueBind:
			errCode, errText = ReplyAccessRefused, "cannot bind to the default exchange"
		case q.exclusiveOwner != nil && q.exclusiveOwner != cs:
			errCode, errText = ReplyResourceLocked, "queue is exclusive to another connection"
		case methodID == MethodQueueBind:
			found := false
			for i, bind := range ex.bindings {
				if bind.queue == q && bind.key == routingKey {
					ex.bindings[i].args = bindArgs // rebind updates headers-match args
					found = true
				}
			}
			if !found {
				ex.bindings = append(ex.bindings, binding{queue: q, key: routingKey, args: bindArgs})
			}
		default: // unbind
			kept := ex.bindings[:0]
			for _, bind := range ex.bindings {
				if !(bind.queue == q && bind.key == routingKey) {
					kept = append(kept, bind)
				}
			}
			ex.bindings = kept
		}
		if errCode == 0 {
			b.persistLocked()
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassQueue, methodID)
			return
		}
		if methodID == MethodQueueBind && !nowait {
			_ = cs.writeMethod(ch.id, ClassQueue, MethodQueueBindOK, nil)
		}
		if methodID == MethodQueueUnbind {
			_ = cs.writeMethod(ch.id, ClassQueue, MethodQueueUnbindOK, nil)
		}
	case MethodQueuePurge, MethodQueueDelete:
		r := &argReader{b: args}
		_ = r.u16()
		name := r.shortStr()
		var bits []bool
		if methodID == MethodQueuePurge {
			bits = r.bits(1) // nowait
		} else {
			bits = r.bits(3) // if-unused, if-empty, nowait
		}
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed queue purge/delete", ClassQueue, methodID)
			return
		}
		if name == "" {
			name = ch.lastQueue
		}
		b.mu.Lock()
		q, exists := b.queues[name]
		var errCode uint16
		var errText string
		var count uint32
		switch {
		case !exists:
			errCode, errText = ReplyNotFound, "no queue '"+name+"'"
		case q.exclusiveOwner != nil && q.exclusiveOwner != cs:
			errCode, errText = ReplyResourceLocked, "queue is exclusive to another connection"
		case methodID == MethodQueueDelete && bits[0] && len(q.consumers) > 0:
			errCode, errText = ReplyPreconditionFailed, "queue in use"
		case methodID == MethodQueueDelete && bits[1] && len(q.msgs) > 0:
			errCode, errText = ReplyPreconditionFailed, "queue not empty"
		case methodID == MethodQueuePurge:
			count = uint32(len(q.msgs))
			q.msgs = nil
		default:
			count = uint32(len(q.msgs))
			// Detach consumers; their unacked stay ackable but the
			// queue is gone, so teardown will not requeue into it.
			for _, cons := range q.consumers {
				delete(cons.ch.consumers, cons.tag)
			}
			b.deleteQueueLocked(q)
		}
		if errCode == 0 {
			b.persistLocked()
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassQueue, methodID)
			return
		}
		nowait := bits[len(bits)-1]
		if !nowait {
			out := binary.BigEndian.AppendUint32(nil, count)
			okMethod := uint16(MethodQueuePurgeOK)
			if methodID == MethodQueueDelete {
				okMethod = MethodQueueDeleteOK
			}
			_ = cs.writeMethod(ch.id, ClassQueue, okMethod, out)
		}
	default:
		cs.channelError(ch, ReplyNotImplemented, "queue method not implemented", ClassQueue, methodID)
	}
}

// --- basic ------------------------------------------------------------------

func (cs *connState) handleBasic(ch *channelState, methodID uint16, args []byte) {
	b := cs.broker
	switch methodID {
	case MethodBasicQos:
		r := &argReader{b: args}
		_ = r.u32() // prefetch-size: not enforced (documented subset)
		prefetch := r.u16()
		global := r.bits(1)[0]
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.qos", ClassBasic, methodID)
			return
		}
		b.mu.Lock()
		ch.prefetch = prefetch
		ch.qosGlobal = global
		b.mu.Unlock()
		_ = cs.writeMethod(ch.id, ClassBasic, MethodBasicQosOK, nil)
		b.pump()
	case MethodBasicConsume:
		r := &argReader{b: args}
		_ = r.u16()
		queue := r.shortStr()
		tag := r.shortStr()
		bits := r.bits(4) // no-local, no-ack, exclusive, nowait
		_ = r.table()
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.consume", ClassBasic, methodID)
			return
		}
		noAck, exclusive, nowait := bits[1], bits[2], bits[3]
		if queue == "" {
			queue = ch.lastQueue
		}
		b.mu.Lock()
		q, exists := b.queues[queue]
		var errCode uint16
		var errText string
		switch {
		case !exists:
			errCode, errText = ReplyNotFound, "no queue '"+queue+"'"
		case q.exclusiveOwner != nil && q.exclusiveOwner != cs:
			errCode, errText = ReplyResourceLocked, "queue is exclusive to another connection"
		case exclusive && len(q.consumers) > 0:
			errCode, errText = ReplyResourceLocked, "queue already has consumers"
		case tag != "" && ch.consumers[tag] != nil:
			errCode, errText = ReplyPreconditionFailed, "consumer tag already in use on channel"
		default:
			if tag == "" {
				b.nextID++
				tag = fmt.Sprintf("ctag-%d", b.nextID)
			}
			cons := &consumer{tag: tag, queue: q, ch: ch, noAck: noAck}
			ch.consumers[tag] = cons
			q.consumers = append(q.consumers, cons)
			q.hadConsumer = true
		}
		b.mu.Unlock()
		if errCode != 0 {
			cs.channelError(ch, errCode, errText, ClassBasic, methodID)
			return
		}
		if !nowait {
			_ = cs.writeMethod(ch.id, ClassBasic, MethodBasicConsumeOK, appendShortStr(nil, tag))
		}
		cs.notify("messaging.consume", queue, nil,
			map[string]string{"consumer_tag": tag, "channel": fmt.Sprint(ch.id)})
		b.pump()
	case MethodBasicCancel:
		r := &argReader{b: args}
		tag := r.shortStr()
		nowait := r.bits(1)[0]
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.cancel", ClassBasic, methodID)
			return
		}
		b.mu.Lock()
		cons, exists := ch.consumers[tag]
		if exists {
			delete(ch.consumers, tag)
			b.removeConsumerLocked(cons)
		}
		b.mu.Unlock()
		if !exists {
			cs.channelError(ch, ReplyNotFound, "unknown consumer tag '"+tag+"'", ClassBasic, methodID)
			return
		}
		if !nowait {
			_ = cs.writeMethod(ch.id, ClassBasic, MethodBasicCancelOK, appendShortStr(nil, tag))
		}
		b.pump()
	case MethodBasicPublish:
		r := &argReader{b: args}
		_ = r.u16()
		exchange := r.shortStr()
		routingKey := r.shortStr()
		bits := r.bits(2) // mandatory, immediate (immediate is ignored)
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.publish", ClassBasic, methodID)
			return
		}
		b.mu.Lock()
		ex, exists := b.exchanges[exchange]
		internal := exists && ex.internal
		b.mu.Unlock()
		if !exists {
			cs.channelError(ch, ReplyNotFound, "no exchange '"+exchange+"'", ClassBasic, methodID)
			return
		}
		if internal {
			cs.channelError(ch, ReplyAccessRefused, "cannot publish to internal exchange", ClassBasic, methodID)
			return
		}
		ch.pending = &pendingPublish{exchange: exchange, routingKey: routingKey, mandatory: bits[0]}
	case MethodBasicAck:
		r := &argReader{b: args}
		tag := r.u64()
		multiple := r.bits(1)[0]
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.ack", ClassBasic, methodID)
			return
		}
		if ch.txMode {
			if !b.hasUnacked(ch, tag, multiple) {
				cs.channelError(ch, ReplyPreconditionFailed, "unknown delivery tag", ClassBasic, methodID)
				return
			}
			ch.txOps = append(ch.txOps, txOp{kind: "ack", tag: tag, multiple: multiple})
			return
		}
		if !b.ack(ch, tag, multiple) {
			cs.channelError(ch, ReplyPreconditionFailed, "unknown delivery tag", ClassBasic, methodID)
			return
		}
		b.pump()
	case MethodBasicNack, MethodBasicReject:
		r := &argReader{b: args}
		tag := r.u64()
		var multiple, requeue bool
		if methodID == MethodBasicNack {
			bits := r.bits(2) // multiple, requeue
			multiple, requeue = bits[0], bits[1]
		} else {
			requeue = r.bits(1)[0]
		}
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.nack/reject", ClassBasic, methodID)
			return
		}
		if ch.txMode {
			if !b.hasUnacked(ch, tag, multiple) {
				cs.channelError(ch, ReplyPreconditionFailed, "unknown delivery tag", ClassBasic, methodID)
				return
			}
			ch.txOps = append(ch.txOps, txOp{kind: "nack", tag: tag, multiple: multiple, requeue: requeue})
			return
		}
		if !b.nack(ch, tag, multiple, requeue) {
			cs.channelError(ch, ReplyPreconditionFailed, "unknown delivery tag", ClassBasic, methodID)
			return
		}
		b.pump()
	case MethodBasicGet:
		r := &argReader{b: args}
		_ = r.u16()
		queue := r.shortStr()
		noAck := r.bits(1)[0]
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.get", ClassBasic, methodID)
			return
		}
		if queue == "" {
			queue = ch.lastQueue
		}
		b.mu.Lock()
		q, exists := b.queues[queue]
		if exists && q.exclusiveOwner != nil && q.exclusiveOwner != cs {
			b.mu.Unlock()
			cs.channelError(ch, ReplyResourceLocked, "queue is exclusive to another connection", ClassBasic, methodID)
			return
		}
		if !exists {
			b.mu.Unlock()
			cs.channelError(ch, ReplyNotFound, "no queue '"+queue+"'", ClassBasic, methodID)
			return
		}
		b.expireHeadsLocked(q)
		if q.mirrored || len(q.msgs) == 0 { // mirrors are not served
			b.mu.Unlock()
			_ = cs.writeMethod(ch.id, ClassBasic, MethodBasicGetEmpty, appendShortStr(nil, ""))
			return
		}
		msg := q.msgs[0]
		q.msgs = q.msgs[1:]
		tag := ch.nextTag
		ch.nextTag++
		if !noAck {
			ch.unacked[tag] = &unacked{msg: msg, queue: q}
		}
		remaining := uint32(len(q.msgs))
		b.persistLocked()
		b.mu.Unlock()
		out := binary.BigEndian.AppendUint64(nil, tag)
		out = appendBits(out, msg.redelivered)
		out = appendShortStr(out, msg.exchange)
		out = appendShortStr(out, msg.routingKey)
		out = binary.BigEndian.AppendUint32(out, remaining)
		_ = cs.write(append(EncodeMethodFrame(ch.id, ClassBasic, MethodBasicGetOK, out),
			contentFrames(ch.id, msg, cs.frameMax.Load())...))
	case MethodBasicRecover, MethodBasicRecoverAsync:
		r := &argReader{b: args}
		_ = r.bits(1) // requeue flag; this subset always requeues
		if r.err != nil {
			cs.channelError(ch, ReplyFrameError, "malformed basic.recover", ClassBasic, methodID)
			return
		}
		b.mu.Lock()
		tags := make([]uint64, 0, len(ch.unacked))
		for tag := range ch.unacked {
			tags = append(tags, tag)
		}
		sortUint64s(tags)
		byQueue := make(map[*queueState][]*message)
		var order []*queueState
		for _, tag := range tags {
			u := ch.unacked[tag]
			u.msg.redelivered = true
			if _, seen := byQueue[u.queue]; !seen {
				order = append(order, u.queue)
			}
			byQueue[u.queue] = append(byQueue[u.queue], u.msg)
		}
		for _, q := range order {
			if b.queues[q.name] == q {
				q.msgs = append(byQueue[q], q.msgs...)
			}
		}
		ch.unacked = make(map[uint64]*unacked)
		b.mu.Unlock()
		if methodID == MethodBasicRecover {
			_ = cs.writeMethod(ch.id, ClassBasic, MethodBasicRecoverOK, nil)
		}
		b.pump()
	default:
		cs.channelError(ch, ReplyNotImplemented, "basic method not implemented", ClassBasic, methodID)
	}
}

func (b *Broker) hasUnacked(ch *channelState, tag uint64, multiple bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if multiple && tag == 0 {
		return true
	}
	_, ok := ch.unacked[tag]
	return ok
}

// ack removes unacked entries. Returns false for an unknown tag.
func (b *Broker) ack(ch *channelState, tag uint64, multiple bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	defer b.persistLocked()
	if multiple {
		if tag != 0 {
			if _, ok := ch.unacked[tag]; !ok {
				return false
			}
		}
		for t := range ch.unacked {
			if tag == 0 || t <= tag {
				delete(ch.unacked, t)
			}
		}
		return true
	}
	if _, ok := ch.unacked[tag]; !ok {
		return false
	}
	delete(ch.unacked, tag)
	return true
}

// nack removes unacked entries, optionally requeueing them at the front
// of their queues with redelivered set. Returns false for unknown tag.
func (b *Broker) nack(ch *channelState, tag uint64, multiple, requeue bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	var tags []uint64
	if multiple {
		if tag != 0 {
			if _, ok := ch.unacked[tag]; !ok {
				return false
			}
		}
		for t := range ch.unacked {
			if tag == 0 || t <= tag {
				tags = append(tags, t)
			}
		}
	} else {
		if _, ok := ch.unacked[tag]; !ok {
			return false
		}
		tags = []uint64{tag}
	}
	sortUint64s(tags)
	byQueue := make(map[*queueState][]*message)
	var order []*queueState
	for _, t := range tags {
		u := ch.unacked[t]
		delete(ch.unacked, t)
		if requeue {
			u.msg.redelivered = true
			if _, seen := byQueue[u.queue]; !seen {
				order = append(order, u.queue)
			}
			byQueue[u.queue] = append(byQueue[u.queue], u.msg)
		} else {
			// Dead-letter (or drop when no DLX configured). The
			// queue may be gone; its DLX config still applies.
			b.deadLetterLocked(u.queue, u.msg, "rejected")
		}
	}
	for _, q := range order {
		if b.queues[q.name] == q {
			q.msgs = append(byQueue[q], q.msgs...)
		}
	}
	b.persistLocked()
	return true
}

// --- content assembly and routing -------------------------------------------

func (cs *connState) handleContentHeader(f Frame) {
	ch, exists := cs.channels[f.Channel]
	if !exists || ch.closing || ch.pending == nil {
		return // stray header (e.g. after channel error); ignore
	}
	classID, props, bodySize, err := DecodeContentHeader(f.Payload)
	if err != nil || classID != ClassBasic {
		cs.channelError(ch, ReplyFrameError, "malformed content header", ClassBasic, MethodBasicPublish)
		return
	}
	if bodySize > MaxMessageSize {
		cs.channelError(ch, ReplyPreconditionFailed, "message too large", ClassBasic, MethodBasicPublish)
		return
	}
	ch.pending.props = &props
	ch.pending.bodySize = bodySize
	if bodySize == 0 {
		cs.finishPublish(ch)
	}
}

func (cs *connState) handleContentBody(f Frame) {
	ch, exists := cs.channels[f.Channel]
	if !exists || ch.closing || ch.pending == nil || ch.pending.props == nil {
		return
	}
	ch.pending.body = append(ch.pending.body, f.Payload...)
	if uint64(len(ch.pending.body)) > ch.pending.bodySize {
		cs.channelError(ch, ReplyFrameError, "content body exceeds declared size", ClassBasic, MethodBasicPublish)
		return
	}
	if uint64(len(ch.pending.body)) == ch.pending.bodySize {
		cs.finishPublish(ch)
	}
}

func (cs *connState) finishPublish(ch *channelState) {
	p := ch.pending
	ch.pending = nil
	msg := &message{
		body: p.body, props: *p.props,
		exchange: p.exchange, routingKey: p.routingKey,
	}
	if ch.txMode {
		ch.txOps = append(ch.txOps, txOp{kind: "publish", msg: msg, mandatory: p.mandatory})
		return
	}
	var seq uint64
	if ch.confirmMode {
		seq = ch.nextConfirmSeq
		ch.nextConfirmSeq++
	}
	routed, storeErr := cs.broker.route(msg)
	if routed == 0 && p.mandatory {
		args := binary.BigEndian.AppendUint16(nil, ReplyNoRoute)
		args = appendShortStr(args, "NO_ROUTE")
		args = appendShortStr(args, p.exchange)
		args = appendShortStr(args, p.routingKey)
		_ = cs.write(append(EncodeMethodFrame(ch.id, ClassBasic, MethodBasicReturn, args),
			contentFrames(ch.id, msg, cs.frameMax.Load())...))
	}
	if ch.confirmMode {
		// Publisher confirm: ack once routed+persisted (unroutable
		// still acks, after any mandatory return, as in RabbitMQ);
		// nack only when the store failed to persist.
		args := binary.BigEndian.AppendUint64(nil, seq)
		args = appendBits(args, false) // multiple=false; acked individually
		method := uint16(MethodBasicAck)
		if storeErr != nil {
			method = MethodBasicNack
			args = appendBits(args[:8], false, false) // multiple, requeue
		}
		_ = cs.writeMethod(ch.id, ClassBasic, method, args)
	}
	cs.notify("messaging.publish", p.exchange+"/"+p.routingKey, p.body,
		map[string]string{"exchange": p.exchange, "routing_key": p.routingKey,
			"channel": fmt.Sprint(ch.id), "routed_queues": fmt.Sprint(routed)})
	cs.broker.pump()
}

// errOverflowReject marks a publish rejected by a full
// reject-publish queue (publisher-confirm nack).
var errOverflowReject = fmt.Errorf("amqp: queue length limit reached (reject-publish)")

// route copies msg into every queue the exchange routing selects,
// persists, and returns how many queues received it plus any store
// error or errOverflowReject (for publisher-confirm nack).
func (b *Broker) route(msg *message) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.root.lastOverflow = false
	n := b.routeLocked(msg)
	b.persistLocked()
	if b.root.lastOverflow {
		return n, errOverflowReject
	}
	return n, b.root.storeErr
}

// routeLocked is route with b.mu held (shared across vhosts). When
// no queue is selected and the exchange has an alternate exchange
// (x-alternate-exchange), the message reroutes there with its
// original routing key; alternate-exchange cycles are cut by the
// visited set. Mirrored (non-primary) queues are never targets.
// Returns the number of queues that accepted the message.
func (b *Broker) routeLocked(msg *message) int {
	return b.routeVisitedLocked(msg, map[string]bool{})
}

func (b *Broker) routeVisitedLocked(msg *message, visited map[string]bool) int {
	ex, exists := b.exchanges[msg.exchange]
	if !exists || visited[msg.exchange] {
		return 0
	}
	visited[msg.exchange] = true
	var targets []*queueState
	seen := make(map[*queueState]bool)
	add := func(q *queueState) {
		if q != nil && !q.mirrored && !seen[q] {
			seen[q] = true
			targets = append(targets, q)
		}
	}
	if msg.exchange == "" {
		// Default exchange: routing key is the queue name.
		add(b.queues[msg.routingKey])
	} else {
		for _, bind := range ex.bindings {
			switch ex.typ {
			case "fanout":
				add(bind.queue)
			case "direct":
				if bind.key == msg.routingKey {
					add(bind.queue)
				}
			case "topic":
				if topicMatch(bind.key, msg.routingKey) {
					add(bind.queue)
				}
			case "headers":
				if headersMatch(bind.args, msg.props.Headers) {
					add(bind.queue)
				}
			}
		}
	}
	if len(targets) == 0 && ex.alternate != "" {
		alt := *msg
		alt.id = 0
		alt.exchange = ex.alternate
		return b.routeVisitedLocked(&alt, visited)
	}
	accepted := 0
	for _, q := range targets {
		cp := *msg
		cp.id = 0
		cp.body = append([]byte(nil), msg.body...)
		if b.enqueueLocked(q, &cp) {
			accepted++
		}
	}
	return accepted
}

// applyQueueArgs extracts the honored declare arguments (DLX, TTL,
// max-length/bytes, overflow) onto q.
func applyQueueArgs(q *queueState, args map[string]any) {
	q.dlx = argString(args, "x-dead-letter-exchange")
	q.hasDLXKey = false
	q.dlxRoutingKey = ""
	if _, ok := args["x-dead-letter-routing-key"]; ok {
		q.hasDLXKey = true
		q.dlxRoutingKey = argString(args, "x-dead-letter-routing-key")
	}
	q.msgTTLms = argInt64(args, "x-message-ttl")
	q.maxLength = argInt64(args, "x-max-length")
	q.maxLengthBytes = argInt64(args, "x-max-length-bytes")
	q.overflow = overflowArg(args)
}

// overflowArg normalizes x-overflow; unknown values fall back to
// drop-head (RabbitMQ rejects them at declare; this subset is lenient).
func overflowArg(args map[string]any) string {
	switch argString(args, "x-overflow") {
	case "reject-publish":
		return "reject-publish"
	case "reject-publish-dlx":
		return "reject-publish-dlx"
	default:
		return "drop-head"
	}
}

func (q *queueState) readyBytes() int64 {
	var n int64
	for _, m := range q.msgs {
		n += int64(len(m.body))
	}
	return n
}

// overLimitLocked reports whether adding msg would exceed q's
// max-length / max-length-bytes (ready messages only, as in RabbitMQ
// classic queues; unacked deliveries do not count).
func (q *queueState) overLimit(msg *message) bool {
	if q.maxLength > 0 && int64(len(q.msgs))+1 > q.maxLength {
		return true
	}
	if q.maxLengthBytes > 0 && q.readyBytes()+int64(len(msg.body)) > q.maxLengthBytes {
		return true
	}
	return false
}

// enqueueLocked appends msg to q, computing expiry from the queue
// TTL and the per-message expiration property (smaller wins), and
// arming a timer so expiry dead-letters even without traffic.
// Overflow: drop-head dead-letters (or drops) head messages until the
// new message fits; reject-publish refuses it (returns false, sets
// lastOverflow for the confirm nack); reject-publish-dlx refuses and
// dead-letters the new message. A single message larger than
// max-length-bytes is refused under reject modes and, under
// drop-head, enqueued after emptying the queue (documented subset
// divergence from RabbitMQ, which would also drop it eventually).
func (b *Broker) enqueueLocked(q *queueState, msg *message) bool {
	if !b.root.loading && q.overLimit(msg) {
		switch q.overflow {
		case "reject-publish", "reject-publish-dlx":
			b.root.lastOverflow = true
			if q.overflow == "reject-publish-dlx" {
				b.deadLetterLocked(q, msg, "maxlen")
			}
			return false
		default: // drop-head
			for len(q.msgs) > 0 && q.overLimit(msg) {
				head := q.msgs[0]
				q.msgs = q.msgs[1:]
				b.deadLetterLocked(q, head, "maxlen")
			}
		}
	}
	if msg.id == 0 {
		b.root.nextID++
		msg.id = b.root.nextID
	} else if msg.id > b.root.nextID {
		b.root.nextID = msg.id
	}
	ttl := q.msgTTLms
	if exp := parseExpirationMs(msg.props.Expiration); exp > 0 && (ttl == 0 || exp < ttl) {
		ttl = exp
	}
	if ttl > 0 {
		msg.expiresAt = time.Now().Add(time.Duration(ttl) * time.Millisecond)
		broker, queue, m := b, q, msg
		time.AfterFunc(time.Duration(ttl)*time.Millisecond, func() {
			broker.expireMessage(queue, m)
		})
	}
	q.msgs = append(q.msgs, msg)
	return true
}

// expireMessage dead-letters msg if it is still queued and expired.
func (b *Broker) expireMessage(q *queueState, msg *message) {
	b.mu.Lock()
	found := false
	for i, m := range q.msgs {
		if m == msg {
			q.msgs = append(q.msgs[:i], q.msgs[i+1:]...)
			found = true
			break
		}
	}
	if found {
		b.deadLetterLocked(q, msg, "expired")
		b.persistLocked()
	}
	b.mu.Unlock()
	if found {
		b.pump()
	}
}

// expireHeadsLocked dead-letters expired messages at the head of q
// (RabbitMQ only expires from the head for queue TTL). Caller holds mu.
func (b *Broker) expireHeadsLocked(q *queueState) {
	now := time.Now()
	for len(q.msgs) > 0 && !q.msgs[0].expiresAt.IsZero() && !q.msgs[0].expiresAt.After(now) {
		msg := q.msgs[0]
		q.msgs = q.msgs[1:]
		b.deadLetterLocked(q, msg, "expired")
	}
}

// deadLetterLocked routes msg to q's dead-letter exchange, or drops
// it when no DLX is configured / the death cap is hit. Caller holds mu.
func (b *Broker) deadLetterLocked(q *queueState, msg *message, reason string) {
	if q.dlx == "" || msg.deaths >= 16 {
		return
	}
	msg.deaths++
	key := msg.routingKey
	if q.hasDLXKey {
		key = q.dlxRoutingKey
	}
	if msg.props.Headers == nil {
		msg.props.Headers = make(map[string]any)
	}
	if _, ok := msg.props.Headers["x-first-death-queue"]; !ok {
		msg.props.Headers["x-first-death-queue"] = q.name
		msg.props.Headers["x-first-death-reason"] = reason
		msg.props.Headers["x-first-death-exchange"] = msg.exchange
	}
	dl := *msg
	dl.id = 0
	dl.exchange = q.dlx
	dl.routingKey = key
	dl.redelivered = false
	dl.expiresAt = time.Time{} // target queue TTL re-applies on enqueue
	b.routeLocked(&dl)
}

// headersMatch implements headers-exchange matching: binding args
// other than x-match (and other x- keys) are criteria compared
// against message headers; x-match=all (default) requires every
// criterion, x-match=any requires at least one.
func headersMatch(bindArgs, headers map[string]any) bool {
	anyMatch := argString(bindArgs, "x-match") == "any"
	criteria := 0
	for k, want := range bindArgs {
		if strings.HasPrefix(k, "x-") {
			continue
		}
		criteria++
		got, ok := headers[k]
		if ok && fieldValuesEqual(got, want) {
			if anyMatch {
				return true
			}
		} else if !anyMatch {
			return false
		}
	}
	// all: every criterion matched (vacuously true with none);
	// any: no criterion matched above.
	return !anyMatch
}

// fieldValuesEqual compares field-table values with the coercions
// clients commonly produce (string vs []byte, numeric widths).
func fieldValuesEqual(a, b any) bool {
	if as, ok := a.(string); ok {
		if bs, ok := b.([]byte); ok {
			return as == string(bs)
		}
	}
	if bs, ok := b.(string); ok {
		if as, ok := a.([]byte); ok {
			return string(as) == bs
		}
	}
	if af, ok := numericValue(a); ok {
		if bf, ok := numericValue(b); ok {
			return af == bf
		}
	}
	if ab, ok := a.([]byte); ok {
		bb, ok := b.([]byte)
		return ok && string(ab) == string(bb)
	}
	// Remaining field types (string, bool, time) are comparable;
	// guard against uncomparable values (maps/slices) from JSON
	// store round-trips.
	defer func() { _ = recover() }()
	return a == b
}

func numericValue(v any) (float64, bool) {
	switch v := v.(type) {
	case int8:
		return float64(v), true
	case uint8:
		return float64(v), true
	case int16:
		return float64(v), true
	case uint16:
		return float64(v), true
	case int32:
		return float64(v), true
	case uint32:
		return float64(v), true
	case int64:
		return float64(v), true
	case int:
		return float64(v), true
	case uint64:
		return float64(v), true
	case float32:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}

func argString(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	switch v := args[key].(type) {
	case string:
		return v
	case []byte:
		return string(v)
	}
	return ""
}

func argInt64(args map[string]any, key string) int64 {
	if args == nil {
		return 0
	}
	if f, ok := numericValue(args[key]); ok {
		return int64(f)
	}
	return 0
}

func parseExpirationMs(s string) int64 {
	if s == "" {
		return 0
	}
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

// topicMatch matches an AMQP topic pattern (* = one word, # = zero or
// more words, words split on '.') against a routing key.
func topicMatch(pattern, key string) bool {
	p := strings.Split(pattern, ".")
	k := strings.Split(key, ".")
	// DP over (pattern index, key index).
	memo := make(map[[2]int]bool)
	var match func(i, j int) bool
	match = func(i, j int) bool {
		if v, ok := memo[[2]int{i, j}]; ok {
			return v
		}
		var res bool
		switch {
		case i == len(p):
			res = j == len(k)
		case p[i] == "#":
			res = match(i+1, j) || (j < len(k) && match(i, j+1))
		case j == len(k):
			res = false
		case p[i] == "*" || p[i] == k[j]:
			res = match(i+1, j+1)
		}
		memo[[2]int{i, j}] = res
		return res
	}
	return match(0, 0)
}

// contentFrames builds the content-header frame plus body frames
// chunked to frameMax (0 = one frame).
func contentFrames(channel uint16, msg *message, frameMax uint32) []byte {
	out := EncodeFrame(Frame{Type: FrameHeader, Channel: channel,
		Payload: EncodeContentHeader(ClassBasic, msg.props, uint64(len(msg.body)))})
	chunk := len(msg.body)
	if frameMax > 8 && int(frameMax)-8 < chunk {
		chunk = int(frameMax) - 8
	}
	for off := 0; off < len(msg.body); {
		end := off + chunk
		if end > len(msg.body) {
			end = len(msg.body)
		}
		out = append(out, EncodeFrame(Frame{Type: FrameBody, Channel: channel,
			Payload: msg.body[off:end]})...)
		off = end
	}
	return out
}

// --- delivery pump ------------------------------------------------------------

type delivery struct {
	conn     *connState
	ch       *channelState
	consumer *consumer
	queue    *queueState
	msg      *message
	tag      uint64
	noAck    bool
	frames   []byte
}

// pump delivers ready messages to eligible consumers until no queue
// can make progress. Writes happen outside broker.mu but serialized
// by dispatchMu so per-channel delivery order matches tag order.
func (b *Broker) pump() {
	b.dispatchMu.Lock()
	defer b.dispatchMu.Unlock()
	for {
		ds := b.collectDeliveries()
		if len(ds) == 0 {
			return
		}
		var failed []*delivery
		for _, d := range ds {
			if err := d.conn.write(d.frames); err != nil {
				failed = append(failed, d)
			}
		}
		if len(failed) == 0 {
			return
		}
		b.handleFailedDeliveries(failed)
	}
}

func (b *Broker) collectDeliveries() []*delivery {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []*delivery
	for _, q := range b.queueOrder {
		if q.mirrored {
			continue // cluster mirror: served only after promotion
		}
		b.expireHeadsLocked(q)
		for len(q.msgs) > 0 {
			cons := b.pickConsumerLocked(q)
			if cons == nil {
				break
			}
			msg := q.msgs[0]
			q.msgs = q.msgs[1:]
			ch := cons.ch
			tag := ch.nextTag
			ch.nextTag++
			if !cons.noAck {
				ch.unacked[tag] = &unacked{msg: msg, queue: q, consumer: cons}
			}
			args := appendShortStr(nil, cons.tag)
			args = binary.BigEndian.AppendUint64(args, tag)
			args = appendBits(args, msg.redelivered)
			args = appendShortStr(args, msg.exchange)
			args = appendShortStr(args, msg.routingKey)
			frames := append(EncodeMethodFrame(ch.id, ClassBasic, MethodBasicDeliver, args),
				contentFrames(ch.id, msg, cons.ch.conn.frameMax.Load())...)
			out = append(out, &delivery{
				conn: cons.ch.conn, ch: ch, consumer: cons, queue: q,
				msg: msg, tag: tag, noAck: cons.noAck, frames: frames,
			})
		}
	}
	return out
}

// pickConsumerLocked returns the next eligible consumer round-robin,
// honoring channel flow and prefetch limits. Caller holds b.mu.
func (b *Broker) pickConsumerLocked(q *queueState) *consumer {
	n := len(q.consumers)
	for i := 0; i < n; i++ {
		cons := q.consumers[(q.rr+i)%n]
		ch := cons.ch
		if !ch.flowActive {
			continue
		}
		if !cons.noAck && ch.prefetch > 0 {
			if ch.qosGlobal {
				if len(ch.unacked) >= int(ch.prefetch) {
					continue
				}
			} else {
				count := 0
				for _, u := range ch.unacked {
					if u.consumer == cons {
						count++
					}
				}
				if count >= int(ch.prefetch) {
					continue
				}
			}
		}
		q.rr = (q.rr + i + 1) % n
		return cons
	}
	return nil
}

// handleFailedDeliveries requeues messages whose delivery write failed
// (preserving order per queue) and drops the dead consumers.
func (b *Broker) handleFailedDeliveries(failed []*delivery) {
	b.mu.Lock()
	defer b.mu.Unlock()
	byQueue := make(map[*queueState][]*message)
	var order []*queueState
	for _, d := range failed {
		if !d.noAck {
			if _, ok := d.ch.unacked[d.tag]; !ok {
				continue // already acked/requeued by teardown
			}
			delete(d.ch.unacked, d.tag)
		}
		d.msg.redelivered = true
		if _, seen := byQueue[d.queue]; !seen {
			order = append(order, d.queue)
		}
		byQueue[d.queue] = append(byQueue[d.queue], d.msg)
		if d.ch.consumers[d.consumer.tag] == d.consumer {
			delete(d.ch.consumers, d.consumer.tag)
			b.removeConsumerLocked(d.consumer)
		}
	}
	for _, q := range order {
		if b.queues[q.name] == q {
			q.msgs = append(byQueue[q], q.msgs...)
		}
	}
}
