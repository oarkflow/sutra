package kafka

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/sutra/kernel"
)

// Options configures the in-memory log broker server.
type Options struct {
	NodeID    int32  // broker id advertised in Metadata; default 0
	Host      string // advertised host; default: listener host (127.0.0.1 for wildcard)
	Port      int32  // advertised port; default: listener port
	ClusterID string // default "sutra"

	// NumPartitions is the partition count for auto-created topics.
	// Default 1.
	NumPartitions int
	// DisableAutoCreate turns off topic auto-creation on
	// Metadata/Produce; unknown topics then error with
	// UNKNOWN_TOPIC_OR_PARTITION (3).
	DisableAutoCreate bool

	// Broker, when non-nil, is the shared in-memory log state. When
	// nil each Serve call creates a fresh broker.
	Broker *Broker

	// TLSConfig, when non-nil, wraps the listener in TLS.
	// ServeTLS is the explicit form and requires it.
	TLSConfig *tls.Config

	// SASLUsers, when non-empty, enables SASL PLAIN and
	// SCRAM-SHA-256 authentication with these username/password
	// pairs. Clients must authenticate (SaslHandshake +
	// SaslAuthenticate) before any API other than ApiVersions and
	// the SASL APIs themselves; unauthenticated requests close the
	// connection, as in Kafka.
	SASLUsers map[string]string
	// SASLMechanisms restricts advertised mechanisms; default
	// ["PLAIN", "SCRAM-SHA-256"] when SASLUsers is set.
	SASLMechanisms []string

	// ProduceQuotaBytesPerSec / FetchQuotaBytesPerSec cap per-client
	// byte rates (token bucket, burst = one second of quota).
	// Over-quota responses carry throttle_time_ms and are delayed
	// by that amount (capped at 5s). 0 = unlimited.
	ProduceQuotaBytesPerSec int64
	FetchQuotaBytesPerSec   int64

	// ACLs, when non-empty (or EnableACLs is set), turn on ACL
	// authorization for Produce (Write on topic) and Fetch (Read on
	// topic); see acl.go. ACLs can also be managed at runtime via
	// the Describe/Create/DeleteAcls APIs, which enables enforcement.
	ACLs       []ACL
	EnableACLs bool
	// SuperUsers bypass ACL checks (principal names without the
	// "User:" prefix).
	SuperUsers []string

	// ReplicationFactor is the replica count for auto-created topics
	// when this broker is in a cluster (see cluster.go). Default:
	// cluster size. Ignored for a standalone broker.
	ReplicationFactor int
}

func (o Options) withDefaults() Options {
	if o.ClusterID == "" {
		o.ClusterID = "sutra"
	}
	if o.NumPartitions <= 0 {
		o.NumPartitions = 1
	}
	if o.Broker == nil {
		o.Broker = NewBroker()
	}
	o.Broker.mu.Lock()
	o.Broker.nodeID = o.NodeID
	if o.Host != "" {
		o.Broker.host = o.Host
	}
	if o.Port != 0 {
		o.Broker.port = o.Port
	}
	if len(o.ACLs) > 0 || o.EnableACLs {
		o.Broker.aclsEnabled = true
		for _, acl := range o.ACLs {
			o.Broker.addACLLocked(acl)
		}
	}
	for _, user := range o.SuperUsers {
		if o.Broker.superUsers == nil {
			o.Broker.superUsers = map[string]bool{}
		}
		o.Broker.superUsers[user] = true
	}
	o.Broker.mu.Unlock()
	return o
}

// Broker is the in-memory Kafka log state: topics, partitions,
// appended record batches, consumer groups, and transaction
// producers. Safe for concurrent use; nothing persists.
type Broker struct {
	mu     sync.Mutex
	topics map[string]*topicState
	notify chan struct{} // closed+replaced on every append (fetch wakeup)

	groups    map[string]*groupState
	producers map[string]*producerState // by transactional id
	nextPID   int64
	nextSID   int32 // fetch session ids (per broker; sessions are per-connection)

	// Identity + replication cluster (cluster.go).
	nodeID    int32
	host      string
	port      int32
	cluster   *kafkaCluster
	available bool // false simulates a down broker for replication

	// ACL authorization (acl.go).
	acls        []ACL
	aclsEnabled bool
	superUsers  map[string]bool

	// Idempotent-producer sequence tracking: producer id ->
	// topic\x00partition -> last accepted sequence state.
	producerSeqs map[int64]map[string]*producerSeqState
}

type producerSeqState struct {
	epoch      int16
	lastSeq    int32 // last accepted sequence number
	hasSeq     bool
	baseOffset int64 // base offset of the last accepted batch
}

type topicState struct {
	name       string
	partitions []*partitionState
}

type partitionState struct {
	batches    []storedBatch
	nextOffset int64 // log end offset (LEO)
	hw         int64 // high watermark: min LEO over the ISR

	// Replication assignment (cluster.go). Zero values = standalone
	// single-broker partition led by this broker.
	leader      int32
	hasLeader   bool
	replicas    []int32
	isr         []int32
	followerLEO map[int32]int64 // leader only: replica -> known LEO
}

type storedBatch struct {
	baseOffset   int64
	lastOffset   int64
	maxTimestamp int64
	raw          []byte // record batch with base offset + leader epoch patched
	producerID   int64
	txnState     int // txnNone | txnPending | txnCommitted | txnAborted
	control      bool
}

const (
	txnNone = iota
	txnPending
	txnCommitted
	txnAborted
)

// NewBroker creates an empty in-memory log broker.
func NewBroker() *Broker {
	return &Broker{
		topics:       make(map[string]*topicState),
		notify:       make(chan struct{}),
		groups:       make(map[string]*groupState),
		producers:    make(map[string]*producerState),
		nextPID:      1000,
		available:    true,
		producerSeqs: make(map[int64]map[string]*producerSeqState),
	}
}

// CreateTopic creates a topic with numPartitions partitions if absent.
// An existing topic is left as-is (expanded if it has fewer partitions).
func (b *Broker) CreateTopic(name string, numPartitions int) error {
	if !validTopicName(name) {
		return fmt.Errorf("%w: invalid kafka topic name %q", kernel.ErrMalformed, name)
	}
	if numPartitions <= 0 {
		numPartitions = 1
	}
	b.mu.Lock()
	clustered := b.cluster != nil
	b.mu.Unlock()
	if clustered {
		// Replicated creation: assignments on every cluster broker.
		return b.CreateTopicReplicated(name, numPartitions, 0)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureTopicLocked(name, numPartitions)
	return nil
}

// Topics returns the sorted topic names.
func (b *Broker) Topics() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	names := make([]string, 0, len(b.topics))
	for name := range b.topics {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// HighWatermark returns the partition high watermark: the offset up
// to which records are visible to consumers. For a standalone broker
// (or replication factor 1) it equals the log end offset; in a
// cluster it is the minimum log end offset over the ISR.
func (b *Broker) HighWatermark(topic string, partition int32) (int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.partitionLocked(topic, partition)
	if p == nil {
		return 0, false
	}
	return p.hw, true
}

// LogEndOffset returns the next offset to be assigned in a partition.
func (b *Broker) LogEndOffset(topic string, partition int32) (int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.partitionLocked(topic, partition)
	if p == nil {
		return 0, false
	}
	return p.nextOffset, true
}

func (b *Broker) ensureTopicLocked(name string, numPartitions int) *topicState {
	t, ok := b.topics[name]
	if !ok {
		t = &topicState{name: name}
		b.topics[name] = t
	}
	for len(t.partitions) < numPartitions {
		t.partitions = append(t.partitions, &partitionState{})
	}
	return t
}

func (b *Broker) partitionLocked(topic string, partition int32) *partitionState {
	t, ok := b.topics[topic]
	if !ok || partition < 0 || int(partition) >= len(t.partitions) {
		return nil
	}
	return t.partitions[partition]
}

func validTopicName(name string) bool {
	if name == "" || len(name) > 249 || name == "." || name == ".." {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Serve binds addr and serves the Kafka subset in a goroutine. The
// handler (if non-nil) is an observer for the implemented APIs
// ("messaging.publish", "messaging.consume", "control.describe");
// broker semantics are authoritative. Unknown API keys keep the
// pre-existing convention: forwarded to the handler and answered with
// a bare response header plus the handler body. Caller closes the
// listener.
func Serve(addr string, h kernel.Handler) (net.Listener, error) {
	return ServeWithOptions(addr, h, Options{})
}

// ServeWithOptions is Serve with explicit broker options.
// ServeTLS is ServeWithOptions over TLS; opts.TLSConfig is required.
func ServeTLS(addr string, h kernel.Handler, opts Options) (net.Listener, error) {
	if opts.TLSConfig == nil {
		return nil, fmt.Errorf("kafka: ServeTLS requires Options.TLSConfig")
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
	if opts.Host == "" || opts.Port == 0 {
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			if opts.Host == "" {
				opts.Host = tcpAddr.IP.String()
				if tcpAddr.IP.IsUnspecified() {
					opts.Host = "127.0.0.1"
				}
			}
			if opts.Port == 0 {
				opts.Port = int32(tcpAddr.Port)
			}
		}
	}
	s := &server{broker: opts.Broker, h: h, opts: opts,
		quotas: make(map[string]*tokenBucket)}
	s.initSASL()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(c)
		}
	}()
	return ln, nil
}

type server struct {
	broker *Broker
	h      kernel.Handler
	opts   Options

	quotaMu sync.Mutex
	quotas  map[string]*tokenBucket

	scramCreds map[string]*scramCredential
}

// tokenBucket is a per-client byte-rate limiter.
type tokenBucket struct {
	tokens float64
	last   time.Time
}

// throttle charges n bytes against the client's quota and returns
// the throttle delay in ms (0 when unlimited or within quota).
func (s *server) throttle(kind, client string, n int) int32 {
	rate := s.opts.ProduceQuotaBytesPerSec
	if kind == "fetch" {
		rate = s.opts.FetchQuotaBytesPerSec
	}
	if rate <= 0 || n <= 0 {
		return 0
	}
	if client == "" {
		client = "anonymous"
	}
	key := kind + "\x00" + client
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	bucket, ok := s.quotas[key]
	now := time.Now()
	if !ok {
		bucket = &tokenBucket{tokens: float64(rate), last: now}
		s.quotas[key] = bucket
	}
	bucket.tokens += now.Sub(bucket.last).Seconds() * float64(rate)
	if bucket.tokens > float64(rate) {
		bucket.tokens = float64(rate)
	}
	bucket.last = now
	bucket.tokens -= float64(n)
	if bucket.tokens >= 0 {
		return 0
	}
	waitMs := int32(-bucket.tokens / float64(rate) * 1000)
	if waitMs < 1 {
		waitMs = 1
	}
	return waitMs
}

// applyThrottle delays the response by the throttle time, capped.
func applyThrottle(ms int32) {
	if ms <= 0 {
		return
	}
	if ms > 5000 {
		ms = 5000
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

// connState is per-connection state: SASL authentication and fetch
// sessions.
type connState struct {
	authed    bool
	user      string
	host      string // remote IP, for ACL host matching
	mechanism string
	scram     *scramExchange
	sessions  map[int32]*fetchSession
}

type fetchSession struct {
	epoch      int32
	partitions map[string]*fetchSessionPartition // topic\x00partition
	order      []string
}

type fetchSessionPartition struct {
	topic        string
	index        int32
	fetchOffset  int64
	partitionMax int32
}

func (s *server) notify(op, target string, hdr RequestHeader, meta map[string]string) {
	if s.h == nil {
		return
	}
	if meta == nil {
		meta = make(map[string]string)
	}
	meta["api_key"] = fmt.Sprint(hdr.APIKey)
	meta["api_version"] = fmt.Sprint(hdr.APIVersion)
	_, _ = s.h.Handle(context.Background(), &kernel.Interaction{
		Protocol: "kafka", Kind: kernel.KindPubSub, Operation: op,
		Target: target, Principal: hdr.ClientID, Metadata: meta})
}

func (s *server) serveConn(c net.Conn) {
	defer c.Close()
	cs := &connState{sessions: make(map[int32]*fetchSession)}
	if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		cs.host = tcpAddr.IP.String()
	}
	for {
		frame, err := ReadFrame(c)
		if err != nil {
			return
		}
		hdr, body, flex, err := parseRequestHeader(frame)
		if err != nil {
			return
		}
		resp, send := s.handle(cs, hdr, body, flex)
		if !send {
			continue // Produce with acks=0
		}
		if resp == nil {
			return // malformed request for a supported version
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

// handle returns the framed response, and whether to send it. A nil
// response with send=true means malformed: close the connection.
func (s *server) handle(cs *connState, hdr RequestHeader, body []byte, flex bool) ([]byte, bool) {
	// SASL gate: with users configured, only ApiVersions and the
	// SASL APIs are reachable before authentication.
	if len(s.opts.SASLUsers) > 0 && !cs.authed &&
		hdr.APIKey != APIApiVersions && hdr.APIKey != APISaslHandshake &&
		hdr.APIKey != APISaslAuthenticate {
		return nil, true // close connection, as Kafka does
	}
	minV, maxV, known := apiRange(hdr.APIKey)
	if !known {
		return s.handleUnknown(hdr, body), true
	}
	if hdr.APIKey == APIApiVersions {
		// Response header is always v0 for ApiVersions (KIP-511),
		// including the UNSUPPORTED_VERSION downgrade response.
		return EncodeResponse(hdr.CorrelationID, EncodeApiVersionsResponse(hdr.APIVersion)), true
	}
	if hdr.APIVersion < minV || hdr.APIVersion > maxV {
		return s.unsupportedVersion(hdr, body), true
	}
	var respBody []byte
	var send bool
	switch hdr.APIKey {
	case APIProduce:
		respBody, send = s.handleProduce(cs, hdr, body)
	case APIFetch:
		respBody, send = s.handleFetch(cs, hdr, body), true
	case APIListOffsets:
		respBody, send = s.handleListOffsets(hdr, body), true
	case APIMetadata:
		respBody, send = s.handleMetadata(hdr, body), true
	case APIOffsetCommit:
		respBody, send = s.handleOffsetCommit(hdr, body), true
	case APIOffsetFetch:
		respBody, send = s.handleOffsetFetch(hdr, body), true
	case APIFindCoordinator:
		respBody, send = s.handleFindCoordinator(hdr, body), true
	case APIJoinGroup:
		respBody, send = s.handleJoinGroup(hdr, body), true
	case APIHeartbeat:
		respBody, send = s.handleHeartbeat(hdr, body), true
	case APILeaveGroup:
		respBody, send = s.handleLeaveGroup(hdr, body), true
	case APISyncGroup:
		respBody, send = s.handleSyncGroup(hdr, body), true
	case APISaslHandshake:
		respBody, send = s.handleSaslHandshake(cs, hdr, body), true
	case APISaslAuthenticate:
		respBody, send = s.handleSaslAuthenticate(cs, hdr, body), true
	case APIInitProducerID:
		respBody, send = s.handleInitProducerID(hdr, body), true
	case APIAddPartitionsToTxn:
		respBody, send = s.handleAddPartitionsToTxn(hdr, body), true
	case APIAddOffsetsToTxn:
		respBody, send = s.handleAddOffsetsToTxn(hdr, body), true
	case APIEndTxn:
		respBody, send = s.handleEndTxn(hdr, body), true
	case APITxnOffsetCommit:
		respBody, send = s.handleTxnOffsetCommit(hdr, body), true
	case APIDescribeACLs:
		respBody, send = s.handleDescribeACLs(hdr, body), true
	case APICreateACLs:
		respBody, send = s.handleCreateACLs(hdr, body), true
	case APIDeleteACLs:
		respBody, send = s.handleDeleteACLs(hdr, body), true
	}
	if respBody == nil && send {
		return nil, true
	}
	if !send {
		return nil, false
	}
	return encodeResponseFlex(hdr.CorrelationID, respBody, flex), true
}

func (s *server) handleUnknown(hdr RequestHeader, body []byte) []byte {
	var respBody []byte
	if s.h != nil {
		rep, err := s.h.Handle(context.Background(), &kernel.Interaction{
			Protocol: "kafka", Kind: kernel.KindPubSub, Operation: "kafka.api",
			Target: hdr.ClientID, Principal: hdr.ClientID, Body: body,
			Metadata: map[string]string{
				"api_key": fmt.Sprint(hdr.APIKey), "api_version": fmt.Sprint(hdr.APIVersion)}})
		if err == nil && rep != nil {
			respBody = rep.Body
		}
	}
	return EncodeResponse(hdr.CorrelationID, respBody)
}

// unsupportedVersion answers a known API key outside its supported
// range with UNSUPPORTED_VERSION (35). When the version is above the
// supported max, the request is parsed best-effort with the max
// version's schema so the error can be echoed per topic/partition in
// that layout; otherwise (below min, or unparseable) the body is the
// bare int16 error code, a documented subset convention.
func (s *server) unsupportedVersion(hdr RequestHeader, body []byte) []byte {
	_, maxV, _ := apiRange(hdr.APIKey)
	flex := IsFlexibleVersion(hdr.APIKey, hdr.APIVersion)
	if hdr.APIVersion > maxV {
		if respBody := s.errorEcho(hdr.APIKey, maxV, body); respBody != nil {
			return encodeResponseFlex(hdr.CorrelationID, respBody, flex)
		}
	}
	return encodeResponseFlex(hdr.CorrelationID,
		binary.BigEndian.AppendUint16(nil, uint16(ErrUnsupportedVersion)), flex)
}

// errorEcho builds a max-version-layout error response echoing the
// request's topics/partitions with UNSUPPORTED_VERSION, or nil if the
// request does not parse under that schema.
func (s *server) errorEcho(key, version int16, body []byte) []byte {
	switch key {
	case APIProduce:
		req, err := parseProduce(version, body)
		if err != nil {
			return nil
		}
		topics := make([]produceTopicResult, len(req.topics))
		for i, t := range req.topics {
			topics[i].name = t.name
			for _, p := range t.partitions {
				topics[i].partitions = append(topics[i].partitions, producePartitionResult{
					index: p.index, errCode: ErrUnsupportedVersion, baseOffset: -1, logStart: -1})
			}
		}
		return encodeProduceResponse(version, topics, 0)
	case APIFetch:
		req, err := parseFetch(version, body)
		if err != nil {
			return nil
		}
		topics := make([]fetchTopicResult, len(req.topics))
		for i, t := range req.topics {
			topics[i].name = t.name
			for _, p := range t.partitions {
				topics[i].partitions = append(topics[i].partitions, fetchPartitionResult{
					index: p.index, errCode: ErrUnsupportedVersion,
					highWatermark: -1, lastStable: -1, logStart: -1, preferred: -1})
			}
		}
		return encodeFetchResponse(version, ErrUnsupportedVersion, topics, 0, 0)
	case APIListOffsets:
		req, err := parseListOffsets(version, body)
		if err != nil {
			return nil
		}
		topics := make([]listOffsetsTopicResult, len(req.topics))
		for i, t := range req.topics {
			topics[i].name = t.name
			for _, p := range t.partitions {
				topics[i].partitions = append(topics[i].partitions, listOffsetsPartitionResult{
					index: p.index, errCode: ErrUnsupportedVersion,
					timestamp: -1, offset: -1, leaderEpoch: -1})
			}
		}
		return encodeListOffsetsResponse(version, topics)
	case APIMetadata:
		req, err := parseMetadata(version, body)
		if err != nil {
			return nil
		}
		topics := make([]metadataTopicResult, 0, len(req.topics))
		for _, name := range req.topics {
			topics = append(topics, metadataTopicResult{name: name, errCode: ErrUnsupportedVersion})
		}
		return s.encodeMetadataResponse(version, topics)
	}
	return nil
}

// --- header codec -----------------------------------------------------------

// parseRequestHeader parses a request header. Client id is always a
// nullable string (int16 length), even in flexible versions; flexible
// headers append a tagged-field buffer.
func parseRequestHeader(frame []byte) (RequestHeader, []byte, bool, error) {
	var hdr RequestHeader
	if len(frame) < 10 {
		return hdr, nil, false, fmt.Errorf("%w: short kafka request header", kernel.ErrMalformed)
	}
	hdr.APIKey = int16(binary.BigEndian.Uint16(frame[0:2]))
	hdr.APIVersion = int16(binary.BigEndian.Uint16(frame[2:4]))
	hdr.CorrelationID = int32(binary.BigEndian.Uint32(frame[4:8]))
	flex := IsFlexibleVersion(hdr.APIKey, hdr.APIVersion)
	idLen := int(int16(binary.BigEndian.Uint16(frame[8:10])))
	rest := frame[10:]
	if idLen < 0 {
		hdr.ClientIDNull = true
	} else {
		if len(rest) < idLen {
			return hdr, nil, flex, fmt.Errorf("%w: kafka client id truncated", kernel.ErrMalformed)
		}
		hdr.ClientID = string(rest[:idLen])
		rest = rest[idLen:]
	}
	if flex {
		r := &kreader{b: rest, flex: true}
		r.tagged()
		if r.err != nil {
			return hdr, nil, flex, r.err
		}
		rest = rest[r.off:]
	}
	return hdr, rest, flex, nil
}

// encodeResponseFlex frames a response; flexible versions carry an
// empty tagged-field buffer after the correlation id (header v1).
func encodeResponseFlex(correlationID int32, body []byte, flex bool) []byte {
	headerLen := 4
	if flex {
		headerLen = 5
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(headerLen+len(body)))
	out = binary.BigEndian.AppendUint32(out, uint32(correlationID))
	if flex {
		out = append(out, 0) // empty tagged fields
	}
	return append(out, body...)
}

// --- primitive reader/writer ------------------------------------------------

type kreader struct {
	b    []byte
	off  int
	flex bool
	err  error
}

func (r *kreader) fail(what string) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: truncated kafka %s", kernel.ErrMalformed, what)
	}
}

func (r *kreader) take(n int) []byte {
	if r.err != nil || n < 0 || len(r.b)-r.off < n {
		r.fail("field")
		return nil
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *kreader) i8() int8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int8(b[0])
}

func (r *kreader) bool() bool { return r.i8() != 0 }

func (r *kreader) i16() int16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int16(binary.BigEndian.Uint16(b))
}

func (r *kreader) i32() int32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return int32(binary.BigEndian.Uint32(b))
}

func (r *kreader) i64() int64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return int64(binary.BigEndian.Uint64(b))
}

func (r *kreader) uvarint() uint64 {
	var u uint64
	var shift uint
	for {
		if r.err != nil || r.off >= len(r.b) || shift > 63 {
			r.fail("uvarint")
			return 0
		}
		c := r.b[r.off]
		r.off++
		u |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return u
		}
		shift += 7
	}
}

// str reads a string (compact in flexible versions).
func (r *kreader) str() string {
	s, null := r.nullableStr()
	if null && r.err == nil {
		r.err = fmt.Errorf("%w: null kafka string", kernel.ErrMalformed)
	}
	return s
}

func (r *kreader) nullableStr() (string, bool) {
	if r.flex {
		n := r.uvarint()
		if r.err != nil || n == 0 {
			return "", true
		}
		b := r.take(int(n - 1))
		if b == nil {
			return "", true
		}
		return string(b), false
	}
	n := int(r.i16())
	if r.err != nil || n < 0 {
		return "", true
	}
	b := r.take(n)
	if b == nil {
		return "", true
	}
	return string(b), false
}

// bytes reads nullable bytes (the RECORDS type).
func (r *kreader) bytes() []byte {
	if r.flex {
		n := r.uvarint()
		if r.err != nil || n == 0 {
			return nil
		}
		b := r.take(int(n - 1))
		if b == nil {
			return nil
		}
		return append([]byte(nil), b...)
	}
	n := int(r.i32())
	if r.err != nil || n < 0 {
		return nil
	}
	b := r.take(n)
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

// arrayLen reads an array length; -1 means null (nullable arrays only).
func (r *kreader) arrayLen(nullable bool) int {
	var n int
	if r.flex {
		u := r.uvarint()
		if r.err != nil {
			return -1
		}
		if u == 0 {
			n = -1
		} else {
			n = int(u - 1)
		}
	} else {
		n = int(r.i32())
		if r.err != nil {
			return -1
		}
	}
	if n < 0 {
		if !nullable && r.err == nil {
			r.err = fmt.Errorf("%w: null kafka array", kernel.ErrMalformed)
		}
		return -1
	}
	if n > 100000 {
		r.err = fmt.Errorf("%w: kafka array too large %d", kernel.ErrMalformed, n)
		return -1
	}
	return n
}

// tagged skips a tagged-field buffer in flexible versions.
func (r *kreader) tagged() {
	if !r.flex || r.err != nil {
		return
	}
	count := r.uvarint()
	for i := uint64(0); i < count && r.err == nil; i++ {
		_ = r.uvarint() // tag
		size := r.uvarint()
		r.take(int(size))
	}
}

type kwriter struct {
	b    []byte
	flex bool
}

func (w *kwriter) i8(v int8) { w.b = append(w.b, byte(v)) }
func (w *kwriter) bool(v bool) {
	if v {
		w.i8(1)
	} else {
		w.i8(0)
	}
}
func (w *kwriter) i16(v int16) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *kwriter) i32(v int32) { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *kwriter) i64(v int64) { w.b = binary.BigEndian.AppendUint64(w.b, uint64(v)) }

func (w *kwriter) uvarint(u uint64) {
	for u >= 0x80 {
		w.b = append(w.b, byte(u)|0x80)
		u >>= 7
	}
	w.b = append(w.b, byte(u))
}

func (w *kwriter) str(s string) {
	if w.flex {
		w.uvarint(uint64(len(s) + 1))
	} else {
		w.i16(int16(len(s)))
	}
	w.b = append(w.b, s...)
}

func (w *kwriter) nullableStr(s string, null bool) {
	if null {
		if w.flex {
			w.uvarint(0)
		} else {
			w.i16(-1)
		}
		return
	}
	w.str(s)
}

// bytes writes nullable bytes; nil is null, empty is zero-length.
func (w *kwriter) bytes(b []byte) {
	if b == nil {
		if w.flex {
			w.uvarint(0)
		} else {
			w.i32(-1)
		}
		return
	}
	if w.flex {
		w.uvarint(uint64(len(b) + 1))
	} else {
		w.i32(int32(len(b)))
	}
	w.b = append(w.b, b...)
}

// arrayLen writes an array length; n=-1 writes null (nullable only).
func (w *kwriter) arrayLen(n int, nullable bool) {
	if w.flex {
		if n < 0 {
			w.uvarint(0)
		} else {
			w.uvarint(uint64(n + 1))
		}
		return
	}
	w.i32(int32(n))
}

// tagged writes an empty tagged-field buffer in flexible versions.
func (w *kwriter) tagged() {
	if w.flex {
		w.uvarint(0)
	}
}

func (w *kwriter) int32Array(vals []int32) {
	w.arrayLen(len(vals), false)
	for _, v := range vals {
		w.i32(v)
	}
}

// --- Produce ------------------------------------------------------------------

type produceRequest struct {
	transactionalID string
	hasTxnID        bool
	acks            int16
	topics          []produceTopic
}

type produceTopic struct {
	name       string
	partitions []producePartition
}

type producePartition struct {
	index   int32
	records []byte
}

func parseProduce(version int16, body []byte) (*produceRequest, error) {
	r := &kreader{b: body, flex: IsFlexibleVersion(APIProduce, version)}
	req := &produceRequest{}
	txn, null := r.nullableStr()
	req.transactionalID, req.hasTxnID = txn, !null
	req.acks = r.i16()
	_ = r.i32() // timeout_ms
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := produceTopic{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			p := producePartition{index: r.i32(), records: r.bytes()}
			r.tagged()
			t.partitions = append(t.partitions, p)
		}
		r.tagged()
		req.topics = append(req.topics, t)
	}
	r.tagged()
	if r.err != nil {
		return nil, r.err
	}
	return req, nil
}

type produceTopicResult struct {
	name       string
	partitions []producePartitionResult
}

type producePartitionResult struct {
	index      int32
	errCode    int16
	baseOffset int64
	logStart   int64
	errMessage string
}

func encodeProduceResponse(version int16, topics []produceTopicResult, throttleMs int32) []byte {
	w := &kwriter{flex: IsFlexibleVersion(APIProduce, version)}
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, p := range t.partitions {
			w.i32(p.index)
			w.i16(p.errCode)
			w.i64(p.baseOffset)
			w.i64(-1) // log_append_time_ms: CreateTime topics report -1
			if version >= 5 {
				w.i64(p.logStart)
			}
			if version >= 8 {
				w.arrayLen(0, false) // record_errors
				w.nullableStr(p.errMessage, p.errMessage == "")
			}
			w.tagged()
		}
		w.tagged()
	}
	w.i32(throttleMs) // throttle_time_ms
	w.tagged()
	return w.b
}

func (s *server) handleProduce(cs *connState, hdr RequestHeader, body []byte) ([]byte, bool) {
	req, err := parseProduce(hdr.APIVersion, body)
	if err != nil {
		return nil, true
	}
	topics := make([]produceTopicResult, len(req.topics))
	var names []string
	totalBytes := 0
	for i, t := range req.topics {
		for _, part := range t.partitions {
			totalBytes += len(part.records)
		}
		topics[i].name = t.name
		names = append(names, t.name)
		for _, p := range t.partitions {
			topics[i].partitions = append(topics[i].partitions,
				s.producePartition(cs, req, t.name, p))
		}
	}
	s.notify("messaging.publish", strings.Join(names, ","), hdr,
		map[string]string{"acks": fmt.Sprint(req.acks)})
	if req.acks == 0 {
		return nil, false
	}
	throttleMs := s.throttle("produce", hdr.ClientID, totalBytes)
	applyThrottle(throttleMs)
	return encodeProduceResponse(hdr.APIVersion, topics, throttleMs), true
}

func (s *server) producePartition(cs *connState, req *produceRequest, topic string, p producePartition) producePartitionResult {
	res := producePartitionResult{index: p.index, baseOffset: -1, logStart: -1}
	if !s.broker.authorize(cs, ACLOperationWrite, ACLResourceTopic, topic) {
		res.errCode = ErrTopicAuthorizationFailed
		res.errMessage = "topic authorization failed"
		return res
	}
	if !validTopicName(topic) {
		res.errCode = ErrInvalidTopic
		res.errMessage = "invalid topic name"
		return res
	}
	if p.index < 0 || p.index > 10000 {
		res.errCode = ErrUnknownTopicOrPartition
		return res
	}
	var producer *producerState
	var producerID int64
	var producerEpoch int16
	if req.hasTxnID {
		s.broker.mu.Lock()
		producer = s.broker.producers[req.transactionalID]
		registered := producer != nil && producer.partitions[topic][p.index]
		if producer != nil {
			producerID, producerEpoch = producer.id, producer.epoch
		}
		s.broker.mu.Unlock()
		if producer == nil {
			res.errCode = ErrInvalidTxnState
			res.errMessage = "unknown transactional id; call InitProducerId first"
			return res
		}
		if !registered {
			res.errCode = ErrInvalidTxnState
			res.errMessage = "partition not added to transaction; call AddPartitionsToTxn first"
			return res
		}
	}
	// Validate every batch (CRC, compression, shape) before appending
	// any, so a bad batch never leaves a partial append.
	type pending struct {
		raw   []byte
		batch *RecordBatch
	}
	var pend []pending
	rest := p.records
	for len(rest) > 0 {
		if len(rest) < 12 {
			res.errCode = ErrCorruptMessage
			res.errMessage = "truncated record batch"
			return res
		}
		batchLen := int(int32(binary.BigEndian.Uint32(rest[8:12])))
		if batchLen < 49 || 12+batchLen > len(rest) {
			res.errCode = ErrCorruptMessage
			res.errMessage = "bad record batch length"
			return res
		}
		raw := rest[:12+batchLen]
		rest = rest[12+batchLen:]
		if len(raw) >= 23 {
			attrs := int16(binary.BigEndian.Uint16(raw[21:23]))
			if attrs&0x07 > CompressionZstd {
				res.errCode = ErrUnsupportedCompressionType
				res.errMessage = "unknown compression codec"
				return res
			}
			if attrs&0x20 != 0 { // control batch: broker-internal only
				res.errCode = ErrInvalidTxnState
				res.errMessage = "clients must not produce control batches"
				return res
			}
			if attrs&0x10 != 0 && !req.hasTxnID {
				res.errCode = ErrInvalidTxnState
				res.errMessage = "transactional batch without transactional_id"
				return res
			}
		}
		rb, err := DecodeRecordBatch(raw)
		if err != nil {
			res.errCode = ErrCorruptMessage
			res.errMessage = err.Error()
			return res
		}
		if producer != nil && rb.ProducerID != -1 &&
			(rb.ProducerID != producerID || rb.ProducerEpoch != producerEpoch) {
			res.errCode = ErrInvalidTxnState
			res.errMessage = "batch producer id/epoch does not match transactional producer"
			return res
		}
		if len(rb.Records) == 0 {
			continue
		}
		if int(rb.LastOffsetDelta) < len(rb.Records)-1 {
			res.errCode = ErrCorruptMessage
			res.errMessage = "last offset delta smaller than record count"
			return res
		}
		pend = append(pend, pending{raw: append([]byte(nil), raw...), batch: rb})
	}

	b := s.broker
	b.mu.Lock()
	part := b.partitionLocked(topic, p.index)
	if part == nil {
		if s.opts.DisableAutoCreate {
			b.mu.Unlock()
			res.errCode = ErrUnknownTopicOrPartition
			return res
		}
		// Auto-create, expanding to the requested partition index.
		numPartitions := s.opts.NumPartitions
		if int(p.index)+1 > numPartitions {
			numPartitions = int(p.index) + 1
		}
		if b.cluster != nil {
			// Create replicated assignments cluster-wide, then retry.
			b.mu.Unlock()
			if err := b.CreateTopicReplicated(topic, numPartitions, s.opts.ReplicationFactor); err != nil {
				res.errCode = ErrUnknownTopicOrPartition
				res.errMessage = err.Error()
				return res
			}
			b.mu.Lock()
			part = b.partitionLocked(topic, p.index)
			if part == nil {
				b.mu.Unlock()
				res.errCode = ErrUnknownTopicOrPartition
				return res
			}
		} else {
			b.ensureTopicLocked(topic, numPartitions)
			part = b.partitionLocked(topic, p.index)
		}
	}
	if part.hasLeader && part.leader != b.nodeID {
		b.mu.Unlock()
		res.errCode = ErrNotLeaderOrFollower
		res.errMessage = "not leader for partition"
		return res
	}
	// Idempotent-producer dedup: validate sequences for the whole
	// request before appending any batch. A batch whose sequence
	// range was already accepted is rejected as a duplicate (46)
	// without appending; a gap is out-of-order (45); a lower epoch
	// than seen is fenced (90); a higher epoch resets the sequence.
	type seqUpdate struct {
		pid     int64
		partKey string
		state   producerSeqState
	}
	var seqUpdates []seqUpdate
	{
		simulated := map[string]producerSeqState{}
		for _, pd := range pend {
			rb := pd.batch
			if rb.ProducerID < 0 || rb.BaseSequence < 0 {
				continue
			}
			key := fmt.Sprintf("%d\x00%s\x00%d", rb.ProducerID, topic, p.index)
			st, seen := simulated[key]
			if !seen {
				if byPart := b.producerSeqs[rb.ProducerID]; byPart != nil {
					if prev := byPart[topic+"\x00"+fmt.Sprint(p.index)]; prev != nil {
						st, seen = *prev, true
					}
				}
			}
			count := int32(len(rb.Records))
			if rb.LastOffsetDelta+1 > count {
				count = rb.LastOffsetDelta + 1
			}
			switch {
			case seen && rb.ProducerEpoch < st.epoch:
				b.mu.Unlock()
				res.errCode = ErrProducerFenced
				res.errMessage = "producer epoch fenced by a newer incarnation"
				return res
			case !seen || rb.ProducerEpoch > st.epoch:
				if rb.BaseSequence != 0 {
					b.mu.Unlock()
					res.errCode = ErrOutOfOrderSequenceNumber
					res.errMessage = "first batch sequence must be 0"
					return res
				}
				st = producerSeqState{epoch: rb.ProducerEpoch}
			case rb.BaseSequence+count-1 <= st.lastSeq:
				b.mu.Unlock()
				res.errCode = ErrDuplicateSequenceNumber
				res.errMessage = "duplicate batch sequence; already appended"
				res.baseOffset = st.baseOffset
				return res
			case rb.BaseSequence != st.lastSeq+1:
				b.mu.Unlock()
				res.errCode = ErrOutOfOrderSequenceNumber
				res.errMessage = "batch sequence gap"
				return res
			}
			st.lastSeq = rb.BaseSequence + count - 1
			st.hasSeq = true
			simulated[key] = st
			seqUpdates = append(seqUpdates, seqUpdate{
				pid: rb.ProducerID, partKey: topic + "\x00" + fmt.Sprint(p.index), state: st})
		}
	}
	res.baseOffset = part.nextOffset
	res.logStart = 0
	for _, pd := range pend {
		base := part.nextOffset
		raw := pd.raw
		binary.BigEndian.PutUint64(raw[0:8], uint64(base))
		binary.BigEndian.PutUint32(raw[12:16], 0) // partition leader epoch
		last := base + int64(pd.batch.LastOffsetDelta)
		sb := storedBatch{
			baseOffset: base, lastOffset: last,
			maxTimestamp: pd.batch.MaxTimestamp, raw: raw,
			producerID: pd.batch.ProducerID}
		if producer != nil {
			sb.txnState = txnPending
			sb.producerID = producerID
			producer.pendingBatches = append(producer.pendingBatches,
				pendingBatchRef{topic: topic, partition: p.index, baseOffset: base})
		}
		part.batches = append(part.batches, sb)
		part.nextOffset = last + 1
	}
	// Commit sequence state now that batches are appended.
	for _, upd := range seqUpdates {
		if b.producerSeqs == nil {
			b.producerSeqs = make(map[int64]map[string]*producerSeqState)
		}
		if b.producerSeqs[upd.pid] == nil {
			b.producerSeqs[upd.pid] = make(map[string]*producerSeqState)
		}
		st := upd.state
		st.baseOffset = res.baseOffset
		b.producerSeqs[upd.pid][upd.partKey] = &st
	}
	if len(part.replicas) <= 1 {
		part.hw = part.nextOffset
	}
	if len(pend) > 0 {
		close(b.notify)
		b.notify = make(chan struct{})
	}
	b.mu.Unlock()
	if len(pend) > 0 {
		// Synchronous follower-fetch replication: advances ISR/HW
		// before the produce response (acks=-1 semantics subset).
		b.replicatePartition(topic, p.index)
	}
	return res
}

// --- Fetch --------------------------------------------------------------------

type fetchRequest struct {
	maxWait    int32
	minBytes   int32
	maxBytes   int32
	isolation  int8 // 0 read_uncommitted, 1 read_committed
	sessionID  int32
	epoch      int32
	topics     []fetchTopic
	forgotten  []fetchTopic // topics/partitions to drop from session
	hasSession bool         // version >= 7
}

type fetchTopic struct {
	name       string
	partitions []fetchPartition
}

type fetchPartition struct {
	index        int32
	fetchOffset  int64
	partitionMax int32
}

func parseFetch(version int16, body []byte) (*fetchRequest, error) {
	r := &kreader{b: body, flex: IsFlexibleVersion(APIFetch, version)}
	req := &fetchRequest{}
	_ = r.i32() // replica_id
	req.maxWait = r.i32()
	req.minBytes = r.i32()
	req.maxBytes = r.i32()
	req.isolation = r.i8()
	if version >= 7 {
		req.hasSession = true
		req.sessionID = r.i32()
		req.epoch = r.i32()
	}
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := fetchTopic{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			p := fetchPartition{index: r.i32()}
			if version >= 9 {
				_ = r.i32() // current_leader_epoch
			}
			p.fetchOffset = r.i64()
			if version >= 5 {
				_ = r.i64() // log_start_offset
			}
			p.partitionMax = r.i32()
			r.tagged()
			t.partitions = append(t.partitions, p)
		}
		r.tagged()
		req.topics = append(req.topics, t)
	}
	if version >= 7 {
		fn := r.arrayLen(false)
		for i := 0; i < fn && r.err == nil; i++ {
			t := fetchTopic{name: r.str()}
			pm := r.arrayLen(false)
			for j := 0; j < pm && r.err == nil; j++ {
				t.partitions = append(t.partitions, fetchPartition{index: r.i32()})
			}
			r.tagged()
			req.forgotten = append(req.forgotten, t)
		}
	}
	if version >= 11 {
		_ = r.str() // rack_id
	}
	r.tagged()
	if r.err != nil {
		return nil, r.err
	}
	return req, nil
}

type fetchTopicResult struct {
	name       string
	partitions []fetchPartitionResult
}

type fetchPartitionResult struct {
	index         int32
	errCode       int16
	highWatermark int64
	lastStable    int64
	logStart      int64
	preferred     int32
	records       []byte
	aborted       []abortedTxn
	nextOffset    int64 // session bookkeeping: offset after returned records
}

type abortedTxn struct {
	producerID  int64
	firstOffset int64
}

func encodeFetchResponse(version int16, topErr int16, topics []fetchTopicResult, throttleMs, sessionID int32) []byte {
	w := &kwriter{flex: IsFlexibleVersion(APIFetch, version)}
	w.i32(throttleMs)
	if version >= 7 {
		w.i16(topErr)
		w.i32(sessionID)
	}
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, p := range t.partitions {
			w.i32(p.index)
			w.i16(p.errCode)
			w.i64(p.highWatermark)
			w.i64(p.lastStable)
			if version >= 5 {
				w.i64(p.logStart)
			}
			if len(p.aborted) == 0 {
				w.arrayLen(-1, true) // aborted_transactions: null
			} else {
				w.arrayLen(len(p.aborted), true)
				for _, ab := range p.aborted {
					w.i64(ab.producerID)
					w.i64(ab.firstOffset)
					w.tagged()
				}
			}
			if version >= 11 {
				w.i32(p.preferred)
			}
			records := p.records
			if records == nil {
				records = []byte{}
			}
			w.bytes(records)
			w.tagged()
		}
		w.tagged()
	}
	w.tagged()
	return w.b
}

// fetchSnapshot reads the requested partitions once. It also returns
// the total record bytes and whether any partition errored.
func (s *server) fetchSnapshot(cs *connState, req *fetchRequest) ([]fetchTopicResult, int, bool) {
	b := s.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	topics := make([]fetchTopicResult, len(req.topics))
	total := 0
	anyErr := false
	remaining := int64(req.maxBytes)
	if remaining < 0 {
		remaining = 0
	}
	for i, t := range req.topics {
		topics[i].name = t.name
		for _, p := range t.partitions {
			res := fetchPartitionResult{index: p.index, preferred: -1, logStart: 0}
			part := b.partitionLocked(t.name, p.index)
			switch {
			case !b.authorizeLocked(cs, ACLOperationRead, ACLResourceTopic, t.name):
				res.errCode = ErrTopicAuthorizationFailed
				res.highWatermark, res.lastStable, res.logStart = -1, -1, -1
				anyErr = true
			case part == nil:
				res.errCode = ErrUnknownTopicOrPartition
				res.highWatermark, res.lastStable, res.logStart = -1, -1, -1
				anyErr = true
			case p.fetchOffset < 0 || p.fetchOffset > part.nextOffset:
				res.errCode = ErrOffsetOutOfRange
				res.highWatermark = part.hw
				res.lastStable = part.hw
				anyErr = true
			default:
				// Consumers only see records below the high watermark.
				res.highWatermark = part.hw
				res.lastStable = part.hw
				res.nextOffset = p.fetchOffset
				// Last stable offset: first pending transactional
				// batch bounds read_committed visibility.
				for _, batch := range part.batches {
					if batch.txnState == txnPending {
						res.lastStable = batch.baseOffset
						break
					}
				}
				limit := remaining
				if int64(p.partitionMax) < limit {
					limit = int64(p.partitionMax)
				}
				var records []byte
				for _, batch := range part.batches {
					if batch.lastOffset < p.fetchOffset {
						continue
					}
					if batch.baseOffset >= part.hw {
						break // beyond the high watermark: not yet visible
					}
					if req.isolation == 1 {
						// read_committed: hide pending/aborted data
						// and control markers; report aborted txns.
						if batch.txnState == txnAborted && !batch.control {
							res.aborted = append(res.aborted, abortedTxn{
								producerID: batch.producerID, firstOffset: batch.baseOffset})
							continue
						}
						if batch.txnState == txnPending || batch.control {
							if batch.baseOffset >= res.lastStable && batch.txnState == txnPending {
								break // nothing stable beyond LSO
							}
							continue
						}
					}
					if limit <= 0 {
						break
					}
					if len(records) > 0 && int64(len(records)+len(batch.raw)) > limit {
						break
					}
					records = append(records, batch.raw...)
					res.nextOffset = batch.lastOffset + 1
					if int64(len(records)) >= limit {
						break
					}
				}
				res.records = records
				total += len(records)
				remaining -= int64(len(records))
				if remaining < 0 {
					remaining = 0
				}
			}
			topics[i].partitions = append(topics[i].partitions, res)
		}
	}
	return topics, total, anyErr
}

func (s *server) handleFetch(cs *connState, hdr RequestHeader, body []byte) []byte {
	req, err := parseFetch(hdr.APIVersion, body)
	if err != nil {
		return nil
	}
	// Fetch sessions (v7+): epoch -1 = full fetch, no session.
	// session_id 0 + epoch 0 = create a session caching the requested
	// partitions; later fetches with that id and the next epoch may
	// omit partitions (incremental fetch reuses the cache, advancing
	// offsets past returned records) and forget partitions.
	var session *fetchSession
	var sessionID int32
	justCreated := false
	if req.hasSession && req.epoch >= 0 {
		if req.sessionID == 0 {
			s.broker.mu.Lock()
			s.broker.nextSID++
			sessionID = s.broker.nextSID
			s.broker.mu.Unlock()
			session = &fetchSession{epoch: 1, partitions: make(map[string]*fetchSessionPartition)}
			cs.sessions[sessionID] = session
			justCreated = true
		} else {
			existing, ok := cs.sessions[req.sessionID]
			if !ok {
				return encodeFetchResponse(hdr.APIVersion, ErrFetchSessionIDNotFound, nil, 0, 0)
			}
			if req.epoch != existing.epoch {
				return encodeFetchResponse(hdr.APIVersion, ErrInvalidFetchSessionEpoch, nil, 0, req.sessionID)
			}
			session = existing
			sessionID = req.sessionID
			session.epoch++
		}
		// Merge requested partitions into the cache.
		for _, t := range req.topics {
			for _, part := range t.partitions {
				key := t.name + "\x00" + fmt.Sprint(part.index)
				if _, ok := session.partitions[key]; !ok {
					session.order = append(session.order, key)
				}
				session.partitions[key] = &fetchSessionPartition{
					topic: t.name, index: part.index,
					fetchOffset: part.fetchOffset, partitionMax: part.partitionMax}
			}
		}
		for _, t := range req.forgotten {
			for _, part := range t.partitions {
				key := t.name + "\x00" + fmt.Sprint(part.index)
				delete(session.partitions, key)
			}
		}
		// Effective request = whole cached set (incremental fetch).
		req.topics = nil
		byTopic := make(map[string]int)
		for _, key := range session.order {
			sp, ok := session.partitions[key]
			if !ok {
				continue
			}
			idx, seen := byTopic[sp.topic]
			if !seen {
				req.topics = append(req.topics, fetchTopic{name: sp.topic})
				idx = len(req.topics) - 1
				byTopic[sp.topic] = idx
			}
			req.topics[idx].partitions = append(req.topics[idx].partitions, fetchPartition{
				index: sp.index, fetchOffset: sp.fetchOffset, partitionMax: sp.partitionMax})
		}
	}
	maxWait := req.maxWait
	if maxWait > 30000 {
		maxWait = 30000
	}
	deadline := time.Now().Add(time.Duration(maxWait) * time.Millisecond)
	for {
		s.broker.mu.Lock()
		wake := s.broker.notify
		s.broker.mu.Unlock()
		topics, total, anyErr := s.fetchSnapshot(cs, req)
		if anyErr || int64(total) >= int64(req.minBytes) || maxWait <= 0 ||
			!time.Now().Before(deadline) {
			var names []string
			for _, t := range req.topics {
				names = append(names, t.name)
			}
			s.notify("messaging.consume", strings.Join(names, ","), hdr, nil)
			if session != nil {
				// Advance cached offsets past returned records and
				// return only partitions with data or errors
				// (incremental-fetch response subset).
				var filtered []fetchTopicResult
				for _, t := range topics {
					ft := fetchTopicResult{name: t.name}
					for _, part := range t.partitions {
						key := t.name + "\x00" + fmt.Sprint(part.index)
						if sp, ok := session.partitions[key]; ok && part.errCode == 0 {
							sp.fetchOffset = part.nextOffset
						}
						if justCreated || len(part.records) > 0 || part.errCode != 0 || len(part.aborted) > 0 {
							ft.partitions = append(ft.partitions, part)
						}
					}
					if len(ft.partitions) > 0 || justCreated {
						filtered = append(filtered, ft)
					}
				}
				topics = filtered
			}
			throttleMs := s.throttle("fetch", hdr.ClientID, total)
			applyThrottle(throttleMs)
			return encodeFetchResponse(hdr.APIVersion, ErrNone, topics, throttleMs, sessionID)
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// --- ListOffsets ----------------------------------------------------------------

type listOffsetsRequest struct {
	topics []listOffsetsTopic
}

type listOffsetsTopic struct {
	name       string
	partitions []listOffsetsPartition
}

type listOffsetsPartition struct {
	index     int32
	timestamp int64
}

func parseListOffsets(version int16, body []byte) (*listOffsetsRequest, error) {
	r := &kreader{b: body, flex: IsFlexibleVersion(APIListOffsets, version)}
	req := &listOffsetsRequest{}
	_ = r.i32() // replica_id
	if version >= 2 {
		_ = r.i8() // isolation_level
	}
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := listOffsetsTopic{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			p := listOffsetsPartition{index: r.i32()}
			if version >= 4 {
				_ = r.i32() // current_leader_epoch
			}
			p.timestamp = r.i64()
			r.tagged()
			t.partitions = append(t.partitions, p)
		}
		r.tagged()
		req.topics = append(req.topics, t)
	}
	r.tagged()
	if r.err != nil {
		return nil, r.err
	}
	return req, nil
}

type listOffsetsTopicResult struct {
	name       string
	partitions []listOffsetsPartitionResult
}

type listOffsetsPartitionResult struct {
	index       int32
	errCode     int16
	timestamp   int64
	offset      int64
	leaderEpoch int32
}

func encodeListOffsetsResponse(version int16, topics []listOffsetsTopicResult) []byte {
	w := &kwriter{flex: IsFlexibleVersion(APIListOffsets, version)}
	if version >= 2 {
		w.i32(0) // throttle_time_ms
	}
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, p := range t.partitions {
			w.i32(p.index)
			w.i16(p.errCode)
			w.i64(p.timestamp)
			w.i64(p.offset)
			if version >= 4 {
				w.i32(p.leaderEpoch)
			}
			w.tagged()
		}
		w.tagged()
	}
	w.tagged()
	return w.b
}

func (s *server) handleListOffsets(hdr RequestHeader, body []byte) []byte {
	req, err := parseListOffsets(hdr.APIVersion, body)
	if err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	topics := make([]listOffsetsTopicResult, len(req.topics))
	var names []string
	for i, t := range req.topics {
		topics[i].name = t.name
		names = append(names, t.name)
		for _, p := range t.partitions {
			res := listOffsetsPartitionResult{index: p.index, timestamp: -1, offset: -1, leaderEpoch: 0}
			part := b.partitionLocked(t.name, p.index)
			switch {
			case part == nil:
				res.errCode = ErrUnknownTopicOrPartition
				res.leaderEpoch = -1
			case p.timestamp == -2: // earliest
				res.offset = 0
			case p.timestamp == -1: // latest = high watermark
				res.offset = part.hw
			case p.timestamp >= 0:
				res.offset = part.nextOffset
				for _, batch := range part.batches {
					if batch.maxTimestamp >= p.timestamp {
						res.offset = batch.baseOffset
						res.timestamp = batch.maxTimestamp
						break
					}
				}
			default:
				res.errCode = ErrInvalidRequest
			}
			topics[i].partitions = append(topics[i].partitions, res)
		}
	}
	b.mu.Unlock()
	s.notify("control.describe", strings.Join(names, ","), hdr, nil)
	return encodeListOffsetsResponse(hdr.APIVersion, topics)
}

// --- Metadata -------------------------------------------------------------------

type metadataRequest struct {
	topics    []string
	topicsSet bool // false = null topics array = all topics
	allowAuto bool
}

func parseMetadata(version int16, body []byte) (*metadataRequest, error) {
	r := &kreader{b: body, flex: IsFlexibleVersion(APIMetadata, version)}
	req := &metadataRequest{allowAuto: version < 4}
	n := r.arrayLen(true)
	if n >= 0 {
		req.topicsSet = true
		for i := 0; i < n && r.err == nil; i++ {
			req.topics = append(req.topics, r.str())
			r.tagged()
		}
	}
	if version >= 4 {
		req.allowAuto = r.bool()
	}
	if version >= 8 {
		_ = r.bool() // include_cluster_authorized_operations
		_ = r.bool() // include_topic_authorized_operations
	}
	r.tagged()
	if r.err != nil {
		return nil, r.err
	}
	return req, nil
}

type metadataTopicResult struct {
	name       string
	errCode    int16
	partitions int // partition count when errCode == 0
	detail     []metadataPartitionResult
}

type metadataPartitionResult struct {
	leader   int32
	replicas []int32
	isr      []int32
	offline  []int32
}

func (s *server) encodeMetadataResponse(version int16, topics []metadataTopicResult) []byte {
	w := &kwriter{flex: IsFlexibleVersion(APIMetadata, version)}
	if version >= 3 {
		w.i32(0) // throttle_time_ms
	}
	brokers := s.broker.clusterBrokers(s.opts.NodeID, s.opts.Host, s.opts.Port)
	w.arrayLen(len(brokers), false)
	for _, node := range brokers {
		w.i32(node.id)
		w.str(node.host)
		w.i32(node.port)
		w.nullableStr("", true) // rack
		w.tagged()
	}
	if version >= 2 {
		w.nullableStr(s.opts.ClusterID, false)
	}
	w.i32(s.opts.NodeID) // controller_id
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.i16(t.errCode)
		w.str(t.name)
		w.bool(false) // is_internal
		w.arrayLen(t.partitions, false)
		for i := 0; i < t.partitions; i++ {
			detail := metadataPartitionResult{
				leader: s.opts.NodeID, replicas: []int32{s.opts.NodeID},
				isr: []int32{s.opts.NodeID}}
			if i < len(t.detail) {
				detail = t.detail[i]
			}
			w.i16(ErrNone)
			w.i32(int32(i))
			w.i32(detail.leader)
			if version >= 7 {
				w.i32(0) // leader_epoch
			}
			w.int32Array(detail.replicas)
			w.int32Array(detail.isr)
			if version >= 5 {
				w.int32Array(detail.offline)
			}
			w.tagged()
		}
		if version >= 8 {
			w.i32(math.MinInt32) // topic_authorized_operations: unknown
		}
		w.tagged()
	}
	if version >= 8 {
		w.i32(math.MinInt32) // cluster_authorized_operations: unknown
	}
	w.tagged()
	return w.b
}

// metadataDetailLocked snapshots per-partition leader/replicas/ISR.
// Caller holds b.mu.
func (b *Broker) metadataDetailLocked(t *topicState) []metadataPartitionResult {
	detail := make([]metadataPartitionResult, len(t.partitions))
	for i, part := range t.partitions {
		d := metadataPartitionResult{leader: b.nodeID,
			replicas: []int32{b.nodeID}, isr: []int32{b.nodeID}}
		if part.hasLeader {
			d.leader = part.leader
			d.replicas = append([]int32(nil), part.replicas...)
			d.isr = append([]int32(nil), part.isr...)
			inISR := map[int32]bool{}
			for _, id := range part.isr {
				inISR[id] = true
			}
			for _, id := range part.replicas {
				if !inISR[id] {
					d.offline = append(d.offline, id)
				}
			}
		}
		detail[i] = d
	}
	return detail
}

func (s *server) handleMetadata(hdr RequestHeader, body []byte) []byte {
	req, err := parseMetadata(hdr.APIVersion, body)
	if err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	var topics []metadataTopicResult
	if !req.topicsSet {
		names := make([]string, 0, len(b.topics))
		for name := range b.topics {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			topics = append(topics, metadataTopicResult{
				name: name, partitions: len(b.topics[name].partitions),
				detail: b.metadataDetailLocked(b.topics[name])})
		}
	} else {
		for _, name := range req.topics {
			switch {
			case !validTopicName(name):
				topics = append(topics, metadataTopicResult{name: name, errCode: ErrInvalidTopic})
			default:
				if t, ok := b.topics[name]; ok {
					topics = append(topics, metadataTopicResult{
						name: name, partitions: len(t.partitions),
						detail: b.metadataDetailLocked(t)})
				} else if req.allowAuto && !s.opts.DisableAutoCreate {
					if b.cluster != nil {
						// Replicated auto-create needs peer locks;
						// drop ours, create, re-acquire.
						b.mu.Unlock()
						_ = b.CreateTopicReplicated(name, s.opts.NumPartitions, s.opts.ReplicationFactor)
						b.mu.Lock()
						if t, ok := b.topics[name]; ok {
							topics = append(topics, metadataTopicResult{
								name: name, partitions: len(t.partitions),
								detail: b.metadataDetailLocked(t)})
						} else {
							topics = append(topics, metadataTopicResult{
								name: name, errCode: ErrUnknownTopicOrPartition})
						}
						continue
					}
					t := b.ensureTopicLocked(name, s.opts.NumPartitions)
					topics = append(topics, metadataTopicResult{
						name: name, partitions: len(t.partitions),
						detail: b.metadataDetailLocked(t)})
				} else {
					topics = append(topics, metadataTopicResult{
						name: name, errCode: ErrUnknownTopicOrPartition})
				}
			}
		}
	}
	b.mu.Unlock()
	s.notify("control.describe", strings.Join(req.topics, ","), hdr, nil)
	return s.encodeMetadataResponse(hdr.APIVersion, topics)
}
