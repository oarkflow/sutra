package kafka

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Transactions subset and SASL PLAIN / SCRAM-SHA-256.

type producerState struct {
	id      int64
	epoch   int16
	txnID   string
	timeout int32
	txnOpen bool
	// partitions/groups registered in the current transaction
	partitions     map[string]map[int32]bool
	groups         map[string]bool
	pendingBatches []pendingBatchRef
	stagedOffsets  []stagedOffset
}

type pendingBatchRef struct {
	topic      string
	partition  int32
	baseOffset int64
}

type stagedOffset struct {
	group     string
	topic     string
	partition int32
	offset    int64
	metadata  string
}

// --- InitProducerId -----------------------------------------------------------

func (s *server) handleInitProducerID(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	txnID, txnNull := r.nullableStr()
	timeout := r.i32()
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	var producerID int64
	var epoch int16
	if txnNull {
		// Idempotent producer: fresh id, no transaction state.
		b.nextPID++
		producerID = b.nextPID
	} else {
		producer, ok := b.producers[txnID]
		if !ok {
			b.nextPID++
			producer = &producerState{id: b.nextPID, txnID: txnID}
			b.producers[txnID] = producer
		} else {
			// Fence the previous incarnation: abort any open
			// transaction and bump the epoch.
			if producer.txnOpen {
				b.finishTxnLocked(producer, false)
			}
			producer.epoch++
		}
		producer.timeout = timeout
		producer.partitions = make(map[string]map[int32]bool)
		producer.groups = make(map[string]bool)
		producerID, epoch = producer.id, producer.epoch
	}
	b.mu.Unlock()
	w := &kwriter{}
	w.i32(0) // throttle
	w.i16(ErrNone)
	w.i64(producerID)
	w.i16(epoch)
	return w.b
}

// lookupProducerLocked validates a transactional request's producer.
func (b *Broker) lookupProducerLocked(txnID string, producerID int64, epoch int16) (*producerState, int16) {
	producer, ok := b.producers[txnID]
	if !ok {
		return nil, ErrInvalidTxnState
	}
	if producer.id != producerID || producer.epoch != epoch {
		return nil, ErrInvalidTxnState // fenced by a newer incarnation
	}
	return producer, ErrNone
}

// --- AddPartitionsToTxn / AddOffsetsToTxn / EndTxn ----------------------------

func (s *server) handleAddPartitionsToTxn(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	txnID := r.str()
	producerID := r.i64()
	epoch := r.i16()
	type topicParts struct {
		name       string
		partitions []int32
	}
	var topics []topicParts
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := topicParts{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			t.partitions = append(t.partitions, r.i32())
		}
		topics = append(topics, t)
	}
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	producer, errCode := b.lookupProducerLocked(txnID, producerID, epoch)
	if producer != nil {
		producer.txnOpen = true
		for _, t := range topics {
			if producer.partitions[t.name] == nil {
				producer.partitions[t.name] = make(map[int32]bool)
			}
			for _, partition := range t.partitions {
				producer.partitions[t.name][partition] = true
			}
		}
	}
	b.mu.Unlock()
	w := &kwriter{}
	w.i32(0) // throttle
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, partition := range t.partitions {
			w.i32(partition)
			w.i16(errCode)
		}
	}
	return w.b
}

func (s *server) handleAddOffsetsToTxn(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	txnID := r.str()
	producerID := r.i64()
	epoch := r.i16()
	groupID := r.str()
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	producer, errCode := b.lookupProducerLocked(txnID, producerID, epoch)
	if producer != nil {
		producer.txnOpen = true
		producer.groups[groupID] = true
	}
	b.mu.Unlock()
	w := &kwriter{}
	w.i32(0)
	w.i16(errCode)
	return w.b
}

func (s *server) handleEndTxn(hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	txnID := r.str()
	producerID := r.i64()
	epoch := r.i16()
	committed := r.bool()
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	producer, errCode := b.lookupProducerLocked(txnID, producerID, epoch)
	var txnPartitions []pendingBatchRef
	if producer != nil {
		for topic, parts := range producer.partitions {
			for partition := range parts {
				txnPartitions = append(txnPartitions,
					pendingBatchRef{topic: topic, partition: partition})
			}
		}
		b.finishTxnLocked(producer, committed)
	}
	b.mu.Unlock()
	for _, ref := range txnPartitions {
		b.replicatePartition(ref.topic, ref.partition)
	}
	w := &kwriter{}
	w.i32(0)
	w.i16(errCode)
	return w.b
}

// finishTxnLocked appends a commit/abort control marker to every
// registered partition, flips pending batches to committed/aborted,
// and applies (commit) or discards (abort) staged group offsets.
// Caller holds b.mu.
func (b *Broker) finishTxnLocked(producer *producerState, committed bool) {
	state := txnAborted
	if committed {
		state = txnCommitted
	}
	pending := make(map[string]bool, len(producer.pendingBatches))
	for _, ref := range producer.pendingBatches {
		pending[fmt.Sprintf("%s\x00%d\x00%d", ref.topic, ref.partition, ref.baseOffset)] = true
	}
	// Deterministic partition order for marker appends.
	var topicNames []string
	for name := range producer.partitions {
		topicNames = append(topicNames, name)
	}
	sort.Strings(topicNames)
	for _, topic := range topicNames {
		var partitions []int32
		for partition := range producer.partitions[topic] {
			partitions = append(partitions, partition)
		}
		sort.Slice(partitions, func(i, j int) bool { return partitions[i] < partitions[j] })
		for _, partition := range partitions {
			part := b.partitionLocked(topic, partition)
			if part == nil {
				numPartitions := int(partition) + 1
				b.ensureTopicLocked(topic, numPartitions)
				part = b.partitionLocked(topic, partition)
			}
			for i := range part.batches {
				key := fmt.Sprintf("%s\x00%d\x00%d", topic, partition, part.batches[i].baseOffset)
				if pending[key] && part.batches[i].txnState == txnPending {
					part.batches[i].txnState = state
				}
			}
			marker := encodeControlBatch(producer.id, producer.epoch, committed, part.nextOffset)
			part.batches = append(part.batches, storedBatch{
				baseOffset: part.nextOffset, lastOffset: part.nextOffset,
				maxTimestamp: time.Now().UnixMilli(), raw: marker,
				producerID: producer.id, txnState: state, control: true})
			part.nextOffset++
			if len(part.replicas) <= 1 {
				part.hw = part.nextOffset
			}
		}
	}
	if committed {
		for _, staged := range producer.stagedOffsets {
			g := b.groupLocked(staged.group)
			applyOffsetLocked(g, staged.topic, staged.partition, staged.offset, staged.metadata)
		}
	}
	producer.txnOpen = false
	producer.partitions = make(map[string]map[int32]bool)
	producer.groups = make(map[string]bool)
	producer.pendingBatches = nil
	producer.stagedOffsets = nil
	close(b.notify)
	b.notify = make(chan struct{})
}

// encodeControlBatch builds a transaction marker batch: one record
// whose key is version+type (0 abort, 1 commit) and value is
// version+coordinator epoch, per the Kafka control-message format.
func encodeControlBatch(producerID int64, epoch int16, committed bool, baseOffset int64) []byte {
	markerType := int16(0)
	if committed {
		markerType = 1
	}
	key := binary.BigEndian.AppendUint16(nil, 0) // version
	key = binary.BigEndian.AppendUint16(key, uint16(markerType))
	value := binary.BigEndian.AppendUint16(nil, 0)  // version
	value = binary.BigEndian.AppendUint32(value, 0) // coordinator epoch
	raw := EncodeRecordBatchWithOptions(
		[]Record{{Key: key, Value: value}},
		BatchOptions{ProducerID: producerID, ProducerEpoch: epoch, HasProducer: true,
			BaseSequence: -1, Transactional: true, Control: true})
	binary.BigEndian.PutUint64(raw[0:8], uint64(baseOffset))
	binary.BigEndian.PutUint32(raw[12:16], 0) // partition leader epoch
	return raw
}

// --- SASL ---------------------------------------------------------------------

type scramCredential struct {
	salt       []byte
	iterations int
	storedKey  []byte
	serverKey  []byte
}

type scramExchange struct {
	user        string
	clientNonce string
	serverNonce string
	authMessage string // client-first-bare + "," + server-first
	cred        *scramCredential
}

func (s *server) saslMechanisms() []string {
	if len(s.opts.SASLMechanisms) > 0 {
		return s.opts.SASLMechanisms
	}
	if len(s.opts.SASLUsers) > 0 {
		return []string{"PLAIN", "SCRAM-SHA-256"}
	}
	return nil
}

// initSASL derives SCRAM credentials (salted password keys) from the
// configured plaintext passwords with per-user random salts.
func (s *server) initSASL() {
	if len(s.opts.SASLUsers) == 0 {
		return
	}
	s.scramCreds = make(map[string]*scramCredential, len(s.opts.SASLUsers))
	for user, password := range s.opts.SASLUsers {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		const iterations = 4096
		salted := pbkdf2SHA256([]byte(password), salt, iterations)
		clientKey := hmacSHA256(salted, []byte("Client Key"))
		storedKey := sha256.Sum256(clientKey)
		s.scramCreds[user] = &scramCredential{
			salt: salt, iterations: iterations,
			storedKey: storedKey[:], serverKey: hmacSHA256(salted, []byte("Server Key"))}
	}
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 with a 32-byte output (one block).
func pbkdf2SHA256(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		u = hmacSHA256(password, u)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func (s *server) handleSaslHandshake(cs *connState, hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	mechanism := r.str()
	if r.err != nil {
		return nil
	}
	mechanisms := s.saslMechanisms()
	errCode := int16(ErrNone)
	supported := false
	for _, m := range mechanisms {
		if m == mechanism {
			supported = true
		}
	}
	if !supported {
		errCode = ErrUnsupportedSaslMechanism
	} else {
		cs.mechanism = mechanism
		cs.scram = nil
	}
	w := &kwriter{}
	w.i16(errCode)
	w.arrayLen(len(mechanisms), false)
	for _, m := range mechanisms {
		w.str(m)
	}
	return w.b
}

func (s *server) handleSaslAuthenticate(cs *connState, hdr RequestHeader, body []byte) []byte {
	r := &kreader{b: body}
	authBytes := r.bytes()
	if r.err != nil {
		return nil
	}
	errCode := int16(ErrNone)
	errMessage := ""
	response := []byte{}
	switch cs.mechanism {
	case "PLAIN":
		parts := strings.Split(string(authBytes), "\x00")
		if len(parts) != 3 {
			errCode, errMessage = ErrSaslAuthenticationFailed, "malformed PLAIN response"
		} else if password, ok := s.opts.SASLUsers[parts[1]]; !ok || password != parts[2] {
			errCode, errMessage = ErrSaslAuthenticationFailed, "invalid username or password"
		} else {
			cs.authed, cs.user = true, parts[1]
		}
	case "SCRAM-SHA-256":
		var scramResp []byte
		scramResp, errCode, errMessage = s.scramStep(cs, string(authBytes))
		if scramResp != nil {
			response = scramResp
		}
	default:
		errCode, errMessage = ErrIllegalSaslState, "SaslHandshake must precede SaslAuthenticate"
	}
	w := &kwriter{}
	w.i16(errCode)
	w.nullableStr(errMessage, errMessage == "")
	w.bytes(response)
	return w.b
}

// scramStep runs one SCRAM-SHA-256 round: client-first ->
// server-first, then client-final -> server-final (verifier).
func (s *server) scramStep(cs *connState, msg string) ([]byte, int16, string) {
	if cs.scram == nil {
		// Client-first: gs2 header "n,," (or "y,,"/"p=..,,") + bare.
		bare := msg
		if idx := strings.Index(msg, ",,"); idx >= 0 {
			bare = msg[idx+2:]
		} else if strings.HasPrefix(msg, "n,,") || strings.HasPrefix(msg, "y,,") {
			bare = msg[3:]
		}
		attrs := parseSCRAMAttrs(bare)
		user := strings.ReplaceAll(strings.ReplaceAll(attrs["n"], "=2C", ","), "=3D", "=")
		clientNonce := attrs["r"]
		cred, ok := s.scramCreds[user]
		if !ok || clientNonce == "" {
			return nil, ErrSaslAuthenticationFailed, "unknown user or missing nonce"
		}
		serverNonceBytes := make([]byte, 18)
		_, _ = rand.Read(serverNonceBytes)
		serverNonce := clientNonce + base64.StdEncoding.EncodeToString(serverNonceBytes)
		serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", serverNonce,
			base64.StdEncoding.EncodeToString(cred.salt), cred.iterations)
		cs.scram = &scramExchange{
			user: user, clientNonce: clientNonce, serverNonce: serverNonce,
			authMessage: bare + "," + serverFirst, cred: cred}
		return []byte(serverFirst), ErrNone, ""
	}
	// Client-final: c=...,r=<combined nonce>,p=<proof>
	exchange := cs.scram
	cs.scram = nil
	proofIdx := strings.LastIndex(msg, ",p=")
	if proofIdx < 0 {
		return nil, ErrSaslAuthenticationFailed, "missing client proof"
	}
	withoutProof := msg[:proofIdx]
	attrs := parseSCRAMAttrs(withoutProof)
	if attrs["r"] != exchange.serverNonce {
		return nil, ErrSaslAuthenticationFailed, "nonce mismatch"
	}
	proof, err := base64.StdEncoding.DecodeString(msg[proofIdx+3:])
	if err != nil || len(proof) != sha256.Size {
		return nil, ErrSaslAuthenticationFailed, "bad client proof"
	}
	authMessage := exchange.authMessage + "," + withoutProof
	clientSignature := hmacSHA256(exchange.cred.storedKey, []byte(authMessage))
	clientKey := make([]byte, sha256.Size)
	for i := range clientKey {
		clientKey[i] = proof[i] ^ clientSignature[i]
	}
	recoveredStored := sha256.Sum256(clientKey)
	if !hmac.Equal(recoveredStored[:], exchange.cred.storedKey) {
		return nil, ErrSaslAuthenticationFailed, "invalid username or password"
	}
	serverSignature := hmacSHA256(exchange.cred.serverKey, []byte(authMessage))
	cs.authed, cs.user = true, exchange.user
	return []byte("v=" + base64.StdEncoding.EncodeToString(serverSignature)), ErrNone, ""
}

func parseSCRAMAttrs(s string) map[string]string {
	attrs := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		if len(part) >= 2 && part[1] == '=' {
			attrs[part[:1]] = part[2:]
		}
	}
	return attrs
}

// --- TxnOffsetCommit (28) v0-v3, v3 flexible ---------------------------------
//
// Stages group offsets into the producer's open transaction (the
// group must have been registered via AddOffsetsToTxn, as in Kafka);
// they apply on EndTxn commit and are discarded on abort.

func (s *server) handleTxnOffsetCommit(hdr RequestHeader, body []byte) []byte {
	version := hdr.APIVersion
	r := &kreader{b: body, flex: IsFlexibleVersion(APITxnOffsetCommit, version)}
	txnID := r.str()
	groupID := r.str()
	producerID := r.i64()
	epoch := r.i16()
	type partCommit struct {
		index    int32
		offset   int64
		metadata string
	}
	type topicCommit struct {
		name       string
		partitions []partCommit
	}
	var topics []topicCommit
	n := r.arrayLen(false)
	for i := 0; i < n && r.err == nil; i++ {
		t := topicCommit{name: r.str()}
		m := r.arrayLen(false)
		for j := 0; j < m && r.err == nil; j++ {
			p := partCommit{index: r.i32(), offset: r.i64()}
			if version >= 2 {
				_ = r.i32() // committed_leader_epoch
			}
			metadata, _ := r.nullableStr()
			p.metadata = metadata
			r.tagged()
			t.partitions = append(t.partitions, p)
		}
		r.tagged()
		topics = append(topics, t)
	}
	r.tagged()
	if r.err != nil {
		return nil
	}
	b := s.broker
	b.mu.Lock()
	producer, errCode := b.lookupProducerLocked(txnID, producerID, epoch)
	if producer != nil && !producer.groups[groupID] {
		errCode = ErrInvalidTxnState
		producer = nil
	}
	if producer != nil {
		producer.txnOpen = true
		for _, t := range topics {
			for _, p := range t.partitions {
				producer.stagedOffsets = append(producer.stagedOffsets, stagedOffset{
					group: groupID, topic: t.name, partition: p.index,
					offset: p.offset, metadata: p.metadata})
			}
		}
	}
	b.mu.Unlock()

	w := &kwriter{flex: r.flex}
	w.i32(0) // throttle
	w.arrayLen(len(topics), false)
	for _, t := range topics {
		w.str(t.name)
		w.arrayLen(len(t.partitions), false)
		for _, p := range t.partitions {
			w.i32(p.index)
			w.i16(errCode)
			w.tagged()
		}
		w.tagged()
	}
	w.tagged()
	return w.b
}
