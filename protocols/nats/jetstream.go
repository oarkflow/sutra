package nats

// JetStream subset over the $JS.API subjects.
//
// Implemented:
//   - $JS.API.STREAM.CREATE.<name>   JSON config {name, subjects[]}
//   - $JS.API.STREAM.INFO.<name>, $JS.API.STREAM.DELETE.<name>,
//     $JS.API.STREAM.LIST / STREAM.NAMES
//   - publish to a stream subject with a reply subject -> PubAck
//     JSON {"stream":...,"seq":N} on the reply subject
//   - $JS.API.CONSUMER.CREATE.<stream>.<consumer> (also
//     CONSUMER.DURABLE.CREATE.<stream>.<consumer>), CONSUMER.INFO,
//     CONSUMER.DELETE
//   - pull fetch $JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>
//     {batch, no_wait}: messages delivered to the reply subject with
//     a $JS.ACK.<stream>.<consumer>.<delivered>.<seq>... reply
//     subject; empty fetch with no_wait answers 404 status header
//   - ack subjects: PUB $JS.ACK... (empty/+ACK acks, +NAK requeues
//     for redelivery, +TERM drops)
//   - $JS.API.STREAM.MSG.GET.<stream> {seq}
//
// v0.4.0: file persistence when Options.JetStreamDir is set
// (streams/messages/consumers/pending acks snapshot to
// jetstream.json via tmp+fsync+rename on every mutation, restored
// at startup; a corrupt snapshot fails Serve rather than silently
// starting empty), and push consumers: config deliver_subject
// delivers as messages arrive, flow_control + max_ack_pending cap
// unacked deliveries (default window 1 when flow_control is set
// without max_ack_pending; max_ack_pending alone also caps), an ack
// resumes delivery, and PUB $JS.FC.<stream>.<consumer> grants one
// extra flow-control credit. Push delivery to a deliver_subject
// with no subscriber still counts as delivered/pending (real
// JetStream would stall; subscribe before creating the consumer).
//
// Limits: no replication, retention/limits policies, deliver
// policies beyond all/new (new = start at tail), ack_wait
// redelivery timers, idle heartbeats, or exactly-once dedup
// headers. Snapshot persistence rewrites the whole state per
// mutation (fine for a subset, not a WAL); persist errors after
// startup are swallowed. Sequences are per-stream, starting at 1.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type jsMessage struct {
	seq     uint64
	subject string
	headers Headers
	payload []byte
}

type jsStream struct {
	name      string
	subjects  []string
	msgs      []jsMessage
	lastSeq   uint64
	consumers map[string]*jsConsumer
	created   time.Time
}

type jsConsumer struct {
	stream    string
	name      string
	ackPolicy string
	filter    string
	nextSeq   uint64 // next stream seq to consider for delivery
	pending   map[uint64]int
	redeliver []uint64
	delivered uint64
	ackFloor  uint64
	created   time.Time
	// Push consumer config (empty deliverSubject = pull).
	deliverSubject string
	flowControl    bool
	maxAckPending  int
	fcCredit       int  // extra credits granted via $JS.FC.*
	pushing        bool // a pushDeliver loop is running
	wantPush       bool // a push was requested while pushing
}

type jetStream struct {
	srv     *server
	mu      sync.Mutex
	streams map[string]*jsStream
	dir     string // Options.JetStreamDir; "" = in-memory only
}

func newJetStream(s *server, dir string) (*jetStream, error) {
	js := &jetStream{srv: s, streams: map[string]*jsStream{}, dir: dir}
	if dir == "" {
		return js, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("nats: jetstream dir: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "jetstream.json"))
	if os.IsNotExist(err) {
		return js, nil
	}
	if err != nil {
		return nil, fmt.Errorf("nats: jetstream load: %w", err)
	}
	var snap jsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("nats: jetstream snapshot corrupt: %w", err)
	}
	for _, ss := range snap.Streams {
		st := &jsStream{name: ss.Name, subjects: ss.Subjects, lastSeq: ss.LastSeq,
			consumers: map[string]*jsConsumer{}, created: time.Unix(0, ss.Created)}
		for _, m := range ss.Msgs {
			st.msgs = append(st.msgs, jsMessage{seq: m.Seq, subject: m.Subject,
				headers: m.Headers, payload: m.Payload})
		}
		for _, cs := range ss.Consumers {
			c := &jsConsumer{stream: ss.Name, name: cs.Name, ackPolicy: cs.AckPolicy,
				filter: cs.Filter, nextSeq: cs.NextSeq, pending: cs.Pending,
				redeliver: cs.Redeliver, delivered: cs.Delivered, ackFloor: cs.AckFloor,
				created: time.Unix(0, cs.Created), deliverSubject: cs.DeliverSubject,
				flowControl: cs.FlowControl, maxAckPending: cs.MaxAckPending}
			if c.pending == nil {
				c.pending = map[uint64]int{}
			}
			if c.nextSeq == 0 {
				c.nextSeq = 1
			}
			st.consumers[cs.Name] = c
		}
		js.streams[ss.Name] = st
	}
	return js, nil
}

type jsSnapshot struct {
	Streams []jsStreamSnap `json:"streams"`
}
type jsStreamSnap struct {
	Name      string           `json:"name"`
	Subjects  []string         `json:"subjects"`
	LastSeq   uint64           `json:"last_seq"`
	Created   int64            `json:"created_unix_nano"`
	Msgs      []jsMsgSnap      `json:"msgs,omitempty"`
	Consumers []jsConsumerSnap `json:"consumers,omitempty"`
}
type jsMsgSnap struct {
	Seq     uint64  `json:"seq"`
	Subject string  `json:"subject"`
	Headers Headers `json:"headers,omitempty"`
	Payload []byte  `json:"payload,omitempty"`
}
type jsConsumerSnap struct {
	Name           string         `json:"name"`
	AckPolicy      string         `json:"ack_policy"`
	Filter         string         `json:"filter,omitempty"`
	NextSeq        uint64         `json:"next_seq"`
	Pending        map[uint64]int `json:"pending,omitempty"`
	Redeliver      []uint64       `json:"redeliver,omitempty"`
	Delivered      uint64         `json:"delivered"`
	AckFloor       uint64         `json:"ack_floor"`
	Created        int64          `json:"created_unix_nano"`
	DeliverSubject string         `json:"deliver_subject,omitempty"`
	FlowControl    bool           `json:"flow_control,omitempty"`
	MaxAckPending  int            `json:"max_ack_pending,omitempty"`
}

// persistLocked snapshots all JetStream state to disk. Caller holds
// js.mu. No-op without a data dir; errors after startup are
// swallowed (documented in the file header).
func (js *jetStream) persistLocked() {
	if js.dir == "" {
		return
	}
	var snap jsSnapshot
	names := make([]string, 0, len(js.streams))
	for n := range js.streams {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st := js.streams[n]
		ss := jsStreamSnap{Name: st.name, Subjects: st.subjects, LastSeq: st.lastSeq,
			Created: st.created.UnixNano()}
		for _, m := range st.msgs {
			ss.Msgs = append(ss.Msgs, jsMsgSnap{Seq: m.seq, Subject: m.subject,
				Headers: m.headers, Payload: m.payload})
		}
		cnames := make([]string, 0, len(st.consumers))
		for cn := range st.consumers {
			cnames = append(cnames, cn)
		}
		sort.Strings(cnames)
		for _, cn := range cnames {
			c := st.consumers[cn]
			ss.Consumers = append(ss.Consumers, jsConsumerSnap{
				Name: c.name, AckPolicy: c.ackPolicy, Filter: c.filter,
				NextSeq: c.nextSeq, Pending: c.pending, Redeliver: c.redeliver,
				Delivered: c.delivered, AckFloor: c.ackFloor,
				Created: c.created.UnixNano(), DeliverSubject: c.deliverSubject,
				FlowControl: c.flowControl, MaxAckPending: c.maxAckPending})
		}
		snap.Streams = append(snap.Streams, ss)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	tmp := filepath.Join(js.dir, "jetstream.json.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return
	}
	if err := f.Close(); err != nil {
		return
	}
	os.Rename(tmp, filepath.Join(js.dir, "jetstream.json"))
}

func (js *jetStream) reply(reply string, payload []byte) {
	if reply == "" {
		return
	}
	js.srv.publish(reply, "", nil, payload)
}

func (js *jetStream) replyJSON(reply string, v any) {
	raw, _ := json.Marshal(v)
	js.reply(reply, raw)
}

func (js *jetStream) replyErr(reply string, code int, desc string) {
	js.replyJSON(reply, map[string]any{
		"type":  "io.nats.jetstream.api.v1.error_response",
		"error": map[string]any{"code": code, "description": desc},
	})
}

func (js *jetStream) streamInfo(st *jsStream) map[string]any {
	storage := "memory"
	if js.dir != "" {
		storage = "file"
	}
	first := uint64(0)
	if len(st.msgs) > 0 {
		first = st.msgs[0].seq
	}
	return map[string]any{
		"type": "io.nats.jetstream.api.v1.stream_info_response",
		"config": map[string]any{
			"name": st.name, "subjects": st.subjects,
			"retention": "limits", "storage": storage,
		},
		"state": map[string]any{
			"messages": len(st.msgs), "first_seq": first,
			"last_seq": st.lastSeq, "consumer_count": len(st.consumers),
		},
		"created": st.created.Format(time.RFC3339Nano),
	}
}

func consumerInfo(c *jsConsumer) map[string]any {
	return map[string]any{
		"type":        "io.nats.jetstream.api.v1.consumer_info_response",
		"stream_name": c.stream,
		"name":        c.name,
		"config": map[string]any{
			"name": c.name, "durable_name": c.name,
			"ack_policy": c.ackPolicy, "deliver_policy": "all",
			"filter_subject": c.filter, "deliver_subject": c.deliverSubject,
			"flow_control": c.flowControl, "max_ack_pending": c.maxAckPending,
		},
		"delivered":       map[string]any{"consumer_seq": c.delivered, "stream_seq": c.nextSeq - 1},
		"ack_floor":       map[string]any{"consumer_seq": 0, "stream_seq": c.ackFloor},
		"num_pending":     0,
		"num_ack_pending": len(c.pending),
		"created":         c.created.Format(time.RFC3339Nano),
	}
}

// handleAPI processes $JS.API.* and $JS.ACK.* publishes. It reports
// whether the subject was a JetStream subject (consumed here).
func (js *jetStream) handleAPI(from *conn, subject, reply string, payload []byte) bool {
	if strings.HasPrefix(subject, "$JS.ACK.") {
		js.handleAck(subject, payload)
		return true
	}
	if strings.HasPrefix(subject, "$JS.FC.") {
		// Flow-control credit: $JS.FC.<stream>.<consumer>[...]
		parts := strings.Split(subject, ".")
		if len(parts) >= 4 {
			js.mu.Lock()
			if c := js.consumer(parts[2], parts[3]); c != nil {
				c.fcCredit++
			}
			js.mu.Unlock()
			go js.pushDeliver(parts[2], parts[3])
		}
		return true
	}
	if !strings.HasPrefix(subject, "$JS.API.") {
		return false
	}
	rest := strings.TrimPrefix(subject, "$JS.API.")
	parts := strings.Split(rest, ".")
	js.mu.Lock()
	defer js.mu.Unlock()
	switch {
	case len(parts) >= 3 && parts[0] == "STREAM" && parts[1] == "CREATE":
		var cfg struct {
			Name     string   `json:"name"`
			Subjects []string `json:"subjects"`
		}
		if err := json.Unmarshal(payload, &cfg); err != nil {
			js.replyErr(reply, 400, "invalid stream config")
			return true
		}
		name := parts[2]
		if cfg.Name != "" {
			name = cfg.Name
		}
		if len(cfg.Subjects) == 0 {
			cfg.Subjects = []string{name}
		}
		st := js.streams[name]
		if st == nil {
			st = &jsStream{name: name, consumers: map[string]*jsConsumer{}, created: time.Now()}
			js.streams[name] = st
		}
		st.subjects = cfg.Subjects
		js.persistLocked()
		js.replyJSON(reply, js.streamInfo(st))
	case len(parts) >= 3 && parts[0] == "STREAM" && parts[1] == "INFO":
		if st := js.streams[parts[2]]; st != nil {
			js.replyJSON(reply, js.streamInfo(st))
		} else {
			js.replyErr(reply, 404, "stream not found")
		}
	case len(parts) >= 3 && parts[0] == "STREAM" && parts[1] == "DELETE":
		delete(js.streams, parts[2])
		js.persistLocked()
		js.replyJSON(reply, map[string]any{"success": true})
	case len(parts) >= 2 && parts[0] == "STREAM" && (parts[1] == "LIST" || parts[1] == "NAMES"):
		names := make([]string, 0, len(js.streams))
		for n := range js.streams {
			names = append(names, n)
		}
		sort.Strings(names)
		js.replyJSON(reply, map[string]any{"streams": names, "total": len(names)})
	case len(parts) >= 3 && parts[0] == "STREAM" && parts[1] == "MSG" && parts[2] == "GET" && len(parts) >= 4:
		st := js.streams[parts[3]]
		var req struct {
			Seq uint64 `json:"seq"`
		}
		json.Unmarshal(payload, &req)
		if st == nil {
			js.replyErr(reply, 404, "stream not found")
			return true
		}
		for _, m := range st.msgs {
			if m.seq == req.Seq {
				js.replyJSON(reply, map[string]any{"message": map[string]any{
					"subject": m.subject, "seq": m.seq,
					"data": string(m.payload),
				}})
				return true
			}
		}
		js.replyErr(reply, 404, "message not found")
	case len(parts) >= 4 && parts[0] == "CONSUMER" &&
		(parts[1] == "CREATE" || parts[1] == "DURABLE"):
		// CONSUMER.CREATE.<stream>.<consumer> or
		// CONSUMER.DURABLE.CREATE.<stream>.<consumer>
		idx := 2
		if parts[1] == "DURABLE" {
			idx = 3
		}
		if len(parts) < idx+2 {
			js.replyErr(reply, 400, "consumer create needs stream and consumer")
			return true
		}
		streamName, consumerName := parts[idx], parts[idx+1]
		var req struct {
			StreamName string `json:"stream_name"`
			Config     struct {
				Name           string `json:"name"`
				DurableName    string `json:"durable_name"`
				AckPolicy      string `json:"ack_policy"`
				DeliverPolicy  string `json:"deliver_policy"`
				FilterSubject  string `json:"filter_subject"`
				DeliverSubject string `json:"deliver_subject"`
				FlowControl    bool   `json:"flow_control"`
				MaxAckPending  int    `json:"max_ack_pending"`
			} `json:"config"`
		}
		json.Unmarshal(payload, &req)
		st := js.streams[streamName]
		if st == nil {
			js.replyErr(reply, 404, "stream not found")
			return true
		}
		c := st.consumers[consumerName]
		if c == nil {
			c = &jsConsumer{stream: streamName, name: consumerName,
				ackPolicy: "explicit", nextSeq: 1, pending: map[uint64]int{},
				created: time.Now()}
			if req.Config.DeliverPolicy == "new" {
				c.nextSeq = st.lastSeq + 1
			}
			st.consumers[consumerName] = c
		}
		if req.Config.AckPolicy != "" {
			c.ackPolicy = req.Config.AckPolicy
		}
		c.filter = req.Config.FilterSubject
		if req.Config.DeliverSubject != "" {
			c.deliverSubject = req.Config.DeliverSubject
		}
		c.flowControl = req.Config.FlowControl
		if req.Config.MaxAckPending > 0 {
			c.maxAckPending = req.Config.MaxAckPending
		}
		js.persistLocked()
		js.replyJSON(reply, consumerInfo(c))
		if c.deliverSubject != "" {
			go js.pushDeliver(streamName, consumerName)
		}
	case len(parts) >= 4 && parts[0] == "CONSUMER" && parts[1] == "INFO":
		if c := js.consumer(parts[2], parts[3]); c != nil {
			js.replyJSON(reply, consumerInfo(c))
		} else {
			js.replyErr(reply, 404, "consumer not found")
		}
	case len(parts) >= 4 && parts[0] == "CONSUMER" && parts[1] == "DELETE":
		if st := js.streams[parts[2]]; st != nil {
			delete(st.consumers, parts[3])
		}
		js.persistLocked()
		js.replyJSON(reply, map[string]any{"success": true})
	case len(parts) >= 5 && parts[0] == "CONSUMER" && parts[1] == "MSG" && parts[2] == "NEXT":
		js.pullNext(parts[3], parts[4], reply, payload)
	default:
		js.replyErr(reply, 404, "unknown JetStream API subject")
	}
	return true
}

func (js *jetStream) consumer(stream, name string) *jsConsumer {
	if st := js.streams[stream]; st != nil {
		return st.consumers[name]
	}
	return nil
}

// pullNext delivers up to batch messages to the reply (inbox)
// subject. Caller holds js.mu; delivery publishes after collecting.
func (js *jetStream) pullNext(stream, name, reply string, payload []byte) {
	var req struct {
		Batch  int  `json:"batch"`
		NoWait bool `json:"no_wait"`
	}
	json.Unmarshal(payload, &req)
	if req.Batch <= 0 {
		req.Batch = 1
	}
	st := js.streams[stream]
	var c *jsConsumer
	if st != nil {
		c = st.consumers[name]
	}
	if c == nil {
		js.replyErr(reply, 404, "consumer not found")
		return
	}
	type delivery struct {
		m     jsMessage
		ackTo string
	}
	var out []delivery
	bySeq := map[uint64]jsMessage{}
	for _, m := range st.msgs {
		bySeq[m.seq] = m
	}
	for len(out) < req.Batch && len(c.redeliver) > 0 {
		seq := c.redeliver[0]
		c.redeliver = c.redeliver[1:]
		if m, ok := bySeq[seq]; ok {
			c.delivered++
			c.pending[seq]++
			out = append(out, delivery{m, ackSubject(c, seq)})
		}
	}
	for len(out) < req.Batch {
		var found *jsMessage
		for i := range st.msgs {
			if st.msgs[i].seq >= c.nextSeq &&
				(c.filter == "" || SubjectMatch(c.filter, st.msgs[i].subject)) {
				found = &st.msgs[i]
				break
			}
		}
		if found == nil {
			break
		}
		c.nextSeq = found.seq + 1
		c.delivered++
		c.pending[found.seq]++
		out = append(out, delivery{*found, ackSubject(c, found.seq)})
	}
	// Deliver to the pull inbox: MSG carries the original subject
	// and the $JS.ACK reply subject. Unlock first so handler
	// callbacks may use the JetStream API.
	js.persistLocked()
	js.mu.Unlock()
	if len(out) == 0 {
		if req.NoWait && reply != "" {
			hdr := Headers{"Status": []string{"404"}, "Description": []string{"No Messages"}}
			js.srv.publish(reply, "", hdr, nil)
		}
		js.mu.Lock()
		return
	}
	for _, d := range out {
		js.srv.deliverAs(reply, d.m.subject, d.ackTo, d.m.headers, d.m.payload)
	}
	js.mu.Lock()
}

func ackSubject(c *jsConsumer, seq uint64) string {
	return fmt.Sprintf("$JS.ACK.%s.%s.%d.%d.%d.0", c.stream, c.name,
		c.delivered, seq, time.Now().UnixNano())
}

func (js *jetStream) handleAck(subject string, payload []byte) {
	// $JS.ACK.<stream>.<consumer>.<delivered>.<seq>.<ts>.<pending>
	parts := strings.Split(subject, ".")
	if len(parts) < 7 {
		return
	}
	seq, err := strconv.ParseUint(parts[5], 10, 64)
	if err != nil {
		return
	}
	js.mu.Lock()
	c := js.consumer(parts[2], parts[3])
	if c == nil {
		js.mu.Unlock()
		return
	}
	body := strings.TrimSpace(string(payload))
	switch {
	case strings.HasPrefix(body, "+NAK"):
		if _, ok := c.pending[seq]; ok {
			c.redeliver = append(c.redeliver, seq)
		}
	case strings.HasPrefix(body, "+TERM"):
		delete(c.pending, seq)
	default: // empty or +ACK
		delete(c.pending, seq)
		if seq > c.ackFloor {
			c.ackFloor = seq
		}
	}
	js.persistLocked()
	stream, name := parts[2], parts[3]
	js.mu.Unlock()
	// An ack/NAK may free flow-control window / queue a redelivery.
	go js.pushDeliver(stream, name)
}

// capture stores a published message in every matching stream and
// sends a PubAck to the reply subject when one was given.
func (js *jetStream) capture(subject, reply string, headers Headers, payload []byte) {
	if strings.HasPrefix(subject, "$JS.") || strings.HasPrefix(subject, "_INBOX.") {
		return
	}
	js.mu.Lock()
	var acks []map[string]any
	var pushTargets [][2]string
	for _, st := range js.streams {
		for _, pat := range st.subjects {
			if SubjectMatch(pat, subject) {
				st.lastSeq++
				st.msgs = append(st.msgs, jsMessage{
					seq: st.lastSeq, subject: subject, headers: headers,
					payload: append([]byte(nil), payload...),
				})
				acks = append(acks, map[string]any{
					"stream": st.name, "seq": st.lastSeq,
				})
				for _, c := range st.consumers {
					if c.deliverSubject != "" {
						pushTargets = append(pushTargets, [2]string{st.name, c.name})
					}
				}
				break
			}
		}
	}
	if len(acks) > 0 {
		js.persistLocked()
	}
	js.mu.Unlock()
	if reply != "" {
		for _, ack := range acks {
			js.replyJSON(reply, ack)
		}
	}
	for _, t := range pushTargets {
		go js.pushDeliver(t[0], t[1])
	}
}

// pushWindow is the max unacked deliveries for a push consumer;
// 0 means unlimited.
func (c *jsConsumer) pushWindow() int {
	if c.ackPolicy == "none" {
		return 0
	}
	if c.maxAckPending > 0 {
		return c.maxAckPending + c.fcCredit
	}
	if c.flowControl {
		return 1 + c.fcCredit
	}
	return 0
}

// pushDeliver drains a push consumer to its deliver_subject,
// respecting the flow-control window. Safe to call concurrently;
// extra calls coalesce via wantPush.
func (js *jetStream) pushDeliver(stream, name string) {
	js.mu.Lock()
	c := js.consumer(stream, name)
	if c == nil || c.deliverSubject == "" {
		js.mu.Unlock()
		return
	}
	if c.pushing {
		c.wantPush = true
		js.mu.Unlock()
		return
	}
	c.pushing = true
	js.mu.Unlock()
	for {
		js.mu.Lock()
		c = js.consumer(stream, name)
		if c == nil || c.deliverSubject == "" {
			js.mu.Unlock()
			return
		}
		c.wantPush = false
		st := js.streams[stream]
		type delivery struct {
			m     jsMessage
			ackTo string
		}
		var out []delivery
		bySeq := map[uint64]jsMessage{}
		for _, m := range st.msgs {
			bySeq[m.seq] = m
		}
		window := c.pushWindow()
		canDeliver := func() bool {
			return window == 0 || len(c.pending) < window
		}
		for canDeliver() && len(c.redeliver) > 0 {
			seq := c.redeliver[0]
			c.redeliver = c.redeliver[1:]
			if m, ok := bySeq[seq]; ok {
				c.delivered++
				if c.ackPolicy != "none" {
					c.pending[seq]++
				}
				out = append(out, delivery{m, ackSubject(c, seq)})
			}
		}
		for canDeliver() {
			var found *jsMessage
			for i := range st.msgs {
				if st.msgs[i].seq >= c.nextSeq &&
					(c.filter == "" || SubjectMatch(c.filter, st.msgs[i].subject)) {
					found = &st.msgs[i]
					break
				}
			}
			if found == nil {
				break
			}
			c.nextSeq = found.seq + 1
			c.delivered++
			if c.ackPolicy != "none" {
				c.pending[found.seq]++
			}
			out = append(out, delivery{*found, ackSubject(c, found.seq)})
		}
		if len(out) == 0 {
			if c.wantPush {
				js.mu.Unlock()
				continue
			}
			c.pushing = false
			js.mu.Unlock()
			return
		}
		deliverSubject := c.deliverSubject
		js.persistLocked()
		js.mu.Unlock()
		for _, d := range out {
			js.srv.deliverAs(deliverSubject, d.m.subject, d.ackTo, d.m.headers, d.m.payload)
		}
	}
}

// deliverAs delivers a message to subscribers of inbox while the MSG
// subject field carries subject (JetStream pull delivery).
func (s *server) deliverAs(inbox, subject, reply string, headers Headers, payload []byte) {
	if inbox == "" {
		return
	}
	s.mu.Lock()
	type target struct {
		c   *conn
		sid string
	}
	var targets []target
	for c := range s.clients {
		for _, sb := range c.subs {
			if SubjectMatch(sb.subject, inbox) {
				targets = append(targets, target{c, sb.sid})
			}
		}
	}
	s.mu.Unlock()
	var hdrBlock []byte
	if len(headers) > 0 {
		hdrBlock, _ = headers.Encode()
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
}
