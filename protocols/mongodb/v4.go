package mongodb

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// v0.4 additions: $lookup, $facet, TLS (Options.TLSConfig), change
// streams subset, and transactions subset.
//
// Honest limits: change streams are over the in-memory oplog of this
// server only (no replica set, no pre/post images beyond
// fullDocument=updateLookup returning the current document, getMore
// never blocks waiting for events — maxAwaitTimeMS is ignored, so
// clients poll). Transactions snapshot the whole in-memory store at
// startTransaction and restore it on abort: writes are visible to
// other sessions immediately (no isolation) and an abort also undoes
// concurrent writes by other sessions, so this subset assumes a
// single writer at a time. $lookup supports equality
// (localField/foreignField) and let+pipeline forms against
// collections in the same database.

// pipelineEnv carries store access and $$variables through a pipeline.
type pipelineEnv struct {
	store *store
	db    string
	vars  map[string]any
}

func (e *pipelineEnv) withVars(vars map[string]any) *pipelineEnv {
	if e == nil {
		return &pipelineEnv{vars: vars}
	}
	return &pipelineEnv{store: e.store, db: e.db, vars: vars}
}

// --- $lookup / $facet ---

func lookupStage(docs []Doc, arg any, env *pipelineEnv) ([]Doc, error) {
	spec, ok := asDoc(arg)
	if !ok {
		return nil, fmt.Errorf("$lookup requires a document")
	}
	if env == nil || env.store == nil {
		return nil, fmt.Errorf("$lookup requires a server collection store")
	}
	from, _ := spec.Get("from").(string)
	as, _ := spec.Get("as").(string)
	if from == "" || as == "" {
		return nil, fmt.Errorf("$lookup requires from and as")
	}
	foreign := env.store.colls[env.db+"."+from]
	cloneForeign := func() []Doc {
		out := make([]Doc, len(foreign))
		for i, d := range foreign {
			out[i] = cloneDoc(d)
		}
		return out
	}
	pipeline, hasPipeline := spec.Get("pipeline").([]any)
	localField, _ := spec.Get("localField").(string)
	foreignField, _ := spec.Get("foreignField").(string)
	if !hasPipeline && (localField == "" || foreignField == "") {
		return nil, fmt.Errorf("$lookup requires localField/foreignField or pipeline")
	}
	letSpec, _ := asDoc(spec.Get("let"))
	for i, d := range docs {
		var matched []Doc
		if hasPipeline {
			vars := map[string]any{}
			for k, v := range env.vars {
				vars[k] = v
			}
			for _, f := range letSpec {
				v, err := evalExprVars(d, f.Value, env.vars)
				if err != nil {
					return nil, err
				}
				vars[f.Key] = v
			}
			out, err := runPipelineEnv(cloneForeign(), pipeline, env.withVars(vars))
			if err != nil {
				return nil, err
			}
			matched = out
		} else {
			local := getPath(d, localField)
			for _, fd := range foreign {
				if lookupEqual(local, getPath(fd, foreignField)) {
					matched = append(matched, cloneDoc(fd))
				}
			}
		}
		arr := make([]any, len(matched))
		for j, m := range matched {
			arr[j] = m
		}
		docs[i] = setPath(d, as, arr)
	}
	return docs, nil
}

// lookupEqual matches equality where either side may be an array
// (any element equal), and missing/null match each other.
func lookupEqual(a, b any) bool {
	if valuesEqual(a, b) {
		return true
	}
	if arr, ok := a.([]any); ok {
		for _, e := range arr {
			if lookupEqual(e, b) {
				return true
			}
		}
	}
	if arr, ok := b.([]any); ok {
		for _, e := range arr {
			if lookupEqual(a, e) {
				return true
			}
		}
	}
	return false
}

func facetStage(docs []Doc, arg any, env *pipelineEnv) ([]Doc, error) {
	spec, ok := asDoc(arg)
	if !ok || len(spec) == 0 {
		return nil, fmt.Errorf("$facet requires a non-empty document")
	}
	out := Doc{}
	for _, f := range spec {
		pipeline, ok := f.Value.([]any)
		if !ok {
			return nil, fmt.Errorf("$facet field %q requires a pipeline array", f.Key)
		}
		input := make([]Doc, len(docs))
		for i, d := range docs {
			input[i] = cloneDoc(d)
		}
		res, err := runPipelineEnv(input, pipeline, env)
		if err != nil {
			return nil, err
		}
		arr := make([]any, len(res))
		for i, d := range res {
			arr[i] = d
		}
		out = append(out, Field{f.Key, arr})
	}
	return []Doc{out}, nil
}

// --- change streams ---

type changeEvent struct {
	seq        int64
	ns         string // db.collection
	op         string // insert, update, replace, delete
	docKey     any
	full       Doc // document after the change (nil for delete)
	updateDesc Doc
	when       time.Time
}

type changeCursor struct {
	ns        string // collection ns, or "db.*" for database watch
	seq       int64  // last delivered oplog sequence
	fullDoc   string // fullDocument option
	pipeline  []any  // stages after $changeStream, applied per batch
	batchSize int
}

func (s *store) recordChange(ns, op string, docKey any, full, updateDesc Doc) {
	s.seq++
	s.oplog = append(s.oplog, changeEvent{
		seq: s.seq, ns: ns, op: op, docKey: cloneValue(docKey),
		full: full, updateDesc: updateDesc, when: time.Now().UTC(),
	})
}

func resumeToken(seq int64) Doc {
	return Doc{{"_data", fmt.Sprintf("%016x", seq)}}
}

func parseResumeToken(v any) (int64, bool) {
	doc, ok := asDoc(v)
	if !ok {
		return 0, false
	}
	data, _ := doc.Get("_data").(string)
	if data == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(data, 16, 64)
	return n, err == nil
}

func (ev changeEvent) doc(fullDocOpt string) Doc {
	db, coll, _ := strings.Cut(ev.ns, ".")
	d := Doc{
		{"_id", resumeToken(ev.seq)},
		{"operationType", ev.op},
		{"clusterTime", Timestamp(uint64(ev.when.Unix())<<32 | uint64(ev.seq&0xffffffff))},
		{"ns", Doc{{"db", db}, {"coll", coll}}},
		{"documentKey", Doc{{"_id", ev.docKey}}},
	}
	switch ev.op {
	case "insert", "replace":
		d = append(d, Field{"fullDocument", cloneDoc(ev.full)})
	case "update":
		if fullDocOpt == "updateLookup" || fullDocOpt == "whenAvailable" ||
			fullDocOpt == "required" {
			if ev.full != nil {
				d = append(d, Field{"fullDocument", cloneDoc(ev.full)})
			}
		}
		if ev.updateDesc != nil {
			d = append(d, Field{"updateDescription", ev.updateDesc})
		}
	}
	return d
}

// collectChangeEvents scans the oplog after cur.seq, transforms
// matching events through the remaining pipeline, and advances
// cur.seq past every scanned event (filtered-out events are
// consumed). It stops once batchSize events are collected.
func (s *store) collectChangeEvents(cur *changeCursor, env *pipelineEnv) ([]Doc, error) {
	var out []Doc
	for _, ev := range s.oplog {
		if ev.seq <= cur.seq {
			continue
		}
		if cur.batchSize > 0 && len(out) >= cur.batchSize {
			break
		}
		cur.seq = ev.seq
		if strings.HasSuffix(cur.ns, ".*") {
			if !strings.HasPrefix(ev.ns, strings.TrimSuffix(cur.ns, "*")) {
				continue
			}
		} else if ev.ns != cur.ns {
			continue
		}
		docs := []Doc{ev.doc(cur.fullDoc)}
		if len(cur.pipeline) > 0 {
			var err error
			docs, err = runPipelineEnv(docs, cur.pipeline, env)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, docs...)
	}
	if out == nil {
		out = []Doc{}
	}
	return out, nil
}

// changeStreamAggregate handles aggregate with a leading
// $changeStream stage: it registers a tailable-style cursor that
// stays open across getMore calls (killCursors closes it).
func (s *store) changeStreamAggregate(db string, cmd Doc, pipeline []any) Doc {
	spec, _ := asDoc(pipeline[0].(Doc)[0].Value)
	fullDoc, _ := spec.Get("fullDocument").(string)
	var resumeSeq int64
	for _, key := range []string{"resumeAfter", "startAfter"} {
		if seq, ok := parseResumeToken(spec.Get(key)); ok {
			resumeSeq = seq
		}
	}
	collName, isColl := cmd.Get("aggregate").(string)
	ns := db + ".*"
	if isColl && collName != "" {
		ns = db + "." + collName
	}
	batchSize := 0
	if cursorSpec, ok := asDoc(cmd.Get("cursor")); ok {
		batchSize = intValue(cursorSpec.Get("batchSize"))
	}
	cur := &changeCursor{
		ns: ns, seq: resumeSeq, fullDoc: fullDoc,
		pipeline: pipeline[1:], batchSize: batchSize,
	}
	env := &pipelineEnv{store: s, db: db}
	docs, err := s.collectChangeEvents(cur, env)
	if err != nil {
		return errDoc(err.Error(), 2)
	}
	s.nextCur++
	id := s.nextCur
	s.cursors[id] = &cursorState{ns: ns, change: cur}
	batch := make([]any, len(docs))
	for i, d := range docs {
		batch[i] = d
	}
	return Doc{
		{"cursor", Doc{{"id", id}, {"ns", ns}, {"firstBatch", batch}}},
		{"ok", float64(1)},
	}
}

// --- transactions / sessions ---

type txnState struct {
	txnNumber int64
	colls     map[string][]Doc
	indexes   map[string]map[string]bool
	oplogLen  int
	seq       int64
}

func cloneColls(in map[string][]Doc) map[string][]Doc {
	out := make(map[string][]Doc, len(in))
	for k, docs := range in {
		cp := make([]Doc, len(docs))
		for i, d := range docs {
			cp[i] = cloneDoc(d)
		}
		out[k] = cp
	}
	return out
}

func cloneIndexes(in map[string]map[string]bool) map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(in))
	for k, names := range in {
		cp := make(map[string]bool, len(names))
		for n := range names {
			cp[n] = true
		}
		out[k] = cp
	}
	return out
}

// sessionKey extracts a stable key from lsid {id: <binary|string>}.
func sessionKey(cmd Doc) (string, bool) {
	lsid, ok := asDoc(cmd.Get("lsid"))
	if !ok {
		return "", false
	}
	switch id := lsid.Get("id").(type) {
	case []byte:
		return hex.EncodeToString(id), true
	case string:
		return id, true
	case ObjectID:
		return hex.EncodeToString(id[:]), true
	}
	return "", false
}

func txnNumberOf(cmd Doc) int64 {
	switch v := cmd.Get("txnNumber").(type) {
	case int64:
		return v
	case int32:
		return int64(v)
	case int:
		return int64(v)
	}
	return 0
}

// txnGate enforces the transaction subset for one command. It
// returns an error document, or nil to proceed. startTransaction
// snapshots the store; commit/abort/endSessions are handled by
// txnCommand.
func (s *store) txnGate(name string, cmd Doc) Doc {
	key, hasSession := sessionKey(cmd)
	if !hasSession {
		return nil
	}
	start, _ := cmd.Get("startTransaction").(bool)
	autocommit, hasAutocommit := cmd.Get("autocommit").(bool)
	if start {
		if existing, ok := s.sessions[key]; ok && existing != nil {
			return errDoc("transaction already in progress for session", 263)
		}
		s.sessions[key] = &txnState{
			txnNumber: txnNumberOf(cmd),
			colls:     cloneColls(s.colls),
			indexes:   cloneIndexes(s.indexes),
			oplogLen:  len(s.oplog),
			seq:       s.seq,
		}
		return nil
	}
	if hasAutocommit && !autocommit {
		txn, ok := s.sessions[key]
		if !ok || txn == nil {
			return Doc{
				{"ok", float64(0)},
				{"errmsg", "no transaction started for session (startTransaction required)"},
				{"code", int32(251)},
				{"codeName", "NoSuchTransaction"},
			}
		}
		if txnNumberOf(cmd) != 0 && txnNumberOf(cmd) != txn.txnNumber {
			return errDoc("txnNumber does not match active transaction", 251)
		}
	}
	return nil
}

// txnCommand handles commitTransaction / abortTransaction /
// endSessions. Abort restores the startTransaction snapshot.
func (s *store) txnCommand(name string, cmd Doc) Doc {
	switch name {
	case "commitTransaction", "abortTransaction":
		key, hasSession := sessionKey(cmd)
		if !hasSession {
			return errDoc(name+" requires lsid", 2)
		}
		txn, ok := s.sessions[key]
		if !ok || txn == nil {
			// Committing/aborting with no active transaction is
			// acknowledged (drivers retry commit); abort of an
			// unknown transaction is likewise a no-op here.
			return Doc{{"ok", float64(1)}}
		}
		if name == "abortTransaction" {
			s.colls = txn.colls
			s.indexes = txn.indexes
			s.oplog = s.oplog[:txn.oplogLen]
			s.seq = txn.seq
		}
		delete(s.sessions, key)
		return Doc{{"ok", float64(1)}}
	case "endSessions":
		ids, _ := cmd.Get("endSessions").([]any)
		for _, v := range ids {
			lsid, ok := asDoc(v)
			if !ok {
				continue
			}
			fake := Doc{{"lsid", lsid}}
			key, ok := sessionKey(fake)
			if !ok {
				continue
			}
			if txn, ok := s.sessions[key]; ok && txn != nil {
				// Ending a session aborts its transaction.
				s.colls = txn.colls
				s.indexes = txn.indexes
				s.oplog = s.oplog[:txn.oplogLen]
				s.seq = txn.seq
				delete(s.sessions, key)
			}
		}
		return Doc{{"ok", float64(1)}}
	}
	return errDoc("no such command: '"+name+"'", 59)
}

// updateDescriptionOf diffs top-level fields for change events.
func updateDescriptionOf(before, after Doc) Doc {
	updated := Doc{}
	for _, f := range after {
		if !valuesEqual(before.Get(f.Key), f.Value) {
			updated = append(updated, Field{f.Key, cloneValue(f.Value)})
		}
	}
	var removed []any
	for _, f := range before {
		if after.Get(f.Key) == nil && !hasPath(after, f.Key) {
			removed = append(removed, f.Key)
		}
	}
	if removed == nil {
		removed = []any{}
	}
	return Doc{{"updatedFields", updated}, {"removedFields", removed}}
}
