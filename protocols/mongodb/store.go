package mongodb

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"
)

// store is the in-memory collection store backing CRUD commands.
// Collections are keyed "db.collection"; documents keep insertion order.
type store struct {
	mu       sync.Mutex
	colls    map[string][]Doc
	indexes  map[string]map[string]bool // coll -> index names (excl. _id)
	cursors  map[int64]*cursorState
	nextCur  int64
	oplog    []changeEvent // change-stream event log
	seq      int64
	sessions map[string]*txnState // active transactions by lsid
}

// cursorState is the not-yet-returned tail of a find/aggregate result.
type cursorState struct {
	ns     string
	docs   []Doc
	change *changeCursor // non-nil for change-stream cursors
}

func newStore() *store {
	return &store{
		colls:    map[string][]Doc{},
		indexes:  map[string]map[string]bool{},
		cursors:  map[int64]*cursorState{},
		nextCur:  1000,
		sessions: map[string]*txnState{},
	}
}

// cursorReply builds a cursor response document, registering a cursor
// for the tail when batchSize leaves documents unreturned (and
// singleBatch is false). batchSize <= 0 returns everything at once.
// first selects "firstBatch" vs "nextBatch".
func (s *store) cursorReply(ns string, docs []Doc, batchSize int, singleBatch, first bool) Doc {
	batchKey := "nextBatch"
	if first {
		batchKey = "firstBatch"
	}
	var id int64
	batch := docs
	if batchSize > 0 && len(docs) > batchSize {
		batch = docs[:batchSize]
		if !singleBatch {
			s.nextCur++
			id = s.nextCur
			s.cursors[id] = &cursorState{ns: ns, docs: docs[batchSize:]}
		}
	}
	batchAny := make([]any, len(batch))
	for i, d := range batch {
		batchAny[i] = d
	}
	return Doc{
		{"cursor", Doc{{"id", id}, {"ns", ns}, {batchKey, batchAny}}},
		{"ok", float64(1)},
	}
}

func (s *store) command(name, db string, cmd Doc) Doc {
	if db == "" {
		db = "test"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case "commitTransaction", "abortTransaction", "endSessions":
		return s.txnCommand(name, cmd)
	}
	if name != "getMore" && name != "killCursors" {
		if errDoc := s.txnGate(name, cmd); errDoc != nil {
			return errDoc
		}
	}
	switch name {
	case "insert":
		return s.insert(db, cmd)
	case "find":
		return s.find(db, cmd)
	case "update":
		return s.update(db, cmd)
	case "delete":
		return s.delete(db, cmd)
	case "count":
		coll := collKey(db, cmd, "count")
		filter, _ := asDoc(cmd.Get("query"))
		skip, limit := intValue(cmd.Get("skip")), intValue(cmd.Get("limit"))
		n, skipped := 0, 0
		for _, d := range s.colls[coll] {
			if !matchFilter(d, filter) {
				continue
			}
			if skipped < skip {
				skipped++
				continue
			}
			n++
			if limit > 0 && n >= limit {
				break
			}
		}
		return Doc{{"n", int32(n)}, {"ok", float64(1)}}
	case "createIndexes":
		return s.createIndexes(db, cmd)
	case "getMore":
		return s.getMore(db, cmd)
	case "killCursors":
		return s.killCursors(db, cmd)
	case "aggregate":
		return s.aggregate(db, cmd)
	case "drop":
		coll := collKey(db, cmd, "drop")
		delete(s.colls, coll)
		delete(s.indexes, coll)
		return Doc{{"ok", float64(1)}}
	case "listCollections":
		var batch []any
		prefix := db + "."
		for key := range s.colls {
			if strings.HasPrefix(key, prefix) {
				batch = append(batch, Doc{{"name", strings.TrimPrefix(key, prefix)}, {"type", "collection"}})
			}
		}
		if batch == nil {
			batch = []any{}
		}
		return Doc{
			{"cursor", Doc{{"id", int64(0)}, {"ns", db + ".$cmd.listCollections"}, {"firstBatch", batch}}},
			{"ok", float64(1)},
		}
	}
	return errDoc("no such command: '"+name+"'", 59)
}

func collKey(db string, cmd Doc, field string) string {
	name, _ := cmd.Get(field).(string)
	return db + "." + name
}

func asDoc(v any) (Doc, bool) {
	switch t := v.(type) {
	case Doc:
		return t, true
	case map[string]any:
		d, err := toDoc(t)
		return d, err == nil
	default:
		return nil, false
	}
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case Doc:
		out := make(Doc, len(t))
		for i, f := range t {
			out[i] = Field{f.Key, cloneValue(f.Value)}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = cloneValue(e)
		}
		return out
	case []byte:
		return append([]byte(nil), t...)
	default:
		return v
	}
}

func cloneDoc(d Doc) Doc { return cloneValue(d).(Doc) }

func newObjectID() ObjectID {
	var id ObjectID
	rand.Read(id[:])
	return id
}

func (s *store) insert(db string, cmd Doc) Doc {
	coll := collKey(db, cmd, "insert")
	docs, _ := cmd.Get("documents").([]any)
	ordered := true
	if o, ok := cmd.Get("ordered").(bool); ok {
		ordered = o
	}
	n := 0
	var writeErrors []any
	for i, dv := range docs {
		doc, ok := asDoc(dv)
		if !ok {
			writeErrors = append(writeErrors, Doc{
				{"index", int32(i)}, {"code", int32(2)}, {"errmsg", "document is not an object"}})
			if ordered {
				break
			}
			continue
		}
		doc = cloneDoc(doc)
		if doc.Get("_id") == nil {
			doc = append(Doc{{"_id", newObjectID()}}, doc...)
		}
		dup := false
		for _, existing := range s.colls[coll] {
			if valuesEqual(existing.Get("_id"), doc.Get("_id")) {
				dup = true
				break
			}
		}
		if dup {
			writeErrors = append(writeErrors, Doc{
				{"index", int32(i)}, {"code", int32(11000)},
				{"errmsg", fmt.Sprintf("E11000 duplicate key error collection: %s index: _id_", coll)}})
			if ordered {
				break
			}
			continue
		}
		s.colls[coll] = append(s.colls[coll], doc)
		s.recordChange(coll, "insert", doc.Get("_id"), cloneDoc(doc), nil)
		n++
	}
	reply := Doc{{"n", int32(n)}}
	if len(writeErrors) > 0 {
		reply = append(reply, Field{"writeErrors", writeErrors})
	}
	return append(reply, Field{"ok", float64(1)})
}

func (s *store) find(db string, cmd Doc) Doc {
	coll := collKey(db, cmd, "find")
	filter, _ := asDoc(cmd.Get("filter"))
	var docs []Doc
	for _, d := range s.colls[coll] {
		if matchFilter(d, filter) {
			docs = append(docs, cloneDoc(d))
		}
	}
	if sortSpec, ok := asDoc(cmd.Get("sort")); ok && len(sortSpec) > 0 {
		sortDocs(docs, sortSpec)
	}
	if skip := intValue(cmd.Get("skip")); skip > 0 {
		if skip >= len(docs) {
			docs = nil
		} else {
			docs = docs[skip:]
		}
	}
	limit := intValue(cmd.Get("limit"))
	singleBatch, _ := cmd.Get("singleBatch").(bool)
	if limit < 0 {
		// Negative limit: single batch of abs(limit).
		singleBatch = true
		limit = -limit
	}
	if limit > 0 && limit < len(docs) {
		docs = docs[:limit]
	}
	if proj, ok := asDoc(cmd.Get("projection")); ok && len(proj) > 0 {
		for i, d := range docs {
			projected, err := projectDoc(d, proj)
			if err != nil {
				return errDoc(err.Error(), 2)
			}
			docs[i] = projected
		}
	}
	batchSize := intValue(cmd.Get("batchSize"))
	return s.cursorReply(coll, docs, batchSize, singleBatch, true)
}

// getMore returns the next batch of a registered cursor. The cursor
// is deleted (and id 0 returned) once exhausted.
func (s *store) getMore(db string, cmd Doc) Doc {
	var id int64
	switch v := cmd.Get("getMore").(type) {
	case int64:
		id = v
	case int32:
		id = int64(v)
	case int:
		id = int64(v)
	}
	ns, _ := cmd.Get("collection").(string)
	cur, ok := s.cursors[id]
	if !ok || id == 0 {
		return Doc{
			{"ok", float64(0)},
			{"errmsg", fmt.Sprintf("cursor id %d not found", id)},
			{"code", int32(43)},
			{"codeName", "CursorNotFound"},
		}
	}
	_ = ns
	if cur.change != nil {
		if bs := intValue(cmd.Get("batchSize")); bs > 0 {
			cur.change.batchSize = bs
		}
		env := &pipelineEnv{store: s, db: db}
		docs, err := s.collectChangeEvents(cur.change, env)
		if err != nil {
			return errDoc(err.Error(), 2)
		}
		batch := make([]any, len(docs))
		for i, d := range docs {
			batch[i] = d
		}
		// Change-stream cursors stay open until killCursors.
		return Doc{
			{"cursor", Doc{{"id", id}, {"ns", cur.ns}, {"nextBatch", batch}}},
			{"ok", float64(1)},
		}
	}
	delete(s.cursors, id)
	batchSize := intValue(cmd.Get("batchSize"))
	// cursorReply re-registers the tail under a fresh id when more
	// remain; report the same id to the client in that case by
	// moving the registration back.
	reply := s.cursorReply(cur.ns, cur.docs, batchSize, false, false)
	if cursorDoc, ok := asDoc(reply.Get("cursor")); ok {
		if newID, _ := cursorDoc.Get("id").(int64); newID != 0 && newID != id {
			s.cursors[id] = s.cursors[newID]
			delete(s.cursors, newID)
			for i, f := range cursorDoc {
				if f.Key == "id" {
					cursorDoc[i].Value = id
				}
			}
			for i, f := range reply {
				if f.Key == "cursor" {
					reply[i].Value = cursorDoc
				}
			}
		}
	}
	return reply
}

// killCursors deletes cursors and reports killed/notFound ids.
func (s *store) killCursors(db string, cmd Doc) Doc {
	ids, _ := cmd.Get("cursors").([]any)
	killed := []any{}
	notFound := []any{}
	for _, v := range ids {
		var id int64
		switch t := v.(type) {
		case int64:
			id = t
		case int32:
			id = int64(t)
		case int:
			id = int64(t)
		}
		if _, ok := s.cursors[id]; ok {
			delete(s.cursors, id)
			killed = append(killed, id)
		} else {
			notFound = append(notFound, id)
		}
	}
	return Doc{
		{"cursorsKilled", killed},
		{"cursorsNotFound", notFound},
		{"cursorsAlive", []any{}},
		{"cursorsUnknown", []any{}},
		{"ok", float64(1)},
	}
}

// aggregate runs the pipeline subset over a collection (or over an
// empty input for aggregate: 1, e.g. $count-style pipelines).
func (s *store) aggregate(db string, cmd Doc) Doc {
	collName, _ := cmd.Get("aggregate").(string)
	ns := db + "." + collName
	var docs []Doc
	for _, d := range s.colls[ns] {
		docs = append(docs, cloneDoc(d))
	}
	pipeline, _ := cmd.Get("pipeline").([]any)
	if len(pipeline) > 0 {
		if stage, ok := asDoc(pipeline[0]); ok && len(stage) == 1 &&
			stage[0].Key == "$changeStream" {
			return s.changeStreamAggregate(db, cmd, pipeline)
		}
	}
	out, err := runPipelineEnv(docs, pipeline, &pipelineEnv{store: s, db: db})
	if err != nil {
		return errDoc(err.Error(), 2)
	}
	batchSize := 0
	if cursorSpec, ok := asDoc(cmd.Get("cursor")); ok {
		batchSize = intValue(cursorSpec.Get("batchSize"))
	}
	return s.cursorReply(ns, out, batchSize, false, true)
}

func (s *store) update(db string, cmd Doc) Doc {
	coll := collKey(db, cmd, "update")
	updates, _ := cmd.Get("updates").([]any)
	n, nModified := 0, 0
	var upserted []any
	var writeErrors []any
	for i, uv := range updates {
		u, ok := asDoc(uv)
		if !ok {
			writeErrors = append(writeErrors, Doc{{"index", int32(i)}, {"code", int32(2)}, {"errmsg", "update is not an object"}})
			continue
		}
		q, _ := asDoc(u.Get("q"))
		upd, _ := asDoc(u.Get("u"))
		upsert, _ := u.Get("upsert").(bool)
		multi, _ := u.Get("multi").(bool)
		matched := 0
		for j, d := range s.colls[coll] {
			if !matchFilter(d, q) {
				continue
			}
			matched++
			nd := applyUpdate(d, upd)
			if !reflect.DeepEqual(nd, d) {
				nModified++
			}
			s.colls[coll][j] = nd
			if isOperatorDoc(upd) {
				s.recordChange(coll, "update", nd.Get("_id"), cloneDoc(nd),
					updateDescriptionOf(d, nd))
			} else {
				s.recordChange(coll, "replace", nd.Get("_id"), cloneDoc(nd), nil)
			}
			if !multi {
				break
			}
		}
		n += matched
		if matched == 0 && upsert {
			nd := Doc{}
			// Seed from equality fields of q, then apply the update.
			for _, f := range q {
				if !strings.HasPrefix(f.Key, "$") {
					if _, isOp := asDoc(f.Value); !isOp {
						nd = setPath(nd, f.Key, cloneValue(f.Value))
					}
				}
			}
			nd = applyUpdate(nd, upd)
			if nd.Get("_id") == nil {
				nd = append(Doc{{"_id", newObjectID()}}, nd...)
			}
			s.colls[coll] = append(s.colls[coll], nd)
			s.recordChange(coll, "insert", nd.Get("_id"), cloneDoc(nd), nil)
			n++
			upserted = append(upserted, Doc{{"index", int32(i)}, {"_id", nd.Get("_id")}})
		}
	}
	reply := Doc{{"n", int32(n)}, {"nModified", int32(nModified)}}
	if len(upserted) > 0 {
		reply = append(reply, Field{"upserted", upserted})
	}
	if len(writeErrors) > 0 {
		reply = append(reply, Field{"writeErrors", writeErrors})
	}
	return append(reply, Field{"ok", float64(1)})
}

// applyUpdate applies $set/$inc/$unset or a replacement document.
func applyUpdate(doc, upd Doc) Doc {
	isOperator := false
	for _, f := range upd {
		if strings.HasPrefix(f.Key, "$") {
			isOperator = true
			break
		}
	}
	if !isOperator {
		nd := cloneDoc(upd)
		if nd.Get("_id") == nil && doc.Get("_id") != nil {
			nd = append(Doc{{"_id", doc.Get("_id")}}, nd...)
		}
		return nd
	}
	nd := cloneDoc(doc)
	for _, f := range upd {
		fields, _ := asDoc(f.Value)
		switch f.Key {
		case "$set":
			for _, sf := range fields {
				nd = setPath(nd, sf.Key, cloneValue(sf.Value))
			}
		case "$unset":
			for _, sf := range fields {
				nd = unsetPath(nd, sf.Key)
			}
		case "$inc":
			for _, sf := range fields {
				cur := getPath(nd, sf.Key)
				nd = setPath(nd, sf.Key, addNumbers(cur, sf.Value))
			}
		}
	}
	return nd
}

func addNumbers(a, b any) any {
	af, aok := toFloat(a)
	bf, bok := toFloat(b)
	if !bok {
		return a
	}
	if !aok {
		return b
	}
	_, aIsFloat := a.(float64)
	_, bIsFloat := b.(float64)
	if aIsFloat || bIsFloat {
		return af + bf
	}
	if _, ok := a.(int64); ok {
		return int64(af + bf)
	}
	if _, ok := b.(int64); ok {
		return int64(af + bf)
	}
	return int32(af + bf)
}

func (s *store) delete(db string, cmd Doc) Doc {
	coll := collKey(db, cmd, "delete")
	deletes, _ := cmd.Get("deletes").([]any)
	n := 0
	for _, dv := range deletes {
		d, ok := asDoc(dv)
		if !ok {
			continue
		}
		q, _ := asDoc(d.Get("q"))
		limit := intValue(d.Get("limit")) // 1 = one, 0 = all
		var kept []Doc
		removed := 0
		for _, doc := range s.colls[coll] {
			if matchFilter(doc, q) && (limit == 0 || removed < limit) {
				removed++
				s.recordChange(coll, "delete", doc.Get("_id"), nil, nil)
				continue
			}
			kept = append(kept, doc)
		}
		s.colls[coll] = kept
		n += removed
	}
	return Doc{{"n", int32(n)}, {"ok", float64(1)}}
}

func (s *store) createIndexes(db string, cmd Doc) Doc {
	coll := collKey(db, cmd, "createIndexes")
	_, existed := s.colls[coll]
	if !existed {
		s.colls[coll] = nil
	}
	if s.indexes[coll] == nil {
		s.indexes[coll] = map[string]bool{}
	}
	before := 1 + len(s.indexes[coll]) // _id index always present
	indexes, _ := cmd.Get("indexes").([]any)
	for _, iv := range indexes {
		idx, ok := asDoc(iv)
		if !ok {
			continue
		}
		name, _ := idx.Get("name").(string)
		if name == "" {
			if key, ok := asDoc(idx.Get("key")); ok && len(key) > 0 {
				name = key[0].Key + "_1"
			}
		}
		if name != "" {
			s.indexes[coll][name] = true
		}
	}
	return Doc{
		{"createdCollectionAutomatically", !existed},
		{"numIndexesBefore", int32(before)},
		{"numIndexesAfter", int32(1 + len(s.indexes[coll]))},
		{"ok", float64(1)},
	}
}

// --- filter matching ---

func intValue(v any) int {
	switch t := v.(type) {
	case int32:
		return int(t)
	case int64:
		return int(t)
	case int:
		return t
	case float64:
		return int(t)
	default:
		return 0
	}
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case int:
		return float64(t), true
	case float64:
		return t, true
	case Decimal128:
		return t.Float64(), true
	default:
		return 0, false
	}
}

func valuesEqual(a, b any) bool {
	if ad, ok := a.(Decimal128); ok {
		if bd, ok := b.(Decimal128); ok {
			return compareDecimal128(ad, bd) == 0
		}
	}
	if ar, ok := a.(Regex); ok {
		br, ok := b.(Regex)
		return ok && ar.Pattern == br.Pattern &&
			sortedRegexOptions(ar.Options) == sortedRegexOptions(br.Options)
	}
	if af, ok := toFloat(a); ok {
		bf, ok := toFloat(b)
		return ok && af == bf
	}
	switch at := a.(type) {
	case []byte:
		bt, ok := b.([]byte)
		return ok && bytes.Equal(at, bt)
	case Doc:
		bt, ok := asDoc(b)
		if !ok || len(at) != len(bt) {
			return false
		}
		for _, f := range at {
			if !valuesEqual(f.Value, bt.Get(f.Key)) {
				return false
			}
		}
		return true
	case []any:
		bt, ok := b.([]any)
		if !ok || len(at) != len(bt) {
			return false
		}
		for i := range at {
			if !valuesEqual(at[i], bt[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}

// compareValues returns -1/0/1 for numbers and strings, NaN-ish via ok=false.
func compareValues(a, b any) (int, bool) {
	if af, ok := toFloat(a); ok {
		bf, ok := toFloat(b)
		if !ok {
			return 0, false
		}
		switch {
		case af < bf:
			return -1, true
		case af > bf:
			return 1, true
		default:
			return 0, true
		}
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return strings.Compare(as, bs), true
	}
	// Same-bracket comparisons for dates and bools.
	if _, ok := a.(time.Time); ok {
		if _, ok := b.(time.Time); ok {
			return compareBSON(a, b), true
		}
	}
	if _, ok := a.(bool); ok {
		if _, ok := b.(bool); ok {
			return compareBSON(a, b), true
		}
	}
	return 0, false
}

func getPath(doc Doc, path string) any {
	parts := strings.Split(path, ".")
	var cur any = doc
	for _, p := range parts {
		d, ok := asDoc(cur)
		if !ok {
			return nil
		}
		cur = d.Get(p)
		if cur == nil {
			return nil
		}
	}
	return cur
}

func hasPath(doc Doc, path string) bool {
	parts := strings.Split(path, ".")
	var cur any = doc
	for _, p := range parts {
		d, ok := asDoc(cur)
		if !ok {
			return false
		}
		found := false
		for _, f := range d {
			if f.Key == p {
				cur = f.Value
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func setPath(doc Doc, path string, val any) Doc {
	parts := strings.SplitN(path, ".", 2)
	for i, f := range doc {
		if f.Key == parts[0] {
			if len(parts) == 1 {
				doc[i].Value = val
			} else {
				sub, _ := asDoc(f.Value)
				doc[i].Value = setPath(sub, parts[1], val)
			}
			return doc
		}
	}
	if len(parts) == 1 {
		return append(doc, Field{parts[0], val})
	}
	return append(doc, Field{parts[0], setPath(nil, parts[1], val)})
}

func unsetPath(doc Doc, path string) Doc {
	parts := strings.SplitN(path, ".", 2)
	out := doc[:0]
	for _, f := range doc {
		if f.Key == parts[0] {
			if len(parts) == 1 {
				continue
			}
			if sub, ok := asDoc(f.Value); ok {
				f.Value = unsetPath(sub, parts[1])
			}
		}
		out = append(out, f)
	}
	return out
}

func matchFilter(doc, filter Doc) bool {
	return matchFilterVars(doc, filter, nil)
}

func matchFilterVars(doc, filter Doc, vars map[string]any) bool {
	for _, f := range filter {
		switch f.Key {
		case "$expr":
			v, err := evalExprVars(doc, f.Value, vars)
			if err != nil || v == nil || v == false {
				return false
			}
		case "$and":
			subs, _ := f.Value.([]any)
			for _, sv := range subs {
				sub, _ := asDoc(sv)
				if !matchFilterVars(doc, sub, vars) {
					return false
				}
			}
		case "$or":
			subs, _ := f.Value.([]any)
			anyMatch := false
			for _, sv := range subs {
				sub, _ := asDoc(sv)
				if matchFilterVars(doc, sub, vars) {
					anyMatch = true
					break
				}
			}
			if !anyMatch {
				return false
			}
		case "$nor":
			subs, _ := f.Value.([]any)
			for _, sv := range subs {
				sub, _ := asDoc(sv)
				if matchFilterVars(doc, sub, vars) {
					return false
				}
			}
		default:
			if !matchField(doc, f.Key, f.Value) {
				return false
			}
		}
	}
	return true
}

func matchField(doc Doc, path string, cond any) bool {
	val := getPath(doc, path)
	exists := hasPath(doc, path)
	if re, ok := cond.(Regex); ok {
		return exists && matchRegexValue(val, re)
	}
	if ops, ok := asDoc(cond); ok && isOperatorDoc(ops) {
		for _, op := range ops {
			switch op.Key {
			case "$eq":
				if !valuesEqual(val, op.Value) {
					return false
				}
			case "$ne":
				if valuesEqual(val, op.Value) {
					return false
				}
			case "$gt", "$gte", "$lt", "$lte":
				cmp, ok := compareValues(val, op.Value)
				if !ok {
					return false
				}
				switch op.Key {
				case "$gt":
					if cmp <= 0 {
						return false
					}
				case "$gte":
					if cmp < 0 {
						return false
					}
				case "$lt":
					if cmp >= 0 {
						return false
					}
				case "$lte":
					if cmp > 0 {
						return false
					}
				}
			case "$in", "$nin":
				list, _ := op.Value.([]any)
				found := false
				for _, item := range list {
					if valuesEqual(val, item) {
						found = true
						break
					}
				}
				if op.Key == "$in" && !found {
					return false
				}
				if op.Key == "$nin" && found {
					return false
				}
			case "$regex":
				pattern, _ := op.Value.(string)
				if re, ok := op.Value.(Regex); ok {
					pattern = re.Pattern
				}
				options, _ := ops.Get("$options").(string)
				if !exists || !matchRegexValue(val, Regex{Pattern: pattern, Options: options}) {
					return false
				}
			case "$options":
				// Consumed by $regex above.
			case "$exists":
				want, _ := op.Value.(bool)
				if exists != want {
					return false
				}
			default:
				return false // unsupported operator never matches silently
			}
		}
		return true
	}
	// Equality; an array field matches if any element equals.
	if arr, ok := val.([]any); ok {
		if _, condIsArr := cond.([]any); !condIsArr {
			for _, e := range arr {
				if valuesEqual(e, cond) {
					return true
				}
			}
		}
	}
	return valuesEqual(val, cond) && (exists || cond == nil)
}

func isOperatorDoc(d Doc) bool {
	if len(d) == 0 {
		return false
	}
	for _, f := range d {
		if !strings.HasPrefix(f.Key, "$") {
			return false
		}
	}
	return true
}
